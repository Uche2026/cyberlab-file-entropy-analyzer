'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { exec } = require('node:child_process');
const path = require('node:path');
const { start } = require('../server/index.js');

const TOOL = path.join(__dirname, '..', 'tool', 'index.js');

let server;
let baseUrl;

before(async () => {
  const port = 3100 + Math.floor(Math.random() * 900);
  server = await start(port);
  baseUrl = `http://localhost:${port}`;
});

after(() => {
  if (server) server.close();
});

// Run the entropy tool and resolve with { stdout, code }.
// Using exec (async) rather than execSync so the in-process Express server
// can continue handling requests while the child process is running.
function runTool(target) {
  return new Promise((resolve) => {
    exec(
      `node "${TOOL}" --target ${target}`,
      { encoding: 'utf-8', timeout: 15000 },
      (_err, stdout) => {
        // Exit code is always 0 for this tool; parse whatever stdout we have.
        resolve({ stdout: stdout || '' });
      }
    );
  });
}

// ─── Group 1: Server health ────────────────────────────────────────────────

describe('Server health', () => {
  it('responds to /health with 200 and { status: "ok" }', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
  });

  it('lists at least 4 files from /files', async () => {
    const res = await fetch(`${baseUrl}/files`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.files), 'body.files should be an array');
    assert.ok(body.files.length >= 4, 'should expose at least 4 file types');
  });

  it('each listed file has id, name, description, and size', async () => {
    const { files } = await (await fetch(`${baseUrl}/files`)).json();
    for (const f of files) {
      assert.ok(f.id,          `file ${f.id} missing id`);
      assert.ok(f.name,        `file ${f.id} missing name`);
      assert.ok(f.description, `file ${f.id} missing description`);
      assert.ok(f.size > 0,    `file ${f.id} should have a non-zero size`);
    }
  });
});

// ─── Group 2: Vulnerability detection (true positives) ────────────────────

describe('Vulnerability detection — true positives', () => {
  it('tool finds at least 2 high-entropy files', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    assert.ok(result.findings.length >= 2, 'should flag at least 2 high-entropy files');
  });

  it('flags the "high" endpoint with entropy above 7.0', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    const finding = result.findings.find((f) => f.endpoint.includes('/files/high'));
    assert.ok(finding, 'should find the /files/high endpoint');
    assert.ok(finding.entropy > 7.0, `entropy ${finding.entropy} should exceed 7.0`);
    assert.equal(finding.classification, 'encrypted_or_packed');
  });

  it('flags the "encrypted" endpoint as encrypted_or_packed', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    const finding = result.findings.find((f) => f.endpoint.includes('/files/encrypted'));
    assert.ok(finding, 'should find the /files/encrypted endpoint');
    assert.equal(finding.classification, 'encrypted_or_packed');
  });

  it('assigns HIGH severity to very-high-entropy files', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    const highSeverity = result.findings.filter((f) => f.severity === 'HIGH');
    assert.ok(highSeverity.length >= 1, 'at least one finding should have HIGH severity');
  });

  it('reports a risk indicator (entropy value) for each finding', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    for (const f of result.findings) {
      assert.ok(typeof f.entropy === 'number', 'each finding must include a numeric entropy');
      assert.ok(f.entropy > 0, 'entropy should be positive for suspicious files');
    }
  });
});

// ─── Group 3: Safe endpoint validation (no false positives) ───────────────

describe('Safe endpoint validation — no false positives', () => {
  it('does not flag the low-entropy file', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    const fp = result.findings.find((f) => f.endpoint.includes('/files/low'));
    assert.equal(fp, undefined, 'low-entropy file must not be flagged');
  });

  it('does not flag the medium-entropy file', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    const fp = result.findings.find((f) => f.endpoint.includes('/files/medium'));
    assert.equal(fp, undefined, 'medium-entropy file must not be flagged');
  });

  it('safe endpoint blocks binary files with 403', async () => {
    const res = await fetch(`${baseUrl}/safe/files/high`);
    assert.equal(res.status, 403);
  });

  it('safe endpoint still serves plain-text files', async () => {
    const res = await fetch(`${baseUrl}/safe/files/low`);
    assert.equal(res.status, 200);
  });
});

// ─── Group 4: Tool output format ──────────────────────────────────────────

describe('Tool output format', () => {
  it('stdout is valid JSON', async () => {
    const { stdout } = await runTool(baseUrl);
    assert.doesNotThrow(() => JSON.parse(stdout), 'stdout must be parseable JSON');
  });

  it('top-level result contains target, findings, summary, timestamp', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    assert.ok('target'    in result, 'missing target');
    assert.ok('findings'  in result, 'missing findings');
    assert.ok('summary'   in result, 'missing summary');
    assert.ok('timestamp' in result, 'missing timestamp');
  });

  it('each finding has endpoint, vulnerability_type, evidence, severity, entropy', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    assert.ok(result.findings.length > 0, 'expected at least one finding');
    for (const f of result.findings) {
      assert.ok('endpoint'           in f, 'finding missing endpoint');
      assert.ok('vulnerability_type' in f, 'finding missing vulnerability_type');
      assert.ok('evidence'           in f, 'finding missing evidence');
      assert.ok('severity'           in f, 'finding missing severity');
      assert.ok('entropy'            in f, 'finding missing entropy');
    }
  });

  it('summary reports correct total_files_analyzed (4)', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    assert.equal(result.summary.total_files_analyzed, 4);
  });

  it('summary high_entropy_count matches findings array length', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    assert.equal(result.summary.high_entropy_count, result.findings.length);
  });

  it('target field matches the --target argument', async () => {
    const { stdout } = await runTool(baseUrl);
    const result = JSON.parse(stdout);
    assert.equal(result.target, baseUrl);
  });
});

// ─── Group 5: Edge cases ──────────────────────────────────────────────────

describe('Edge cases', () => {
  it('tool handles an unreachable server gracefully (outputs valid JSON)', async () => {
    const { stdout } = await runTool('http://localhost:19997');
    assert.ok(stdout.length > 0, 'tool should produce output even when server is unreachable');
    assert.doesNotThrow(() => JSON.parse(stdout), 'output must still be valid JSON');
    const result = JSON.parse(stdout);
    assert.equal(result.summary.total_files_analyzed, 0);
  });

  it('server returns 404 for unknown file types', async () => {
    const res = await fetch(`${baseUrl}/files/nonexistent`);
    assert.equal(res.status, 404);
    const body = await res.json();
    assert.ok('error' in body);
  });

  it('low-entropy file (all identical bytes) uses exactly one unique byte value', async () => {
    const res = await fetch(`${baseUrl}/files/low`);
    assert.equal(res.status, 200);
    const arrayBuf = await res.arrayBuffer();
    const buffer = Buffer.from(arrayBuf);
    assert.ok(buffer.length > 0, 'file should not be empty');

    const freq = new Uint32Array(256);
    for (const byte of buffer) freq[byte]++;
    const uniqueValues = Array.from(freq).filter((c) => c > 0).length;
    assert.equal(uniqueValues, 1, 'all bytes should be identical in the low-entropy file');
  });

  it('high-entropy file has unique byte values across nearly all 256 buckets', async () => {
    const res = await fetch(`${baseUrl}/files/high`);
    assert.equal(res.status, 200);
    const arrayBuf = await res.arrayBuffer();
    const buffer = Buffer.from(arrayBuf);

    const freq = new Uint32Array(256);
    for (const byte of buffer) freq[byte]++;
    const uniqueValues = Array.from(freq).filter((c) => c > 0).length;
    // Random data over 10 KB should hit almost every byte value
    assert.ok(uniqueValues > 200, `expected > 200 unique byte values, got ${uniqueValues}`);
  });
});
