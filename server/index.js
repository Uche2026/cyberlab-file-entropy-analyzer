'use strict';

const express = require('express');
const crypto = require('crypto');

const app = express();

// Generate file content at startup with varying entropy levels.
// Shannon entropy (bits/byte) measures randomness:
//   ~0     -> all identical bytes (fully predictable)
//   ~4-5   -> natural language text
//   ~7.5+  -> encrypted, compressed, or packed data

const LOREM = [
  'The quick brown fox jumps over the lazy dog. ',
  'Pack my box with five dozen liquor jugs. ',
  'How vexingly quick daft zebras jump. ',
  'The five boxing wizards jump quickly. ',
].join('').repeat(160);

const files = {
  // ~0 bits/byte — a single repeated byte; fully classified as plain/structured
  low: Buffer.alloc(10240, 0x41),

  // ~4 bits/byte — English prose; normal natural-language entropy
  medium: Buffer.from(LOREM.slice(0, 10240)),

  // ~7.99 bits/byte — cryptographically random bytes; indistinguishable from ciphertext
  high: crypto.randomBytes(10240),

  // ~7.99 bits/byte — labelled as an encrypted blob to simulate a vault file
  encrypted: crypto.randomBytes(10240),
};

const fileMeta = {
  low:       { name: 'repeated.txt',  type: 'text/plain',               description: 'Repetitive single-byte file' },
  medium:    { name: 'document.txt',  type: 'text/plain',               description: 'Normal English-text document' },
  high:      { name: 'random.bin',    type: 'application/octet-stream', description: 'High-entropy random binary data' },
  encrypted: { name: 'vault.enc',     type: 'application/octet-stream', description: 'Encrypted data blob' },
};

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

// List all available files so the tool can discover them programmatically.
app.get('/files', (_req, res) => {
  const listing = Object.entries(fileMeta).map(([id, meta]) => ({
    id,
    name: meta.name,
    description: meta.description,
    size: files[id].length,
  }));
  res.json({ files: listing });
});

// Serve raw binary content for entropy analysis.
// Vulnerable pattern: no access control, any caller can retrieve any file type.
// Safe pattern (see /safe/files/:type below) restricts to approved content types.
app.get('/files/:type', (req, res) => {
  const { type } = req.params;
  if (!files[type]) {
    return res.status(404).json({ error: 'File not found' });
  }
  const meta = fileMeta[type];
  res.setHeader('Content-Type', meta.type);
  res.setHeader('Content-Disposition', `attachment; filename="${meta.name}"`);
  res.send(files[type]);
});

// Safe variant: only serves plain-text files; binary blobs are rejected.
// This demonstrates how a server can limit what content types are exposed.
app.get('/safe/files/:type', (req, res) => {
  const { type } = req.params;
  if (!files[type]) {
    return res.status(404).json({ error: 'File not found' });
  }
  const meta = fileMeta[type];
  if (meta.type !== 'text/plain') {
    return res.status(403).json({ error: 'Binary files are not served from this endpoint' });
  }
  res.setHeader('Content-Type', meta.type);
  res.send(files[type]);
});

function start(port = 3000) {
  return new Promise((resolve) => {
    const server = app.listen(port, () => resolve(server));
  });
}

module.exports = { start };

if (require.main === module) {
  start(3000).then(() => console.log('Server running on port 3000'));
}
