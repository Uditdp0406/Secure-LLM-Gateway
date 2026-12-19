process.env.LOG_LEVEL = 'error';
const test = require('node:test');
const assert = require('node:assert');
const config = require('../../src/utils/config');
const { chunkText } = require('../../src/services/chunker');

const words = (n) => Array.from({ length: n }, (_, i) => `w${i}`).join(' ');

test('returns one chunk for short text', () => {
  const chunks = chunkText('a short document');
  assert.strictEqual(chunks.length, 1);
  assert.strictEqual(chunks[0], 'a short document');
});

test('covers the whole document', () => {
  const chunks = chunkText(words(2000));
  assert.ok(chunks.length > 1);
  assert.ok(chunks[0].startsWith('w0'));
  assert.ok(chunks[chunks.length - 1].endsWith('w1999'));
});

test('terminates when overlap equals or exceeds chunk size', () => {
  // Regression: stride = chunkSize - overlap was <= 0, so the loop never
  // advanced and a single ingestion request hung the process. RAG_CHUNK_OVERLAP
  // is operator-supplied, making this a config-reachable denial of service.
  const originalSize = config.rag.chunkSize;
  const originalOverlap = config.rag.chunkOverlap;
  try {
    for (const [size, overlap] of [[10, 10], [10, 25], [1, 5], [5, 0]]) {
      config.rag.chunkSize = size;
      config.rag.chunkOverlap = overlap;
      const chunks = chunkText(words(50));
      assert.ok(chunks.length > 0, `no chunks for size=${size} overlap=${overlap}`);
      assert.ok(chunks.length <= 50, `unbounded chunking for size=${size} overlap=${overlap}`);
    }
  } finally {
    config.rag.chunkSize = originalSize;
    config.rag.chunkOverlap = originalOverlap;
  }
});

test('handles empty and non-string input', () => {
  for (const v of ['', '   ', null, undefined, 42]) {
    assert.deepStrictEqual(chunkText(v), []);
  }
});
