process.env.LOG_LEVEL = 'error';
const test = require('node:test');
const assert = require('node:assert');
const { safeEqual } = require('../../src/api/middleware/auth');

test('matches identical keys', () => {
  assert.strictEqual(safeEqual('s3cret-key', 's3cret-key'), true);
});

test('rejects differing keys of equal length', () => {
  assert.strictEqual(safeEqual('s3cret-key', 's3cret-kex'), false);
});

test('rejects differing keys of different length without throwing', () => {
  // crypto.timingSafeEqual throws on length mismatch; hashing both sides first
  // avoids that and avoids leaking length.
  assert.strictEqual(safeEqual('short', 'a-much-longer-key'), false);
});

test('rejects empty credentials on both sides', () => {
  // Regression: with GATEWAY_API_KEY unset, '' === '' authenticated the caller
  // as the gateway.
  assert.strictEqual(safeEqual('', ''), false);
  assert.strictEqual(safeEqual('', 'key'), false);
  assert.strictEqual(safeEqual('key', ''), false);
});

test('rejects non-string input', () => {
  for (const v of [null, undefined, 0, {}, []]) {
    assert.strictEqual(safeEqual(v, 'key'), false);
    assert.strictEqual(safeEqual('key', v), false);
  }
});
