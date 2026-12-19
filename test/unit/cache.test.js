process.env.LOG_LEVEL = 'error';
process.env.REDIS_URL = '';
const test = require('node:test');
const assert = require('node:assert');
const cacheService = require('../../src/utils/cacheService');
const redis = require('../../src/utils/redisClient');

test.beforeEach(async () => {
  await redis.flushall();
});

test('cache keys are stable and content addressed', () => {
  const a = cacheService.generateCacheKey({ prompt: 'hello', provider: 'mock', options: {} });
  const b = cacheService.generateCacheKey({ prompt: 'hello', provider: 'mock', options: {} });
  const c = cacheService.generateCacheKey({ prompt: 'hello!', provider: 'mock', options: {} });
  assert.strictEqual(a, b);
  assert.notStrictEqual(a, c);
  assert.match(a, /^llm_cache:[0-9a-f]{64}$/);
});

test('a different provider yields a different key', () => {
  const a = cacheService.generateCacheKey({ prompt: 'x', provider: 'mock', options: {} });
  const b = cacheService.generateCacheKey({ prompt: 'x', provider: 'openai', options: {} });
  assert.notStrictEqual(a, b);
});

test('round-trips a value', async () => {
  const key = cacheService.generateCacheKey({ prompt: 'p', provider: 'mock', options: {} });
  assert.strictEqual(await cacheService.getFromCache(key), null);
  await cacheService.saveToCache(key, { data: { text: 'cached' } });
  assert.deepStrictEqual(await cacheService.getFromCache(key), { data: { text: 'cached' } });
});

test('the in-process fallback honours TTL', async () => {
  await redis.set('k', 'v', 'PX', 20);
  assert.strictEqual(await redis.get('k'), 'v');
  await new Promise((r) => setTimeout(r, 40));
  assert.strictEqual(await redis.get('k'), null);
});

test('the in-process fallback increments counters', async () => {
  assert.strictEqual(await redis.incr('c'), 1);
  assert.strictEqual(await redis.incr('c'), 2);
  await redis.del('c');
  assert.strictEqual(await redis.incr('c'), 1);
});
