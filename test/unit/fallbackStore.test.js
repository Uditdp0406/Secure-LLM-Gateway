/**
 * The in-process fallback store's retention.
 *
 * This matters because the fallback is the DEFAULT: without REDIS_URL the
 * gateway runs on it, and so does every test here. Expiry in it was lazy only -
 * an expired key was dropped when something READ it, and nothing else ever
 * looked.
 *
 * Conversation keys are precisely the keys nothing reads again. The id comes
 * from the caller, so a new id makes a new key, and cross-turn detection
 * retains up to 8 turns of 600 characters under each. Writing 20,000 of them
 * left 20,000 entries and 22.9 MB resident long after every TTL had passed:
 * unbounded growth driven by request content, in the documented default
 * configuration, which is a denial-of-service vector rather than a leak.
 */

const test = require('node:test');
const assert = require('node:assert');

const { InMemoryRedis } = require('../../src/utils/redisClient');

test('expired keys are dropped without anything reading them', async () => {
  const redis = new InMemoryRedis({ sweepMs: 0 });
  for (let i = 0; i < 100; i++) {
    await redis.set(`k${i}`, 'v');
    await redis.pexpire(`k${i}`, 10);
  }
  assert.strictEqual(redis.store.size, 100);

  await new Promise((r) => setTimeout(r, 40));
  assert.strictEqual(redis.store.size, 100, 'nothing has read them yet');

  const dropped = redis.sweep();
  assert.strictEqual(dropped, 100);
  assert.strictEqual(redis.store.size, 0, 'a sweep is what lazy expiry never did');
});

test('the cap bounds the store even when nothing has expired', async () => {
  // The sweep alone is not enough: a burst can exhaust memory before the next
  // one runs, and these keys are deliberately long-lived.
  const redis = new InMemoryRedis({ maxKeys: 500, sweepMs: 0 });
  for (let i = 0; i < 5000; i++) {
    await redis.set(`k${i}`, 'v');
    await redis.pexpire(`k${i}`, 60000);
  }
  assert.ok(redis.store.size <= 500, `held ${redis.store.size}, cap is 500`);
  assert.ok(redis.evictions > 0, 'live keys had to be evicted, and that is counted');
  // Oldest-written go first, so the most recent state survives.
  assert.ok(await redis.get('k4999'), 'the newest key is still there');
  assert.strictEqual(await redis.get('k0'), null, 'the oldest went');
});

test('incrementing is capped too, since strike counters are writes', async () => {
  const redis = new InMemoryRedis({ maxKeys: 100, sweepMs: 0 });
  for (let i = 0; i < 1000; i++) await redis.incr(`strike:${i}`);
  assert.ok(redis.store.size <= 100, `held ${redis.store.size}`);
});

test('the sweep timer does not hold the process open', () => {
  const redis = new InMemoryRedis({ sweepMs: 1000 });
  assert.ok(redis.sweepTimer, 'a sweep is scheduled');
  assert.strictEqual(
    redis.sweepTimer.hasRef(),
    false,
    'a gateway that will not exit is its own kind of outage'
  );
  clearInterval(redis.sweepTimer);
});

test('a flood of one key class does not evict the security state of another', async () => {
  // Measured, not hypothetical: a soak varying `conversationId` pinned the
  // store at its cap and evicted roughly 50,000 live keys in 130 seconds. Under
  // plain insertion-order eviction those victims included whatever else was in
  // there - and at the default 60 rpm one identity writes about 86,400
  // conversation keys a day against a 10,000 cap, so it could flush its OWN
  // probe strike record within hours and defeat a 24-hour lockout by being
  // patient rather than clever.
  const redis = new InMemoryRedis({ maxKeys: 200, sweepMs: 0 });

  await redis.set('probe:attacker', '3');
  await redis.pexpire('probe:attacker', 24 * 60 * 60 * 1000);
  await redis.set('rate_limit:attacker', '59');
  await redis.pexpire('rate_limit:attacker', 60000);

  for (let i = 0; i < 5000; i++) {
    await redis.set(`convo:c${i}`, 'x');
    await redis.pexpire(`convo:c${i}`, 900000);
  }

  assert.ok(redis.store.size <= 200, `held ${redis.store.size}`);
  assert.ok(redis.evictions > 1000, 'the flood was absorbed by eviction, as intended');
  assert.strictEqual(await redis.get('probe:attacker'), '3', 'the strike record survived');
  assert.strictEqual(await redis.get('rate_limit:attacker'), '59', 'the limit counter survived');
});

test('the most populous class pays, whichever one it is', async () => {
  // Not special-cased to `convo:` - the rule is that the biggest class funds
  // the eviction, so a flood of anything else behaves the same way.
  const redis = new InMemoryRedis({ maxKeys: 100, sweepMs: 0 });
  await redis.set('convo:keep', 'x');
  for (let i = 0; i < 2000; i++) await redis.set(`cache:k${i}`, 'x');
  assert.ok(redis.store.size <= 100);
  assert.strictEqual(await redis.get('convo:keep'), 'x', 'the small class was left alone');
});
