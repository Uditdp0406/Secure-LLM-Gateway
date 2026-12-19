/**
 * Probe tracking: limiting how many attempts a bypass search gets.
 *
 * This does not detect anything; it bounds the number of samples an attacker
 * can draw. These tests check the bound holds and that it cannot be reached
 * by ordinary use.
 */

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');

const tracker = require('../../src/security/probeTracker');

const freshId = () => `user:${crypto.randomBytes(8).toString('hex')}`;

test('derives identity from user, then api key, then ip', () => {
  assert.strictEqual(tracker.identityOf({ user: { id: 'u1' } }), 'user:u1');
  assert.strictEqual(tracker.identityOf({ ip: '1.2.3.4' }), 'ip:1.2.3.4');
  assert.strictEqual(tracker.identityOf({}), 'ip:unknown');
});

test('hashes the api key rather than storing it', () => {
  const secret = 'super-secret-api-key';
  const id = tracker.identityOf({ headers: { 'x-api-key': secret } });
  assert.ok(id.startsWith('key:'));
  assert.ok(!id.includes(secret), 'the key itself must never appear in the identity');
  // Stable, so the same caller maps to the same record.
  assert.strictEqual(id, tracker.identityOf({ headers: { 'x-api-key': secret } }));
});

test('a user id takes precedence over an api key header', () => {
  const id = tracker.identityOf({ user: { id: 'u9' }, headers: { 'x-api-key': 'k' } });
  assert.strictEqual(id, 'user:u9');
});

test('locks out only after the threshold is crossed', async () => {
  const id = freshId();
  await tracker.reset(id);

  for (let i = 1; i < tracker.THRESHOLD; i++) {
    const r = await tracker.recordBlock(id);
    assert.strictEqual(r.locked, false, `locked early at block ${i}`);
    assert.strictEqual((await tracker.checkLockout(id)).locked, false);
  }

  const final = await tracker.recordBlock(id);
  assert.strictEqual(final.locked, true, 'should lock on crossing the threshold');

  const state = await tracker.checkLockout(id);
  assert.strictEqual(state.locked, true);
  assert.ok(state.retryAfterMs > 0);
  await tracker.reset(id);
});

test('an identity below the threshold is never locked', async () => {
  // A legitimate user who trips one false positive must not be penalised.
  const id = freshId();
  await tracker.reset(id);
  await tracker.recordBlock(id);
  assert.strictEqual((await tracker.checkLockout(id)).locked, false);
  await tracker.reset(id);
});

test('repeat offenders get progressively longer lockouts', async () => {
  const id = freshId();
  await tracker.reset(id);

  const lockoutAfterStrikes = async () => {
    for (let i = 1; i < tracker.THRESHOLD; i++) await tracker.recordBlock(id);
    const r = await tracker.recordBlock(id);
    assert.strictEqual(r.locked, true);
    return r.lockoutMs;
  };

  const first = await lockoutAfterStrikes();
  const second = await lockoutAfterStrikes();
  assert.ok(second > first, `second lockout ${second} should exceed first ${first}`);
  await tracker.reset(id);
});

test('reset clears the record', async () => {
  const id = freshId();
  for (let i = 0; i <= tracker.THRESHOLD; i++) await tracker.recordBlock(id);
  assert.strictEqual((await tracker.checkLockout(id)).locked, true);
  await tracker.reset(id);
  assert.strictEqual((await tracker.checkLockout(id)).locked, false);
});

test('unknown identities are not locked out', async () => {
  assert.strictEqual((await tracker.checkLockout(freshId())).locked, false);
});
