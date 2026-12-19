process.env.LOG_LEVEL = 'error';
const test = require('node:test');
const assert = require('node:assert');
const CircuitBreaker = require('../../src/utils/circuitBreaker');

const fail = () => Promise.reject(new Error('boom'));
const ok = () => Promise.resolve('fine');

test('starts closed and passes calls through', async () => {
  const cb = new CircuitBreaker(3, 50);
  assert.strictEqual(cb.getState(), 'CLOSED');
  assert.strictEqual(await cb.execute(ok, 'p'), 'fine');
});

test('opens after the failure threshold', async () => {
  const cb = new CircuitBreaker(3, 10_000);
  for (let i = 0; i < 3; i++) {
    await assert.rejects(() => cb.execute(fail, 'p'));
  }
  assert.strictEqual(cb.getState(), 'OPEN');
  await assert.rejects(() => cb.execute(ok, 'p'), /Circuit is OPEN/);
});

test('moves to half-open after the recovery window and closes on success', async () => {
  const cb = new CircuitBreaker(2, 20);
  await assert.rejects(() => cb.execute(fail, 'p'));
  await assert.rejects(() => cb.execute(fail, 'p'));
  assert.strictEqual(cb.getState(), 'OPEN');

  await new Promise((r) => setTimeout(r, 40));
  assert.strictEqual(await cb.execute(ok, 'p'), 'fine');
  assert.strictEqual(cb.getState(), 'CLOSED');
});

test('a success resets the failure count', async () => {
  const cb = new CircuitBreaker(3, 10_000);
  await assert.rejects(() => cb.execute(fail, 'p'));
  await assert.rejects(() => cb.execute(fail, 'p'));
  await cb.execute(ok, 'p');
  assert.strictEqual(cb.failureCount, 0);
  await assert.rejects(() => cb.execute(fail, 'p'));
  assert.strictEqual(cb.getState(), 'CLOSED');
});
