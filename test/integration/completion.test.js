const test = require('node:test');
const assert = require('node:assert');
const { startServer, request, tokenFor, resetState } = require('../helpers/app');

let srv;
test.before(async () => {
  srv = await startServer();
});
test.after(async () => {
  await srv.close();
});
test.beforeEach(async () => {
  await resetState();
});

test('returns a normalized response envelope', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST',
    token: tokenFor('user'),
    body: { prompt: 'Say hello.', provider: 'mock', options: { noCache: true } }
  });

  assert.strictEqual(res.status, 200);
  assert.ok(res.body.requestId);
  assert.strictEqual(res.body.provider, 'mock');
  assert.ok(res.body.data.text);
  assert.strictEqual(typeof res.body.usage.inputTokens, 'number');
  assert.strictEqual(typeof res.body.usage.estimatedCost, 'number');
  assert.strictEqual(res.body.metadata.circuitState, 'CLOSED');
});

test('serves a second identical request from cache', async () => {
  const body = { prompt: 'Cache me please.', provider: 'mock' };
  const token = tokenFor('user');

  const first = await request(srv.url, '/v1/completion', { method: 'POST', token, body });
  const second = await request(srv.url, '/v1/completion', { method: 'POST', token, body });

  assert.strictEqual(first.body.metadata.cache, 'MISS');
  assert.strictEqual(second.body.metadata.cache, 'HIT');
  assert.strictEqual(first.body.data.text, second.body.data.text);
});

test('noCache bypasses the cache', async () => {
  const body = { prompt: 'Do not cache me.', provider: 'mock', options: { noCache: true } };
  const token = tokenFor('user');
  await request(srv.url, '/v1/completion', { method: 'POST', token, body });
  const second = await request(srv.url, '/v1/completion', { method: 'POST', token, body });
  assert.strictEqual(second.body.metadata.cache, 'MISS');
});

test('rejects an unknown provider', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST',
    token: tokenFor('user'),
    body: { prompt: 'hi', provider: 'does-not-exist' }
  });
  assert.strictEqual(res.status, 400);
  assert.match(res.body.error.message, /not configured/);
});

test('lists available providers', async () => {
  const res = await request(srv.url, '/v1/providers', { token: tokenFor('user') });
  assert.strictEqual(res.status, 200);
  assert.ok(res.body.providers.some((p) => p.name === 'mock'));
});

test('provider failure propagates as a gateway error, not a crash', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST',
    token: tokenFor('user'),
    body: { prompt: 'please FAIL_PROVIDER now', provider: 'mock', options: { noCache: true } }
  });
  assert.ok(res.status >= 500 || res.status === 502, `unexpected status ${res.status}`);
  assert.ok(res.body.error);
});

test('unknown routes return a 404 envelope', async () => {
  const res = await request(srv.url, '/v1/nope', { token: tokenFor('user') });
  assert.strictEqual(res.status, 404);
  assert.strictEqual(res.body.error.type, 'NotFoundError');
});

test('errors do not leak stack traces to the client', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST',
    token: tokenFor('user'),
    body: { prompt: 'FAIL_PROVIDER', provider: 'mock', options: { noCache: true } }
  });
  assert.ok(!JSON.stringify(res.body).includes('at Object.'), 'stack trace leaked');
});
