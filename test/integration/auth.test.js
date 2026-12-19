const test = require('node:test');
const assert = require('node:assert');
const { startServer, request, tokenFor, GATEWAY_KEY } = require('../helpers/app');

let srv;
test.before(async () => {
  srv = await startServer();
});
test.after(async () => {
  await srv.close();
});

const body = { prompt: 'Write a haiku about rain.', provider: 'mock' };

test('rejects a request with no authorization header', async () => {
  const res = await request(srv.url, '/v1/completion', { method: 'POST', body });
  assert.strictEqual(res.status, 401);
});

test('rejects an invalid token', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST', token: 'not-a-real-token', body
  });
  assert.strictEqual(res.status, 401);
});

test('rejects an empty bearer token', async () => {
  // Regression: the gateway key was compared with ===, so when
  // GATEWAY_API_KEY was unset an empty token matched the empty string and
  // authenticated as the gateway.
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST', token: '', body
  });
  assert.strictEqual(res.status, 401);
});

test('rejects a token signed with the wrong secret', async () => {
  const jwt = require('jsonwebtoken');
  const forged = jwt.sign({ id: 'u1', role: 'admin' }, 'wrong-secret');
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST', token: forged, body
  });
  assert.strictEqual(res.status, 401);
});

test('accepts the gateway API key', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST', token: GATEWAY_KEY, body
  });
  assert.strictEqual(res.status, 200);
});

test('accepts a valid JWT and applies its role', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST', token: tokenFor('user'), body
  });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.metadata.role, 'user');
});

test('health check needs no authentication', async () => {
  const res = await request(srv.url, '/health');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.status, 'healthy');
});

test('admin-only endpoints reject non-admin roles', async () => {
  const res = await request(srv.url, '/v1/metrics', { token: tokenFor('user') });
  assert.strictEqual(res.status, 403);
});

test('admin role reaches admin-only endpoints', async () => {
  const res = await request(srv.url, '/v1/metrics', { token: tokenFor('admin') });
  assert.strictEqual(res.status, 200);
  assert.ok(typeof res.body.totalRequests === 'number');
});

test('enforces role token limits', async () => {
  const res = await request(srv.url, '/v1/completion', {
    method: 'POST',
    token: tokenFor('user'),
    body: { ...body, options: { maxTokens: 4000 } }
  });
  assert.strictEqual(res.status, 400);
  assert.match(res.body.error.message, /role limit/);
});
