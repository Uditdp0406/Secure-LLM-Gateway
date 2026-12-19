process.env.USER_MAX_RPM = '3';
process.env.RATE_LIMIT_WINDOW_MS = '60000';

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

const body = { prompt: 'Summarise this text.', provider: 'mock', options: { noCache: true } };

test('allows requests up to the role limit then returns 429', async () => {
  const token = tokenFor('user', { id: 'rate-user-1' });

  for (let i = 1; i <= 3; i++) {
    const res = await request(srv.url, '/v1/completion', { method: 'POST', token, body });
    assert.strictEqual(res.status, 200, `request ${i} should be allowed`);
  }

  const blocked = await request(srv.url, '/v1/completion', { method: 'POST', token, body });
  assert.strictEqual(blocked.status, 429);
  assert.match(blocked.body.error.message, /Rate limit exceeded/);
});

test('limits are tracked per user, not globally', async () => {
  const a = tokenFor('user', { id: 'rate-user-a' });
  const b = tokenFor('user', { id: 'rate-user-b' });

  for (let i = 0; i < 3; i++) {
    await request(srv.url, '/v1/completion', { method: 'POST', token: a, body });
  }
  assert.strictEqual(
    (await request(srv.url, '/v1/completion', { method: 'POST', token: a, body })).status,
    429
  );
  assert.strictEqual(
    (await request(srv.url, '/v1/completion', { method: 'POST', token: b, body })).status,
    200
  );
});

test('admins get a higher limit than users', async () => {
  const admin = tokenFor('admin', { id: 'rate-admin' });
  for (let i = 0; i < 5; i++) {
    const res = await request(srv.url, '/v1/completion', { method: 'POST', token: admin, body });
    assert.strictEqual(res.status, 200, `admin request ${i + 1} should be allowed`);
  }
});
