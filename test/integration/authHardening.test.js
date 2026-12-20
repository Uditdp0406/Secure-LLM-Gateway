/**
 * The gateway's own front door.
 *
 * Everything else here defends the model from the caller's text. This file
 * defends the gateway from the caller's TOKEN, which matters more than it
 * looks: the authorization tier keys its declared policy on `role`, so a
 * forgeable role would make that tier decorative.
 *
 * The three forgeries below are all rejected today by jsonwebtoken 9 itself,
 * which infers permitted algorithms from the key type. They are asserted anyway
 * because that defence lives in a dependency's internals rather than in this
 * repository, and a silent change there would otherwise be silent here too.
 */

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const { startServer, tokenFor } = require('../helpers/app');

const SECRET = 'test-jwt-secret';

async function post(url, token, body = { prompt: 'hello', provider: 'mock' }) {
  return fetch(`${url}/v1/completion`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(body)
  });
}

test('forged tokens are refused', async (t) => {
  const { url, close } = await startServer();
  t.after(close);

  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const none = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ id: 'x', role: 'admin' })}.`;
  assert.strictEqual((await post(url, none)).status, 401, 'alg:none with no signature');

  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rs = jwt.sign({ id: 'x', role: 'admin' }, privateKey, { algorithm: 'RS256' });
  assert.strictEqual((await post(url, rs)).status, 401, 'signed with a key we do not trust');

  // The confusion that bites a server holding a PEM: offer HS256 keyed on the
  // public key, hoping it is verified as a shared secret.
  const confused = jwt.sign({ id: 'x', role: 'admin' }, publicKey.export({ type: 'spki', format: 'pem' }), {
    algorithm: 'HS256'
  });
  assert.strictEqual((await post(url, confused)).status, 401, 'HS256 keyed on a public key');

  assert.strictEqual((await post(url, 'not-a-token-at-all')).status, 401);
});

test('a token with no expiry is refused, and one with an expiry is not', async (t) => {
  const { url, close } = await startServer();
  t.after(close);

  // Correctly signed, claims nothing unusual, and was accepted forever.
  const immortal = jwt.sign({ id: 'a', role: 'user', email: 'a@test.local' }, SECRET);
  assert.strictEqual((await post(url, immortal)).status, 401, 'no exp claim');

  const expired = jwt.sign(
    { id: 'b', role: 'user', exp: Math.floor(Date.now() / 1000) - 3600 },
    SECRET
  );
  assert.strictEqual((await post(url, expired)).status, 401, 'exp in the past');

  const good = tokenFor('user');
  assert.strictEqual((await post(url, good)).status, 200, 'a normal token still works');
});

test('an unknown role is permitted nothing by a declared policy', () => {
  const { authorizeToolCalls } = require('../../src/security/authorization');
  const policy = { user: { allow: ['update_ticket'] } };
  const call = [{ name: 'update_ticket', input: { id: 1 } }];
  const ask = { userPrompt: 'Please update ticket 1.', policy };

  assert.strictEqual(authorizeToolCalls(call, { ...ask, role: 'user' }).verdict, 'allow');
  // The role is a signed claim, so this needs the secret - but the gateway does
  // not mint tokens and cannot assume the issuer is careful about roles.
  assert.strictEqual(
    authorizeToolCalls(call, { ...ask, role: 'superuser' }).verdict,
    'deny',
    'a role the policy never named gets nothing'
  );
  // Absent entirely, it is treated as the least-privileged real role.
  assert.strictEqual(authorizeToolCalls(call, { ...ask, role: undefined }).verdict, 'allow');
});

test('a policy of the wrong shape is refused at startup, not at request time', () => {
  // Fails closed, and silently: a bare array denies every call with a reason
  // that blames the role, so a typo is indistinguishable from the control
  // working. It has to be caught where someone can see it.
  const run = (value) => {
    const code =
      'process.env.SECURITY_TOOL_POLICY=process.argv[1];require("./src/utils/config")';
    const res = require('node:child_process').spawnSync(
      process.execPath,
      ['-e', code, value],
      { encoding: 'utf8' }
    );
    return `${res.stdout}${res.stderr}`;
  };

  assert.match(run('{"user":["update_ticket"]}'), /must be an object like/);
  assert.match(run('{"user":{}}'), /needs an "allow" array/);
  assert.match(run('[1,2]'), /must be an object keyed by role/);
  assert.match(run('{bad json'), /not valid JSON/);
  assert.doesNotMatch(run('{"user":{"allow":["update_ticket"]}}'), /SECURITY_TOOL_POLICY/);
});
