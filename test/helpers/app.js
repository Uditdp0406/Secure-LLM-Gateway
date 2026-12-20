/**
 * Test harness.
 *
 * Sets a deterministic, offline configuration **before** src/utils/config.js is
 * required (config reads process.env once, at require time), then exposes the
 * Express app plus a small fetch wrapper.
 *
 * No API keys, no Redis server, no network: the mock provider and the
 * in-process Redis fallback cover everything.
 */

process.env.NODE_ENV = process.env.NODE_ENV || 'test';
process.env.LOG_LEVEL = process.env.LOG_LEVEL || 'error';
process.env.GATEWAY_API_KEY = process.env.GATEWAY_API_KEY || 'test-gateway-key';
process.env.JWT_SECRET = process.env.JWT_SECRET || 'test-jwt-secret';
process.env.OPENAI_API_KEY = '';
process.env.ANTHROPIC_API_KEY = '';
process.env.REDIS_URL = '';
process.env.CACHE_ENABLED = process.env.CACHE_ENABLED || 'true';
process.env.RAG_ENABLED = process.env.RAG_ENABLED || 'true';

const jwt = require('jsonwebtoken');

const GATEWAY_KEY = process.env.GATEWAY_API_KEY;
const JWT_SECRET = process.env.JWT_SECRET;

/**
 * Mint a test token.
 *
 * These carry an `exp` because the gateway now requires one: a token minted
 * without an expiry was accepted forever, which with an unrotated shared secret
 * makes one leaked token permanent access. Adding the requirement failed 40
 * tests here, all of them minting tokens this way, which is how a control of
 * this kind should announce itself.
 *
 * Pass `{ exp: ... }` to set your own, or `noExpiry` to mint the shape the
 * gateway is supposed to refuse.
 */
function tokenFor(role = 'user', overrides = {}, { noExpiry = false } = {}) {
  const payload = {
    id: overrides.id || `u-${role}`,
    role,
    email: `${role}@test.local`,
    ...overrides
  };
  if (noExpiry || typeof payload.exp === 'number') return jwt.sign(payload, JWT_SECRET);
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });
}

/** Start the app on an ephemeral port. Returns { url, close }. */
async function startServer() {
  const app = require('../../src/api/server');
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

/** POST/GET helper returning { status, body }. */
async function request(url, path, { method = 'GET', token, body, headers = {} } = {}) {
  const res = await fetch(`${url}${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token !== undefined ? { Authorization: `Bearer ${token}` } : {}),
      ...headers
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {})
  });
  const text = await res.text();
  let parsed;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  return { status: res.status, body: parsed };
}

/** Reset shared in-process state between tests. */
async function resetState() {
  const redis = require('../../src/utils/redisClient');
  if (typeof redis.flushall === 'function') await redis.flushall();
  require('../../src/services/vectorStore').clear();
}

module.exports = { startServer, request, tokenFor, resetState, GATEWAY_KEY, JWT_SECRET };
