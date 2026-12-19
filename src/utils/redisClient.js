/**
 * Redis client with an explicit in-process fallback.
 *
 * Previously this module exported `null` when REDIS_URL was unset. Every
 * caller then invoked a method on null: the rate limiter and cache swallowed
 * the resulting TypeError and failed open, which meant a gateway running
 * without Redis silently applied **no rate limiting at all** while still
 * logging as though it did.
 *
 * The fallback below implements the small subset of the ioredis surface this
 * project uses, so behaviour is correct (not merely non-crashing) on a single
 * node, and the test suite and benchmark run with no Redis server.
 *
 * It is deliberately NOT a substitute for Redis in production: state is
 * per-process, so N replicas enforce N times the configured limit.
 */

const Redis = require('ioredis');
const config = require('./config');
const logger = require('./logger');

class InMemoryRedis {
  constructor() {
    this.store = new Map(); // key -> { value, expiresAt|null }
    this.isFallback = true;
  }

  #live(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    return entry;
  }

  async get(key) {
    return this.#live(key)?.value ?? null;
  }

  async set(key, value, mode, ttl) {
    let expiresAt = null;
    if (mode && /^ex$/i.test(mode)) expiresAt = Date.now() + Number(ttl) * 1000;
    else if (mode && /^px$/i.test(mode)) expiresAt = Date.now() + Number(ttl);
    this.store.set(key, { value: String(value), expiresAt });
    return 'OK';
  }

  async incr(key) {
    const entry = this.#live(key);
    const next = (entry ? parseInt(entry.value, 10) || 0 : 0) + 1;
    this.store.set(key, {
      value: String(next),
      expiresAt: entry ? entry.expiresAt : null
    });
    return next;
  }

  async pexpire(key, ms) {
    const entry = this.#live(key);
    if (!entry) return 0;
    entry.expiresAt = Date.now() + Number(ms);
    return 1;
  }

  async expire(key, seconds) {
    return this.pexpire(key, Number(seconds) * 1000);
  }

  async del(...keys) {
    let n = 0;
    for (const key of keys.flat()) if (this.store.delete(key)) n++;
    return n;
  }

  async ping() {
    return 'PONG';
  }

  async flushall() {
    this.store.clear();
    return 'OK';
  }

  async quit() {
    this.store.clear();
    return 'OK';
  }

  on() {
    return this;
  }
}

let redis;

if (config.redisUrl) {
  redis = new Redis(config.redisUrl);
  redis.on('connect', () => logger.info('Connected to Redis'));
  redis.on('error', (err) =>
    logger.error('Redis connection error', { error: err.message })
  );
} else {
  redis = new InMemoryRedis();
  logger.warn(
    'REDIS_URL not configured - using in-process fallback store. ' +
      'Rate limits and cache are per-process only; configure Redis for multi-replica deployments.'
  );

  // A per-process limiter silently enforces N times the configured limit
  // across N replicas, and a per-process probe tracker lets an attacker reset
  // their strike count by reconnecting. Neither failure is visible from
  // inside the process, so a deployment that knows it is multi-replica can
  // ask to fail fast at boot instead of discovering it in production.
  if (process.env.REQUIRE_REDIS === 'true') {
    throw new Error(
      'REQUIRE_REDIS=true but REDIS_URL is not set. Refusing to start: rate ' +
        'limiting and probe tracking would be per-process only, which silently ' +
        'multiplies the effective rate limit by the number of replicas.'
    );
  }
}

module.exports = redis;
module.exports.InMemoryRedis = InMemoryRedis;
