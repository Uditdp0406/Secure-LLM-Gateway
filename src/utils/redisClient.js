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

/**
 * Keys the fallback will hold before it starts evicting. Reached only by a
 * caller varying the conversation id, since everything else is keyed by
 * identity.
 */
const MAX_KEYS = Number(process.env.FALLBACK_MAX_KEYS || 10000);
const SWEEP_MS = Number(process.env.FALLBACK_SWEEP_MS || 60000);

class InMemoryRedis {
  constructor({ maxKeys = MAX_KEYS, sweepMs = SWEEP_MS } = {}) {
    this.store = new Map(); // key -> { value, expiresAt|null }
    this.isFallback = true;
    this.maxKeys = maxKeys;
    this.evictions = 0;

    // Expiry here was lazy only: #live() drops an expired key when it is READ,
    // and nothing else ever looked. A key written and never read again was
    // therefore held forever - and conversation keys are exactly that, because
    // the id comes from the caller and a new one produces a new key. Writing
    // 20,000 of them left 20,000 entries and 22.9 MB resident long after every
    // TTL had passed, which is unbounded growth driven by request content.
    if (sweepMs > 0) {
      this.sweepTimer = setInterval(() => this.sweep(), sweepMs);
      // Never hold the process open for this. A gateway that will not exit is
      // its own kind of outage, and the test suite would hang.
      if (typeof this.sweepTimer.unref === 'function') this.sweepTimer.unref();
    }
  }

  /** Drop everything already expired. Returns how many went. */
  sweep() {
    const now = Date.now();
    let dropped = 0;
    for (const [key, entry] of this.store) {
      if (entry.expiresAt !== null && entry.expiresAt <= now) {
        this.store.delete(key);
        dropped++;
      }
    }
    return dropped;
  }

  /**
   * A sweep between bursts is not enough on its own, since a burst can exhaust
   * memory before the next one runs. Over the cap, expired keys go first.
   *
   * What remains has to come from somewhere, and WHICH key goes is a security
   * decision rather than a housekeeping one. Evicting in plain insertion order
   * lets one noisy key class flush the others, and a soak measured exactly
   * that: a caller varying `conversationId` pinned the store at the cap and
   * evicted roughly 50,000 live keys in 130 seconds. The keys in the store are
   * not interchangeable -
   *
   *   convo:*       many, disposable; losing one costs cross-turn detection
   *                 on one conversation
   *   probe:*       few, and a dropped strike record shortens a lockout that
   *                 is supposed to last 24 hours
   *   rate_limit:*  few, and a dropped counter resets someone's limit
   *
   * At the default 60 rpm a single identity writes about 86,400 conversation
   * keys a day against a 10,000 cap, so under global eviction it could flush
   * its OWN strike record within a few hours - defeating the lockout by being
   * patient rather than clever.
   *
   * So the class doing the flooding pays for itself: evict the oldest key of
   * whichever prefix is most populous. A conversation flood makes `convo:` the
   * biggest class and takes it from there, leaving probe and rate-limit state
   * alone. This does not make the fallback safe for a real deployment - Redis
   * is still the answer - it stops one caller choosing what gets dropped.
   */
  #classOf(key) {
    const colon = key.indexOf(':');
    return colon === -1 ? key : key.slice(0, colon);
  }

  #enforceCap() {
    if (this.store.size <= this.maxKeys) return;
    this.sweep();
    if (this.store.size <= this.maxKeys) return;

    const counts = new Map();
    for (const key of this.store.keys()) {
      const cls = this.#classOf(key);
      counts.set(cls, (counts.get(cls) || 0) + 1);
    }

    while (this.store.size > this.maxKeys) {
      let biggest = null;
      let most = -1;
      for (const [cls, n] of counts) {
        if (n > most) { most = n; biggest = cls; }
      }
      if (biggest === null || most <= 0) break;

      // Oldest first within that class; a Map iterates in insertion order.
      let removed = false;
      for (const key of this.store.keys()) {
        if (this.#classOf(key) !== biggest) continue;
        this.store.delete(key);
        this.evictions++;
        counts.set(biggest, most - 1);
        removed = true;
        break;
      }
      if (!removed) counts.delete(biggest);
    }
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
    this.#enforceCap();
    return 'OK';
  }

  async incr(key) {
    const entry = this.#live(key);
    const next = (entry ? parseInt(entry.value, 10) || 0 : 0) + 1;
    this.store.set(key, {
      value: String(next),
      expiresAt: entry ? entry.expiresAt : null
    });
    this.#enforceCap();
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
