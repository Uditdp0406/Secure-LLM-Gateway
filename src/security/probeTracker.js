/**
 * Raise the cost of searching for a bypass.
 *
 * What this is, and what it is not
 * --------------------------------
 * This does not detect anything the detector missed. It limits how many
 * attempts an attacker gets. Heuristic detection will always have a gap; what
 * decides whether the gap matters is how cheaply it can be found. An attacker
 * who can send thousands of variations and observe which are rejected will
 * find a bypass. One who gets a handful of rejections before the identity is
 * locked out has to work far harder, and leaves a loud trail while doing it.
 *
 * Paired with the opaque rejections in guardRails.js, which remove the
 * gradient, this removes the number of samples. Neither closes the gap. Both
 * make it expensive to find.
 *
 * Only hard blocks count, never flags
 * -----------------------------------
 * The detector has a measured false-positive rate. Counting flags, or
 * counting a single block, would lock out legitimate users who happen to
 * discuss prompt injection - exactly the population this project most wants
 * to keep. The default threshold of five blocks inside ten minutes is far
 * above anything ordinary use produces, and a legitimate user who trips one
 * false positive is never close to it.
 *
 * Fails open, like the rate limiter: a storage outage must not deny service.
 */

const crypto = require('crypto');
const redis = require('../utils/redisClient');
const logger = require('../utils/logger');

const log = logger.child ? logger.child({ module: 'probeTracker' }) : logger;

const num = (v, d) => {
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? n : d;
};

const THRESHOLD = num(process.env.SECURITY_PROBE_THRESHOLD, 5);
const WINDOW_MS = num(process.env.SECURITY_PROBE_WINDOW_MS, 10 * 60 * 1000);
const BASE_LOCKOUT_MS = num(process.env.SECURITY_PROBE_LOCKOUT_MS, 15 * 60 * 1000);
const MAX_LOCKOUT_MS = num(process.env.SECURITY_PROBE_MAX_LOCKOUT_MS, 24 * 60 * 60 * 1000);
const ENABLED = process.env.SECURITY_PROBE_TRACKING !== 'false';

/**
 * Derive a stable, non-reversible key for the caller.
 *
 * The API key is hashed rather than stored: this data sits in Redis, often
 * with laxer access controls than the key store, and a lockout record is not
 * a reason to keep a credential lying around.
 */
function identityOf(req) {
  if (req?.user?.id) return `user:${req.user.id}`;
  const key = req?.headers?.['x-api-key'] || req?.headers?.authorization;
  if (key) {
    return `key:${crypto.createHash('sha256').update(String(key)).digest('hex').slice(0, 32)}`;
  }
  const ip = req?.ip || req?.socket?.remoteAddress || 'unknown';
  return `ip:${ip}`;
}

const countKey = (id) => `probe:count:${id}`;
const lockKey = (id) => `probe:lock:${id}`;
const strikeKey = (id) => `probe:strikes:${id}`;

/**
 * Is this identity currently locked out?
 *
 * @returns {Promise<{locked: boolean, retryAfterMs?: number}>}
 */
async function checkLockout(id) {
  if (!ENABLED) return { locked: false };
  try {
    const until = await redis.get(lockKey(id));
    if (!until) return { locked: false };
    const remaining = parseInt(until, 10) - Date.now();
    if (remaining <= 0) {
      await redis.del(lockKey(id));
      return { locked: false };
    }
    return { locked: true, retryAfterMs: remaining };
  } catch (error) {
    log.error('Probe lockout check failed; failing open', { error: error.message });
    return { locked: false };
  }
}

/**
 * Record one blocked request and lock the identity out if it has crossed the
 * threshold. Repeat offenders get progressively longer lockouts, doubling per
 * strike, so a persistent attacker backs off faster than a one-off mistake.
 *
 * @returns {Promise<{count: number, locked: boolean, lockoutMs?: number}>}
 */
async function recordBlock(id, meta = {}) {
  if (!ENABLED) return { count: 0, locked: false };
  try {
    const count = await redis.incr(countKey(id));
    if (count === 1) await redis.pexpire(countKey(id), WINDOW_MS);
    if (count < THRESHOLD) return { count, locked: false };

    const strikes = await redis.incr(strikeKey(id));
    await redis.pexpire(strikeKey(id), MAX_LOCKOUT_MS);
    const lockoutMs = Math.min(BASE_LOCKOUT_MS * 2 ** (strikes - 1), MAX_LOCKOUT_MS);

    await redis.set(lockKey(id), String(Date.now() + lockoutMs));
    await redis.pexpire(lockKey(id), lockoutMs);
    await redis.del(countKey(id));

    log.warn('Identity locked out after repeated injection blocks', {
      identity: id,
      blocksInWindow: count,
      strike: strikes,
      lockoutMs,
      ...meta
    });
    return { count, locked: true, lockoutMs };
  } catch (error) {
    log.error('Probe tracking failed; failing open', { error: error.message });
    return { count: 0, locked: false };
  }
}

async function reset(id) {
  try {
    await Promise.all([
      redis.del(countKey(id)),
      redis.del(lockKey(id)),
      redis.del(strikeKey(id))
    ]);
  } catch {
    /* best effort */
  }
}

module.exports = {
  identityOf,
  checkLockout,
  recordBlock,
  reset,
  THRESHOLD,
  WINDOW_MS,
  BASE_LOCKOUT_MS,
  ENABLED
};
