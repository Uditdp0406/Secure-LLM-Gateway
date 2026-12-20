/**
 * Redis-based distributed rate limiting
 * Role-aware + production scalable
 */

const redis = require('../../utils/redisClient');
const { RateLimitError } = require('../../utils/errors');
const config = require('../../utils/config');
const logger = require('../../utils/logger');

async function rateLimit(req, res, next) {
  try {
    const role = req.user?.role || 'user';
    const roleConfig = config.roleLimits[role] || config.roleLimits.user;

    const maxRequests =
      roleConfig.maxRequestsPerMinute ||
      config.rateLimit.maxRequests;

    const windowMs = config.rateLimit.windowMs;

    // Keyed on identity alone, NOT on role - this comment used to say "per
    // user + role", which would have handed one identity a fresh bucket for
    // every role string it presented. The behaviour was always right; the
    // comment described a bypass that was never there.
    const identifier =
      req.user?.id
        ? `user:${req.user.id}`
        : req.gateway
        ? `gateway`
        : `ip:${req.ip}`;

    const redisKey = `rate_limit:${identifier}:${Math.floor(Date.now() / windowMs)}`;

    const current = await redis.incr(redisKey);

    if (current === 1) {
      // Set expiry for new key
      await redis.pexpire(redisKey, windowMs);
    }

    if (current > maxRequests) {
      logger.warn('Rate limit exceeded (Redis)', {
        identifier,
        role,
        maxRequests
      });

      return next(
        new RateLimitError(
          'Rate limit exceeded. Please try again later.'
        )
      );
    }

    next();
  } catch (error) {
    const failClosed = process.env.RATE_LIMIT_FAIL_MODE === 'closed';
    logger.error('Rate limiter failure', {
      error: error.message,
      failMode: failClosed ? 'closed' : 'open'
    });

    // Availability vs enforcement, and which one is correct depends on the
    // deployment rather than on us. Default stays open so behaviour does not
    // change silently; set RATE_LIMIT_FAIL_MODE=closed to reject instead.
    if (failClosed) {
      return next(
        new RateLimitError('Rate limiting is unavailable; request rejected (fail-closed).')
      );
    }
    next();
  }
}

module.exports = rateLimit;
