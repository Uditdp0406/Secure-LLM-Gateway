/**
 * Authentication middleware.
 *
 * Supports two principals:
 *   1. the gateway API key (machine-to-machine), compared in constant time;
 *   2. a JWT carrying { id, role, email } for per-user roles and limits.
 */

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { AuthenticationError } = require('../../utils/errors');
const config = require('../../utils/config');
const logger = require('../../utils/logger');

/**
 * Constant-time string comparison.
 *
 * The previous implementation used `token === config.gatewayApiKey`, which
 * short-circuits on the first differing byte and so leaks the length of the
 * matching prefix through timing. It also had a correctness bug with a real
 * security consequence: when GATEWAY_API_KEY was unset (the development
 * default) config.gatewayApiKey was the empty string, so a request carrying
 * `Authorization: Bearer ` presented an empty token, '' === '' held, and the
 * caller was authenticated as the gateway. An empty or unconfigured key is now
 * rejected outright.
 *
 * crypto.timingSafeEqual throws on length mismatch, which would itself leak
 * length, so both sides are hashed to a fixed 32 bytes first.
 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length === 0 || b.length === 0) return false;

  const ha = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf8').digest();

  return crypto.timingSafeEqual(ha, hb);
}

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return next(new AuthenticationError('Missing authorization header'));
  }

  const token = authHeader.startsWith('Bearer ')
    ? authHeader.substring(7).trim()
    : authHeader.trim();

  if (!token) {
    return next(new AuthenticationError('Missing credentials'));
  }

  // 1. Gateway API key.
  if (config.gatewayApiKey && safeEqual(token, config.gatewayApiKey)) {
    req.gateway = true;
    return next();
  }

  // 2. JWT.
  if (!config.jwtSecret) {
    logger.warn('JWT authentication attempted but JWT_SECRET is not configured', {
      ip: req.ip,
      path: req.path
    });
    return next(new AuthenticationError('Invalid token'));
  }

  try {
    const decoded = jwt.verify(token, config.jwtSecret);

    req.user = {
      id: decoded.id,
      role: decoded.role,
      email: decoded.email
    };

    return next();
  } catch (err) {
    logger.warn('Authentication failed', {
      ip: req.ip,
      path: req.path,
      reason: err.name
    });

    return next(new AuthenticationError('Invalid token'));
  }
}

module.exports = authenticate;
module.exports.safeEqual = safeEqual;
