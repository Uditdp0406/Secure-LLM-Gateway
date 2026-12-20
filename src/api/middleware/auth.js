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
    const decoded = jwt.verify(token, config.jwtSecret, {
      // Pinned deliberately. jsonwebtoken 9 infers the permitted algorithms
      // from the key type, so `alg: none` and RS256-signed-with-an-attacker-key
      // are both rejected without this - all three forgeries were tried and all
      // three failed. It is here because that defence lives in the library's
      // internals rather than in this file, and one line is cheaper than
      // depending on it staying that way.
      algorithms: ['HS256']
    });

    // An `exp` is honoured when present - an expired token is rejected - but
    // nothing required one, so a token minted without it was accepted forever.
    // With a shared secret that is never rotated, which this project does not
    // pretend to solve, one leaked token is permanent access. This gateway does
    // not issue tokens, so it cannot fix the mint; it can refuse the shape.
    if (config.jwtRequireExpiry && typeof decoded.exp !== 'number') {
      logger.warn('Rejected a token with no expiry', {
        ip: req.ip,
        path: req.path,
        subject: decoded.id
      });
      return next(new AuthenticationError('Invalid token'));
    }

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
