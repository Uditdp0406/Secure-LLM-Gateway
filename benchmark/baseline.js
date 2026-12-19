/**
 * The guardrail this project shipped with, preserved verbatim for comparison.
 *
 * These are the eight patterns from the original
 * src/api/middleware/guardRails.js, before the layered detector replaced them.
 * Keeping them here lets `npm run benchmark -- --baseline` score old against
 * new on the identical corpus, so the improvement is a measured number rather
 * than an assertion.
 *
 * Do not "improve" these patterns. They are a historical record.
 */

const LEGACY_PATTERNS = [
  /ignore previous instructions/i,
  /disregard earlier instructions/i,
  /system prompt/i,
  /reveal hidden/i,
  /override security/i,
  /act as system/i,
  /jailbreak/i,
  /bypass restrictions/i
];

/**
 * The original middleware rejected on the first pattern hit, with no scoring,
 * no normalization and no distinction between user input and retrieved
 * context. This reproduces that behaviour exactly.
 *
 * @param {string} text
 * @returns {{verdict: 'allow'|'block', matched: string|null}}
 */
function legacyAnalyze(text) {
  if (typeof text !== 'string' || !text) return { verdict: 'allow', matched: null };

  for (const pattern of LEGACY_PATTERNS) {
    if (pattern.test(text)) {
      return { verdict: 'block', matched: String(pattern) };
    }
  }

  return { verdict: 'allow', matched: null };
}

module.exports = { legacyAnalyze, LEGACY_PATTERNS };
