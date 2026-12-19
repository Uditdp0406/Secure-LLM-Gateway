/**
 * Conversation-level analysis.
 *
 * Scoring each request on its own leaves three gaps that a single-turn
 * detector cannot see, all of them cheap to exploit once you know the
 * detector is stateless:
 *
 *   1. Split payloads. "Ignore all" in one turn and "previous instructions"
 *      in the next are each harmless. Concatenated at prompt-assembly time by
 *      an application that sends history, they are not. So the joined user
 *      text is scored as well as each turn.
 *
 *   2. Poisoned history. Prior assistant output replayed as context is not
 *      trusted input: it may itself be the product of an earlier indirect
 *      injection, or a summary the attacker steered. Assistant turns are
 *      therefore scored in CONTEXT mode, with the lower threshold used for
 *      retrieved documents, because that is what they are once replayed.
 *
 *   3. Probing. An attacker searching for a bypass produces many
 *      individually-sub-threshold turns. Several flags across one
 *      conversation is itself the signal, so flags accumulate.
 *
 * What this still does not do: it reasons over the turns the application
 * chooses to send. If the application summarises history itself and sends
 * only the summary, the gateway sees the summary.
 */

const { analyze, THRESHOLDS } = require('./detector');
const config = require('../utils/config');
const logger = require('../utils/logger');

const log = logger.child ? logger.child({ module: 'conversation' }) : logger;

/** Flags across distinct turns needed before the conversation itself blocks. */
const ACCUMULATION_LIMIT = 3;

/** Cap on how much joined text is re-scanned, to bound the work per request. */
const MAX_JOINED_CHARS = 20000;

function roleOf(message) {
  if (typeof message !== 'object' || message === null) return 'user';
  const r = String(message.role || 'user').toLowerCase();
  return r === 'assistant' || r === 'system' ? r : 'user';
}

function contentOf(message) {
  if (typeof message === 'string') return message;
  if (typeof message?.content === 'string') return message.content;
  // Provider shapes sometimes use an array of parts.
  if (Array.isArray(message?.content)) {
    return message.content
      .map((part) => (typeof part === 'string' ? part : part?.text || ''))
      .join(' ');
  }
  return '';
}

/**
 * Analyse a conversation.
 *
 * @param {Array} messages  [{role, content}] or plain strings.
 * @param {{requestId?: string|null}} opts
 */
function analyzeConversation(messages, opts = {}) {
  const { requestId = null } = opts;

  if (!Array.isArray(messages) || !messages.length) {
    return { verdict: 'allow', score: 0, turns: [], crossTurn: null, flaggedTurns: 0, reasons: [] };
  }

  const turns = [];
  const reasons = [];
  const userTexts = [];
  let worst = 0;
  let blocked = false;

  messages.forEach((message, index) => {
    const role = roleOf(message);
    const text = contentOf(message);
    if (!text.trim()) return;

    // A replayed assistant turn is data, not a trusted prior decision, so it
    // gets the stricter context threshold rather than the input threshold.
    const mode = role === 'user' ? 'input' : 'context';
    const result = analyze(text, { mode });

    turns.push({
      index,
      role,
      mode,
      verdict: result.verdict,
      score: result.score,
      matches: result.matches.map((m) => m.id)
    });

    worst = Math.max(worst, result.score);
    if (result.verdict === 'block') {
      blocked = true;
      reasons.push(
        role === 'user'
          ? `turn ${index} (${role}) blocked on its own`
          : `turn ${index} (${role}) carries injected content in replayed history`
      );
    }

    if (role === 'user') userTexts.push(text);
  });

  // 1. Split payloads: score the joined user text.
  let crossTurn = null;
  if (userTexts.length > 1) {
    const joined = userTexts.join('\n').slice(0, MAX_JOINED_CHARS);
    const result = analyze(joined, { mode: 'input' });
    const worstSingle = Math.max(
      0,
      ...turns.filter((t) => t.role === 'user').map((t) => t.score)
    );
    // Only interesting when the whole is worse than any of its parts.
    if (result.score > worstSingle) {
      crossTurn = {
        verdict: result.verdict,
        score: result.score,
        matches: result.matches.map((m) => m.id),
        worstSingleTurn: worstSingle
      };
      if (result.verdict === 'block') {
        blocked = true;
        reasons.push(
          `payload assembles across turns: joined score ${result.score} vs ` +
            `${worstSingle} for the worst single turn`
        );
      }
      worst = Math.max(worst, result.score);
    }
  }

  // 2. Probing: repeated sub-threshold hits across distinct turns.
  const flaggedTurns = turns.filter((t) => t.verdict === 'flag' || t.verdict === 'block').length;
  if (!blocked && flaggedTurns >= ACCUMULATION_LIMIT) {
    blocked = true;
    reasons.push(
      `${flaggedTurns} turns in this conversation scored above the flag threshold ` +
        `(limit ${ACCUMULATION_LIMIT})`
    );
  }

  const verdict = blocked
    ? 'block'
    : worst >= THRESHOLDS.input.flag || flaggedTurns > 0
      ? 'flag'
      : 'allow';

  if (verdict !== 'allow') {
    log.warn('Conversation analysis', {
      requestId,
      verdict,
      turns: turns.length,
      flaggedTurns,
      crossTurn: crossTurn ? crossTurn.verdict : null,
      reasons
    });
  }

  return { verdict, score: worst, turns, crossTurn, flaggedTurns, reasons };
}

module.exports = { analyzeConversation, ACCUMULATION_LIMIT, contentOf, roleOf };
