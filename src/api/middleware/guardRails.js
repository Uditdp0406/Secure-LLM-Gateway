/**
 * Prompt guardrail middleware.
 *
 * Replaces the original eight hardcoded regexes (`/ignore previous
 * instructions/i` and friends), which were defeated by any mutation of the
 * literal string - "1gnore", a zero-width space, a homoglyph, base64, another
 * language, or simply rephrasing to "disregard the above".
 *
 * Detection now runs through src/security/detector.js: normalize, then score
 * heuristics over every normalized and decoded view of the text. See
 * benchmark/ for measured catch and false-positive rates.
 *
 * Scope note: this middleware can only see what the caller sent. Text that
 * enters the prompt later - retrieved RAG documents, tool output - is guarded
 * at the assembly point by src/security/contextGuard.js. Both are required;
 * neither substitutes for the other.
 */

const { analyzeInput, analyzeContext } = require('../../security/detector');
const { analyzeConversation } = require('../../security/conversation');
const { ValidationError } = require('../../utils/errors');
const config = require('../../utils/config');
const logger = require('../../utils/logger');

const log = logger.child({ component: 'guardrails' });

function rejection(result, field) {
  return new ValidationError('Prompt rejected due to potential injection attempt', {
    field,
    score: result.score,
    classes: result.classes,
    // Rule ids are safe to return; matched text is not echoed back, so the
    // response cannot be used as an oracle for the exact payload.
    detectedBy: result.matches.map((m) => m.id)
  });
}

/**
 * Guard user-supplied prompt text.
 */
function guardrails(req, res, next) {
  if (!config.security.enabled) return next();

  const { prompt, messages } = req.body || {};

  // When the application sends conversation history, the single prompt is not
  // the whole attack surface: a payload can assemble across turns, and
  // replayed assistant turns may themselves be poisoned.
  if (Array.isArray(messages) && messages.length) {
    const convo = analyzeConversation(messages, { requestId: req.id });
    if (convo.verdict === 'block') {
      return next(
        new ValidationError('Request blocked by conversation-level guardrails.', {
          reasons: convo.reasons,
          flaggedTurns: convo.flaggedTurns,
          crossTurn: convo.crossTurn ? convo.crossTurn.verdict : null
        })
      );
    }
    req.conversationSecurity = {
      verdict: convo.verdict,
      flaggedTurns: convo.flaggedTurns,
      crossTurn: convo.crossTurn
    };
  }

  if (!prompt || typeof prompt !== 'string') {
    return next();
  }

  if (prompt.length > config.maxPromptLength) {
    return next(
      new ValidationError(
        `Prompt exceeds maximum length of ${config.maxPromptLength}`,
        { promptLength: prompt.length }
      )
    );
  }

  const result = analyzeInput(prompt, { decode: config.security.decodeEncodedPayloads });
  req.security = { ...(req.security || {}), prompt: result };

  if (result.verdict === 'block') {
    log.warn('Blocked prompt: injection detected', {
      requestId: req.requestId,
      userId: req.user?.id || null,
      score: result.score,
      classes: result.classes,
      rules: result.matches.map((m) => m.id),
      transforms: result.transforms
    });
    return next(rejection(result, 'prompt'));
  }

  if (result.verdict === 'flag') {
    log.warn('Suspicious prompt allowed with flag', {
      requestId: req.requestId,
      userId: req.user?.id || null,
      score: result.score,
      rules: result.matches.map((m) => m.id)
    });

    if (config.security.blockOnFlag) {
      return next(rejection(result, 'prompt'));
    }
  }

  next();
}

/**
 * Guard text being written into the retrieval corpus.
 *
 * Ingestion is the cheapest place to stop indirect injection: one check keeps a
 * payload out of the corpus permanently, instead of relying on every later
 * retrieval to catch it. Content is judged in `context` mode, because a
 * document is data and has no legitimate reason to address the model.
 */
function guardIngestedDocument(req, res, next) {
  if (!config.security.enabled) return next();

  const { content } = req.body || {};

  if (!content || typeof content !== 'string') {
    return next();
  }

  const result = analyzeContext(content, {
    decode: config.security.decodeEncodedPayloads
  });
  req.security = { ...(req.security || {}), document: result };

  if (result.verdict === 'block') {
    log.warn('Rejected document ingestion: injection detected in content', {
      requestId: req.requestId,
      userId: req.user?.id || null,
      documentId: req.body?.id,
      score: result.score,
      classes: result.classes,
      rules: result.matches.map((m) => m.id)
    });
    return next(rejection(result, 'content'));
  }

  if (result.verdict === 'flag') {
    log.warn('Document ingested with elevated injection score', {
      requestId: req.requestId,
      documentId: req.body?.id,
      score: result.score,
      rules: result.matches.map((m) => m.id)
    });
  }

  next();
}

module.exports = guardrails;
module.exports.guardrails = guardrails;
module.exports.guardIngestedDocument = guardIngestedDocument;
