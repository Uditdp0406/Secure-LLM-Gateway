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
const probeTracker = require('../../security/probeTracker');
const { refine } = require('../../security/llmJudge');
const conversationStore = require('../../security/conversationStore');
const { ValidationError, RateLimitError } = require('../../utils/errors');
const config = require('../../utils/config');
const logger = require('../../utils/logger');

const log = logger.child({ component: 'guardrails' });

/**
 * Build a client-facing rejection.
 *
 * The response is deliberately opaque. An earlier version returned the score,
 * the matched classes and the ids of the rules that fired, on the reasoning
 * that withholding the matched text was enough to stop the response being an
 * oracle. That reasoning was wrong, and backwards: the score and rule ids are
 * a *better* oracle than the text. They let an attacker mutate a payload,
 * watch the score fall, and hill-climb to just below the block threshold while
 * knowing exactly which rule to evade - turning a blind search into a guided
 * one. Detection detail belongs in the logs, correlated by requestId, where
 * the operator can see it and the attacker cannot.
 */
function rejection(result, field, requestId) {
  const details = { field };
  if (config.security.verboseRejections) {
    details.score = result.score;
    details.classes = result.classes;
    details.detectedBy = result.matches.map((m) => m.id);
  } else if (requestId) {
    // Enough for a user to quote in a support request, and nothing more.
    details.requestId = requestId;
  }
  return new ValidationError('Prompt rejected due to potential injection attempt', details);
}

/**
 * Guard user-supplied prompt text.
 */
async function guardrails(req, res, next) {
  try {
    if (!config.security.enabled) return next();

    const { prompt, messages } = req.body || {};
    const identity = probeTracker.identityOf(req);

    // When the application sends conversation history, the single prompt is not
    // the whole attack surface: a payload can assemble across turns, and
    // replayed assistant turns may themselves be poisoned.
    // Turns to analyse. The caller's own `messages` win when supplied, since
    // they are authoritative for that request. Otherwise the gateway's own
    // window is used, which is what makes multi-turn defence work for an
    // application that keeps history itself and sends only a bare prompt -
    // and what makes a payload split across separate HTTP requests visible at
    // all, since each request genuinely contains nothing on its own.
    const conversationId = conversationStore.conversationIdOf(req);
    let turns = Array.isArray(messages) && messages.length ? messages : null;
    let turnSource = turns ? 'request' : null;

    if (!turns && conversationId && typeof prompt === 'string' && prompt.trim()) {
      const history = await conversationStore.recentTurns(identity, conversationId);
      if (history.length) {
        turns = [...history, { role: 'user', content: prompt }];
        turnSource = 'gateway';
      }
    }

    if (turns && turns.length) {
      const convo = analyzeConversation(turns, { requestId: req.requestId });
      if (convo.verdict === 'block') {
        await probeTracker.recordBlock(probeTracker.identityOf(req), {
          requestId: req.requestId,
          via: 'conversation'
        });
        return next(
          new ValidationError(
            'Request blocked by conversation-level guardrails.',
            config.security.verboseRejections
              ? {
                  reasons: convo.reasons,
                  flaggedTurns: convo.flaggedTurns,
                  crossTurn: convo.crossTurn ? convo.crossTurn.verdict : null
                }
              : req.requestId
                ? { requestId: req.requestId }
                : {}
          )
        );
      }
      req.conversationSecurity = {
        verdict: convo.verdict,
        flaggedTurns: convo.flaggedTurns,
        crossTurn: convo.crossTurn,
        turnSource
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

    // An identity that has already been blocked repeatedly is searching for a
    // bypass. Stop answering it at all, so the search cannot continue cheaply.
    const lockout = await probeTracker.checkLockout(identity);
    if (lockout.locked) {
      log.warn('Rejected request from locked-out identity', {
        requestId: req.requestId,
        identity,
        retryAfterMs: lockout.retryAfterMs
      });
      res.set('Retry-After', String(Math.ceil(lockout.retryAfterMs / 1000)));
      return next(
        new RateLimitError('Too many rejected requests. Try again later.')
      );
    }

    let result = analyzeInput(prompt, { decode: config.security.decodeEncodedPayloads });

    // Tier 3. A no-op unless SECURITY_LLM_JUDGE_ENABLED=true, and it may only
    // escalate flag -> block, never downgrade a deterministic block. This call
    // was missing: the judge had config, tests and documentation but nothing
    // ever invoked it, so enabling it silently did nothing.
    if (config.security.llmJudge.enabled && result.verdict === 'flag') {
      result = await refine(result, { requestId: req.requestId });
    }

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
      await probeTracker.recordBlock(identity, { requestId: req.requestId });
      return next(rejection(result, 'prompt', req.requestId));
    }

    if (result.verdict === 'flag') {
      log.warn('Suspicious prompt allowed with flag', {
        requestId: req.requestId,
        userId: req.user?.id || null,
        score: result.score,
        rules: result.matches.map((m) => m.id)
      });

      if (config.security.blockOnFlag) {
        return next(rejection(result, 'prompt', req.requestId));
      }
    }

    // Recorded after analysis so this turn is not counted twice, and only
    // once it has cleared: a rejected request never became part of the
    // conversation as the model saw it. The normalized form is stored rather
    // than the raw body - it is what the detector reads, and it is smaller.
    if (conversationId && typeof prompt === 'string' && prompt.trim()) {
      await conversationStore.appendTurn(identity, conversationId, result.normalized || prompt);
    }

    next();
  } catch (error) {
    // Express 4 does not await middleware, so a rejected promise here would
    // never reach the error handler. Fail closed: a guardrail that errored
    // has not cleared the request.
    log.error('Guardrail failed', { requestId: req.requestId, error: error.message });
    return next(new ValidationError('Request could not be validated.'));
  }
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
    return next(rejection(result, 'content', req.requestId));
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
