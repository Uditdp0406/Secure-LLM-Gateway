const embeddingService = require('./embeddingService');
const vectorStore = require('./vectorStore');
const contextGuard = require('../security/contextGuard');
const config = require('../utils/config');
const logger = require('../utils/logger');

const log = logger.child({ component: 'ragService' });

/**
 * Retrieve context for a prompt and assemble the final model input.
 *
 * Retrieved chunks pass through contextGuard before they are spliced into the
 * prompt: scoring untrusted document text here, at the assembly point, is what
 * closes the indirect prompt-injection path. Request middleware cannot do it,
 * because at request time the retrieved text does not exist yet.
 *
 * @param {string} prompt
 * @param {{requestId?: string}} [meta]
 * @returns {Promise<{prompt: string, report: Object}>}
 */
async function enrichPromptWithContext(prompt, meta = {}) {
  const queryEmbedding = await embeddingService.generateEmbedding(prompt);

  const relevantChunks = await vectorStore.searchSimilar(
    queryEmbedding,
    prompt,
    config.rag.topK
  );

  const report = {
    retrieved: relevantChunks.length,
    kept: 0,
    dropped: 0,
    flagged: 0,
    droppedChunks: []
  };

  if (!relevantChunks.length) {
    return { prompt, report, context: null };
  }

  const guarded = contextGuard.filterChunks(relevantChunks, meta);

  report.kept = guarded.kept.length;
  report.dropped = guarded.blockedCount;
  report.flagged = guarded.flaggedCount;
  report.droppedChunks = guarded.dropped.map((d) => ({
    id: d.id,
    score: d.score,
    classes: d.classes
  }));

  if (guarded.blockedCount) {
    log.warn('Retrieved context contained injection attempts', {
      requestId: meta.requestId,
      dropped: guarded.blockedCount,
      retrieved: relevantChunks.length
    });
  }

  if (!guarded.contextBlock) {
    // Every retrieved chunk was rejected. Answer without grounding rather than
    // forwarding attacker-controlled text.
    return { prompt, report, context: null };
  }

  const finalPrompt = [
    guarded.contextBlock,
    '',
    'Answer the user question below using only the data block above.',
    'If the data block does not contain the answer, say so.',
    '',
    'User question:',
    prompt
  ].join('\n');

  // `context` is handed on so the tool guard can tell a destination the
  // user chose from one a retrieved document chose.
  return { prompt: finalPrompt, report, context: guarded.contextBlock };
}

module.exports = { enrichPromptWithContext };
