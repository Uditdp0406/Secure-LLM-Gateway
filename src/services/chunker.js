const config = require('../utils/config');

/**
 * Split text into overlapping word chunks.
 *
 * The stride is `chunkSize - overlap`. If overlap is configured greater than
 * or equal to chunkSize the stride is <= 0 and the original loop never
 * advanced: a single ingestion request hung the event loop and pushed chunks
 * until the process ran out of memory. RAG_CHUNK_OVERLAP is operator-supplied,
 * so that is a denial of service reachable through configuration.
 *
 * The stride is now clamped to at least one word, which guarantees
 * termination for any configuration.
 */
function chunkText(text) {
  if (typeof text !== 'string' || !text.trim()) return [];

  const words = text.split(/\s+/).filter(Boolean);
  if (!words.length) return [];

  const chunkSize = Math.max(1, Number(config.rag.chunkSize) || 1);
  const overlap = Math.max(0, Number(config.rag.chunkOverlap) || 0);
  const stride = Math.max(1, chunkSize - overlap);

  const chunks = [];
  for (let start = 0; start < words.length; start += stride) {
    chunks.push(words.slice(start, start + chunkSize).join(' '));
    if (start + chunkSize >= words.length) break;
  }

  return chunks;
}

module.exports = { chunkText };
