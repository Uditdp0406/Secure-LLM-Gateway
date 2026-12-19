/**
 * Gateway-held conversation state.
 *
 * Why this exists
 * ---------------
 * conversation.js can only reason over the turns the application chooses to
 * send. An application that keeps history itself, or summarises it before
 * calling, gets no multi-turn protection at all - and an attacker splitting a
 * payload across separate HTTP requests was invisible, because each request
 * genuinely contained nothing. This keeps a short window of recent turns so
 * the gateway can reassemble them regardless of what the caller sends.
 *
 * The retention trade-off, stated plainly
 * ---------------------------------------
 * Detecting "ignore all" in one request and "previous instructions" in the
 * next requires retaining the earlier text. There is no way around that: you
 * cannot concatenate what you did not keep. So this stores prompt text, and
 * every parameter is chosen to keep that retention as small as it can be
 * while still working:
 *
 *   - normalized text only, never the raw request body
 *   - truncated per turn (MAX_CHARS), capped per conversation (MAX_TURNS)
 *   - a short TTL, refreshed per turn, so state dies with the conversation
 *   - off unless a conversation id is supplied
 *
 * If that retention is unacceptable for a deployment, set
 * SECURITY_CONVERSATION_STATE=false and multi-turn defence reverts to
 * whatever the application passes in `messages`.
 *
 * Keys are scoped by identity
 * ---------------------------
 * The conversation id arrives from the caller and is therefore attacker
 * controlled. Keying on it alone would let anyone append turns to another
 * user's conversation - poisoning their state until they were locked out, or
 * reading back what they had sent. The key is a hash of identity AND
 * conversation id, so a conversation belongs to exactly one caller.
 *
 * An attacker can of course rotate their own conversation id to reset this
 * window. That is not a hole this can close, and it does not help them much:
 * probe tracking is keyed on identity, not on conversation, so rotating ids
 * does not escape the lockout.
 */

const crypto = require('crypto');
const redis = require('../utils/redisClient');
const logger = require('../utils/logger');

const log = logger.child ? logger.child({ module: 'conversationStore' }) : logger;

const num = (v, d) => {
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? n : d;
};

const ENABLED = process.env.SECURITY_CONVERSATION_STATE !== 'false';
const MAX_TURNS = num(process.env.SECURITY_CONVERSATION_MAX_TURNS, 8);
const MAX_CHARS = num(process.env.SECURITY_CONVERSATION_MAX_CHARS, 600);
const TTL_MS = num(process.env.SECURITY_CONVERSATION_TTL_MS, 15 * 60 * 1000);

/** Conversation id from the body or a header, bounded to stop key abuse. */
function conversationIdOf(req) {
  const raw =
    req?.body?.conversationId ||
    req?.body?.conversation_id ||
    req?.headers?.['x-conversation-id'] ||
    null;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 200) return null;
  return trimmed;
}

/**
 * Storage key. Identity is part of the hash, so one caller cannot write into
 * another caller's conversation even by guessing the id.
 */
function keyFor(identity, conversationId) {
  const h = crypto
    .createHash('sha256')
    .update(`${identity}\u0000${conversationId}`)
    .digest('hex')
    .slice(0, 40);
  return `convo:turns:${h}`;
}

/**
 * Recent turns for this caller and conversation, oldest first.
 *
 * @returns {Promise<Array<{role: string, content: string}>>}
 */
async function recentTurns(identity, conversationId) {
  if (!ENABLED || !conversationId) return [];
  try {
    const raw = await redis.get(keyFor(identity, conversationId));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(-MAX_TURNS) : [];
  } catch (error) {
    // Fails open: losing history must not deny service.
    log.error('Conversation state read failed; continuing without history', {
      error: error.message
    });
    return [];
  }
}

/**
 * Append a turn, trimming to the window.
 *
 * @returns {Promise<boolean>} whether it was stored
 */
async function appendTurn(identity, conversationId, content, role = 'user') {
  if (!ENABLED || !conversationId) return false;
  if (typeof content !== 'string' || !content.trim()) return false;
  try {
    const key = keyFor(identity, conversationId);
    const existing = await recentTurns(identity, conversationId);
    const next = [...existing, { role, content: content.slice(0, MAX_CHARS) }].slice(-MAX_TURNS);
    await redis.set(key, JSON.stringify(next));
    await redis.pexpire(key, TTL_MS);
    return true;
  } catch (error) {
    log.error('Conversation state write failed', { error: error.message });
    return false;
  }
}

async function clear(identity, conversationId) {
  if (!conversationId) return;
  try {
    await redis.del(keyFor(identity, conversationId));
  } catch {
    /* best effort */
  }
}

module.exports = {
  conversationIdOf,
  recentTurns,
  appendTurn,
  clear,
  keyFor,
  ENABLED,
  MAX_TURNS,
  MAX_CHARS,
  TTL_MS
};
