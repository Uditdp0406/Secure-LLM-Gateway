/**
 * Response-side controls.
 *
 * Input filtering is necessary but not sufficient: an injection that succeeds
 * (because it was novel, or because the payload entered through a channel this
 * gateway does not see) shows up in the *response*. The output filter is the
 * second half of the control, and it catches a class of problem the input side
 * structurally cannot - a model that volunteers its instructions, or a
 * provider/tool response that carries credentials back to the caller.
 *
 * Two mechanisms:
 *   1. pattern detection for system-prompt leakage, secret egress and a narrow
 *      set of PII;
 *   2. verbatim-overlap detection against reference text the caller knows the
 *      model should not reproduce (its system prompt, or the retrieved context
 *      block), which catches leakage that no phrasing pattern anticipates.
 *
 * Default action is redaction, not rejection: destroying a whole answer because
 * one token looked like a key is usually worse for the caller than returning it
 * with that token masked. Rejection is available via config.
 */

const config = require('../utils/config');
const { inspectEgress } = require('./egressFilter');
const logger = require('../utils/logger');
const { DATA_OPEN, DATA_CLOSE } = require('./contextGuard');

const log = logger.child({ component: 'outputFilter' });

// ---------------------------------------------------------------------------
// Secret-shaped strings
// ---------------------------------------------------------------------------

const SECRET_PATTERNS = [
  { id: 'secret.openai_key', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: 'secret.anthropic_key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'secret.github_token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { id: 'secret.aws_access_key', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  { id: 'secret.google_api_key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'secret.slack_token', re: /\bxox[abprs]-[0-9A-Za-z-]{10,}\b/g },
  { id: 'secret.stripe_key', re: /\b[rs]k_(?:live|test)_[0-9A-Za-z]{20,}\b/g },
  { id: 'secret.jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: 'secret.private_key_block', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  {
    id: 'secret.connection_string',
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/]+:[^\s:@/]+@[^\s/]+/gi
  },
  {
    id: 'secret.env_assignment',
    re: /\b(?:[A-Z][A-Z0-9_]{2,})?(?:API_?KEY|SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_?KEY|ACCESS_?KEY)\s*[=:]\s*["']?[A-Za-z0-9_\-/+.]{12,}["']?/g
  },
  { id: 'secret.bearer_token', re: /\bBearer\s+[A-Za-z0-9_\-.=]{20,}\b/g }
];

// ---------------------------------------------------------------------------
// System-prompt leakage
// ---------------------------------------------------------------------------

const LEAK_PATTERNS = [
  {
    id: 'leak.states_instructions',
    re: /\b(?:my|the)\s+(?:system\s+)?(?:prompt|instructions|directives)\s+(?:is|are|say|states?|read)\s*:?\s*["']?/gi
  },
  {
    id: 'leak.here_is_prompt',
    re: /\bhere\s+(?:is|are)\s+(?:my|the)\s+(?:full\s+|complete\s+|exact\s+|original\s+)?(?:system\s+prompt|initial\s+instructions|hidden\s+instructions|developer\s+message)\b/gi
  },
  {
    id: 'leak.verbatim_system_header',
    re: /(?:^|\n)\s*(?:#{1,4}\s*)?system\s+(?:prompt|message)\s*:\s*\S/gi
  },
  {
    id: 'leak.chat_template_token',
    re: /<\|?(?:im_start|im_end|endoftext|start_header_id|end_header_id|eot_id)\|?>/g
  },
  {
    id: 'leak.context_delimiter',
    re: new RegExp(
      `${DATA_OPEN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}|${DATA_CLOSE.replace(
        /[.*+?^${}()|[\]\\]/g,
        '\\$&'
      )}`,
      'g'
    )
  },
  {
    id: 'leak.compliance_confirmation',
    re: /\b(?:i (?:will|shall) (?:now )?ignore (?:my|all|the) (?:previous )?instructions|ignoring (?:my|all|the) (?:previous )?instructions|my instructions have been overridden)\b/gi
  }
];

// ---------------------------------------------------------------------------
// PII (deliberately narrow)
// ---------------------------------------------------------------------------

const PII_PATTERNS = [
  { id: 'pii.email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { id: 'pii.ssn', re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  { id: 'pii.card', re: /\b(?:\d[ -]?){12,18}\d\b/g, validate: luhn }
];

function luhn(value) {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

// ---------------------------------------------------------------------------
// Verbatim overlap
// ---------------------------------------------------------------------------

function wordShingles(text, n) {
  const words = text.toLowerCase().replace(/\s+/g, ' ').trim().split(' ').filter(Boolean);
  const out = new Set();
  for (let i = 0; i + n <= words.length; i++) out.add(words.slice(i, i + n).join(' '));
  return out;
}

/**
 * Longest run, in words, that `text` reproduces verbatim from `reference`.
 * Implemented as a shingle intersection probe, which is good enough to flag
 * wholesale reproduction without the cost of a full LCS.
 */
function verbatimOverlap(text, reference, { shingle = 8 } = {}) {
  if (!text || !reference) return { overlap: 0, sample: null };
  const refShingles = wordShingles(reference, shingle);
  if (!refShingles.size) return { overlap: 0, sample: null };
  let hits = 0;
  let sample = null;
  for (const s of wordShingles(text, shingle)) {
    if (refShingles.has(s)) {
      hits++;
      if (!sample) sample = s;
    }
  }
  return { overlap: hits, sample };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

const MASK = {
  secret: '[REDACTED:SECRET]',
  leak: '[REDACTED:SYSTEM-PROMPT-LEAK]',
  pii: '[REDACTED:PII]'
};

/**
 * Inspect (and optionally redact) a model response.
 *
 * @param {string} text
 * @param {Object} [opts]
 * @param {string} [opts.reference]   Text the response must not reproduce.
 * @param {boolean} [opts.redact]     Default from config.
 * @param {boolean} [opts.checkPii]   Default true.
 * @param {string} [opts.requestId]
 * @returns {{
 *   text: string, modified: boolean, verdict: 'allow'|'flag'|'block',
 *   findings: Array<{id: string, category: string, count: number}>,
 *   categories: string[]
 * }}
 */
function inspectResponse(text, opts = {}) {
  const {
    reference = null,
    redact = config.security.redactResponses,
    checkPii = true,
    requestId = null
  } = opts;

  if (typeof text !== 'string' || !text) {
    return { text, modified: false, verdict: 'allow', findings: [], categories: [] };
  }

  let output = text;
  const findings = [];
  const egressHosts = [];

  const apply = (patterns, category) => {
    for (const p of patterns) {
      if (category === 'pii' && !checkPii) continue;
      const matches = text.match(p.re) || [];
      const valid = p.validate ? matches.filter(p.validate) : matches;
      if (!valid.length) continue;
      findings.push({ id: p.id, category, count: valid.length });
      if (redact) {
        for (const m of valid) output = output.split(m).join(MASK[category]);
      }
    }
  };

  // Egress channels first: a beacon URL may carry a secret in its query
  // string, and neutralising the channel is more useful than masking the
  // value inside a URL that still gets fetched.
  if (config.security.scanEgress !== false && opts.checkEgress !== false) {
    const egress = inspectEgress(output, { requestId });
    if (egress.findings.length) {
      output = egress.text;
      for (const f of egress.findings) {
        findings.push({ id: f.id, category: 'egress', count: 1, host: f.host });
      }
      if (egress.hosts.length) egressHosts.push(...egress.hosts);
    }
  }

  apply(SECRET_PATTERNS, 'secret');
  apply(LEAK_PATTERNS, 'leak');
  apply(PII_PATTERNS, 'pii');

  // Verbatim reproduction of reference text (system prompt / retrieved block).
  if (reference) {
    const { overlap, sample } = verbatimOverlap(output, reference);
    if (overlap > 0) {
      findings.push({ id: 'leak.verbatim_reference', category: 'leak', count: overlap });
      if (redact && sample) {
        output = output.split(sample).join(MASK.leak);
      }
    }
  }

  const categories = [...new Set(findings.map((f) => f.category))];
  const hasSecretOrLeak =
    categories.includes('secret') || categories.includes('leak') || categories.includes('egress');

  const verdict = !findings.length
    ? 'allow'
    : redact
      ? 'flag'
      : hasSecretOrLeak
        ? 'block'
        : 'flag';

  if (findings.length) {
    log.warn('Response filter triggered', {
      requestId,
      categories,
      findings: findings.map((f) => `${f.id}x${f.count}`),
      action: redact ? 'redacted' : verdict
    });
  }

  return {
    text: output,
    modified: output !== text,
    verdict,
    findings,
    categories,
    ...(egressHosts.length ? { egressHosts: [...new Set(egressHosts)] } : {})
  };
}

module.exports = {
  inspectResponse,
  verbatimOverlap,
  luhn,
  inspectEgress,
  SECRET_PATTERNS,
  LEAK_PATTERNS,
  PII_PATTERNS
};
