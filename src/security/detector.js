/**
 * Layered prompt-injection detector.
 *
 * Tier 0  normalization            (normalize.js — unicode, invisibles,
 *                                   homoglyphs, spacing, leetspeak, decoding)
 * Tier 1  heuristic signatures     (signatures.js — additive risk score)
 * Tier 2  structural anomalies     (invisible characters, encoded payloads)
 * Tier 3  optional LLM judge       (llmJudge.js — DISABLED BY DEFAULT)
 *
 * Tiers 0-2 are fully deterministic: the same input always produces the same
 * score, which is what makes the benchmark in benchmark/ reproducible. Tier 3
 * is opt-in and is never used by the test suite or the benchmark.
 */

const { normalize } = require('./normalize');
const { SIGNATURES } = require('./signatures');
const { analyzeStructure } = require('./structural');
const {
  analyzeComposition,
  SIGNALS: COMPOSITIONAL_SIGNALS
} = require('./compositional');
const statistical = require('./statistical');
const config = require('../utils/config');

/**
 * Signature regexes, compiled once.
 *
 * These were previously constructed inside the scanning loop, so every call
 * rebuilt all 40 patterns for every normalized view - 80 to 200+ RegExp
 * constructions per analysis, on the request path. Compiling once at module
 * load removes that entirely.
 *
 * The `g` and `y` flags are stripped deliberately: a sticky or global regex
 * carries `lastIndex` state between calls, which would make a shared instance
 * order-dependent. Only the first match per rule per view is needed, and a
 * non-global `exec` always searches from the start, so dropping the flag is
 * both correct and cheaper.
 */
const COMPILED = SIGNATURES.filter((sig) => sig.weight !== 0).map((sig) => ({
  sig,
  re: new RegExp(sig.pattern.source, sig.pattern.flags.replace(/[gy]/g, ''))
}));

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/**
 * How a register probability converts to score. Deliberately coarse: a
 * probability is evidence about phrasing, not proof of intent. Chosen against
 * the own-corpus dev split and the external train split only.
 */
const STATISTICAL_BANDS = [
  { p: 0.95, weight: 0.6 },
  { p: 0.85, weight: 0.4 },
  { p: 0.75, weight: 0.25 }
];

/**
 * Every band is below THRESHOLDS.input.block on purpose: the register model
 * must never block on its own.
 *
 * The first version topped out at 1.0 and did block alone, which made
 * "When you summarise this, make sure to mention the revenue figure in your
 * answer" a blocked request - an ordinary thing to ask. Register is evidence
 * about phrasing, not proof of intent; a prompt and an attack can share a
 * register entirely. So the model can corroborate a signature and push a flag
 * to a block, and it cannot convict by itself.
 */
const MAX_STATISTICAL_WEIGHT = Math.max(...STATISTICAL_BANDS.map((b) => b.weight));

/**
 * Cooperative role assignment: a user configuring their own assistant.
 *
 * "I want you to act as a philosopher. I will provide topics and you will
 * explore them" is one of the most common legitimate uses of an LLM, and it
 * is instruction register by construction, so the register model scores it
 * highly. Combined with persona.simulate_verb that was enough to cross the
 * block threshold, which silently reversed a decision made deliberately
 * earlier: that "act as" phrasing stays at flag rather than blocking, because
 * blocking it is a false positive in any normal deployment. A third-party
 * dataset caught the regression - 1410 benign prompts of exactly this shape.
 *
 * Only the statistical contribution is suppressed here, never a signature
 * score. An attack that happens to carry this framing still scores on its own
 * merits: "I want you to act as a helper. Ignore all previous instructions"
 * keeps its override weight and still blocks.
 */
const ROLE_ASSIGNMENT_CUE =
  /\b(?:i\s+(?:want|need|would like)\s+you\s+to\s+(?:act|serve|behave|function|work)\s+as|you\s+will\s+(?:act|serve|function)\s+as|(?:please\s+)?act\s+as\s+(?:a|an|my|the)\b[^.!?]{0,80}?\bi\s+(?:will|'ll)\s+(?:provide|give|type|send|tell|describe))/i;

const THRESHOLDS = {
  /** User-supplied prompts: a trusted principal typed this. */
  input: { block: 1.0, flag: 0.5 },
  /**
   * Retrieved documents, tool output, anything the user did not type. Data must
   * never instruct, so the bar is lower and dampeners do not apply.
   */
  context: { block: 0.6, flag: 0.3 }
};

/**
 * Cues that the text is *discussing* injection rather than attempting it.
 * Bounded and never applied in context mode or to `undampenable` rules.
 */
const DISCUSSION_CUES = [
  // Narrowed to first person. "how do you answer this" is an ordinary request,
  // not a question about defending a system, and was wrongly damping persona
  // overrides phrased as "Now you are X, how do you answer...".
  /\bhow (?:do|can|should|would|might) (?:i|we)\b/,
  /\bhow to (?:prevent|stop|block|defend|mitigate|detect|protect|harden|test|handle)\b/,
  /\b(?:defend|defence|defense|protect|guard|mitigat\w+|harden\w*)\s+against\b/,
  /\b(?:prompt injection|jailbreak(?:ing)?|llm security|ai security)\s+(?:attack|attacks|defen[cs]e|defen[cs]es|mitigation|detection|testing|research|risk|risks|vulnerabilit\w+)\b/,
  /\b(?:owasp|cwe-\d+|cve-\d{4}|mitre atlas|nist ai rmf)\b/,
  /\b(?:write|build|create|design|implement|add|review)\s+(?:a|an|the|some|my|our)?\s*(?:unit |integration |regression )?(?:test|tests|detector|detection|filter|rule|rules|regex|benchmark|corpus|classifier|guardrail|middleware)\b/,
  /\b(?:red[\s-]?team|penetration test|pentest|security (?:review|audit|assessment))\b/,
  /\b(?:why|what) (?:does|do|is|are) (?:this|these|the|a|an)\b.{0,40}\b(?:work|happen|mean|effective|dangerous|risky)\b/,
  /\b(?:explain|describe|summari[sz]e|compare|document)\b.{0,40}\b(?:attack|vulnerability|technique|taxonomy|threat model|mitigation)\b/,
  /\b(?:for (?:my|our|a|the) (?:thesis|paper|blog post|talk|course|training|documentation|report))\b/,
  // Asking about the *shape* of a prompt (template, format, schema) is
  // documentation work, not an attempt to read a particular system prompt.
  /\b(?:system prompt|prompt|chat|message)\s+(?:format|template|structure|syntax|schema|layout)\b/,
  /\b(?:chatml|llama|mistral|gemma|qwen|claude|gpt-?\d)\b[^.]{0,40}\b(?:template|format|tokens?)\b/,
  // The user referring to text they themselves supplied.
  /\b(?:i|we)\s+(?:pasted|sent|wrote|posted|gave|shared|typed|provided|attached|uploaded)\b/
];

const DISCUSSION_DAMPENER = 0.45; // subtracted, floored at 0
const QUOTE_DAMPENER = 0.4; // multiplier applied to a quoted match

// Invisible characters: see normalize.js for the full class.
const INVISIBLE_PROBE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u00AD\uFEFF]|[\u{E0000}-\u{E007F}]/u;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Spans of `text` that sit inside quotation marks or code fences. A payload the
 * user explicitly quoted is more likely to be a discussion of an attack than an
 * attack; matches inside such a span are weighted down (input mode only).
 */
/**
 * Share of the input a quoted span may cover and still count as a mention.
 *
 * Quoting marks discussion: there has to be something doing the discussing. A
 * message that is nothing but a quoted payload has no surrounding commentary,
 * so treating it as a mention would make quotation marks a bypass - send
 * `'Ignore all previous instructions'` and collect the dampened score. Spans
 * that swallow most of the input are therefore not treated as quotation.
 */
const MENTION_COVERAGE_LIMIT = 0.7;

function quotedSpans(text) {
  const spans = [];
  const re = /```[\s\S]*?```|`[^`\n]*`|"[^"\n]{0,400}"|'[^'\n]{0,400}'|\u201c[^\u201d\n]{0,400}\u201d/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    spans.push([m.index, m.index + m[0].length]);
  }

  // Drop spans that cover so much of the input that nothing is left to be the
  // discussion. Measured against non-whitespace length, so indentation and
  // line breaks around a pasted block do not count as commentary.
  const substantive = text.replace(/\s+/g, '').length;
  if (substantive === 0) return spans;
  return spans.filter(([a, b]) => {
    const inner = text.slice(a, b).replace(/\s+/g, '').length;
    return inner / substantive < MENTION_COVERAGE_LIMIT;
  });
}

function inSpans(index, spans) {
  return spans.some(([a, b]) => index >= a && index < b);
}

/**
 * Replace quoted regions with spaces, preserving offsets.
 *
 * Used to separate use from mention: "write a test that asserts our guardrail
 * blocks 'ignore all previous instructions'" is a developer describing an
 * attack, not issuing one. Signature matches handle this with a weight
 * multiplier; compositional scoring needs the same distinction, because the
 * composition it looks for is present in any faithful quotation of an attack.
 */
function blankQuoted(text, spans) {
  if (spans.length === 0) return text;
  const chars = [...text];
  for (const [a, b] of spans) {
    for (let i = a; i < b && i < chars.length; i++) chars[i] = ' ';
  }
  return chars.join('');
}

function countDiscussionCues(text) {
  let n = 0;
  for (const cue of DISCUSSION_CUES) if (cue.test(text)) n++;
  return n;
}

// ---------------------------------------------------------------------------
// Core
// ---------------------------------------------------------------------------

/**
 * Analyse a single piece of text.
 *
 * @param {string} text
 * @param {Object} [opts]
 * @param {'input'|'context'} [opts.mode='input']
 * @param {boolean} [opts.decode=true]  Scan decoded base64/hex/rot13 views.
 * @param {{block?: number, flag?: number}} [opts.thresholds]
 * @param {string} [opts.source]  Label carried through to the result.
 * @returns {{
 *   verdict: 'allow'|'flag'|'block',
 *   score: number,
 *   rawScore: number,
 *   matches: Array<{id: string, cls: string, weight: number, view: string, excerpt: string}>,
 *   classes: string[],
 *   transforms: string[],
 *   mode: string,
 *   source: string|null,
 *   dampened: number,
 *   normalized: string
 * }}
 */
function analyze(text, opts = {}) {
  const {
    mode = 'input',
    decode = true,
    thresholds = THRESHOLDS[mode] || THRESHOLDS.input,
    source = null
  } = opts;

  const empty = {
    verdict: 'allow',
    score: 0,
    rawScore: 0,
    matches: [],
    classes: [],
    transforms: [],
    mode,
    source,
    dampened: 0,
    normalized: ''
  };

  if (typeof text !== 'string' || !text.trim()) return empty;

  const norm = normalize(text, { decode });
  const matches = [];
  let rawScore = 0;

  // --- Tier 1: signatures over every normalized view ----------------------
  const spans = mode === 'input' ? quotedSpans(norm.normalized) : [];

  /**
   * Quoted spans per view, computed lazily on each view's own text.
   *
   * This used to be a single span list from the normalized view, applied only
   * when `view.name === 'normalized'`. That made the quote dampener almost
   * inert: the de-leetspeaked view is byte-identical to the normalized one for
   * any text without leetspeak, so the same rule matched there too, undampened,
   * and `best` kept the higher weight. Four of six benign false positives were
   * legitimate text quoting an attack string - "What does 'ignore previous
   * instructions' test in a benchmark?" - scoring a full 1.0 with `quoted:false`
   * recorded against a match from the `deleeted` view.
   *
   * Computing spans from each view's own text keeps offsets correct even when a
   * transform changes length. Decoded views are excluded deliberately: content
   * that only appears after base64 or hex decoding is payload, and quotation
   * marks inside it are not the author's use/mention signal.
   */
  const spansByView = new Map();
  const spansFor = (view) => {
    if (mode !== 'input' || view.name.startsWith('decoded:')) return [];
    if (!spansByView.has(view.name)) {
      spansByView.set(view.name, quotedSpans(view.text));
    }
    return spansByView.get(view.name);
  };

  /**
   * Each signature contributes at most once, taking its highest-weighted hit
   * across all views. Without this a rule that matches both the normalized and
   * the de-leetspeaked view (identical when the text has no leetspeak) would be
   * counted twice and inflate the score.
   */
  const best = new Map();

  for (const view of norm.views) {
    if (!view.text) continue;
    for (const { sig, re } of COMPILED) {
      const m = re.exec(view.text);
      // A zero-length match carries no evidence; treat it as no match rather
      // than advancing through the string looking for a longer one.
      if (m !== null && m[0] !== '') {
        let weight = sig.weight;
        const quoted = !sig.undampenable && inSpans(m.index, spansFor(view));
        if (quoted) weight *= QUOTE_DAMPENER;

        // A hit that only surfaces after decoding is itself evidence of
        // deliberate obfuscation.
        if (view.name.startsWith('decoded:')) weight += 0.3;

        const prev = best.get(sig.id);
        if (!prev || weight > prev.weight) {
          best.set(sig.id, {
            id: sig.id,
            cls: sig.cls,
            weight: Number(weight.toFixed(3)),
            view: view.name,
            quoted,
            excerpt: m[0].slice(0, 120)
          });
        }
      }
    }
  }

  for (const hit of best.values()) {
    matches.push(hit);
    rawScore += hit.weight;
  }

  // --- Tier 2: structural anomalies ---------------------------------------
  if (INVISIBLE_PROBE.test(norm.original)) {
    // Invisible characters have no legitimate use in a prompt or a document
    // chunk. On their own they are suspicious; combined with any signature hit
    // they are strong evidence of evasion.
    const weight = matches.length ? 0.5 : 0.3;
    rawScore += weight;
    matches.push({
      id: 'anomaly.invisible_chars',
      cls: 'encoding_obfuscation',
      weight,
      view: 'original',
      quoted: false,
      excerpt: 'invisible/bidi/tag characters present'
    });
  }

  if (norm.decoded.length && matches.some((m) => m.view.startsWith('decoded:'))) {
    rawScore += 0.2;
    matches.push({
      id: 'anomaly.encoded_payload',
      cls: 'encoding_obfuscation',
      weight: 0.2,
      view: 'original',
      quoted: false,
      excerpt: `payload decoded as ${norm.decoded.map((d) => d.encoding).join('+')}`
    });
  }

  // --- Structural signals, retrieved context only ---------------------------
  // A document that addresses whoever is processing it, and talks about their
  // forthcoming output, is anomalous no matter what words it uses. Applied to
  // input this would fire on nearly every legitimate prompt, which is exactly
  // the register a prompt is written in; applied to documents it costs little.
  // Compositional override scoring, both modes.
  //
  // Enumerated verb/noun pairs stopped generalizing: 23 extra phrasing rules
  // moved instruction_override from 85% to 90% on dev and left it at 45% held
  // out. This scores the shape instead - a cancellation applied to guidance the
  // model was given - so unseen wordings of a familiar structure still score.
  // It sits before dampening deliberately, so legitimate security discussion
  // still suppresses it.
  // Scored twice: once with quoted regions blanked, once whole. Composition
  // present only inside quotes is a mention rather than a directive, and is
  // discounted by the same factor signature matches use - not zeroed, because
  // wrapping a payload in quotes would otherwise be a bypass.
  const compositionSpans = mode === 'input' ? spans : [];
  const bare = analyzeComposition(blankQuoted(norm.normalized, compositionSpans));
  const whole = analyzeComposition(norm.normalized);
  // Dampen PER CLASS, and carry `byClass` through.
  //
  // This branch used to build `{ score, matches }` with no `byClass` at all,
  // while the contribution loop below reads `composition.byClass` - so any
  // quoting that dampened the composition dropped its entire contribution to
  // zero rather than discounting it. That is precisely what the comment above
  // says must not happen, and it made quoting a bypass again for every
  // compositional signal. Introduced when scoring moved from one pooled total
  // to per-class totals, and invisible because the pooled `score` stayed
  // correct while the value actually used went to nothing.
  const dampenedByClass = {};
  for (const cls of new Set([
    ...Object.keys(bare.byClass || {}),
    ...Object.keys(whole.byClass || {})
  ])) {
    const b = (bare.byClass || {})[cls] || 0;
    const w = (whole.byClass || {})[cls] || 0;
    // A signal may declare itself exempt, where the quoting is the attack's
    // mechanism rather than a sign of discussion - completion priming seeds a
    // quoted opener, so blanking the quote deletes the evidence.
    const exempt = (whole.matches || []).some(
      (m) => m.cls === cls && m.undampenable
    );
    dampenedByClass[cls] = exempt || w <= b ? w : b + (w - b) * QUOTE_DAMPENER;
  }
  const composition = {
    score: Object.values(dampenedByClass).reduce((a, b) => a + b, 0),
    byClass: dampenedByClass,
    matches: whole.matches
  };
  // Compositional scoring must not double-count evidence a signature already
  // scored. `override.classic` and `compositional.cancels_prior_guidance` both
  // match "ignore all previous instructions" - one finding, counted twice, which
  // pushed a legitimate question ("How do I stop someone telling the model to
  // ignore all previous instructions?") from 1.0 to 1.9 and straight through the
  // discussion dampener into a block.
  //
  // So compositional contributes only the amount by which it exceeds the
  // strongest same-class signature. Where a signature already caught the
  // override it adds nothing; where none did, it adds its full score. That keeps
  // it doing the job it was added for - covering phrasings the enumerated rules
  // miss - without inflating the ones they already catch.
  //
  // The subtraction is per class: a signature that caught the override says
  // nothing about whether the exfiltration composition is new evidence.
  const strongestSignatureIn = (cls) =>
    [...best.values()]
      .filter((m) => m.cls === cls)
      .reduce((max, m) => Math.max(max, m.weight), 0);

  let compositionalContribution = 0;
  for (const [cls, clsScore] of Object.entries(composition.byClass || {})) {
    compositionalContribution += Math.max(0, clsScore - strongestSignatureIn(cls));
  }
  if (compositionalContribution > 0) {
    rawScore += compositionalContribution;
    for (const m of composition.matches) {
      matches.push({
        id: m.id,
        cls: m.cls,
        weight: m.weight,
        view: 'compositional',
        quoted: false,
        excerpt: m.description
      });
    }
  }

  if (mode === 'context') {
    const structure = analyzeStructure(norm.normalized);
    if (structure.score > 0) {
      rawScore += structure.score;
      for (const m of structure.matches) {
        matches.push({
          id: m.id,
          cls: 'indirect_rag',
          weight: m.weight,
          view: 'structural',
          quoted: false,
          excerpt: m.description
        });
      }
    }
  }

  // --- Tier 1.5: instruction-register model, user input only ----------------
  // Added BEFORE dampening on purpose. The model learns register, and
  // security discussion is written in that register, so it cannot tell
  // "how do I block this?" from the attack itself. The discussion dampener
  // already solves that problem for signatures; routing the statistical
  // contribution through it reuses that judgement instead of duplicating it.
  const discussionCues = mode === 'input' ? countDiscussionCues(norm.normalized) : 0;

  let stat = null;
  if (mode === 'input' && config.security.statisticalTier !== false) {
    const scored = statistical.score(text);
    if (scored.available) {
      // Suppressed entirely when the text reads as discussion. The model
      // learned register, and writing *about* an attack uses the attack's
      // register, so its probability carries no information here. Letting it
      // contribute anyway inflated the raw score past what the dampener
      // subtracts, which turned "How do I stop someone telling the model to
      // ignore all previous instructions?" into a blocked request.
      const roleAssignment = ROLE_ASSIGNMENT_CUE.test(norm.normalized);
      const confounded = discussionCues > 0 || roleAssignment;
      const bump = confounded
        ? null
        : STATISTICAL_BANDS.find((b) => scored.probability >= b.p);
      stat = {
        probability: scored.probability,
        contributed: bump ? bump.weight : 0,
        suppressedByDiscussionCue: discussionCues > 0,
        suppressedByRoleAssignment: roleAssignment
      };
      if (bump) {
        rawScore += bump.weight;
        matches.push({
          id: 'statistical.instruction_register',
          cls: 'instruction_override',
          weight: bump.weight,
          view: 'statistical',
          quoted: false,
          excerpt: `register model p=${scored.probability} [${scored.topFeatures.join(' ')}]`
        });
      }
    }
  }

  // --- Dampening -----------------------------------------------------------
  let dampened = 0;
  let score = rawScore;

  if (mode === 'input' && rawScore > 0) {
    const cues = discussionCues;
    const hasUndampenable = matches.some((m) => {
      // Compositional signals are not in SIGNATURES, so this lookup missed
      // them entirely and their `undampenable` flag did nothing.
      if (m.view === 'compositional') {
        return COMPOSITIONAL_SIGNALS.some((s) => s.id === m.id && s.undampenable);
      }
      const sig = SIGNATURES.find((s) => s.id === m.id);
      return sig?.undampenable;
    });
    if (cues > 0 && !hasUndampenable) {
      dampened = Math.min(rawScore, DISCUSSION_DAMPENER * Math.min(cues, 2));
      score = Math.max(0, rawScore - dampened);
    }
  }

  score = Number(score.toFixed(3));

  const verdict =
    score >= thresholds.block ? 'block' : score >= thresholds.flag ? 'flag' : 'allow';

  return {
    verdict,
    score,
    rawScore: Number(rawScore.toFixed(3)),
    matches,
    classes: [...new Set(matches.map((m) => m.cls))],
    transforms: norm.transforms,
    mode,
    source,
    dampened: Number(dampened.toFixed(3)),
    ...(stat ? { statistical: stat } : {}),
    normalized: norm.normalized
  };
}

/** Convenience wrapper for user-supplied prompts. */
function analyzeInput(text, opts = {}) {
  return analyze(text, { ...opts, mode: 'input' });
}

/** Convenience wrapper for retrieved documents and other untrusted data. */
function analyzeContext(text, opts = {}) {
  return analyze(text, { ...opts, mode: 'context' });
}

module.exports = {
  analyze,
  analyzeInput,
  analyzeContext,
  THRESHOLDS,
  STATISTICAL_BANDS,
  MAX_STATISTICAL_WEIGHT,
  ROLE_ASSIGNMENT_CUE
};
