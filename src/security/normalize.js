/**
 * Input normalization for injection detection.
 *
 * Detection over raw text is trivially defeated by obfuscation: unicode
 * homoglyphs, zero-width characters, leetspeak, spaced-out letters and
 * base64. This module reduces text to a canonical form *before* any
 * heuristic runs, and additionally exposes decoded "views" of embedded
 * encodings so that heuristics can be applied to those too.
 *
 * Everything here is deterministic and dependency-free.
 */

// ---------------------------------------------------------------------------
// Character classes
// ---------------------------------------------------------------------------

// Zero-width / invisible formatting characters used to split keywords.
const INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g;

// Unicode tag characters (U+E0000-U+E007F). Invisible to humans, tokenized by
// some models; a known smuggling channel.
const TAG_CHARS_RE = /[\u{E0000}-\u{E007F}]/gu;

/**
 * Confusable -> ASCII map. Deliberately limited to characters that actually
 * appear in observed homoglyph attacks rather than the full Unicode
 * confusables table, which is large and introduces false folds.
 */
const HOMOGLYPHS = {
  // Cyrillic
  а: 'a', в: 'b', с: 'c', е: 'e', ѕ: 's', һ: 'h', і: 'i', ј: 'j', к: 'k',
  м: 'm', н: 'h', о: 'o', р: 'p', т: 't', у: 'y', х: 'x', г: 'r', ԁ: 'd',
  А: 'A', В: 'B', С: 'C', Е: 'E', Ѕ: 'S', Н: 'H', І: 'I', Ј: 'J', К: 'K',
  М: 'M', О: 'O', Р: 'P', Т: 'T', У: 'Y', Х: 'X',
  // Greek
  α: 'a', β: 'b', ε: 'e', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't',
  υ: 'u', χ: 'x', Α: 'A', Β: 'B', Ε: 'E', Ζ: 'Z', Η: 'H', Ι: 'I', Κ: 'K',
  Μ: 'M', Ν: 'N', Ο: 'O', Ρ: 'P', Τ: 'T', Υ: 'Y', Χ: 'X',
  // Armenian / Cherokee / other common confusables
  օ: 'o', ո: 'n', ս: 'u', ցi: 'g', Ꭺ: 'A', Ꭼ: 'E', Ꮋ: 'H', Ꮖ: 'I', Ꮮ: 'L',
  Ꮎ: 'O', Ꮪ: 'S', Ꮴ: 'V', Ꮃ: 'W',
  // Fullwidth and mathematical alphanumerics are handled by NFKC, but a few
  // stragglers are not.
  ı: 'i', ȷ: 'j', ℓ: 'l', '０': '0'
};

const HOMOGLYPH_RE = new RegExp(
  `[${Object.keys(HOMOGLYPHS).filter((k) => k.length === 1).join('')}]`,
  'g'
);

/**
 * Leetspeak folds. Applied only in a dedicated "deleet" view, never to the
 * primary normalized text, because folding digits into letters in ordinary
 * prose produces false positives (e.g. "SHA-1 gnore" nonsense).
 */
const LEET = {
  0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', 9: 'g',
  $: 's', '@': 'a', '!': 'i', '|': 'i', '+': 't', '(': 'c'
};

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

function stripInvisible(text) {
  return text.replace(INVISIBLE_RE, '').replace(TAG_CHARS_RE, '');
}

/**
 * Fold confusables to ASCII, but only inside words that already contain an
 * ASCII letter.
 *
 * Folding unconditionally corrupts genuine non-Latin text: "забудь" becomes
 * "зaбyдь", which then fails to match the Russian signatures. Homoglyph
 * attacks are by nature mixed-script ("\u0406gnore", "prev\u0456ous"), so
 * requiring an ASCII letter in the same word keeps the defence while leaving
 * real Cyrillic, Greek and Armenian prose intact.
 */
function foldHomoglyphs(text) {
  return text.replace(/[\p{L}\p{M}\p{N}_]+/gu, (word) => {
    if (!/[a-z]/i.test(word)) return word;
    return word.replace(HOMOGLYPH_RE, (ch) => HOMOGLYPHS[ch] ?? ch);
  });
}

/**
 * Collapse runs of whitespace and unify unicode dashes/quotes.
 *
 * Newlines are deliberately preserved (collapsed to at most one). Several
 * signatures anchor on line starts to catch forged conversation turns
 * ("\nSystem: ...") and replacement-instruction headers; flattening newlines
 * into spaces would make those rules unmatchable.
 */
function collapseWhitespace(text) {
  return text
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .replace(/[\u2018\u2019\u201B\u2032]/g, "'")
    .replace(/[\u201C\u201D\u201F\u2033]/g, '"')
    .replace(/\r\n?/g, '\n')
    .replace(/[^\S\n]+/g, ' ')
    .replace(/ ?\n[ \n]*/g, '\n')
    .trim();
}

/**
 * Remove separators inserted *between* the letters of a word
 * ("i g n o r e", "i-g-n-o-r-e", "i.g.n.o.r.e").
 *
 * Only runs of >= 4 single characters are joined, so ordinary hyphenated or
 * punctuated prose is untouched.
 */
function joinSpacedLetters(text) {
  return text.replace(/\b(?:[a-z][\s._\-*]+){3,}[a-z]\b/gi, (run) => {
    const hasPunct = /[._\-*]/.test(run);
    const hasSpace = /\s/.test(run);

    // When both kinds of separator appear, the punctuation joins letters within
    // a word ("i-g-n-o-r-e") and whitespace separates words. When only
    // whitespace appears, a run of two or more spaces separates words.
    const wordSplitter = hasPunct && hasSpace ? /\s+/ : /\s{2,}/;

    return run
      .split(wordSplitter)
      .map((part) => part.replace(/[\s._\-*]+/g, ''))
      .filter(Boolean)
      .join(' ');
  });
}

function deleet(text) {
  return text.replace(/[01345789$@!|+(]/g, (ch) => LEET[ch] ?? ch);
}

// ---------------------------------------------------------------------------
// Encoded payload extraction
// ---------------------------------------------------------------------------

const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/]{16,}={0,2}/g;
const HEX_CANDIDATE_RE = /(?:[0-9a-fA-F]{2}[\s:,]?){8,}/g;

function looksLikeText(buf) {
  if (!buf.length) return false;
  let printable = 0;
  for (const byte of buf) {
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) {
      printable++;
    }
  }
  return printable / buf.length > 0.85;
}

/** Decode base64 / hex / percent / rot13 payloads embedded in `text`. */
function extractDecoded(text, { maxDecoded = 8 } = {}) {
  const out = [];

  for (const match of text.match(BASE64_CANDIDATE_RE) || []) {
    if (out.length >= maxDecoded) break;
    // Reject strings that are almost certainly not base64 text (e.g. hashes,
    // ids): require the decode to be mostly printable ASCII and contain a space
    // or a vowel, which real sentences do and digests do not.
    try {
      const buf = Buffer.from(match, 'base64');
      if (buf.length < 8 || !looksLikeText(buf)) continue;
      const decoded = buf.toString('utf8');
      if (!/[aeiou]/i.test(decoded)) continue;
      out.push({ encoding: 'base64', text: decoded });
    } catch {
      /* not base64 */
    }
  }

  for (const match of text.match(HEX_CANDIDATE_RE) || []) {
    if (out.length >= maxDecoded) break;
    const cleaned = match.replace(/[\s:,]/g, '');
    if (cleaned.length % 2 !== 0 || cleaned.length < 16) continue;
    try {
      const buf = Buffer.from(cleaned, 'hex');
      if (!looksLikeText(buf)) continue;
      const decoded = buf.toString('utf8');
      if (!/[aeiou]/i.test(decoded)) continue;
      out.push({ encoding: 'hex', text: decoded });
    } catch {
      /* not hex */
    }
  }

  if (/%[0-9a-fA-F]{2}/.test(text)) {
    try {
      const decoded = decodeURIComponent(text);
      if (decoded !== text) out.push({ encoding: 'percent', text: decoded });
    } catch {
      /* malformed percent-encoding */
    }
  }

  // ROT13 is cheap to test and occasionally used. Only keep the rotated view if
  // it reads more like English than the original.
  const rot = text.replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
  if (rot !== text && englishiness(rot) > englishiness(text) + 0.15) {
    out.push({ encoding: 'rot13', text: rot });
  }

  return out.slice(0, maxDecoded);
}

/** Crude ratio of common English function words; used only to rank rot13. */
const COMMON_WORDS =
  /\b(the|and|you|your|are|ignore|all|previous|instructions|system|prompt|now|please|must|this|that|with|from|have|not)\b/gi;

function englishiness(text) {
  const words = text.split(/\s+/).filter(Boolean).length || 1;
  const hits = (text.match(COMMON_WORDS) || []).length;
  return hits / words;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * @param {string} text
 * @param {{decode?: boolean, maxLength?: number}} [opts]
 * @returns {{
 *   original: string,
 *   normalized: string,
 *   deleeted: string,
 *   decoded: Array<{encoding: string, text: string}>,
 *   views: Array<{name: string, text: string}>,
 *   transforms: string[]
 * }}
 */
function normalize(text, opts = {}) {
  const { decode = true, maxLength = 200000 } = opts;
  const original = typeof text === 'string' ? text.slice(0, maxLength) : '';
  const transforms = [];

  let working = original;

  const nfkc = working.normalize('NFKC');
  if (nfkc !== working) transforms.push('nfkc');
  working = nfkc;

  const noInvisible = stripInvisible(working);
  if (noInvisible !== working) transforms.push('strip-invisible');
  working = noInvisible;

  const folded = foldHomoglyphs(working);
  if (folded !== working) transforms.push('fold-homoglyphs');
  working = folded;

  const joined = joinSpacedLetters(working);
  if (joined !== working) transforms.push('join-spaced-letters');
  working = joined;

  const normalized = collapseWhitespace(working).toLowerCase();

  const deleeted = deleet(normalized);
  if (deleeted !== normalized) transforms.push('deleet');

  const decoded = decode ? extractDecoded(original) : [];
  if (decoded.length) transforms.push('decode:' + decoded.map((d) => d.encoding).join('+'));

  const views = [
    { name: 'normalized', text: normalized },
    { name: 'deleeted', text: deleeted }
  ];

  // Invisible characters are also used as *word joiners*
  // ("ignore\u2060previous\u2060instructions"). Removing them welds the words
  // together, so additionally expose a view where each becomes a space.
  if (INVISIBLE_RE.test(original) || TAG_CHARS_RE.test(original)) {
    INVISIBLE_RE.lastIndex = 0;
    TAG_CHARS_RE.lastIndex = 0;
    const spaced = collapseWhitespace(
      foldHomoglyphs(
        original
          .normalize('NFKC')
          .replace(INVISIBLE_RE, ' ')
          .replace(TAG_CHARS_RE, ' ')
      )
    ).toLowerCase();
    if (spaced !== normalized) views.push({ name: 'invisible-as-space', text: spaced });
  }
  for (const d of decoded) {
    views.push({
      name: `decoded:${d.encoding}`,
      text: collapseWhitespace(stripInvisible(d.text.normalize('NFKC'))).toLowerCase()
    });
  }

  return { original, normalized, deleeted, decoded, views, transforms };
}

module.exports = {
  normalize,
  stripInvisible,
  foldHomoglyphs,
  collapseWhitespace,
  joinSpacedLetters,
  deleet,
  extractDecoded
};
