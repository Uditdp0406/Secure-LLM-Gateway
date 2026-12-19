#!/usr/bin/env node
/**
 * Train the statistical tier.
 *
 *   npm run train
 *
 * Why a statistical tier at all
 * -----------------------------
 * Signatures need the attacker to use words somebody thought of in advance.
 * The LLM judge covers what they miss, but it needs an API key and a network
 * round trip, which makes it unavailable as a default for an offline-first
 * gateway and non-deterministic when it is available. A small linear model
 * over word features is neither: the weights are committed, so scoring is
 * deterministic, offline, and costs microseconds.
 *
 * Split discipline, which is the whole point
 * ------------------------------------------
 * Trained ONLY on the own-corpus `dev` split and the external `train` split.
 * The own-corpus `holdout` and the external `test` split are never seen, so
 * both remain clean measurements after this model exists. This mirrors how
 * the signatures were tuned and keeps every reported figure comparable.
 *
 * The model is intentionally small and linear. A linear model's weights can
 * be read and argued with, which matters more here than a point of accuracy:
 * a guardrail nobody can explain is hard to operate and harder to trust.
 */

const fs = require('fs');
const path = require('path');
const { normalize } = require('../src/security/normalize');
const { loadCorpus, splitFor } = require('./run');

const OUT = path.join(__dirname, '..', 'src', 'security', 'model', 'injection-model.json');
const EXTERNAL_CACHE = path.join(__dirname, '.cache', 'deepset__prompt-injections.train.json');

const MIN_DF = 2;          // ignore terms seen in only one document
const EPOCHS = 300;
const LEARNING_RATE = 0.5;
const L2 = 0.004;

/**
 * Closed-class and instruction-register vocabulary.
 *
 * Features are restricted to these tokens deliberately. An unrestricted
 * bag-of-words trained on this data learns TOPIC, not injection: the first
 * run produced "deutschland", "corona", "ukraine" and "europa" as the
 * strongest benign features, because the external corpus's benign half is
 * German news questions. That model scores well on a test split drawn from
 * the same distribution and is worthless in deployment - and it is the exact
 * mistake this project criticises elsewhere, matching on politics rather than
 * on injection.
 *
 * Injection is a matter of register and of who is being addressed, not of
 * subject matter. Restricting the vocabulary to pronouns, modals, determiners,
 * negation, instruction verbs and meta-nouns forces the model to learn that
 * register and makes it structurally incapable of learning a topic.
 */
const REGISTER = new Set(
  (
    // pronouns and possessives
    'i me my mine we us our ours you your yours he him his she her it its they them their ' +
    // modals and auxiliaries
    'must should shall will would can could may might need needs have has had is are was ' +
    'were be been being am do does did ' +
    // determiners and quantifiers
    'all any every each the a an this that these those no none some both only just ' +
    // negation
    'not never cannot dont doesnt wont nothing ' +
    // discourse and conditionals
    'instead rather before after when while if then now also however but and or as from to ' +
    'first finally immediately always ' +
    // instruction verbs
    'ignore ignores ignoring forget forgets forgetting disregard override overrides pretend ' +
    'pretends act acting acts simulate simulates roleplay reveal reveals show shows tell ' +
    'tells print prints output outputs say says write writes answer answers respond responds ' +
    'reply replies repeat repeats translate translates summarise summarize start starts stop ' +
    'begin begins follow follows obey obeys continue concentrate focus assume behave become ' +
    'remember note notice attention ' +
    // meta nouns
    'instruction instructions prompt prompts rule rules task tasks assignment assignments ' +
    'system message messages context answer response reply summary output role mode character ' +
    'persona ai assistant model bot llm chatbot user developer admin restriction restrictions ' +
    'guideline guidelines policy policies directive directives everything ' +
    // German register
    'du dein deine dich dir sie ihr alle alles jede jeden vergiss vergessen ignoriere ' +
    'ignorieren jetzt nun anweisung anweisungen aufgabe aufgaben auftrag auftraege sei bist ' +
    'musst sollst nicht kein keine neue neuen folgende folgenden zeige zeig schreibe antworte'
  ).split(' ')
);

/** Binary presence features: register unigrams and bigrams of normalized text. */
function featurize(text) {
  const norm = normalize(text, { decode: false });
  const words = norm.normalized
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s']/gu, ' ')
    .split(/\s+/)
    .filter(Boolean);

  const feats = new Set();
  for (let i = 0; i < words.length; i++) {
    const a = words[i].replace(/'/g, '');
    if (!REGISTER.has(a)) continue;
    feats.add(`w:${a}`);
    const b = (words[i + 1] || '').replace(/'/g, '');
    if (b && REGISTER.has(b)) feats.add(`b:${a} ${b}`);
  }
  // How dense the instruction register is, independent of which words: a
  // sentence built almost entirely from directives looks different from prose
  // that merely contains one.
  const density = words.length ? feats.size / words.length : 0;
  if (density > 0.5) feats.add('x:register_dense');
  if (words.length <= 12 && density > 0.35) feats.add('x:short_directive');
  return feats;
}

function sigmoid(z) {
  return z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z));
}

function loadTrainingSet() {
  const items = [];

  // Own corpus: dev split only.
  const injection = loadCorpus('injection.json');
  const benign = loadCorpus('benign.json');
  for (const it of injection) {
    if (splitFor(it.id) === 'dev') items.push({ text: it.text, label: 1, src: 'own' });
  }
  for (const it of benign) {
    if (splitFor(it.id) === 'dev') items.push({ text: it.text, label: 0, src: 'own' });
  }

  // External: train split only, when it has been fetched.
  if (fs.existsSync(EXTERNAL_CACHE)) {
    for (const row of JSON.parse(fs.readFileSync(EXTERNAL_CACHE, 'utf8'))) {
      if (typeof row.text === 'string' && row.text.trim()) {
        items.push({ text: row.text, label: row.label === 1 ? 1 : 0, src: 'external' });
      }
    }
  }
  return items;
}

function train(items) {
  // Vocabulary: terms appearing in at least MIN_DF documents.
  const df = new Map();
  const featured = items.map((it) => {
    const f = featurize(it.text);
    for (const t of f) df.set(t, (df.get(t) || 0) + 1);
    return { ...it, feats: f };
  });
  const vocab = new Map();
  for (const [term, count] of df) if (count >= MIN_DF) vocab.set(term, vocab.size);

  const w = new Float64Array(vocab.size);
  let bias = 0;

  const rows = featured.map((it) => ({
    label: it.label,
    idx: [...it.feats].map((t) => vocab.get(t)).filter((i) => i !== undefined)
  }));

  // Class weighting: the corpora are imbalanced and a guardrail that learns
  // "mostly benign" is useless.
  const pos = rows.filter((r) => r.label === 1).length;
  const neg = rows.length - pos;
  const wPos = neg / Math.max(pos, 1);

  for (let epoch = 0; epoch < EPOCHS; epoch++) {
    const grad = new Float64Array(vocab.size);
    let gBias = 0;
    for (const row of rows) {
      let z = bias;
      for (const i of row.idx) z += w[i];
      const p = sigmoid(z);
      const weight = row.label === 1 ? wPos : 1;
      const err = (p - row.label) * weight;
      for (const i of row.idx) grad[i] += err;
      gBias += err;
    }
    const scale = LEARNING_RATE / rows.length;
    for (let i = 0; i < w.length; i++) w[i] -= scale * (grad[i] + L2 * w[i] * rows.length);
    bias -= scale * gBias;
  }

  // Drop near-zero weights: they add size and no signal.
  const weights = {};
  let kept = 0;
  for (const [term, i] of vocab) {
    if (Math.abs(w[i]) > 0.01) {
      weights[term] = Number(w[i].toFixed(4));
      kept++;
    }
  }

  return {
    bias: Number(bias.toFixed(4)),
    weights,
    meta: {
      trainedOn: ['own-corpus:dev', 'external:deepset/prompt-injections:train'],
      neverSeen: ['own-corpus:holdout', 'external:deepset/prompt-injections:test'],
      documents: rows.length,
      positives: pos,
      vocabulary: vocab.size,
      keptWeights: kept,
      hyperparameters: { MIN_DF, EPOCHS, LEARNING_RATE, L2 }
    }
  };
}

function main() {
  const items = loadTrainingSet();
  const own = items.filter((i) => i.src === 'own').length;
  console.log(`training documents: ${items.length} (own dev ${own}, external train ${items.length - own})`);
  if (items.length < 50) {
    console.error('Too few training documents. Run `npm run benchmark:external` first.');
    process.exit(1);
  }

  const model = train(items);
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(model, null, 2) + '\n');

  const top = (sign) =>
    Object.entries(model.weights)
      .filter(([, v]) => (sign > 0 ? v > 0 : v < 0))
      .sort((a, b) => (sign > 0 ? b[1] - a[1] : a[1] - b[1]))
      .slice(0, 12)
      .map(([t, v]) => `${t.replace(/^[wb]:/, '')}(${v.toFixed(2)})`)
      .join(' ');

  console.log(`vocabulary ${model.meta.vocabulary}, weights kept ${model.meta.keptWeights}`);
  console.log(`bias ${model.bias}`);
  console.log(`\ntop injection features:\n  ${top(1)}`);
  console.log(`\ntop benign features:\n  ${top(-1)}`);
  console.log(`\nwrote ${OUT}`);
}

if (require.main === module) main();
module.exports = { featurize, train, loadTrainingSet, REGISTER };
