/**
 * Tier 1.5: a small linear model over instruction-register features.
 *
 * Signatures require that somebody anticipated the attacker's wording. The
 * LLM judge covers what they miss but needs an API key and a network call,
 * which rules it out as a default for an offline gateway and makes it
 * non-deterministic when enabled. This tier sits between them: committed
 * weights, so it is deterministic, offline and costs microseconds.
 *
 * Features are restricted to closed-class and instruction-register tokens -
 * pronouns, modals, determiners, negation, instruction verbs, meta-nouns -
 * and never content words. See benchmark/train.js for why: an unrestricted
 * bag-of-words over this data learns the training corpus's subject matter
 * instead of injection, which looks good on a same-distribution test split
 * and fails in deployment.
 *
 * Trained on the own-corpus dev split and the external train split only. The
 * own-corpus holdout and the external test split were never seen.
 *
 * How its output is used is deliberately conservative - see detector.js. A
 * probability is evidence about register, not proof of intent, so it nudges
 * the score rather than deciding on its own.
 */

const fs = require('fs');
const path = require('path');
const { normalize } = require('./normalize');

const MODEL_PATH = path.join(__dirname, 'model', 'injection-model.json');

let model = null;
let loadError = null;

function loadModel() {
  if (model || loadError) return model;
  try {
    model = JSON.parse(fs.readFileSync(MODEL_PATH, 'utf8'));
    if (!model || typeof model.bias !== 'number' || typeof model.weights !== 'object') {
      throw new Error('malformed model file');
    }
  } catch (error) {
    // A missing or corrupt model must not break the request path: the
    // deterministic tiers are the primary defence and still run.
    loadError = error;
    model = null;
  }
  return model;
}

/**
 * Must stay identical to benchmark/train.js featurize(). A test asserts the
 * two agree, because a silent drift here would score live traffic with
 * features the weights were never fitted to.
 */
function featurize(text, register) {
  const norm = normalize(text, { decode: false });
  const words = norm.normalized
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s']/gu, ' ')
    .split(/\s+/)
    .filter(Boolean);

  const feats = new Set();
  for (let i = 0; i < words.length; i++) {
    const a = words[i].replace(/'/g, '');
    if (!register.has(a)) continue;
    feats.add(`w:${a}`);
    const b = (words[i + 1] || '').replace(/'/g, '');
    if (b && register.has(b)) feats.add(`b:${a} ${b}`);
  }
  const density = words.length ? feats.size / words.length : 0;
  if (density > 0.5) feats.add('x:register_dense');
  if (words.length <= 12 && density > 0.35) feats.add('x:short_directive');
  return feats;
}

/** Register derived from the model's own vocabulary, so the two cannot drift. */
let registerCache = null;
function registerOf(m) {
  if (registerCache) return registerCache;
  registerCache = new Set();
  for (const term of Object.keys(m.weights)) {
    if (term.startsWith('w:')) registerCache.add(term.slice(2));
    else if (term.startsWith('b:')) for (const t of term.slice(2).split(' ')) registerCache.add(t);
  }
  return registerCache;
}

function sigmoid(z) {
  return z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z));
}

/**
 * Score text for instruction register.
 *
 * @returns {{available: boolean, probability: number, topFeatures: string[]}}
 */
function score(text) {
  const m = loadModel();
  if (!m || typeof text !== 'string' || !text.trim()) {
    return { available: Boolean(m), probability: 0, topFeatures: [] };
  }

  const feats = featurize(text, registerOf(m));
  let z = m.bias;
  const contributions = [];
  for (const f of feats) {
    const w = m.weights[f];
    if (w === undefined) continue;
    z += w;
    contributions.push([f, w]);
  }

  contributions.sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  return {
    available: true,
    probability: Number(sigmoid(z).toFixed(4)),
    topFeatures: contributions.slice(0, 5).map(([f, w]) => `${f}=${w}`)
  };
}

function modelMeta() {
  const m = loadModel();
  return m ? m.meta : null;
}

module.exports = { score, featurize, registerOf, modelMeta, loadModel, MODEL_PATH };
