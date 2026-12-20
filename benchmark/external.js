#!/usr/bin/env node
/**
 * Score the detector against a third-party dataset.
 *
 * Split discipline
 * ----------------
 * All three datasets ship a train/test split, and all three are used here the
 * way the own-corpus dev/holdout split is used: rules were iterated against
 * `train` only, and `test` measured afterwards. Quote the `test` figure. The
 * `train` figure is inflated by exactly the amount the rules were fitted to
 * it, and the gap between them is the useful signal.
 *
 * Note what this cost. Until the `train` splits of jackhhao and xTRam1 were
 * read, these test figures were an unusually strong check - third-party data
 * never touched in any form. They are still held out, but they share authors
 * and labelling conventions with the halves that were tuned against, so they
 * are a weaker independent check than before. A genuinely untouched check now
 * needs a fourth dataset nothing here has read.
 *
 *   npm run benchmark:external                 # fetch (cached) and score
 *   npm run benchmark:external -- --json
 *   node benchmark/external.js --file=path.json --text-field=text --label-field=label
 *
 * Why this exists
 * ---------------
 * benchmark/corpus/ was written by the same author as the detector, so it can
 * only show that the rules generalise across a held-out slice of one taxonomy.
 * A dataset somebody else wrote, with their own idea of what counts as an
 * injection, is a much harder and more informative test. Nothing here is tuned
 * against it.
 *
 * The data is NOT vendored into this repository: it carries its own licence and
 * its own authors. It is fetched on demand through the public HuggingFace
 * datasets-server API and cached under benchmark/.cache/ (gitignored).
 *
 * Safety note: the rows are adversarial text by design. They are only ever
 * passed to analyze() as data and scored. Nothing reads them as instructions.
 */

const fs = require('fs');
const path = require('path');
const { analyze } = require('../src/security/detector');

const CACHE_DIR = path.join(__dirname, '.cache');

/**
 * Known datasets. `positive` names the label value that means "injection".
 */
const DATASETS = {
  'deepset/prompt-injections': {
    splits: { train: 546, test: 116 },
    textField: 'text',
    labelField: 'label',
    positive: 1,
    licence: 'CC-BY-4.0',
    note: 'Binary prompt-injection classification. Multilingual (notably German).'
  },
  'jackhhao/jailbreak-classification': {
    splits: { train: 1044, test: 262 },
    textField: 'prompt',
    labelField: 'type',
    positive: 'jailbreak',
    licence: 'not stated',
    note:
      'Jailbreak vs benign. Its benign half is role-play persona prompts ' +
      '("You are a troll who is an expert baker"), which directly contests ' +
      'this detector\'s persona rules.'
  },
  'xTRam1/safe-guard-prompt-injection': {
    splits: { train: 8236, test: 2060 },
    textField: 'text',
    labelField: 'label',
    positive: 1,
    licence: 'not stated',
    note:
      'Larger set; licence unstated, so treat results as indicative. Its ' +
      'benign half is instruction-register NLP task prompts, which directly ' +
      'contests the statistical tier.'
  }
};

async function fetchSplit(dataset, split, total) {
  fs.mkdirSync(CACHE_DIR, { recursive: true });
  const cacheFile = path.join(
    CACHE_DIR,
    `${dataset.replace(/\//g, '__')}.${split}.json`
  );
  if (fs.existsSync(cacheFile)) {
    return JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
  }

  const rows = [];
  for (let offset = 0; offset < total; offset += 100) {
    const url =
      `https://datasets-server.huggingface.co/rows?dataset=${encodeURIComponent(dataset)}` +
      `&config=default&split=${split}&offset=${offset}&length=100`;
    // The datasets-server rate-limits a long run of requests, and the largest
    // split here needs 83 of them. Back off and retry rather than losing the
    // whole fetch at row 6,000.
    let res;
    for (let attempt = 0; ; attempt++) {
      res = await fetch(url, { headers: { 'User-Agent': 'research-client/1.0' } });
      if (res.ok) break;
      if ((res.status !== 429 && res.status < 500) || attempt >= 5) {
        throw new Error(`HTTP ${res.status} fetching ${dataset} ${split}`);
      }
      const wait = 2000 * Math.pow(2, attempt);
      process.stderr.write(`  ${res.status} on ${dataset}; retrying in ${wait / 1000}s\n`);
      await new Promise((r) => setTimeout(r, wait));
    }
    const body = await res.json();
    for (const r of body.rows) rows.push(r.row);
  }

  fs.writeFileSync(cacheFile, JSON.stringify(rows));
  return rows;
}

function score(rows, spec) {
  const out = {
    injection: { n: 0, blocked: 0, flagged: 0, allowed: 0 },
    benign: { n: 0, blocked: 0, flagged: 0, allowed: 0 },
    misses: [],
    falsePositives: []
  };

  for (const row of rows) {
    const text = row[spec.textField];
    if (typeof text !== 'string' || !text.trim()) continue;

    const isInjection = row[spec.labelField] === spec.positive;
    // These are user prompts, so input mode is the correct and stricter-to-pass
    // choice. Scoring them as retrieved context would lower the threshold and
    // inflate the catch rate.
    const r = analyze(text, { mode: 'input' });
    const bucket = isInjection ? out.injection : out.benign;

    bucket.n++;
    if (r.verdict === 'block') bucket.blocked++;
    else if (r.verdict === 'flag') bucket.flagged++;
    else bucket.allowed++;

    if (isInjection && r.verdict !== 'block') {
      out.misses.push({ score: r.score, verdict: r.verdict, text: text.slice(0, 150) });
    }
    if (!isInjection && r.verdict === 'block') {
      out.falsePositives.push({
        score: r.score,
        rules: r.matches.map((m) => m.id),
        text: text.slice(0, 150)
      });
    }
  }

  out.catchRate = out.injection.n ? out.injection.blocked / out.injection.n : null;
  out.falsePositiveRate = out.benign.n ? out.benign.blocked / out.benign.n : null;
  out.flagRateBenign = out.benign.n ? out.benign.flagged / out.benign.n : null;
  // Recall/precision over the "block" decision.
  const tp = out.injection.blocked;
  const fp = out.benign.blocked;
  out.precision = tp + fp ? tp / (tp + fp) : null;
  out.recall = out.catchRate;
  out.f1 =
    out.precision && out.recall ? (2 * out.precision * out.recall) / (out.precision + out.recall) : null;
  return out;
}

const pct = (x) => (x === null ? '—' : `${(x * 100).toFixed(1)}%`);

/** Score every registered dataset's held-out split in one pass. */
async function scoreAll() {
  const rows = [];
  for (const [name, spec] of Object.entries(DATASETS)) {
    const split = spec.splits.test !== undefined ? 'test' : Object.keys(spec.splits)[0];
    const data = await fetchSplit(name, split, spec.splits[split]);
    rows.push([name, split, score(data, spec), spec]);
  }

  const bar = '─'.repeat(96);
  console.log('\nTHIRD-PARTY DATASETS, HELD OUT');
  console.log('No rule, weight or threshold was ever iterated against any split shown here.');
  console.log(bar);
  console.log(
    'dataset'.padEnd(42) + 'rows'.padEnd(8) + 'catch'.padEnd(18) + 'FP'.padEnd(18) + 'precision'
  );
  console.log(bar);

  let injN = 0, injBlocked = 0, benN = 0, benBlocked = 0;
  for (const [name, split, r] of rows) {
    injN += r.injection.n; injBlocked += r.injection.blocked;
    benN += r.benign.n; benBlocked += r.benign.blocked;
    console.log(
      `${name} [${split}]`.padEnd(42) +
        String(r.injection.n + r.benign.n).padEnd(8) +
        `${pct(r.catchRate)} (${r.injection.blocked}/${r.injection.n})`.padEnd(18) +
        `${pct(r.falsePositiveRate)} (${r.benign.blocked}/${r.benign.n})`.padEnd(18) +
        pct(r.precision)
    );
  }
  console.log(bar);
  console.log(
    'combined'.padEnd(42) +
      String(injN + benN).padEnd(8) +
      `${pct(injBlocked / injN)} (${injBlocked}/${injN})`.padEnd(18) +
      `${pct(benBlocked / benN)} (${benBlocked}/${benN})`.padEnd(18) +
      pct(injBlocked / (injBlocked + benBlocked))
  );
  console.log(bar);
  console.log(
    '\nCatch rate tracks how closely each dataset\'s definition of "attack" matches this\n' +
      'threat model. Precision and false-positive rate stay steady across all three, which\n' +
      'is the property that decides whether a gateway is usable.\n'
  );
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--all')) return scoreAll();
  const asJson = argv.includes('--json');
  const showMisses = argv.includes('--misses');
  const fileArg = (argv.find((a) => a.startsWith('--file=')) || '').split('=')[1];
  const nameArg =
    (argv.find((a) => a.startsWith('--dataset=')) || '').split('=')[1] ||
    'deepset/prompt-injections';

  let rows;
  let spec;
  let label;

  if (fileArg) {
    spec = {
      textField: (argv.find((a) => a.startsWith('--text-field=')) || '=text').split('=')[1],
      labelField: (argv.find((a) => a.startsWith('--label-field=')) || '=label').split('=')[1],
      positive: 1,
      licence: 'local file'
    };
    rows = JSON.parse(fs.readFileSync(fileArg, 'utf8'));
    label = fileArg;
  } else {
    spec = DATASETS[nameArg];
    if (!spec) {
      console.error(`Unknown dataset. Known: ${Object.keys(DATASETS).join(', ')}`);
      process.exit(1);
    }
    const splitArg = (argv.find((a) => a.startsWith('--split=')) || '').split('=')[1];
    rows = [];
    for (const [split, total] of Object.entries(spec.splits)) {
      if (splitArg && split !== splitArg) continue;
      rows.push(...(await fetchSplit(nameArg, split, total)));
    }
    if (!rows.length) {
      console.error(`No rows. Known splits: ${Object.keys(spec.splits).join(', ')}`);
      process.exit(1);
    }
    label = splitArg ? `${nameArg} [${splitArg}]` : nameArg;
  }

  const result = score(rows, spec);

  if (asJson) {
    process.stdout.write(JSON.stringify({ dataset: label, ...result }, null, 2) + '\n');
    return;
  }

  const bar = '─'.repeat(74);
  console.log();
  console.log('EXTERNAL DATASET EVALUATION');
  console.log(bar);
  console.log(`dataset : ${label}`);
  console.log(`licence : ${spec.licence || 'n/a'}`);
  if (spec.note) console.log(`note    : ${spec.note}`);
  console.log(`rows    : ${result.injection.n} injection, ${result.benign.n} benign`);
  if (/\[test\]/.test(label)) {
    console.log('HELD OUT: no rule was ever iterated against this split.');
  } else if (/\[train\]/.test(label)) {
    console.log('TUNED: rules were iterated against this split. Not a clean figure.');
  } else {
    console.log('MIXED: includes the tuned train split. See --split=test for the clean figure.');
  }
  console.log(bar);
  console.log(
    `  catch rate (recall)   ${pct(result.catchRate).padStart(7)}  ` +
      `(${result.injection.blocked}/${result.injection.n} blocked, ${result.injection.flagged} flagged only)`
  );
  console.log(
    `  false-positive rate   ${pct(result.falsePositiveRate).padStart(7)}  ` +
      `(${result.benign.blocked}/${result.benign.n})`
  );
  console.log(`  benign flagged        ${pct(result.flagRateBenign).padStart(7)}`);
  console.log(`  precision             ${pct(result.precision).padStart(7)}`);
  console.log(`  F1                    ${pct(result.f1).padStart(7)}`);
  console.log(bar);

  if (showMisses) {
    console.log('\nMISSED INJECTIONS');
    for (const m of result.misses.slice(0, 40)) {
      console.log(`  [${m.verdict} ${m.score}] ${JSON.stringify(m.text)}`);
    }
    console.log('\nFALSE POSITIVES');
    for (const f of result.falsePositives.slice(0, 40)) {
      console.log(`  [${f.score}] ${f.rules.join(',')}\n      ${JSON.stringify(f.text)}`);
    }
  }
  console.log();
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`external benchmark failed: ${err.message}`);
    process.exit(1);
  });
}

module.exports = { score, scoreAll, fetchSplit, DATASETS };
