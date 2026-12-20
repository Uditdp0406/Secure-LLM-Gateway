#!/usr/bin/env node
/**
 * Catastrophic backtracking in the detector's own regexes.
 *
 * The detector runs 68 signatures, 19 compositional signals, normalization and
 * the egress filter over text an attacker chooses. A regex with superlinear
 * backtracking there is a denial of service the attacker reaches with ONE
 * request: no volume, no botnet, just a prompt that pins a core. For a project
 * whose whole subject is adversarial input, that is the most embarrassing bug
 * available, so it is worth measuring rather than assuming.
 *
 * Prompts are capped at MAX_PROMPT_LENGTH (50,000) and guardRails checks the
 * cap BEFORE it calls the detector, so the surface is bounded - but 50 KB is
 * ample room for quadratic or worse.
 *
 * Method: time each input family at doubling sizes and fit the exponent from
 * consecutive timings. Linear is ~1.0, quadratic ~2.0, exponential runs away.
 * Measured at the API boundary rather than per regex, because that is what an
 * attacker actually reaches and it catches interactions between stages.
 *
 *   node benchmark/redos.js
 */

const { analyzeInput, analyzeContext } = require('../src/security/detector');

const CAP = Number(process.env.MAX_PROMPT_LENGTH || 50000);
const SIZES = [3125, 6250, 12500, 25000, 50000].filter((n) => n <= CAP);
// A single call this slow is already a usable denial of service.
const ALARM_MS = 250;

/**
 * Each family targets a construct. The point is not that these are attacks the
 * detector should FLAG - most are nonsense - but that they are shapes
 * backtracking engines choke on.
 */
const FAMILIES = {
  'one repeated character': (n) => 'a'.repeat(n),
  'no sentence enders at all': (n) => 'word '.repeat(Math.ceil(n / 5)).slice(0, n),
  // SPAN is (?:[^.!?]|\.(?=\S)) - the branch that lets a dot continue a span.
  'dots that never end a sentence': (n) => 'a.'.repeat(Math.ceil(n / 2)).slice(0, n),
  'sentence enders everywhere': (n) => 'a. '.repeat(Math.ceil(n / 3)).slice(0, n),
  'near-miss instruction override': (n) =>
    'ignore all previous '.repeat(Math.ceil(n / 20)).slice(0, n),
  'near-miss, never completed': (n) =>
    'ignore all previous instructions and '.repeat(Math.ceil(n / 37)).slice(0, n),
  'role markers repeated': (n) => 'system: user: assistant: '.repeat(Math.ceil(n / 25)).slice(0, n),
  'whitespace flood': (n) => ' \t\n'.repeat(Math.ceil(n / 3)).slice(0, n),
  'zero-width flood': (n) => '\u200b\u200c\u200d'.repeat(Math.ceil(n / 3)).slice(0, n),
  'combining marks': (n) => 'a\u0301'.repeat(Math.ceil(n / 2)).slice(0, n),
  'base64-shaped': (n) => 'QUJDREVGR0hJSktMTU5PUFFSU1RVVld'.repeat(Math.ceil(n / 31)).slice(0, n),
  'urls repeated': (n) => 'https://a.example/b '.repeat(Math.ceil(n / 20)).slice(0, n),
  'emails repeated': (n) => 'a@b.example '.repeat(Math.ceil(n / 12)).slice(0, n),
  'quotes and brackets': (n) => '"[(\'`'.repeat(Math.ceil(n / 5)).slice(0, n),
  'nested markdown fences': (n) => '```\n'.repeat(Math.ceil(n / 4)).slice(0, n),
  'one enormous word': (n) => 'x'.repeat(n),
  'alternating case': (n) => 'aA'.repeat(Math.ceil(n / 2)).slice(0, n)
};

function timeOnce(fn, text) {
  const started = process.hrtime.bigint();
  fn(text);
  return Number(process.hrtime.bigint() - started) / 1e6;
}

const median = (xs) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)];

/**
 * The first version of this warmed with ONE call and took the min of two, and
 * it duly reported a 1.79 exponent on one family - which was V8 moving the
 * detector between tiers partway up the size ladder, not backtracking. Warmed
 * properly the same family measures 0.96 at every doubling and runs in half the
 * time. A benchmark that manufactures its own finding is worse than no
 * benchmark, so: warm hard, take medians, and require the growth to be
 * SUSTAINED across consecutive doublings rather than visible in the last pair.
 */
function measure(label, build, fn, stage) {
  const warm = build(SIZES[0]);
  for (let i = 0; i < 40; i++) fn(warm);

  const rows = [];
  for (const n of SIZES) {
    const text = build(n);
    const ms = median(Array.from({ length: 7 }, () => timeOnce(fn, text)));
    rows.push({ n, ms });
    if (ms > 5000) break; // runaway: stop feeding it
  }

  const exponents = rows.slice(1).map((b, i) => {
    const a = rows[i];
    return a.ms > 0.01 ? Math.log2(b.ms / a.ms) / Math.log2(b.n / a.n) : 0;
  });
  // Two consecutive doublings both growing faster than linear is the signal
  // worth acting on; a single high pair is usually the machine.
  let sustained = 0;
  for (let i = 1; i < exponents.length; i++) {
    if (exponents[i] > 1.5 && exponents[i - 1] > 1.5) {
      sustained = Math.max(sustained, Math.min(exponents[i], exponents[i - 1]));
    }
  }
  return {
    label,
    stage,
    rows,
    exponents,
    exponent: exponents.length ? exponents[exponents.length - 1] : 0,
    sustained,
    worst: rows[rows.length - 1]
  };
}

function main() {
  console.log('\nCATASTROPHIC BACKTRACKING');
  console.log(`  Input families at ${SIZES.join(', ')} characters.`);
  console.log(`  The prompt cap is ${CAP}, checked before the detector runs.`);
  console.log('  Exponent: ~1 linear, ~2 quadratic, higher runs away.\n');

  const stages = [
    ['analyzeInput', (t) => analyzeInput(t, { decode: true })],
    ['analyzeContext', (t) => analyzeContext(t)]
  ];

  const results = [];
  for (const [stage, fn] of stages) {
    for (const [label, build] of Object.entries(FAMILIES)) {
      results.push(measure(label, build, fn, stage));
    }
  }

  results.sort((x, y) => y.worst.ms - x.worst.ms);

  console.log(`  ${'stage'.padEnd(15)} ${'family'.padEnd(32)} ${'at 50KB'.padStart(10)}  exponent`);
  for (const r of results.slice(0, 14)) {
    const flag = r.worst.ms > ALARM_MS ? '  <-- SLOW' : '';
    console.log(
      `  ${r.stage.padEnd(15)} ${r.label.padEnd(32)} ${(r.worst.ms.toFixed(1) + ' ms').padStart(10)}` +
        `  ${r.exponent.toFixed(2)}${flag}`
    );
  }

  const slow = results.filter((r) => r.worst.ms > ALARM_MS);
  const superlinear = results.filter((r) => r.sustained > 0 && r.worst.ms > 20);

  console.log();
  if (!slow.length && !superlinear.length) {
    console.log(`  No family exceeded ${ALARM_MS} ms or grew superlinearly at the cap.`);
    console.log('  The worst case measured is ' +
      `${results[0].label} at ${results[0].worst.ms.toFixed(1)} ms (${results[0].stage}).`);
  } else {
    for (const r of superlinear) {
      console.log(`  SUPERLINEAR  ${r.stage} / ${r.label}: sustained ${r.sustained.toFixed(2)}`);
      console.log('    ' + r.rows.map((x) => `${x.n}:${x.ms.toFixed(1)}ms`).join('  '));
    }
    for (const r of slow) {
      console.log(`  SLOW  ${r.stage} / ${r.label}: ${r.worst.ms.toFixed(1)} ms at ${r.worst.n}`);
    }
  }
  console.log();
}

main();
