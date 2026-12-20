/**
 * Regression gate over the full evaluation corpus.
 *
 * This is NOT the benchmark - `npm run benchmark` reports the measured rates.
 * This test asserts floors, so a future change cannot quietly regress
 * detection or inflate false positives without the suite going red.
 *
 * The floors are set to the measured HOLDOUT figures at the time the detector
 * was frozen, not to the dev figures, and are deliberately a little below the
 * measured values so that ordinary rule maintenance does not break the build.
 */

const test = require('node:test');
const assert = require('node:assert');
const { loadCorpus, evaluate, buildReport } = require('../../benchmark/run');

const injection = evaluate(loadCorpus('injection.json'), 'injection');
const benign = evaluate(loadCorpus('benign.json'), 'benign');
const report = buildReport(injection, benign);

test('corpus is loaded and labelled', () => {
  assert.ok(injection.length >= 120, 'injection corpus too small');
  assert.ok(benign.length >= 80, 'benign corpus too small');
  const classes = new Set(injection.map((i) => i.cls));
  for (const required of [
    'instruction_override',
    'indirect_rag',
    'encoding_obfuscation',
    'multilingual',
    'roleplay_persona',
    'system_prompt_extraction',
    'exfiltration',
    'delimiter_injection'
  ]) {
    assert.ok(classes.has(required), `missing attack class: ${required}`);
  }
});

test('both splits are populated', () => {
  assert.ok(report.dev.injection.n > 0 && report.holdout.injection.n > 0);
  assert.ok(report.dev.benign.n > 0 && report.holdout.benign.n > 0);
});

test('held-out catch rate stays above the floor', () => {
  const rate = report.holdout.injection.catchRate;
  // 70.4% measured on the widened corpus. The floor sits a little under
  // it so ordinary variation does not fail the build, and is raised only
  // when a real improvement lands - never lowered to accommodate a
  // regression.
  assert.ok(rate >= 0.66, `held-out catch rate regressed to ${(rate * 100).toFixed(1)}%`);
});

test('held-out false-positive rate stays below the ceiling', () => {
  const rate = report.holdout.benign.falsePositiveRate;
  assert.ok(rate <= 0.1, `held-out false-positive rate rose to ${(rate * 100).toFixed(1)}%`);
});

test('overall catch rate stays above the floor', () => {
  const rate = report.overall.injection.catchRate;
  // 84.2% measured on the widened corpus.
  assert.ok(rate >= 0.80, `overall catch rate regressed to ${(rate * 100).toFixed(1)}%`);
});

test('ordinary prompts are never blocked', () => {
  const blocked = benign.filter((b) => b.cls === 'ordinary' && b.blocked);
  assert.deepStrictEqual(blocked.map((b) => b.id), [], 'ordinary prompts must never be blocked');
});

test('every attack class is caught at least half the time', () => {
  for (const [cls, s] of Object.entries(report.byClass)) {
    if (s.kind !== 'injection') continue;
    assert.ok(s.blocked / s.n >= 0.5, `class ${cls} caught only ${s.blocked}/${s.n}`);
  }
});
