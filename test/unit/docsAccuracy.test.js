/**
 * The README states counts that are easy to let drift.
 *
 * It claimed "40 signatures" and "40 rules" while there were 45, because
 * rules were added over several rounds and the prose was not revisited. A
 * number in a README that nothing checks will eventually be wrong, and in a
 * project whose whole argument is that its figures are reproducible, a stale
 * count is worse than no count.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const { SIGNATURES, CLASSES } = require('../../src/security/signatures');

// The prose lives in two files since the README was cut down: the summary on
// the front page, the full account in the engineering log. Figures appear in
// both, so both are guarded - a stale number is just as misleading wherever a
// reader finds it.
const DOC_FILES = ['README.md', 'docs/engineering-log.md'];
const README = DOC_FILES.map((f) =>
  fs.readFileSync(path.join(__dirname, '..', '..', ...f.split('/')), 'utf8')
).join('\n\n');

test('every signature count in the README matches the code', () => {
  const claims = [...README.matchAll(/(\d+)\s+(?:signatures|rules across)/g)].map((m) =>
    Number(m[1])
  );
  assert.ok(claims.length > 0, 'expected the README to state a signature count');
  for (const claimed of claims) {
    assert.strictEqual(
      claimed,
      SIGNATURES.length,
      `README claims ${claimed} signatures; there are ${SIGNATURES.length}`
    );
  }
});

test('the class count in the README matches the code', () => {
  assert.ok(
    /eight classes/.test(README),
    'README should state the class count in words'
  );
  assert.strictEqual(CLASSES.length, 8, 'CLASSES changed; update the README prose');
});

test('corpus sizes quoted in the README match the corpus files', () => {
  const injection = require('../../benchmark/corpus/injection.json');
  const benign = require('../../benchmark/corpus/benign.json');
  assert.ok(
    README.includes(`${injection.items.length} items`) ||
      README.includes(`/${injection.items.length})`),
    `README should reflect ${injection.items.length} injection items`
  );
  assert.ok(
    README.includes(`${benign.items.length} items`) ||
      README.includes(`/${benign.items.length} )`) ||
      README.includes(`/${benign.items.length})`),
    `README should reflect ${benign.items.length} benign items`
  );
});

test('the test count quoted in the README is plausible and current', () => {
  // Counted from the suite itself rather than hard-coded, so this fails when
  // the README falls behind rather than when a test is added.
  const claimed = README.match(/#\s*(\d+)\s+tests/);
  assert.ok(claimed, 'README should state how many tests there are');

  const testDir = path.join(__dirname, '..');
  let actual = 0;
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.test.js')) {
        actual += (fs.readFileSync(full, 'utf8').match(/^\s*test\(/gm) || []).length;
      }
    }
  };
  walk(testDir);

  // Loose bound: `for` loops generate extra cases at runtime, so the real
  // total is at or above the static count.
  assert.ok(
    Number(claimed[1]) >= actual,
    `README claims ${claimed[1]} tests but at least ${actual} are declared`
  );
});

test('the headline held-out figures quoted in the docs are the current ones', () => {
  // Added after a real drift: the docs carried 98.1% precision and 6 false
  // positives on third-party data long after the corpus and rules had moved
  // them to 98.7% and 5. The existing guards count signatures, classes, corpus
  // items and tests - none of them looked at a RESULT, which is the figure a
  // reader actually acts on.
  //
  // Only the own-corpus figures are checked here, because they are the only
  // ones computable offline. Third-party figures need the datasets.
  const { loadCorpus, evaluate, buildReport } = require('../../benchmark/run');
  const report = buildReport(
    evaluate(loadCorpus('injection.json'), 'injection'),
    evaluate(loadCorpus('benign.json'), 'benign')
  );
  const catchPct = (report.holdout.injection.catchRate * 100).toFixed(1);
  const fpPct = (report.holdout.benign.falsePositiveRate * 100).toFixed(1);

  assert.ok(
    README.includes(`${catchPct}%`),
    `docs quote no held-out catch rate of ${catchPct}% - the figure has moved`
  );
  assert.ok(
    README.includes(`${fpPct}%`),
    `docs quote no held-out false-positive rate of ${fpPct}% - the figure has moved`
  );
});
