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

const README = fs.readFileSync(path.join(__dirname, '..', '..', 'README.md'), 'utf8');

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
