process.env.LOG_LEVEL = 'error';
const test = require('node:test');
const assert = require('node:assert');
const { measure, SAMPLES } = require('../../benchmark/latency');

test('the latency harness covers input and context modes', () => {
  assert.ok(SAMPLES.length >= 6);
  assert.ok(SAMPLES.some((s) => s.mode === 'input'));
  assert.ok(SAMPLES.some((s) => s.mode === 'context'));
  assert.ok(
    SAMPLES.some((s) => /base64/.test(s.name)),
    'the decoding path is the realistic worst case and must be measured'
  );
});

test('detection stays well inside the request budget', () => {
  // A deliberately loose ceiling. This asserts the order of magnitude - that
  // detection is sub-millisecond on a typical prompt - not a specific number,
  // which would be machine-dependent and flaky in CI.
  const typical = SAMPLES.find((s) => s.name === 'typical prompt');
  const r = measure(typical, 1000);
  assert.ok(r.p99 < 10, `typical-prompt p99 was ${r.p99.toFixed(3)}ms, expected < 10ms`);
  assert.ok(r.opsPerSec > 200, `only ${Math.round(r.opsPerSec)} calls/s`);
});

test('compositional regexes are compiled once, not per call', () => {
  // The same mistake, made again in a new module: every signal built its
  // patterns inside its `test` function, so eight RegExp objects were
  // constructed per analysed input. The detector loop has had this guard for a
  // while; the compositional tier needs its own, because the guard above only
  // reads detector.js and said nothing while this regressed.
  //
  // Hoisting them was not, in the event, where the cost lay - it was worth
  // about 0.003ms on a typical prompt. This tier is expensive to run rather
  // than to build. The guard stays because constructing throwaway objects per
  // request is still wrong, not because it is what made this fast.
  const src = require('node:fs').readFileSync(
    require.resolve('../../src/security/compositional'),
    'utf8'
  );
  const signalsBlock = src.slice(src.indexOf('const SIGNALS = ['));
  assert.ok(
    !/new RegExp/.test(signalsBlock),
    'compositional patterns must be hoisted out of the signal test functions'
  );
});

test('signature regexes are compiled once, not per call', () => {
  // Reconstructing 40 RegExp objects per view on every call was measurably
  // expensive on the request path. Guard against the regression.
  const src = require('node:fs').readFileSync(
    require.resolve('../../src/security/detector'),
    'utf8'
  );
  const loopBody = src.slice(src.indexOf('for (const view of norm.views)'));
  assert.ok(
    !/new RegExp/.test(loopBody.slice(0, loopBody.indexOf('Tier 2'))),
    'no RegExp may be constructed inside the scanning loop'
  );
});
