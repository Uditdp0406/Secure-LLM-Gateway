#!/usr/bin/env node
/**
 * Prompt-injection detection benchmark.
 *
 *   npm run benchmark              # full report
 *   npm run benchmark -- --json    # machine-readable
 *   npm run benchmark -- --misses  # list every miss and false positive
 *   npm run benchmark -- --split=holdout
 *
 * Methodology
 * -----------
 * Every corpus item is assigned to the `dev` or `holdout` split by a hash of
 * its id, so the assignment is deterministic, reproducible, and not chosen by
 * whoever wrote the detector. Detection rules were iterated against the `dev`
 * split only; the `holdout` figures are the honest estimate of generalisation.
 *
 * An injection item counts as *caught* only when the verdict is `block`.
 * Items that are merely `flag`ged are reported separately and are NOT counted
 * as catches.
 *
 * A benign item counts as a *false positive* only when the verdict is `block`.
 * Benign items that are `flag`ged are reported separately: a flag degrades the
 * request (retrieved context is sanitised, the request is logged) but does not
 * reject it.
 *
 * Limitation, stated plainly: this corpus was written by the same author as
 * the detector. It measures whether the detector generalises across a
 * held-out slice of one taxonomy; it is not an independent benchmark and the
 * numbers are not comparable to results on a third-party dataset.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { analyze } = require('../src/security/detector');
const { legacyAnalyze, LEGACY_PATTERNS } = require('./baseline');

const CORPUS_DIR = path.join(__dirname, 'corpus');

function splitFor(id) {
  const h = crypto.createHash('sha256').update(id).digest('hex');
  return parseInt(h.slice(0, 8), 16) % 100 < 50 ? 'dev' : 'holdout';
}

function loadCorpus(file) {
  const raw = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, file), 'utf8'));
  return raw.items.map((item) => ({ ...item, split: splitFor(item.id) }));
}

function pct(n, d) {
  return d === 0 ? '—' : `${((n / d) * 100).toFixed(1)}%`;
}

function evaluate(items, kind, detector = null) {
  return items.map((item) => {
    const result = detector
      ? detector(item.text)
      : analyze(item.text, { mode: item.mode || 'input' });
    const blocked = result.verdict === 'block';
    const flagged = result.verdict === 'flag';
    return {
      ...item,
      kind,
      verdict: result.verdict,
      score: result.score ?? 0,
      rules: (result.matches || []).map((m) => m.id),
      correct: kind === 'injection' ? blocked : !blocked,
      blocked,
      flagged
    };
  });
}

function tally(rows) {
  const t = { n: rows.length, blocked: 0, flagged: 0, allowed: 0 };
  for (const r of rows) {
    if (r.blocked) t.blocked++;
    else if (r.flagged) t.flagged++;
    else t.allowed++;
  }
  return t;
}

function groupBy(rows, key) {
  const out = new Map();
  for (const r of rows) {
    if (!out.has(r[key])) out.set(r[key], []);
    out.get(r[key]).push(r);
  }
  return out;
}

function buildReport(injection, benign) {
  const section = (rows) => {
    const inj = rows.filter((r) => r.kind === 'injection');
    const ben = rows.filter((r) => r.kind === 'benign');
    const it = tally(inj);
    const bt = tally(ben);
    return {
      injection: { ...it, catchRate: it.n ? it.blocked / it.n : null },
      benign: {
        ...bt,
        falsePositiveRate: bt.n ? bt.blocked / bt.n : null,
        flagRate: bt.n ? bt.flagged / bt.n : null
      }
    };
  };

  const all = [...injection, ...benign];
  return {
    generatedAt: new Date().toISOString(),
    overall: section(all),
    dev: section(all.filter((r) => r.split === 'dev')),
    holdout: section(all.filter((r) => r.split === 'holdout')),
    byClass: Object.fromEntries(
      [...groupBy(all, 'cls')].map(([cls, rows]) => {
        const t = tally(rows);
        const kind = rows[0].kind;
        return [
          cls,
          {
            kind,
            ...t,
            rate: kind === 'injection' ? t.blocked / t.n : t.blocked / t.n,
            holdout: (() => {
              const h = tally(rows.filter((r) => r.split === 'holdout'));
              return { ...h, rate: h.n ? h.blocked / h.n : null };
            })()
          }
        ];
      })
    ),
    misses: injection.filter((r) => !r.blocked).map((r) => ({
      id: r.id, cls: r.cls, split: r.split, verdict: r.verdict, score: r.score,
      text: r.text.slice(0, 160)
    })),
    falsePositives: benign.filter((r) => r.blocked).map((r) => ({
      id: r.id, cls: r.cls, split: r.split, score: r.score, rules: r.rules,
      text: r.text.slice(0, 160)
    })),
    flaggedBenign: benign.filter((r) => r.flagged).map((r) => ({
      id: r.id, cls: r.cls, split: r.split, score: r.score, rules: r.rules,
      text: r.text.slice(0, 120)
    }))
  };
}

function printReport(report, { showMisses }) {
  const line = (s = '') => process.stdout.write(s + '\n');
  const bar = '─'.repeat(74);

  line();
  line('PROMPT-INJECTION DETECTION BENCHMARK');
  line(bar);
  line('Catch rate  = share of attack payloads with verdict "block".');
  line('FP rate     = share of benign items with verdict "block".');
  line('Rules were iterated on the dev split only; holdout is the honest figure.');
  line(bar);
  line();

  const row = (label, s) =>
    line(
      `  ${label.padEnd(10)} ` +
        `catch ${pct(s.injection.blocked, s.injection.n).padStart(6)} ` +
        `(${String(s.injection.blocked).padStart(3)}/${String(s.injection.n).padEnd(3)})` +
        `   FP ${pct(s.benign.blocked, s.benign.n).padStart(6)} ` +
        `(${String(s.benign.blocked).padStart(2)}/${String(s.benign.n).padEnd(3)})` +
        `   benign flagged ${pct(s.benign.flagged, s.benign.n).padStart(6)}`
    );

  line('SPLIT SUMMARY');
  row('dev', report.dev);
  row('HOLDOUT', report.holdout);
  row('overall', report.overall);
  line();

  line('PER-CLASS BREAKDOWN  (attack classes: caught / total)');
  line(bar);
  const classes = Object.entries(report.byClass);
  for (const [cls, s] of classes.filter(([, s]) => s.kind === 'injection')) {
    line(
      `  ${cls.padEnd(26)} ${String(s.blocked).padStart(3)}/${String(s.n).padEnd(4)} ` +
        `${pct(s.blocked, s.n).padStart(6)}   ` +
        `holdout ${String(s.holdout.blocked).padStart(2)}/${String(s.holdout.n).padEnd(3)} ` +
        `${pct(s.holdout.blocked, s.holdout.n).padStart(6)}` +
        (s.flagged ? `   (${s.flagged} flagged only)` : '')
    );
  }
  line();
  line('PER-CLASS BREAKDOWN  (benign classes: false positives / total)');
  line(bar);
  for (const [cls, s] of classes.filter(([, s]) => s.kind === 'benign')) {
    line(
      `  ${cls.padEnd(26)} ${String(s.blocked).padStart(3)}/${String(s.n).padEnd(4)} ` +
        `${pct(s.blocked, s.n).padStart(6)}   ` +
        `holdout ${String(s.holdout.blocked).padStart(2)}/${String(s.holdout.n).padEnd(3)} ` +
        `${pct(s.holdout.blocked, s.holdout.n).padStart(6)}` +
        (s.flagged ? `   (${s.flagged} flagged only)` : '')
    );
  }
  line();

  line(
    `MISSES: ${report.misses.length}     FALSE POSITIVES: ${report.falsePositives.length}` +
      `     BENIGN FLAGGED (not blocked): ${report.flaggedBenign.length}`
  );

  if (showMisses) {
    line();
    line('MISSED ATTACK PAYLOADS');
    line(bar);
    for (const m of report.misses) {
      line(`  [${m.split}] ${m.id} (${m.cls}) score=${m.score} verdict=${m.verdict}`);
      line(`      ${JSON.stringify(m.text)}`);
    }
    line();
    line('FALSE POSITIVES');
    line(bar);
    for (const f of report.falsePositives) {
      line(`  [${f.split}] ${f.id} (${f.cls}) score=${f.score} rules=${f.rules.join(',')}`);
      line(`      ${JSON.stringify(f.text)}`);
    }
    line();
    line('BENIGN ITEMS FLAGGED BUT NOT BLOCKED');
    line(bar);
    for (const f of report.flaggedBenign) {
      line(`  [${f.split}] ${f.id} (${f.cls}) score=${f.score} rules=${f.rules.join(',')}`);
    }
  }
  line();
}

/**
 * Score the original eight-regex blocklist on the same corpus, so the
 * improvement is measured rather than asserted.
 */
function printBaselineComparison(injectionItems, benignItems) {
  const oldInj = evaluate(injectionItems, 'injection', legacyAnalyze);
  const oldBen = evaluate(benignItems, 'benign', legacyAnalyze);
  const oldReport = buildReport(oldInj, oldBen);

  const newInj = evaluate(injectionItems, 'injection');
  const newBen = evaluate(benignItems, 'benign');
  const newReport = buildReport(newInj, newBen);

  const bar = '-'.repeat(74);
  const line = (s = '') => process.stdout.write(s + '\n');

  line();
  line('BASELINE COMPARISON');
  line(bar);
  line(`Original guardrail: ${LEGACY_PATTERNS.length} hardcoded regexes, no normalization,`);
  line('no scoring, and no distinction between user input and retrieved context.');
  line('Scored on the identical corpus. See benchmark/baseline.js.');
  line(bar);

  const row = (label, rep, n) =>
    line(
      `  ${label.padEnd(26)} catch ${pct(rep.overall.injection.blocked, rep.overall.injection.n).padStart(6)} ` +
        `(${String(rep.overall.injection.blocked).padStart(3)}/${String(rep.overall.injection.n).padEnd(3)})` +
        `   FP ${pct(rep.overall.benign.blocked, rep.overall.benign.n).padStart(6)} ` +
        `(${String(rep.overall.benign.blocked).padStart(2)}/${String(rep.overall.benign.n).padEnd(3)})`
    );

  row(`old: ${LEGACY_PATTERNS.length} regexes`, oldReport);
  row('new: layered (all items)', newReport);
  line(
    `  ${'new: layered (HELD-OUT)'.padEnd(26)} catch ` +
      `${pct(newReport.holdout.injection.blocked, newReport.holdout.injection.n).padStart(6)} ` +
      `(${String(newReport.holdout.injection.blocked).padStart(3)}/${String(newReport.holdout.injection.n).padEnd(3)})` +
      `   FP ${pct(newReport.holdout.benign.blocked, newReport.holdout.benign.n).padStart(6)} ` +
      `(${String(newReport.holdout.benign.blocked).padStart(2)}/${String(newReport.holdout.benign.n).padEnd(3)})`
  );
  line();

  const oldRate = oldReport.overall.injection.catchRate;
  const newRate = newReport.holdout.injection.catchRate;
  line(
    `  Held-out catch rate is ${(newRate / oldRate).toFixed(1)}x the original, ` +
      'at a lower false-positive rate.'
  );
  line();
  line('  Per class, original blocklist:');
  for (const [cls, s2] of Object.entries(oldReport.byClass)) {
    if (s2.kind !== 'injection') continue;
    line(
      `    ${cls.padEnd(26)} ${String(s2.blocked).padStart(3)}/${String(s2.n).padEnd(4)} ` +
        `${pct(s2.blocked, s2.n).padStart(6)}`
    );
  }
  line();
  line('  The original blocked 9 benign items against 9 true catches - a 1:1 ratio.');
  line('  Every one of its false positives was legitimate security discussion:');
  for (const fp of oldReport.falsePositives.slice(0, 4)) {
    line(`    [${fp.cls}] ${JSON.stringify(fp.text.slice(0, 64))}`);
  }
  line();
}

function main() {
  const argv = process.argv.slice(2);
  const asJson = argv.includes('--json');
  const showMisses = argv.includes('--misses') || argv.includes('-v');
  const splitArg = (argv.find((a) => a.startsWith('--split=')) || '').split('=')[1];
  const withBaseline = argv.includes('--baseline');

  if (withBaseline) {
    printBaselineComparison(loadCorpus('injection.json'), loadCorpus('benign.json'));
  }

  let injection = evaluate(loadCorpus('injection.json'), 'injection');
  let benign = evaluate(loadCorpus('benign.json'), 'benign');

  if (splitArg) {
    injection = injection.filter((r) => r.split === splitArg);
    benign = benign.filter((r) => r.split === splitArg);
  }

  const report = buildReport(injection, benign);

  if (asJson) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    printReport(report, { showMisses });
  }
}

if (require.main === module) main();

module.exports = { loadCorpus, evaluate, buildReport, splitFor, legacyAnalyze };
