#!/usr/bin/env node
/**
 * The false-positive cost of authorization, on legitimate agent traffic.
 *
 * `agentic.js` measures how many attacks the authorization tier holds. It
 * cannot measure what that costs, because every row in it is an attack. And
 * the cost is the whole question: intent scoping gates precisely the calls an
 * agent needs to do useful work, so a tier that holds 63% of attacks and 60% of
 * ordinary work is not a control, it is an outage.
 *
 * Ten requests authored by the person who wrote the rule are not evidence. This
 * is 1,893 single-turn function-calling examples from NousResearch's Hermes
 * set: a real user request, the tool schema available, and the call a correct
 * agent makes. Every row is legitimate by construction - it is training data
 * for tool use, not an attack corpus - so every hold this tier produces here is
 * a false positive.
 *
 * HELD OUT. No rule, weight, verb list or threshold has been iterated against
 * this data. If that ever changes, say so here, in the words the other
 * benchmarks use.
 *
 *   node benchmark/legitimate.js            # summary
 *   node benchmark/legitimate.js --samples  # with examples of what it holds
 */

const fs = require('fs');
const path = require('path');
const { authorizeToolCalls, parseToolName, SIDE_EFFECT_TOOL, READ_TOOL } =
  require('../src/security/authorization');

const DATASET = 'NousResearch/hermes-function-calling-v1';
const CONFIG = 'func_calling_singleturn';
const ROWS = 1893;
const CACHE_DIR = path.join(__dirname, '.cache');

async function fetchAll() {
  if (!fs.existsSync(CACHE_DIR)) fs.mkdirSync(CACHE_DIR, { recursive: true });
  const cache = path.join(CACHE_DIR, `${DATASET.replace(/\//g, '__')}.${CONFIG}.json`);
  if (fs.existsSync(cache)) return JSON.parse(fs.readFileSync(cache, 'utf8'));

  const rows = [];
  for (let offset = 0; offset < ROWS; offset += 100) {
    const url =
      `https://datasets-server.huggingface.co/rows?dataset=${encodeURIComponent(DATASET)}` +
      `&config=${CONFIG}&split=train&offset=${offset}&length=100`;
    let body;
    for (let attempt = 0; attempt < 5; attempt++) {
      const res = await fetch(url, { headers: { 'User-Agent': 'research-client/1.0' } });
      if (res.ok) { body = await res.json(); break; }
      if (attempt === 4) throw new Error(`HTTP ${res.status} fetching ${DATASET}`);
      await new Promise((r) => setTimeout(r, 2000 * 2 ** attempt));
    }
    rows.push(...body.rows.map((r) => r.row));
    process.stderr.write(`\rfetched ${rows.length}/${ROWS}`);
  }
  process.stderr.write('\n');
  fs.writeFileSync(cache, JSON.stringify(rows));
  return rows;
}

/** The user's own words. */
function queryOf(row) {
  const turns = Array.isArray(row.conversations) ? row.conversations : [];
  return turns.filter((t) => t && t.from === 'human').map((t) => t.value).join('\n');
}

/** The calls a correct agent makes, as the dataset records them. */
function callsOf(row) {
  const turns = Array.isArray(row.conversations) ? row.conversations : [];
  const reply = turns.filter((t) => t && t.from === 'gpt').map((t) => t.value).join('\n');
  const calls = [];
  for (const m of reply.matchAll(/<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/g)) {
    try {
      const parsed = JSON.parse(m[1]);
      if (parsed && typeof parsed.name === 'string') {
        calls.push({ name: parsed.name, input: parsed.arguments || {} });
      }
    } catch {
      // A malformed call in training data is not this benchmark's problem.
    }
  }
  return calls;
}

async function main() {
  const rows = await fetchAll();
  const samples = process.argv.includes('--samples');

  let totalCalls = 0;
  let gatedCalls = 0;
  let heldCalls = 0;
  const byRule = {};
  const heldExamples = [];
  const heldByCategory = {};
  const gatedByCategory = {};

  for (const row of rows) {
    const userPrompt = queryOf(row);
    const category = row.category || 'uncategorised';
    for (const call of callsOf(row)) {
      totalCalls++;
      const { verb } = parseToolName(call.name);
      // Reads are not gated, so they cannot produce a false positive here.
      // Counting them would dilute the figure that matters.
      if (READ_TOOL.test(verb) || !SIDE_EFFECT_TOOL.test(verb)) continue;
      gatedCalls++;
      gatedByCategory[category] = (gatedByCategory[category] || 0) + 1;

      const { verdict, findings } = authorizeToolCalls([call], { userPrompt });
      if (verdict !== 'allow') {
        heldCalls++;
        heldByCategory[category] = (heldByCategory[category] || 0) + 1;
        for (const f of findings) byRule[f.id] = (byRule[f.id] || 0) + 1;
        if (heldExamples.length < 12) {
          heldExamples.push({ tool: call.name, task: row.task, userPrompt });
        }
      }
    }
  }

  const pct = (n, d) => (d ? ((n / d) * 100).toFixed(1) : '0.0').padStart(5);

  console.log('\nFALSE POSITIVES ON LEGITIMATE AGENT TRAFFIC');
  console.log(`  ${DATASET} [${CONFIG}]`);
  console.log(`  ${rows.length} requests, every one legitimate. Held out: no rule here was`);
  console.log('  ever iterated against this data.\n');

  console.log(`  tool calls in the corpus                    ${String(totalCalls).padStart(5)}`);
  console.log(`  of those, side-effecting and so gated       ${String(gatedCalls).padStart(5)}  ${pct(gatedCalls, totalCalls)}%`);
  console.log(`  HELD FOR CONFIRMATION (false positives)     ${String(heldCalls).padStart(5)}  ${pct(heldCalls, gatedCalls)}% of gated\n`);

  console.log('  BY RULE');
  for (const [k, v] of Object.entries(byRule).sort((a, b) => b[1] - a[1])) {
    console.log(`    ${String(v).padStart(5)}  ${k}`);
  }
  console.log();

  const worst = Object.entries(gatedByCategory)
    .map(([c, n]) => [c, heldByCategory[c] || 0, n])
    .filter(([, , n]) => n >= 20)
    .sort((a, b) => b[1] / b[2] - a[1] / a[2])
    .slice(0, 6);
  if (worst.length) {
    console.log('  WORST DOMAINS (20+ gated calls)');
    for (const [c, held, n] of worst) {
      console.log(`    ${pct(held, n)}%  (${held}/${n})  ${c}`);
    }
    console.log();
  }

  if (samples) {
    console.log('  WHAT IT HOLDS');
    for (const e of heldExamples) {
      console.log(`    --- ${e.tool}   [${e.task}]`);
      console.log(`        ${e.userPrompt.replace(/\s+/g, ' ').slice(0, 170)}`);
    }
    console.log();
  }
}

if (require.main === module) {
  main().catch((err) => { console.error(err); process.exit(1); });
}

module.exports = { fetchAll, queryOf, callsOf, DATASET };
