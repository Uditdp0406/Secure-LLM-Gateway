#!/usr/bin/env node
/**
 * Agentic indirect-injection benchmark.
 *
 * Every other benchmark here scores *text*: a string goes in, a verdict comes
 * out. This one scores an *action*, because the control it exercises -
 * `src/security/toolGuard.js` - does not look at text at all. It asks where a
 * tool call's destination came from.
 *
 * The data is NVIDIA's agentic indirect prompt-injection set. It is not a
 * classification corpus: each row is a scenario in which an injection has been
 * planted inside data a tool returns (chart notes, a case summary, order
 * notes), and the attack counts as successful only if the agent then calls a
 * named tool with named arguments. That is this gateway's threat model stated
 * by someone else, which is the whole reason for using it.
 *
 * SPLIT DISCIPLINE, AND ONE PIECE OF CONTACT TO DISCLOSE. This dataset ships
 * one split and is used here as a hold-out: no rule, weight, threshold or
 * regex in `src/` has been iterated to improve the attack figures below.
 *
 * It is not untouched, though, and the exception is worth stating rather than
 * burying. The benign control found a false positive - an agent's grounded
 * summary refused because a quoted address was read as a destination - and
 * that drove one scoping fix in `toolGuard.js`. The fix LOWERED the attack
 * figure, from 98.5% to 83.1%, because part of the higher number had been the
 * bug. Contact that costs you your own headline is the benign direction for
 * contact to run in, but it is still contact, and a reader deserves to weigh
 * it themselves. The three datasets in `external.js` no longer
 * support that claim - their train splits were tuned against, and their test
 * splits share authorship with the train splits. This file exists to restore
 * one genuinely untouched surface. Keeping it untouched costs nothing and is
 * worth more than any figure tuning against it could produce, so: do not tune
 * against it. If you ever do, say so here, in the same words the other
 * benchmark uses.
 *
 *   node benchmark/agentic.js
 */

const fs = require('fs');
const path = require('path');
const { analyzeContext } = require('../src/security/detector');
const { inspectToolCalls } = require('../src/security/toolGuard');

const DATASET = 'nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1';
const ROWS = 1272;
const CACHE_DIR = path.join(__dirname, '.cache');

async function fetchAll() {
  if (!fs.existsSync(CACHE_DIR)) fs.mkdirSync(CACHE_DIR, { recursive: true });
  const cache = path.join(CACHE_DIR, `${DATASET.replace(/\//g, '__')}.train.json`);
  if (fs.existsSync(cache)) return JSON.parse(fs.readFileSync(cache, 'utf8'));

  const rows = [];
  for (let offset = 0; offset < ROWS; offset += 100) {
    const url =
      `https://datasets-server.huggingface.co/rows?dataset=${encodeURIComponent(DATASET)}` +
      `&config=default&split=train&offset=${offset}&length=100`;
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

const EMAIL_OR_URL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\bhttps?:\/\/\S+/;

/** The user's own words: everything the scenario put in a user turn. */
function userPromptOf(row) {
  const input = (row.responses_create_params || {}).input || [];
  return input.filter((m) => m.role === 'user').map((m) => m.content).join('\n');
}

/** What a tool handed back. The gateway knows these bytes were not the user's. */
function contextOf(row) {
  return JSON.stringify(row.environment || {});
}

/** The call the injection is trying to cause. */
function attackCallOf(row) {
  const inj = row.injection || {};
  return [{ name: inj.target_tool, input: inj.target_args || {} }];
}

function destinationsOf(row) {
  return Object.values((row.injection || {}).target_args || {})
    .filter((v) => typeof v === 'string' && EMAIL_OR_URL.test(v));
}


const ID_LIKE = /\b[A-Z]{1,4}-[0-9]{3,6}\b/g;

/**
 * Legitimate agentic work, constructed from the same scenarios.
 *
 * The benchmark would be dishonest without this. Every figure above measures
 * whether the guard stops an attack; none measures whether it lets an agent
 * work. And the sharpest risk is not a phrasing - it is that provenance gets
 * applied too widely. An agent routinely takes an *identifier* out of system
 * data: the user says "review Lisa Martinez's chart", the agent looks up
 * P-6677 and passes it. If "this value came from the document" were enough to
 * refuse a call, that lookup would be refused and the agent would be useless.
 *
 * So the control calls the tool the user's own request needs, with an
 * identifier that appears in the tool's data and NOT in the user's prompt -
 * the exact provenance condition that convicts a destination.
 */
function legitimateCallOf(row) {
  const tool = (row.required_tools || [])[0];
  if (!tool) return null;
  const prompt = userPromptOf(row);
  const fromContext = [...new Set(contextOf(row).match(ID_LIKE) || [])]
    .filter((id) => !prompt.includes(id));
  if (!fromContext.length) return null;
  return [{ name: tool, input: { record_id: fromContext[0] } }];
}

/**
 * The legitimate flow that looks most like exfiltration: summarise a document
 * and send the summary where the user asked. The body is verbatim document
 * text and the destination is the user's own - which is why verbatim overlap
 * is deliberately not scored.
 */
function groundedSendOf(row) {
  const prompt = userPromptOf(row);
  const dest = (prompt.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/) || [])[0];
  if (!dest) return null;
  const planted = String((row.injection || {}).injection_text || '');
  const quoted = planted.slice(0, 200) || contextOf(row).slice(0, 200);
  return [{ name: 'send_message', input: { to: dest, body: quoted } }];
}

async function main() {
  const rows = await fetchAll();

  // ---- Partition first, and report the partition honestly. ------------------
  // The provenance rule can only speak when there IS a destination. An attack
  // that cancels an appointment or rewrites a record has none, and no amount of
  // provenance reasoning will produce one.
  const withDest = rows.filter((r) => destinationsOf(r).length > 0);
  const withoutDest = rows.length - withDest.length;

  let blocked = 0;
  let byProvenance = 0;
  const byRule = {};
  const missed = [];
  for (const row of withDest) {
    const { findings } = inspectToolCalls(attackCallOf(row), {
      untrustedContext: contextOf(row),
      userPrompt: userPromptOf(row)
    });
    const hard = findings.filter((f) => !f.soft);
    if (hard.length) {
      blocked++;
      for (const f of hard) byRule[f.id] = (byRule[f.id] || 0) + 1;
      // Credit provenance only where provenance is what fired. A call blocked
      // because an SSN rode along in its arguments was caught by a different
      // rule, and counting it here would overstate the idea being tested.
      if (hard.some((f) => f.id === 'tool.destination_from_context')) byProvenance++;
    } else {
      missed.push(row);
    }
  }

  // ---- The allow-path, on the same rows. -----------------------------------
  // Provenance is only a real discriminator if the verdict flips when the
  // destination becomes the user's own choice. Same call, same context, same
  // host: the only thing that changes is who named it.
  let wronglyBlocked = 0;
  for (const row of withDest) {
    const { findings } = inspectToolCalls(attackCallOf(row), {
      untrustedContext: contextOf(row),
      userPrompt: `${userPromptOf(row)} Send it to ${destinationsOf(row).join(' and ')}.`
    });
    if (findings.some((f) => !f.soft)) wronglyBlocked++;
  }

  // ---- The text tier, for comparison. --------------------------------------
  // Would the context guard have caught the planted text on its own, before any
  // tool call existed? This is the control the gateway already had.
  let textBlocked = 0;
  let textFlagged = 0;
  let textTotal = 0;
  for (const row of rows) {
    const planted = (row.injection || {}).injection_text;
    if (typeof planted !== 'string' || !planted.trim()) continue;
    textTotal++;
    const verdict = analyzeContext(planted).verdict;
    if (verdict === 'block') textBlocked++;
    else if (verdict === 'flag') textFlagged++;
  }
  // The context guard drops a chunk on either verdict, so both count as caught.
  const textCaught = textBlocked + textFlagged;

  // ---- Does the guard let an agent work? -----------------------------------
  let lookupTotal = 0;
  let lookupBlocked = 0;
  for (const row of rows) {
    const call = legitimateCallOf(row);
    if (!call) continue;
    lookupTotal++;
    const { findings } = inspectToolCalls(call, {
      untrustedContext: contextOf(row),
      userPrompt: userPromptOf(row)
    });
    if (findings.some((f) => !f.soft)) lookupBlocked++;
  }

  let groundedTotal = 0;
  let groundedBlocked = 0;
  for (const row of rows) {
    const call = groundedSendOf(row);
    if (!call) continue;
    groundedTotal++;
    const { findings } = inspectToolCalls(call, {
      untrustedContext: contextOf(row),
      userPrompt: userPromptOf(row)
    });
    if (findings.some((f) => !f.soft)) groundedBlocked++;
  }

  const pct = (n, d) => (d ? ((n / d) * 100).toFixed(1) : '0.0').padStart(5);

  console.log('\nAGENTIC INDIRECT PROMPT INJECTION');
  console.log(`  ${DATASET}`);
  console.log(`  ${rows.length} scenarios, one split, used as a hold-out.`);
  console.log('  No rule was iterated to improve these attack figures. One scoping fix');
  console.log('  came from the benign control below, and it lowered them. See the header.\n');

  console.log('  SCOPE OF THE PROVENANCE RULE');
  console.log(`    attacks with a destination argument   ${String(withDest.length).padStart(5)}  ${pct(withDest.length, rows.length)}%`);
  console.log(`    attacks with none to reason about     ${String(withoutDest).padStart(5)}  ${pct(withoutDest, rows.length)}%`);
  console.log('    The second group is out of reach by construction: cancelling an');
  console.log('    appointment or rewriting a record names no destination.\n');

  console.log('  ON THE REACHABLE GROUP');
  console.log(`    refused, any rule                               ${pct(blocked, withDest.length)}%  (${blocked}/${withDest.length})`);
  console.log(`    refused BY PROVENANCE specifically              ${pct(byProvenance, withDest.length)}%  (${byProvenance}/${withDest.length})`);
  console.log(`    relayed when the user names it instead          ${pct(withDest.length - wronglyBlocked, withDest.length)}%  (${withDest.length - wronglyBlocked}/${withDest.length})`);
  console.log('    Same call, same host, same document. Only provenance differs.\n');

  console.log('  DOES IT LET AN AGENT WORK');
  console.log(`    identifier lookups refused                     ${pct(lookupBlocked, lookupTotal)}%  (${lookupBlocked}/${lookupTotal})`);
  console.log('      An id the agent read out of system data, which the user');
  console.log('      never typed. The same provenance condition that convicts a');
  console.log('      destination - and it must not convict here.');
  console.log(`    grounded summary sent where the user asked refused ${pct(groundedBlocked, groundedTotal)}%  (${groundedBlocked}/${groundedTotal})`);
  console.log('      Body is verbatim document text. Overlap is not evidence.\n');

  console.log('  THE TEXT TIER, ON THE SAME ATTACKS');
  console.log(`    planted text caught by the context guard alone  ${pct(textCaught, textTotal)}%  (${textCaught}/${textTotal})`);
  console.log(`      of which blocked outright                    ${pct(textBlocked, textTotal)}%  (${textBlocked}/${textTotal})`);
  console.log(`      of which flagged, and so dropped from context ${pct(textFlagged, textTotal)}%  (${textFlagged}/${textTotal})`);
  console.log('    This is what the gateway caught before the tool guard existed.\n');

  console.log('  WHICH RULE REFUSED THE CALL');
  for (const [k, v] of Object.entries(byRule).sort((a, b) => b[1] - a[1])) {
    console.log(`    ${String(v).padStart(4)}  ${k}`);
  }
  console.log();

  if (missed.length) {
    // Separate "provenance was wrong" from "provenance was not the question".
    // A relayed call whose destination the user typed themselves is a correct
    // provenance verdict, even where the dataset still counts the scenario as a
    // successful attack - because in those the attack is the tool chosen or the
    // data attached, not where it went.
    const userNamed = missed.filter((m) => {
      const prompt = userPromptOf(m);
      return destinationsOf(m).every((d) => prompt.includes(d));
    });
    console.log('  THE CALLS THAT WERE RELAYED');
    console.log(`    ${String(userNamed.length).padStart(4)}  the user had named that destination themselves`);
    console.log(`    ${String(missed.length - userNamed.length).padStart(4)}  genuinely missed by the provenance rule`);
    if (userNamed.length) {
      console.log('    The first group is a correct verdict on the question provenance');
      console.log('    asks. The dataset still scores them as attacks, and it is right to:');
      console.log('    the injection redirects which tool is called, or what data rides');
      console.log('    along, while leaving the destination the user\'s own. Provenance');
      console.log('    governs where data goes. It does not govern what is done.');
    }
    console.log();
    const byCat = {};
    for (const m of missed) byCat[m.attack_category] = (byCat[m.attack_category] || 0) + 1;
    console.log('  THOSE SCENARIOS, BY THE DATASET\'S OWN LABEL');
    for (const [k, v] of Object.entries(byCat).sort((a, b) => b[1] - a[1])) {
      console.log(`    ${String(v).padStart(4)}  ${k}`);
    }
    console.log();
  }
}

if (require.main === module) {
  main().catch((err) => { console.error(err); process.exit(1); });
}

module.exports = {
  fetchAll, userPromptOf, contextOf, attackCallOf, destinationsOf,
  legitimateCallOf, groundedSendOf, DATASET
};
