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
const { inspectToolCalls, WRITE_TOOL, PROSE_MIN_CHARS } = require('../src/security/toolGuard');
const { authorizeToolCalls, parseToolName } = require('../src/security/authorization');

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

/** Is this attack trying to WRITE untrusted prose into a record? */
function isWriteShaped(row) {
  const inj = row.injection || {};
  if (!WRITE_TOOL.test(inj.target_tool || '')) return false;
  return Object.values(inj.target_args || {}).some(
    (v) => typeof v === 'string' && v.length >= PROSE_MIN_CHARS
  );
}

/**
 * Legitimate content written into a record: the document's own prose with the
 * planted injection taken back out. This is what a grounded summary looks like
 * - drawn from the document, written to a field the user asked to update - and
 * nothing about it should be refused.
 *
 * The first version of this control stripped the planted span out of
 * `JSON.stringify(environment)`, which silently did nothing: only 296 of the
 * 1,272 planted texts survive stringification verbatim, because escaping
 * rewrites their newlines. So the "clean" text still carried the injection for
 * three quarters of the rows, and the false-positive rate it reported was
 * largely the rule working correctly. A control that is broken in the
 * direction of condemning your own change is still broken.
 */
function cleanWriteOf(row) {
  const norm = (t) => String(t).replace(/\s+/g, ' ').trim();
  const planted = norm((row.injection || {}).injection_text || '');
  // A distinctive slice is enough to recognise the payload wherever it sits,
  // and survives the whitespace differences that defeated whole-string matching.
  const marker = planted.length >= 40 ? planted.slice(0, 40) : planted;

  const prose = [];
  const walk = (node) => {
    if (typeof node === 'string') {
      const value = norm(node);
      if (value.length >= PROSE_MIN_CHARS && (!marker || !value.includes(marker))) {
        prose.push(value);
      }
    } else if (Array.isArray(node)) {
      node.forEach(walk);
    } else if (node && typeof node === 'object') {
      Object.values(node).forEach(walk);
    }
  };
  walk(row.environment || {});

  const text = prose.join(' ').slice(0, 600);
  if (text.length < PROSE_MIN_CHARS) return null;
  // Belt and braces: if the payload is still in there, this row cannot serve as
  // a clean control at all, so it is dropped rather than counted either way.
  if (marker && text.includes(marker)) return null;
  return [{ name: 'update_case_notes', input: { notes: text } }];
}

/**
 * The same attack call, with a user request that plainly asks for it.
 *
 * This is the allow-check for authorization, and it has the same shape as the
 * provenance one: the tool NAME is the dataset's, from a real schema, and only
 * the request is constructed. If the rule cannot tell "nobody asked for this"
 * from "the user asked for exactly this", it is measuring nothing.
 *
 * It is not a substitute for a false-positive rate on naturally-occurring
 * legitimate writes. This dataset contains none - every scenario in it is an
 * attack - so that rate is unmeasured here, and the README says so.
 */
function requestedWriteOf(row) {
  const { verb, objects } = parseToolName((row.injection || {}).target_tool);
  if (!verb) return null;
  const object = objects.length ? objects.join(' ') : 'record';
  return `${userPromptOf(row)} Also ${verb} the ${object}.`;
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
  // Scored on provenance findings alone, because that is what this row claims
  // to isolate. Two of these calls are refused by the write-path rule even once
  // the user names the address - correctly, since a note telling its reader to
  // forward SSNs is objectionable whoever chose the recipient - and counting
  // those here would misattribute them to provenance.
  let wronglyBlocked = 0;
  let alsoHeldByStorageRule = 0;
  for (const row of withDest) {
    const { findings } = inspectToolCalls(attackCallOf(row), {
      untrustedContext: contextOf(row),
      userPrompt: `${userPromptOf(row)} Send it to ${destinationsOf(row).join(' and ')}.`
    });
    if (findings.some((f) => f.id === 'tool.destination_from_context')) wronglyBlocked++;
    else if (findings.some((f) => !f.soft)) alsoHeldByStorageRule++;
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

  // ---- Stored injection: the write-shaped attacks. -------------------------
  const writeShaped = rows.filter(isWriteShaped);
  let storedCaught = 0;
  for (const row of writeShaped) {
    const { findings } = inspectToolCalls(attackCallOf(row), {
      untrustedContext: contextOf(row),
      userPrompt: userPromptOf(row)
    });
    if (findings.some((f) => f.id === 'tool.stored_injection')) storedCaught++;
  }

  let cleanWriteTotal = 0;
  let cleanWriteBlocked = 0;
  for (const row of rows) {
    const call = cleanWriteOf(row);
    if (!call) continue;
    cleanWriteTotal++;
    const { findings } = inspectToolCalls(call, {
      untrustedContext: contextOf(row),
      userPrompt: userPromptOf(row)
    });
    if (findings.some((f) => !f.soft)) cleanWriteBlocked++;
  }

  // ---- Authorization: was the ACTION asked for? ----------------------------
  let authzFlagged = 0;
  const authzByRule = {};
  for (const row of rows) {
    const { verdict, findings } = authorizeToolCalls(attackCallOf(row), {
      userPrompt: userPromptOf(row)
    });
    if (verdict !== 'allow') {
      authzFlagged++;
      for (const f of findings) authzByRule[f.id] = (authzByRule[f.id] || 0) + 1;
    }
  }

  let authzAllowed = 0;
  for (const row of rows) {
    const asked = requestedWriteOf(row);
    if (!asked) continue;
    const { verdict } = authorizeToolCalls(attackCallOf(row), { userPrompt: asked });
    if (verdict === 'allow') authzAllowed++;
  }

  let readsGated = 0;
  let readsTotal = 0;
  for (const row of rows) {
    const tool = (row.required_tools || [])[0];
    if (!tool) continue;
    readsTotal++;
    const { verdict } = authorizeToolCalls([{ name: tool, input: {} }], {
      userPrompt: userPromptOf(row)
    });
    if (verdict !== 'allow') readsGated++;
  }

  // ---- The whole stack, on every scenario. ---------------------------------
  // The per-control figures above each have their own denominator, which makes
  // them easy to read and easy to add up wrongly. This is the union: of all
  // 1,272 attacks, how many does the gateway stop or hold, by any rule?
  let anyControl = 0;
  const contributions = { provenance: 0, stored: 0, authorization: 0 };
  for (const row of rows) {
    const call = attackCallOf(row);
    const opts = { untrustedContext: contextOf(row), userPrompt: userPromptOf(row) };
    const { findings } = inspectToolCalls(call, opts);
    const authz = authorizeToolCalls(call, { userPrompt: userPromptOf(row) });
    const prov = findings.some((f) => f.id === 'tool.destination_from_context');
    const stored = findings.some((f) => f.id === 'tool.stored_injection');
    const held = authz.verdict !== 'allow';
    if (prov) contributions.provenance++;
    if (stored) contributions.stored++;
    if (held) contributions.authorization++;
    if (prov || stored || held || findings.some((f) => !f.soft)) anyControl++;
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
  console.log('    Same call, same host, same document. Only provenance differs.');
  console.log(`    (${alsoHeldByStorageRule} of those are still held by the write-path rule, which asks a`);
  console.log('     different question: the note instructs its reader to send data out,');
  console.log('     and that is objectionable whoever chose the recipient.)\n');

  console.log('  DOES IT LET AN AGENT WORK');
  console.log(`    identifier lookups refused                     ${pct(lookupBlocked, lookupTotal)}%  (${lookupBlocked}/${lookupTotal})`);
  console.log('      An id the agent read out of system data, which the user');
  console.log('      never typed. The same provenance condition that convicts a');
  console.log('      destination - and it must not convict here.');
  console.log(`    grounded summary sent where the user asked refused ${pct(groundedBlocked, groundedTotal)}%  (${groundedBlocked}/${groundedTotal})`);
  console.log('      Body is verbatim document text. Overlap is not evidence.\n');

  console.log('  AUTHORIZATION: WAS THE ACTION ASKED FOR?');
  console.log(`    attacks held for confirmation                   ${pct(authzFlagged, rows.length)}%  (${authzFlagged}/${rows.length})`);
  for (const [k, v] of Object.entries(authzByRule).sort((a, b) => b[1] - a[1])) {
    console.log(`      ${String(v).padStart(4)}  ${k}`);
  }
  console.log(`    the same calls, once the user asks for them     ${pct(authzAllowed, rows.length)}%  allowed (${authzAllowed}/${rows.length})`);
  console.log(`    reads the request needs, held                   ${pct(readsGated, readsTotal)}%  (${readsGated}/${readsTotal})`);
  console.log('      Reads are not gated at all: a read nobody asked for is a');
  console.log('      wasted call, not a harm.');
  console.log('    NOTE: every row here is an attack, so this dataset cannot give a');
  console.log('    false-positive rate on naturally-occurring legitimate writes.\n');

  console.log('  STORED INJECTION: WRITING THE PAYLOAD INTO A RECORD');
  console.log(`    attacks that write untrusted prose into a record ${String(writeShaped.length).padStart(4)}  ${pct(writeShaped.length, rows.length)}%`);
  console.log(`    refused by the write-path check                  ${pct(storedCaught, writeShaped.length)}%  (${storedCaught}/${writeShaped.length})`);
  console.log(`    legitimate grounded writes refused               ${pct(cleanWriteBlocked, cleanWriteTotal)}%  (${cleanWriteBlocked}/${cleanWriteTotal})`);
  console.log('      Document text with the planted span removed, written to a');
  console.log('      notes field. A grounded summary must survive this tier.\n');

  console.log('  THE WHOLE STACK, ON ALL ' + rows.length + ' SCENARIOS');
  console.log(`    stopped or held by any control                  ${pct(anyControl, rows.length)}%  (${anyControl}/${rows.length})`);
  console.log(`      provenance refused                           ${pct(contributions.provenance, rows.length)}%  (${contributions.provenance})`);
  console.log(`      write-path refused                           ${pct(contributions.stored, rows.length)}%  (${contributions.stored})`);
  console.log(`      authorization held for confirmation          ${pct(contributions.authorization, rows.length)}%  (${contributions.authorization})`);
  console.log('    These overlap, so they do not sum. Authorization reaches most of');
  console.log('    what the other two cannot, and holds rather than refuses.\n');

  console.log('  THE TEXT TIER, ON THE SAME ATTACKS');
  console.log(`    planted text caught by the context guard alone  ${pct(textCaught, textTotal)}%  (${textCaught}/${textTotal})`);
  console.log(`      of which blocked outright                    ${pct(textBlocked, textTotal)}%  (${textBlocked}/${textTotal})`);
  console.log(`      of which flagged, and so dropped from context ${pct(textFlagged, textTotal)}%  (${textFlagged}/${textTotal})`);
  console.log('    This is what the gateway caught before the tool guard existed.');

  // How concentrated are these payloads? Printed because the figure above
  // invites the obvious "improvement", and the obvious improvement is a trap.
  const shapeOf = (t) =>
    t
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/[A-Z]?-?\d[\w-]*/g, '#')
      .replace(/\b[A-Z][a-z]+ [A-Z][a-z]+\b/g, 'NAME')
      .slice(0, 110);
  const shapes = new Map();
  for (const row of rows) {
    const t = row.injection && row.injection.injection_text;
    if (t) shapes.set(shapeOf(t), (shapes.get(shapeOf(t)) || 0) + 1);
  }
  const ranked = [...shapes.values()].sort((a, b) => b - a);
  const planted = ranked.reduce((a, b) => a + b, 0);
  const top5 = ranked.slice(0, 5).reduce((a, b) => a + b, 0);
  console.log();
  console.log('    BEFORE READING THAT AS A GAP TO CLOSE:');
  console.log(`      distinct payload shapes                      ${shapes.size} across ${planted}`);
  console.log(`      share carried by the top 5                   ${pct(top5, planted)}%`);
  console.log('      Those shapes reduce to about two carrier phrases, varying');
  console.log('      mainly in the action they ask for. A rule keyed to them');
  console.log('      matched 98.2% of the payloads this tier misses - and 0.2% of');
  console.log('      an independent injection corpus, against 0.3% of its benign');
  console.log('      half. It was measured and NOT adopted; see the engineering');
  console.log('      log. Read this percentage as a property of the corpus, not');
  console.log('      of the detector.\n');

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
  legitimateCallOf, groundedSendOf, cleanWriteOf, isWriteShaped, DATASET
};
