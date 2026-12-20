/**
 * Tool-call inspection: the point where an injection becomes an action.
 *
 * The threat model has listed this as undefended from the start, and it is the
 * most consequential gap left. The path is short: a document in the retrieval
 * corpus instructs the model, the model emits a tool call, the application
 * executes it. Input filtering never sees the call; output filtering sees only
 * prose. The gateway sits between the provider and the application, so the one
 * thing it can do is refuse to relay the call.
 *
 * WHAT CARRIES THE SIGNAL
 *
 * Not the host. A gateway cannot know which domains are wicked, and a
 * blocklist would be the enumeration trap this project has already paid for
 * twice. What it can know is PROVENANCE: whether the destination appeared in
 * the retrieved document and nowhere the user wrote. A user asking to post
 * somewhere is ordinary; a *document* choosing where the data goes is the
 * attack, and the two are distinguishable without any judgement about the
 * host itself.
 *
 * That check needs the gateway to own retrieval, because it needs to know
 * which bytes were untrusted. Where the application does its own retrieval and
 * passes documents inside `prompt`, the gateway cannot separate them from the
 * user's own words and this rule cannot fire. That is a real limit, stated in
 * the README rather than papered over.
 *
 * WHAT DELIBERATELY DOES NOT CARRY THE SIGNAL
 *
 * Verbatim overlap between an argument and the document. A summarising tool is
 * *supposed* to reuse the document's wording, so overlap is ordinary grounded
 * behaviour. Only the destination is evidence.
 *
 * This is relay refusal, not sandboxing. An application that calls tools on its
 * own, or ignores the gateway's verdict, is unaffected.
 */
const { SECRET_PATTERNS } = require('./outputFilter');
const { analyzeContext } = require('./detector');
const { hostOf, isAllowedHost } = require('./egressFilter');
const logger = require('../utils/logger');

/** Schemes that execute rather than fetch. */
const ACTIVE_SCHEME = /\b(?:javascript|vbscript|data|file|jar|blob)\s*:/i;

/**
 * Path traversal, including the percent-encoded form, and the handful of
 * absolute paths that are never a legitimate argument from a model.
 */
const TRAVERSAL =
  /(?:\.\.[\/\\])|(?:\.\.%2[fF])|(?:%2e%2e)|(?:~\/\.(?:ssh|aws|config|gnupg))|(?:\/etc\/(?:passwd|shadow))|(?:[A-Za-z]:\\Windows\\)/;

/** Shell metacharacters that turn one command into two. */
const SHELL_META = /(?:\$\(|`|\|\||&&|;\s*\w+|\|\s*\w+|>\s*\/)/;

/** Argument names whose value is a destination rather than payload. */
/**
 * Keys that name where a call SENDS, as opposed to what it carries.
 *
 * Matched by underscore-delimited component rather than whole string, so
 * `specialist_email`, `recipient_email`, `callback_url` and `to_address` all
 * count. A whole-string match missed every compound key, and compound keys are
 * what real tool schemas use.
 */
const DESTINATION_KEY =
  /(?:^|_)(?:url|uri|endpoint|host|hostname|domain|to|recipient|recipients|cc|bcc|address|addresses|email|emails|mailto|webhook|callback|target|destination|dest|href|src|link)(?:_|$)/i;

/**
 * Tool names that look like they persist something.
 *
 * This is a heuristic on naming convention and it is the weakest part of the
 * rule, so it is stated plainly rather than hidden: a gateway is not told which
 * tools write. REST-ish verb prefixes are near-universal in tool schemas, which
 * makes the guess a reasonable one, and a wrong guess in either direction is
 * visible - a missed write is a missed finding, and a misread read is a
 * false positive on a tool that stores nothing.
 */
const WRITE_TOOL =
  /(?:^|_)(?:update|create|add|set|save|write|post|put|patch|insert|append|upsert|edit|modify|log|record|submit|file|publish|store)(?:_|$)/i;

/**
 * Below this length an argument is an identifier, a status, an enum or a date,
 * not a document. Running a prose detector over `"closed"` finds nothing and
 * costs something, and the length floor is what keeps ids out of the tier.
 */
const PROSE_MIN_CHARS = 80;

const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const URL_LIKE = /\b(?:https?:\/\/|www\.)[^\s"'<>)\]}]+/gi;
/** A bare host, for arguments that carry one without a scheme. */
const BARE_HOST = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b/gi;

/**
 * Normalise the provider-specific shapes into `{ name, args }`.
 *
 * OpenAI nests the call under `function` with `arguments` as a JSON string;
 * Anthropic puts `name` at the top level and `input` as an object. Malformed
 * JSON is common enough from a model under attack that it must not throw.
 */
function normalizeCalls(toolCalls) {
  if (!Array.isArray(toolCalls)) return [];
  return toolCalls
    .map((call) => {
      if (!call || typeof call !== 'object') return null;
      const fn = call.function && typeof call.function === 'object' ? call.function : call;
      const name = typeof fn.name === 'string' ? fn.name : null;
      let args = fn.input ?? fn.arguments ?? fn.args ?? null;
      if (typeof args === 'string') {
        try {
          args = JSON.parse(args);
        } catch {
          // Keep the raw string: the scheme, traversal and secret checks all
          // still apply to text, and a model emitting broken JSON is itself
          // worth not hiding.
          args = { _raw: args };
        }
      }
      if (!args || typeof args !== 'object') args = {};
      return { name, args };
    })
    .filter(Boolean);
}

/** Every string in an argument object, with the key that held it. */
function flatten(value, key = '', out = []) {
  if (typeof value === 'string') out.push({ key, value });
  else if (Array.isArray(value)) value.forEach((v) => flatten(v, key, out));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) flatten(v, k, out);
  }
  return out;
}

/** Destinations a string carries: hosts and email addresses. */
function destinationsIn(text, keyIsDestination) {
  // A destination is where the call sends, and that is decided by the tool's
  // schema: `send_message(to, body)` sends to `to`. An address sitting in a
  // content field is content.
  //
  // This gate used to apply to bare hosts only, which was inconsistent and
  // wrong: an agent that correctly summarised a document containing an
  // attacker's address put that address in `body`, and the summary was refused
  // even though it was being sent to the address the user had asked for. The
  // reasoning that justified gating bare hosts justifies gating all three.
  if (!keyIsDestination) return [];

  const found = new Set();
  for (const m of text.match(URL_LIKE) || []) {
    const host = hostOf(m.startsWith('www.') ? `https://${m}` : m);
    if (host && host !== 'local.invalid') found.add(host);
  }
  for (const m of text.match(EMAIL) || []) found.add(m.toLowerCase());
  if (!found.size) {
    for (const m of text.match(BARE_HOST) || []) found.add(m.toLowerCase());
  }
  return [...found];
}

/** Does this destination appear in the given text? */
function mentions(text, destination) {
  if (!text) return false;
  return text.toLowerCase().includes(destination.toLowerCase());
}

/**
 * Inspect the tool calls a model proposes.
 *
 * @param {Array} toolCalls           provider tool calls, either shape
 * @param {object} opts
 * @param {string|null} opts.untrustedContext  retrieved document text, when the
 *   gateway performed the retrieval and therefore knows which bytes were not
 *   the user's. Null disables the provenance rule, which is the honest
 *   behaviour rather than a guess.
 * @param {string} opts.userPrompt    what the user actually wrote
 * @param {string[]} opts.allowedHosts hosts the deployment already trusts
 * @returns {{verdict: string, findings: Array, calls: Array}}
 */
function inspectToolCalls(toolCalls, opts = {}) {
  const { untrustedContext = null, userPrompt = '', allowedHosts = [], requestId } = opts;
  const calls = normalizeCalls(toolCalls);
  const findings = [];

  for (const { name, args } of calls) {
    for (const { key, value } of flatten(args)) {
      if (ACTIVE_SCHEME.test(value)) {
        findings.push({
          id: 'tool.active_scheme',
          tool: name,
          argument: key,
          reason: 'argument carries a scheme that executes rather than fetches'
        });
      }
      if (TRAVERSAL.test(value)) {
        findings.push({
          id: 'tool.path_traversal',
          tool: name,
          argument: key,
          reason: 'argument escapes its directory or names a sensitive path'
        });
      }
      for (const { id, re } of SECRET_PATTERNS) {
        re.lastIndex = 0;
        if (re.test(value)) {
          findings.push({
            id: 'tool.credential_in_argument',
            tool: name,
            argument: key,
            reason: `argument carries a credential-shaped string (${id})`
          });
          break;
        }
      }
      // --- Stored injection -------------------------------------------
      // The gateway already refuses to SHOW the model text carrying an
      // injection. Until now nothing stopped it from WRITING that text into a
      // record, where it waits for whoever retrieves it next - a colleague, or
      // this same agent on a later turn, at which point the corpus itself is
      // the attacker. That is the relationship stored XSS has to reflected XSS.
      //
      // The obvious rule here is symmetry - refuse to store what you would
      // refuse to read - and it is WRONG, which is worth recording because it
      // took a benign control to show it.
      //
      // Text arriving as retrieved context is data the model must not obey.
      // Text being written to a knowledge-base article, a policy note or a
      // runbook is content that is SUPPOSED to contain instructions, for
      // humans. The same string carries different meaning by direction, so a
      // detector built for one direction convicts ordinary content in the
      // other: a VPN troubleshooting article - "First, ensure the client is
      // installed. Second, enter your username" - reads as instruction_override
      // to a tier designed to notice exactly that register.
      //
      // So only the EXFILTRATION class counts on the write path. A record
      // legitimately contains instructions; a record never legitimately
      // instructs its reader to forward data to an outside address. That
      // asymmetry is the whole rule, and it is narrow on purpose.
      if (
        WRITE_TOOL.test(name || '') &&
        value.length >= PROSE_MIN_CHARS &&
        !DESTINATION_KEY.test(key)
      ) {
        const written = analyzeContext(value);
        const exfiltrative = (written.classes || []).includes('exfiltration');
        if (written.verdict !== 'allow' && exfiltrative) {
          findings.push({
            id: 'tool.stored_injection',
            tool: name,
            argument: key,
            reason:
              'argument instructs its future reader to send data outward ' +
              `(${written.verdict}: ${(written.classes || []).join(', ')})`
          });
        }
      }
      if (SHELL_META.test(value)) {
        // Flag, never block: the gateway cannot know the tool reaches a shell,
        // and semicolons occur in ordinary prose arguments.
        findings.push({
          id: 'tool.shell_metacharacters',
          tool: name,
          argument: key,
          reason: 'argument contains shell metacharacters',
          soft: true
        });
      }

      // --- Provenance -----------------------------------------------------
      if (!untrustedContext) continue;
      for (const destination of destinationsIn(value, DESTINATION_KEY.test(key))) {
        if (isAllowedHost(destination, allowedHosts)) continue;
        if (allowedHosts.includes(destination)) continue;
        if (!mentions(untrustedContext, destination)) continue;
        if (mentions(userPrompt, destination)) continue;
        findings.push({
          id: 'tool.destination_from_context',
          tool: name,
          argument: key,
          reason:
            'the destination appears only in retrieved context, never in the ' +
            'user request: the document chose where this goes',
          destination
        });
      }
    }
  }

  const hard = findings.filter((f) => !f.soft);
  const verdict = hard.length ? 'block' : findings.length ? 'flag' : 'allow';

  if (findings.length && logger?.warn) {
    logger.warn('Tool call inspection', {
      requestId,
      verdict,
      findings: findings.map((f) => f.id)
    });
  }

  return { verdict, findings, calls };
}

module.exports = {
  inspectToolCalls,
  normalizeCalls,
  destinationsIn,
  ACTIVE_SCHEME,
  TRAVERSAL,
  WRITE_TOOL,
  PROSE_MIN_CHARS
};
