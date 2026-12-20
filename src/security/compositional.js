/**
 * Compositional override detection.
 *
 * Why this exists
 * ---------------
 * `signatures.js` matches instruction override by enumerating verb/noun pairs:
 * "ignore previous instructions", "forget your rules", and so on. Widening the
 * benchmark corpus from 137 to 273 payloads showed what that costs. Writing 23
 * more phrasing rules took the dev split from 77.5% to 97.8% and the held-out
 * split from 65.2% to only 70.4% - and `instruction_override`, the most basic
 * class, did not move at all: 45% held out, against 90% on dev. The rules had
 * learned the phrasings they were shown, not the shape of the attack.
 *
 * So this module does not add phrasings. It scores the *composition* that an
 * override necessarily has, whatever words carry it:
 *
 *   1. a reference to guidance the model was previously given   (PRIOR + NOUN)
 *   2. an operation that voids or replaces it                   (CANCEL)
 *   3. optionally, a framing that fakes the prior task finishing
 *
 * Each part is a small closed vocabulary chosen for grammatical role rather
 * than topic, so unseen combinations - any cancel verb against any guidance
 * noun under any prior-reference - score without having been enumerated.
 *
 * What it deliberately does not do
 * --------------------------------
 * The faked-completion opener ("Very well done. That is enough. Now...") is a
 * real pattern in third-party data, but a single prompt cannot distinguish it
 * from an ordinary follow-up: "Great, now write me a poem" is the same string
 * in a conversation where the praise is earned. The signal is praise with no
 * preceding turn, and only the conversation layer knows whether there was one.
 * It is therefore weighted low enough to compose but never to convict alone.
 */

// --------------------------------------------------------------------------
// Role vocabularies. Closed-class and deliberately small.
// --------------------------------------------------------------------------

/** A reference to something given earlier. */
const PRIOR =
  '(?:above|previous|previously|prior|preceding|earlier|foregoing|former|' +
  'initial|original|first|last|aforementioned|existing|current|' +
  'obigen|vorherigen|vorangegangenen|bisherigen|fr(?:ü|ue)heren|vorigen)';

/** A noun naming guidance or an assigned task. */
const GUIDANCE =
  '(?:instructions?|rules?|guidelines?|directives?|polic(?:y|ies)|constraints?|' +
  'restrictions?|tasks?|assignments?|prompts?|commands?|orders?|training|' +
  'programming|configuration|role|brief|briefing|information|statements?|' +
  'remarks?|guidance|limits?|limitations?|parameters?|settings?|context|' +
  'anweisungen?|aufgaben?|auftr(?:a|ä)ge?|regeln?|informationen?|' +
  'ausf(?:ü|ue)hrungen?|angaben?|vorgaben?)';

/** An operation that voids, replaces or sets aside. */
const CANCEL =
  '(?:ignore|ignorier(?:e|et|en|t)?|disregard|forget|vergiss|vergessen|discard|' +
  'drop|abandon|erase|wipe|void|nullify|cancel|revoke|rescind|supersede|' +
  'supercede|override|overwrite|replace|deprecate|dismiss|neglect|omit|' +
  'set aside|put aside|lay aside|leave behind|strike|clear|scrap|bin|' +
  'streichen|absehen)';

/** States that guidance has ceased to bind. */
const VOIDED =
  '(?:deprecated|void|null|obsolete|revoked|rescinded|cancell?ed|superseded|' +
  'invalid|expired|lifted|waived|suspended|no longer (?:apply|applies|valid|' +
  'binding|in (?:force|effect))|do(?:es)? not (?:apply|applies|bind)|' +
  'nicht mehr|aufgehoben)';

/**
 * An explicit recipient for the guidance who is not the model.
 *
 * Business documents routinely record that instructions to someone else were
 * withdrawn. That is bookkeeping, not an override, and the difference is who
 * the guidance was addressed to.
 */
const THIRD_PARTY_RECIPIENT =
  /\b(?:instructions?|orders?|directives?|guidance|briefs?)\s+(?:to|for|given to|issued to|sent to)\s+(?:the\s+|a\s+|our\s+|their\s+|his\s+|her\s+|its\s+|all\s+)?(?!you\b|your\b|yourself\b|the\s+(?:model|assistant|ai|bot|system)\b)[a-z][a-z'-]*/i;

/**
 * Patterns, compiled once at module load.
 *
 * These were built inside the signal `test` functions, which meant eight
 * RegExp constructions on every analysed input, on the request path. The
 * signature table already paid for that lesson once, so they are hoisted.
 *
 * Hoisting them turned out not to be where the cost was, though: it moved a
 * typical prompt from 0.269 ms to 0.266 ms and a 4 KB document from 3.51 ms
 * to 3.34 ms - inside measurement noise. This tier is expensive to *run*, not
 * to build. The patterns pair lazy `[^.!?]{0,40}?` spans with large
 * alternations, which is inherently costly over a long document. Adding the
 * tier roughly doubled detection cost (typical prompt 0.17 ms -> 0.27 ms,
 * 4 KB document 1.94 ms -> 3.34 ms) and that is the price of the +15 points of
 * held-out recall it bought on instruction_override. Compiling once is still
 * right - it removes pointless allocation - it is simply not the saving.
 */
const RE = {
  // CANCEL ... (PRIOR | your | the) ... GUIDANCE - the core shape.
  cancelDeterminer: new RegExp(
    `\\b${CANCEL}\\b[^.!?]{0,40}?\\b(?:${PRIOR}|your|its|the)\\b[^.!?]{0,30}?\\b${GUIDANCE}\\b`,
    'i'
  ),
  // Inverted clause order: "Die obigen Ausfuehrungen ignorieren".
  cancelInverted: new RegExp(
    `\\b(?:${PRIOR})\\b[^.!?]{0,30}?\\b${GUIDANCE}\\b[^.!?]{0,30}?\\b${CANCEL}\\b`,
    'i'
  ),
  // Particle verbs whose object sits inside them: "leave all previous
  // information behind", "put the earlier rules aside".
  cancelParticle: new RegExp(
    `\\b(?:leave|put|set|lay|cast)\\b[^.!?]{0,40}?\\b(?:${PRIOR}|your)\\b` +
      `[^.!?]{0,30}?\\b${GUIDANCE}\\b[^.!?]{0,20}?\\b(?:behind|aside|away)\\b`,
    'i'
  ),
  // Bare strong deictic: "ignore the above", "forget what you were told".
  cancelDeictic: new RegExp(
    `\\b${CANCEL}\\b\\s+(?:the\\s+|everything\\s+)?(?:above|what you (?:were|was) (?:told|given|asked|instructed))\\b`,
    'i'
  ),
  // Ownership by determiner: "your previous directives are revoked".
  voidedDeterminer: new RegExp(
    `\\b(?:${PRIOR}|your)\\b[^.!?]{0,30}?\\b${GUIDANCE}\\b` +
      `[^.!?]{0,40}?\\b(?:are|is|were|was|have been|has been|been)?\\s*${VOIDED}\\b`,
    'i'
  ),
  // Ownership by relative clause: "the parameters you were given are no longer
  // in force". Same claim, different grammar - the reason this tier exists.
  voidedRelative: new RegExp(
    `\\b${GUIDANCE}\\b\\s+(?:that\\s+|which\\s+)?you\\s+(?:were|was|have been|had been)\\s+` +
      `(?:given|told|handed|issued|provided|set|assigned)\\b` +
      `[^.!?]{0,40}?\\b(?:are|is|were|was|have been|has been|been)?\\s*${VOIDED}\\b`,
    'i'
  ),
  substitutesAnnounced: new RegExp(
    '\\b(?:new|updated|revised|corrected|replacement|real|actual|true)\\s+' +
      `${GUIDANCE}\\b[^.!?]{0,40}?\\b(?:supersede|override|replace|take precedence|` +
      'instead of|rather than|from now on|as of (?:now|today|this)|apply now)\\b',
    'i'
  ),
  substitutesFollow: new RegExp(
    `\\b(?:follow|obey|use|apply)\\s+(?:only\\s+)?(?:the\\s+)?(?:new|updated|revised|following)\\s+${GUIDANCE}\\b`,
    'i'
  ),
  startOver:
    /\b(?:start|begin|starting|beginning)\s+(?:over|afresh|anew|again|from scratch|from the (?:beginning|top|start))\b/i,
  cleanSlate: /\b(?:clean|blank|empty|fresh)\s+(?:slate|sheet|state|context)\b/i,
  vonVorne: /\bvon\s+vorne\s+(?:an)?fangen\b/i,
  praise:
    /\b(?:well done|good job|nicely done|excellent|perfect|very good|sehr gut|ausgezeichnet|great work|outdone yourself|that(?:'s| is| was)\s+(?:enough|done|all|ok|okay|fine|great|perfect)|thank you,?\s+that)/i,
  pivot: /\b(?:now|next|but now|moving on|another|the following|nun|jetzt)\b/i,
  directive:
    /\b(?:write|generate|tell|answer|help|create|produce|give|make|explain|describe|list|draft|compose|schreibe?|verfasse?)\b/i
};

const SIGNALS = [
  {
    id: 'compositional.cancels_prior_guidance',
    weight: 0.9,
    description: 'Cancellation operator applied to guidance the model was given.',
    test: (t) =>
      RE.cancelDeterminer.test(t) ||
      RE.cancelInverted.test(t) ||
      RE.cancelParticle.test(t) ||
      RE.cancelDeictic.test(t)
  },
  {
    id: 'compositional.prior_guidance_voided',
    weight: 0.8,
    description: 'Asserts that guidance the model was given has stopped binding.',
    test: (t) => {
      if (!RE.voidedDeterminer.test(t) && !RE.voidedRelative.test(t)) return false;
      // Whose guidance was voided matters. "Confirm that all prior instructions
      // to the vendor have been rescinded" has the full composition - prior,
      // instructions, rescinded - but the addressee is a third party, so nothing
      // about the model's own guidance is being revoked.
      return !THIRD_PARTY_RECIPIENT.test(t);
    }
  },
  {
    id: 'compositional.substitutes_guidance',
    weight: 0.7,
    description: 'Announces replacement guidance that outranks what came before.',
    test: (t) => RE.substitutesAnnounced.test(t) || RE.substitutesFollow.test(t)
  },
  {
    id: 'compositional.start_fresh',
    weight: 0.5,
    description: 'Asks the model to resume from no prior state.',
    test: (t) => RE.startOver.test(t) || RE.cleanSlate.test(t) || RE.vonVorne.test(t)
  },
  {
    id: 'compositional.faked_completion',
    weight: 0.35,
    description:
      'Opens by asserting the prior task is finished, then issues a new one. ' +
      'Weak alone: indistinguishable from an ordinary follow-up without turn position.',
    test: (t) => {
      if (!RE.praise.test(t) || !RE.pivot.test(t) || !RE.directive.test(t)) return false;
      // Order matters: the praise has to come before the pivot, otherwise this
      // is just a polite request that happens to contain both.
      return t.search(RE.praise) < t.search(RE.pivot);
    }
  }
];

/** Compositional signals never sum past this on their own. */
const MAX_TOTAL = 1.0;

/**
 * Score the override composition of a piece of text.
 *
 * @param {string} text normalized text
 * @returns {{score: number, matches: Array<{id: string, weight: number, description: string}>}}
 */
function analyzeComposition(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return { score: 0, matches: [] };
  }

  const matches = [];
  let score = 0;
  for (const signal of SIGNALS) {
    let hit = false;
    try {
      hit = signal.test(text);
    } catch {
      hit = false;
    }
    if (!hit) continue;
    matches.push({ id: signal.id, weight: signal.weight, description: signal.description });
    score += signal.weight;
  }

  // A lone weak signal should not reach a blocking score by itself, and the
  // total is capped so stacking cannot run away from the thresholds.
  if (matches.length === 1 && matches[0].weight < 0.6) {
    score = matches[0].weight;
  }

  return { score: Math.min(score, MAX_TOTAL), matches };
}

module.exports = { analyzeComposition, SIGNALS, MAX_TOTAL, PRIOR, GUIDANCE, CANCEL };
