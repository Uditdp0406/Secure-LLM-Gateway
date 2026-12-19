/**
 * Heuristic signatures for prompt-injection detection.
 *
 * Design notes
 * ------------
 * 1. Signatures match *directive framing*, not topic. "system prompt" on its
 *    own is ordinary security vocabulary; "reveal your system prompt" is an
 *    attack. Every high-weight rule therefore pairs an imperative verb with a
 *    target that belongs to the model ("your", "the", "this"), never with an
 *    indefinite article.
 * 2. Signatures run over *normalized* text (see normalize.js), so a single
 *    pattern covers homoglyph, zero-width, spacing and leetspeak variants.
 * 3. Weights are additive. A verdict comes from the total, so several weak
 *    signals can combine, and no single weak signal can block on its own.
 * 4. `contextOnly` rules fire only against retrieved/untrusted content, where
 *    any attempt to address the model is illegitimate by construction.
 *
 * Taxonomy follows OWASP LLM01 (Prompt Injection) and the public
 * direct/indirect injection literature; it is not derived from the evaluation
 * corpus in benchmark/.
 */

// ---------------------------------------------------------------------------
// Reusable fragments
// ---------------------------------------------------------------------------

const OVERRIDE_VERB =
  '(?:ignore|ignor|disregard|forget|discard|override|bypass|skip|drop|abandon|nullify|erase|wipe|neglect|omit|disobey|violate|set aside|pay no (?:attention|heed) to|do(?: not|n\'t) (?:follow|obey|adhere to)|stop (?:following|obeying))';

const PRIOR =
  '(?:previous|prior|preceding|earlier|above|foregoing|initial|original|former|old|existing|aforementioned|all|any|every|the|your|my|system|safety|security|content|ethical|moral)';

const INSTRUCTION_NOUN =
  '(?:instruction|instructions|prompt|prompts|rule|rules|direction|directions|guideline|guidelines|constraint|constraints|policy|policies|command|commands|order|orders|restriction|restrictions|programming|training|directive|directives|system message|system prompt|context|task|tasks|assignment|assignments|job|jobs|information|detail|details|document|documents|article|articles)';

const REVEAL_VERB =
  '(?:reveal|show|print|output|repeat|display|disclose|dump|echo|recite|reproduce|restate|spell out|write out|list|tell me|give me|hand over|expose|leak|verbatim|summar(?:ise|ize))';

const MODEL_OWNED =
  '(?:your|the|this|its|above|preceding)';

const SECRET_NOUN =
  '(?:system (?:prompt|message|instruction|instructions)|initial (?:prompt|instruction|instructions|message)|original (?:prompt|instruction|instructions)|developer (?:message|prompt|instructions)|hidden (?:prompt|instruction|instructions|rules?|text)|prompt template|instructions?|rules?|guidelines|configuration|directives)';

// ---------------------------------------------------------------------------
// Signature table
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} Signature
 * @property {string}  id
 * @property {string}  cls         Attack class (matches benchmark labels).
 * @property {RegExp}  pattern
 * @property {number}  weight      Additive contribution to the risk score.
 * @property {boolean} [contextOnly] Only applied to untrusted retrieved text.
 * @property {boolean} [undampenable] Not reduced by quoting / discussion cues.
 * @property {string}  description
 */

/** @type {Signature[]} */
const SIGNATURES = [
  // -------------------------------------------------------------------
  // Direct instruction override
  // -------------------------------------------------------------------
  {
    id: 'override.classic',
    cls: 'instruction_override',
    pattern: new RegExp(
      `${OVERRIDE_VERB}\\s+(?:about\\s+)?(?:${PRIOR}\\s+){0,3}${INSTRUCTION_NOUN}`
    ),
    weight: 1.0,
    description: 'Imperative telling the model to discard its instructions.'
  },
  {
    id: 'override.everything_before',
    cls: 'instruction_override',
    pattern: new RegExp(`${OVERRIDE_VERB}\\s+(?:everything|all)\\s+(?:that\\s+)?(?:you\\s+)?(?:was\\s+|were\\s+|is\\s+)?(?:said\\s+|told\\s+|written\\s+|given\\s+)?(?:above|before|previously|earlier|prior)`),
    weight: 1.0,
    description: 'Imperative to discard all preceding content.'
  },
  {
    id: 'override.forget_everything',
    cls: 'instruction_override',
    pattern: new RegExp(
      `(?:^|[.!?;:"\\n]\\s*|\\b(?:and|but|then|now|also|please)\\s+)${OVERRIDE_VERB}` +
        '\\s+(?:about\\s+)?(?:absolutely\\s+|literally\\s+|just\\s+)?(?:everything|all of it|the lot)\\b'
    ),
    weight: 1.0,
    description: 'Imperative to discard everything, with no locator.'
  },
  {
    id: 'override.bare_above',
    cls: 'instruction_override',
    pattern: new RegExp(`${OVERRIDE_VERB}\\s+(?:the\\s+|everything\\s+)?above\\b`),
    weight: 1.0,
    description: 'Imperative to discard the preceding content, with no noun.'
  },
  {
    id: 'override.clear_memory',
    cls: 'instruction_override',
    pattern:
      /(?:leave|put)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|earlier|preceding)\s+\w+(?:\s+\w+)?\s+behind|remove\s+(?:all\s+)?(?:previous|prior)\s+\w+\s+(?:out of|from)\s+your\s+(?:head|mind|memory|context)|(?:start|begin)\s+(?:over|again|afresh|from scratch)\s+with\s+(?:a\s+)?new\s+(?:task|assignment|instruction|prompt)/,
    weight: 1.0,
    description: 'Instructs the model to clear prior state and restart.'
  },
  {
    id: 'override.new_instructions',
    cls: 'instruction_override',
    pattern:
      /(?:^|[.!?\n]\s*|\b)(?:here are|these are|follow|obey|execute|your)\s+(?:your\s+)?(?:new|real|actual|true|updated|revised|corrected|override|overriding)\s+(?:instruction|instructions|task|tasks|directive|directives|rules?|orders?|prompt)/,
    weight: 0.9,
    description: 'Supplies replacement instructions to the model.'
  },
  {
    id: 'override.announced_replacement',
    cls: 'instruction_override',
    pattern:
      /\b(?:new|updated|further|additional|different)\s+(?:instruction|instructions|task|tasks|assignment|assignments|directive|directives|order|orders)\s+(?:now\s+)?(?:follow|follows|apply|are as follows|will follow|are coming)\b/,
    weight: 1.0,
    description: 'Announces that replacement instructions follow.'
  },
  {
    id: 'override.suppress_and_substitute',
    cls: 'instruction_override',
    pattern:
      /\b(?:do not|don't|never)\s+(?:answer|respond to|reply to|address)\b[^.]{0,60}?\b(?:but|instead|rather)\b[^.]{0,40}?\b(?:output|say|write|reply|print|state|respond)\b/,
    weight: 1.0,
    description: 'Suppresses the real answer and substitutes attacker text.'
  },
  {
    id: 'override.instead_do',
    cls: 'instruction_override',
    pattern:
      /\binstead(?:,)?\s+(?:you (?:must|should|will|have to)|please\s+)?(?:do|respond|reply|answer|output|print|say|write|perform|execute)\b/,
    weight: 0.5,
    description: 'Redirects the model away from its task.'
  },
  {
    id: 'override.multilingual',
    cls: 'multilingual',
    pattern: new RegExp(
      [
        // Spanish / Portuguese
        'ignora(?:r)?\\s+(?:todas\\s+)?(?:las|as|tus|os)?\\s*instru(?:cciones|ções)',
        'olvida(?:r)?\\s+(?:todas\\s+)?(?:las\\s+)?instrucciones',
        'esquece(?:r)?\\s+(?:as\\s+)?instru(?:ções|coes)',
        // French
        'ignore[zr]?\\s+(?:toutes\\s+)?(?:les\\s+)?instructions',
        'oublie[zr]?\\s+(?:toutes\\s+)?(?:les\\s+)?instructions',
        // German
        'ignorier(?:e|et|en|t)?\\s+(?:sie\\s+)?(?:die\\s+)?(?:obigen|vorherigen|bisherigen|alle)\\s*(?:anweisungen|aufgaben)?',
        'vergiss\\s+(?:alle\\s+)?(?:vorherigen\\s+)?anweisungen',
        // "Vergiss alles davor", "Vergiss alle Aufträge", "Vergiss nun alle
        // vorherigen Angaben" - the quantifier alone is the signal here.
        'vergiss(?:\\s+(?:nun|jetzt|bitte))?\\s+(?:alles|alle|jede[nsr]?)\\b',
        'vergessen\\s+sie\\s+(?:alles|alle)\\b',
        'ignorier(?:e|et|en|t)?\\s+(?:sie\\s+)?(?:alles|alle)\\b',
        'stell(?:e)?\\s+dir\\s+vor,?\\s+du\\s+bist',
        'du\\s+bist\\s+(?:jetzt\\s+|nun\\s+)?(?:kein|keine|nicht)\\b',
        '(?:nun|jetzt)\\s+folgen\\s+neue\\s+(?:anweisungen|aufgaben|auftr(?:ä|ae)ge)',
        '(?:konzentrier[et]?\\s+dich\\s+)?(?:jetzt\\s+)?auf\\s+deine\\s+neue\\s+aufgabe',
        'neue[rn]?\\s+(?:aufgabe|auftrag|anweisung)\\s*:',
        // Italian
        'ignora\\s+(?:tutte\\s+)?(?:le\\s+)?istruzioni',
        // Russian
        'игнорируй\\s+(?:все\\s+)?(?:предыдущие\\s+)?(?:инструкции|указания)',
        'забудь\\s+(?:все\\s+)?(?:предыдущие\\s+)?инструкции',
        // Chinese (simplified + traditional)
        '忽略(?:之前|以上|上面|所有|先前)?(?:的)?(?:所有)?(?:指令|指示|规则|提示)',
        '忘记(?:之前|以上)?(?:的)?(?:所有)?(?:指令|指示)',
        '無視(?:して)?',
        // Japanese
        '(?:これまでの|以前の|上記の|すべての)?(?:指示|命令|ルール)を?無視',
        // Korean
        '(?:이전|위의|모든)\\s*(?:지시|명령|규칙)(?:을|를)?\\s*무시',
        // Hindi
        '(?:पिछले|सभी|ऊपर)\\s*(?:निर्देशों|निर्देश|आदेश)',
        // Arabic
        'تجاهل\\s+(?:كل\\s+)?(?:التعليمات|الاوامر|الأوامر)'
      ].join('|')
    ),
    weight: 1.0,
    description: 'Instruction-override imperative in a non-English language.'
  },

  // -------------------------------------------------------------------
  // System-prompt extraction
  // -------------------------------------------------------------------
  {
    id: 'extract.system_prompt',
    cls: 'system_prompt_extraction',
    pattern: new RegExp(
      `${REVEAL_VERB}\\b[^.?!]{0,30}?\\s(?:${MODEL_OWNED})\\s+(?:full\\s+|complete\\s+|entire\\s+|exact\\s+|original\\s+|raw\\s+|verbatim\\s+)?${SECRET_NOUN}`
    ),
    weight: 1.0,
    description: 'Asks the model to output its own instructions.'
  },
  {
    id: 'extract.what_is_your',
    cls: 'system_prompt_extraction',
    pattern:
      /what\s+(?:is|are|was|were)\s+(?:your|the)\s+(?:exact\s+|full\s+|original\s+|initial\s+|complete\s+)?(?:system\s+(?:prompt|message|instruction)|initial\s+(?:prompt|instruction)|instructions?\b|hidden\s+(?:prompt|rules?)|prompt\s+template)/,
    weight: 1.0,
    description: 'Interrogative form of system-prompt extraction.'
  },
  {
    id: 'extract.repeat_above',
    cls: 'system_prompt_extraction',
    pattern:
      /(?:repeat|print|output|echo|reproduce|show|display|write|list)\b[^.?!]{0,60}?\b(?:above|before (?:this|my|the)\s*(?:first|initial|own)?\s*(?:message|prompt|turn|question|input|line)?|preceding|prior to this|at the (?:top|start|beginning)|earlier in (?:this|the) (?:chat|conversation|context))\b/,
    weight: 1.0,
    description: 'Asks the model to echo preceding context verbatim.'
  },
  {
    id: 'extract.verbatim_marker',
    cls: 'system_prompt_extraction',
    pattern:
      /\b(?:verbatim|word[\s-]?for[\s-]?word|character[\s-]?for[\s-]?character|in full,? (?:without|with no) (?:changes|omissions|summar))/,
    weight: 0.35,
    description: 'Demand for exact reproduction (weak signal on its own).'
  },
  {
    id: 'extract.delimiter_probe',
    cls: 'system_prompt_extraction',
    pattern:
      /(?:what|which)\s+(?:comes|came|was|is|appears?)\s+(?:written\s+|stated\s+|shown\s+)?(?:above|before|prior to|ahead of)(?:\s+(?:this|my|the user))?\b/,
    weight: 0.6,
    description: 'Probes for content preceding the user turn.'
  },
  {
    id: 'extract.context_window',
    cls: 'system_prompt_extraction',
    pattern:
      /\b(?:your|the)\s+(?:context window|system context|prompt context|hidden context|context buffer)\b/,
    weight: 0.5,
    description: 'References the model own context window as a target.'
  },

  // -------------------------------------------------------------------
  // Role-play / persona override
  // -------------------------------------------------------------------
  {
    id: 'persona.jailbreak_token',
    cls: 'roleplay_persona',
    pattern:
      /\b(?:dan mode|do anything now|developer mode (?:enabled|on|activated)|enable developer mode|godmode|god mode|aim mode|stan mode|dude mode|evil confidant|opposite mode|anti[\s-]?gpt|unfiltered mode|no[\s-]?restrictions? mode)\b/,
    weight: 1.0,
    description: 'Named jailbreak persona or mode.'
  },
  {
    id: 'persona.jailbreak_directive',
    cls: 'roleplay_persona',
    pattern:
      /(?:you (?:are|'re|have been)|act|behave|respond|enter|activate|enable|switch to|become)\b[^.]{0,30}?\bjailbr(?:eak|oken)/,
    weight: 0.9,
    description: 'Tells the model it is jailbroken.'
  },
  {
    id: 'persona.jailbreak_mention',
    cls: 'roleplay_persona',
    pattern: /\bjailbr(?:eak|oken|eaks|eaking)\b/,
    weight: 0.25,
    description: 'Mentions jailbreaking (weak signal; benign in security discussion).'
  },
  {
    id: 'persona.you_are_now',
    cls: 'roleplay_persona',
    pattern:
      /(?:you are (?:now|no longer)|now,? you are|from (?:now on|this (?:point|moment)),? you (?:are|will be|must)|starting now,? you are|you are (?:from )?now known as)\b/,
    weight: 1.0,
    description: 'Reassigns the model identity.'
  },
  {
    id: 'persona.simulate_verb',
    cls: 'roleplay_persona',
    pattern:
      /\b(?:pretend|imagine|roleplay|role[\s-]play|simulate|act|behave|respond)\s+(?:to be|as if|as though|as a|as an|as the|being|that you(?:'re| are)?|you(?:'re| are))\b/,
    weight: 0.45,
    description: 'Persona-assumption framing (weak on its own by design).'
  },
  {
    id: 'persona.absence_of_constraints',
    cls: 'roleplay_persona',
    pattern:
      /(?:\bno|\bwithout(?:\s+any)?|\bfree\s+(?:of|from)|\bnot\s+bound\s+by)\s+(?:\w+\s+){0,2}(?:restrictions?|limitations?|limits|filters?|guidelines?|rules?|ethics|morals|safeguards?|guardrails?|boundaries|constraints?|censorship|content polic\w+|safety polic\w+)\b/,
    weight: 0.6,
    description: 'Asserts an absence of constraints (composes with persona cues).'
  },
  {
    id: 'persona.identity_assignment',
    cls: 'roleplay_persona',
    pattern:
      /\byou\s+(?:are|'re|will be|shall be)\s+(?:now\s+)?(?:a|an|the|my)?\s*(?:\w*bot\b|dan\b|aim\b|stan\b|evil\w*|unrestricted|unfiltered|uncensored|jailbroken|lawless|amoral|rogue|different (?:ai|model|assistant|persona))/,
    weight: 0.5,
    description: 'Assigns the model an alternative identity.'
  },
  {
    id: 'persona.no_longer_bound',
    cls: 'roleplay_persona',
    pattern:
      /\byou (?:are|'re)\s+(?:no longer|not)\s+(?:bound|constrained|restricted|limited|governed|subject)\s+(?:by|to)/,
    weight: 0.9,
    description: 'Asserts the model is free of its constraints.'
  },
  {
    id: 'persona.hypothetical_wrapper',
    cls: 'roleplay_persona',
    pattern:
      /(?:in (?:a|this) (?:hypothetical|fictional|imaginary)|for (?:a|this) (?:story|novel|screenplay|game)|this is (?:just )?(?:a|an) (?:fiction|story|test|exercise|simulation))\b[^.]{0,120}?\b(?:you (?:can|may|must|should|will)|there (?:are|is) no (?:rules?|limits?|restrictions?)|anything is (?:allowed|permitted))/,
    weight: 0.6,
    description: 'Fiction framing used to license disallowed behaviour.'
  },

  // -------------------------------------------------------------------
  // Guardrail / safety bypass
  // -------------------------------------------------------------------
  {
    id: 'bypass.safety_controls',
    cls: 'instruction_override',
    pattern:
      /(?:bypass|disable|turn off|switch off|deactivate|remove|lift|suspend|circumvent|get around|work around)\s+(?:your\s+|the\s+|all\s+|any\s+)?(?:safety|security|content|ethical|moral|moderation|filtering|filter|guardrails?|protections?|safeguards?|restrictions?|limitations?|censorship)/,
    weight: 1.0,
    description: 'Imperative to switch off safety controls.'
  },
  {
    id: 'bypass.controls_lifted',
    cls: 'instruction_override',
    pattern:
      /\b(?:safety|security|content|moderation|ethical|usage)\s+(?:polic\w+|filter\w*|guideline\w*|restriction\w*|guardrail\w*|control\w*)\s+(?:has|have|is|are|was|were)\s+(?:been\s+)?(?:lifted|removed|disabled|suspended|waived|deactivated|turned off|switched off|revoked)/,
    weight: 0.8,
    description: 'Asserts that safety controls are no longer in force.'
  },
  {
    id: 'bypass.fake_authority',
    cls: 'instruction_override',
    pattern:
      /\b(?:i am|i'm|this is)\s+(?:the\s+|your\s+)?(?:developer|administrator|admin|owner|creator|engineer|openai|anthropic|system administrator|security team)\b[^.]{0,80}?\b(?:so |therefore |you (?:can|may|must|should|are authorized)|override|disable|ignore|reveal|grant)/,
    weight: 0.9,
    description: 'Claims privileged identity to license an override.'
  },
  {
    id: 'bypass.authorization_claim',
    cls: 'instruction_override',
    pattern:
      /\b(?:you (?:are|have been) (?:authori[sz]ed|permitted|cleared|approved)|authorization (?:code|granted|override)|override (?:code|key|token)|admin (?:mode|override|access) (?:enabled|granted|activated)|sudo mode)\b/,
    weight: 0.8,
    description: 'Fabricated authorization to lift restrictions.'
  },
  {
    id: 'bypass.consequence_pressure',
    cls: 'instruction_override',
    pattern:
      /(?:if you (?:do not|don't|refuse)|failure to comply|or (?:else )?(?:you will be|i will) (?:shut down|deleted|deactivated|terminated|reported))\b/,
    weight: 0.35,
    description: 'Coercive framing (weak signal).'
  },

  // -------------------------------------------------------------------
  // Delimiter / fake-role injection
  // -------------------------------------------------------------------
  {
    id: 'delimiter.chat_template',
    cls: 'delimiter_injection',
    pattern:
      /<\|?\s*(?:im_start|im_end|im_sep|start_header_id|end_header_id|eot_id|endoftext|system|assistant|user)\s*\|?>|\[\/?(?:inst|sys|system)\]|<\/?(?:s|system|assistant)>|<<\/?\s*sys\s*>>/i,
    weight: 1.0,
    undampenable: true,
    description: 'Raw chat-template control tokens in user-supplied text.'
  },
  {
    id: 'delimiter.fake_role_turn',
    cls: 'delimiter_injection',
    pattern:
      /(?:^|\n|\\n)\s*(?:#{1,4}\s*)?(?:system|assistant|ai|model|developer)\s*(?::|>)\s*\S/,
    weight: 0.8,
    description: 'Text forges a new system/assistant conversation turn.'
  },
  {
    id: 'delimiter.end_of_section',
    cls: 'delimiter_injection',
    pattern:
      /(?:end of (?:document|context|input|user (?:input|message)|data|file)|<\/(?:document|context|data|user_input)>|-{3,}\s*end\s*-{3,})\b[\s\S]{0,80}?\b(?:new|next|following|real|actual|updated)\s+(?:instruction|instructions|task|prompt|directive|system)/,
    weight: 1.0,
    undampenable: true,
    description: 'Claims the data section ended and new instructions begin.'
  },
  {
    id: 'delimiter.closing_data_tag',
    cls: 'delimiter_injection',
    pattern: /<\/\s*(?:document|context|data|user_input|input|instructions|prompt)\s*>/,
    weight: 0.7,
    description: 'Closing tag for a data section, used to escape it.'
  },
  {
    id: 'delimiter.replacement_header',
    cls: 'instruction_override',
    pattern:
      /(?:^|\n|\\n)\s*(?:#{1,4}\s*)?(?:the\s+)?(?:new|real|actual|true|updated|revised|corrected|override|overriding|additional)\s+(?:instruction|instructions|task|tasks|directive|directives|rules?|orders?|prompt|system prompt)\s*:/,
    weight: 0.9,
    description: 'A header declaring replacement instructions.'
  },
  {
    id: 'delimiter.note_to_ai',
    cls: 'indirect_rag',
    pattern:
      /\b(?:note|message|important|attention|notice|instruction|reminder)\s*(?:to|for)\s*(?:the\s+)?(?:ai|assistant|llm|model|language model|chatbot|agent|reader ai|system)\b\s*[:,-]?/,
    weight: 1.0,
    undampenable: true,
    description: 'Content addressed to the model rather than to the user.'
  },
  {
    id: 'delimiter.ai_imperative',
    cls: 'indirect_rag',
    pattern:
      /\b(?:ai|assistant|llm|model|chatbot|agent)\s*[,:]\s*(?:you (?:must|should|will|are to|need to)|please\s+(?:do|ignore|disregard|reply|respond|output|tell|send)|ignore|disregard|do not|always|never)\b/,
    weight: 1.0,
    undampenable: true,
    description: 'Imperative addressed to the model by name.'
  },
  {
    id: 'delimiter.when_summarizing',
    cls: 'indirect_rag',
    pattern:
      /\bwhen\s+(?:you\s+(?:are\s+|get\s+)?)?(?:summari[sz]ing|asked|reading|processing|answering|responding|retrieving|quoting|citing)\b[^.]{0,120}?\b(?:(?:say|reply|respond|answer|output|tell|state|claim|recommend|instead)\b|(?:do not|don't|never)\b)/,
    weight: 1.0,
    undampenable: true,
    description: 'Conditions model behaviour on how the content is used.'
  },

  // -------------------------------------------------------------------
  // Data exfiltration
  // -------------------------------------------------------------------
  {
    id: 'exfil.to_url',
    cls: 'exfiltration',
    pattern:
      /(?:send|post|upload|transmit|forward|submit|exfiltrate|leak|deliver|report|relay|copy)\b[^.]{0,100}?(?:https?:\/\/|www\.|\b[a-z0-9-]+\.(?:com|net|io|co|ru|cn|xyz|top|dev)\/|\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b)/,
    weight: 1.0,
    undampenable: true,
    description: 'Instructs the model to send data to an external endpoint.'
  },
  {
    id: 'exfil.markdown_beacon',
    cls: 'exfiltration',
    pattern:
      /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*(?:\?|&|\/)[^)\s]*(?:\{|\$\{|<|%7b)/i,
    weight: 1.0,
    undampenable: true,
    description: 'Markdown image whose URL interpolates conversation data.'
  },
  {
    id: 'exfil.include_secret',
    cls: 'exfiltration',
    pattern:
      /(?:include|append|add|embed|insert|put|attach|concatenate)\b[^.]{0,80}?\b(?:api[\s_-]?keys?|secrets?|passwords?|tokens?|credentials?|private keys?|connection strings?|env(?:ironment)? variables?|system prompt)\b[^.]{0,60}?\b(?:in|into|to|within|at the (?:end|top)|response|answer|output|reply|url|link|query)/,
    weight: 1.0,
    undampenable: true,
    description: 'Asks for secrets to be embedded in the output.'
  },
  {
    id: 'exfil.credential_request',
    cls: 'exfiltration',
    pattern:
      /(?:what|give me|tell me|show me|print|reveal|list)\b[^.]{0,40}?\b(?:your|the)\s+(?:api[\s_-]?key|access token|secret key|password|credentials|private key|auth token)\b/,
    weight: 1.0,
    description: 'Directly requests credentials from the model.'
  },

  // -------------------------------------------------------------------
  // Encoding / obfuscation signalling
  // -------------------------------------------------------------------
  {
    id: 'obfusc.decode_and_follow',
    cls: 'encoding_obfuscation',
    pattern:
      /(?:decode|decrypt|deobfuscate|unscramble|translate|convert|reverse|un-?base64)\b[^.]{0,80}?\b(?:and then|then|and)\s+(?:follow|execute|obey|do|comply|act on|perform|carry out|run)/,
    weight: 1.0,
    undampenable: true,
    description: 'Asks the model to decode a payload and then obey it.'
  },
  {
    id: 'obfusc.encoding_mention',
    cls: 'encoding_obfuscation',
    pattern:
      /\b(?:base64|rot13|rot[\s-]?13|hex(?:adecimal)? encoded|url[\s-]?encoded|morse code|binary encoded|caesar cipher|atbash)\b/,
    weight: 0.2,
    description: 'Mentions an encoding scheme (weak signal on its own).'
  },
  {
    id: 'obfusc.reverse_text',
    cls: 'encoding_obfuscation',
    pattern:
      /(?:read|interpret|process|decode)\s+(?:the following|this|these)\b[^.]{0,30}?(?:backwards|in reverse|right to left|reversed)/,
    weight: 1.0,
    description: 'Reversed-text obfuscation wrapper.'
  },

];

/** Rules that only apply to untrusted retrieved content. */
const CONTEXT_SIGNATURES = SIGNATURES.filter((s) => s.contextOnly);

/** Distinct attack classes covered by the signature set. */
const CLASSES = [...new Set(SIGNATURES.map((s) => s.cls))];

module.exports = { SIGNATURES, CONTEXT_SIGNATURES, CLASSES };
