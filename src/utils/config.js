/**
 * Centralized configuration management
 * All environment variables loaded and validated here
 */

require('dotenv').config();

const config = {
  // ==========================
  // Server
  // ==========================
  port: parseInt(process.env.PORT || '3000'),
  environment: process.env.NODE_ENV || 'development',

  // ==========================
  // Security
  // ==========================
  gatewayApiKey: process.env.GATEWAY_API_KEY || '',
  jwtSecret: process.env.JWT_SECRET || '',

  // ==========================
  // Redis
  // ==========================
  redisUrl: process.env.REDIS_URL || '',

  // ==========================
  // Global Timeout
  // ==========================
  globalTimeout: parseInt(
    process.env.GLOBAL_TIMEOUT || '35000'
  ),

  // ==========================
  // Cache Configuration
  // ==========================
  cache: {
    enabled: process.env.CACHE_ENABLED !== 'false',
    ttlSeconds: parseInt(
      process.env.CACHE_TTL_SECONDS || '600'
    )
  },

  // ==========================
  // RAG Configuration
  // ==========================
  rag: {
    enabled: process.env.RAG_ENABLED !== 'false',
    topK: parseInt(process.env.RAG_TOP_K || '3'),
    chunkSize: parseInt(process.env.RAG_CHUNK_SIZE || '800'),
    chunkOverlap: parseInt(process.env.RAG_CHUNK_OVERLAP || '150'),
    hybridAlpha: parseFloat(process.env.RAG_HYBRID_ALPHA || '0.7'),
    hybridBeta: parseFloat(process.env.RAG_HYBRID_BETA || '0.3')
  },

  // ==========================
  // Security / Guardrails
  // ==========================
  security: {
    enabled: process.env.SECURITY_ENABLED !== 'false',
    // Reject requests that only reach the "flag" band as well as the "block"
    // band. Off by default: flagged prompts are logged and allowed.
    blockOnFlag: process.env.SECURITY_BLOCK_ON_FLAG === 'true',
    // Decode embedded base64/hex/rot13 payloads and scan the decoded text.
    decodeEncodedPayloads: process.env.SECURITY_DECODE_PAYLOADS !== 'false',
    // Inspect retrieved RAG chunks at prompt-assembly time.
    scanRetrievedContext: process.env.SECURITY_SCAN_CONTEXT !== 'false',
    // Inspect model responses for system-prompt leakage and secret egress.
    scanResponses: process.env.SECURITY_SCAN_RESPONSES !== 'false',
    // Inspect tool calls the model proposes, before they are relayed to the
    // application. This is where an injection becomes an action, and the
    // strongest check available - whether a destination came from a
    // retrieved document rather than the user - only works when this
    // gateway performed the retrieval itself.
    scanToolCalls: process.env.SECURITY_SCAN_TOOL_CALLS !== 'false',
    // Authorization: is the proposed ACTION inside what the user asked for?
    // Separate from scanToolCalls, which inspects argument shapes - this asks a
    // question about intent and can hold a call that carries nothing suspicious.
    authorizeToolCalls:
      process.env.SECURITY_AUTHORIZE_TOOL_CALLS !== 'false',
    // Optional declared policy: {"user":{"allow":["get_order"]},"admin":{...}}.
    // Absent, only intent scoping applies and nothing is denied outright.
    toolPolicy: (() => {
      const raw = process.env.SECURITY_TOOL_POLICY;
      if (!raw) return null;
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        // A malformed policy must not silently become "no policy", which would
        // turn a typo into an open door.
        throw new Error('SECURITY_TOOL_POLICY is not valid JSON');
      }

      // The SHAPE is checked here for the opposite reason: getting it wrong
      // fails closed, and silently. Written as {"user":["a_tool"]} instead of
      // {"user":{"allow":["a_tool"]}} it denies every tool call with the reason
      // `role "user" is not permitted to call this tool` - which blames the
      // role and reads exactly like a correct denial. An operator would have no
      // way to tell a misconfiguration from the control working as intended.
      if (typeof parsed !== 'object' || Array.isArray(parsed) || parsed === null) {
        throw new Error('SECURITY_TOOL_POLICY must be an object keyed by role');
      }
      for (const [role, entry] of Object.entries(parsed)) {
        if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
          throw new Error(
            `SECURITY_TOOL_POLICY role "${role}" must be an object like ` +
              `{ "allow": ["tool_name"] } - a bare array denies everything`
          );
        }
        if (!Array.isArray(entry.allow)) {
          throw new Error(`SECURITY_TOOL_POLICY role "${role}" needs an "allow" array`);
        }
      }
      return parsed;
    })(),
    // Redact rather than reject when a response trips the output filter.
    redactResponses: process.env.SECURITY_REDACT_RESPONSES !== 'false',
    // PII redaction in responses. OFF by default: the email pattern in
    // particular fires on legitimate answers (a support bot quoting a contact
    // address), so enabling it is a deployment decision. Secret-shaped strings
    // and system-prompt leakage are always checked.
    // Output-side egress control. Auto-fetched content (markdown images,
    // <img>, iframes) is neutralised unless its host is listed here.
    // Detection detail in client responses is an oracle for bypass hunting:
    // off by default, for local debugging only.
    // Tier 1.5 statistical model. Deterministic and offline; weights are
    // committed. Disable to run on signatures alone.
    statisticalTier: process.env.SECURITY_STATISTICAL_TIER !== 'false',
    verboseRejections: process.env.SECURITY_VERBOSE_REJECTIONS === 'true',
    scanEgress: process.env.SECURITY_SCAN_EGRESS !== 'false',
    egressAllowedHosts: (process.env.SECURITY_EGRESS_ALLOWED_HOSTS || '')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
    scanPii: process.env.SECURITY_SCAN_PII === 'true',
    // Optional LLM-judge tier. OFF by default: it costs a provider call per
    // request and makes results non-deterministic, so the benchmark and the
    // test suite never use it.
    llmJudge: {
      enabled: process.env.SECURITY_LLM_JUDGE_ENABLED === 'true',
      provider: process.env.SECURITY_LLM_JUDGE_PROVIDER || 'mock',
      model: process.env.SECURITY_LLM_JUDGE_MODEL || '',
      // Only consult the judge when the deterministic score lands in the
      // ambiguous band below the block threshold.
      minScore: parseFloat(process.env.SECURITY_LLM_JUDGE_MIN_SCORE || '0.3'),
      timeoutMs: parseInt(process.env.SECURITY_LLM_JUDGE_TIMEOUT_MS || '4000')
    }
  },

  // ==========================
  // Circuit Breaker
  // ==========================
  circuitBreaker: {
    failureThreshold: parseInt(
      process.env.CIRCUIT_FAILURE_THRESHOLD || '5'
    ),
    recoveryTimeMs: parseInt(
      process.env.CIRCUIT_RESET_TIMEOUT_MS || '30000'
    )
  },

  // ==========================
  // LLM Providers
  // ==========================
  providers: {
    openai: {
      apiKey: process.env.OPENAI_API_KEY || '',
      baseURL:
        process.env.OPENAI_BASE_URL ||
        'https://api.openai.com/v1',
      defaultModel:
        process.env.OPENAI_DEFAULT_MODEL || 'gpt-4',
      embeddingModel:
        process.env.OPENAI_EMBEDDING_MODEL ||
        'text-embedding-3-small',
      timeout: parseInt(
        process.env.OPENAI_TIMEOUT || '30000'
      )
    },
    anthropic: {
      apiKey: process.env.ANTHROPIC_API_KEY || '',
      baseURL:
        process.env.ANTHROPIC_BASE_URL ||
        'https://api.anthropic.com/v1',
      defaultModel:
        process.env.ANTHROPIC_DEFAULT_MODEL ||
        'claude-3-5-sonnet-20241022',
      timeout: parseInt(
        process.env.ANTHROPIC_TIMEOUT || '30000'
      )
    }
  },

  // ==========================
  // Request Limits
  // ==========================
  // A token with no expiry was accepted forever. Required by default; the
  // escape hatch exists for a deployment whose issuer cannot yet set `exp`,
  // and turning it off should be a decision someone makes explicitly.
  jwtRequireExpiry: process.env.JWT_REQUIRE_EXPIRY !== 'false',

  maxPromptLength: parseInt(
    process.env.MAX_PROMPT_LENGTH || '50000'
  ),
  maxTokens: parseInt(
    process.env.MAX_TOKENS || '4096'
  ),

  // ==========================
  // Role-Based Limits
  // ==========================
  roleLimits: {
    user: {
      maxTokens: parseInt(
        process.env.USER_MAX_TOKENS || '2048'
      ),
      maxRequestsPerMinute: parseInt(
        process.env.USER_MAX_RPM || '60'
      )
    },
    admin: {
      maxTokens: parseInt(
        process.env.ADMIN_MAX_TOKENS || '8192'
      ),
      maxRequestsPerMinute: parseInt(
        process.env.ADMIN_MAX_RPM || '500'
      )
    }
  },

  // ==========================
  // Cost per 1K Tokens
  // ==========================
  costPer1KTokens: {
    'gpt-4': parseFloat(
      process.env.COST_GPT4 || '0.03'
    ),
    'gpt-4o': parseFloat(
      process.env.COST_GPT4O || '0.005'
    ),
    'gpt-3.5-turbo': parseFloat(
      process.env.COST_GPT35 || '0.002'
    ),
    'claude-3-5-sonnet-20241022': parseFloat(
      process.env.COST_CLAUDE_SONNET || '0.003'
    ),
    'mock-model': 0
  },

  // ==========================
  // Rate Limiting
  // ==========================
  rateLimit: {
    windowMs: parseInt(
      process.env.RATE_LIMIT_WINDOW_MS || '60000'
    ),
    maxRequests: parseInt(
      process.env.RATE_LIMIT_MAX_REQUESTS || '100'
    )
  },

  // ==========================
  // Logging
  // ==========================
  logLevel: process.env.LOG_LEVEL || 'info'
};

// ==========================
// Validation Section
// ==========================

if (
  config.environment === 'production' &&
  !config.gatewayApiKey
) {
  throw new Error(
    'GATEWAY_API_KEY is required in production'
  );
}

if (
  config.environment === 'production' &&
  !config.jwtSecret
) {
  console.warn(
    'WARNING: JWT_SECRET is not set.'
  );
}

// Determine enabled providers
config.enabledProviders = [];

if (config.providers.openai.apiKey) {
  config.enabledProviders.push('openai');
}

if (config.providers.anthropic.apiKey) {
  config.enabledProviders.push('anthropic');
}

if (!config.enabledProviders.length) {
  console.warn(
    'WARNING: No LLM providers configured.'
  );
}

module.exports = config;
