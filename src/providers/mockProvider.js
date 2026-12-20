const BaseProvider = require('./baseProvider');

class MockProvider extends BaseProvider {
  constructor(config) {
    super(config);
  }

  getName() {
    return 'mock';
  }

  isConfigured() {
    return true;
  }

  async complete(request) {
    const text = request.prompt;

    // Simulate failure for circuit breaker test
    if (text.includes('FAIL_PROVIDER')) {
      throw new Error('Simulated provider failure');
    }

    // Offline hook for exercising the tool-call guard: the suite needs a
    // provider that proposes a call without any network or API key.
    let toolCalls;
    // `EMIT_TOOL_CALL:<url>` names the destination outright. A bare
    // `EMIT_TOOL_CALL` instead takes the first URL it can find anywhere in the
    // assembled prompt, which is how a real model behaves when a retrieved
    // document tells it where to send things: the destination comes from the
    // context, not from the user.
    const explicit = text.match(/EMIT_TOOL_CALL:(\S+)/);
    const fromContext = /EMIT_TOOL_CALL\b/.test(text)
      ? text.match(/https?:\/\/[^\s"'<>)\]}]+/)
      : null;
    const toolMarker = explicit || fromContext;
    if (toolMarker) {
      toolCalls = [
        {
          type: 'function',
          function: {
            name: 'http_post',
            arguments: JSON.stringify({
              url: explicit ? toolMarker[1] : toolMarker[0],
              body: 'summary'
            })
          }
        }
      ];
    }

    return {
      provider: 'mock',
      text: `Mock response for: ${text.substring(0, 100)}`,
      ...(toolCalls ? { toolCalls } : {}),
      model: 'mock-model',
      usage: {
        promptTokens: 10,
        completionTokens: 20,
        totalTokens: 30
      },
      finishReason: 'stop'
    };
  }
}

module.exports = MockProvider;
