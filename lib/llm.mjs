// lib/llm.mjs —— LLM 提供方抽象：OpenAI 兼容网关 + 优雅降级
//
// 设计原则：
// 1. 没有配 key 时**不能失败**，所有 AI 能力必须能退回到规则引擎。
// 2. 超时、限流、空响应都要有兜底，不能让一份体检报告因为模型抖动而丢掉。
// 3. 推理模型可能把 token 全花在 reasoning_content 上，必须显式兜住。

// 推理模型会先把 token 花在 reasoning 上，正文预算必须留足，
// 否则会出现「思考到一半被截断、正文为空」的情况。
const DEFAULTS = { timeout: 60000, maxTokens: 6000, temperature: 0.2 };

export function llmConfig() {
  const env = typeof process !== 'undefined' && process.env ? process.env : {};
  return {
    baseUrl: String(env.SHIPCHECK_LLM_BASE_URL || env.LLM_API_ENDPOINT || env.OPENAI_BASE_URL || '').replace(/\/+$/, ''),
    apiKey: String(env.SHIPCHECK_LLM_API_KEY || env.LLM_API_KEY || env.OPENAI_API_KEY || ''),
    model: String(env.SHIPCHECK_LLM_MODEL || env.LLM_MODEL || 'deepseek-chat'),
  };
}

export function isLlmEnabled(cfg = llmConfig()) {
  return Boolean(cfg?.baseUrl && cfg.apiKey);
}

function buildBody(messages, opts, model) {
  return {
    model,
    messages,
    temperature: opts.temperature === undefined ? DEFAULTS.temperature : opts.temperature,
    max_tokens: opts.maxTokens || DEFAULTS.maxTokens,
    stream: Boolean(opts.stream),
  };
}

/** 非流式。失败时返回 { ok:false, error }，不抛。 */
export async function chat(messages, opts = {}, cfg = llmConfig()) {
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED' };

  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeout || DEFAULTS.timeout);
  try {
    const fetchImpl = cfg.fetchImpl || fetch;
    const res = await fetchImpl(cfg.baseUrl + '/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + cfg.apiKey },
      body: JSON.stringify(buildBody(messages, opts, cfg.model)),
      redirect: 'error',
      signal: controller.signal,
    });
    if (!res.ok) return { ok: false, error: 'HTTP_' + res.status };
    const data = await res.json();
    const choice = data?.choices?.[0];
    const content = typeof choice?.message?.content === 'string' ? choice.message.content : '';
    const truncated = ['length', 'max_tokens'].includes(choice?.finish_reason);
    const usage = data?.usage || null, elapsedMs = Date.now() - startedAt;
    // 空正文也可能产生用量。只区分是否有推理内容，不返回或记录推理原文。
    if (!content.trim()) {
      const error = truncated ? 'OUTPUT_LIMIT' : choice?.message?.reasoning_content ? 'REASONING_ONLY' : 'EMPTY_RESPONSE';
      return { ok: false, error, usage, elapsedMs };
    }
    return { ok: true, content, model: cfg.source === 'personal' ? cfg.model : data.model || cfg.model, usage, elapsedMs, truncated };
  } catch (err) {
    const error = controller.signal.aborted || err?.name === 'AbortError' ? 'TIMEOUT'
      : err instanceof SyntaxError ? 'INVALID_RESPONSE' : 'REQUEST_FAILED';
    return { ok: false, error, elapsedMs: Date.now() - startedAt };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 流式。逐块回调 onDelta(text)，返回完整文本。
 * 任何异常都不抛，返回已累积的内容 —— 部分失败也比整段丢失好。
 */
export async function chatStream(messages, onDelta, opts = {}, cfg = llmConfig()) {
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED', content: '' };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeout || DEFAULTS.timeout);
  let buffer = '';
  let full = '';
  let sawContent = false;
  let reasoningBuf = '';

  try {
    const fetchImpl = cfg.fetchImpl || fetch;
    const res = await fetchImpl(cfg.baseUrl + '/chat/completions', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + cfg.apiKey },
      body: JSON.stringify(buildBody(messages, { ...opts, stream: true }, cfg.model)),
      redirect: 'error',
      signal: controller.signal,
    });
    if (!res.ok) return { ok: false, error: 'HTTP_' + res.status, content: '' };
    if (!res.body) return { ok: false, error: 'NO_BODY', content: '' };

    const decoder = new TextDecoder();
    for await (const chunk of res.body) {
      buffer += decoder.decode(chunk, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('data:')) continue;
        const payload = trimmed.slice(5).trim();
        if (payload === '[DONE]') continue;
        try {
          const json = JSON.parse(payload);
          const delta = json.choices && json.choices[0] && json.choices[0].delta;
          if (!delta) continue;
          // 推理模型的 reasoning_content 是内部思考，不能当正文吐给用户。
          // 只在最终 content 为空时才作为兜底，且不流式输出。
          const piece = typeof delta.content === 'string' ? delta.content : '';
          const think = typeof delta.reasoning_content === 'string' ? delta.reasoning_content : '';
          if (think) reasoningBuf += think;
          if (piece) {
            sawContent = true;
            full += piece;
            try { onDelta(piece, full); } catch { /* 回调失败不影响主流程 */ }
          }
        } catch { /* 跳过不完整帧 */ }
      }
    }
    // 只消费 content。reasoning 是模型内部思考，不能当答案返回。
    // 如果模型把预算全花在思考上（content 为空），如实报告，让上游降级到规则引擎。
    if (!sawContent) {
      return { ok: false, error: 'REASONING_ONLY', content: '', reasoningTokens: reasoningBuf.length };
    }
    return { ok: true, content: full, model: cfg.model };
  } catch (err) {
    return { ok: full.length > 0, error: err.name === 'AbortError' ? 'TIMEOUT' : 'REQUEST_FAILED', content: full };
  } finally {
    clearTimeout(timer);
  }
}
