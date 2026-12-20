import { chat, isLlmEnabled, llmConfig } from './llm.mjs';
import { createSafeEndpointFetch, normalizeCustomBaseUrl } from './custom-endpoint.mjs';

// 访客只选供应商，不能把任意地址或本机网关指定为个人密钥的目的地。
// custom 只是标记；真实地址由用户显式提供，并在请求时通过安全端点校验。
const providers = [
  { id: 'deepseek', name: 'DeepSeek', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
  { id: 'openai', name: 'OpenAI', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
  { id: 'qwen', name: '通义千问', baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus' },
  { id: 'custom', name: '自定义（OpenAI 兼容）', baseUrl: '', model: '', custom: true },
];
export const MODEL_PROVIDERS = providers;
export const validModelName = value => typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,95}$/.test(value);
export const validModelKey = value => typeof value === 'string' && /^[!-~]{1,512}$/.test(value);
export function publicModelProviders() {
  return providers.map(p => ({ id: p.id, name: p.name, model: p.custom ? '' : p.model }));
}

const loopback = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);
export function localAccess(req, host, url) {
  const local = loopback.has(host) && loopback.has(url.hostname) && loopback.has(req.socket.remoteAddress)
    && !Object.keys(req.headers).some(key => key === 'forwarded' || key.startsWith('x-forwarded-'));
  return { local, secure: local };
}

export function modelStatus({ local, secure }) {
  const cfg = local ? llmConfig() : null;
  const enabled = isLlmEnabled(cfg);
  let endpoint = null;
  if (enabled) {
    try { endpoint = new URL(cfg.baseUrl).host; } catch { /* 不回显错误配置 */ }
  }
  return { enabled, local, model: enabled ? cfg.model : null, endpoint, providers: secure ? providers : [] };
}

const CUSTOM_AI_KEYS = new Set(['source', 'provider', 'model', 'apiKey', 'baseUrl', 'custom']);
const invalidModel = () => Object.assign(new Error('模型来源不可用或个人配置无效。'), { code: 'INVALID_MODEL' });

function customModelConfig({ baseUrl, model, apiKey }, allowLocal) {
  let canonical;
  try { canonical = normalizeCustomBaseUrl(baseUrl, { allowLocal }); }
  catch { throw invalidModel(); }
  try {
    return {
      source: 'personal', baseUrl: canonical, model, apiKey, custom: true,
      fetchImpl: createSafeEndpointFetch(canonical, { allowLocal }),
    };
  } catch { throw invalidModel(); }
}

// null 表示只用规则。任何无效输入都不能回退到部署者的密钥。
export function requestModel(ai, { local, secure }) {
  if (ai == null || ai.source === 'rules') return null;
  if (ai.source === 'server' && local) return llmConfig();
  const provider = providers.find(p => p.id === ai.provider);
  if (!secure || ai.source !== 'personal' || !provider) throw invalidModel();
  if (provider.custom) {
    const allowLocal = local === true;
    if (!Object.keys(ai).every(key => CUSTOM_AI_KEYS.has(key))) throw invalidModel();
    if (typeof ai.baseUrl !== 'string' || !validModelName(ai.model) || !validModelKey(ai.apiKey)) throw invalidModel();
    return customModelConfig({ baseUrl: ai.baseUrl, model: ai.model, apiKey: ai.apiKey }, allowLocal);
  }
  if (!Object.hasOwn(ai, 'baseUrl') && validModelName(ai.model) && validModelKey(ai.apiKey)) {
    return { source: 'personal', baseUrl: provider.baseUrl, model: ai.model, apiKey: ai.apiKey };
  }
  throw invalidModel();
}

// Only provider metadata and the encrypted user's saved key can produce this config.
export function personalConfigFromSaved(saved, { allowLocal = false } = {}) {
  if (!saved || saved.active === false) return null;
  const provider = providers.find(p => p.id === saved.provider);
  if (!provider || !validModelName(saved.model) || !validModelKey(saved.apiKey)) return null;
  if (provider.custom) {
    if (typeof saved.baseUrl !== 'string') return null;
    const local = allowLocal === true;
    let canonical;
    try { canonical = normalizeCustomBaseUrl(saved.baseUrl, { allowLocal: local }); }
    catch { return null; }
    try {
      return {
        source: 'personal', baseUrl: canonical, model: saved.model, apiKey: saved.apiKey, custom: true,
        fetchImpl: createSafeEndpointFetch(canonical, { allowLocal: local }),
      };
    } catch { return null; }
  }
  return { source: 'personal', baseUrl: provider.baseUrl, model: saved.model, apiKey: saved.apiKey };
}

export async function testModel(cfg) {
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED' };
  const result = await chat([{ role: 'user', content: 'Reply with OK only.' }], { maxTokens: 128, timeout: 12000 }, cfg);
  return result.ok ? { ok: true, elapsedMs: result.elapsedMs } : { ok: false, error: result.error };
}
