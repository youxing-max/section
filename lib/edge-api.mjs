// 持有已验证身份的报告 API 候选；未接到公开路由。
import { homeInputError } from '../public/report-facts.js';
import { answerQuestion } from './advise.mjs';
import { compareReports } from './drift.mjs';
import { toMarkdown } from './export.mjs';
import { renderShareCard, SHARE_TEMPLATES } from './sharecard.mjs';
import { reportOwnerKey } from './report-scope.mjs';
import { generateSummary, askStream } from './ai.mjs';
import { modelStatus, requestModel, testModel } from './model-policy.mjs';
import { investigateSaved, MAX_INVESTIGATION_CALLS } from './agents/orchestrator.mjs';
import { VERSION as committeeVersion } from './agents/evidence.mjs';
import { buildTicket } from './ticket.mjs';
import { analyzeSystemic } from './systemic.mjs';

const H = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
const json = (status, payload, headers = H) => new Response(JSON.stringify(payload), { status, headers });
const html = (status, body) => new Response(body, { status, headers: {
  ...H, 'content-type': 'text/html; charset=utf-8', 'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
} });
const disabled = () => json(403, { code: 'ACTION_DISABLED', error: '此候选服务未启用站点体检、批量或自动复检。' });

const postOnly = new Set([
  'api/audit', 'api/batch', 'api/agent', 'api/notifications/read', 'api/verify', 'api/investigate/stream',
  'api/ai/summary', 'api/ai/fix', 'api/ai/chat', 'api/ai/attack',
]);
const maxBodyBytes = 64 * 1024;
const bodyReadTimeoutMs = 5000;
const invalid = code => Object.assign(new Error(code), { code });
const requireConnected = request => {
  if (request.signal.aborted) throw invalid('REQUEST_ABORTED');
};

function checkPostHeaders(request) {
  const origin = request.headers.get('origin');
  if (origin !== null && origin !== new URL(request.url).origin) throw invalid('CSRF_BLOCKED');
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    throw invalid('UNSUPPORTED_MEDIA_TYPE');
  }
  const length = request.headers.get('content-length');
  if (length !== null && !/^[0-9]+$/.test(length)) throw invalid('BAD_REQUEST');
  if (Number(length) > maxBodyBytes) throw invalid('PAYLOAD_TOO_LARGE');
}

async function readJson(request) {
  const reader = request.body?.getReader();
  if (!reader) throw invalid('BAD_REQUEST');
  const bytes = new Uint8Array(maxBodyBytes);
  let length = 0;
  let interrupted;
  const stop = code => {
    if (interrupted) return;
    interrupted = invalid(code);
    // Cancellation closes pending reads immediately; the underlying cancel hook may never settle.
    void reader.cancel().catch(() => {});
  };
  const abort = () => stop('REQUEST_ABORTED');
  const deadline = performance.now() + bodyReadTimeoutMs;
  const timer = setTimeout(() => stop('REQUEST_TIMEOUT'), bodyReadTimeoutMs);
  request.signal.addEventListener('abort', abort, { once: true });
  try {
    if (request.signal.aborted) abort();
    while (!interrupted) {
      const { value, done } = await reader.read().catch(() => { throw interrupted ?? invalid('BAD_REQUEST'); });
      if (performance.now() >= deadline) stop('REQUEST_TIMEOUT');
      if (interrupted || done) break;
      if (length + value.byteLength > maxBodyBytes) {
        stop('PAYLOAD_TOO_LARGE');
        break;
      }
      bytes.set(value, length);
      length += value.byteLength;
    }
    if (interrupted) throw interrupted;
  } finally {
    clearTimeout(timer);
    request.signal.removeEventListener('abort', abort);
    reader.releaseLock();
  }
  let body;
  try { body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length))); }
  catch { throw invalid('BAD_REQUEST'); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw invalid('BAD_REQUEST');
  return body;
}

const ROUTES = {
  healthz: async () => json(200, { ok: true, mode: 'private-candidate', committeeVersion }),

  'api/audit': async ({ body }) => {
    if (!String(body.target || '').trim()) throw invalid('EMPTY_TARGET');
    if (homeInputError(body.target)) throw invalid('INVALID_TARGET');
    return disabled();
  },

  'api/batch': async ({ body }) => {
    if (!Array.isArray(body.targets)) return json(400, { error: 'targets 必须是域名数组', code: 'BAD_REQUEST' });
    const targets = Array.from(new Set((body.targets || []).map((t) => String(t).trim()).filter(Boolean))).slice(0, 10);
    if (!targets.length) return json(400, { error: '请至少提供一个域名' });
    if (targets.some(homeInputError)) throw invalid('INVALID_TARGET');
    return disabled();
  },

  'api/batch/:id': disabled,

  'api/domains': async ({ store }) => json(200, { domains: await store.listDomains(), stats: await store.stats() }),
  'api/notifications': async ({ store }) => json(200, { notifications: await store.listNotifications() }),

  'api/notifications/read': async ({ store }) => {
    await store.markAllRead();
    return json(200, { ok: true });
  },

  'api/agent': async ({ body, store }) => {
    const report = await store.getReport(String(body.reportId || ''));
    if (!report) return json(404, { error: '报告不存在' });
    return json(200, answerQuestion(report, body.question));
  },

  'api/report/:id': async ({ params, store }) => {
    const report = await store.getReport(String(params.id));
    return report ? json(200, { report }) : json(404, { error: '报告不存在' });
  },

  'api/report/:id/export': async ({ params, request, store }) => {
    const report = await store.getReport(String(params.id));
    if (!report) return json(404, { error: '报告不存在' });
    const format = new URL(request.url).searchParams.get('format') || 'md';
    const dl = 'attachment; filename="section-' + report.hostname + '.' + (format === 'json' ? 'json' : 'md') + '"';
    if (format === 'json') {
      return new Response(JSON.stringify(report, null, 2), { status: 200, headers: { ...H, 'content-disposition': dl } });
    }
    return new Response(toMarkdown(report), { status: 200, headers: { ...H, 'content-type': 'text/markdown; charset=utf-8', 'content-disposition': dl } });
  },

  'api/cron/recheck': disabled,

  'share/:id': async ({ params, request, store }) => {
    const report = await store.getReport(String(params.id));
    if (!report) return html(404, '<h1>体检卡不存在</h1>');
    const tpl = new URL(request.url).searchParams.get('t') || 'paper';
    return html(200, renderShareCard(report, SHARE_TEMPLATES[tpl] ? tpl : 'paper'));
  },
};

export function route(name, { authenticate, admit, openStore, acceptBody } = {}) {
  const handler = Object.hasOwn(ROUTES, name) ? ROUTES[name] : null;
  const cost = name === 'api/investigate/stream' ? MAX_INVESTIGATION_CALLS : 1;
  // authenticate must verify identity on the server; never forward client-supplied identity headers.
  const methods = name === 'api/ai/status' ? ['GET', 'POST'] : name === 'healthz' ? ['GET', 'HEAD'] : postOnly.has(name) ? ['POST'] : ['GET'];
  return async ({ request, params = {} } = {}) => {
    if (!handler) return json(404, { code: 'NOT_FOUND', error: '接口不存在。' });
    if (name === 'api/cron/recheck') return disabled();
    if (!methods.includes(request?.method)) return new Response(null, { status: 405, headers: { ...H, allow: methods.join(', ') } });
    if (name === 'healthz') return request.method === 'HEAD' ? new Response(null, { headers: H }) : handler();
    if ([authenticate, admit, openStore].some(adapter => typeof adapter !== 'function')) {
      return json(503, { code: 'PRIVATE_SERVICE_NOT_CONFIGURED', error: '报告服务尚未配置身份、预算或存储。' });
    }
    const unavailable = () => json(503, { code: 'BUDGET_UNAVAILABLE', error: '用量校验暂不可用，请稍后重试。' });
    try {
      const post = request.method === 'POST';
      requireConnected(request);
      if (post) checkPostHeaders(request);
      const owner = reportOwnerKey(await authenticate(request));
      requireConnected(request);
      if (!owner) return json(401, { code: 'AUTH_REQUIRED', error: '请先验证身份。' });
      let decision;
      try { decision = await admit({ owner, cost }); } catch { return unavailable(); }
      if (decision?.allowed !== true) {
        if (decision?.allowed !== false || !Number.isSafeInteger(decision.retryAfter) || decision.retryAfter < 1) return unavailable();
        return json(429, { code: 'BUDGET_EXHAUSTED', error: '请求额度已用完，请稍后重试。' },
          { ...H, 'retry-after': String(decision.retryAfter) });
      }
      const body = post ? await readJson(request) : undefined;
      requireConnected(request);
      if (body && acceptBody && !acceptBody(body)) {
        return json(400, { code: 'UNSUPPORTED_FIELDS', error: '预发只接受规则报告请求，不接收模型 Key。' });
      }
      const store = await openStore(owner);
      return await handler({ request, params, store, body });
    } catch (err) {
      const code = err?.code;
      if (code === 'REQUEST_TIMEOUT' || code === 'REQUEST_ABORTED') return json(408, { code, error: '请求未读完或已中断。' });
      if (code === 'BAD_REQUEST') return json(400, { code, error: '请求体必须是合法的 UTF-8 JSON 对象。' });
      if (code === 'UNSUPPORTED_MEDIA_TYPE') return json(415, { code, error: '请求需使用 application/json。' });
      if (code === 'PAYLOAD_TOO_LARGE') return json(413, { code, error: '请求体超过 64 KiB。' });
      if (code === 'CSRF_BLOCKED') return json(403, { code, error: '跨源请求被拒绝。' });
      if (code === 'INVALID_MODEL') return json(400, { error: '模型来源不可用或个人配置无效。', code });
      if (['INVALID_TARGET', 'PRIVATE_TARGET', 'EMPTY_TARGET'].includes(code)) {
        return json(400, { error: '请输入获授权站点的公开首页地址。', code });
      }
      return json(502, { code: 'INTERNAL', error: '报告服务暂不可用。' });
    }
  };
}

// 云端候选返回缓冲后的事件帧。

const sseBody = (frames) => frames.map((f) => 'event: ' + f.event + '\ndata: ' + JSON.stringify(f.data) + '\n\n').join('');
const sseResponse = (frames) => new Response(sseBody(frames), { status: 200, headers: { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });

// EdgeOne 不接受访客指定本机来源。GET 尤其不能从 URL 取得密钥或触发环境变量计费。
const access = request => ({ local: false, secure: new URL(request.url).protocol === 'https:' });

Object.assign(ROUTES, {
  'api/ai/status': async ({ request, body }) => {
    const policy = access(request);
    if (request.method === 'GET') return json(200, modelStatus(policy));
    return json(200, await testModel(requestModel(body.ai, policy)));
  },

  'api/ai/summary': async ({ request, body, store }) => {
    const cfg = requestModel(body.ai, access(request));
    const report = await store.getReport(String(body.reportId || ''));
    if (!report) return json(404, { error: '报告不存在', code: 'NOT_FOUND' });
    const result = await generateSummary(report, cfg);
    return json(result.ok ? 200 : 502, result);
  },

  'api/ai/fix': async () => json(403, { error: '仅本机模型可用' }),
  'api/ai/attack': async () => json(403, { error: '仅本机模型可用' }),

  // EdgeOne 云函数不保证支持流式，这里一次性返回完整 SSE 帧。
  'api/ai/chat': async ({ request, body, store }) => {
    const cfg = requestModel(body.ai, access(request));
    const report = await store.getReport(String(body.reportId || ''));
    if (!report) return json(404, { error: '报告不存在', code: 'NOT_FOUND' });
    const frames = [];
    const result = await askStream(report, String(body.question || ''), (delta) => {
      frames.push({ event: 'delta', data: { text: delta } });
    }, cfg);
    if (result.ok) frames.push({ event: 'done', data: { content: result.content, model: result.model } });
    else frames.push({ event: 'failure', data: { error: result.error || 'AI_UNAVAILABLE', content: result.content || '' } });
    return sseResponse(frames);
  },

  'api/report/:id/ticket': async ({ params, request, store }) => {
    const report = await store.getReport(String(params.id));
    if (!report) return json(404, { error: '报告不存在', code: 'NOT_FOUND' });
    const ids = (new URL(request.url).searchParams.get('ids') || '').split(',').map((s) => s.trim()).filter(Boolean);
    return new Response(buildTicket(report, ids), {
      status: 200,
      headers: {
        ...H,
        'content-type': 'text/markdown; charset=utf-8',
        'content-disposition': 'attachment; filename="ticket-' + report.hostname + '.md"',
      },
    });
  },

  'api/systemic': async ({ store }) => {
    const domains = await store.listDomains();
    const reports = [];
    for (const d of domains) {
      if (!d.latest) continue;
      const r = await store.getReport(d.latest.id);
      if (r) reports.push(r);
    }
    return json(200, analyzeSystemic(reports));
  },

  'api/verify': async ({ body, store }) => {
    const report = await store.getReport(String(body.reportId || ''));
    return report ? disabled() : json(404, { code: 'NOT_FOUND', error: '报告不存在' });
  },

  // 边缘运行时缓冲事件；载荷与实时流一致。
  'api/investigate/stream': async ({ request, body, store }) => {
    const cfg = requestModel(body.ai, access(request));
    const report = await store.getReport(String(body.reportId || ''));
    if (!report && request.headers.get('accept')?.includes('text/event-stream')) {
      return sseResponse([{ event: 'failure', data: { error: '报告不存在' } }]);
    }
    if (!report) return json(404, { error: '报告不存在', code: 'NOT_FOUND' });
    const frames = [];
    try {
      await investigateSaved(report, body.mode, store, (event, data) => frames.push({ event, data }), cfg);
    } catch {
      frames.push({ event: 'failure', data: { error: '轮检未完成或结果未保存，请重试。' } });
    }
    return sseResponse(frames);
  },

  'api/history': async ({ request, store }) => json(200, { history: await store.listHistory(new URL(request.url).searchParams.get('domain') || '') }),

  'api/report/:id/compare': async ({ params, request, store }) => {
    const current = await store.getReport(String(params.id));
    if (!current) return json(404, { error: '报告不存在', code: 'NOT_FOUND' });
    const otherId = new URL(request.url).searchParams.get('with') || '';
    const other = otherId ? await store.getReport(otherId) : null;
    if (!other) return json(400, { error: '缺少对比对象', code: 'BAD_REQUEST' });
    return json(200, { comparison: compareReports(other, current) });
  },

  'share/:id/:template': async ({ params, store }) => {
    const report = await store.getReport(String(params.id));
    if (!report) return html(404, '<h1>体检卡不存在</h1>');
    const tpl = SHARE_TEMPLATES[params.template] ? String(params.template) : 'paper';
    return html(200, renderShareCard(report, tpl));
  },
});
