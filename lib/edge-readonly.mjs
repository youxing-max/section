// Public production read-only entries. No report storage, probes, schedules or model calls.
const HEADERS = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
const reply = (status, payload, method) => new Response(method === 'HEAD' ? null : JSON.stringify(payload), { status, headers: HEADERS });
export function previewRoute(name) {
  const health = name === 'healthz' || name === 'api/healthz';
  return async ({ request } = {}) => {
    const method = String(request?.method || '').toUpperCase();
    if (health && (method === 'GET' || method === 'HEAD')) {
      return new Response(method === 'HEAD' ? null : JSON.stringify({ ok: true, mode: 'read-only-preview' }), { status: 200, headers: HEADERS });
    }
    return reply(403, { ok: false, code: 'PREVIEW_READ_ONLY', error: '公开只读预览不开放此操作。' }, method);
  };
}
