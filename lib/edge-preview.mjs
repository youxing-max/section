// Edge proxy for the original SECTION interface. The Node origin is reachable only through
// a gateway-protected /section-preview route and exposes synthetic reports in preview mode.
import { X509Certificate } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { isIPv4 } from 'node:net';
import { Readable } from 'node:stream';
import { checkServerIdentity } from 'node:tls';

export const PREVIEW_PREFIX = '/section-preview';
const json = (status, code) => new Response(JSON.stringify({ code, error: '预览服务暂不可用。' }), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});
const GET_ROUTES = [/^\/api\/(?:domains|history|systemic|notifications|ai\/status)$/, /^\/api\/report\/[A-Za-z0-9_-]+(?:\/(?:compare|export|ticket))?$/,
  /^\/api\/investigate\/stream$/, /^\/share\/[A-Za-z0-9_-]+(?:\/[a-z-]+)?$/, /^\/healthz$/];
const POST_ROUTES = new Set(['/api/agent', '/api/notifications/read']);

export function previewAllowed(method, pathname) {
  return method === 'GET' ? GET_ROUTES.some(re => re.test(pathname)) : method === 'POST' && POST_ROUTES.has(pathname);
}

function pinnedTransport(ip, encoded) {
  const cert = new X509Certificate(Buffer.from(encoded, 'base64'));
  if (cert.ca || !cert.checkIP(ip) || !cert.verify(cert.publicKey) ||
      !(Date.parse(cert.validFrom) <= Date.now() && Date.now() < Date.parse(cert.validTo))) throw new Error('invalid origin certificate');
  return (url, { method, headers, body, signal }) => new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method, headers, signal, agent: false, ca: cert.toString(), rejectUnauthorized: true, minVersion: 'TLSv1.2',
      checkServerIdentity(host, peer) { return checkServerIdentity(host, peer) || (cert.raw.equals(peer.raw) ? undefined : new Error('certificate mismatch')); },
    }, res => resolve(res));
    req.on('error', reject);
    req.end(body);
  });
}

function config(env) {
  if (!env || env.SHIPCHECK_STAGING_ONLY !== '1') throw new Error('not enabled');
  const key = env.SHIPCHECK_ORIGIN_KEY;
  const base = new URL(env.SHIPCHECK_ORIGIN_URL);
  if (typeof key !== 'string' || !/^scgw_[a-f0-9]{64}$/.test(key) || base.protocol !== 'https:' || base.origin !== env.SHIPCHECK_ORIGIN_URL ||
      !isIPv4(base.hostname) || base.port || typeof env.SHIPCHECK_ORIGIN_CERT_B64 !== 'string') throw new Error('invalid configuration');
  return { key, base, cert: env.SHIPCHECK_ORIGIN_CERT_B64 };
}

export function previewRoute(_name, env, { buildId } = {}) {
  if (typeof buildId !== 'string' || !/^[a-f0-9]{64}$/.test(buildId)) return () => json(503, 'PREVIEW_BUILD_INVALID');
  let server; try { server = config(env); } catch { return () => json(503, 'PREVIEW_NOT_CONFIGURED'); }
  let send; try { send = pinnedTransport(server.base.hostname, server.cert); } catch { return () => json(503, 'PREVIEW_ORIGIN_UNAVAILABLE'); }
  return async ({ request } = {}) => {
    if (!request) return json(503, 'PREVIEW_NOT_CONFIGURED');
    let pathname; let search = '';
    try { const requestUrl = new URL(request.url); pathname = requestUrl.pathname; search = requestUrl.search; } catch { return json(400, 'PREVIEW_BAD_REQUEST'); }
    if (!previewAllowed(request.method, pathname)) return json(403, 'PREVIEW_ROUTE_DISABLED');
    const timeout = AbortSignal.timeout(18000);
    try {
      let body; const headers = { authorization: 'Bearer ' + server.key, accept: request.headers.get('accept') || '*/*' };
      if (request.method === 'POST') {
        const nativeRequest = new Request(request, { signal: timeout });
        const bytes = new Uint8Array(await nativeRequest.arrayBuffer());
        if (bytes.byteLength > 64 * 1024) return json(413, 'PREVIEW_BODY_TOO_LARGE');
        body = bytes; headers['content-type'] = request.headers.get('content-type') || 'application/json';
      }
      const target = server.base.origin + PREVIEW_PREFIX + pathname + search;
      const upstream = await send(target, { method: request.method, headers, body, signal: timeout });
      const contentType = upstream.headers['content-type'] || 'application/octet-stream';
      const responseHeaders = new Headers({ 'cache-control': 'no-store', 'x-section-build-id': buildId });
      for (const name of ['content-type', 'content-disposition', 'retry-after', 'www-authenticate', 'x-content-type-options']) {
        if (typeof upstream.headers[name] === 'string') responseHeaders.set(name, upstream.headers[name]);
      }
      if (contentType.includes('text/event-stream')) {
        return new Response(Readable.toWeb(upstream), { status: upstream.statusCode || 502, headers: responseHeaders });
      }
      const chunks = []; let size = 0;
      for await (const chunk of upstream) { size += chunk.length; if (size > 8 * 1024 * 1024) { upstream.destroy(); return json(502, 'PREVIEW_RESPONSE_TOO_LARGE'); } chunks.push(chunk); }
      responseHeaders.set('content-length', String(size));
      return new Response(Buffer.concat(chunks), { status: upstream.statusCode || 502, headers: responseHeaders });
    } catch { return json(503, 'PREVIEW_ORIGIN_UNAVAILABLE'); }
  };
}
