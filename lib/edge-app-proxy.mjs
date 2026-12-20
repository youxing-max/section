// EdgeOne Makers production proxy: original public app on Edge, real APIs on the SECTION host.
import { X509Certificate } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { isIPv4 } from 'node:net';
import { Readable } from 'node:stream';
import { checkServerIdentity } from 'node:tls';

export const APP_PROXY_PREFIX = '/section-app';
const failure = code => new Response(JSON.stringify({ code, error: '服务暂不可用，请稍后再试。' }), { status: 503, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
const bad = (status, code, extra = {}) => new Response(JSON.stringify({ code, error: '请求无效。' }), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extra } });
const forbidden = () => new Response(JSON.stringify({ code: 'CSRF_BLOCKED', error: '跨站请求被拒绝' }), { status: 403, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
const passHeaders = ['allow', 'content-type', 'content-disposition', 'retry-after', 'www-authenticate', 'x-content-type-options', 'content-security-policy', 'referrer-policy', 'x-frame-options', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'permissions-policy', 'strict-transport-security'];
function trustedPublicOrigin(env) {
  const raw = env?.SHIPCHECK_PUBLIC_ORIGIN;
  if (typeof raw !== 'string' || raw !== raw.trim() || !raw.startsWith('https://')) return null;
  try { const parsed = new URL(raw); return parsed.protocol === 'https:' && parsed.origin === raw ? raw : null; } catch { return null; }
}
function pinnedTransport(ip, encoded, signal) {
  const cert = new X509Certificate(Buffer.from(encoded, 'base64'));
  if (cert.ca || !cert.checkIP(ip) || !cert.verify(cert.publicKey) ||
      !(Date.parse(cert.validFrom) <= Date.now() && Date.now() < Date.parse(cert.validTo))) throw new Error('invalid origin certificate');
  return (url, { method, headers, body }) => new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method, headers, signal, agent: false, ca: cert.toString(), rejectUnauthorized: true, minVersion: 'TLSv1.2',
      checkServerIdentity(host, peer) { return checkServerIdentity(host, peer) || (cert.raw.equals(peer.raw) ? undefined : new Error('certificate mismatch')); },
    }, res => resolve(res));
    req.on('error', reject);
    req.end(body);
  });
}
function settings(env, transport) {
  if (!env || env.SHIPCHECK_PRODUCTION_PROXY !== '1') throw new Error('production proxy not enabled');
  const base = new URL(env.SHIPCHECK_ORIGIN_URL);
  const key = env.SHIPCHECK_ORIGIN_KEY;
  const cert = env.SHIPCHECK_ORIGIN_CERT_B64;
  if (base.protocol !== 'https:' || base.origin !== env.SHIPCHECK_ORIGIN_URL || !isIPv4(base.hostname) || base.port
      || typeof key !== 'string' || !/^scgw_[a-f0-9]{64}$/.test(key) || typeof cert !== 'string') throw new Error('invalid origin settings');
  const send = typeof transport === 'function' ? transport : pinnedTransport(base.hostname, cert, AbortSignal.timeout(120000));
  return { base, key, send };
}
export function appRoute(_name, env, { buildId, send: transport } = {}) {
  if (typeof buildId !== 'string' || !/^[a-f0-9]{64}$/.test(buildId)) return () => failure('PRODUCTION_BUILD_INVALID');
  const ownOrigin = trustedPublicOrigin(env);
  let server; try { server = settings(env, transport); } catch { return () => failure('PRODUCTION_PROXY_NOT_CONFIGURED'); }
  return async ({ request } = {}) => {
    if (!request) return failure('PRODUCTION_PROXY_NOT_CONFIGURED');
    // Browsers attach Origin to state-changing same-origin requests. Check it against the configured
    // public origin before reading the body or contacting the origin; never forward a foreign origin.
    // Missing SHIPCHECK_PUBLIC_ORIGIN fails closed only for Origin-bearing requests (CLI/curl still work).
    const requestOrigin = request.headers.get('origin');
    if (requestOrigin !== null && (!ownOrigin || requestOrigin !== ownOrigin)) return forbidden();
    let pathname; let search = '';
    try { const incoming = new URL(request.url); pathname = incoming.pathname; search = incoming.search; } catch { return bad(400, 'BAD_REQUEST'); }
    if (!(/^\/api\/[A-Za-z0-9_./\[\]-]+$/.test(pathname) || /^\/share\/[A-Za-z0-9_-]+(?:\/[a-z-]+)?$/.test(pathname) || pathname === '/healthz')) return bad(404, 'NOT_FOUND');
    if (!['GET', 'HEAD', 'POST', 'DELETE'].includes(request.method)) return bad(405, 'METHOD_NOT_ALLOWED', { allow: 'GET, HEAD, POST, DELETE' });
    try {
      const headers = { authorization: 'Bearer ' + server.key, accept: request.headers.get('accept') || '*/*' };
      // Forward only SECTION's own session/config cookies; never forward platform preview cookies.
      const rawCookies = (request.headers.get('cookie') || '').split(';').map(part => part.trim());
      const ownCookies = [];
      for (const name of ['section_session', 'section_model']) {
        const part = rawCookies.find(item => item.startsWith(name + '='));
        const value = part?.slice(name.length + 1);
        if (value && /^[A-Za-z0-9_-]{43}$/.test(value)) ownCookies.push(name + '=' + value);
      }
      if (ownCookies.length) headers.cookie = ownCookies.join('; ');
      let body;
      if (request.method === 'POST') {
        const nativeRequest = new Request(request, { signal: AbortSignal.timeout(120000) });
        const bytes = new Uint8Array(await nativeRequest.arrayBuffer());
        if (bytes.byteLength > 2 * 1024 * 1024) return bad(413, 'PAYLOAD_TOO_LARGE');
        body = bytes; headers['content-type'] = request.headers.get('content-type') || 'application/json';
      }
      const upstream = await server.send(server.base.origin + APP_PROXY_PREFIX + pathname + search, { method: request.method, headers, body });
      const responseHeaders = new Headers({ 'cache-control': 'no-store', 'x-section-build-id': buildId });
      for (const name of passHeaders) if (typeof upstream.headers[name] === 'string') responseHeaders.set(name, upstream.headers[name]);
      const cookies = upstream.headers['set-cookie'];
      if (Array.isArray(cookies)) for (const cookie of cookies) responseHeaders.append('set-cookie', cookie);
      else if (typeof cookies === 'string') responseHeaders.set('set-cookie', cookies);
      const type = upstream.headers['content-type'] || 'application/octet-stream';
      if (type.includes('text/event-stream')) return new Response(Readable.toWeb(upstream), { status: upstream.statusCode || 502, headers: responseHeaders });
      const chunks = []; let size = 0;
      for await (const chunk of upstream) { size += chunk.length; if (size > 32 * 1024 * 1024) { upstream.destroy(); return failure('PRODUCTION_RESPONSE_TOO_LARGE'); } chunks.push(chunk); }
      responseHeaders.set('content-length', String(size));
      return new Response(request.method === 'HEAD' ? null : Buffer.concat(chunks), { status: upstream.statusCode || 502, headers: responseHeaders });
    } catch { return failure('PRODUCTION_ORIGIN_UNAVAILABLE'); }
  };
}
