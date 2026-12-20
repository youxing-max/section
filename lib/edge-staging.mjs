import { route } from './edge-api.mjs';
import { createSupabaseAdapters } from './supabase-adapters.mjs';
import { originClients } from './staging-origin.mjs';

// Only generated for the restricted staging artifact; the existing public entries do not import this module.
export const stagingEntries = Object.freeze({
  'healthz.js': 'healthz',
  'api/agent.js': 'api/agent',
  'api/domains.js': 'api/domains',
  'api/history.js': 'api/history',
  'api/report/[id]/index.js': 'api/report/:id',
  'api/report/[id]/compare.js': 'api/report/:id/compare',
  'api/report/[id]/export.js': 'api/report/:id/export',
  'api/investigate/stream.js': 'api/investigate/stream',
  'share/[id].js': 'share/:id',
  'share/[id]/[template].js': 'share/:id/:template',
});
const allowed = new Set(Object.values(stagingEntries));
export const STAGING_MODE = 'section-private-staging';
export const STAGING_BUILD_HEADER = 'x-section-build-id';
export const isStagingBuildId = id => typeof id === 'string' && /^[a-f0-9]{64}$/.test(id);
const allowedModes = ['quick', 'standard', 'deep'];
const blocked = (status, code, request) => new Response(request?.method === 'HEAD' ? null : JSON.stringify({ code }), {
  status, headers: { 'cache-control': 'no-store', 'content-type': 'application/json; charset=utf-8', 'x-content-type-options': 'nosniff' },
});

function acceptsReportBody(name, body) {
  if (typeof body.reportId !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(body.reportId)) return false;
  if (name === 'api/agent') {
    return Object.keys(body).every(key => ['reportId', 'question'].includes(key)) &&
      typeof body.question === 'string' && body.question.length <= 500;
  }
  if (name !== 'api/investigate/stream' || Object.keys(body).some(key => !['reportId', 'mode', 'ai'].includes(key))) return false;
  if (Object.hasOwn(body, 'mode') && !allowedModes.includes(body.mode)) return false;
  return !Object.hasOwn(body, 'ai') || (body.ai?.source === 'rules' && Object.keys(body.ai).length === 1);
}

function stagingHandler(name, env, transport) {
  if (!allowed.has(name)) return ({ request } = {}) => blocked(404, 'NOT_FOUND', request);
  let origin, clients, storage, pinned;
  try {
    origin = new URL(env.SHIPCHECK_STAGING_ORIGIN);
    storage = env.SHIPCHECK_STAGING_STORAGE ?? 'supabase';
    if (env.SHIPCHECK_STAGING_ONLY !== '1' || origin.protocol !== 'https:' || origin.origin !== env.SHIPCHECK_STAGING_ORIGIN) {
      throw new Error('invalid staging configuration');
    }
    const preview = env.SHIPCHECK_STAGING_MAKERS_PREVIEW ?? '0';
    if (!['0', '1', 'pinned'].includes(preview)) throw new Error('invalid preview mode');
    pinned = preview === 'pinned';
    if (pinned && (storage !== 'origin' || !isStagingBuildId(transport?.buildId) ||
        !/^[a-z0-9][a-z0-9-]{0,48}[.]edgeone[.]run$/.test(origin.host))) throw new Error('invalid preview binding');
    if (preview === '1') {
      const id = env.PAGES_DEPLOYMENT_ID ?? env.EDGEONE_DEPLOYMENT_ID ?? env.DEPLOYMENT_ID;
      if (!id) return ({ request } = {}) => blocked(503, 'STAGING_DEPLOYMENT_UNAVAILABLE', request);
      if (typeof id !== 'string' || !/^dp[a-z0-9]{10}$/.test(id) ||
          !/^[a-z0-9][a-z0-9-]{0,48}[.]edgeone[.]run$/.test(origin.host)) throw new Error('invalid preview binding');
      origin.hostname = origin.hostname.replace('.edgeone.run', '-' + id + '.edgeone.run');
    }
    if (storage === 'origin') {
      clients = originClients(env, transport);
    } else if (storage === 'supabase') {
      const subjects = (env.SHIPCHECK_STAGING_TESTERS || '').split(',').map(s => s.trim());
      if (subjects.length !== 2 || new Set(subjects).size !== 2) throw new Error('invalid staging subjects');
      const adapters = createSupabaseAdapters({
        project: env.SHIPCHECK_SUPABASE_URL, publicKey: env.SHIPCHECK_SUPABASE_PUBLISHABLE_KEY, serverKey: env.SHIPCHECK_SUPABASE_SECRET_KEY,
        subjects, perOwner: 36, total: 60,
      }, transport);
      clients = () => adapters;
    } else throw new Error('invalid staging storage');
  } catch {
    return ({ request } = {}) => blocked(503, 'STAGING_NOT_CONFIGURED', request);
  }
  return async (context = {}) => {
    if (!context.request) return blocked(403, 'STAGING_ORIGIN_REQUIRED');
    const incoming = new URL(context.request.url);
    let site = incoming.origin;
    if (pinned) {
      // The SDK exposes its internal host in request.url. The external host is only a candidate, never proof of identity.
      const forwarded = context.request.headers.get('eo-pages-host');
      const internal = !context.request.signal && (!incoming.hostname.endsWith('.edgeone.run') || incoming.host === forwarded);
      if (internal && forwarded) {
        site = 'https://' + forwarded;
      }
      const suffix = /^https:[/][/]([a-z0-9-]+)-dp[a-z0-9]{10}[.]edgeone[.]run$/.exec(site);
      if (!site.startsWith('https://')) return blocked(403, 'STAGING_HTTPS_REQUIRED', context.request);
      if (!suffix || suffix[1] + '.edgeone.run' !== origin.host) return blocked(403, forwarded ? 'STAGING_HOST_MISMATCH' : 'STAGING_PREVIEW_HOST_REQUIRED', context.request);
    } else if (site !== origin.origin) {
      return blocked(403, 'STAGING_ORIGIN_REQUIRED', context.request);
    }
    // Makers may remove Request.signal after buffering; keep deadlines without fabricating a client disconnect.
    if (!context.request.signal || site !== incoming.origin) {
      const signal = context.request.signal ?? AbortSignal.timeout(10000);
      // Canonicalize through the native Request slots, not the SDK's parsed body getter.
      const { method, headers, body } = new Request(context.request, { signal });
      const request = new Request(site + incoming.pathname + incoming.search, { method, headers, body, signal, duplex: 'half' });
      context = { ...context, request };
    }
    const adapters = clients(context.request, pinned ? { origin: site, buildId: transport.buildId } : undefined);
    if (pinned) {
      try {
        if (!await adapters.checkBinding()) return blocked(403, 'STAGING_BINDING_MISMATCH', context.request);
      } catch { return blocked(503, 'STAGING_BINDING_UNAVAILABLE', context.request); }
    }
    if (name === 'healthz' && context.request.method === 'GET') {
      return Response.json({ ok: true, mode: STAGING_MODE, storage }, { headers: { 'cache-control': 'no-store' } });
    }
    return route(name, { ...adapters, acceptBody: body => acceptsReportBody(name, body) })(context);
  };
}

export function stagingRoute(name, env, transport) {
  const buildId = transport?.buildId;
  if (buildId !== undefined && !isStagingBuildId(buildId)) {
    return ({ request } = {}) => blocked(503, 'STAGING_BUILD_INVALID', request);
  }
  const handle = stagingHandler(name, env, transport);
  if (buildId === undefined) return handle;
  return async context => {
    const response = await handle(context);
    response.headers.set(STAGING_BUILD_HEADER, buildId);
    return response;
  };
}
