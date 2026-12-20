import { randomUUID } from 'node:crypto';
import { createAdmission } from './request-admission.mjs';
import { createReportStore } from './store.mjs';

const projectUrl = new RegExp('^https://[a-z0-9]{20}[.]supabase[.]co/?$');
const publicApiKey = /^sb_publishable_[A-Za-z0-9_-]{1,120}$/;
const serverApiKey = /^sb_secret_[A-Za-z0-9_-]{1,120}$/;
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const ownerKey = /^[0-9a-f]{64}$/;
const snapshotLimit = 4 * 1024 * 1024;
const dbError = () => new Error('报告事务暂不可用。');
const identityError = () => new Error('身份验证暂不可用。');

export function supabaseIssuer(project) {
  return typeof project === 'string' && projectUrl.test(project) ? new URL(project).origin + '/auth/v1' : null;
}

// Eligibility only: this helper cannot attest identity without the project's Auth service.
export function eligibleSession(authorization, issuer, nowMs) {
  if (typeof authorization !== 'string' || authorization.length > 8192) return null;
  const match = /^Bearer [A-Za-z0-9_-]+[.]([A-Za-z0-9_-]+)[.][A-Za-z0-9_-]+$/i.exec(authorization);
  if (!match) return null;
  let claims;
  try { claims = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf8')); } catch { return null; }
  const unix = Math.floor(nowMs / 1000);
  if (!issuer || !Number.isFinite(unix) || claims?.iss !== issuer || claims.aud !== 'authenticated' || claims.role !== 'authenticated' ||
      claims.is_anonymous === true || typeof claims.sub !== 'string' || !uuid.test(claims.sub) ||
      !Number.isSafeInteger(claims.exp) || claims.exp <= unix) return null;
  return { subject: claims.sub, expiresAt: claims.exp };
}

export function createSupabaseAuthenticator({ project, publicKey, subjects }, { fetchImpl = fetch, now = Date.now } = {}) {
  const issuer = supabaseIssuer(project);
  if (!issuer || typeof publicKey !== 'string' || !publicApiKey.test(publicKey) ||
      (subjects !== undefined && (!Array.isArray(subjects) || !subjects.length || subjects.some(s => typeof s !== 'string' || !uuid.test(s))))) {
    throw new TypeError('身份服务配置无效。');
  }
  const allowed = subjects && new Set(subjects);

  return async request => {
    if (!request || new URL(request.url).protocol !== 'https:') return null;
    const authorization = request.headers.get('authorization');
    const claims = eligibleSession(authorization, issuer, now());
    if (!claims || (allowed && !allowed.has(claims.subject))) return null;
    // These local checks only reject; the project's Auth service must verify the actual token.
    try {
      const response = await fetchImpl(issuer + '/user', { method: 'GET',
        headers: { apikey: publicKey, authorization }, redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(5000) });
      if ([400, 401, 403].includes(response.status)) return null;
      if (!response.ok) throw identityError();
      const user = await response.json();
      return user?.id === claims.subject && user.aud === 'authenticated' && user.is_anonymous !== true && claims.expiresAt > Math.floor(now() / 1000)
        ? { issuer, subject: claims.subject } : null;
    } catch { throw identityError(); }
  };
}

// Use a dedicated project; the secret key bypasses RLS and must stay in the function runtime.
export function createSupabaseAdapters({ project, publicKey, subjects, serverKey, perOwner, total }, { fetchImpl = fetch, now = Date.now } = {}) {
  const authenticate = createSupabaseAuthenticator({ project, publicKey, subjects }, { fetchImpl, now });
  if (typeof serverKey !== 'string' || !serverApiKey.test(serverKey)) throw new TypeError('事务存储配置无效。');
  const table = new URL(project).origin + '/rest/v1/section_private_documents';

  async function rows(url, method, signal, { body, ignoreDuplicate } = {}) {
    const headers = { apikey: serverKey, accept: 'application/json' };
    if (body) {
      headers['content-type'] = 'application/json';
      headers.prefer = ignoreDuplicate ? 'resolution=ignore-duplicates,return=representation' : 'return=representation';
    }
    try {
      const response = await fetchImpl(url, { method, headers, body: body && JSON.stringify(body),
        signal, redirect: 'error', cache: 'no-store' });
      if (!response.ok) throw dbError();
      const data = await response.json();
      if (!Array.isArray(data) || data.length > 1) throw dbError();
      return data;
    } catch { throw dbError(); }
  }

  function documents(scope) {
    const resource = new URL(table);
    resource.searchParams.set('scope', 'eq.' + scope);
    async function readRow(signal) {
      const url = new URL(resource);
      url.searchParams.set('select', 'revision,snapshot');
      const [row] = await rows(url, 'GET', signal);
      if (row === undefined) return null;
      if (typeof row?.revision !== 'string' || !uuid.test(row.revision) ||
          typeof row.snapshot !== 'string' || Buffer.byteLength(row.snapshot) > snapshotLimit) throw dbError();
      return row;
    }

    return {
      read: async () => (await readRow(AbortSignal.timeout(5000)))?.snapshot ?? null,
      commit: async change => {
        const signal = AbortSignal.timeout(5000);
        for (let attempt = 0; attempt < 5; attempt++) {
          const row = await readRow(signal);
          const { snapshot, result } = change(row?.snapshot ?? null);
          if (snapshot === null) return result;
          if (typeof snapshot !== 'string' || Buffer.byteLength(snapshot) > snapshotLimit) throw dbError();
          const revision = randomUUID();
          const url = new URL(row ? resource : table);
          url.searchParams.set('select', 'revision');
          if (row) url.searchParams.set('revision', 'eq.' + row.revision);
          const body = row ? { snapshot, revision } : { scope, snapshot, revision };
          const written = await rows(url, row ? 'PATCH' : 'POST', signal, { body, ignoreDuplicate: !row });
          // Empty representation means a confirmed conflicting write. Never retry an ambiguous transport failure.
          if (written.length === 0) continue;
          if (written[0]?.revision !== revision) throw dbError();
          return result;
        }
        throw dbError();
      },
    };
  }

  return {
    authenticate,
    openStore: owner => {
      if (typeof owner !== 'string' || !ownerKey.test(owner)) throw dbError();
      return createReportStore(documents('report:' + owner));
    },
    admit: createAdmission(documents('admission'), { perOwner, total, now }),
  };
}
