import { createHash, X509Certificate } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { isIPv4 } from 'node:net';
import { Readable } from 'node:stream';
import { checkServerIdentity } from 'node:tls';
import { createReportStore } from './store.mjs';
import { reportOwnerKey } from './report-scope.mjs';

const failure = () => new Error('预发源站不可用。');
const cap = 1024 * 1024;
export const testSessionSlot = value => typeof value === 'string' && /^sct_([ab])_[A-Za-z0-9_-]{43}$/.exec(value)?.[1];

async function readReply(response) {
  if (!response.ok || response.redirected || !response.headers.get('content-type')?.startsWith('application/json') ||
      Number(response.headers.get('content-length')) > cap) {
    await response.body?.cancel();
    throw failure();
  }
  const pieces = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > cap) throw failure();
    pieces.push(chunk);
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(pieces)));
}

// Only the configured, self-signed leaf may authenticate an IP origin. Never change global TLS trust.
function pinnedTransport(ip, encoded) {
  if (typeof encoded !== 'string' || encoded.length > 8192) throw failure();
  const cert = new X509Certificate(Buffer.from(encoded, 'base64'));
  if (cert.ca || !cert.checkIP(ip) || !cert.verify(cert.publicKey) ||
      !(Date.parse(cert.validFrom) <= Date.now() && Date.now() < Date.parse(cert.validTo))) throw failure();
  return (url, { method, headers, body, signal }) => new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method, headers, signal, agent: false, ca: cert.toString(),
      rejectUnauthorized: true, minVersion: 'TLSv1.2',
      checkServerIdentity(host, peer) {
        return checkServerIdentity(host, peer) || (cert.raw.equals(peer.raw) ? undefined : failure());
      },
    }, res => {
      if (res.statusCode !== 200 && res.statusCode !== 401) { res.destroy(); reject(failure()); return; }
      resolve(new Response(Readable.toWeb(res), { status: res.statusCode, headers: res.headers }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

// The URL is a server binding. No request path, query, header or user-supplied URL is forwarded.
export function originClients(env, { fetchImpl = fetch } = {}) {
  const base = new URL(env.SHIPCHECK_ORIGIN_URL);
  const key = env.SHIPCHECK_ORIGIN_KEY;
  const ip = isIPv4(base.hostname);
  if (base.protocol !== 'https:' || base.origin !== env.SHIPCHECK_ORIGIN_URL || base.origin === env.SHIPCHECK_STAGING_ORIGIN ||
      (!ip && (env.SHIPCHECK_ORIGIN_CERT_B64 != null || !/^[a-z0-9.-]+[.][a-z]{2,}$/.test(base.hostname))) ||
      typeof key !== 'string' || !/^scgw_[a-f0-9]{64}$/.test(key)) throw failure();
  const send = ip ? pinnedTransport(base.hostname, env.SHIPCHECK_ORIGIN_CERT_B64) : fetchImpl;
  const url = base.origin + '/section/v1';
  return (request, binding) => {
    const token = /^Bearer ([^ ]+)$/i.exec(request?.headers.get('authorization') || '')?.[1];
    const slot = testSessionSlot(token);
    const digest = slot && createHash('sha256').update(token).digest('hex');
    const identity = { issuer: base.origin, subject: slot };
    const owner = reportOwnerKey(identity);
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(8500)]);
    const call = async (action, fields = {}) => {
      if (!digest && action !== 'binding') throw failure();
      try {
        const response = await send(url, { method: 'POST', signal, redirect: 'error', credentials: 'omit', cache: 'no-store',
          headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json' },
          body: JSON.stringify({ action, binding, digest: action === 'binding' ? undefined : digest, ...fields }),
        });
        if (response.status === 401 && action === 'identity') { await response.body?.cancel(); return null; }
        return await readReply(response);
      } catch { throw failure(); }
    };
    return {
      async checkBinding() { return (await call('binding'))?.matched === true; },
      async authenticate() {
        if (!slot) return null;
        const verified = await call('identity');
        return verified?.subject === slot ? identity : null;
      },
      admit({ owner: requested, cost }) {
        if (requested !== owner) throw failure();
        return call('admit', { cost });
      },
      async openStore(requested) {
        if (requested !== owner) throw failure();
        const { revision, snapshot, subject } = await call('read');
        if (subject !== slot || !Number.isSafeInteger(revision) || revision < 1 || typeof snapshot !== 'string') throw failure();
        const store = createReportStore({ read: () => snapshot });
        return { getReport: store.getReport, listDomains: store.listDomains, stats: store.stats, listHistory: store.listHistory,
          async updateReport(id, { investigation }) {
            const saved = await call('save', { id, revision, investigation });
            return saved?.revision === revision + 1;
          },
        };
      },
    };
  };
}
