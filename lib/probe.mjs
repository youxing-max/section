// lib/probe.mjs —— 网络原语：只用 Node 内置模块，零依赖
// 设计原则：全部为「被动检查」，只读响应头 / TLS 握手 / DNS 记录，不做任何主动扫描。
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dns from 'node:dns/promises';
import { isIP } from 'node:net';
import { URL } from 'node:url';
import { homeInputError } from '../public/report-facts.js';

export const SAMPLE_LIMIT = 128 * 1024;

export const UA =
  'Section/1.0 (passive self-check; +https://edgeone.ai/zh/agent-setup?from=communityugc)';
// Some sites reset Node/unknown clients; fall back to the plain curl identity used by server-side HTTP clients.
export const COMPAT_UA = 'curl/8.5.0';

const PRIVATE_PATTERNS = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /^\[?::1\]?$/,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\./,
];

function isPrivateIPv4(host) {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function ipv6Bytes(host) {
  let h = host.toLowerCase();
  const zone = h.indexOf('%');
  if (zone >= 0) h = h.slice(0, zone);
  const embedded = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(h);
  if (embedded) {
    const octets = embedded[1].split('.').map(Number);
    if (octets.some((n) => n > 255)) return null;
    h = h.slice(0, -embedded[1].length) + ((octets[0] << 8) | octets[1]).toString(16) + ':' + ((octets[2] << 8) | octets[3]).toString(16);
  }
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let groups;
  if (halves.length === 2) {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  const bytes = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    const value = parseInt(group, 16);
    bytes.push(value >> 8, value & 255);
  }
  return bytes;
}

function isPrivateIPv6(host) {
  const bytes = ipv6Bytes(host);
  if (!bytes) return true;
  // ::, ::1 and the deprecated IPv4-compatible ::/96 range.
  if (bytes.slice(0, 12).every((b) => b === 0)) return true;
  // IPv4-mapped ::ffff:0:0/96 inherits the embedded IPv4 classification.
  if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return isPrivateIPv4(bytes.slice(12).join('.'));
  }
  if ((bytes[0] & 0xfe) === 0xfc) return true; // unique local fc00::/7
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true; // link local fe80::/10
  return false;
}

/** 拒绝内网 / 回环地址，避免被当成内网探测跳板 */
export function isPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  const version = isIP(host);
  if (version === 4) return isPrivateIPv4(host);
  if (version === 6) return isPrivateIPv6(host);
  if (PRIVATE_PATTERNS.some((re) => re.test(host))) return true;
  return false;
}

/** 把用户输入归一化成 URL；缺协议时默认 https */
export function normalizeTarget(input) {
  const raw = String(input || '').trim();
  if (!raw) {
    const err = new Error('请输入要体检的域名');
    err.code = 'EMPTY_TARGET';
    throw err;
  }
  const withScheme = /^https?:\/\//i.test(raw) ? raw : 'https://' + raw;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    const err = new Error('域名格式不正确');
    err.code = 'INVALID_TARGET';
    throw err;
  }
  // Reject private/loopback literals (including bracketed IPv6) before generic host shape checks.
  if (isPrivateHost(url.hostname)) {
    const err = new Error('仅支持公网域名（内网 / 回环地址会被拒绝）');
    err.code = 'PRIVATE_TARGET';
    throw err;
  }
  const scopeError = homeInputError(raw);
  if (scopeError) throw Object.assign(new Error(scopeError), { code: 'INVALID_TARGET' });
  if (!url.hostname.includes('.')) {
    const err = new Error('请输入完整域名，例如 example.com');
    err.code = 'INVALID_TARGET';
    throw err;
  }
  // RFC 1035：主机名总长 ≤ 253，单标签 ≤ 63。放行超长串会让下游探测直接抛 EINVAL。
  const host = url.hostname.replace(/\.$/, '');
  if (host.length > 253 || host.split('.').some((label) => label.length > 63 || label.length === 0)) {
    const err = new Error('域名长度不合法（总长 ≤253，每段 ≤63）');
    err.code = 'INVALID_TARGET';
    throw err;
  }
  return {
    origin: url.origin,
    hostname: url.hostname,
    protocol: url.protocol,
    port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
  };
}

/**
 * 单次请求。始终 resolve，不 reject —— 检查器需要「失败也是一种结论」。
 * 使用 rejectUnauthorized:false 以便观察无效证书本身，而不是直接中断。
 */
export function probeOnce(target, { timeout = 8000, acceptEncoding = 'identity', method = 'GET', extraHeaders = null, userAgent = UA } = {}) {
  const url = new URL(target);
  const isHttps = url.protocol === 'https:';
  const lib = isHttps ? https : http;

  return new Promise((resolve) => {
    const startedAt = Date.now();
    let settled = false;
    let hardTimer = null;
    const done = (payload) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      resolve(payload);
    };

    const req = lib.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (isHttps ? 443 : 80),
        path: (url.pathname || '/') + (url.search || ''),
        method,
        timeout,
        servername: isHttps ? url.hostname : undefined,
        rejectUnauthorized: false,
        headers: {
          'User-Agent': userAgent,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Encoding': acceptEncoding,
          Connection: 'close',
          ...(extraHeaders || {}),
        },
      },
      (res) => {
        const chunks = [];
        let bytes = 0;
        res.on('data', (chunk) => {
          const remaining = SAMPLE_LIMIT - bytes;
          if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
          bytes += chunk.length;
        });
        res.on('end', () => {
          const socket = res.socket;
          const tlsInfo = isHttps && socket
            ? {
                protocol: typeof socket.getProtocol === 'function' ? socket.getProtocol() : null,
                cipher: typeof socket.getCipher === 'function' ? socket.getCipher() : null,
                alpn: socket.alpnProtocol || null,
                authorized: socket.authorized,
                authorizationError: socket.authorizationError
                  ? String(socket.authorizationError)
                  : null,
              }
            : null;
          done({
            ok: true,
            url: target,
            status: res.statusCode,
            headers: res.headers,
            // 达到上限时不冲刷末尾残缺的 UTF-8 字符。
            bodyPreview: new TextDecoder('utf-8', { ignoreBOM: true }).decode(Buffer.concat(chunks), { stream: bytes > SAMPLE_LIMIT }),
            bodyTruncated: bytes > SAMPLE_LIMIT,
            bodyBytes: bytes,
            tls: tlsInfo,
            elapsedMs: Date.now() - startedAt,
            remoteAddress: socket && socket.remoteAddress ? socket.remoteAddress : null,
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy();
      done({ ok: false, url: target, error: 'ETIMEDOUT', elapsedMs: Date.now() - startedAt });
    });
    req.on('error', (err) => {
      done({
        ok: false,
        url: target,
        error: err.code || err.message || 'UNKNOWN',
        elapsedMs: Date.now() - startedAt,
      });
    });
    // socket 的 idle timeout 只在连接建立后生效；DNS 解析或连接阶段卡住时也必须封顶。
    hardTimer = setTimeout(() => {
      req.destroy();
      done({ ok: false, url: target, error: 'ETIMEDOUT', elapsedMs: Date.now() - startedAt });
    }, timeout + 100);
    req.end();
  });
}

/** 逐跳跟随重定向，保留完整链路（用于判断 http→https 跳转质量） */
export async function probeChain(target, { timeout = 8000, maxHops = 5, userAgent = UA } = {}) {
  const chain = [];
  let current = target;
  const seen = new Set();
  for (let hop = 0; hop < maxHops; hop += 1) {
    if (seen.has(current)) break;
    seen.add(current);
    const res = await probeOnce(current, { timeout, userAgent });
    chain.push(res);
    if (!res.ok) break;
    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      try {
        current = new URL(res.headers.location, current).toString();
      } catch {
        break;
      }
      continue;
    }
    break;
  }
  return chain;
}

/** ALPN 探测：判断是否支持 HTTP/2 或 HTTP/3 */
export function alpnProbe(hostname, { timeout = 6000 } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (payload) => {
      if (settled) return;
      settled = true;
      resolve(payload);
    };
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        ALPNProtocols: ['h2', 'http/1.1'],
        rejectUnauthorized: false,
        timeout,
      },
      () => {
        const info = {
          alpn: socket.alpnProtocol || null,
          protocol: socket.getProtocol ? socket.getProtocol() : null,
          authorized: socket.authorized,
        };
        socket.end();
        done(info);
      },
    );
    socket.on('error', (err) => done({ alpn: null, error: err.code || err.message }));
    socket.on('timeout', () => {
      socket.destroy();
      done({ alpn: null, error: 'ETIMEDOUT' });
    });
  });
}

/* ---------------- DNS ---------------- */

const withTimeout = (promise, ms, fallback) =>
  Promise.race([
    promise.catch((err) => ({ error: err.code || err.message })),
    new Promise((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);

export async function resolveTxt(name, { timeout = 5000 } = {}) {
  const result = await withTimeout(dns.resolveTxt(name), timeout, { error: 'ETIMEDOUT' });
  if (Array.isArray(result)) return result.map((parts) => parts.join(''));
  return [];
}

export async function resolveCaa(name, { timeout = 5000 } = {}) {
  const result = await withTimeout(dns.resolveCaa(name), timeout, []);
  return Array.isArray(result) ? result : [];
}

export async function resolveMx(name, { timeout = 5000 } = {}) {
  const result = await withTimeout(dns.resolveMx(name), timeout, []);
  return Array.isArray(result) ? result : [];
}

export async function resolveNs(name, { timeout = 5000 } = {}) {
  const result = await withTimeout(dns.resolveNs(name), timeout, []);
  return Array.isArray(result) ? result : [];
}

/* ---------------- 多家公共 DNS over HTTPS（真实多地域解析一致性） ---------------- */

export const DOH_PROVIDERS = [
  { id: 'cloudflare', label: 'Cloudflare', region: '全球 Anycast', url: 'https://cloudflare-dns.com/dns-query' },
  { id: 'google', label: 'Google', region: '全球 Anycast', url: 'https://dns.google/resolve' },
  { id: 'alidns', label: '阿里云 DNS', region: '中国大陆', url: 'https://223.5.5.5/resolve' },
  { id: 'dnspod', label: '腾讯 DNSPod', region: '中国大陆', url: 'https://doh.pub/dns-query' },
];

export async function dohQuery(provider, name, type = 'A', { timeout = 6000 } = {}) {
  const endpoint = new URL(provider.url);
  endpoint.searchParams.set('name', name);
  endpoint.searchParams.set('type', type);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(endpoint, {
      headers: { accept: 'application/dns-json' },
      signal: controller.signal,
    });
    if (!res.ok) return { provider: provider.id, ok: false, error: 'HTTP_' + res.status };
    const json = await res.json();
    const answers = Array.isArray(json.Answer) ? json.Answer : [];
    return {
      provider: provider.id,
      label: provider.label,
      region: provider.region,
      ok: true,
      status: json.Status,
      ad: Boolean(json.AD),
      answers: answers.map((a) => ({ type: a.type, data: String(a.data).replace(/"/g, ''), ttl: typeof a.TTL === 'number' ? a.TTL : null })),
    };
  } catch (err) {
    return { provider: provider.id, label: provider.label, region: provider.region, ok: false, error: err.name === 'AbortError' ? 'ETIMEDOUT' : String(err.message || err) };
  } finally {
    clearTimeout(timer);
  }
}

/** 并发向全部 provider 解析，用于「解析一致性」检查 */
export async function resolveAcrossProviders(name, type = 'A') {
  const results = await Promise.all(DOH_PROVIDERS.map((p) => dohQuery(p, name, type)));
  return results;
}
