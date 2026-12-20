// SSRF-safe custom OpenAI-compatible endpoint support.
//
// This module is intentionally dependency-free (Node builtins only). It separates:
// - normalizeCustomBaseUrl: pure syntax/canonicalization (no DNS);
// - resolvePublicEndpoint: DNS + public-unicast address policy;
// - createSafeEndpointFetch: pinned, validated-address HTTP(S) fetch with no redirects.
import { promises as dnsPromises } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Readable } from 'node:stream';

const MAX_URL_LENGTH = 512;
const DEFAULT_DNS_TIMEOUT_MS = 5000;
const INVALID_MESSAGE = '自定义模型端点地址无效。';
const UNAVAILABLE_MESSAGE = '自定义模型端点暂时不可用。';
const BLOCKED_MESSAGE = '自定义模型端点地址不被允许。';

function endpointError(code, message) {
  return Object.assign(new Error(message), { code });
}
const invalidEndpoint = () => endpointError('INVALID_ENDPOINT', INVALID_MESSAGE);
const endpointUnavailable = () => endpointError('ENDPOINT_UNAVAILABLE', UNAVAILABLE_MESSAGE);
const endpointBlocked = () => endpointError('ENDPOINT_BLOCKED', BLOCKED_MESSAGE);

export function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  const value = host.toLowerCase();
  return value === '127.0.0.1' || value === '::1' || value === '[::1]' || value === 'localhost';
}

function invalidRawUrl() {
  return invalidEndpoint();
}

export function normalizeCustomBaseUrl(raw, { allowLocal = false } = {}) {
  if (typeof raw !== 'string') throw invalidRawUrl();
  const input = raw.trim();
  if (input.length === 0 || input.length > MAX_URL_LENGTH) throw invalidRawUrl();
  // Remaining whitespace or control characters anywhere in the URL are never valid.
  if (/[\u0000-\u001f\u007f-\u009f\s]/.test(input)) throw invalidRawUrl();
  if (input.includes('\\')) throw invalidRawUrl();
  // Reject even empty query/fragment markers so canonical URLs never carry them.
  if (input.includes('?') || input.includes('#')) throw invalidRawUrl();

  let url;
  try { url = new URL(input); } catch { throw invalidRawUrl(); }
  if (url.username !== '' || url.password !== '') throw invalidRawUrl();
  if (url.search !== '' || url.hash !== '') throw invalidRawUrl();
  if (!url.hostname) throw invalidRawUrl();

  const localAllowed = allowLocal === true;
  if (url.protocol === 'https:') {
    // Public HTTPS is checked by DNS/address policy at resolve/request time.
  } else if (url.protocol === 'http:') {
    if (!localAllowed || !isLoopbackHost(url.hostname)) throw invalidRawUrl();
  } else {
    throw invalidRawUrl();
  }

  // Validate the raw path before WHATWG URL dot-segment normalization hides traversal.
  const schemeIndex = input.indexOf('://');
  if (schemeIndex <= 0) throw invalidRawUrl();
  const afterScheme = input.slice(schemeIndex + 3);
  const slash = afterScheme.indexOf('/');
  if (!afterScheme || slash === 0) throw invalidRawUrl();
  const rawPath = slash === -1 ? '' : afterScheme.slice(slash);
  if (rawPath) {
    let decoded;
    try { decoded = decodeURIComponent(rawPath); } catch { throw invalidRawUrl(); }
    if (/[\u0000-\u001f\u007f-\u009f\s\\]/.test(decoded)) throw invalidRawUrl();
    const withoutTrailing = decoded.replace(/\/+$/, '');
    if (withoutTrailing.includes('//')) throw invalidRawUrl();
    if (withoutTrailing.split('/').some(segment => segment === '.' || segment === '..')) throw invalidRawUrl();
  }

  let pathname = url.pathname.replace(/\/+$/, '');
  if (pathname.endsWith('/chat/completions')) {
    pathname = pathname.slice(0, -'/chat/completions'.length);
  }
  const canonical = url.origin + pathname;
  if (canonical.length === 0 || canonical.length > MAX_URL_LENGTH) throw invalidRawUrl();
  return canonical;
}

function parseIpv4(address) {
  if (typeof address !== 'string') return null;
  const parts = address.split('.');
  if (parts.length !== 4) return null;
  const out = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    out.push(value);
  }
  return out;
}

function ipv4ToInt(parts) {
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function parseIpv6(address) {
  if (typeof address !== 'string' || !address || address.includes('%')) return null;
  let text = address;
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  if (!text) return null;
  const lastColon = text.lastIndexOf(':');
  if (lastColon !== -1 && text.slice(lastColon + 1).includes('.')) {
    const ipv4 = parseIpv4(text.slice(lastColon + 1));
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    text = text.slice(0, lastColon + 1) + hi + ':' + lo;
  }
  const parseGroups = part => {
    if (part === '') return [];
    const groups = part.split(':');
    const out = [];
    for (const group of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
      out.push(parseInt(group, 16));
    }
    return out;
  };
  const doubleColon = text.indexOf('::');
  if (doubleColon !== text.lastIndexOf('::')) return null;
  if (doubleColon !== -1) {
    const head = parseGroups(text.slice(0, doubleColon));
    const tail = parseGroups(text.slice(doubleColon + 2));
    if (!head || !tail) return null;
    if (head.length + tail.length > 7) return null;
    const zeros = new Array(8 - head.length - tail.length).fill(0);
    const groups = [...head, ...zeros, ...tail];
    return groups.length === 8 ? groups : null;
  }
  const groups = parseGroups(text);
  if (!groups || groups.length !== 8) return null;
  return groups;
}

function ipv6ToBigInt(groups) {
  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(group);
  return value;
}

function v6InPrefix(value, prefix, bits) {
  const groups = parseIpv6(prefix);
  if (!groups) return false;
  const network = ipv6ToBigInt(groups);
  const shift = BigInt(128 - bits);
  return (value >> shift) === (network >> shift);
}

const IPV4_BLOCKED = [
  ['0.0.0.0', 8],          // unspecified / "this network"
  ['10.0.0.0', 8],         // RFC1918
  ['100.64.0.0', 10],      // CGNAT
  ['127.0.0.0', 8],        // loopback
  ['169.254.0.0', 16],     // link-local
  ['172.16.0.0', 12],      // RFC1918
  ['192.0.0.0', 24],       // IETF protocol assignments
  ['192.0.2.0', 24],       // documentation
  ['192.31.196.0', 24],    // AS112-v4
  ['192.52.193.0', 24],    // AMT
  ['192.88.99.0', 24],     // deprecated 6to4 relay anycast
  ['192.168.0.0', 16],     // RFC1918
  ['192.175.48.0', 24],    // AS112 direct delegation
  ['198.18.0.0', 15],      // benchmarking
  ['198.51.100.0', 24],    // documentation
  ['203.0.113.0', 24],     // documentation
  ['224.0.0.0', 4],        // multicast
  ['240.0.0.0', 4],        // reserved / broadcast
].map(([base, bits]) => ({ shift: 32 - bits, prefix: ipv4ToInt(parseIpv4(base)) >>> (32 - bits) }));

const IPV6_BLOCKED = [
  ['::', 128],             // unspecified
  ['::1', 128],            // loopback
  ['::', 96],              // IPv4-compatible
  ['::ffff:0:0', 96],      // IPv4-mapped
  ['64:ff9b::', 96],       // NAT64 well-known prefix
  ['64:ff9b:1::', 48],     // local-use NAT64
  ['100::', 64],           // discard-only
  ['2001::', 23],          // IETF protocol assignments (Teredo, ORCHID, benchmark, ...)
  ['2001:db8::', 32],      // documentation
  ['2002::', 16],          // 6to4
  ['3ffe::', 16],          // former 6bone
  ['3fff::', 20],          // documentation (RFC 9637)
  ['fc00::', 7],           // unique local
  ['fe80::', 10],          // link-local
  ['fec0::', 10],          // deprecated site-local
  ['ff00::', 8],           // multicast
];

function classifyAddress(address) {
  if (typeof address !== 'string' || !address || address.includes('%')) return { valid: false };
  const v4 = parseIpv4(address);
  if (v4) {
    const n = ipv4ToInt(v4);
    const loopback = v4[0] === 127;
    const isPublic = !IPV4_BLOCKED.some(range => (n >>> range.shift) === range.prefix);
    return { valid: true, family: 4, loopback, public: isPublic };
  }
  const groups = parseIpv6(address);
  if (groups) {
    const value = ipv6ToBigInt(groups);
    const loopback = groups.every((g, i) => g === (i === 7 ? 1 : 0));
    let isPublic = v6InPrefix(value, '2000::', 3);
    if (isPublic && IPV6_BLOCKED.some(([prefix, bits]) => v6InPrefix(value, prefix, bits))) isPublic = false;
    return { valid: true, family: 6, loopback, public: isPublic };
  }
  return { valid: false };
}

function isLoopbackAddress(address) {
  return classifyAddress(address).loopback === true;
}

function isPublicUnicastAddress(address) {
  const info = classifyAddress(address);
  return info.valid === true && info.public === true;
}

function dnsTimeout(timeoutMs) {
  return Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_DNS_TIMEOUT_MS;
}

async function lookupAddresses(hostname, lookup, timeoutMs) {
  const lookupFn = typeof lookup === 'function'
    ? lookup
    : (host, options) => dnsPromises.lookup(host, options);
  const invokeLookup = () => new Promise((resolve, reject) => {
    let done = false;
    const settle = (fn, value) => { if (done) return; done = true; fn(value); };
    const callback = (err, value) => {
      if (err) settle(reject, err);
      else settle(resolve, value);
    };
    let result;
    try {
      result = lookupFn(hostname, { all: true, verbatim: true }, callback);
    } catch (err) {
      settle(reject, err);
      return;
    }
    if (result && typeof result.then === 'function') {
      result.then(value => settle(resolve, value), err => settle(reject, err));
    } else if (result !== undefined) {
      settle(resolve, result);
    }
  });
  let timer;
  let raw;
  try {
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => reject(endpointUnavailable()), timeoutMs);
    });
    raw = await Promise.race([
      invokeLookup(),
      deadline,
    ]);
  } catch {
    throw endpointUnavailable();
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  let list;
  if (typeof raw === 'string') list = [{ address: raw }];
  else if (Array.isArray(raw)) list = raw;
  else if (raw && typeof raw === 'object' && typeof raw.address === 'string') list = [raw];
  else throw endpointUnavailable();
  if (list.length === 0) throw endpointUnavailable();
  const addresses = [];
  for (const item of list) {
    if (!item || typeof item !== 'object' || typeof item.address !== 'string') throw endpointUnavailable();
    const info = classifyAddress(item.address);
    if (!info.valid) throw endpointUnavailable();
    addresses.push({ address: item.address, family: info.family });
  }
  return addresses;
}

export async function resolvePublicEndpoint(baseUrl, { allowLocal = false, lookup, timeoutMs } = {}) {
  const local = allowLocal === true;
  const canonical = normalizeCustomBaseUrl(baseUrl, { allowLocal: local });
  const url = new URL(canonical);
  const hostname = url.hostname;
  const bareHost = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;
  const loopbackHost = isLoopbackHost(hostname) || isLoopbackHost(bareHost);
  if (loopbackHost && !local) throw endpointBlocked();

  let addresses;
  const literal = net.isIP(bareHost);
  if (literal) {
    const info = classifyAddress(bareHost);
    if (!info.valid) throw endpointUnavailable();
    addresses = [{ address: bareHost, family: info.family }];
  } else {
    addresses = await lookupAddresses(bareHost, lookup, dnsTimeout(timeoutMs));
  }

  if (loopbackHost) {
    if (!local || !addresses.every(entry => isLoopbackAddress(entry.address))) throw endpointBlocked();
    return { url: canonical, hostname, addresses };
  }
  if (!addresses.every(entry => isPublicUnicastAddress(entry.address))) throw endpointBlocked();
  return { url: canonical, hostname, addresses };
}

function abortError() {
  const error = new Error('请求已取消。');
  error.name = 'AbortError';
  return error;
}

function normalizeHeaders(input) {
  const out = {};
  if (!input) return out;
  if (typeof Headers !== 'undefined' && input instanceof Headers) {
    for (const [name, value] of input.entries()) out[name] = value;
    return out;
  }
  if (Array.isArray(input)) {
    for (const pair of input) {
      if (!Array.isArray(pair) || pair.length < 2) continue;
      const name = String(pair[0]);
      const value = String(pair[1]);
      if (Object.hasOwn(out, name)) out[name] = out[name] + ', ' + value;
      else out[name] = value;
    }
    return out;
  }
  if (typeof input === 'object') {
    for (const [name, value] of Object.entries(input)) {
      if (value === undefined) continue;
      out[name] = Array.isArray(value) ? value.map(String) : String(value);
    }
  }
  return out;
}

function writeRequestBody(req, body, onError) {
  if (body === undefined || body === null) {
    req.end();
    return;
  }
  if (typeof body === 'string' || Buffer.isBuffer(body) || body instanceof Uint8Array) {
    req.end(body);
    return;
  }
  if (body instanceof ArrayBuffer) {
    req.end(Buffer.from(body));
    return;
  }
  if (ArrayBuffer.isView(body)) {
    req.end(Buffer.from(body.buffer, body.byteOffset, body.byteLength));
    return;
  }
  if (body instanceof URLSearchParams) {
    req.end(body.toString());
    return;
  }
  const pump = async chunks => {
    for await (const chunk of chunks) {
      if (typeof chunk === 'string' || Buffer.isBuffer(chunk) || chunk instanceof Uint8Array) req.write(chunk);
      else if (chunk instanceof ArrayBuffer) req.write(Buffer.from(chunk));
      else if (ArrayBuffer.isView(chunk)) req.write(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
      else req.write(String(chunk));
    }
    req.end();
  };
  let stream = null;
  if (typeof body.getReader === 'function') {
    stream = (async function* () {
      const reader = body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) return;
          if (value !== undefined) yield value;
        }
      } finally {
        try { reader.releaseLock(); } catch { /* ignore */ }
      }
    })();
  } else if (typeof body[Symbol.asyncIterator] === 'function') {
    stream = body;
  } else {
    req.end(String(body));
    return;
  }
  Promise.resolve(pump(stream)).catch(err => {
    try { req.destroy(err); } catch { /* ignore */ }
    onError(err);
  });
}

export function createSafeEndpointFetch(baseUrl, { allowLocal = false, lookup, requestTransport, timeoutMs } = {}) {
  const local = allowLocal === true;
  const canonical = normalizeCustomBaseUrl(baseUrl, { allowLocal: local });
  const expectedUrl = canonical + '/chat/completions';
  const target = new URL(expectedUrl);

  return async function safeFetch(input, init = {}) {
    const requestUrl = input instanceof URL ? input.href : (typeof input === 'string' ? input : null);
    if (requestUrl !== expectedUrl) throw invalidEndpoint();
    const signal = init && init.signal ? init.signal : null;
    if (signal && signal.aborted) throw abortError();

    const resolved = await resolvePublicEndpoint(canonical, { allowLocal: local, lookup, timeoutMs });
    if (signal && signal.aborted) throw abortError();

    // Prefer IPv4 for the first connection attempt while keeping every validated address.
    const allowed = resolved.addresses
      .map(entry => ({ address: entry.address, family: entry.family }))
      .sort((a, b) => (a.family === 4 ? 0 : 1) - (b.family === 4 ? 0 : 1));
    const pinnedLookup = (host, options, callback) => {
      let opts = options;
      let cb = callback;
      if (typeof opts === 'function') { cb = opts; opts = {}; }
      if (typeof cb !== 'function') return;
      const optionObject = typeof opts === 'object' && opts !== null ? opts : {};
      const family = typeof opts === 'number' ? opts : optionObject.family;
      let list = allowed.map(entry => ({ address: entry.address, family: entry.family }));
      if (family === 4 || family === 6) list = list.filter(entry => entry.family === family);
      if (list.length === 0) {
        cb(Object.assign(new Error('自定义模型端点暂时不可用。'), { code: 'ENOTFOUND' }));
        return;
      }
      if (optionObject.all === true) cb(null, list);
      else cb(null, list[0].address, list[0].family);
    };

    const method = typeof init?.method === 'string' && init.method ? init.method.toUpperCase() : 'GET';
    const headers = normalizeHeaders(init?.headers);
    const bareHost = resolved.hostname.startsWith('[') && resolved.hostname.endsWith(']')
      ? resolved.hostname.slice(1, -1)
      : resolved.hostname;
    const isHttps = target.protocol === 'https:';
    const requestOptions = {
      protocol: target.protocol,
      hostname: bareHost,
      method,
      path: target.pathname + target.search,
      headers,
      agent: false,
      lookup: pinnedLookup,
    };
    if (target.port) requestOptions.port = Number(target.port);
    if (signal && typeof AbortSignal !== 'undefined' && signal instanceof AbortSignal) requestOptions.signal = signal;
    if (isHttps) {
      requestOptions.rejectUnauthorized = true;
      if (net.isIP(bareHost) === 0) requestOptions.servername = bareHost;
    }
    const transport = typeof requestTransport === 'function'
      ? requestTransport
      : (isHttps ? https.request : http.request);

    return await new Promise((resolve, reject) => {
      let settled = false;
      let req = null;
      let incoming = null;
      let aborted = false;
      const removeAbort = () => { if (signal) signal.removeEventListener('abort', onAbort); };
      const fail = err => {
        if (settled) return;
        settled = true;
        removeAbort();
        reject(err);
      };
      const onAbort = () => {
        aborted = true;
        const error = abortError();
        if (incoming) { try { incoming.destroy(error); } catch { /* ignore */ } }
        if (req) { try { req.destroy(error); } catch { /* ignore */ } }
        if (!settled) {
          settled = true;
          removeAbort();
          reject(error);
        }
      };
      if (signal) {
        if (signal.aborted) { reject(abortError()); return; }
        signal.addEventListener('abort', onAbort, { once: true });
      }
      const onResponse = res => {
        try {
          incoming = res;
          const status = res.statusCode || 0;
          if (status < 200 || status > 599) {
            res.destroy();
            fail(new Error('无效的 HTTP 响应。'));
            return;
          }
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(res.headers || {})) {
            if (value === undefined) continue;
            if (Array.isArray(value)) for (const item of value) responseHeaders.append(name, item);
            else responseHeaders.append(name, value);
          }
          const noBody = method === 'HEAD' || status === 204 || status === 205 || status === 304;
          const body = noBody ? null : Readable.toWeb(res);
          res.once('end', removeAbort);
          res.once('close', removeAbort);
          settled = true;
          resolve(new Response(body, { status, statusText: res.statusMessage || '', headers: responseHeaders }));
          if (noBody) res.resume();
        } catch (err) {
          try { res.destroy(); } catch { /* ignore */ }
          fail(err);
        }
      };
      try {
        req = transport(requestOptions, onResponse);
      } catch (err) {
        fail(err);
        return;
      }
      if (!req || typeof req.on !== 'function') {
        fail(new Error('自定义模型端点暂时不可用。'));
        return;
      }
      req.on('error', err => {
        if (settled) return;
        fail(aborted ? abortError() : err);
      });
      try {
        writeRequestBody(req, init?.body, fail);
      } catch (err) {
        fail(err);
      }
    });
  };
}
