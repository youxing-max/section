import { withChrome, withPage } from './chrome-session.mjs';
import { captureResources, loadPage, metrics, runRehearsal } from './rehearsal.mjs';

// 只对主文档计数；不读取设备参数、存储键值、Canvas 内容或 Cookie 内容作为证据。
function observe() {
  if (window !== top) return;
  const fp = { canvas: 0, webgl: 0, audio: 0, hardware: 0, fonts: 0 };
  let enforced = 0, reportOnly = 0;
  document.addEventListener('securitypolicyviolation', e => {
    if (e.disposition === 'enforce') enforced++;
    if (e.disposition === 'report') reportOnly++;
  });
  function wrap(proto, method, key, field = 'value') {
    if (!proto) return;
    const descriptor = Object.getOwnPropertyDescriptor(proto, method);
    const fn = descriptor?.[field];
    if (typeof fn !== 'function') return;
    Object.defineProperty(proto, method, { ...descriptor, [field]: function (...args) {
      fp[key]++;
      return Reflect.apply(fn, this, args);
    } });
  }
  let ready = false;
  try {
    wrap(window.HTMLCanvasElement?.prototype, 'toDataURL', 'canvas');
    wrap(window.HTMLCanvasElement?.prototype, 'toBlob', 'canvas');
    wrap(window.CanvasRenderingContext2D?.prototype, 'getImageData', 'canvas');
    wrap(window.WebGLRenderingContext?.prototype, 'getParameter', 'webgl');
    wrap(window.WebGL2RenderingContext?.prototype, 'getParameter', 'webgl');
    wrap(window.BaseAudioContext?.prototype, 'createOscillator', 'audio');
    wrap(window.Navigator?.prototype, 'hardwareConcurrency', 'hardware', 'get');
    wrap(window.FontFaceSet?.prototype, 'check', 'fonts');
    ready = true;
  } catch { /* 不完整的计数不能按零次评分 */ }
  function read(fn) { try { return fn(); } catch { return null; } }
  Object.defineProperty(window, '__sectionSnapshot', { value: () => ({
    fp: ready ? { ...fp } : null, enforced, reportOnly,
    sw: read(() => Boolean(navigator.serviceWorker?.controller)),
    storage: { ls: read(() => localStorage.length), ss: read(() => sessionStorage.length) },
    cookies: read(() => document.cookie.split(';').filter(Boolean).length),
    nodes: document.getElementsByTagName('*').length,
    metaCsp: Boolean(document.querySelector('meta[http-equiv="content-security-policy" i]')),
  }) });
}

const reason = err => /^[A-Z_]+$/.test(err?.message) ? err.message : 'CDP_ERROR';
function countCookies(headers) {
  const entry = Object.entries(headers).find(([key]) => key.toLowerCase() === 'set-cookie');
  return entry ? String(entry[1]).split('\n').filter(Boolean).length : 0;
}

async function observePage(page, url, settle, rehearsal) {
  const { send, on } = page;
  const requests = [], cookies = new Map();
  let truncated = false, skipped = false;
  const finish = rehearsal ? captureResources(page) : null;
  on('Network.requestWillBeSent', ({ request, type, initiator }) => {
    if (!/^https?:/.test(request.url)) return;
    if (requests.length >= 1000) { truncated = true; return; }
    requests.push({ url: new URL(request.url).origin, type, initiator: initiator?.type });
  });
  // ExtraInfo 的头更完整，且可能比 responseReceived 早到；同一请求不重复累计。
  on('Network.responseReceivedExtraInfo', ({ requestId, headers }) => {
    const n = countCookies(headers);
    if (n) cookies.set(requestId, (cookies.get(requestId) || 0) + n);
  });
  on('Network.responseReceived', ({ requestId, response, hasExtraInfo }) => {
    if (!hasExtraInfo && !cookies.has(requestId)) cookies.set(requestId, countCookies(response.headers));
  });
  on('Fetch.requestPaused', ({ requestId, request }) => {
    const allow = request.method === 'GET' && /^https?:/.test(request.url);
    if (!allow) skipped = true;
    const cmd = allow ? send('Fetch.continueRequest', { requestId })
      : send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' });
    cmd.catch(() => { truncated = true; });
  });
  await send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + observe + ')()' });
  const doc = await loadPage(page, url, settle);
  const { result } = await send('Runtime.evaluate', { expression: 'window.__sectionSnapshot()', returnByValue: true });
  const pageState = result.value;
  if (!pageState?.nodes) throw new Error('NO_SAMPLE');
  const observation = { ok: true, requests, truncated, pageState,
    enforcingCsp: pageState.metaCsp || Object.keys(doc.headers).some(k => k.toLowerCase() === 'content-security-policy'),
    setCookieCount: [...cookies.values()].reduce((a, b) => a + b, 0) };
  if (!finish) return { observation };
  try {
    const live = await metrics(send);
    const snapshot = await finish();
    snapshot.incomplete ||= truncated || skipped;
    return { observation, snapshot: { ...snapshot, live, url: doc.url, settle } };
  } catch (err) {
    observation.rehearsal = { status: 'unavailable', reason: reason(err) };
    return { observation };
  }
}

export async function inspectInBrowser(url, { rehearsal = false, timeout = rehearsal ? 60000 : 30000, waitAfterLoad = 2000, apex } = {}) {
  const deadline = Date.now() + timeout;
  let result;
  try {
    result = await withChrome(timeout, cdp => withPage(cdp, page => observePage(page, url, waitAfterLoad, rehearsal)));
  } catch (err) { return { ok: false, reason: reason(err) }; }
  const { observation, snapshot } = result;
  if (snapshot) {
    try {
      snapshot.apex = apex || new URL(url).hostname;
      const remaining = deadline - Date.now();
      if (remaining <= 2 * waitAfterLoad) throw new Error('BROWSER_TIMEOUT');
      observation.rehearsal = await runRehearsal(snapshot, remaining);
    } catch (err) {
      observation.rehearsal = { status: 'unavailable', reason: reason(err) };
    } finally { snapshot.files.clear(); }
  }
  return observation;
}
