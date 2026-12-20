import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withPage } from './chrome-session.mjs';

// 单次观察窗口内的临时快照。绝不将资源正文、完整 URL 或 Cookie 写入报告。
const MAX_RESOURCES = 100, MAX_BYTES = 5 * 1024 * 1024;
const headers = new Set(['content-type', 'content-security-policy', 'x-content-type-options',
  'access-control-allow-origin', 'access-control-allow-credentials', 'cross-origin-resource-policy',
  'cross-origin-opener-policy', 'cross-origin-embedder-policy', 'referrer-policy']);

export function captureResources({ send, on }) {
  const files = new Map(), responses = new Map(), pending = new Set();
  let count = 0, bytes = 0, incomplete = false;
  // 先登记请求，防止无响应头的失败或到观察窗口结束仍挂起的请求被当成没有依赖。
  on('Network.requestWillBeSent', ({ requestId, request }) => {
    if (!/^https?:/.test(request.url)) return;
    if (++count > MAX_RESOURCES) { incomplete = true; return; }
    responses.set(requestId, null);
  });
  on('Network.loadingFailed', ({ requestId }) => {
    if (responses.delete(requestId)) incomplete = true;
  });
  on('Network.responseReceived', ({ requestId, response }) => {
    if (!responses.has(requestId)) return;
    if (response.status === 200) responses.set(requestId, response);
    else { responses.delete(requestId); incomplete = true; }
  });
  on('Network.loadingFinished', ({ requestId, encodedDataLength }) => {
    const response = responses.get(requestId);
    if (!response) return;
    responses.delete(requestId);
    if (bytes + encodedDataLength > MAX_BYTES || pending.size >= 12) { incomplete = true; return; }
    const task = send('Network.getResponseBody', { requestId }).then(({ body, base64Encoded }) => {
      const data = Buffer.from(body, base64Encoded ? 'base64' : 'utf8');
      bytes += data.length;
      if (bytes > MAX_BYTES) { incomplete = true; return; }
      const responseHeaders = Object.entries(response.headers).filter(([key]) => headers.has(key.toLowerCase()))
        .flatMap(([name, value]) => String(value).split('\n').map(value => ({ name, value })));
      const encoded = data.toString('base64');
      if (files.has(response.url) && files.get(response.url).body !== encoded) incomplete = true;
      files.set(response.url, { responseHeaders, body: encoded });
    }).catch(() => { incomplete = true; }).finally(() => pending.delete(task));
    pending.add(task);
  });
  return async () => {
    await Promise.all([...pending]);
    return { files, incomplete: incomplete || responses.size > 0 || pending.size > 0 };
  };
}

// 用主文档的 loaderId 避免把 about:blank 或 iframe 的 load 当作完成。
export async function loadPage({ send, on, deadline }, url, settle) {
  const loaded = new Set(), documents = new Map();
  on('Page.lifecycleEvent', e => { if (e.name === 'load') loaded.add(e.loaderId); });
  on('Network.responseReceived', e => { if (e.type === 'Document') documents.set(e.loaderId, e.response); });
  await send('Page.setLifecycleEventsEnabled', { enabled: true });
  const nav = await send('Page.navigate', { url });
  if (nav.errorText || !nav.loaderId) throw new Error('NAVIGATION_FAILED');
  while (!loaded.has(nav.loaderId)) {
    if (Date.now() + settle + 100 >= deadline) throw new Error('LOAD_TIMEOUT');
    await delay(25);
  }
  const doc = documents.get(nav.loaderId);
  if (!doc || doc.status < 200 || doc.status >= 400) throw new Error('NAVIGATION_FAILED');
  if (!['text/html', 'application/xhtml+xml'].includes(doc.mimeType)) throw new Error('NOT_HTML');
  await delay(settle);
  const { frameTree } = await send('Page.getFrameTree');
  if (frameTree.frame.loaderId !== nav.loaderId) throw new Error('PAGE_CHANGED');
  return doc;
}

// 以下函数在页面内执行，仅返回数字；不保存用户文字、输入内容或截图。
function measure() {
  const visible = el => el.getClientRects().length && getComputedStyle(el).visibility === 'visible';
  const controls = document.querySelectorAll('button, input:not([type=hidden]), select, textarea, a[href], [role=button]');
  return { text: (document.body?.innerText || '').replace(/\s/g, '').length,
    controls: [...controls].filter(visible).length,
    images: [...document.images].filter(el => visible(el) && el.naturalWidth > 0).length };
}

export async function metrics(send) {
  const { result } = await send('Runtime.evaluate', { expression: '(' + measure + ')()', returnByValue: true });
  if (!result.value) throw new Error('NO_SAMPLE');
  return result.value;
}

async function replay(cdp, snapshot, outage) {
  return withPage(cdp, async page => {
    const { send, on } = page;
    const hosts = new Set();
    let blocked = 0, missing = 0, errors = 0, requests = 0;
    on('Runtime.exceptionThrown', () => { errors++; });
    on('Fetch.requestPaused', ({ requestId, request }) => {
      const fail = () => send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' });
      const item = request.method === 'GET' && snapshot.files.get(request.url);
      let action;
      if (!item || ++requests > MAX_RESOURCES) { missing++; action = fail(); }
      else {
        const host = new URL(request.url).hostname;
        const external = host !== snapshot.apex && !host.endsWith('.' + snapshot.apex);
        if (external) hosts.add(host);
        if (external && outage) { blocked++; action = fail(); }
        else action = send('Fetch.fulfillRequest', { requestId, responseCode: 200, ...item });
      }
      action.catch(() => { missing++; });
    });
    // 不回源：仅以快照响应；其余请求一律拒绝。离线浏览器另有 DNS、代理隔离。
    await send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
    await loadPage(page, snapshot.url, snapshot.settle);
    const sample = await metrics(send);
    return { sample: { ...sample, errors }, hosts: [...hosts], missing, blocked };
  });
}

export function evaluateRehearsal(live, control, outage, incomplete) {
  const baseline = control.sample, simulated = outage.sample;
  const missing = control.missing + outage.missing;
  const result = { baseline, simulated, hosts: control.hosts, blocked: outage.blocked, missing };
  const reasons = [];
  if (incomplete || missing) reasons.push('部分资源未能录制或回放。');
  if (!baseline.text && !baseline.images && !baseline.controls) reasons.push('对照页面没有可比较的内容。');
  if (baseline.controls !== live.controls || baseline.images !== live.images || Math.abs(live.text - baseline.text) > live.text * 0.1)
    reasons.push('对照回放与首次加载不一致。');
  if (Boolean(control.hosts.length) !== Boolean(outage.blocked) || outage.hosts.some(host => !control.hosts.includes(host)))
    reasons.push('两次回放的第三方请求不一致，无法确认阻断效果。');
  if (reasons.length) return { ...result, status: 'partial', reasons };
  if (!control.hosts.length && !outage.blocked) return { ...result, status: 'no_dependencies', reasons: ['本次回放未出现站外资源请求。'] };
  if (baseline.controls > simulated.controls) reasons.push('可见交互控件减少。');
  if (baseline.text && simulated.text <= baseline.text * 0.7) reasons.push('可见文字减少至少 30%。');
  if (baseline.images && !simulated.images) reasons.push('可见图片全部缺失。');
  if (reasons.length) return { ...result, status: 'impact', reasons };
  if (simulated.errors > baseline.errors || simulated.images < baseline.images || !control.hosts.length)
    return { ...result, status: 'partial', reasons: ['图片、脚本异常或依赖出现差异，需人工核对。'] };
  return { ...result, status: 'stable', reasons: ['首页未见明显损失，不代表点击、支付或其他业务流程可用。'] };
}

export async function runRehearsal(snapshot, timeout) {
  if (!snapshot.files.has(snapshot.url)) return { status: 'unavailable', reason: 'NO_SAMPLE' };
  const host = new URL(snapshot.url).hostname;
  if (host !== snapshot.apex && !host.endsWith('.' + snapshot.apex)) return { status: 'unavailable', reason: 'PAGE_CHANGED' };
  return withChrome(timeout, async cdp => {
    const control = await replay(cdp, snapshot, false);
    const outage = await replay(cdp, snapshot, true);
    return evaluateRehearsal(snapshot.live, control, outage, snapshot.incomplete);
  }, { offline: true });
}
