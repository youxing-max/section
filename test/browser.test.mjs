import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { inspectInBrowser } from '../lib/browser.mjs';
import { captureResources, evaluateRehearsal, runRehearsal } from '../lib/rehearsal.mjs';
import { acceptanceFor } from '../lib/drift.mjs';

const sample = { text: 100, controls: 2, images: 1, errors: 0 };
const control = { sample, hosts: ['cdn.test'], missing: 0, blocked: 0 };
const simulated = { ...control, blocked: 1 };
const run = (changes = {}, extra = {}, incomplete = false) => evaluateRehearsal(sample, control,
  { ...simulated, ...extra, sample: { ...sample, ...changes } }, incomplete);

test('断供演练：对照有效且存在阻断时才给出影响或稳定结论', () => {
  assert.equal(run().status, 'stable');
  for (const diff of [{ controls: 1 }, { text: 70 }, { images: 0 }]) assert.equal(run(diff).status, 'impact');
  assert.equal(run({ errors: 1 }).status, 'partial');
  assert.equal(run({ controls: 0 }, { missing: 1 }).status, 'partial');
  assert.equal(run({}, { hosts: [], blocked: 0 }).status, 'partial');
  assert.equal(run({}, { blocked: 0 }).status, 'partial');
  assert.equal(run({}, { hosts: ['different.test'] }).status, 'partial');
  assert.equal(run({}, {}, true).status, 'partial');
  assert.equal(evaluateRehearsal({ ...sample, controls: 3 }, control, simulated).status, 'partial');
  assert.equal(evaluateRehearsal(sample, { ...control, hosts: [] }, { ...control, hosts: [] }).status, 'no_dependencies');
});

test('录制遇到请求失败、无响应或非 200 时不判为没有依赖', async () => {
  for (const outcome of ['loadingFailed', 'pending', 'responseReceived']) {
    const handlers = new Map();
    const finish = captureResources({ on: (event, cb) => handlers.set(event, cb) });
    const url = 'https://fixture.test/image.png';
    handlers.get('Network.requestWillBeSent')({ requestId: 'image', request: { url } });
    if (outcome !== 'pending') handlers.get('Network.' + outcome)({ requestId: 'image', response: { url, status: 503 } });
    const snapshot = await finish();
    assert.equal(snapshot.files.size, 0);
    assert.equal(snapshot.incomplete, true, outcome);
    const empty = { ...control, hosts: [] };
    assert.equal(evaluateRehearsal(sample, empty, empty, snapshot.incomplete).status, 'partial');
  }
});

test('缺少首页及跨站跳转不运行回放', async () => {
  const url = 'https://sample.test/';
  const snapshot = { files: new Map(), url, apex: 'owner.test' };
  assert.equal((await runRehearsal(snapshot, 100)).reason, 'NO_SAMPLE');
  snapshot.files.set(url, {});
  assert.equal((await runRehearsal(snapshot, 100)).reason, 'PAGE_CHANGED');
});

// 仅监听回环地址，两个不同主机名在同一个受控服务器上响应。
async function serve(t, fn) {
  const server = createServer(fn);
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  return server.address().port;
}

test('真实 Chrome：单次记录、双离线回放，不再次回源，不写入快照或 Cookie 值', async t => {
  const hits = [];
  const port = await serve(t, (req, res) => {
    hits.push(req.url);
    if (req.url === '/widget.js?key=private_test_token') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(`document.body.insertAdjacentHTML('beforeend','<button>RecordedWidget</button>')`);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html', 'Set-Cookie': ['a=private_http; HttpOnly', 'b=private_js'],
      'Content-Security-Policy': "object-src 'none'" });
    res.end(`<link rel=icon href=data:,><body>Preview<script>navigator.hardwareConcurrency;localStorage.setItem('k','private_ls')</script>
      <script src="http://127.0.0.1:${port}/widget.js?key=private_test_token"></script></body>`);
  });
  const result = await inspectInBrowser(`http://localhost:${port}`, { timeout: 75000, waitAfterLoad: 250, rehearsal: true });
  if (result.reason === 'NO_CHROME') return t.skip('未安装 Chrome');
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.enforcingCsp, true);
  assert.equal(result.setCookieCount, 2);
  assert.equal(result.pageState.cookies, 1);
  assert.equal(result.pageState.storage.ls, 1);
  assert.equal(result.pageState.fp.hardware, 1);
  assert.doesNotMatch(JSON.stringify(result), /RecordedWidget|private_|widget[.]js/);
  const r = result.rehearsal;
  assert.equal(r.status, 'impact', JSON.stringify(r));
  assert.deepEqual(r.hosts, ['127.0.0.1']);
  assert.deepEqual([r.baseline.controls, r.simulated.controls, r.blocked, r.missing], [1, 0, 1, 0]);
  assert.equal(acceptanceFor({ score: 100, checks: [], rehearsal: r }, null).status, 'hold');
  assert.deepEqual(hits, ['/', '/widget.js?key=private_test_token']);
});

test('真实 Chrome：默认不演练，页面发起的 POST 不到达测试服务器', async t => {
  const methods = [];
  const port = await serve(t, (req, res) => {
    methods.push(req.method);
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<link rel=icon href=data:,><body>OK<script>fetch('/event',{method:'POST'}).catch(()=>{})</script></body>`);
  });
  const r = await inspectInBrowser(`http://127.0.0.1:${port}`, { timeout: 40000, waitAfterLoad: 200 });
  if (r.reason === 'NO_CHROME') return t.skip('未安装 Chrome');
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.rehearsal, undefined);
  assert.equal(r.pageState.cookies, 0);
  assert.deepEqual(methods, ['GET']);
});

test('真实 Chrome：非 HTML 响应不采用浏览器自动生成的 DOM', async t => {
  const port = await serve(t, (_, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{}'); });
  const r = await inspectInBrowser(`http://127.0.0.1:${port}`, { timeout: 40000, waitAfterLoad: 50, rehearsal: true });
  if (r.reason === 'NO_CHROME') return t.skip('未安装 Chrome');
  assert.deepEqual(r, { ok: false, reason: 'NOT_HTML' });
});
