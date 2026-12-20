import assert from 'node:assert/strict';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { localFixture } from './local-fixture.mjs';

function report(id, day, score, options = {}) {
  return {
    id, score, createdAt: `2026-01-0${day}T00:00:00Z`,
    apex: 'example.test', hostname: 'www.example.test', deepScan: false, ruleset: 'v1',
    checks: [{ id: 'sample', status: 'pass', score, weight: 1, dimension: 'sample' }],
    ...options,
  };
}

const root = await localFixture();
after(() => rm(root, { recursive: true, force: true }));
let store, route;
let fixtureOwner;

before(async () => {
  const lib = join(root, 'lib');
  const cwd = process.cwd(), env = process.env;
  try {
    process.chdir(root);
    process.env = {};
    const identity = { issuer: 'https://identity.example.test', subject: 'history-fixture' };
    const { reportOwnerKey } = await import(pathToFileURL(join(lib, 'report-scope.mjs')));
    fixtureOwner = reportOwnerKey(identity);
    const storeUrl = pathToFileURL(join(lib, 'store.mjs'));
    const writer = (await import(`${storeUrl}?seed`)).openPrivateStore(fixtureOwner);
    for (const entry of [
      report('old', 1, 70),
      report('middle', 2, 80),
      report('deep', 3, 56, { deepScan: true }),
      report('sibling', 4, 99, { hostname: 'api.example.test' }),
      report('other', 5, 65, { apex: 'other.test', hostname: 'other.test' }),
      report('current', 6, 88),
      report('deep-next', 7, 60, { deepScan: true }),
    ]) await writer.saveReport(entry);
    // 通过新实例回读，避免只验证内存缓存。
    const { openPrivateStore } = await import(storeUrl);
    store = openPrivateStore(fixtureOwner);
    const { route: privateRoute } = await import(pathToFileURL(join(lib, 'edge-api.mjs')));
    route = name => privateRoute(name, { authenticate: () => identity, admit: () => ({ allowed: true }), openStore: openPrivateStore });
  } finally {
    process.env = env;
    process.chdir(cwd);
  }
});

test('首次报告按主机和模式建立独立基线，复查跳过其他范围的记录', async () => {
  for (const id of ['old', 'deep', 'sibling', 'other']) {
    const first = await store.getReport(id);
    assert.equal(first.drift, null, id);
    assert.equal(first.acceptance.status, 'baseline', id);
  }
  const current = await store.getReport('current');
  assert.equal(current.drift.previousId, 'middle');
  assert.equal(current.drift.scoreDelta, 8);
  assert.equal(current.acceptance.status, 'pass');
  const deep = await store.getReport('deep-next');
  assert.equal(deep.drift.previousId, 'deep');
  assert.equal(deep.drift.scoreDelta, 4);
});

test('根域保留混合历史，看板按主机和模式分别排列最新记录与趋势', async () => {
  const history = await store.listHistory('example.test');
  assert.deepEqual(history.map(h => h.id), ['deep-next', 'current', 'sibling', 'deep', 'middle', 'old']);
  assert.deepEqual((await store.listHistory('other.test')).map(h => h.id), ['other']);
  assert.deepEqual(await store.listHistory('absent.test'), []);

  const domains = await store.listDomains();
  assert.deepEqual(domains.map(({ domain, latest, previous, count, delta, trend }) =>
    [domain, latest.id, previous?.id, count, delta, trend]), [
    ['example.test', 'deep-next', 'deep', 2, 4, [56, 60]],
    ['example.test', 'current', 'middle', 3, 8, [70, 80, 88]],
    ['other.test', 'other', undefined, 1, null, [65]],
    ['example.test', 'sibling', undefined, 1, null, [99]],
  ]);
});

async function compare(id, other, status = 200) {
  const url = new URL(`https://edge.test/api/report/${id}/compare`);
  if (other) url.searchParams.set('with', other);
  const response = await route('api/report/:id/compare')({ params: { id }, request: new Request(url) });
  assert.equal(response.status, status);
  return response.json();
}

test('Edge 比较使用指定报告作为起点，不改写已保存的最近基线', async () => {
  const { comparison } = await compare('current', 'old');
  assert.equal(comparison.a.id, 'old');
  assert.equal(comparison.b.id, 'current');
  assert.equal(comparison.scoreDelta, 18);
  assert.equal(comparison.rows[0].delta, 18);
  assert.equal(comparison.acceptance.status, 'pass');
  assert.equal((await store.getReport('current')).drift.previousId, 'middle');
});

test('Edge 跨模式或跨主机比较不返回分差或发布建议', async () => {
  for (const id of ['deep', 'sibling', 'other']) {
    const { comparison } = await compare('current', id);
    assert.equal(comparison.scoreDelta, null, id);
    assert.equal(comparison.rows[0].delta, null, id);
    assert.equal(comparison.drift, null, id);
    assert.equal(comparison.acceptance, null, id);
  }
});

test('Edge 区分当前报告不存在与缺少有效的对比对象', async () => {
  assert.equal((await compare('missing', 'old', 404)).code, 'NOT_FOUND');
  assert.equal((await compare('current', null, 400)).code, 'BAD_REQUEST');
  assert.equal((await compare('current', 'missing', 400)).code, 'BAD_REQUEST');
});

test('Edge 历史按根域筛选，看板区分根域总数和独立趋势数', async () => {
  const history = await route('api/history')({ request: new Request('https://edge.test/api/history?domain=other.test') });
  assert.equal(history.status, 200);
  assert.deepEqual((await history.json()).history.map(h => h.id), ['other']);

  const dashboard = await route('api/domains')({ request: new Request('https://edge.test/api/domains') });
  assert.equal(dashboard.status, 200);
  const { domains, stats } = await dashboard.json();
  assert.equal(stats.totalScans, 7);
  assert.equal(stats.domains, 2);
  assert.deepEqual(domains.map(d => d.latest.id), ['deep-next', 'current', 'other', 'sibling']);
});

test('接口拒绝带私有路径的单站与批量输入，不保存任务或回显路径', async () => {
  const target = 'https://site.example.test/wiki/private-demo?x=1';
  for (const [endpoint, body] of [['api/audit', { target }], ['api/batch', { targets: [target] }]]) {
    const request = new Request('https://edge.test/' + endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const response = await route(endpoint)({ request });
    assert.equal(response.status, 400);
    const result = await response.json();
    assert.equal(result.code, 'INVALID_TARGET');
    assert.match(result.error, /首页/);
    assert.doesNotMatch(JSON.stringify(result), /private-demo/);
  }
  assert.equal((await store.stats()).totalScans, 7);
});

test('Edge 轮检：结果可回读，报告缺失时普通请求返回 404、事件流返回 failure', async () => {
  const env = process.env;
  try {
    process.env = {};
    const handle = route('api/investigate/stream');
    const request = (reportId, accept = 'application/json') => handle({ request: new Request('https://edge.test/api/investigate/stream', {
      method: 'POST', headers: { 'content-type': 'application/json', accept }, body: JSON.stringify({ reportId, mode: 'quick' }),
    }) });
    const before = structuredClone(await store.getReport('current'));
    const response = await request('current');
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /text\/event-stream/);
    const frames = (await response.text()).trim().split('\n\n').map(block => {
      const [event, data] = block.split('\n');
      return [event.slice(7), JSON.parse(data.slice(6))];
    });
    assert.deepEqual(frames[0].slice(0, 1), ['start']);
    assert.equal(frames[0][1].mode, 'quick');
    assert.equal(frames.at(-1)[0], 'done');
    const investigation = frames.at(-1)[1].investigation;
    assert.equal(investigation.metrics.calls, 0);
    assert.deepEqual(investigation.unassigned, ['sample']);
    const fresh = (await import(pathToFileURL(join(root, 'lib/store.mjs')) + '?after-committee')).openPrivateStore(fixtureOwner);
    assert.deepEqual(await fresh.getReport('current'), { ...before, investigation });
    assert.equal((await request('absent')).status, 404);
    const missing = await request('absent', 'text/event-stream');
    assert.equal(missing.status, 200);
    assert.match(await missing.text(), /^event: failure\ndata: .*报告不存在/);
    const health = await route('healthz')({ request: new Request('https://edge.test/healthz') });
    assert.equal((await health.json()).committeeVersion, investigation.version);
  } finally { process.env = env; }
});

test('个人模型的上线问答只引用正式验收，不发出模型请求', async t => {
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => {
    const frames = ['data: {"choices":[{"delta":{"content":"可以上线（错误的模型回答）"}}]}', '', 'data: [DONE]', '', ''];
    return new Response(frames.join('\n'), { headers: { 'content-type': 'text/event-stream' } });
  });
  const id = 'release-block';
  await store.saveReport(report(id, 7, 95, { hostname: 'release.example.test', rehearsal: { status: 'impact' } }));
  const question = '分数很高，为什么还是不建议直接对外发布？';
  const rule = await route('api/agent')({ request: new Request('https://edge.test/api/agent', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ reportId: id, question }),
  }) });
  const { answer } = await rule.json();
  assert.match(answer, /正式验收：建议暂停发布.*断供演练/);
  const model = await route('api/ai/chat')({ request: new Request('https://edge.test/api/ai/chat', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ reportId: id, question,
      ai: { source: 'personal', provider: 'deepseek', model: 'fixture', apiKey: 'fixture-only-not-a-real-key' },
    }),
  }) });
  assert.equal(model.status, 200);
  const stream = await model.text();
  assert.ok(stream.includes(answer));
  assert.match(stream, /event: done/);
  assert.doesNotMatch(stream, /fixture-only-not-a-real-key|错误的模型回答/);
  assert.equal(fetchMock.mock.callCount(), 0);
});

test('公开模型不回退到部署 Key，两个访客并发仅使用各自供应商', async t => {
  const env = process.env;
  t.after(() => { process.env = env; });
  process.env = { SHIPCHECK_LLM_BASE_URL: 'https://unused.invalid', SHIPCHECK_LLM_API_KEY: 'deployment-only' };
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    const body = JSON.parse(opts.body);
    calls.push([new URL(url).hostname, opts.headers.authorization, body.model, opts.redirect]);
    await Promise.resolve();
    return Response.json({ choices: [{ message: { content: 'ok' } }] });
  });
  const call = (path, body, protocol = 'https') => route(path)({ request: new Request(`${protocol}://edge.test/${path}`, body ?
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : undefined) });
  const status = await (await call('api/ai/status')).json();
  assert.equal(status.enabled, false);
  assert.equal(status.local, false);
  assert.doesNotMatch(JSON.stringify(status), /deployment-only|unused[.]invalid/);
  const summary = await (await call('api/ai/summary', { reportId: 'current' })).json();
  assert.equal(summary.error, 'LLM_NOT_CONFIGURED');
  assert.equal((await call('api/ai/summary', { reportId: 'current', ai: { source: 'server' } })).status, 400);
  const ai = { source: 'personal', provider: 'deepseek', model: 'model-a', apiKey: 'key-a' };
  assert.equal((await call('api/ai/status', { ai: { ...ai, baseUrl: 'https://unused.invalid' } })).status, 400);
  assert.equal((await call('api/ai/status', { ai }, 'http')).status, 400);
  assert.equal(calls.length, 0);
  const replies = await Promise.all([ai, { ...ai, provider: 'openai', model: 'model-b', apiKey: 'key-b' }].map(async ai =>
    (await call('api/ai/summary', { reportId: 'current', ai })).json()));
  assert.deepEqual(replies.map(r => [r.ok, r.model]), [[true, 'model-a'], [true, 'model-b']]);
  assert.deepEqual(calls.slice().sort(), [['api.deepseek.com','Bearer key-a','model-a','error'], ['api.openai.com','Bearer key-b','model-b','error']]);
  assert.doesNotMatch(JSON.stringify(replies), /key-a|key-b|deployment-only/);
  const before = structuredClone(await store.getReport('current'));
  const stream = await call('api/investigate/stream', { reportId: 'current', mode: 'quick', ai });
  assert.match(await stream.text(), /"saved":false/);
  assert.deepEqual(await store.getReport('current'), before);
});
