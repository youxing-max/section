import assert from 'node:assert/strict';
import { rm } from 'node:fs/promises';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { localFixture } from './local-fixture.mjs';

const sample = (id, hostname = 'sample.example.test') => ({
  id, hostname, apex: 'example.test', target: `https://${hostname}`, ruleset: 'fixture', score: 100,
  createdAt: '2026-01-01T00:00:00Z', checks: [], dimensions: [],
  diagnosis: { headline: '合成报告', paragraphs: [], topPriorities: [] },
  stats: { pass: 0, warn: 0, fail: 0, na: 0 },
});

async function fixture(t) {
  const root = await localFixture();
  t.after(() => rm(root, { recursive: true, force: true }));
  const original = process.cwd();
  process.chdir(root);
  try {
    const base = pathToFileURL(root + '/lib/');
    const store = await import(new URL('store.mjs', base));
    const { route } = await import(new URL('edge-api.mjs', base));
    const { reportOwnerKey } = await import(new URL('report-scope.mjs', base));
    const { createLocalAdmission } = await import(new URL('request-admission.mjs', base));
    await store.saveReport(sample('legacy'));
    return { store, route, reportOwnerKey, createLocalAdmission };
  } finally { process.chdir(original); }
}

test('私有报告在身份未验证时拒绝读取，不查报告库', async t => {
  const { route } = await fixture(t);
  let lookedUp = false;
  const handle = route('api/report/:id', {
    authenticate: async () => null,
    admit: () => { throw new Error('must-not-charge'); },
    openStore: () => { lookedUp = true; },
  });
  const request = new Request('https://isolated.example.test/api/report/legacy');
  const response = await handle({ request, params: { id: 'legacy' } });
  assert.equal(response.status, 401);
  assert.equal(lookedUp, false);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('私有候选无统一预算适配器时拒绝业务请求', async t => {
  const { route } = await fixture(t);
  const handle = route('api/report/:id', {
    authenticate: () => ({ issuer: 'https://identity.example.test', subject: 'verified-fixture' }),
    openStore: () => ({ getReport: () => sample('example') }),
  });
  const request = new Request('https://isolated.example.test/api/report/example');
  const response = await handle({ request, params: { id: 'example' } });
  assert.equal(response.status, 503);
  assert.equal((await response.json()).code, 'PRIVATE_SERVICE_NOT_CONFIGURED');
});

test('统一预算拒绝后不消费请求体、不打开报告库', async t => {
  const { route } = await fixture(t);
  const claimed = [];
  const adapters = {
    authenticate: () => ({ issuer: 'https://identity.example.test', subject: 'verified-fixture' }),
    admit: quota => { claimed.push(quota); return { allowed: false, retryAfter: 30 }; },
    openStore: () => { throw new Error('must-not-open'); },
  };
  for (const [name, cost] of [['api/agent', 1], ['api/investigate/stream', 17]]) {
    const request = new Request('https://isolated.example.test/' + name, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ai: { apiKey: 'fixture-only-not-a-real-key' }, reportId: 'representative' }),
    });
    const response = await route(name, adapters)({ request });
    assert.equal(response.status, 429);
    assert.equal(response.headers.get('retry-after'), '30');
    assert.equal(request.bodyUsed, false);
    assert.equal(claimed.at(-1).cost, cost);
  }
  assert.equal(claimed[0].owner, claimed[1].owner);
  assert.deepEqual(Object.keys(claimed[0]).sort(), ['cost', 'owner']);
});

test('多个处理器共用预算，预算故障不回显诊断也不放行', async t => {
  const { route, createLocalAdmission } = await fixture(t);
  const authenticate = () => ({ issuer: 'https://identity.example.test', subject: 'verified-fixture' });
  let storesOpened = 0;
  const openStore = () => { storesOpened++; return { getReport: () => sample('example') }; };
  const admit = createLocalAdmission({ perOwner: 1, total: 1, now: () => 1000 });
  const request = new Request('https://isolated.example.test/api/report/example');
  const env = { request, params: { id: 'example' } };
  assert.equal((await route('api/report/:id', { authenticate, admit, openStore })(env)).status, 200);
  assert.equal((await route('api/report/:id/export', { authenticate, admit, openStore })(env)).status, 429);
  for (const unavailable of [() => null, () => { throw new Error('test-budget-diagnostic'); }]) {
    const denied = await route('api/report/:id', { authenticate, admit: unavailable, openStore })(env);
    assert.equal(denied.status, 503);
    assert.equal((await denied.json()).code, 'BUDGET_UNAVAILABLE');
  }
  assert.equal(storesOpened, 1);
});

test('私有候选在认证前检查请求头，并在打开存储前限制 JSON', async t => {
  const { route } = await fixture(t);
  let authenticated = 0, admitted = 0;
  let storesOpened = 0;
  const adapters = {
    authenticate: () => { authenticated++; return { issuer: 'https://identity.example.test', subject: 'verified-fixture' }; },
    admit: () => { admitted++; return { allowed: true }; },
    openStore: () => { storesOpened++; throw new Error('fixture-storage-diagnostic'); },
  };
  const url = 'https://isolated.example.test/api/notifications/read';
  const handle = route('api/notifications/read', adapters);
  const request = (body, headers = {}) => new Request(url, {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body,
  });
  for (const [req, status] of [
    [new Request(url), 405],
    [request('{}', { origin: 'https://different.example.test' }), 403],
    [request('{}', { 'content-type': 'text/plain' }), 415],
    [request('{}', { 'content-length': '65537' }), 413],
    [request('{}', { 'content-length': '2, 2' }), 400],
  ]) {
    const response = await handle({ request: req });
    assert.equal(response.status, status);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(req.bodyUsed, false);
  }
  assert.deepEqual([authenticated, admitted], [0, 0]);
  for (const [req, status] of [
    [request(JSON.stringify({ value: '中'.repeat(22000) })), 413],
    [request('[]'), 400],
  ]) {
    const response = await handle({ request: req });
    assert.equal(response.status, status);
    assert.equal(response.headers.get('cache-control'), 'no-store');
  }
  assert.deepEqual([authenticated, admitted], [2, 2]);
  assert.equal(storesOpened, 0);
  const allowed = await handle({ request: request('{}', { origin: new URL(url).origin }) });
  assert.equal(allowed.status, 502);
  assert.equal(storesOpened, 1);
  assert.doesNotMatch(await allowed.text(), /fixture-storage-diagnostic/);
});

test('请求体读到一半停滞或断开时取消读取，不打开私有报告库', { timeout: 8000 }, async t => {
  const { route } = await fixture(t);
  let storesOpened = 0;
  const handle = route('api/agent', {
    authenticate: () => ({ issuer: 'https://identity.example.test', subject: 'verified-fixture' }),
    admit: () => ({ allowed: true }),
    openStore: () => { storesOpened++; throw new Error('must-not-open'); },
  });
  let abortReturned = false;
  const responses = await Promise.all(['REQUEST_TIMEOUT', 'REQUEST_ABORTED'].map(async code => {
    const abort = new AbortController();
    const stalled = new Promise(() => {});
    let begin;
    const started = new Promise(resolve => { begin = resolve; });
    let cancelled = 0;
    const body = new ReadableStream({
      pull(controller) {
        controller.enqueue(new TextEncoder().encode(JSON.stringify({ question: 'fixture-partial-body' })));
        begin();
        return stalled;
      },
      cancel() { cancelled++; return stalled; },
    }, { highWaterMark: 0 });
    const request = new Request('https://isolated.example.test/api/agent', {
      method: 'POST', headers: { 'content-type': 'application/json' }, duplex: 'half', body, signal: abort.signal,
    });
    const response = handle({ request });
    await started;
    if (code === 'REQUEST_ABORTED') abort.abort(new Error('fixture-cancel-detail'));
    const result = await response;
    if (code === 'REQUEST_ABORTED') abortReturned = true;
    else assert.ok(abortReturned, '断开请求不应等到读取超时再返回');
    return { code, response: result, cancelled, locked: body.locked };
  }));
  for (const { code, response, cancelled, locked } of responses) {
    assert.equal(response.status, 408, code);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const payload = await response.json();
    assert.equal(payload.code, code);
    assert.doesNotMatch(JSON.stringify(payload), /fixture-partial-body|fixture-cancel-detail/);
    assert.equal(cancelled, 1, code);
    assert.equal(locked, false, code);
  }
  assert.equal(storesOpened, 0);
});

test('已验证的用户只能打开、导出、分享和使用自己的报告', async t => {
  const { store, route, reportOwnerKey } = await fixture(t);
  const a = { issuer: 'https://identity-a.example.test', subject: 'same-subject' };
  const b = { issuer: 'https://identity-b.example.test', subject: 'same-subject' };
  const credentials = new Map([['Bearer fixture-a', a], ['Bearer fixture-b', b]]);
  const adapters = { authenticate: request => credentials.get(request.headers.get('authorization')),
    admit: () => ({ allowed: true }), openStore: store.openPrivateStore };
  const aStore = store.openPrivateStore(reportOwnerKey(a));
  const bStore = store.openPrivateStore(reportOwnerKey(b));
  await bStore.saveReport(sample('report-b'));
  const record = await aStore.saveReport(sample('report-a'));
  assert.equal(record.drift, null);
  assert.equal(record.acceptance.status, 'baseline');

  function call(name, who, { id, query = '', body } = {}) {
    const headers = { authorization: 'Bearer fixture-' + who };
    if (body) headers['content-type'] = 'application/json';
    const request = new Request('https://isolated.example.test/' + name + query,
      { headers, method: body ? 'POST' : 'GET', body: body && JSON.stringify(body) });
    return route(name, adapters)({ request, params: { id, template: 'dark' } });
  }

  for (const [name, opts, needle] of [
    ['api/report/:id', { id: 'report-a' }, /report-a/],
    ['api/report/:id/export', { id: 'report-a', query: '?format=json' }, /report-a/],
    ['api/report/:id/export', { id: 'report-a' }, /sample[.]example[.]test/],
    ['api/report/:id/ticket', { id: 'report-a' }, /sample[.]example[.]test/],
    ['share/:id', { id: 'report-a' }, /report-a/],
    ['share/:id/:template', { id: 'report-a' }, /report-a/],
    ['api/agent', { body: { reportId: 'report-a', question: '现在可以上线吗？' } }, /首次基线/],
    ['api/investigate/stream', { body: { reportId: 'report-a', mode: 'quick' } }, /event: done/],
  ]) {
    const denied = await call(name, 'b', opts);
    assert.equal(denied.status, 404, name);
    assert.doesNotMatch(await denied.text(), /report-a|sample[.]example[.]test/);
    const allowed = await call(name, 'a', opts);
    assert.equal(allowed.status, 200, name);
    assert.equal(allowed.headers.get('cache-control'), 'no-store', name);
    if (name.startsWith('share/')) {
      assert.match(allowed.headers.get('content-security-policy'), /default-src 'none';.*frame-ancestors 'none'/);
      assert.equal(allowed.headers.get('referrer-policy'), 'no-referrer');
    }
    assert.match(await allowed.text(), needle, name);
  }

  assert.ok((await aStore.getReport('report-a')).investigation);
  assert.equal((await bStore.getReport('report-b')).investigation, undefined);
  assert.equal((await call('api/report/:id', 'a', { id: 'legacy' })).status, 404);
  const result = await call('api/history', 'a', { query: '?domain=example.test' });
  assert.deepEqual((await result.json()).history.map(entry => entry.id), ['report-a']);
  const dashboard = await (await call('api/domains', 'b')).json();
  assert.equal(dashboard.stats.totalScans, 1);
  assert.equal(dashboard.domains[0].latest.id, 'report-b');
  const compare = await call('api/report/:id/compare', 'b', { id: 'report-b', query: '?with=report-a' });
  assert.equal(compare.status, 400);
  assert.doesNotMatch(await compare.text(), /report-a/);
});
