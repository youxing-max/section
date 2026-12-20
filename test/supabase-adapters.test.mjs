import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { route } from '../lib/edge-api.mjs';
import { withChrome, withPage } from '../lib/chrome-session.mjs';
import { loadPage } from '../lib/rehearsal.mjs';
import { stagingRoute } from '../lib/edge-staging.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';
import { createSupabaseAdapters, createSupabaseAuthenticator } from '../lib/supabase-adapters.mjs';
import { stagingFixtureRows, stagingFixtureSql, verifyStagingApi } from '../scripts/staging-check.mjs';

const project = 'https://abcdefghijklmnopqrst.supabase.co';
const issuer = project + '/auth/v1';
const clock = 1760000040100;
const a = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const b = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const owner = 'a'.repeat(64);
const other = 'b'.repeat(64);
const config = { project, publicKey: 'sb_publishable_fixture', serverKey: 'sb_secret_fixture', perOwner: 18, total: 20 };
const sample = id => ({ id, hostname: 'owned.example.test', score: 100, checks: [], createdAt: '2026-01-01T00:00:00Z' });

function fixture() {
  const state = { rows: new Map(), users: new Map(), calls: [], conflicts: 0, beforeRead: null, writeFailure: false };
  const fetch = async (url, opts) => {
    assert.equal(new URL(url).origin, project);
    assert.equal(opts.redirect, 'error');
    const u = new URL(url);
    const headers = new Headers(opts.headers);
    state.calls.push([u.pathname, opts.method]);
    if (u.pathname === '/auth/v1/user') {
      assert.equal(headers.get('apikey') === config.publicKey, true);
      const subject = state.users.get(headers.get('authorization'));
      return subject ? Response.json({ id: subject, aud: 'authenticated' }) : Response.json({}, { status: 401 });
    }
    assert.equal(u.pathname, '/rest/v1/section_private_documents');
    assert.equal(headers.get('apikey') === config.serverKey, true);
    assert.equal(headers.has('authorization'), false);
    const data = opts.body ? JSON.parse(opts.body) : null;
    const key = data?.scope ?? u.searchParams.get('scope')?.slice(3);
    const row = state.rows.get(key);
    if (opts.method === 'GET') {
      if (state.beforeRead) await state.beforeRead();
      return Response.json(row ? [row] : []);
    }
    if (state.writeFailure) return Response.json({ detail: 'fixture-private-diagnostic' }, { status: 503 });
    if ((opts.method === 'POST' && row) || (opts.method === 'PATCH' && row?.revision !== u.searchParams.get('revision')?.slice(3))) {
      state.conflicts++;
      return Response.json([]);
    }
    assert.match(headers.get('prefer'), /return=representation/);
    state.rows.set(key, { revision: data.revision, snapshot: data.snapshot });
    return Response.json([{ revision: data.revision }]);
  };
  const transport = { fetchImpl: fetch, now: () => clock };
  return { state, transport, create: () => createSupabaseAdapters(config, transport) };
}

function token(claims = {}) {
  const payload = { iss: issuer, aud: 'authenticated', role: 'authenticated', sub: a, exp: Math.floor(clock / 1000) + 60, ...claims };
  return 'e30.' + Buffer.from(JSON.stringify(payload)).toString('base64url') + '.fixture';
}

test('云端身份仅接受绑定项目且由身份服务验证的会话', async () => {
  assert.throws(() => createSupabaseAdapters({ ...config, project: 'https://wrong.example.test' }), /配置/);
  const { state, create } = fixture();
  const { authenticate } = create();
  const req = (bearer, url = 'https://section.example.test/api/report/a') => new Request(url, {
    headers: { authorization: 'Bearer ' + bearer, 'x-user-id': b },
  });
  const valid = token();
  assert.equal(await authenticate(req(valid)), null, '身份服务拒绝时不可相信本地载荷');
  state.users.set('Bearer ' + valid, a);
  assert.deepEqual(await authenticate(req(valid)), { issuer, subject: a });
  state.users.set('Bearer ' + valid, b);
  assert.equal(await authenticate(req(valid)), null, '远端身份与令牌不一致时拒绝');
  const checksBefore = state.calls.length;
  for (const claims of [{ iss: 'https://other.invalid/auth/v1' }, { aud: 'anon' }, { exp: 0 }, { role: 'service_role' }, { is_anonymous: true }]) {
    assert.equal(await authenticate(req(token(claims))), null);
  }
  assert.equal(await authenticate(req(valid, 'http://section.example.test')), null);
  assert.equal(state.calls.length, checksBefore);
});

test('独立预发身份验证不需要数据库密钥，也不接受名单外会话', async () => {
  const { state, transport } = fixture();
  const authenticate = createSupabaseAuthenticator({ project, publicKey: config.publicKey, subjects: [a, b] }, transport);
  const allowed = 'Bearer ' + token();
  const excluded = 'Bearer ' + token({ sub: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc' });
  const request = authorization => new Request('https://section.example.test/api/history', { headers: { authorization } });
  assert.equal(await authenticate(request(excluded)), null);
  assert.deepEqual(state.calls, []);
  assert.equal(await authenticate(request(allowed)), null, '本地声明不能替代向签发服务验证');
  state.users.set(allowed, a);
  assert.deepEqual(await authenticate(request(allowed)), { issuer, subject: a });
  assert.deepEqual(state.calls, [['/auth/v1/user', 'GET'], ['/auth/v1/user', 'GET']]);
  assert.equal(state.rows.size, 0);
});

test('两个云端适配器同时写同一账号时重新读取，不覆盖已提交报告', async () => {
  const { state, create } = fixture();
  const first = create(), second = create();
  let release;
  const barrier = new Promise(resolve => { release = resolve; });
  let readers = 0;
  state.beforeRead = async () => { if (++readers === 2) release(); await barrier; };
  const storeA = first.openStore(owner), storeB = second.openStore(owner);
  await Promise.all([storeA.saveReport(sample('report-a')), storeB.saveReport(sample('report-b'))]);
  assert.equal(state.conflicts, 1);
  assert.ok(await storeA.getReport('report-b'));
  assert.ok(await storeB.getReport('report-a'));
  assert.equal(await second.openStore(other).getReport('report-a'), null);
  state.writeFailure = true;
  await assert.rejects(storeB.saveReport(sample('uncommitted')), err => !err.message.includes('fixture-private-diagnostic'));
  assert.equal(await storeA.getReport('uncommitted'), null);
});

test('私有报告问答使用云端身份及共享分区', async () => {
  const { state, create } = fixture();
  const tokenA = token();
  const tokenB = token({ sub: b });
  state.users.set('Bearer ' + tokenA, a);
  state.users.set('Bearer ' + tokenB, b);
  const writer = create();
  await writer.openStore(reportOwnerKey({ issuer, subject: a })).saveReport(sample('report-private'));
  const adapters = create();
  const req = bearer => new Request('https://section.example.test/api/agent', { method: 'POST',
    headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' },
    body: JSON.stringify({ reportId: 'report-private', question: '可以正式上线吗？' }),
  });
  const handle = route('api/agent', adapters);
  const denied = await handle({ request: req(tokenB), params: {} });
  assert.equal(denied.status, 404);
  const answer = await handle({ request: req(tokenA), params: {} });
  assert.equal(answer.status, 200);
  assert.match((await answer.json()).answer, /正式验收：首次基线/);
  assert.equal((await handle({ request: req('unverified'), params: {} })).status, 401);
});

test('云端两实例共享账户预算和总预算，服务异常时不继续放行', async () => {
  const { state, create } = fixture();
  const first = create(), second = create();
  const result = await Promise.all([first.admit({ owner, cost: 17 }), second.admit({ owner, cost: 17 })]);
  assert.equal(result.filter(r => r.allowed).length, 1);
  assert.equal((await second.admit({ owner: other, cost: 3 })).allowed, true);
  assert.equal((await first.admit({ owner, cost: 1 })).allowed, false);
  state.writeFailure = true;
  state.rows.delete('admission');
  await assert.rejects(second.admit({ owner, cost: 1 }), err => !err.message.includes('fixture-private-diagnostic'));
});

test('真实应用预发只认指定 HTTPS 地址与已验证的测试账号', async () => {
  const { state, create, transport } = fixture();
  const env = {
    SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: 'https://section.example.test',
    SHIPCHECK_STAGING_TESTERS: [a, b].join(','), SHIPCHECK_SUPABASE_URL: project,
    SHIPCHECK_SUPABASE_PUBLISHABLE_KEY: config.publicKey, SHIPCHECK_SUPABASE_SECRET_KEY: config.serverKey,
  };
  const p = token();
  const unexpected = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  const unlisted = token({ sub: unexpected });
  state.users.set('Bearer ' + p, a);
  state.users.set('Bearer ' + unlisted, unexpected);
  const post = (body, bearer = p, origin = env.SHIPCHECK_STAGING_ORIGIN) => ({
    request: new Request(origin + '/api/agent', { method: 'POST', headers: {
      'content-type': 'application/json', authorization: 'Bearer ' + bearer,
    }, body: JSON.stringify(body) }),
  });
  const ask = { reportId: 'private-report', question: '现在能不能上线？' };
  for (const [name, cfg, ctx, status] of [
    ['api/agent', {}, post(ask), 503],
    ['api/agent', { ...env, SHIPCHECK_STAGING_TESTERS: a }, post(ask), 503],
    ['api/agent', { ...env, SHIPCHECK_STAGING_TESTERS: [a, b, a].join(',') }, post(ask), 503],
    ['api/agent', env, post(ask, p, 'https://other.example.test'), 403],
    ['api/audit', env, post({}), 404],
    ['api/cron/recheck', env, post({}), 404],
    ['api/ai/status', env, post({}), 404],
  ]) {
    const res = await stagingRoute(name, cfg, transport)(ctx);
    assert.equal(res.status, status, name);
    assert.equal(ctx.request.bodyUsed, false);
    assert.equal(res.headers.get('cache-control'), 'no-store');
  }
  assert.equal(state.calls.length, 0, '未进预发边界不得访问身份服务或数据库');
  const run = stagingRoute('api/agent', env, transport);
  const denied = post(ask, unlisted);
  assert.equal((await run(denied)).status, 401);
  assert.deepEqual(state.calls, [], '名单外候选不能消耗远端身份或账本资源');
  assert.equal(denied.request.bodyUsed, false);
  state.users.delete('Bearer ' + p);
  assert.equal((await run(post(ask))).status, 401, '即使主体在名单内，也必须经过身份服务');
  assert.deepEqual(state.calls, [['/auth/v1/user', 'GET']]);
  state.users.set('Bearer ' + p, a);
  await create().openStore(reportOwnerKey({ issuer, subject: a })).saveReport(sample(ask.reportId));
  const secret = 'no-real-key-fixture';
  const model = stagingRoute('api/investigate/stream', env, transport);
  const invalid = await model(post({ reportId: ask.reportId, mode: 'quick', ai: { source: 'rules', apiKey: secret } }));
  assert.equal(invalid.status, 400);
  assert.doesNotMatch(await invalid.text(), /no-real-key-fixture/);
  const res = await run(post(ask));
  assert.equal(res.status, 200);
  assert.match((await res.json()).answer, /正式验收：首次基线/);
  const allowed = await model(post({ reportId: ask.reportId, mode: 'quick', ai: { source: 'rules' } }));
  assert.equal(allowed.status, 200);
  assert.match(await allowed.text(), /event: done/);
});

test('预发烟测用合成报告通过真实路由验证两账号隔离、验收与写后回读', async () => {
  const { state, transport } = fixture();
  const tokenA = token(), tokenB = token({ sub: b });
  const env = {
    SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: 'https://section.example.test',
    SHIPCHECK_STAGING_TESTERS: [a, b].join(','), SHIPCHECK_SUPABASE_URL: project,
    SHIPCHECK_SUPABASE_PUBLISHABLE_KEY: config.publicKey, SHIPCHECK_SUPABASE_SECRET_KEY: config.serverKey,
    SHIPCHECK_STAGING_SESSION_A: tokenA, SHIPCHECK_STAGING_SESSION_B: tokenB,
    SHIPCHECK_STAGING_EXPECTED_BUILD: '7'.repeat(64),
  };
  const rows = await stagingFixtureRows(env);
  assert.equal(rows.length, 2);
  const sql = stagingFixtureSql(rows);
  assert.match(sql, /LOCK TABLE public[.]section_private_documents IN SHARE ROW EXCLUSIVE MODE/);
  assert.match(sql, /IF EXISTS.*RAISE EXCEPTION/s);
  assert.doesNotMatch(sql, /sb_secret_fixture|sb_publishable_fixture|aaaaaaaa-aaaa|bbbbbbbb-bbbb/);
  for (const { scope, ...row } of rows) state.rows.set(scope, row);
  state.users.set('Bearer ' + tokenA, a);
  state.users.set('Bearer ' + tokenB, b);
  const performed = [];
  let staleReadback = false;
  let revealOnNotFound = false;
  let wrongReportBuild = false;
  let ordinaryReport = false;
  const appFetch = async (url, init) => {
    const req = new Request(url, init);
    assert.equal(new URL(url).origin, env.SHIPCHECK_STAGING_ORIGIN);
    assert.equal(init.redirect, 'error');
    const path = new URL(url).pathname;
    performed.push([path, req.headers.has('authorization')]);
    const item = /^[/]api[/]report[/]([^/]+)([/](compare|export))?$/.exec(path);
    const share = /^[/]share[/]([^/]+)$/.exec(path);
    const name = item ? 'api/report/:id' + (item[2] || '') : share ? 'share/:id' : path.slice(1);
    const res = await stagingRoute(name, env, { ...transport, buildId: env.SHIPCHECK_STAGING_EXPECTED_BUILD })({
      request: req, params: { id: item?.[1] ?? share?.[1] },
    });
    if (wrongReportBuild && item?.[1] === 'staging-b-current') res.headers.set('x-section-build-id', '8'.repeat(64));
    if (ordinaryReport && item?.[3] === 'export' && res.ok) {
      const report = await res.json();
      report.ruleset = 'not-a-staging-fixture';
      return Response.json(report, { headers: res.headers });
    }
    if (revealOnNotFound && res.status === 404) {
      return Response.json({ report: { id: 'staging-a-current' } }, { status: res.status, headers: res.headers });
    }
    if (staleReadback && name === 'api/report/:id' && item?.[1] === 'staging-a-current' && res.ok) {
      const data = await res.json();
      data.report.investigation.startedAt = '2026-01-01T00:00:00.000Z';
      return Response.json(data, { headers: res.headers });
    }
    return res;
  };
  const verify = () => verifyStagingApi(env, appFetch, { now: () => clock });
  const cases = await verify();
  assert.ok(cases.includes('规则轮检回读'));
  assert.ok(cases.includes('跨账号导出拒绝'));
  assert.ok(cases.includes('正式验收问答'));
  assert.deepEqual(performed[0], ['/healthz', false]);
  assert.equal(performed.some(([path]) => /audit|cron|batch/.test(path) || path.startsWith('/api/ai/')), false);
  state.rows.clear();
  for (const { scope, ...row } of rows) state.rows.set(scope, row);
  staleReadback = true;
  await assert.rejects(verify(), /规则轮检回读未通过/);
  revealOnNotFound = true;
  await assert.rejects(verify(), /跨账号报告拒绝未通过/);
  revealOnNotFound = false;
  wrongReportBuild = true;
  await assert.rejects(verify(), /第二账号报告回读未通过/);
  wrongReportBuild = false;
  ordinaryReport = true;
  const before = performed.length;
  await assert.rejects(verify(), /报告导出未通过/);
  assert.ok(performed.slice(before).every(([path]) => path !== '/api/investigate/stream'));
});

test('预发烟测遇到同模式的旧版本也不发送测试会话', async () => {
  const env = { SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: 'https://section.example.test',
    SHIPCHECK_SUPABASE_URL: project, SHIPCHECK_STAGING_TESTERS: [a, b].join(','),
    SHIPCHECK_STAGING_EXPECTED_BUILD: 'a'.repeat(64),
    SHIPCHECK_STAGING_SESSION_A: token(), SHIPCHECK_STAGING_SESSION_B: token({ sub: b }) };
  const requests = [];
  const noStage = async (url, init) => {
    requests.push([new URL(url).pathname, new Headers(init.headers).has('authorization')]);
    return Response.json({ ok: true, mode: 'section-private-staging' }, { headers: {
      'cache-control': 'no-store', 'x-section-build-id': 'b'.repeat(64),
    } });
  };
  await assert.rejects(verifyStagingApi(env, noStage, { now: () => clock }), /预发标识/);
  assert.deepEqual(requests, [['/healthz', false]]);
});

test('预发烟测不会把其他项目或账号的会话发给目标', async () => {
  const env = { SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: 'https://section.example.test',
    SHIPCHECK_SUPABASE_URL: project, SHIPCHECK_STAGING_TESTERS: [a, b].join(','),
    SHIPCHECK_STAGING_EXPECTED_BUILD: '7'.repeat(64), SHIPCHECK_STAGING_SESSION_B: token({ sub: b }) };
  let dispatched = 0;
  const receive = async () => { dispatched++; throw new Error('must-not-connect'); };
  for (const claims of [{ iss: 'https://other.example.test/auth/v1' }, { sub: b }]) {
    await assert.rejects(verifyStagingApi({ ...env, SHIPCHECK_STAGING_SESSION_A: token(claims) }, receive, { now: () => clock }), /不属于指定/);
  }
  assert.equal(dispatched, 0);
});

test('预发命令能独立匿名核版，未获显式授权时不发送任何验收请求', async () => {
  const origin = 'https://section.example.test', buildId = '7'.repeat(64);
  const env = { SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: origin, SHIPCHECK_STAGING_EXPECTED_BUILD: buildId,
    SHIPCHECK_STAGING_SESSION_A: 'fixture-session-never-print' };
  const inject = lines => 'data:text/javascript;base64,' + Buffer.from(lines.join(String.fromCharCode(10))).toString('base64');
  const passthrough = inject([
    'globalThis.fetch = async (url, opts) => {',
    '  if (String(url) !== process.env.SHIPCHECK_STAGING_ORIGIN + "/healthz" || opts.method !== "GET" ||',
    '      new Headers(opts.headers).has("authorization") || opts.redirect !== "error") throw new Error("unexpected request");',
    '  return Response.json({ ok: true, mode: "section-private-staging", storage: "supabase" }, { headers: {',
    '    "cache-control": "no-store", "x-section-build-id": process.env.SHIPCHECK_STAGING_EXPECTED_BUILD,',
    '  } });',
    '};',
  ]);
  const exec = promisify(execFile);
  const run = (loader, action) => exec(process.execPath, ['--import', loader, 'scripts/staging-check.mjs', action], {
    cwd: fileURLToPath(new URL('../', import.meta.url)), env,
  });
  const probe = await run(passthrough, 'probe');
  assert.deepEqual(JSON.parse(probe.stdout), { origin, buildId, check: 'staging-version' });
  assert.doesNotMatch(probe.stdout + probe.stderr, /fixture-session-never-print/);
  const forbidden = inject(['globalThis.fetch = async () => { process.stdout.write("network-used"); process.exit(17); };']);
  await assert.rejects(run(forbidden, 'verify'), err => err.code === 1 && err.stdout === '' && /显式确认/.test(err.stderr));
});

test('打包后的预发页用原报告组件回读双账号，不保存测试会话', async t => {
  const { stdout } = await promisify(execFile)(process.execPath, ['scripts/prepare-private-preview.mjs'], {
    cwd: fileURLToPath(new URL('../', import.meta.url)), env: {},
  });
  const out = stdout.trim();
  assert.match(out, /[/]section-staging-[a-z0-9]+$/i);
  t.after(() => rm(out, { recursive: true, force: true }));
  const asset = async (file, contentType) => [await readFile(join(out, 'public', file)), contentType];
  const files = new Map(await Promise.all([
    ['/', 'index.html', 'text/html'], ['/styles.css', 'styles.css', 'text/css'], ['/staging.css', 'staging.css', 'text/css'],
    ['/staging.js', 'staging.js', 'text/javascript'], ['/report.js', 'report.js', 'text/javascript'],
    ['/release-lab.js', 'release-lab.js', 'text/javascript'], ['/release-drift.js', 'release-drift.js', 'text/javascript'],
    ['/release-coverage.js', 'release-coverage.js', 'text/javascript'],
    ['/staging-build.js', 'staging-build.js', 'text/javascript'],
    ['/report-facts.js', 'report-facts.js', 'text/javascript'],
  ].map(async ([path, name, mime]) => [path, await asset(name, mime)])));
  const staged = (await import(pathToFileURL(join(out, 'lib/edge-staging.mjs')))).stagingRoute;
  const buildId = (await import(pathToFileURL(join(out, 'public/staging-build.js')))).STAGING_BUILD_ID;
  const { state, transport } = fixture();
  const origin = 'https://section-stage.test';
  const env = { SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: origin, SHIPCHECK_STAGING_TESTERS: [a, b].join(','),
    SHIPCHECK_SUPABASE_URL: project, SHIPCHECK_SUPABASE_PUBLISHABLE_KEY: config.publicKey, SHIPCHECK_SUPABASE_SECRET_KEY: config.serverKey };
  for (const { scope, ...row } of await stagingFixtureRows(env)) state.rows.set(scope, row);
  const sessionA = token(), sessionB = token({ sub: b });
  state.users.set('Bearer ' + sessionA, a);
  state.users.set('Bearer ' + sessionB, b);
  const calls = [], errors = [];
  let healthy = false;
  let oldApi = false;
  const visit = async ({ send, on }) => {
    on('Runtime.exceptionThrown', () => errors.push('页面脚本出错'));
    on('Fetch.requestPaused', async ({ requestId, request }) => {
      try {
        const { origin: site, pathname, search } = new URL(request.url);
        assert.equal(site, origin);
        const headers = new Headers(request.headers);
        const auth = headers.get('authorization');
        calls.push({ pathname, owner: auth === 'Bearer ' + sessionA ? 'a' : auth === 'Bearer ' + sessionB ? 'b' : auth ? 'unexpected' : null });
        for (const session of [sessionA, sessionB]) assert.ok(!(request.url + (request.postData || '')).includes(session));
        let res;
        if (files.has(pathname)) {
          const [data, mime] = files.get(pathname);
          res = new Response(data, { headers: { 'content-type': mime + '; charset=utf-8' } });
        } else if (pathname === '/healthz' && !healthy) {
          res = Response.json({ ok: true, mode: 'section-private-staging' }, { headers: {
            'cache-control': 'no-store', 'x-section-build-id': '0'.repeat(64),
          } });
        } else {
          const report = /^[/]api[/]report[/]([^/]+)([/](export|compare))?$/.exec(pathname);
          const name = report ? 'api/report/:id' + (report[2] || '') : pathname.slice(1);
          assert.ok(['/healthz', '/api/domains', '/api/agent', '/favicon.ico'].includes(pathname) || report, '只应访问预发报告接口');
          const req = new Request(site + pathname + search, { headers, method: request.method, body: request.postData });
          res = await staged(name, env, { ...transport, buildId })({ request: req, params: { id: report?.[1] } });
          if (oldApi && name === 'api/agent') res.headers.set('x-section-build-id', '0'.repeat(64));
        }
        await send('Fetch.fulfillRequest', { requestId, responseCode: res.status,
          responseHeaders: [...res.headers].map(([name, value]) => ({ name, value })),
          body: Buffer.from(await res.arrayBuffer()).toString('base64') });
      } catch (e) {
        errors.push(e.message);
        await send('Fetch.failRequest', { requestId, errorReason: 'Failed' }).catch(() => {});
      }
    });
    await send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await loadPage({ send, on }, origin + '/', 100);
    const evalUI = async expression => {
      const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true });
      assert.ok(!exceptionDetails, exceptionDetails?.text);
      return result.value;
    };
    const waitFor = async expression => {
      for (let i = 0; i < 60; i++) { if (await evalUI(expression)) return; await delay(50); }
      assert.fail('预发界面未到达预期状态：' + expression + '；' + errors.join(' / '));
    };
    const connect = secret => evalUI(`{ document.querySelector('#section-session').value = ${JSON.stringify(secret)}; document.querySelector('#section-connect').requestSubmit(); }`);
    await waitFor(`document.querySelector('#lab-result .verdict-hold')?.textContent === '建议暂停发布'`);
    const changeLab = async value => evalUI(`{ const s = document.querySelector('#lab-tls'); s.value = '${value}'; s.dispatchEvent(new Event('change')); }`);
    await changeLab('pass');
    await waitFor(`document.querySelector('#lab-result .verdict-pass')?.textContent === '未见新增回归'`);
    await changeLab('unknown');
    await waitFor(`document.querySelector('#lab-result .verdict-review')?.textContent === '需人工复核'`);
    assert.equal(await evalUI(`document.querySelector('#lab-result .coverage-panel b').textContent`), '66.7%');
    await evalUI(`document.querySelector('#lab-reset').click()`);
    await waitFor(`!!document.querySelector('#lab-result .verdict-hold')`);
    assert.ok(calls.every(c => c.owner === null && !c.pathname.startsWith('/api/')));
    await connect(token({ role: 'service_role' }));
    await waitFor(`/请输入临时测试会话/.test(document.querySelector('#section-status').textContent)`);
    assert.ok(calls.every(c => !['/api/domains', '/healthz'].includes(c.pathname)));
    await evalUI(`{ const send = window.fetch; window.fetch = (url, init) => {
      if (init.credentials !== 'same-origin' || new URL(url).origin !== location.origin) return Promise.resolve(new Response(null, { status: 401 }));
      return send(url, init);
    }; }`);
    await connect(sessionA);
    await waitFor(`/不是预发/.test(document.querySelector('#section-status').textContent)`);
    assert.ok(calls.every(c => c.owner === null));
    healthy = true;
    await connect(sessionA);
    await waitFor(`document.querySelector('#section-detail .verdict-hold')?.textContent === '建议暂停发布'`);
    await evalUI(`{ document.querySelector('#section-question').value = '现在是否可以上线？'; document.querySelector('#section-ask').requestSubmit(); }`);
    await waitFor(`/正式验收：建议暂停发布/.test(document.querySelector('#section-answer').textContent)`);
    await evalUI(`document.querySelector('#section-export').click()`);
    await waitFor(`/导出已准备/.test(document.querySelector('#section-status').textContent)`);
    assert.ok(calls.some(c => c.pathname === '/api/report/staging-a-current/export' && c.owner === 'a'));
    assert.equal(await evalUI(`document.documentElement.scrollWidth`), 390);
    await evalUI(`{ const select = document.querySelector('#section-picker'); select.add(new Option('其他账号报告','staging-b-current')); select.value='staging-b-current'; select.dispatchEvent(new Event('change')); }`);
    await waitFor(`/报告暂不可读/.test(document.querySelector('#section-status').textContent) && document.querySelector('#section-detail').hidden`);
    await evalUI(`document.querySelector('#section-logout').click()`);
    assert.equal(await evalUI(`document.querySelector('#section-detail').textContent.includes('a.section-staging.invalid')`), false);
    await connect(sessionB);
    await waitFor(`document.querySelector('#section-picker').value === 'staging-b-current' && !document.querySelector('#section-detail').hidden`);
    assert.deepEqual(await evalUI(`[...document.querySelector('#section-picker').options].map(o => o.value)`), ['staging-b-current']);
    assert.equal(await evalUI(`localStorage.length + sessionStorage.length + Number(!!document.cookie) + Number(!!document.querySelector('#section-session').value)`), 0);
    assert.ok(!calls.some(c => c.owner === 'b' && c.pathname.includes('staging-a-')));
    oldApi = true;
    await evalUI(`{ document.querySelector('#section-question').value = '现在是否可以上线？'; document.querySelector('#section-ask').requestSubmit(); }`);
    await waitFor(`/版本不一致/.test(document.querySelector('#section-status').textContent) && document.querySelector('#section-reports').hidden`);
    assert.equal(await evalUI(`document.querySelector('#section-answer').textContent`), '');
    assert.deepEqual(errors, []);
  };
  try { await withChrome(35000, cdp => withPage(cdp, visit), { offline: true }); }
  catch (err) { if (err.message === 'NO_CHROME') return t.skip('未安装 Chrome'); throw err; }
});
