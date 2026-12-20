import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:https';
import { test } from 'node:test';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { stagingRoute } from '../lib/edge-staging.mjs';
import { verifyStagingApi } from '../scripts/staging-check.mjs';

const app = 'https://section.example.test';
const backend = 'https://reports.example.test';
const session = 'sct_a_' + 'Q'.repeat(43);
const gateway = 'scgw_' + 'c'.repeat(64);
const config = { SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_STORAGE: 'origin', SHIPCHECK_STAGING_ORIGIN: app,
  SHIPCHECK_ORIGIN_URL: backend, SHIPCHECK_ORIGIN_KEY: gateway };

test('混合预发严格绑定独立 HTTPS 源，缺配置、不受支持的模式或会话都不出站', async () => {
  let calls = 0;
  const transport = { fetchImpl: async () => { calls++; throw Error('unexpected'); } };
  const context = { request: new Request(app + '/healthz') };
  for (const bad of [{ SHIPCHECK_ORIGIN_URL: app }, { SHIPCHECK_ORIGIN_URL: 'http://reports.example.test' },
    { SHIPCHECK_ORIGIN_URL: backend + '/extra' }, { SHIPCHECK_ORIGIN_URL: 'https://user@reports.example.test' },
    { SHIPCHECK_ORIGIN_KEY: 'missing' }, { SHIPCHECK_STAGING_STORAGE: 'unknown' }, { SHIPCHECK_STAGING_ONLY: '0' }]) {
    assert.equal((await stagingRoute('healthz', { ...config, ...bad }, transport)(context)).status, 503);
  }
  const health = await stagingRoute('healthz', config, transport)(context);
  assert.equal(health.status, 200);
  assert.equal((await health.json()).storage, 'origin');
  const anon = await stagingRoute('api/domains', config, transport)({ request: new Request(app + '/api/domains') });
  assert.equal(anon.status, 401);
  assert.equal((await stagingRoute('api/audit', config, transport)(context)).status, 404);
  assert.equal(calls, 0);
});

test('Makers 部署域名从受信的部署标识推导，只放行本次部署', async () => {
  const domain = 'https://section.edgeone.run';
  const env = { ...config, SHIPCHECK_STAGING_ORIGIN: domain, PAGES_DEPLOYMENT_ID: 'dpa1b2c3d4e5',
    SHIPCHECK_STAGING_MAKERS_PREVIEW: '1' };
  const at = (cfg, site) => stagingRoute('healthz', cfg)({ request: new Request(site + '/healthz') });
  const current = 'https://section-dpa1b2c3d4e5.edgeone.run';
  assert.equal((await at(env, current)).status, 200);
  for (const candidate of [domain, 'https://section-dp1111111111.edgeone.run', current + '.invalid',
    'https://else-dpa1b2c3d4e5.edgeone.run', current + ':8443']) assert.equal((await at(env, candidate)).status, 403);
  for (const id of ['', undefined, 'dpfake:443', 'dpx.example', 'not-an-id']) {
    assert.equal((await at({ ...env, PAGES_DEPLOYMENT_ID: id }, current)).status, 503);
  }
  assert.equal((await at({ ...env, SHIPCHECK_STAGING_ORIGIN: 'https://section.invalid' }, current)).status, 503);
  assert.equal((await at({ ...env, SHIPCHECK_STAGING_MAKERS_PREVIEW: '0' }, current)).status, 403);
});

test('Makers Node 运行时提供备用部署标识、移除 signal 时仍逐请求认证和限流', async () => {
  const domain = 'https://section.edgeone.run';
  const env = { ...config, SHIPCHECK_STAGING_ORIGIN: domain, EDGEONE_DEPLOYMENT_ID: 'dpa1b2c3d4e5', SHIPCHECK_STAGING_MAKERS_PREVIEW: '1' };
  const addr = 'https://section-dpa1b2c3d4e5.edgeone.run';
  const calls = [];
  const transport = { fetchImpl: async (url, init) => {
    assert.ok(init.signal instanceof AbortSignal);
    const { action } = JSON.parse(init.body);
    calls.push(action);
    return Response.json(action === 'identity' ? { subject: 'a' } : { allowed: true });
  } };
  const request = new Request(addr + '/api/agent', { method: 'POST', headers: { authorization: 'Bearer ' + session,
    'content-type': 'application/json', origin: addr }, body: JSON.stringify({ reportId: 'staging-a-current', extra: 1 }) });
  Object.defineProperty(request, 'signal', { value: undefined });
  assert.equal((await stagingRoute('api/agent', env, transport)({ request })).status, 400);
  assert.deepEqual(calls, ['identity', 'admit']);
  const anon = new Request(addr + '/api/domains');
  Object.defineProperty(anon, 'signal', { value: undefined });
  assert.equal((await stagingRoute('api/domains', env, transport)({ request: anon })).status, 401);
  assert.equal(calls.length, 2);
});

test('混合预发只传摘要，不转发来路、访客凭据、提问或模型密钥', async () => {
  const sent = [];
  const api = stagingRoute('api/agent', config, { fetchImpl: async (url, init) => {
    sent.push({ url: String(url), init });
    const { action } = JSON.parse(init.body);
    return Response.json(action === 'identity' ? { subject: 'a' } : { allowed: true });
  } });
  const res = await api({ request: new Request(app + '/api/agent?extra=fixture-private', { method: 'POST',
    headers: { authorization: 'Bearer ' + session, 'content-type': 'application/json', cookie: 'fixture-private', 'x-owner': 'b' },
    body: JSON.stringify({ reportId: 'staging-a-current', question: 'fixture-private', apiKey: 'fixture-key' }),
  }) });
  assert.equal(res.status, 400);
  assert.equal(sent.length, 2);
  for (const { url, init } of sent) {
    assert.equal(url, backend + '/section/v1');
    assert.equal(init.redirect, 'error');
    assert.equal(init.method, 'POST');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.headers.authorization, 'Bearer ' + gateway);
    assert.ok(!JSON.stringify(init).includes(session));
    assert.doesNotMatch(JSON.stringify(init), /fixture-private|fixture-key|x-owner/);
  }
});

const exec = promisify(execFile);
const cwd = fileURLToPath(new URL('../', import.meta.url));
const sqliteSupport = Number(process.versions.node.split('.')[0]) >= 24;

test('IP 源站只接受指定证书、匹配的 IP 和有效的 HTTPS 响应', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'section-tls-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const issue = async name => {
    const key = join(dir, name + '.key'), cert = join(dir, name + '.crt');
    await exec('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-nodes', '-days', '1', '-subj', '/CN=section-test', '-addext', 'subjectAltName=IP:127.0.0.1',
      '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', key, '-out', cert]);
    return { key: await readFile(key), cert: await readFile(cert) };
  };
  const credentials = await issue('local'), different = await issue('different');
  let hits = 0;
  const server = createServer(credentials, (req, res) => {
    hits++;
    const valid = req.method === 'POST' && req.url === '/section/v1' && req.headers.authorization === 'Bearer ' + gateway;
    req.resume();
    res.writeHead(valid ? 401 : 400, { 'content-type': 'application/json' });
    res.end('{}');
  });
  await new Promise((ok, fail) => server.once('error', fail).listen(0, '127.0.0.1', ok));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const origin = 'https://127.0.0.1:' + server.address().port;
  const handle = (cert, url = origin) => stagingRoute('api/domains', { ...config, SHIPCHECK_ORIGIN_URL: url,
    SHIPCHECK_ORIGIN_CERT_B64: cert?.toString('base64') })({ request: new Request(app + '/api/domains', {
      headers: { authorization: 'Bearer ' + session },
    }) });
  assert.equal((await handle(undefined)).status, 503);
  assert.equal((await handle(credentials.cert, 'https://192.0.2.1')).status, 503);
  assert.equal((await handle(different.cert)).status, 502);
  assert.equal(hits, 0);
  assert.equal((await handle(credentials.cert)).status, 401);
  assert.equal(hits, 1);
});

async function isolatedBundle(t, script, pattern) {
  const { stdout } = await exec(process.execPath, ['scripts/' + script], { cwd, env: {} });
  const out = stdout.trim();
  assert.match(out, pattern);
  t.after(() => rm(out, { recursive: true, force: true }));
  return out;
}

test('打包的 Makers 函数与独立源站完成双账号验收，凭证轮换立即生效', { skip: !sqliteSupport }, async t => {
  const makers = await isolatedBundle(t, 'prepare-private-preview.mjs', /[/]section-staging-[a-z0-9]+$/i);
  const serverRoot = await isolatedBundle(t, 'prepare-origin.mjs', /[/]section-origin-[a-z0-9]+$/i);
  const originFiles = await readdir(serverRoot, { recursive: true });
  assert.ok(!originFiles.some(f => /(?:^|[/])(?:[.]env|data|node-functions|server[.]mjs|probe[.]mjs|llm[.]mjs)/.test(f)));
  const edgeFiles = await readdir(makers, { recursive: true });
  assert.ok(!edgeFiles.some(f => /sqlite|staging-origin-server|staging-fixtures|[.]env$/.test(f)));
  const { initializeOrigin, openOrigin } = await import(pathToFileURL(join(serverRoot, 'scripts/staging-origin-server.mjs')));
  const isolated = await mkdtemp(join(tmpdir(), 'section-test-origin-'));
  t.after(() => rm(isolated, { recursive: true, force: true }));
  const dir = join(isolated, 'staging');
  await initializeOrigin(dir);
  await assert.rejects(initializeOrigin(dir), { code: 'EEXIST' });
  let time = Date.now();
  const endpoint = await openOrigin(dir, () => time);
  const other = await openOrigin(dir, () => time);
  const hosts = [];
  for (const service of [endpoint, other]) {
    t.after(async () => {
      service.server.closeAllConnections();
      await new Promise(resolve => service.server.close(resolve));
      service.close();
    });
    await new Promise((resolve, reject) => service.server.once('error', reject).listen(0, '127.0.0.1', resolve));
    hosts.push('http://127.0.0.1:' + service.server.address().port + '/section/v1');
  }
  const [a, b] = endpoint.issue().sessions;
  const env = { ...config, SHIPCHECK_ORIGIN_KEY: await readFile(join(dir, 'gateway.key'), 'utf8') };
  const buildId = (await exec(process.execPath, ['scripts/staging-build.mjs', makers], { cwd, env: {} })).stdout.trim();
  const smoke = { ...config, SHIPCHECK_STAGING_SESSION_A: a, SHIPCHECK_STAGING_SESSION_B: b, SHIPCHECK_STAGING_EXPECTED_BUILD: buildId };
  for (const name of (await readdir(join(makers, 'public')))) {
    const asset = await readFile(join(makers, 'public', name), 'utf8');
    assert.ok(![a, b, env.SHIPCHECK_ORIGIN_KEY, backend].some(value => asset.includes(value)));
  }
  const realFetch = globalThis.fetch;
  const traffic = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(String(url), backend + '/section/v1');
    assert.equal(init.redirect, 'error');
    assert.ok(![a, b, '是否允许上线'].some(value => init.body.includes(value)));
    const { action } = JSON.parse(init.body);
    traffic.push(action);
    // Local reverse-proxy fixture only; real TLS, platform ingress and logging remain deployment checks.
    return realFetch(hosts[traffic.length % 2], { ...init, headers: { ...init.headers, 'x-forwarded-proto': 'https' } });
  });
  const appFetch = async (url, init) => {
    const request = new Request(url, init);
    const path = new URL(request.url).pathname;
    const report = /^[/]api[/]report[/]([a-z0-9-]+)([/](compare|export))?$/.exec(path);
    const share = /^[/]share[/]([a-z0-9-]+)$/.exec(path);
    const file = report ? 'api/report/[id]/' + (report[3] || 'index') : share ? 'share/[id]' : path.slice(1);
    const { onRequest } = await import(pathToFileURL(join(makers, 'node-functions', file + '.js')));
    return onRequest({ request, env, params: { id: report?.[1] ?? share?.[1] } });
  };
  assert.equal((await realFetch(hosts[0], { method: 'POST' })).status, 403);
  assert.equal((await realFetch(hosts[0].replace('/section/v1', '/'), { method: 'POST' })).status, 404);
  const verified = await verifyStagingApi(smoke, appFetch);
  assert.ok(verified.includes('正式验收问答'));
  assert.ok(verified.includes('规则轮检回读'));
  assert.equal(traffic.filter(x => x === 'save').length, 1);
  const list = credential => appFetch(app + '/api/domains', { headers: { authorization: 'Bearer ' + credential } });
  const result = await list(b);
  assert.equal(result.status, 200);
  assert.deepEqual((await result.json()).domains.map(d => d.latest.id), ['staging-b-current']);
  assert.equal((await list(a)).status, 200);
  const previewSite = 'https://section-dpa1b2c3d4e5.edgeone.run';
  const bound = { ...env, SHIPCHECK_STAGING_ORIGIN: 'https://section.edgeone.run', SHIPCHECK_STAGING_MAKERS_PREVIEW: 'pinned' };
  const healthOn = (site, id = buildId) => stagingRoute('healthz', bound, { buildId: id })({ request: new Request(site + '/healthz') });
  assert.equal((await healthOn(previewSite)).status, 503, '源站未登记前拒绝');
  await writeFile(join(dir, 'preview.json'), JSON.stringify({ origin: previewSite, buildId }), { flag: 'wx', mode: 0o600 });
  assert.equal((await healthOn(previewSite)).status, 200);
  const throughMakers = (site, host, origin = previewSite) => {
    const req = new Request(site + '/api/agent', { method: 'POST', headers: { 'eo-pages-host': host,
      'x-forwarded-proto': 'https', origin, authorization: 'Bearer ' + a, 'content-type': 'application/json' },
      body: JSON.stringify({ reportId: idForPreview, question: '现在能否上线？' }) });
    Object.defineProperty(req, 'signal', { value: undefined });
    Object.defineProperty(req, 'body', { get() { throw new Error('SDK parses body eagerly'); } });
    return stagingRoute('api/agent', bound, { buildId })({ request: req });
  };
  const idForPreview = 'staging-a-current', previewHost = new URL(previewSite).host;
  const forwarded = await throughMakers('https://localhost:9000', previewHost);
  assert.equal(forwarded.status, 200);
  assert.match((await forwarded.json()).answer, /建议暂停发布/);
  assert.equal((await throughMakers('https://function.internal', previewHost)).status, 200);
  assert.equal((await throughMakers('http://localhost:9000', previewHost)).status, 200);
  assert.equal((await healthOn('http://' + previewHost)).status, 403);
  assert.equal((await throughMakers('http://localhost:9000', previewHost, 'http://' + previewHost)).status, 403);
  assert.equal((await throughMakers('https://localhost:9000', previewHost, 'https://other.invalid')).status, 403);
  assert.equal((await throughMakers('https://section-dp1111111111.edgeone.run', previewHost)).status, 403);
  assert.equal((await throughMakers('https://localhost:9000', previewHost + '.invalid')).status, 403);
  assert.equal((await healthOn('https://section-dp1111111111.edgeone.run')).status, 403);
  assert.equal((await healthOn('https://other-dpa1b2c3d4e5.edgeone.run')).status, 403);
  assert.equal((await healthOn(previewSite, '0'.repeat(64))).status, 403);
  const privateRoute = stagingRoute('api/domains', bound, { buildId });
  const previewRead = () => privateRoute({ request: new Request(previewSite + '/api/domains', { headers: { authorization: 'Bearer ' + a } }) });
  assert.equal((await previewRead()).status, 200);
  await writeFile(join(dir, 'preview.json'), JSON.stringify({ origin: 'https://section-dp1111111111.edgeone.run', buildId }));
  assert.equal((await previewRead()).status, 403, '换版后上一版不得继续读取报告');
  const callOrigin = (host, body) => realFetch(host, { method: 'POST', headers: {
    'x-forwarded-proto': 'https', authorization: 'Bearer ' + env.SHIPCHECK_ORIGIN_KEY, 'content-type': 'application/json',
  }, body: JSON.stringify(body) });
  const digest = createHash('sha256').update(a).digest('hex');
  const current = await (await callOrigin(hosts[0], { action: 'read', digest })).json();
  const id = 'staging-a-current';
  const previouslySaved = JSON.parse(current.snapshot).reports[id].investigation;
  const writes = await Promise.all(hosts.map((host, i) => callOrigin(host, { action: 'save', digest, id, revision: current.revision,
    investigation: { ...previouslySaved, startedAt: '2026-01-03T00:00:0' + i + '.000Z' },
  })));
  assert.deepEqual(writes.map(r => r.status).sort(), [200, 409]);
  const winner = writes.findIndex(r => r.ok);
  const latest = await (await callOrigin(hosts[1 - winner], { action: 'read', digest })).json();
  assert.equal(latest.revision, current.revision + 1);
  assert.equal(JSON.parse(latest.snapshot).reports[id].investigation.startedAt, '2026-01-03T00:00:0' + winner + '.000Z');
  time += 60_000;
  const charge = async (token, n, cost) => (await callOrigin(hosts[n % hosts.length], { action: 'admit', cost,
    digest: createHash('sha256').update(token).digest('hex') })).json();
  const first = await Promise.all([0, 1, 2].map(n => charge(a, n, 17)));
  assert.equal(first.filter(d => d.allowed).length, 2);
  const second = await Promise.all([0, 1].map(n => charge(b, n, 17)));
  assert.equal(second.filter(d => d.allowed).length, 1, '第二账号仍有额度，但全站限额必须生效');
  time += 60_000;
  const fresh = other.issue().sessions;
  assert.equal((await list(a)).status, 401);
  assert.equal((await list(b)).status, 401);
  assert.equal((await list(fresh[0])).status, 200);
  time += 15 * 60_000;
  assert.equal((await list(fresh[0])).status, 401);
});
