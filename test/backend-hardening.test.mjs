import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFile, mkdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { registrableDomain } from '../lib/audit.mjs';
import { appRoute } from '../lib/edge-app-proxy.mjs';
import { isPrivateHost, normalizeTarget } from '../lib/probe.mjs';
import { createReportStore } from '../lib/store.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';
import { syntheticDemoSnapshot } from '../scripts/demo-fixtures.mjs';
import { localFixture } from './local-fixture.mjs';

function storedReport(id, target, createdAt) {
  const url = new URL(target);
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  return { id, target, hostname, apex: registrableDomain(hostname), deepScan: false, ruleset: 'section-3.1',
    createdAt, elapsedMs: 1, score: 50, checks: [], dimensions: [], coverage: { unknown: 0, partial: 0 }, rehearsal: null };
}

test('IP literals remain complete history keys; distinct IPs and regular domains stay isolated', async () => {
  assert.equal(registrableDomain('203.0.113.42'), '203.0.113.42');
  assert.equal(registrableDomain('1.2.113.42'), '1.2.113.42');
  assert.equal(registrableDomain('203.0.113.42.'), '203.0.113.42');
  assert.equal(registrableDomain('2001:DB8::1'), '2001:db8::1');
  assert.equal(registrableDomain('[2001:db8::1]'), '2001:db8::1');
  assert.equal(registrableDomain('www.example.com'), 'example.com');
  assert.equal(registrableDomain('api.shop.example.co.uk'), 'example.co.uk');
  assert.notEqual(registrableDomain('203.0.113.42'), registrableDomain('1.2.113.42'));
  assert.notEqual(registrableDomain('203.0.113.42'), '113.42');

  let raw = null;
  const store = createReportStore({
    read: async () => raw,
    commit: change => { const next = change(raw); raw = next.snapshot ?? raw; return next.result; },
  });
  await store.saveReport(storedReport('ip-a', 'http://203.0.113.42:8080', '2026-12-19T04:00:00.000Z'));
  await store.saveReport(storedReport('ip-b', 'http://1.2.113.42:8080', '2026-12-19T04:01:00.000Z'));
  await store.saveReport(storedReport('ip-v6', 'https://[2001:db8::1]/', '2026-12-19T04:02:00.000Z'));
  assert.deepEqual((await store.listHistory('203.0.113.42')).map(h => h.id), ['ip-a']);
  assert.deepEqual((await store.listHistory('1.2.113.42')).map(h => h.id), ['ip-b']);
  assert.deepEqual((await store.listHistory('2001:db8::1')).map(h => h.id), ['ip-v6']);
  assert.deepEqual(await store.listHistory('113.42'), []);
  assert.deepEqual((await store.listDomains()).map(d => d.latest.id).sort(), ['ip-a', 'ip-b', 'ip-v6']);
});

test('private/loopback IPv4, bracketed IPv6 and IPv4-mapped IPv6 are rejected as PRIVATE_TARGET', () => {
  for (const host of ['[::1]', '::1', '[fc00::1]', '[fd12:3456::1]', '[fe80::1]', '[::ffff:127.0.0.1]',
    'localhost', '127.0.0.1', '10.1.2.3', '172.31.0.1', '192.168.1.1', '169.254.1.1', '100.64.0.1']) {
    assert.equal(isPrivateHost(host), true, host);
  }
  for (const host of ['203.0.113.42', '1.2.113.42', '8.8.8.8', '172.32.0.1', '100.63.255.255', '2001:4860:4860::8888', '[2001:4860:4860::8888]']) {
    assert.equal(isPrivateHost(host), false, host);
  }
  for (const target of ['http://127.0.0.1:8080', 'http://localhost:8080', 'http://[::1]:8080', 'http://[fd00::1]/',
    'http://[::ffff:127.0.0.1]/', 'http://10.0.0.1/', 'http://172.20.0.1/', 'http://192.168.1.1/',
    'http://[::1]:8080/admin?x=1', 'http://127.0.0.1:8080/admin']) {
    assert.throws(() => normalizeTarget(target), err => err.code === 'PRIVATE_TARGET' && /内网|回环/.test(err.message), target);
  }
});

async function startApiServer(t) {
  const cwd = await localFixture();
  await copyFile(new URL('../server.mjs', import.meta.url), join(cwd, 'server.mjs'));
  await mkdir(join(cwd, 'data'));
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd, env: { PATH: process.env.PATH || '/usr/bin:/bin', HOST: '127.0.0.1', PORT: '0' },
  });
  let diagnostics = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { diagnostics += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const closed = once(child, 'close');
      child.kill();
      await closed;
    }
    await rm(cwd, { recursive: true, force: true });
  });
  const [ready] = await Promise.race([
    once(child.stdout, 'data', { signal: AbortSignal.timeout(7000) }),
    once(child, 'close').then(([code]) => { throw new Error('server exit ' + code + ': ' + diagnostics); }),
  ]);
  const base = String(ready).trim().split(' ').at(-1);
  assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
  const password = 'Hardening-test-pass-2026!';
  const reg = await fetch(base + '/api/auth/register', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'hardening-user', password }),
  });
  assert.equal(reg.status, 201);
  const session = reg.headers.getSetCookie()[0].split(';')[0];
  const user = (await reg.json()).user;
  const ownerKey = reportOwnerKey({ issuer: 'section.accounts.v1', subject: user.id });
  await mkdir(join(cwd, 'data/private'), { recursive: true, mode: 0o700 });
  await writeFile(join(cwd, 'data/private', ownerKey + '.json'), await syntheticDemoSnapshot(), { mode: 0o600 });
  return { base, cookie: session, user };
}

const SECURITY = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'x-frame-options': 'SAMEORIGIN',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
};

function assertSecurityHeaders(res, context) {
  for (const [name, value] of Object.entries(SECURITY)) assert.equal(res.headers.get(name), value, context + ' ' + name);
  assert.match(res.headers.get('content-security-policy') || '', /default-src 'self'/, context + ' CSP');
}

test('本机 API：导出/工单 no-store、已知路由 405+Allow、健康探活仅 GET/HEAD', async t => {
  const { base, cookie } = await startApiServer(t);
  const authed = path => fetch(base + path, { headers: { cookie } });
  const unauthenticated = await fetch(base + '/api/domains');
  assert.equal(unauthenticated.status, 401);
  assert.equal((await unauthenticated.json()).code, 'AUTH_REQUIRED');
  const before = await (await authed('/api/domains')).json();
  assert.equal(before.stats.totalScans, 2);

  const attachments = [
    ['/api/report/demo-current/export?format=json', 'application/json', 'section-demo.section.invalid.json'],
    ['/api/report/demo-current/export.json', 'application/json', 'section-demo.section.invalid.json'],
    ['/api/report/demo-current/export?format=md', 'text/markdown', 'section-demo.section.invalid.md'],
    ['/api/report/demo-current/export.md', 'text/markdown', 'section-demo.section.invalid.md'],
    ['/api/report/demo-current/ticket?ids=csp', 'text/markdown', 'ticket-demo.section.invalid.md'],
  ];
  for (const [path, type, filename] of attachments) {
    const res = await authed(path);
    assert.equal(res.status, 200, path);
    assert.match(res.headers.get('content-type') || '', new RegExp('^' + type), path);
    assert.equal(res.headers.get('cache-control'), 'no-store', path);
    assert.equal(res.headers.get('content-disposition'), 'attachment; filename="' + filename + '"', path);
    assertSecurityHeaders(res, path);
    const body = await res.text();
    assert.ok(body.length > 0, path);
    if (type === 'application/json') assert.equal(JSON.parse(body).id, 'demo-current', path);
    else assert.match(body, /demo\.section\.invalid/, path);
  }

  const wrongMethods = [
    ['GET', '/api/audit', 'POST'], ['PUT', '/api/audit', 'POST'], ['POST', '/api/audit/stream', 'GET'],
    ['GET', '/api/batch', 'POST'], ['POST', '/api/batch/job_abc', 'GET'],
    ['POST', '/api/domains', 'GET'], ['POST', '/api/history', 'GET'],
    ['DELETE', '/api/ai/status', 'GET, POST'], ['PATCH', '/api/ai/chat', 'GET, POST'],
    ['GET', '/api/model/config', 'POST, DELETE'], ['PUT', '/api/model/config', 'POST, DELETE'],
    ['GET', '/api/verify', 'POST'], ['DELETE', '/api/investigate/stream', 'GET, POST'],
    ['GET', '/api/agent', 'POST'], ['POST', '/api/report/demo-current', 'GET'],
    ['PUT', '/api/report/demo-current/compare', 'GET'], ['POST', '/api/report/demo-current/export?format=json', 'GET'],
    ['DELETE', '/api/report/demo-current/ticket', 'GET'], ['POST', '/share/demo-current', 'GET'],
    ['POST', '/healthz', 'GET, HEAD'],
  ];
  for (const [method, path, allow] of wrongMethods) {
    const res = await fetch(base + path, { method });
    assert.equal(res.status, 405, method + ' ' + path);
    assert.equal(res.headers.get('allow'), allow, method + ' ' + path);
    assert.equal(res.headers.get('cache-control'), 'no-store', method + ' ' + path);
    assert.match(res.headers.get('content-type') || '', /^application\/json/, method + ' ' + path);
    assertSecurityHeaders(res, method + ' ' + path);
    assert.deepEqual(await res.json(), { error: '不支持的请求方法', code: 'METHOD_NOT_ALLOWED' }, method + ' ' + path);
  }
  const unknown = await fetch(base + '/api/not-a-route', { method: 'POST', headers: { cookie } });
  assert.equal(unknown.status, 404);
  assert.match(unknown.headers.get('content-type') || '', /^text\/html/);

  const health = await fetch(base + '/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('cache-control'), 'no-store');
  assertSecurityHeaders(health, '/healthz');
  assert.equal((await health.json()).ok, true);
  const head = await fetch(base + '/healthz', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(await head.text(), '');

  for (const [target, code] of [
    ['http://127.0.0.1:8080', 'PRIVATE_TARGET'], ['http://[::1]:8080', 'PRIVATE_TARGET'],
    ['http://10.0.0.1/', 'PRIVATE_TARGET'], ['http://203.0.113.42:8080/admin', 'INVALID_TARGET'],
    ['http://203.0.113.42:8080/?x=1', 'INVALID_TARGET'],
  ]) {
    const res = await fetch(base + '/api/audit', { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: JSON.stringify({ target }) });
    assert.equal(res.status, 400, target);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal((await res.json()).code, code, target);
  }
  const after = await (await authed('/api/domains')).json();
  assert.equal(after.stats.totalScans, before.stats.totalScans);
});

const PUBLIC_ORIGIN = 'https://section.edgeone.run';
const BUILD_ID = 'b'.repeat(64);
const EDGE_ENV = {
  SHIPCHECK_PRODUCTION_PROXY: '1',
  SHIPCHECK_ORIGIN_URL: 'https://198.51.100.10',
  SHIPCHECK_ORIGIN_KEY: 'scgw_' + 'a'.repeat(64),
  SHIPCHECK_ORIGIN_CERT_B64: 'injected-test-transport',
  SHIPCHECK_PUBLIC_ORIGIN: PUBLIC_ORIGIN,
};

function upstreamJson(payload, { status = 200, headers = {} } = {}) {
  const stream = Readable.from([Buffer.from(JSON.stringify(payload))]);
  stream.statusCode = status;
  stream.headers = { 'content-type': 'application/json; charset=utf-8', ...headers };
  return stream;
}

function edgeHarness(env = EDGE_ENV, reply = () => upstreamJson({ ok: true })) {
  const calls = [];
  const send = async (url, init) => { calls.push({ url, ...init }); return reply(url, init); };
  return { route: appRoute('api/domains', env, { buildId: BUILD_ID, send }), calls };
}

test('Edge Production 代理校验可信公开 Origin：跨源/缺失配置失败关闭，同源及无 Origin 放行', async () => {
  for (const origin of ['https://evil.example', 'http://section.edgeone.run', 'https://section.edgeone.run.evil.example',
    'https://section.edgeone.run/', 'https://section.edgeone.run:443', 'null']) {
    const { route, calls } = edgeHarness();
    const res = await route({ request: new Request(PUBLIC_ORIGIN + '/api/domains', { headers: { origin } }) });
    assert.equal(res.status, 403, origin);
    assert.equal(res.headers.get('cache-control'), 'no-store', origin);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff', origin);
    assert.deepEqual(await res.json(), { code: 'CSRF_BLOCKED', error: '跨站请求被拒绝' }, origin);
    assert.equal(calls.length, 0, origin);
  }
  {
    const { route, calls } = edgeHarness();
    const res = await route({ request: new Request(PUBLIC_ORIGIN + '/api/audit', {
      method: 'POST', headers: { origin: 'https://evil.example', 'content-type': 'application/json' }, body: '{}',
    }) });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).code, 'CSRF_BLOCKED');
    assert.equal(calls.length, 0);
  }

  for (const publicOrigin of [undefined, '', 'http://section.edgeone.run', 'https://section.edgeone.run/',
    'https://section.edgeone.run/path', 'https://evil.example']) {
    const env = { ...EDGE_ENV, SHIPCHECK_PUBLIC_ORIGIN: publicOrigin };
    const { route, calls } = edgeHarness(env);
    const blocked = await route({ request: new Request(PUBLIC_ORIGIN + '/api/domains', { headers: { origin: PUBLIC_ORIGIN } }) });
    assert.equal(blocked.status, 403, 'public origin env: ' + String(publicOrigin));
    assert.equal((await blocked.json()).code, 'CSRF_BLOCKED');
    assert.equal(calls.length, 0);
    const cli = await route({ request: new Request(PUBLIC_ORIGIN + '/api/domains', { headers: { accept: 'application/json' } }) });
    assert.equal(cli.status, 200, 'no Origin still works with env: ' + String(publicOrigin));
    assert.deepEqual(await cli.json(), { ok: true });
    assert.equal(calls.length, 1);
  }

  const { route, calls } = edgeHarness(EDGE_ENV, () => upstreamJson({ ok: true }, {
    headers: { 'set-cookie': ['section_model=test-cookie; Path=/; HttpOnly'] },
  }));
  const token = 't'.repeat(43);
  const same = await route({ request: new Request(PUBLIC_ORIGIN + '/api/domains?x=1', {
    headers: { origin: PUBLIC_ORIGIN, cookie: 'platform_session=secret; section_model=' + token },
  }) });
  assert.equal(same.status, 200);
  assert.deepEqual(await same.json(), { ok: true });
  assert.equal(same.headers.get('cache-control'), 'no-store');
  assert.equal(same.headers.get('x-section-build-id'), BUILD_ID);
  assert.match(same.headers.get('set-cookie') || '', /^section_model=test-cookie/);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://198.51.100.10/section-app/api/domains?x=1');
  assert.equal(calls[0].headers.origin, undefined);
  assert.equal(calls[0].headers.cookie, 'section_model=' + token);
  assert.equal(calls[0].headers.authorization, 'Bearer ' + EDGE_ENV.SHIPCHECK_ORIGIN_KEY);

  const noOrigin = edgeHarness();
  const script = await noOrigin.route({ request: new Request(PUBLIC_ORIGIN + '/api/domains') });
  assert.equal(script.status, 200);
  assert.equal(noOrigin.calls.length, 1);
  assert.equal(noOrigin.calls[0].headers.origin, undefined);

  const post = edgeHarness();
  const posted = await post.route({ request: new Request(PUBLIC_ORIGIN + '/api/agent', {
    method: 'POST', headers: { origin: PUBLIC_ORIGIN, 'content-type': 'application/json' }, body: JSON.stringify({ reportId: 'demo-current' }),
  }) });
  assert.equal(posted.status, 200);
  assert.equal(post.calls[0].method, 'POST');
  assert.equal(Buffer.from(post.calls[0].body).toString('utf8'), JSON.stringify({ reportId: 'demo-current' }));

  const upstream405 = edgeHarness(EDGE_ENV, () => upstreamJson({ error: '不支持的请求方法', code: 'METHOD_NOT_ALLOWED' }, {
    status: 405, headers: { allow: 'POST' },
  }));
  const method = await upstream405.route({ request: new Request(PUBLIC_ORIGIN + '/api/audit', { headers: { origin: PUBLIC_ORIGIN } }) });
  assert.equal(method.status, 405);
  assert.equal(method.headers.get('allow'), 'POST');
  const local405 = edgeHarness();
  const put = await local405.route({ request: new Request(PUBLIC_ORIGIN + '/api/domains', { method: 'PUT' }) });
  assert.equal(put.status, 405);
  assert.equal(put.headers.get('allow'), 'GET, HEAD, POST, DELETE');
  assert.equal(local405.calls.length, 0);
});
