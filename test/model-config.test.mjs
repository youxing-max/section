import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chmod, copyFile, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { localFixture } from './local-fixture.mjs';
import { syntheticDemoSnapshot } from '../scripts/demo-fixtures.mjs';
import { createModelStore } from '../lib/model-store.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';

const keyHex = '11'.repeat(32);
const edgeKey = 'scgw_' + '22'.repeat(32);
const userKey = 'sk-section-user-secret-0123456789';
const passwordA = 'Alice-local-pass-2026!';
const passwordB = 'Bob-local-pass-2026!!';

test('真实账号隔离模型 Key、私有报告与配额：不同账号不共用配置，同账号跨会话共享', async t => {
  const cwd = await localFixture();
  await copyFile(new URL('../server.mjs', import.meta.url), join(cwd, 'server.mjs'));
  await mkdir(join(cwd, 'data/private'), { recursive: true, mode: 0o700 });
  const snapshotText = await syntheticDemoSnapshot();
  await writeFile(join(cwd, 'data/section.json'), snapshotText);
  const log = join(cwd, 'model-calls.log');
  const mock = join(cwd, 'mock-llm.mjs');
  await writeFile(mock, [
    "import { appendFileSync } from 'node:fs';",
    'const realFetch = globalThis.fetch;',
    'globalThis.fetch = async (input, init = {}) => {',
    "  const target = String(input);",
    "  if (!target.startsWith('https://api.deepseek.com/')) return realFetch(input, init);",
    "  const body = JSON.parse(init.body);",
    "  appendFileSync(process.env.MOCK_MODEL_LOG, JSON.stringify({ url: target, authorization: init.headers.authorization, model: body.model }) + String.fromCharCode(10));",
    "  return Response.json({ choices: [{ message: { content: '已使用账号保存的模型完成摘要。' }, finish_reason: 'stop' }], usage: { total_tokens: 8 }, model: 'mock-response-model' });",
    '};',
  ].join(String.fromCharCode(10)));
  const child = spawn(process.execPath, ['server.mjs'], { cwd, env: { PATH: process.env.PATH || '/usr/bin:/bin', HOST: '0.0.0.0', PORT: '0', SHIPCHECK_ALLOW_PUBLIC_BIND: '1', SHIPCHECK_MODEL_STORAGE_KEY: keyHex, SHIPCHECK_EDGE_BACKEND_KEY: edgeKey, NODE_OPTIONS: '--import=' + pathToFileURL(mock).href, MOCK_MODEL_LOG: log } });
  let diagnostics = ''; child.stderr.setEncoding('utf8').on('data', s => { diagnostics += s; });
  try {
    const [ready] = await Promise.race([once(child.stdout, 'data', { signal: AbortSignal.timeout(9000) }), once(child, 'close').then(([c]) => { throw new Error('server exit ' + c + ' ' + diagnostics); })]);
    const base = String(ready).trim().split(' ').at(-1);
    const edge = { authorization: 'Bearer ' + edgeKey };
    const call = async (path, { method = 'GET', body, auth = true, cookie, origin } = {}) => {
      const headers = { ...(auth ? edge : {}), ...(cookie ? { cookie } : {}), ...(origin ? { origin } : {}), ...(body ? { 'content-type': 'application/json' } : {}) };
      const res = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
      const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch {}
      const setCookie = res.headers.getSetCookie?.() || (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);
      return { status: res.status, json, text, setCookie, cookie: setCookie[0]?.split(';')[0] };
    };
    const direct = await call('/api/ai/status', { auth: false });
    assert.equal(direct.status, 200); assert.equal(direct.json.modelStorage, false); assert.equal(direct.json.authAvailable, false); assert.deepEqual(direct.json.providers, []); assert.equal(direct.json.authenticated, false); assert.deepEqual(direct.setCookie, []);
    const anonymous = await call('/api/ai/status'); assert.equal(anonymous.status, 200); assert.equal(anonymous.json.modelStorage, true); assert.equal(anonymous.json.authenticated, false); assert.equal(anonymous.json.saved, null); assert.deepEqual(anonymous.setCookie, []);
    assert.ok(anonymous.json.providers.some(p => p.id === 'deepseek' && p.model === 'deepseek-chat')); assert.ok(!JSON.stringify(anonymous.json).includes(userKey));
    const noLogin = await call('/api/model/config', { method: 'POST', body: { provider: 'deepseek', model: 'deepseek-chat', apiKey: userKey } });
    assert.equal(noLogin.status, 401); assert.equal(noLogin.json.code, 'AUTH_REQUIRED');
    const plainLogin = await call('/api/auth/register', { method: 'POST', auth: false, body: { username: 'alice', password: passwordA } });
    assert.equal(plainLogin.status, 403); assert.equal(plainLogin.json.code, 'HTTPS_REQUIRED');
    assert.equal((await call('/api/auth/register', { method: 'POST', body: { username: 'alice', password: 'short' } })).status, 400);
    const regA = await call('/api/auth/register', { method: 'POST', body: { username: 'alice', password: passwordA } });
    assert.equal(regA.status, 201); assert.equal(regA.json.user.username, 'alice'); assert.match(regA.cookie, /^section_session=[A-Za-z0-9_-]{43}$/);
    assert.match(regA.setCookie[0], /HttpOnly/); assert.match(regA.setCookie[0], /SameSite=Strict/); assert.match(regA.setCookie[0], /Secure/);
    const cookieA = regA.cookie; const userA = regA.json.user;
    const sessionA = await call('/api/auth/session', { cookie: cookieA }); assert.equal(sessionA.json.authenticated, true); assert.equal(sessionA.json.user.username, 'alice'); assert.equal(sessionA.json.authAvailable, true);
    const ownerKey = reportOwnerKey({ issuer: 'section.accounts.v1', subject: userA.id });
    const privateFile = join(cwd, 'data/private', ownerKey + '.json');
    await writeFile(privateFile, snapshotText, { mode: 0o600 });
    const regB = await call('/api/auth/register', { method: 'POST', body: { username: 'bob', password: passwordB } });
    assert.equal(regB.status, 201); const cookieB = regB.cookie; assert.notEqual(cookieB, cookieA);
    assert.equal((await call('/api/report/demo-current', { cookie: cookieB })).status, 404);
    assert.equal((await call('/api/domains', { cookie: cookieB })).json.domains.length, 0);
    assert.equal((await call('/api/report/demo-current', { cookie: cookieA })).status, 200);
    const first = await call('/api/ai/status', { cookie: cookieA }); assert.equal(first.status, 200); assert.equal(first.json.modelStorage, true); assert.equal(first.json.authenticated, true); assert.equal(first.json.user.username, 'alice'); assert.equal(first.json.saved, null); assert.deepEqual(first.setCookie, []);
    const saved = await call('/api/model/config', { method: 'POST', cookie: cookieA, body: { provider: 'deepseek', model: 'deepseek-chat', apiKey: userKey } });
    assert.equal(saved.status, 200); assert.deepEqual({ provider: saved.json.saved.provider, model: saved.json.saved.model, active: saved.json.saved.active }, { provider: 'deepseek', model: 'deepseek-chat', active: true });
    assert.ok(!saved.text.includes(userKey)); assert.ok(!saved.text.includes('apiKey')); assert.equal(saved.setCookie.length, 0);
    const configDir = join(cwd, 'data/model-configs'); const stored = await readdir(configDir); assert.equal(stored.length, 1); assert.match(stored[0], /^[a-f0-9]{64}[.]json$/);
    const rawStored = await readFile(join(configDir, stored[0]), 'utf8'); assert.ok(!rawStored.includes(userKey)); assert.ok(!rawStored.includes('deepseek')); assert.equal((await stat(join(configDir, stored[0]))).mode & 0o777, 0o600);
    assert.equal((await call('/api/ai/status', { cookie: cookieA })).json.saved.provider, 'deepseek');
    const statusB = await call('/api/ai/status', { cookie: cookieB }); assert.equal(statusB.status, 200); assert.equal(statusB.json.saved, null); assert.equal(statusB.json.user.username, 'bob');
    const ai = { source: 'personal', provider: 'deepseek', model: 'deepseek-chat' };
    const denied = await call('/api/ai/summary', { method: 'POST', cookie: cookieB, body: { reportId: 'demo-current', ai } });
    assert.equal(denied.status, 409); assert.equal(denied.json.code, 'MODEL_CONFIG_REQUIRED');
    await assert.rejects(readFile(log, 'utf8'), err => err.code === 'ENOENT');
    const tested = await call('/api/ai/status', { method: 'POST', cookie: cookieA, body: { ai } }); assert.equal(tested.status, 200); assert.equal(tested.json.ok, true); assert.ok(!tested.text.includes(userKey));
    const summary = await call('/api/ai/summary', { method: 'POST', cookie: cookieA, body: { reportId: 'demo-current', ai } }); assert.equal(summary.status, 200); assert.equal(summary.json.ok, true); assert.match(summary.json.content, /账号保存/); assert.equal(summary.json.model, 'deepseek-chat'); assert.ok(!summary.text.includes(userKey));
    const calls = (await readFile(log, 'utf8')).trim().split(String.fromCharCode(10)).map(x => JSON.parse(x)); assert.equal(calls.length, 2); assert.deepEqual(calls.map(c => [c.authorization, c.model]), [['Bearer ' + userKey, 'deepseek-chat'], ['Bearer ' + userKey, 'deepseek-chat']]);
    const loginA2 = await call('/api/auth/login', { method: 'POST', body: { username: 'alice', password: passwordA } }); assert.equal(loginA2.status, 200); const cookieA2 = loginA2.cookie; assert.notEqual(cookieA2, cookieA);
    assert.equal((await call('/api/ai/status', { cookie: cookieA2 })).json.saved.model, 'deepseek-chat');
    const summary2 = await call('/api/ai/summary', { method: 'POST', cookie: cookieA2, body: { reportId: 'demo-current', ai } }); assert.equal(summary2.status, 200);
    const wrongProvider = await call('/api/model/config', { method: 'POST', cookie: cookieA, body: { provider: 'openai', model: 'gpt-4o-mini' } }); assert.equal(wrongProvider.status, 400); assert.equal(wrongProvider.json.code, 'API_KEY_REQUIRED');
    const updated = await call('/api/model/config', { method: 'POST', cookie: cookieA, body: { provider: 'deepseek', model: 'deepseek-reasoner' } }); assert.equal(updated.status, 200); assert.equal(updated.json.saved.model, 'deepseek-reasoner');
    const summary3 = await call('/api/ai/summary', { method: 'POST', cookie: cookieA2, body: { reportId: 'demo-current', ai } }); assert.equal(summary3.status, 200);
    const calls2 = (await readFile(log, 'utf8')).trim().split(String.fromCharCode(10)).map(x => JSON.parse(x)); assert.equal(calls2.at(-1).model, 'deepseek-reasoner'); assert.equal(calls2.at(-1).authorization, 'Bearer ' + userKey);
    for (let i = 0; i < 26; i++) assert.equal((await call('/api/ai/summary', { method: 'POST', cookie: cookieA2, body: { reportId: 'demo-current', ai } })).status, 200);
    const limited = await call('/api/ai/summary', { method: 'POST', cookie: cookieA2, body: { reportId: 'demo-current', ai } }); assert.equal(limited.status, 429); assert.equal(limited.json.code, 'RATE_LIMITED'); assert.ok(limited.json.retryAfter > 0);
    const disabled = await call('/api/model/config', { method: 'POST', cookie: cookieA, body: { active: false } }); assert.equal(disabled.status, 200); assert.equal(disabled.json.saved.active, false);
    assert.equal((await call('/api/ai/summary', { method: 'POST', cookie: cookieA, body: { reportId: 'demo-current', ai } })).status, 409);
    assert.equal((await call('/api/model/config', { method: 'POST', cookie: cookieA, body: { provider: 'deepseek', model: 'deepseek-reasoner' } })).json.saved.active, true);
    const logoutA = await call('/api/auth/logout', { method: 'POST', cookie: cookieA }); assert.equal(logoutA.status, 200); assert.match(logoutA.setCookie[0], /Max-Age=0/);
    assert.equal((await call('/api/auth/session', { cookie: cookieA })).json.authenticated, false); assert.equal((await call('/api/ai/status', { cookie: cookieA })).json.authenticated, false); assert.equal((await call('/api/ai/summary', { method: 'POST', cookie: cookieA, body: { reportId: 'demo-current', ai } })).status, 401);
    assert.equal((await call('/api/ai/status', { cookie: cookieA2 })).json.saved.model, 'deepseek-reasoner');
    const deleted = await call('/api/model/config', { method: 'DELETE', cookie: cookieA2 }); assert.equal(deleted.status, 200); assert.equal(deleted.json.saved, null);
    assert.deepEqual(await readdir(configDir), []);
    assert.equal((await call('/api/ai/status', { cookie: cookieA2 })).json.saved, null);
    const badLogin = await call('/api/auth/login', { method: 'POST', body: { username: 'alice', password: 'wrong-password-123' } }); assert.equal(badLogin.status, 401); assert.equal(badLogin.json.code, 'INVALID_CREDENTIALS');
    for (let i = 0; i < 9; i++) assert.equal((await call('/api/auth/login', { method: 'POST', body: { username: 'alice', password: 'wrong-password-123' } })).status, 401);
    const blockedLogin = await call('/api/auth/login', { method: 'POST', body: { username: 'alice', password: passwordA } }); assert.equal(blockedLogin.status, 429); assert.equal(blockedLogin.json.code, 'AUTH_RATE_LIMITED');
  } finally { if (child.exitCode === null) { const ended = once(child, 'close'); child.kill(); await ended; } await rm(cwd, { recursive: true, force: true }); }
});

test('模型配置密文存储拒绝篡改和不同会话读取', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'section-model-store-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = createModelStore({ dir, key: keyHex });
  const tokenA = store.issueToken(), tokenB = store.issueToken(); assert.notEqual(tokenA, tokenB);
  const saved = await store.save(tokenA, { provider: 'qwen', model: 'qwen-plus', apiKey: userKey, active: true }); assert.equal(saved.active, true);
  assert.equal((await store.get(tokenA)).apiKey, userKey); assert.equal(await store.get(tokenB), null);
  const file = join(dir, (await import('node:crypto')).createHash('sha256').update(tokenA).digest('hex') + '.json');
  const ciphertext = await readFile(file, 'utf8'); assert.ok(!ciphertext.includes(userKey)); assert.ok(!ciphertext.includes('qwen'));
  const tampered = JSON.parse(ciphertext); tampered.tag = Buffer.alloc(16, 0).toString('base64url'); await chmod(file, 0o600); await writeFile(file, JSON.stringify(tampered));
  await assert.rejects(store.get(tokenA), err => err.code === 'MODEL_STORAGE_UNAVAILABLE');
  assert.equal(await store.remove(tokenB), false); assert.equal(await store.remove(tokenA), true); assert.equal(await store.get(tokenA), null);
});
