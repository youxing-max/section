import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, normalize, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withPage } from '../lib/chrome-session.mjs';
import { loadPage } from '../lib/rehearsal.mjs';
import { syntheticDemoSnapshot } from '../scripts/demo-fixtures.mjs';

const PUBLIC_DIR = fileURLToPath(new URL('../public/', import.meta.url));
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8' };
const snapshot = JSON.parse(await syntheticDemoSnapshot());
const reportFixture = snapshot.reports['demo-current'];

async function startMock(state = {}) {
  const requests = [];
  const users = state.users || new Map([['alice', 'correct-password-123']]);
  const tokens = new Map();
  const savedModels = state.savedModels || new Map();
  const config = {
    sessionMode: 'mock',
    authAvailable: true,
    loginDelayMs: 0,
    registerDelayMs: 0,
    ...state,
  };
  const providers = [{ id: 'deepseek', name: 'DeepSeek', model: 'deepseek-chat' }, { id: 'openai', name: 'OpenAI', model: 'gpt-4o-mini' }];
  let nextId = 1;
  const parseCookies = (req) => Object.fromEntries(String(req.headers.cookie || '').split(';').map(part => {
    const i = part.indexOf('=');
    return i < 0 ? null : [part.slice(0, i).trim(), decodeURIComponent(part.slice(i + 1).trim())];
  }).filter(Boolean));
  const currentUser = (req) => {
    if (config.sessionMode !== 'mock' || !config.authAvailable) return null;
    const token = parseCookies(req).section_session;
    return token && tokens.has(token) ? tokens.get(token) : null;
  };
  const json = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...headers });
    res.end(JSON.stringify(body));
  };
  const readBody = async (req) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { return {}; }
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const pathname = url.pathname;
    if (!pathname.startsWith('/api/')) {
      const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const file = normalize(rel);
      if (file.startsWith('..')) { res.writeHead(403); res.end(); return; }
      try {
        const data = await readFile(join(PUBLIC_DIR, file));
        res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' });
        res.end(data);
      } catch {
        res.writeHead(404); res.end('not found');
      }
      return;
    }
    let body = null;
    if (req.method === 'POST' || req.method === 'DELETE') body = await readBody(req);
    requests.push({ method: req.method, path: pathname + url.search, body, cookie: req.headers.cookie || '' });
    const authRequired = config.sessionMode === 'mock' && config.authAvailable;
    const user = currentUser(req);
    if (pathname === '/api/auth/session' && req.method === 'GET') {
      if (config.sessionMode === 'legacy404') return json(res, 404, { error: 'not found' });
      if (config.sessionMode === 'legacyEmpty200') return json(res, 200, {});
      if (config.sessionMode === 'restricted') return json(res, 200, { authenticated: false, user: null, authAvailable: false, code: 'HTTPS_REQUIRED' });
      return json(res, 200, { authenticated: Boolean(user), user: user ? { id: user.id, username: user.username } : null, authAvailable: config.authAvailable === true });
    }
    if (pathname === '/api/auth/login' && req.method === 'POST') {
      if (config.loginDelayMs) await delay(config.loginDelayMs);
      if (config.loginFailure) return json(res, config.loginFailure.status || 401, config.loginFailure.body);
      const username = String(body?.username || '').trim();
      if (!username || users.get(username) !== body?.password) return json(res, 401, { error: '用户名或密码错误。', code: 'INVALID_CREDENTIALS' });
      const account = { id: 'u_' + username, username };
      const token = 'tok_' + nextId++;
      tokens.set(token, account);
      return json(res, 200, { ok: true, user: account }, { 'set-cookie': 'section_session=' + token + '; Path=/; HttpOnly; SameSite=Strict' });
    }
    if (pathname === '/api/auth/register' && req.method === 'POST') {
      if (config.registerDelayMs) await delay(config.registerDelayMs);
      if (config.registerFailure) return json(res, config.registerFailure.status || 400, config.registerFailure.body);
      const username = String(body?.username || '').trim();
      const password = String(body?.password || '');
      if (users.has(username)) return json(res, 409, { error: '用户名已存在，请直接登录或换一个。', code: 'USERNAME_TAKEN' });
      if (password.length < 10) return json(res, 400, { error: '密码长度需为 10–128 位。', code: 'WEAK_PASSWORD' });
      const account = { id: 'u_' + username, username };
      users.set(username, password);
      savedModels.set(username, { provider: 'openai', model: 'gpt-4o-mini', active: true, updatedAt: '2026-12-19T09:00:00.000Z' });
      const token = 'tok_' + nextId++;
      tokens.set(token, account);
      return json(res, 201, { ok: true, user: account }, { 'set-cookie': 'section_session=' + token + '; Path=/; HttpOnly; SameSite=Strict' });
    }
    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      const token = parseCookies(req).section_session;
      if (token) tokens.delete(token);
      return json(res, 200, { ok: true }, { 'set-cookie': 'section_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' });
    }
    if (pathname === '/api/ai/status' && req.method === 'GET') {
      if (config.sessionMode === 'legacy404' || config.sessionMode === 'legacyEmpty200') {
        return json(res, 200, { enabled: false, local: false, model: null, endpoint: null, providers });
      }
      if (config.sessionMode === 'restricted') {
        return json(res, 200, { enabled: false, local: false, model: null, endpoint: null, providers: [], modelStorage: false, saved: null, authenticated: false, user: null });
      }
      return json(res, 200, {
        enabled: false, local: false, model: null, endpoint: null, providers, modelStorage: true,
        saved: user ? (savedModels.get(user.username) || null) : null,
        authenticated: Boolean(user), user: user ? { id: user.id, username: user.username } : null,
      });
    }
    if (pathname === '/api/ai/status' && req.method === 'POST') {
      if (authRequired && !user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
      return json(res, 200, { ok: true, elapsedMs: 7 });
    }
    if (pathname === '/api/model/config' && ['POST', 'DELETE'].includes(req.method)) {
      if (authRequired && !user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
      return json(res, 200, { ok: true, saved: null, modelStorage: true });
    }
    if (authRequired && !user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
    if (pathname === '/api/domains' && req.method === 'GET') {
      return json(res, 200, {
        stats: { domains: 1, totalScans: 1, avgScore: 80, worst: { domain: 'demo.section.invalid', score: 80, grade: 'B' } },
        domains: [{ domain: 'demo.section.invalid', latest: { id: 'demo-current', target: 'demo.section.invalid', hostname: 'demo.section.invalid', score: 80, grade: 'B', deepScan: false, createdAt: '2026-12-18T09:00:00.000Z' }, previous: null, delta: null, count: 1, trend: [80] }],
      });
    }
    if (pathname === '/api/systemic') return json(res, 200, { enough: false, headline: '数据不足', patterns: [], byDimension: [] });
    if (pathname === '/api/notifications') return json(res, 200, { notifications: [{ title: '复检提醒', body: '分数下降', createdAt: '2026-12-18T09:00:00.000Z', read: false }] });
    if (pathname === '/api/notifications/read') return json(res, 200, { ok: true });
    if (pathname.startsWith('/api/report/')) return json(res, 200, { report: reportFixture });
    if (pathname === '/api/audit/stream' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store' });
      res.write('event: result\ndata: ' + JSON.stringify({ report: reportFixture, tookMs: 12 }) + '\n\n');
      res.end();
      return;
    }
    if (pathname === '/api/audit' && req.method === 'POST') return json(res, 200, { report: reportFixture, tookMs: 12 });
    if (pathname === '/api/batch' && req.method === 'POST') return json(res, 200, { jobId: 'job-1' });
    return json(res, 404, { error: 'not found' });
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const base = 'http://127.0.0.1:' + server.address().port;
  return { base, requests, config, users, savedModels, close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.(); }) };
}

function uiFor(page) {
  const { send, on } = page;
  const errors = [];
  on('Runtime.exceptionThrown', (e) => errors.push(e.exceptionDetails?.exception?.description || e.exceptionDetails?.text || 'exception'));
  async function evaluate(expression) {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    assert.ok(!exceptionDetails, exceptionDetails?.exception?.description || exceptionDetails?.text);
    return result.value;
  }
  async function until(expression, message = expression) {
    for (let i = 0; i < 80; i++) {
      if (await evaluate(expression)) return;
      await delay(50);
    }
    assert.fail('等待超时：' + message + '；' + errors.join(' / '));
  }
  async function load(base, settle = 120) {
    await loadPage(page, base + '/', settle);
  }
  return { evaluate, until, load, errors, send };
}

async function mobilePage(ui) {
  await ui.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
}

async function loginViaDialog(ui, username, password) {
  await ui.evaluate(`{ document.querySelector('#auth-username').value = ${JSON.stringify(username)}; document.querySelector('#auth-password').value = ${JSON.stringify(password)}; document.querySelector('#auth-login').click(); }`);
}

test('账号模式：未登录拦截业务请求、登录后刷新模型/看板/通知、退出清理私人数据', async t => {
  const mock = await startMock({ savedModels: new Map([['alice', { provider: 'deepseek', model: 'deepseek-chat', active: true, updatedAt: '2026-12-19T08:00:00.000Z' }]]) });
  try {
    await withChrome(70000, async cdp => {
      await withPage(cdp, async page => {
        const ui = uiFor(page);
        await mobilePage(ui);
        await ui.load(mock.base);
        await ui.until(`document.querySelector('#report-root .login-prompt')`, '首页登录提示');
        assert.match(await ui.evaluate(`document.querySelector('#report-root .login-prompt').innerText`), /请先登录/);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-open').textContent`), '登录');
        assert.equal(await ui.evaluate(`document.querySelector('#view-scan').classList.contains('hidden')`), false);
        const initialBusiness = mock.requests.filter(r => ['/api/domains', '/api/audit', '/api/audit/stream', '/api/batch', '/api/notifications', '/api/systemic'].includes(r.path.split('?')[0]));
        assert.deepEqual(initialBusiness, [], '未登录启动不应请求业务接口');
        assert.equal(await ui.evaluate(`document.documentElement.scrollWidth`), 390);

        // 点击体检 / 示例 chip / 批量：提示先登录、打开账号弹窗、不发请求
        await ui.evaluate(`{ document.querySelector('#target').value = 'example.com'; document.querySelector('#scan-form').requestSubmit(); }`);
        await ui.until(`document.querySelector('#model-dialog').open`, '体检拦截后打开账号区');
        assert.match(await ui.evaluate(`document.querySelector('.toast')?.textContent || ''`), /请先登录/);
        assert.equal(mock.requests.some(r => r.path.startsWith('/api/audit')), false);
        await ui.evaluate(`document.querySelector('#model-close').click()`);
        assert.equal(await ui.evaluate(`document.querySelector('#model-dialog').open`), false);

        await ui.evaluate(`document.querySelector('.chip[data-target="example.com"]').click()`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        assert.equal(mock.requests.some(r => r.path.startsWith('/api/audit')), false);
        await ui.evaluate(`document.querySelector('#model-close').click()`);

        await ui.evaluate(`{ document.querySelector('#batch-input').value = 'example.com'; document.querySelector('#batch-form').requestSubmit(); }`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        assert.equal(mock.requests.some(r => r.path.startsWith('/api/batch')), false);
        await ui.evaluate(`document.querySelector('#model-close').click()`);

        // 切换看板 / 历史：展示登录提示且不发业务请求
        await ui.evaluate(`document.querySelector('.nav-item[data-view="dashboard"]').click()`);
        await ui.until(`document.querySelector('#view-dashboard .login-prompt')`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        assert.match(await ui.evaluate(`document.querySelector('#view-dashboard .login-prompt').innerText`), /请先登录/);
        assert.equal(mock.requests.some(r => r.path === '/api/domains'), false);
        await ui.evaluate(`document.querySelector('#model-close').click()`);

        await ui.evaluate(`document.querySelector('.nav-item[data-view="history"]').click()`);
        await ui.until(`document.querySelector('#view-history .login-prompt')`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        assert.match(await ui.evaluate(`document.querySelector('#view-history .login-prompt').innerText`), /请先登录/);
        assert.equal(mock.requests.some(r => r.path === '/api/domains'), false);
        await ui.evaluate(`document.querySelector('#model-close').click()`);

        await ui.evaluate(`document.querySelector('#bell').click()`);
        await ui.until(`document.querySelector('#drawer-body .login-prompt')`);
        assert.equal(mock.requests.some(r => r.path === '/api/notifications'), false);
        await ui.evaluate(`document.querySelector('#drawer-close').click()`);

        // 回到看板提示，通过提示按钮打开账号弹窗；密码错误映射中文、密码不回显/不存储
        await ui.evaluate(`document.querySelector('.nav-item[data-view="dashboard"]').click()`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        await ui.until(`document.querySelector('#auth-login')`);
        await ui.evaluate(`window.__authEvents = []; window.addEventListener('section-auth-changed', (e) => window.__authEvents.push(e.detail));`);
        await loginViaDialog(ui, 'alice', 'wrong-password-xx');
        await ui.until(`/用户名或密码错误/.test(document.querySelector('#auth-status').textContent)`, '错误映射');
        await ui.evaluate(`document.querySelector('#model-close').click()`);

        // 打开弹窗重新登录；请求中禁用按钮
        await ui.evaluate(`document.querySelector('#auth-open').click()`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        await ui.until(`document.querySelector('#auth-login:not(:disabled)')`);
        mock.config.loginDelayMs = 180;
        const aiStatusBefore = mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'GET').length;
        await ui.evaluate(`{ document.querySelector('#auth-username').value = 'alice'; document.querySelector('#auth-password').value = 'correct-password-123'; document.querySelector('#auth-login').click(); }`);
        await ui.evaluate(`new Promise(resolve => setTimeout(resolve, 30))`);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-login').disabled`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-register').disabled`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-username').disabled`), true);
        await ui.until(`document.querySelector('#auth-open').textContent === 'alice'`, '登录后顶栏显示用户名');
        mock.config.loginDelayMs = 0;
        const loginReq = mock.requests.filter(r => r.path === '/api/auth/login').at(-1);
        assert.deepEqual(Object.keys(loginReq.body).sort(), ['password', 'username']);
        assert.deepEqual(loginReq.body, { username: 'alice', password: 'correct-password-123' });
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').value`), '');
        assert.equal(await ui.evaluate(`document.querySelector('#auth-login').disabled`), true);
        assert.match(await ui.evaluate(`document.querySelector('#auth-summary').textContent`), /alice/);
        assert.match(await ui.evaluate(`document.querySelector('#auth-status').textContent`), /登录成功/);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').value.length`), 0);
        const events = await ui.evaluate(`window.__authEvents`);
        assert.equal(events.length, 1);
        assert.deepEqual(events[0], { user: { id: 'u_alice', username: 'alice' }, authAvailable: true });
        assert.equal(await ui.evaluate(`localStorage.length + sessionStorage.length`), 0);

        // 登录成功后刷新模型状态并恢复账号保存的个人模型
        await ui.until(`document.querySelector('#model-open').textContent.includes('个人')`, '登录后恢复个人模型');
        await ui.until(`document.querySelector('#model-dialog #model-own:not(:disabled)')`, '登录后启用个人 Key');
        const statusAfterLogin = mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'GET').length;
        assert.ok(statusAfterLogin > aiStatusBefore, '登录后应重新获取模型状态');
        // 当前看板自动刷新、通知重新拉取
        await ui.until(`!document.querySelector('#view-dashboard .login-prompt') && document.querySelectorAll('.dash-card').length === 1`, '登录后刷新看板');
        assert.ok(mock.requests.some(r => r.path === '/api/notifications'), '登录后刷新通知');
        await ui.until(`!document.querySelector('#bell-dot').classList.contains('hidden')`, '通知红点');
        await ui.evaluate(`document.querySelector('#model-close').click()`);

        // 留在首页立即体检并加载报告
        await ui.evaluate(`document.querySelector('.nav-item[data-view="scan"]').click()`);
        await ui.evaluate(`{ document.querySelector('#target').value = 'example.com'; document.querySelector('#scan-form').requestSubmit(); }`);
        await ui.until(`document.querySelector('#report-root .report')`, '登录后可体检');
        assert.ok(mock.requests.some(r => r.path.startsWith('/api/audit/stream')), '登录后发起体检');

        // 登出：清空报告/内存模型/选择，回到首页登录提示并重取状态
        const realEpoch = await ui.evaluate(`document.querySelector('#model-open').textContent`);
        assert.match(realEpoch, /个人/);
        await ui.evaluate(`document.querySelector('#auth-open').click()`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        const statusBeforeLogout = mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'GET').length;
        await ui.evaluate(`document.querySelector('#auth-logout').click()`);
        await ui.until(`document.querySelector('#auth-open').textContent === '登录'`, '登出后顶栏');
        assert.equal(await ui.evaluate(`document.querySelector('#report-root .login-prompt') !== null`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#report-root .report') === null`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#view-scan').classList.contains('hidden')`), false);
        assert.equal(await ui.evaluate(`document.querySelector('#model-open').textContent`), '模型：规则');
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').value`), '');
        await ui.until(`document.querySelector('#auth-logout').hidden`, '登出后账号区恢复登录表单');
        const statusAfterLogout = mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'GET').length;
        await ui.until(`new Promise(r => setTimeout(r, 120)).then(() => true)`);
        assert.ok(statusAfterLogout > statusBeforeLogout, '退出后应重新获取模型状态');
        const allEvents = await ui.evaluate(`window.__authEvents`);
        assert.equal(allEvents.length, 2);
        assert.deepEqual(allEvents[1], { user: null, authAvailable: true });
        assert.equal(await ui.evaluate(`document.documentElement.scrollWidth`), 390);
        // 登出后再次点击体检应被拦截
        await ui.evaluate(`document.querySelector('#model-close').click(); document.querySelector('#target').value = 'example.com'; document.querySelector('#scan-form').requestSubmit();`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        await ui.until(`new Promise(r => setTimeout(r, 80)).then(() => true)`);
        const auditCount = mock.requests.filter(r => r.path.startsWith('/api/audit')).length;
        assert.equal(auditCount, 1, '登出后不应发起新体检');
        assert.deepEqual(ui.errors, []);
      });
    });
  } finally { await mock.close(); }
});

test('账号模式：注册错误映射、成功后自动登录；退出清理长用户名 390px 顶栏不溢出', async t => {
  const mock = await startMock({ savedModels: new Map() });
  try {
    await withChrome(60000, async cdp => {
      await withPage(cdp, async page => {
        const ui = uiFor(page);
        await mobilePage(ui);
        await ui.load(mock.base);
        await ui.until(`document.querySelector('#model-dialog')`);
        await ui.evaluate(`document.querySelector('#auth-open').click()`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        await ui.until(`document.querySelector('#auth-register:not(:disabled)')`);
        // 弱密码映射
        await ui.evaluate(`{ document.querySelector('#auth-username').value = 'new_user'; document.querySelector('#auth-password').value = 'short'; document.querySelector('#auth-register').click(); }`);
        await ui.until(`/密码/.test(document.querySelector('#auth-status').textContent) && /10/.test(document.querySelector('#auth-status').textContent)`, '弱密码中文提示');
        assert.match(await ui.evaluate(`document.querySelector('#auth-status').textContent`), /密码至少10位/);
        assert.doesNotMatch(await ui.evaluate(`document.querySelector('#auth-status').textContent`), /short/);
        // 已存在用户名映射
        mock.config.registerFailure = { status: 409, body: { code: 'USERNAME_TAKEN', error: 'taken' } };
        await ui.evaluate(`{ document.querySelector('#auth-username').value = 'alice'; document.querySelector('#auth-password').value = 'correct-password-123'; document.querySelector('#auth-register').click(); }`);
        await ui.until(`/用户名已存在/.test(document.querySelector('#auth-status').textContent)`, '重名中文提示');
        mock.config.registerFailure = null;
        // 成功注册（201）自动登录
        const longName = 'very_long_username_1234567890';
        await ui.evaluate(`{ document.querySelector('#auth-username').value = ${JSON.stringify(longName)}; document.querySelector('#auth-password').value = 'another-good-password'; document.querySelector('#auth-register').click(); }`);
        await ui.until(`document.querySelector('#auth-open').textContent === ${JSON.stringify(longName)}`, '注册后登录');
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').value`), '');
        assert.match(await ui.evaluate(`document.querySelector('#auth-status').textContent`), /注册成功/);
        assert.equal(await ui.evaluate(`document.documentElement.scrollWidth`), 390);
        assert.ok(await ui.evaluate(`document.querySelector('#auth-open').getBoundingClientRect().right <= innerWidth`));
        assert.ok(await ui.evaluate(`document.querySelector('#bell').getBoundingClientRect().right <= innerWidth`));
        assert.equal(await ui.evaluate(`getComputedStyle(document.querySelector('#auth-open')).textOverflow`), 'ellipsis');
        assert.ok(await ui.evaluate(`document.querySelector('#auth-open').getBoundingClientRect().width <= 64`), '长用户名宽度受限');
        await ui.evaluate(`document.querySelector('#auth-logout').click()`);
        await ui.until(`document.querySelector('#auth-open').textContent === '登录'`);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').value`), '');
        assert.deepEqual(ui.errors, []);
      });
    });
  } finally { await mock.close(); }
});

test('无 HTTPS（authAvailable=false）与旧 mock/404 兼容：前者禁用登录并拦截，后者照旧放行', async t => {
  const restricted = await startMock({ sessionMode: 'restricted' });
  const legacy = await startMock({ sessionMode: 'legacy404' });
  const legacyEmpty = await startMock({ sessionMode: 'legacyEmpty200' });
  try {
    await withChrome(70000, async cdp => {
      // 1) 直达 HTTP 生产：authAvailable=false -> 提示需 HTTPS，禁用登录/注册且不发送密码
      await withPage(cdp, async page => {
        const ui = uiFor(page);
        await mobilePage(ui);
        await ui.load(restricted.base);
        await ui.until(`document.querySelector('#report-root .login-prompt')`);
        assert.match(await ui.evaluate(`document.querySelector('#report-root .login-prompt').innerText`), /HTTPS/);
        assert.match(await ui.evaluate(`document.querySelector('#report-root .login-prompt').innerText`), /登录或注册/);
        await ui.evaluate(`document.querySelector('#auth-open').click()`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-login').disabled`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-register').disabled`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-username').disabled`), true);
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').disabled`), true);
        assert.match(await ui.evaluate(`document.querySelector('#auth-help').textContent`), /HTTPS/);
        assert.match(await ui.evaluate(`document.querySelector('#account-section').textContent`), /HTTPS/);
        await mobilePage(ui);
        await ui.evaluate(`{ document.querySelector('#auth-username').value = 'alice'; document.querySelector('#auth-password').value = 'correct-password-123'; document.querySelector('#auth-login').click(); document.querySelector('#auth-register').click(); }`);
        await delay(80);
        assert.equal(restricted.requests.some(r => r.path.startsWith('/api/auth/login') || r.path.startsWith('/api/auth/register')), false, '无 HTTPS 不应发送密码');
        assert.equal(await ui.evaluate(`document.querySelector('#auth-password').value`), 'correct-password-123');
        // 模型个人 Key 禁用并解释
        await ui.until(`document.querySelector('#model-scope').textContent.includes('HTTPS')`, '无 HTTPS 模型说明');
        assert.equal(await ui.evaluate(`document.querySelector('#model-own').disabled`), true);
        assert.match(await ui.evaluate(`document.querySelector('#model-scope').textContent`), /HTTPS/);
        await ui.evaluate(`document.querySelector('#model-close').click()`);
        await ui.evaluate(`{ document.querySelector('#target').value = 'example.com'; document.querySelector('#scan-form').requestSubmit(); }`);
        await ui.until(`document.querySelector('#model-dialog').open`);
        assert.match(await ui.evaluate(`document.querySelector('.toast').textContent`), /HTTPS/);
        await ui.until(`new Promise(r => setTimeout(r, 80)).then(() => true)`);
        assert.equal(restricted.requests.some(r => r.path.startsWith('/api/audit')), false);
        assert.deepEqual(ui.errors, []);
      });
      // 2) 旧 404 mock：legacy 放行，不出现登录提示，模型/体检照旧
      for (const mock of [legacy, legacyEmpty]) {
        await withPage(cdp, async page => {
          const ui = uiFor(page);
          await mobilePage(ui);
          await ui.load(mock.base);
          await ui.until(`document.querySelector('#model-dialog')`);
          assert.equal(await ui.evaluate(`document.querySelectorAll('.login-prompt').length`), 0);
          await ui.evaluate(`{ document.querySelector('#target').value = 'example.com'; document.querySelector('#scan-form').requestSubmit(); }`);
          await ui.until(`document.querySelector('#report-root .report')`, 'legacy 照旧体检');
          await ui.until(`document.querySelector('#model-dialog')`);
          await ui.evaluate(`document.querySelector('#model-open').click()`);
          await ui.until(`document.querySelector('#model-own:not(:disabled)')`, 'legacy 个人 Key 可用');
          assert.equal(await ui.evaluate(`document.querySelector('#auth-login').disabled`), true);
          assert.equal(await ui.evaluate(`document.documentElement.scrollWidth`), 390);
          assert.deepEqual(ui.errors, []);
          await ui.evaluate(`document.querySelector('#model-close').click()`);
        });
      }
    });
  } finally { await restricted.close(); await legacy.close(); await legacyEmpty.close(); }
});
