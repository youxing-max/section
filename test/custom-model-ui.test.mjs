import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, normalize, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withPage } from '../lib/chrome-session.mjs';
import { loadPage } from '../lib/rehearsal.mjs';

const PUBLIC_DIR = fileURLToPath(new URL('../public/', import.meta.url));
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8' };
const PROVIDERS = [
  { id: 'deepseek', name: 'DeepSeek', model: 'deepseek-chat' },
  { id: 'openai', name: 'OpenAI', model: 'gpt-4o-mini' },
  { id: 'custom', name: '自定义（OpenAI 兼容）', model: '' },
];
const normalizeBaseUrl = value => String(value ?? '').trim().replace(/\/+$/, '').replace(/\/chat\/completions$/i, '').replace(/\/+$/, '');
function validEndpoint(value) {
  let url;
  try { url = new URL(value); } catch { return false; }
  if (url.protocol === 'https:') return Boolean(url.hostname);
  if (url.protocol === 'http:') return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  return false;
}

async function startMock() {
  const users = new Map([['alice', 'correct-password-123'], ['bob', 'bob-password-456']]);
  const tokens = new Map();
  const accounts = new Map();
  const requests = [];
  let tokenSeq = 0;
  const json = (res, status, body, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...headers });
    res.end(JSON.stringify(body));
  };
  const cookies = req => Object.fromEntries(String(req.headers.cookie || '').split(';').map(part => {
    const i = part.indexOf('=');
    return i < 0 ? null : [part.slice(0, i).trim(), decodeURIComponent(part.slice(i + 1).trim())];
  }).filter(Boolean));
  const currentUser = req => {
    const token = cookies(req).section_session;
    return token && tokens.has(token) ? tokens.get(token) : null;
  };
  const readBody = async req => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { return {}; }
  };
  const publicUser = user => user ? { id: 'u_' + user, username: user } : null;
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
      } catch { res.writeHead(404); res.end('not found'); }
      return;
    }
    let body = null;
    if (req.method === 'POST' || req.method === 'DELETE') body = await readBody(req);
    requests.push({ method: req.method, path: pathname, body });
    const user = currentUser(req);
    if (pathname === '/api/auth/session' && req.method === 'GET') {
      return json(res, 200, { authenticated: Boolean(user), user: publicUser(user), authAvailable: true });
    }
    if (pathname === '/api/auth/login' && req.method === 'POST') {
      const username = String(body?.username || '').trim();
      if (!users.has(username) || users.get(username) !== body?.password) {
        return json(res, 401, { error: '用户名或密码错误。', code: 'INVALID_CREDENTIALS' });
      }
      const token = 'tok_' + (++tokenSeq);
      tokens.set(token, username);
      return json(res, 200, { ok: true, user: publicUser(username) }, { 'set-cookie': 'section_session=' + token + '; Path=/; HttpOnly; SameSite=Strict' });
    }
    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      const token = cookies(req).section_session;
      if (token) tokens.delete(token);
      return json(res, 200, { ok: true }, { 'set-cookie': 'section_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' });
    }
    if (pathname === '/api/ai/status' && req.method === 'GET') {
      return json(res, 200, {
        enabled: false, local: false, model: null, endpoint: null, providers: PROVIDERS, modelStorage: true,
        saved: user ? (accounts.get(user)?.meta || null) : null,
        authenticated: Boolean(user), user: publicUser(user), authAvailable: true,
      });
    }
    if (pathname === '/api/ai/status' && req.method === 'POST') {
      if (!user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
      return json(res, 200, { ok: true, elapsedMs: 7 });
    }
    if (pathname === '/api/model/config' && req.method === 'POST') {
      if (!user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
      const existing = accounts.get(user);
      if (body?.active === false && Object.keys(body).length === 1) {
        if (!existing) return json(res, 200, { ok: true, saved: null, modelStorage: true });
        existing.meta = { ...existing.meta, active: false };
        return json(res, 200, { ok: true, saved: existing.meta, modelStorage: true });
      }
      const providerId = body?.provider;
      const model = typeof body?.model === 'string' ? body.model.trim() : '';
      if (!model) return json(res, 400, { error: '模型名无效。', code: 'INVALID_MODEL_CONFIG' });
      if (providerId === 'custom') {
        const rawBase = typeof body?.baseUrl === 'string' ? body.baseUrl.trim() : '';
        if (!rawBase || !validEndpoint(rawBase)) return json(res, 400, { error: '接口地址无效。', code: 'INVALID_ENDPOINT' });
        const baseUrl = normalizeBaseUrl(rawBase);
        let apiKey;
        if (body.apiKey !== undefined) {
          if (typeof body.apiKey !== 'string' || !body.apiKey.trim()) return json(res, 400, { error: 'API Key 格式无效。', code: 'INVALID_MODEL_CONFIG' });
          apiKey = body.apiKey.trim();
        } else if (existing && existing.meta.provider === 'custom' && existing.meta.baseUrl === baseUrl && existing.meta.model === model) {
          apiKey = existing.secret.apiKey;
        } else {
          return json(res, 400, { error: '请填写 API Key。', code: 'API_KEY_REQUIRED' });
        }
        const meta = { provider: 'custom', model, active: body.active !== false, updatedAt: new Date().toISOString(), baseUrl };
        accounts.set(user, { meta, secret: { apiKey } });
        return json(res, 200, { ok: true, saved: meta, modelStorage: true });
      }
      if (!PROVIDERS.some(p => p.id === providerId && p.id !== 'custom')) return json(res, 400, { error: '不支持的供应商。', code: 'UNSUPPORTED_PROVIDER' });
      let apiKey;
      if (body.apiKey !== undefined) {
        if (typeof body.apiKey !== 'string' || !body.apiKey.trim()) return json(res, 400, { error: 'API Key 格式无效。', code: 'INVALID_MODEL_CONFIG' });
        apiKey = body.apiKey.trim();
      } else if (existing && existing.meta.provider === providerId) {
        apiKey = existing.secret.apiKey;
      } else {
        return json(res, 400, { error: '请填写 API Key。', code: 'API_KEY_REQUIRED' });
      }
      const meta = { provider: providerId, model, active: body.active !== false, updatedAt: new Date().toISOString() };
      accounts.set(user, { meta, secret: { apiKey } });
      return json(res, 200, { ok: true, saved: meta, modelStorage: true });
    }
    if (pathname === '/api/model/config' && req.method === 'DELETE') {
      if (!user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
      accounts.delete(user);
      return json(res, 200, { ok: true, saved: null, modelStorage: true });
    }
    if (pathname === '/api/notifications' && req.method === 'GET') return json(res, 200, { notifications: [] });
    if (pathname === '/api/notifications/read' && req.method === 'POST') return json(res, 200, { ok: true });
    if (pathname === '/api/domains' && req.method === 'GET') return json(res, 200, { stats: { domains: 0, totalScans: 0, avgScore: 0, worst: null }, domains: [] });
    if (pathname === '/api/systemic' && req.method === 'GET') return json(res, 200, { enough: false, headline: '', patterns: [], byDimension: [] });
    return json(res, 404, { error: 'not found' });
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const base = 'http://127.0.0.1:' + server.address().port;
  return { base, requests, accounts, close: () => new Promise(resolve => { server.close(resolve); server.closeAllConnections?.(); }) };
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
    for (let i = 0; i < 120; i++) {
      if (await evaluate(expression)) return;
      await delay(50);
    }
    assert.fail('等待超时：' + message + '；' + errors.join(' / '));
  }
  async function load(base, settle = 150) { await loadPage(page, base + '/', settle); }
  return { evaluate, until, load, errors, send };
}

async function loginAs(ui, username, password) {
  await ui.until("!document.querySelector('#auth-login').disabled", '登录按钮可用');
  await ui.evaluate('{ document.querySelector("#auth-username").value=' + JSON.stringify(username) + '; document.querySelector("#auth-password").value=' + JSON.stringify(password) + '; document.querySelector("#auth-login").click(); }');
  await ui.until('document.querySelector("#auth-open").textContent === ' + JSON.stringify(username), '登录后顶栏账号');
  await ui.until('!document.querySelector("#auth-logout").hidden && !document.querySelector("#auth-logout").disabled', '登录后退出按钮可用');
}

async function logout(ui) {
  await ui.evaluate("document.querySelector('#auth-logout').click()");
  await ui.until("document.querySelector('#auth-open').textContent === '登录'", '退出后顶栏');
  await ui.until("!document.querySelector('#auth-login').disabled", '退出后登录表单可用');
}

test('自定义 OpenAI 兼容接口：保存、刷新恢复、切 URL 拦截、测试连接与清除/退出清理', async t => {
  const mock = await startMock();
  try {
    await withChrome(70000, async cdp => {
      await withPage(cdp, async page => {
        const ui = uiFor(page);
        await ui.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
        await ui.load(mock.base);

        // 登录并打开模型设置
        await ui.evaluate("document.querySelector('#auth-open').click()");
        await ui.until("document.querySelector('#model-dialog').open", '账号弹窗');
        await loginAs(ui, 'alice', 'correct-password-123');
        await ui.until("!document.querySelector('#model-own').disabled", '登录后启用人配置');
        await ui.until("document.querySelector('#model-dialog [type=submit]:not(:disabled)')", '模型状态加载完成');

        // 切换到个人配置：默认固定供应商时接口地址隐藏且禁用
        await ui.evaluate("{ const s=document.querySelector('#model-dialog [name=source]'); s.value='personal'; s.dispatchEvent(new Event('change')); }");
        await ui.until("!document.querySelector('#model-personal').hidden", '个人配置字段显示');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=provider]').value"), 'deepseek');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-wrap').hidden"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').hidden"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("getComputedStyle(document.querySelector('#model-base-wrap')).display"), 'none');

        // 选择自定义：显示 URL 字段、清空模型名并提示输入模型名，文案说明契约
        await ui.evaluate("{ const p=document.querySelector('#model-dialog [name=provider]'); p.value='custom'; p.dispatchEvent(new Event('change')); }");
        await ui.until("document.querySelector('#model-base-wrap').hidden === false", '自定义接口地址显示');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').hidden"), false);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), false);
        assert.notEqual(await ui.evaluate("getComputedStyle(document.querySelector('#model-base-wrap')).display"), 'none');
        assert.notEqual(await ui.evaluate("getComputedStyle(document.querySelector('#model-base-url')).display"), 'none');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=model]').value"), '');
        assert.match(await ui.evaluate("document.querySelector('#model-dialog [name=model]').placeholder"), /输入模型名/);
        const hint = await ui.evaluate("document.querySelector('#model-base-hint').textContent");
        assert.match(hint, /OpenAI 兼容 \/chat\/completions；可直接粘贴完整接口地址/);
        assert.match(hint, /HTTPS/);
        assert.match(hint, /回环/);
        assert.equal(await ui.evaluate("document.documentElement.scrollWidth"), 390, '手机布局不横向溢出');
        assert.ok(await ui.evaluate("(() => { const i=document.querySelector('#model-base-url'); const w=document.querySelector('#model-base-wrap'); const r=i.getBoundingClientRect(), wr=w.getBoundingClientRect(); return Math.abs(r.width - wr.width) <= 1 && r.right <= innerWidth && r.width > 100; })()"), 'URL 输入框宽度 100% 且位于视口内');
        await ui.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
        assert.equal(await ui.evaluate("document.documentElement.scrollWidth"), 1280, '桌面布局不横向溢出');
        assert.ok(await ui.evaluate("(() => { const d=document.querySelector('#model-dialog'); const i=document.querySelector('#model-base-url'); const r=i.getBoundingClientRect(), dr=d.getBoundingClientRect(); return r.width <= dr.width && r.right <= innerWidth && r.width > 300; })()"), '桌面 URL 输入框宽度 100% 且不溢出弹窗');
        await ui.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });

        // 切回固定供应商：清空 URL/Key 并隐藏禁用 URL；固定供应商保留默认模型逻辑
        await ui.evaluate("{ const b=document.querySelector('#model-base-url'); b.value='https://temp.example.test/v1'; b.dispatchEvent(new Event('input',{bubbles:true})); const k=document.querySelector('#model-key'); k.value='sk-temp'; k.dispatchEvent(new Event('input',{bubbles:true})); const p=document.querySelector('#model-dialog [name=provider]'); p.value='deepseek'; p.dispatchEvent(new Event('change')); }");
        await ui.until("document.querySelector('#model-base-wrap').hidden === true", '切回固定供应商隐藏 URL');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').hidden"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("getComputedStyle(document.querySelector('#model-base-wrap')).display"), 'none');
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=model]').value"), 'deepseek-chat');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=model]').placeholder"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [role=status]').textContent"), '');
        // 再切回自定义：URL 为空但重新显示启用，模型名为空并提示输入模型名
        await ui.evaluate("{ const p=document.querySelector('#model-dialog [name=provider]'); p.value='custom'; p.dispatchEvent(new Event('change')); }");
        await ui.until("document.querySelector('#model-base-wrap').hidden === false", '重新切回自定义显示 URL');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), false);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=model]').value"), '');
        assert.match(await ui.evaluate("document.querySelector('#model-dialog [name=model]').placeholder"), /输入模型名/);

        // 未填 URL/模型时保存被拦截
        const configPosts = () => mock.requests.filter(r => r.path === '/api/model/config' && r.method === 'POST').length;
        const postsBeforeInvalid = configPosts();
        await ui.evaluate("document.querySelector('#model-dialog form').requestSubmit()");
        assert.match(await ui.evaluate("document.querySelector('#model-dialog [role=status]').textContent"), /模型名|接口地址/);
        assert.equal(configPosts(), postsBeforeInvalid);
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog').open"), true);

        // 保存自定义配置：URL + Key + 模型名发到后端，Key 不进入存储或页面
        await ui.evaluate("{ const set=(sel,val)=>{ const el=document.querySelector(sel); el.value=val; el.dispatchEvent(new Event('input',{bubbles:true})); }; set('#model-base-url','https://llm.example.test/v1'); set('#model-dialog [name=model]','my-model'); set('#model-key','sk-custom-secret-123'); }");
        await ui.evaluate("document.querySelector('#model-dialog form').requestSubmit()");
        await ui.until("!document.querySelector('#model-dialog').open", '自定义配置保存后关闭弹窗');
        await ui.until("document.querySelector('#model-open').textContent.includes('个人')", '顶栏显示个人模型');
        const saveReq = mock.requests.filter(r => r.path === '/api/model/config' && r.method === 'POST').at(-1);
        assert.deepEqual(saveReq.body, { provider: 'custom', model: 'my-model', apiKey: 'sk-custom-secret-123', baseUrl: 'https://llm.example.test/v1', active: true });
        const saved1 = mock.accounts.get('alice')?.meta;
        assert.deepEqual({ provider: saved1.provider, model: saved1.model, baseUrl: saved1.baseUrl, active: saved1.active }, { provider: 'custom', model: 'my-model', baseUrl: 'https://llm.example.test/v1', active: true });
        assert.equal(Object.hasOwn(saved1, 'apiKey'), false);
        assert.match(await ui.evaluate("document.querySelector('#model-open').title"), /自定义接口配置已由后端加密保存/);
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("localStorage.length + sessionStorage.length"), 0);
        assert.ok(!(await ui.evaluate("document.documentElement.innerHTML")).includes('sk-custom-secret-123'), 'Key 不回显到页面');

        // 刷新页面：恢复 provider=custom、saved.baseUrl 与 saved.model，Key 输入框为空且不回显
        await ui.load(mock.base, 160);
        await ui.until("document.querySelector('#model-open').textContent.includes('个人')", '刷新后恢复个人模型');
        await ui.evaluate("document.querySelector('#model-open').click()");
        await ui.until("document.querySelector('#model-dialog').open", '刷新后打开模型弹窗');
        await ui.until("document.querySelector('#model-dialog [type=submit]:not(:disabled)')", '刷新后模型状态加载');
        await ui.until("document.querySelector('#model-base-url').value === 'https://llm.example.test/v1'", '刷新后恢复接口地址');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=source]').value"), 'personal');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=provider]').value"), 'custom');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=model]').value"), 'my-model');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-wrap').hidden"), false);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), false);
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.match(await ui.evaluate("document.querySelector('#model-scope').textContent"), /自定义接口已由后端加密保存（Key不回显）/);
        assert.ok(!(await ui.evaluate("document.querySelector('#model-dialog').innerText")).includes('sk-custom-secret-123'));
        assert.equal(await ui.evaluate("document.documentElement.scrollWidth"), 390);
        assert.ok(await ui.evaluate("(() => { const i=document.querySelector('#model-base-url'); const w=document.querySelector('#model-base-wrap'); const r=i.getBoundingClientRect(), wr=w.getBoundingClientRect(); return Math.abs(r.width - wr.width) <= 1 && r.right <= innerWidth; })()"), '刷新后手机布局不溢出');

        // 留空 Key 且接口地址仅形态不同（尾部 / 与 /chat/completions）时允许沿用，保存后恢复规范地址
        const beforeReuse = configPosts();
        await ui.evaluate("{ const b=document.querySelector('#model-base-url'); b.value='https://llm.example.test/v1/chat/completions/'; b.dispatchEvent(new Event('input',{bubbles:true})); document.querySelector('#model-dialog form').requestSubmit(); }");
        await ui.until("!document.querySelector('#model-dialog').open", '同接口规范化匹配后沿用 Key 保存成功');
        assert.equal(configPosts(), beforeReuse + 1);
        const reuseReq = mock.requests.filter(r => r.path === '/api/model/config' && r.method === 'POST').at(-1);
        assert.deepEqual(reuseReq.body, { provider: 'custom', model: 'my-model', baseUrl: 'https://llm.example.test/v1/chat/completions/', active: true });
        assert.equal(Object.hasOwn(reuseReq.body, 'apiKey'), false, '沿用已保存 Key 时请求不携带 Key');
        await ui.evaluate("document.querySelector('#model-open').click()");
        await ui.until("document.querySelector('#model-dialog').open");
        await ui.until("document.querySelector('#model-dialog [type=submit]:not(:disabled)')");
        await ui.until("document.querySelector('#model-base-url').value === 'https://llm.example.test/v1'", '保存后恢复后端规范化地址');

        // 测试连接：留空 Key 且 model/baseUrl 匹配 saved 时只发 {source,provider,model}
        const statusPosts = () => mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'POST').length;
        const beforeTestSaved = statusPosts();
        await ui.evaluate("document.querySelector('#model-test').click()");
        await ui.until("document.querySelector('#model-dialog [role=status]').textContent.includes('连接成功')", '沿用已保存 Key 测试成功');
        assert.equal(statusPosts(), beforeTestSaved + 1);
        assert.deepEqual(mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'POST').at(-1).body, { ai: { source: 'personal', provider: 'custom', model: 'my-model' } });

        // 填写 Key 测试连接：发送 apiKey 与 baseUrl
        await ui.evaluate("{ const k=document.querySelector('#model-key'); k.value='sk-custom-secret-456'; k.dispatchEvent(new Event('input',{bubbles:true})); document.querySelector('#model-test').click(); }");
        await ui.until("document.querySelector('#model-dialog [role=status]').textContent.includes('连接成功')", '填写 Key 测试成功');
        assert.deepEqual(mock.requests.filter(r => r.path === '/api/ai/status' && r.method === 'POST').at(-1).body, { ai: { source: 'personal', provider: 'custom', model: 'my-model', apiKey: 'sk-custom-secret-456', baseUrl: 'https://llm.example.test/v1' } });
        assert.match(await ui.evaluate("document.querySelector('#model-dialog [role=status]').textContent"), /连接成功/);
        assert.ok(!(await ui.evaluate("document.querySelector('#model-dialog [role=status]').textContent")).includes('sk-custom-secret-456'), '测试结果不回显 Key');
        await ui.evaluate("{ const k=document.querySelector('#model-key'); k.value=''; k.dispatchEvent(new Event('input',{bubbles:true})); }");

        // 切换自定义 baseUrl 且留空 Key：保存前端拦截，不发送保存请求
        await ui.evaluate("{ const b=document.querySelector('#model-base-url'); b.value='https://other.example.test/v1'; b.dispatchEvent(new Event('input',{bubbles:true})); }");
        const beforeBlockedSave = configPosts();
        await ui.evaluate("document.querySelector('#model-dialog form').requestSubmit()");
        await ui.until("/重新填写/.test(document.querySelector('#model-dialog [role=status]').textContent)", '切换地址留空 Key 保存拦截提示');
        assert.match(await ui.evaluate("document.querySelector('#model-dialog [role=status]').textContent"), /API Key/);
        assert.equal(configPosts(), beforeBlockedSave, '切换接口地址留空 Key 不应发送保存请求');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog').open"), true);
        assert.equal(mock.accounts.get('alice').meta.baseUrl, 'https://llm.example.test/v1', '已保存配置未被改动');

        // 切换地址且留空 Key：测试连接前端拦截，不发送测试请求
        const beforeBlockedTest = statusPosts();
        await ui.evaluate("document.querySelector('#model-test').click()");
        await ui.until("/重新填写 API Key/.test(document.querySelector('#model-dialog [role=status]').textContent)", '切换地址留空 Key 测试拦截提示');
        assert.equal(statusPosts(), beforeBlockedTest, '切换接口地址留空 Key 不应发送测试请求');

        // 后端 INVALID_ENDPOINT 映射到可读提示，且不覆盖已保存配置
        await ui.evaluate("{ const b=document.querySelector('#model-base-url'); b.value='http://public.example.test/v1'; b.dispatchEvent(new Event('input',{bubbles:true})); const k=document.querySelector('#model-key'); k.value='sk-custom-secret-789'; k.dispatchEvent(new Event('input',{bubbles:true})); document.querySelector('#model-dialog form').requestSubmit(); }");
        await ui.until("document.querySelector('#model-dialog [role=status]').textContent.includes('接口地址无效')", '后端非法地址错误回显');
        assert.match(await ui.evaluate("document.querySelector('#model-dialog [role=status]').textContent"), /HTTPS 公网地址/);
        assert.equal(mock.accounts.get('alice').meta.baseUrl, 'https://llm.example.test/v1');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog').open"), true);

        // 退出登录：清空内存 base/key/saved，账号隔离；切到 bob 后没有 alice 的配置
        await logout(ui);
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-wrap').hidden"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-open').textContent"), '模型：规则');
        assert.equal(await ui.evaluate("localStorage.length + sessionStorage.length"), 0);
        await loginAs(ui, 'bob', 'bob-password-456');
        await ui.until("document.querySelector('#model-dialog [type=submit]:not(:disabled)')", 'bob 登录后状态加载');
        assert.equal(await ui.evaluate("document.querySelector('#model-open').textContent"), '模型：规则');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.equal(mock.accounts.get('bob'), undefined);

        // 退出 bob，重新登录 alice：恢复已保存自定义配置
        await logout(ui);
        await loginAs(ui, 'alice', 'correct-password-123');
        await ui.until("document.querySelector('#model-dialog [type=submit]:not(:disabled)')", 'alice 重新登录后状态加载');
        await ui.until("document.querySelector('#model-open').textContent.includes('个人')", '重新登录后恢复个人模型');
        await ui.until("document.querySelector('#model-base-url').value === 'https://llm.example.test/v1'", '重新登录后恢复自定义地址');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=provider]').value"), 'custom');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=model]').value"), 'my-model');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-wrap').hidden"), false);

        // 清除配置（reset）：DELETE 后清空 base/key/saved，并切回规则
        await ui.evaluate("{ const b=document.querySelector('#model-base-url'); b.value='https://draft.example.test/v1'; b.dispatchEvent(new Event('input',{bubbles:true})); const k=document.querySelector('#model-key'); k.value='sk-draft-key'; k.dispatchEvent(new Event('input',{bubbles:true})); document.querySelector('#model-reset').click(); }");
        await ui.until("document.querySelector('#model-open').textContent.includes('规则')", '清除后切回规则');
        await ui.until("!document.querySelector('#model-dialog').open", '清除后关闭弹窗');
        assert.ok(mock.requests.some(r => r.path === '/api/model/config' && r.method === 'DELETE'), '清除应调用 DELETE');
        assert.equal(mock.accounts.get('alice'), undefined, '后端保存已删除');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-key').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), true);
        assert.equal(await ui.evaluate("document.querySelector('#model-base-wrap').hidden"), true);
        assert.equal(await ui.evaluate("localStorage.length + sessionStorage.length"), 0);
        await ui.evaluate("document.querySelector('#model-open').click()");
        await ui.until("document.querySelector('#model-dialog').open");
        await ui.until("document.querySelector('#model-dialog [type=submit]:not(:disabled)')");
        await ui.until("document.querySelector('#model-scope').textContent.includes('尚未保存模型配置')", '清除后共享说明更新');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=source]').value"), 'rules');
        assert.equal(await ui.evaluate("document.querySelector('#model-dialog [name=provider]').value"), 'deepseek');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').value"), '');
        assert.equal(await ui.evaluate("document.querySelector('#model-base-url').disabled"), true);

        assert.deepEqual(ui.errors, []);
      });
    });
  } finally { await mock.close(); }
});
