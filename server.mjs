// server.mjs —— 零依赖 HTTP 服务：体检 API + SSE 实时进度 + 批量任务 + 导出
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { audit } from './lib/audit.mjs';
import { normalizeTarget } from './lib/probe.mjs';
import { answerQuestion } from './lib/advise.mjs';
import { compareReports, verification } from './lib/drift.mjs';
import { toMarkdown } from './lib/export.mjs';
import { generateSummary, askStream, generateFix, simulateAttack } from './lib/ai.mjs';
import { localAccess, modelStatus, requestModel, testModel, MODEL_PROVIDERS, publicModelProviders, validModelName, validModelKey, personalConfigFromSaved } from './lib/model-policy.mjs';
import { createModelStore } from './lib/model-store.mjs';
import { investigateSaved, MAX_INVESTIGATION_CALLS } from './lib/agents/orchestrator.mjs';
import { createAccountStore } from './lib/account-store.mjs';
import { reportOwnerKey } from './lib/report-scope.mjs';
import { createLocalAdmission } from './lib/request-admission.mjs';
import { normalizeCustomBaseUrl, resolvePublicEndpoint } from './lib/custom-endpoint.mjs';
import { VERSION as committeeVersion } from './lib/agents/evidence.mjs';
import { buildTicket } from './lib/ticket.mjs';
import { analyzeSystemic } from './lib/systemic.mjs';
import * as store from './lib/store.mjs';
import { renderShareCard, SHARE_TEMPLATES } from './lib/sharecard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT || 7077);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_DEPLOY = process.env.SHIPCHECK_ALLOW_PUBLIC_BIND === '1';
if (!['127.0.0.1', '::1'].includes(HOST) && !(PUBLIC_DEPLOY && ['0.0.0.0', '::'].includes(HOST))) throw new Error('未设置正式部署开关时，服务仅允许监听回环地址。');
const PREVIEW_ONLY = process.env.SHIPCHECK_PREVIEW_ONLY === '1';
const PREVIEW_KEY = process.env.SHIPCHECK_PREVIEW_KEY || '';
if (PREVIEW_ONLY && !/^scgw_[a-f0-9]{64}$/.test(PREVIEW_KEY)) throw new Error('预览入口未配置网关凭据。');
if (PREVIEW_ONLY && HOST !== '127.0.0.1') throw new Error('受控预览仅监听回环地址。');

// Real accounts own both private report partitions and encrypted model settings.
const EDGE_BACKEND_KEY = process.env.SHIPCHECK_EDGE_BACKEND_KEY || '';
const STORED_MODEL_KEY = process.env.SHIPCHECK_MODEL_STORAGE_KEY || '';
let modelConfigs = null;
try { if (/^[a-f0-9]{64}$/.test(STORED_MODEL_KEY)) modelConfigs = createModelStore({ dir: path.join(__dirname, 'data', 'model-configs'), key: STORED_MODEL_KEY }); } catch { modelConfigs = null; }
const accounts = createAccountStore({ file: path.join(__dirname, 'data', 'accounts.sqlite') });
const admission = createLocalAdmission({ perOwner: 30, total: 120 });
const SESSION_COOKIE = 'section_session';
const SESSION_TOKEN = /^[A-Za-z0-9_-]{43}$/;
const ACCOUNT_ISSUER = 'section.accounts.v1';
const SESSION_MAX_AGE = 30 * 24 * 60 * 60;

function isTrustedEdge(req) {
  if (!/^scgw_[a-f0-9]{64}$/.test(EDGE_BACKEND_KEY)) return false;
  const expected = Buffer.from('Bearer ' + EDGE_BACKEND_KEY);
  const supplied = Buffer.from(String(req.headers.authorization || ''));
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 1 || part.slice(0, i).trim() !== name) continue;
    const value = part.slice(i + 1).trim();
    if (SESSION_TOKEN.test(value)) return value;
  }
  return null;
}

function sessionCookie(token, secure, clear = false) {
  return SESSION_COOKIE + '=' + (clear ? '' : token) + '; Path=/; Max-Age=' + (clear ? 0 : SESSION_MAX_AGE) + '; HttpOnly; SameSite=Strict' + (secure ? '; Secure' : '');
}

async function currentUser(req, access) {
  if (!access.secure) return null;
  const token = readCookie(req, SESSION_COOKIE);
  if (!token) return null;
  const user = await accounts.authenticate(token);
  return user ? { ...user, sessionToken: token } : null;
}

// A stable, opaque storage token per account; the DB only sees its SHA-256 filename.
function accountModelToken(userId) {
  if (!/^[a-f0-9]{64}$/.test(STORED_MODEL_KEY)) throw httpError('MODEL_STORAGE_UNAVAILABLE', '模型配置存储暂不可用。');
  return crypto.createHmac('sha256', Buffer.from(STORED_MODEL_KEY, 'hex'))
    .update('section-account-model:v1:' + userId).digest('base64url').slice(0, 43);
}

function ownerKeyFor(user) {
  const key = reportOwnerKey({ issuer: ACCOUNT_ISSUER, subject: user.id });
  if (!key) throw httpError('INTERNAL', '账号分区不可用。');
  return key;
}

function publicUser(user) { return user ? { id: user.id, username: user.username } : null; }

const loginAttempts = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;
function loginAttemptKey(username) { return crypto.createHash('sha256').update('login:' + String(username || '').trim().toLowerCase()).digest('hex'); }
function loginBlocked(key, now = Date.now()) {
  const entry = loginAttempts.get(key);
  if (!entry) return false;
  if (now - entry.startedAt >= LOGIN_WINDOW_MS) { loginAttempts.delete(key); return false; }
  return entry.failures >= LOGIN_MAX_FAILURES;
}
function recordLoginFailure(key, now = Date.now()) {
  const entry = loginAttempts.get(key);
  if (!entry || now - entry.startedAt >= LOGIN_WINDOW_MS) loginAttempts.set(key, { startedAt: now, failures: 1 });
  else entry.failures += 1;
  if (loginAttempts.size > 1000) for (const [k, v] of loginAttempts) if (now - v.startedAt >= LOGIN_WINDOW_MS) loginAttempts.delete(k);
}

const publicSavedModel = record => record ? { provider: record.provider, model: record.model, active: record.active, updatedAt: record.updatedAt,
  ...(record.baseUrl ? { baseUrl: record.baseUrl } : {}) } : null;

// Known routes answer wrong methods with an explicit 405 + Allow instead of falling through to static HTML 404.
const METHOD_RULES = [
  [/^\/healthz$/, ['GET', 'HEAD']],
  [/^\/api\/auth\/session$/, ['GET']],
  [/^\/api\/auth\/(?:login|register|logout)$/, ['POST']],
  [/^\/api\/audit$/, ['POST']],
  [/^\/api\/audit\/stream$/, ['GET']],
  [/^\/api\/batch$/, ['POST']],
  [/^\/api\/batch\/[\w-]+$/, ['GET']],
  [/^\/api\/domains$/, ['GET']],
  [/^\/api\/history$/, ['GET']],
  [/^\/api\/notifications$/, ['GET']],
  [/^\/api\/notifications\/read$/, ['POST']],
  [/^\/api\/systemic$/, ['GET']],
  [/^\/api\/verify$/, ['POST']],
  [/^\/api\/investigate\/stream$/, ['GET', 'POST']],
  [/^\/api\/agent$/, ['POST']],
  [/^\/api\/model\/config$/, ['POST', 'DELETE']],
  [/^\/api\/ai\/status$/, ['GET', 'POST']],
  [/^\/api\/ai\/chat$/, ['GET', 'POST']],
  [/^\/api\/ai\/(?:summary|fix|attack)$/, ['POST']],
  [/^\/api\/report\/[\w-]+\/(?:export|compare|ticket)$/, ['GET']],
  [/^\/api\/report\/[\w-]+\/export\.(?:md|json)$/, ['GET']],
  [/^\/api\/report\/[\w-]+$/, ['GET']],
  [/^\/share\/[\w-]+(?:\/[a-z-]+)?$/, ['GET']],
];

function allowedMethods(pathname) {
  for (const [pattern, methods] of METHOD_RULES) if (pattern.test(pathname)) return methods;
  return null;
}

async function resolveModelForRequest(_req, access, ai, user) {
  if (ai == null || ai.source === 'rules') return null;
  if (ai.source === 'personal' && typeof ai.apiKey !== 'string') {
    if (!access.secure || !modelConfigs) throw httpError('MODEL_CONFIG_REQUIRED', '请先通过 HTTPS 保存你的模型配置。');
    if (!user) throw httpError('AUTH_REQUIRED', '请先登录账号再使用已保存的模型配置。');
    const saved = await modelConfigs.get(accountModelToken(user.id));
    const cfg = saved ? personalConfigFromSaved(saved, { allowLocal: access.local === true }) : null;
    if (!cfg || saved.active === false) throw httpError('MODEL_CONFIG_REQUIRED', '请先保存并启用你的模型配置。');
    return cfg;
  }
  return requestModel(ai, access);
}

async function admitRequest(res, owner, cost) {
  let decision;
  try { decision = await admission({ owner, cost }); }
  catch { throw httpError('BUDGET_UNAVAILABLE', '请求额度服务暂不可用，请稍后重试。'); }
  if (decision.allowed) return true;
  res.setHeader('Retry-After', String(decision.retryAfter));
  json(res, 429, { error: '请求过于频繁，请稍后再试。', code: 'RATE_LIMITED', retryAfter: decision.retryAfter });
  return false;
}
async function enforceAdmission(res, user, cost) {
  if (PREVIEW_ONLY) return true;
  return admitRequest(res, ownerKeyFor(user), cost);
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.md': 'text/markdown; charset=utf-8',
  '.ico': 'image/x-icon',
};

const json = (res, status, payload) => {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
};

const html = (res, status, body) => {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
};

const sendAttachment = (res, contentType, filename, body) => {
  res.writeHead(200, {
    'content-type': contentType,
    'cache-control': 'no-store',
    'content-disposition': 'attachment; filename="' + filename + '"',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
};

const httpError = (code, message) => {
  const err = new Error(message);
  err.code = code;
  return err;
};

async function readBody(req) {
  // 只接受 JSON：跨站 fetch 用 text/plain 可绕过预检，必须在这一层拦住（CSRF）
  const ct = String(req.headers['content-type'] || '');
  if (!ct.toLowerCase().includes('application/json')) {
    throw httpError('UNSUPPORTED_MEDIA_TYPE', '请求需使用 application/json');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024 * 64) throw httpError('PAYLOAD_TOO_LARGE', '请求体超过 64KB');
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  let parsed;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw httpError('BAD_REQUEST', '请求体不是合法 JSON');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw httpError('BAD_REQUEST', '请求体必须是 JSON 对象');
  }
  return parsed;
}

// 跨站防护：有 Origin 时必须同源；无 Origin（curl / 服务端调用）放行
function assertSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return;
  const host = req.headers.host;
  let originHost = '';
  try { originHost = new URL(origin).host; } catch { /* 非法 Origin 视为跨站 */ }
  if (!originHost || originHost !== host) {
    throw httpError('CSRF_BLOCKED', '跨站请求被拒绝');
  }
}

async function serveStatic(res, pathname) {
  const clean = pathname === '/' ? '/index.html' : pathname;
  const filePath = path.join(PUBLIC_DIR, clean);
  if (!filePath.startsWith(PUBLIC_DIR)) return html(res, 403, 'Forbidden');
  try {
    const data = await fs.readFile(filePath);
    res.writeHead(200, {
      'content-type': MIME[path.extname(filePath)] || 'application/octet-stream',
      'cache-control': 'no-cache',
    });
    res.end(data);
  } catch {
    html(res, 404, '<h1>404</h1>');
  }
}

// 并发锁：键是归一化后的 hostname，而不是用户输入的原始串。
// 这样 a.com / https://a.com / A.COM 会命中同一把锁。
const running = new Set();
const jobs = new Map();

function lockKey(target) {
  try {
    const info = normalizeTarget(target);
    return info.hostname.toLowerCase();
  } catch {
    return String(target || '').trim().toLowerCase();
  }
}

function acquire(target) {
  const key = lockKey(target);
  if (!key) return null;
  if (running.has(key)) return null;
  running.add(key);
  return key;
}

function release(key) {
  if (key) running.delete(key);
}

async function runAudit(target, { deepScan = false, rehearsal = false } = {}, onStage, db = store) {
  return db.saveReport(await audit(target, { deepScan, rehearsal, onStage }));
}

async function startJob(targets, db, ownerId) {
  const jobId = 'job_' + crypto.randomBytes(5).toString('hex');
  const job = { id: jobId, owner: ownerId, status: 'running', total: targets.length, done: 0, results: [], errors: [], startedAt: new Date().toISOString() };
  jobs.set(jobId, job);
  (async () => {
    for (const target of targets) {
      try {
        const r = await runAudit(target, { deepScan: false }, undefined, db);
        job.results.push({
          target,
          id: r.id,
          hostname: r.hostname,
          score: r.score,
          grade: r.grade,
          gradeLabel: r.gradeLabel,
          tone: r.tone,
          headline: r.diagnosis.headline,
          stack: (r.stack && r.stack.stack) || [],
        });
      } catch (err) {
        job.errors.push({ target, error: String((err && err.message) || err) });
      }
      job.done += 1;
    }
    job.status = 'done';
    job.finishedAt = new Date().toISOString();
  })();
  return job;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  const pathname = url.pathname;

  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'strict-origin-when-cross-origin');
  res.setHeader('x-frame-options', 'SAMEORIGIN');
  res.setHeader('cross-origin-opener-policy', 'same-origin');
  res.setHeader('cross-origin-resource-policy', 'same-origin');
  res.setHeader(
    'content-security-policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'",
  );

  try {
    if (PREVIEW_ONLY) {
      const supplied = Buffer.from(String(req.headers.authorization || ''));
      const expected = Buffer.from('Bearer ' + PREVIEW_KEY);
      if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
        res.setHeader('www-authenticate', 'Bearer');
        return json(res, 401, { error: '需要受控预览入口。', code: 'AUTH_REQUIRED' });
      }
      if (pathname === '/api/ai/status' && req.method === 'GET') {
        return json(res, 200, { enabled: false, local: false, model: null, endpoint: null, providers: [] });
      }
      if (pathname === '/api/notifications/read' && req.method === 'POST') {
        return json(res, 200, { ok: true });
      }
      if (pathname === '/api/investigate/stream' && req.method !== 'GET')
        return json(res, 403, { error: '此预览仅支持规则轮检。', code: 'PREVIEW_RULES_ONLY' });
      if (pathname === '/api/audit' || pathname.startsWith('/api/audit/') || pathname === '/api/batch' || pathname.startsWith('/api/batch/') ||
          pathname === '/api/verify' || pathname.startsWith('/api/ai/')) {
        return json(res, 403, { error: '合成预览已关闭站点探测、批量任务、复检及模型调用。', code: 'PREVIEW_READ_ONLY' });
      }
    }
    const allowed = allowedMethods(pathname);
    if (allowed && !allowed.includes(req.method)) {
      res.setHeader('Allow', allowed.join(', '));
      return json(res, 405, { error: '不支持的请求方法', code: 'METHOD_NOT_ALLOWED' });
    }
    const access = isTrustedEdge(req) ? { local: false, secure: true } : localAccess(req, HOST, url);
    const user = await currentUser(req, access);
    const protectedPath = !PREVIEW_ONLY && (pathname.startsWith('/api/') || pathname.startsWith('/share/'));
    const publicApi = pathname === '/healthz' || /^\/api\/auth\/(?:session|login|register|logout)$/.test(pathname)
      || (pathname === '/api/ai/status' && req.method === 'GET');
    if (protectedPath && !publicApi && !user) return json(res, 401, { error: '请先登录账号。', code: 'AUTH_REQUIRED' });
    const db = user ? store.openPrivateStore(ownerKeyFor(user)) : store;

    /* ---------- 真实账号：注册 / 登录 / 当前会话 / 退出 ---------- */
    if (pathname === '/api/auth/session' && req.method === 'GET') {
      return json(res, 200, { authenticated: Boolean(user), user: publicUser(user), authAvailable: Boolean(access.secure) });
    }
    if (pathname.startsWith('/api/auth/') && req.method === 'POST') {
      if (!access.secure) return json(res, 403, { error: '登录与注册仅支持可信 HTTPS 入口。', code: 'HTTPS_REQUIRED' });
      assertSameOrigin(req);
      if (pathname === '/api/auth/logout') {
        const token = readCookie(req, SESSION_COOKIE);
        if (token) { try { await accounts.logout(token); } catch { return json(res, 503, { error: '账号服务暂不可用。', code: 'AUTH_STORAGE_UNAVAILABLE' }); } }
        res.setHeader('Set-Cookie', sessionCookie('', true, true));
        return json(res, 200, { ok: true });
      }
      const body = await readBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      if (pathname === '/api/auth/login') {
        const attemptKey = loginAttemptKey(username);
        if (loginBlocked(attemptKey)) { res.setHeader('Retry-After', String(Math.ceil(LOGIN_WINDOW_MS / 1000))); return json(res, 429, { error: '登录尝试过多，请稍后再试。', code: 'AUTH_RATE_LIMITED' }); }
        try {
          const result = await accounts.login({ username, password });
          loginAttempts.delete(attemptKey);
          res.setHeader('Set-Cookie', sessionCookie(result.token, true));
          return json(res, 200, { ok: true, user: publicUser(result.user) });
        } catch (err) {
          if (err?.code === 'INVALID_CREDENTIALS') { recordLoginFailure(attemptKey); return json(res, 401, { error: '用户名或密码错误。', code: 'INVALID_CREDENTIALS' }); }
          if (err?.code === 'INVALID_USERNAME' || err?.code === 'WEAK_PASSWORD') return json(res, 400, { error: '用户名或密码格式无效。', code: err.code });
          if (err?.code === 'AUTH_STORAGE_UNAVAILABLE') return json(res, 503, { error: '账号服务暂不可用。', code: 'AUTH_STORAGE_UNAVAILABLE' });
          throw err;
        }
      }
      if (pathname === '/api/auth/register') {
        try {
          const result = await accounts.register({ username, password });
          res.setHeader('Set-Cookie', sessionCookie(result.token, true));
          return json(res, 201, { ok: true, user: publicUser(result.user) });
        } catch (err) {
          if (err?.code === 'USERNAME_TAKEN') return json(res, 409, { error: '用户名已存在，请直接登录或换一个。', code: err.code });
          if (err?.code === 'INVALID_USERNAME') return json(res, 400, { error: '用户名需为 3–32 位字母、数字、点、下划线或连字符，且以字母或数字开头。', code: err.code });
          if (err?.code === 'WEAK_PASSWORD') return json(res, 400, { error: '密码长度需为 10–128 位。', code: err.code });
          if (err?.code === 'REGISTRATION_CLOSED') return json(res, 403, { error: '当前实例的账号注册名额已满。', code: err.code });
          if (err?.code === 'AUTH_STORAGE_UNAVAILABLE') return json(res, 503, { error: '账号服务暂不可用。', code: 'AUTH_STORAGE_UNAVAILABLE' });
          throw err;
        }
      }
    }
    /* ---------- SSE 实时进度 ---------- */
    if (pathname === '/api/audit/stream' && req.method === 'GET') {
      const target = String(url.searchParams.get('target') || '').trim();
      if (!target) return json(res, 400, { error: '请输入域名' });
      if (!(await enforceAdmission(res, user, 1))) return;
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-store',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      });
      const send = (event, data) => {
        try {
          res.write('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n');
        } catch {
          /* client gone */
        }
      };
      const lock = acquire(target);
      if (!lock) {
        send('failure', { error: '这个域名正在体检中，请稍候', code: 'BUSY' });
        return res.end();
      }
      const startedAt = Date.now();
      try {
        const report = await runAudit(target, { deepScan: url.searchParams.get('deep') === '1' }, (stage) => send('stage', stage), db);
        send('result', { report, tookMs: Date.now() - startedAt });
      } catch (err) {
        send('failure', {
          error: String((err && err.message) || err),
          code: (err && err.code) || 'INTERNAL',
        });
      } finally {
        release(lock);
      }
      res.end();
      return;
    }

    /* ---------- 单次体检 ---------- */
    if (pathname === '/api/audit' && req.method === 'POST') {
      assertSameOrigin(req);
      const body = await readBody(req);
      const target = String(body.target || '').trim();
      if (!target) return json(res, 400, { error: '请输入域名', code: 'EMPTY_TARGET' });
      if (!(await enforceAdmission(res, user, 1))) return;
      const lock = acquire(target);
      if (!lock) return json(res, 429, { error: '这个域名正在体检中，请稍候', code: 'BUSY' });
      try {
        const startedAt = Date.now();
        const report = await runAudit(target, { deepScan: Boolean(body.deepScan), rehearsal: body.rehearsal === true }, undefined, db);
        return json(res, 200, { report, tookMs: Date.now() - startedAt });
      } finally {
        release(lock);
      }
    }

    /* ---------- AI ---------- */
    if (req.method === 'POST' && (pathname.startsWith('/api/ai/') || pathname === '/api/investigate/stream' || pathname === '/api/model/config')) assertSameOrigin(req);
    if (req.method === 'DELETE' && pathname === '/api/model/config') assertSameOrigin(req);

    if (pathname === '/api/model/config' && ['POST', 'DELETE'].includes(req.method)) {
      if (!access.secure || !modelConfigs) return json(res, 403, { error: '模型配置只能通过 HTTPS 站点保存。', code: 'HTTPS_REQUIRED' });
      const token = accountModelToken(user.id);
      if (req.method === 'DELETE') {
        try { await modelConfigs.remove(token); } catch { return json(res, 503, { error: '模型配置存储暂不可用。', code: 'MODEL_STORAGE_UNAVAILABLE' }); }
        return json(res, 200, { ok: true, saved: null, modelStorage: true });
      }
      const body = await readBody(req);
      if (Object.keys(body).some(key => !['provider', 'model', 'apiKey', 'baseUrl', 'active'].includes(key))) return json(res, 400, { error: '模型配置包含不支持的字段。', code: 'INVALID_MODEL_CONFIG' });
      if (body.active !== undefined && typeof body.active !== 'boolean') return json(res, 400, { error: 'active 必须是布尔值。', code: 'INVALID_MODEL_CONFIG' });
      let existing = null;
      try { existing = await modelConfigs.get(token); } catch { return json(res, 503, { error: '模型配置存储暂不可用。', code: 'MODEL_STORAGE_UNAVAILABLE' }); }
      if (body.active === false && Object.keys(body).length === 1) {
        if (!existing) return json(res, 200, { ok: true, saved: null, modelStorage: true });
        let saved; try { saved = await modelConfigs.save(token, { ...existing, active: false }); } catch { return json(res, 503, { error: '模型配置存储暂不可用。', code: 'MODEL_STORAGE_UNAVAILABLE' }); }
        return json(res, 200, { ok: true, saved: publicSavedModel(saved), modelStorage: true });
      }
      const provider = MODEL_PROVIDERS.find(p => p.id === body.provider);
      if (!provider) return json(res, 400, { error: '请选择支持的模型供应商。', code: 'UNSUPPORTED_PROVIDER' });
      if (!validModelName(body.model)) return json(res, 400, { error: '模型名格式无效。', code: 'INVALID_MODEL_CONFIG' });
      const isCustom = provider.custom === true;
      let baseUrl;
      if (isCustom) {
        const requested = body.baseUrl !== undefined ? body.baseUrl : (existing?.provider === 'custom' ? existing.baseUrl : undefined);
        if (typeof requested !== 'string') return json(res, 400, { error: '请填写自定义接口 URL。', code: 'INVALID_ENDPOINT' });
        try {
          baseUrl = normalizeCustomBaseUrl(requested, { allowLocal: access.local === true });
          // Reject private/loopback/metadata endpoints and unresolvable hosts before storing any credential.
          await resolvePublicEndpoint(baseUrl, { allowLocal: access.local === true });
        } catch { return json(res, 400, { error: '接口地址需为安全且可解析的公网 HTTPS Base URL（本机开发可用回环 HTTP）。', code: 'INVALID_ENDPOINT' }); }
      } else if (body.baseUrl !== undefined) {
        return json(res, 400, { error: '固定供应商不支持自定义接口地址。', code: 'INVALID_MODEL_CONFIG' });
      }
      let apiKey = body.apiKey;
      if (apiKey === undefined) {
        const sameDestination = existing && existing.provider === provider.id && (!isCustom || existing.baseUrl === baseUrl);
        if (!sameDestination || !validModelKey(existing.apiKey)) return json(res, 400, { error: isCustom ? '首次保存或更换接口地址时请重新填写 API Key。' : '首次保存或更换供应商时请填写 API Key。', code: 'API_KEY_REQUIRED' });
        apiKey = existing.apiKey;
      } else if (!validModelKey(apiKey)) {
        return json(res, 400, { error: 'API Key 格式无效。', code: 'INVALID_MODEL_CONFIG' });
      }
      let saved;
      try {
        const record = { provider: provider.id, model: body.model, apiKey, active: body.active !== false };
        if (isCustom) record.baseUrl = baseUrl;
        saved = await modelConfigs.save(token, record);
      }
      catch { return json(res, 503, { error: '模型配置存储暂不可用。', code: 'MODEL_STORAGE_UNAVAILABLE' }); }
      return json(res, 200, { ok: true, saved: publicSavedModel(saved), modelStorage: true });
    }

    if (pathname === '/api/ai/status' && req.method === 'GET') {
      const persistent = Boolean(access.secure && modelConfigs);
      let saved = null;
      if (persistent && user) { try { saved = await modelConfigs.get(accountModelToken(user.id)); } catch { return json(res, 503, { error: '模型配置存储暂不可用。', code: 'MODEL_STORAGE_UNAVAILABLE' }); } }
      const status = modelStatus(access);
      return json(res, 200, { ...status, providers: access.secure ? publicModelProviders() : status.providers, modelStorage: persistent, saved: persistent && user ? publicSavedModel(saved) : null,
        authenticated: Boolean(user), user: publicUser(user), authAvailable: Boolean(access.secure) });
    }
    if (pathname === '/api/ai/status' && req.method === 'POST') {
      const body = await readBody(req);
      const cfg = await resolveModelForRequest(req, access, body.ai, user);
      if (!(await enforceAdmission(res, user, 1))) return;
      return json(res, 200, await testModel(cfg));
    }

    if (pathname === '/api/ai/summary' && req.method === 'POST') {
      const body = await readBody(req);
      const cfg = await resolveModelForRequest(req, access, body.ai, user);
      const report = await db.getReport(String(body.reportId || ''));
      if (!report) return json(res, 404, { error: '报告不存在' });
      if (cfg && !(await enforceAdmission(res, user, 1))) return;
      const result = await generateSummary(report, cfg);
      return json(res, result.ok ? 200 : 502, result);
    }

    if (pathname === '/api/ai/fix' && req.method === 'POST') {
      const body = await readBody(req);
      const cfg = await resolveModelForRequest(req, access, body.ai, user);
      if (!cfg) return json(res, 400, { error: '请选择你的模型配置。', code: 'INVALID_MODEL' });
      const report = await db.getReport(String(body.reportId || ''));
      if (!report) return json(res, 404, { error: '报告不存在' });
      if (!(await enforceAdmission(res, user, 1))) return;
      const result = await generateFix(report, String(body.checkId || ''), cfg);
      return json(res, result.ok ? 200 : 502, result);
    }

    if (pathname === '/api/ai/attack' && req.method === 'POST') {
      const body = await readBody(req);
      const cfg = await resolveModelForRequest(req, access, body.ai, user);
      if (!cfg) return json(res, 400, { error: '请选择你的模型配置。', code: 'INVALID_MODEL' });
      const report = await db.getReport(String(body.reportId || ''));
      if (!report) return json(res, 404, { error: '报告不存在' });
      if (!(await enforceAdmission(res, user, 1))) return;
      const result = await simulateAttack(report, cfg);
      return json(res, result.ok ? 200 : 502, result);
    }

    if (pathname === '/api/ai/chat' && ['GET', 'POST'].includes(req.method)) {
      const body = req.method === 'POST' ? await readBody(req) : {};
      const cfg = await resolveModelForRequest(req, access, body.ai, user);
      const reportId = String(body.reportId ?? url.searchParams.get('reportId') ?? '');
      const question = String(body.question ?? url.searchParams.get('q') ?? '');
      const report = await db.getReport(reportId);
      // 先校验再开流：无效报告返回 404，不要让客户端拿到 200 的假流
      if (!report) return json(res, 404, { error: '报告不存在', code: 'NOT_FOUND' });
      if (!(await enforceAdmission(res, user, 1))) return;
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-store',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      });
      const send = (event, data) => {
        try { res.write('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n'); } catch { /* client gone */ }
      };
      const result = await askStream(report, question, (delta) => send('delta', { text: delta }), cfg);
      if (result.ok) send('done', { content: result.content, model: result.model });
      else send('failure', { error: result.error || 'AI_UNAVAILABLE', content: result.content || '' });
      res.end();
      return;
    }

    /* ---------- 修复工单 ---------- */
    const ticketMatch = /^\/api\/report\/([\w-]+)\/ticket$/.exec(pathname);
    if (ticketMatch && req.method === 'GET') {
      const report = await db.getReport(ticketMatch[1]);
      if (!report) return json(res, 404, { error: '报告不存在' });
      const ids = (url.searchParams.get('ids') || '').split(',').map((s) => s.trim()).filter(Boolean);
      const md = buildTicket(report, ids);
      return sendAttachment(res, 'text/markdown; charset=utf-8', 'ticket-' + report.hostname + '.md', md);
    }

    /* ---------- 多站点系统性分析 ---------- */
    if (pathname === '/api/systemic' && req.method === 'GET') {
      const domains = await db.listDomains();
      const reports = [];
      for (const d of domains) {
        if (!d.latest) continue;
        const r = await db.getReport(d.latest.id);
        if (r) reports.push(r);
      }
      return json(res, 200, analyzeSystemic(reports));
    }

    /* ---------- 验证回环：修完重扫，确认真的修好了 ---------- */
    if (pathname === '/api/verify' && req.method === 'POST') {
      assertSameOrigin(req);
      const body = await readBody(req);
      const before = await db.getReport(String(body.reportId || ''));
      if (!before) return json(res, 404, { error: '报告不存在', code: 'NOT_FOUND' });
      const known = new Set((before.checks || []).map((c) => c.id));
      const ids = (Array.isArray(body.checkIds) ? body.checkIds : [])
        .map((x) => String(x))
        .filter((x) => known.has(x));
      const unknown = (Array.isArray(body.checkIds) ? body.checkIds : []).map(String).filter((x) => !known.has(x));
      if (!ids.length || unknown.length) {
        return json(res, 400, {
          error: unknown.length ? 'checkIds 里有本报告不存在的检查项' : '请至少选择一项要验证的检查',
          code: 'BAD_REQUEST',
          unknown: unknown.slice(0, 10),
        });
      }
      const lock = acquire(before.hostname);
      if (!lock) return json(res, 429, { error: '该站点正在体检或验证中，请稍候', code: 'BUSY' });
      if (!(await enforceAdmission(res, user, 1))) { release(lock); return; }
      let fresh;
      try {
        fresh = await runAudit(before.target || before.hostname, { deepScan: before.deepScan, rehearsal: Boolean(before.rehearsal) }, undefined, db);
      } finally {
        release(lock);
      }
      return json(res, 200, verification(before, fresh, ids));
    }

    /* ---------- 多智能体调查（SSE） ---------- */
    if (pathname === '/api/investigate/stream' && ['GET', 'POST'].includes(req.method)) {
      const body = req.method === 'POST' ? await readBody(req) : {};
      const cfg = await resolveModelForRequest(req, access, body.ai, user);
      const reportId = String(body.reportId ?? url.searchParams.get('reportId') ?? '');
      const report = await db.getReport(reportId);
      if (!(await enforceAdmission(res, user, cfg ? MAX_INVESTIGATION_CALLS : 1))) return;
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-store',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      });
      if (!report) {
        res.write('event: failure\ndata: ' + JSON.stringify({ error: '报告不存在' }) + '\n\n');
        return res.end();
      }
      const send = (event, data) => {
        try { res.write('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n'); } catch { /* client gone */ }
      };
      try {
        await investigateSaved(report, body.mode ?? url.searchParams.get('mode'), db, send, cfg);
      } catch {
        send('failure', { error: '轮检未完成或结果未保存，请重试。' });
      }
      res.end();
      return;
    }

    /* ---------- 批量 ---------- */
    if (pathname === '/api/batch' && req.method === 'POST') {
      assertSameOrigin(req);
      const body = await readBody(req);
      if (!Array.isArray(body.targets)) {
        return json(res, 400, { error: 'targets 必须是域名数组', code: 'BAD_REQUEST' });
      }
      const targets = Array.from(new Set(body.targets.map((t) => String(t || '').trim()).filter(Boolean))).slice(0, 10);
      if (targets.length === 0) return json(res, 400, { error: '请至少提供一个域名', code: 'EMPTY_TARGET' });
      for (const target of targets) normalizeTarget(target);
      if (!(await enforceAdmission(res, user, targets.length))) return;
      const job = await startJob(targets, db, user.id);
      return json(res, 202, { jobId: job.id, total: job.total });
    }

    const jobMatch = /^\/api\/batch\/([\w-]+)$/.exec(pathname);
    if (jobMatch && req.method === 'GET') {
      const job = jobs.get(jobMatch[1]);
      if (!job || job.owner !== user.id) return json(res, 404, { error: '任务不存在' });
      return json(res, 200, { ...job, owner: undefined });
    }

    /* ---------- 列表与统计 ---------- */
    if (pathname === '/api/domains' && req.method === 'GET') {
      return json(res, 200, { domains: await db.listDomains(), stats: await db.stats() });
    }

    if (pathname === '/api/notifications' && req.method === 'GET') {
      return json(res, 200, { notifications: await db.listNotifications() });
    }

    if (pathname === '/api/notifications/read' && req.method === 'POST') {
      await db.markAllRead();
      return json(res, 200, { ok: true });
    }

    if (pathname === '/api/agent' && req.method === 'POST') {
      const body = await readBody(req);
      const report = await db.getReport(String(body.reportId || ''));
      if (!report) return json(res, 404, { error: '报告不存在' });
      return json(res, 200, answerQuestion(report, body.question));
    }

    if (pathname === '/api/history' && req.method === 'GET') {
      return json(res, 200, { history: await db.listHistory(url.searchParams.get('domain') || '') });
    }

    /* ---------- 导出 ---------- */
    const exportQueryMatch = /^\/api\/report\/([\w-]+)\/export$/.exec(pathname);
    if (exportQueryMatch && req.method === 'GET') {
      const report = await db.getReport(exportQueryMatch[1]);
      if (!report) return json(res, 404, { error: '报告不存在' });
      const format = url.searchParams.get('format') || 'md';
      if (format === 'json') {
        return sendAttachment(res, 'application/json; charset=utf-8', 'section-' + report.hostname + '.json', JSON.stringify(report, null, 2));
      }
      return sendAttachment(res, 'text/markdown; charset=utf-8', 'section-' + report.hostname + '.md', toMarkdown(report));
    }

    const exportMatch = /^\/api\/report\/([\w-]+)\/export\.(md|json)$/.exec(pathname);
    if (exportMatch && req.method === 'GET') {
      const report = await db.getReport(exportMatch[1]);
      if (!report) return json(res, 404, { error: '报告不存在' });
      if (exportMatch[2] === 'json') {
        const body = JSON.stringify(report, null, 2);
        return sendAttachment(res, 'application/json; charset=utf-8', 'section-' + report.hostname + '.json', body);
      }
      const md = toMarkdown(report);
      return sendAttachment(res, 'text/markdown; charset=utf-8', 'section-' + report.hostname + '.md', md);
    }

    /* ---------- 对比 ---------- */
    const compareMatch = /^\/api\/report\/([\w-]+)\/compare$/.exec(pathname);
    if (compareMatch && req.method === 'GET') {
      const current = await db.getReport(compareMatch[1]);
      const otherId = url.searchParams.get('with') || '';
      if (!current) return json(res, 404, { error: '报告不存在' });
      const other = otherId ? await db.getReport(otherId) : null;
      if (!other) return json(res, 400, { error: '缺少对比对象' });
      return json(res, 200, { comparison: compareReports(other, current) });
    }

    const reportMatch = /^\/api\/report\/([\w-]+)$/.exec(pathname);
    if (reportMatch && req.method === 'GET') {
      const report = await db.getReport(reportMatch[1]);
      if (!report) return json(res, 404, { error: '报告不存在' });
      return json(res, 200, { report });
    }

    if (pathname === '/healthz' && ['GET', 'HEAD'].includes(req.method)) {
      return json(res, 200, { ok: true, uptime: process.uptime(), committeeVersion });
    }

    /* ---------- 分享卡 ---------- */
    const shareMatch = /^\/share\/([\w-]+)(?:\/([a-z-]+))?$/.exec(pathname);
    if (shareMatch && req.method === 'GET') {
      const report = await db.getReport(shareMatch[1]);
      if (!report) return html(res, 404, '<h1>体检卡不存在</h1>');
      const template = SHARE_TEMPLATES[shareMatch[2]] ? shareMatch[2] : 'paper';
      return html(res, 200, renderShareCard(report, template));
    }

    return await serveStatic(res, pathname);
  } catch (err) {
    const code = (err && err.code) || 'INTERNAL';
    const STATUS = {
      EMPTY_TARGET: 400, INVALID_TARGET: 400, PRIVATE_TARGET: 400,
      INVALID_MODEL: 400,
      MODEL_CONFIG_REQUIRED: 409, MODEL_STORAGE_UNAVAILABLE: 503,
      AUTH_REQUIRED: 401, AUTH_RATE_LIMITED: 429, AUTH_STORAGE_UNAVAILABLE: 503,
      RATE_LIMITED: 429, BUDGET_UNAVAILABLE: 503, USERNAME_TAKEN: 409,
      INVALID_MODEL_CONFIG: 400, INVALID_ENDPOINT: 400, ENDPOINT_BLOCKED: 400, ENDPOINT_UNAVAILABLE: 400, UNSUPPORTED_PROVIDER: 400, API_KEY_REQUIRED: 400, HTTPS_REQUIRED: 403,
      BAD_REQUEST: 400, UNSUPPORTED_MEDIA_TYPE: 415, PAYLOAD_TOO_LARGE: 413,
      CSRF_BLOCKED: 403, NOT_FOUND: 404, METHOD_NOT_ALLOWED: 405,
      PROBE_FAILED: 422, TARGET_UNREACHABLE: 422,
    };
    if (res.headersSent) {
      try { res.end(); } catch { /* noop */ }
      return;
    }
    // 5xx 不回显内部信息（防止泄露表达式、路径、栈）
    if (STATUS[code] === undefined) {
      return json(res, 500, { error: '服务器内部错误', code: 'INTERNAL' });
    }
    return json(res, STATUS[code], { error: String((err && err.message) || err), code });
  }
});

await accounts.init();
await store.load();
if (process.env.SHIPCHECK_LOCAL_RECHECK === '1') {
  store.startScheduler({
    runCheck: async (domain) => {
      const lock = acquire(domain);
      if (!lock) return null;
      try { return await runAudit(domain, { deepScan: false }); }
      finally { release(lock); }
    },
  });
}

server.listen(PORT, HOST, () => {
  const addr = server.address();
  console.log('剖面 SECTION · http://' + HOST + ':' + addr.port);
});
