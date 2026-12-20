import { bindAssurance, evidenceLabel, fmtTime, renderAssurance } from './report.js';
import { STAGING_BUILD_ID } from './staging-build.js';

const el = name => document.getElementById('section-' + name);
const tokenField = el('session'), picker = el('picker'), detail = el('detail'), status = el('status');
const assurance = el('assurance'), checks = el('checks'), question = el('question'), answer = el('answer');
const exportButton = el('export'), askButton = el('ask').querySelector('button');
const validId = id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(id);
const reportPath = id => '/api/report/' + encodeURIComponent(id);
let session, selection;

function isUserSession(credential) {
  if (/^sct_[ab]_[A-Za-z0-9_-]{43}$/.test(credential)) return true;
  const parts = credential.length <= 8192 && /^[A-Za-z0-9_-]+[.]([A-Za-z0-9_-]+)[.][A-Za-z0-9_-]+$/.exec(credential);
  if (!parts) return false;
  try {
    const claims = JSON.parse(atob(parts[1].replaceAll('-', '+').replaceAll('_', '/')));
    return claims?.role === 'authenticated' && claims.aud === 'authenticated' && claims.is_anonymous !== true;
  } catch { return false; }
}

function clearReport() {
  selection = null;
  detail.hidden = true;
  for (const node of [el('host'), el('summary'), assurance, checks, answer]) node.replaceChildren();
  question.value = '';
  askButton.disabled = exportButton.disabled = false;
}

function closeSession(message = '') {
  if (session) { session.credential = ''; session.controller.abort(); }
  session = null;
  tokenField.value = '';
  picker.replaceChildren();
  clearReport();
  el('reports').hidden = true;
  el('connect').hidden = false;
  status.textContent = message;
}

async function send(current, path, { body, anonymous = false } = {}) {
  const url = new URL(path, location.origin);
  const allowed = body ? url.pathname === '/api/agent' : ['/api/domains', '/api/history'].includes(url.pathname) ||
    /^[/]api[/]report[/][A-Za-z0-9_-]{1,80}(?:[/](?:compare|export))?$/.test(url.pathname);
  if (current !== session || url.protocol !== 'https:' || url.origin !== location.origin ||
      !(anonymous ? url.pathname === '/healthz' : allowed)) throw new Error('STAGING_REQUEST_BLOCKED');
  const headers = {};
  if (!anonymous) headers.authorization = 'Bearer ' + current.credential;
  if (body) headers['content-type'] = 'application/json';
  const result = await fetch(url, {
    method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined, headers,
    // Makers validates its own preview access before our separate Bearer check.
    mode: 'same-origin', credentials: 'same-origin', redirect: 'error', referrerPolicy: 'no-referrer', cache: 'no-store',
    signal: AbortSignal.any([current.controller.signal, AbortSignal.timeout(10000)]),
  });
  if (!anonymous && result.headers.get('x-section-build-id') !== STAGING_BUILD_ID) {
    if (current === session) closeSession('预发网页与接口版本不一致，请刷新后重试。');
    throw new Error('STAGING_BUILD_MISMATCH');
  }
  if (result.status === 401 && current === session && !anonymous) closeSession('测试会话已失效或未获授权。');
  if (!result.ok) throw new Error('STAGING_REQUEST_FAILED');
  return result;
}

async function openSelectedReport() {
  const current = session, id = picker.value;
  clearReport();
  if (!current || !validId(id)) return;
  const view = selection = { current, id };
  status.textContent = '正在读取报告…';
  try {
    const res = await send(current, reportPath(id));
    const { report } = await res.json();
    if (selection !== view) return;
    if (report?.id !== id) throw new Error('REPORT_MISMATCH');
    el('host').textContent = report.hostname || '报告';
    el('summary').textContent = (report.score ?? '—') + ' 分 · ' + fmtTime(report.createdAt);
    for (const check of report.checks || []) {
      const row = document.createElement('li');
      row.dataset.check = check.id;
      row.tabIndex = -1;
      row.textContent = [check.title, evidenceLabel(check), check.detail || check.value].filter(Boolean).join(' · ');
      checks.append(row);
    }
    assurance.innerHTML = renderAssurance(report);
    bindAssurance(report, { root: assurance, request: path => send(current, path), onCheck: checkId => {
      const row = [...checks.children].find(item => item.dataset.check === checkId);
      if (row) { checks.parentElement.open = true; row.focus(); }
    } });
    detail.hidden = false;
    status.textContent = '已读取当前报告。';
  } catch {
    if (selection === view) { clearReport(); status.textContent = '报告暂不可读，请重新选择。'; }
  }
}

el('connect').addEventListener('submit', async event => {
  event.preventDefault();
  const credential = tokenField.value.trim();
  closeSession();
  if (!isUserSession(credential)) {
    status.textContent = '请输入临时测试会话，不要输入密码或 API Key。';
    return;
  }
  const current = session = { credential, controller: new AbortController() };
  status.textContent = '正在核对预发环境…';
  try {
    const health = await send(current, '/healthz', { anonymous: true });
    const marker = await health.json();
    if (session !== current) return;
    if (marker?.ok !== true || marker.mode !== 'section-private-staging' ||
        marker.storage !== (credential.startsWith('sct_') ? 'origin' : 'supabase') ||
        health.headers.get('x-section-build-id') !== STAGING_BUILD_ID ||
        !health.headers.get('cache-control')?.split(',').some(value => value.trim() === 'no-store')) {
      closeSession('当前地址不是预发环境或版本不一致；没有发送测试会话。');
      return;
    }
    const { domains } = await (await send(current, '/api/domains')).json();
    if (session !== current) return;
    for (const { timeline } of domains) {
      for (const report of timeline) {
        if (validId(report.id)) picker.add(new Option(`${report.hostname} · ${fmtTime(report.createdAt)} · ${report.score ?? '—'} 分`, report.id));
      }
    }
    el('connect').hidden = true;
    el('reports').hidden = false;
    if (picker.length) await openSelectedReport();
    else status.textContent = '当前账号没有预发报告。';
  } catch {
    if (session === current) closeSession('未能连接预发报告服务。');
  }
});

picker.addEventListener('change', openSelectedReport);
el('logout').addEventListener('click', () => { closeSession('测试会话已清除。'); tokenField.focus(); });
addEventListener('pagehide', () => closeSession());

el('ask').addEventListener('submit', async event => {
  event.preventDefault();
  const view = selection, text = question.value.trim();
  if (!view || detail.hidden || !text || text.length > 500) return;
  askButton.disabled = true;
  answer.textContent = '正在查询正式验收…';
  try {
    const data = await (await send(view.current, '/api/agent', { body: { reportId: view.id, question: text } })).json();
    if (selection === view) answer.textContent = data.answer || '没有可用的报告结论。';
  } catch { if (selection === view) answer.textContent = '问答暂不可用。'; }
  finally { if (selection === view) askButton.disabled = false; }
});

exportButton.addEventListener('click', async () => {
  const view = selection;
  if (!view || detail.hidden) return;
  exportButton.disabled = true;
  try {
    const report = await (await send(view.current, reportPath(view.id) + '/export?format=json')).json();
    if (selection !== view) return;
    if (report?.id !== view.id) throw new Error('REPORT_MISMATCH');
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'section-' + view.id + '.json';
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    link.click();
    status.textContent = '导出已准备。';
  } catch { if (selection === view) status.textContent = '导出暂不可用。'; }
  finally { if (selection === view) exportButton.disabled = false; }
});
