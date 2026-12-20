// public/app.js —— 纯前端，无框架、无构建
import { renderMarkdown } from './md.js';
import { esc, fmtTime, evidenceLabel, renderAssurance, bindAssurance } from './report.js';
import { renderInvestigation, bindInvestigation, closeInvestigation } from './committee.js';
import { bindModelSettings, modelPost, modelSource, modelStream, setAuthPending, setAuthSession, openAccountDialog } from './model-settings.js';
import { homeInputError, failureSplit, isReleaseQuestion } from './report-facts.js';

const PREVIEW_MODE = Boolean(document.querySelector('meta[name="section-preview-mode"]'));
const TONE = { excellent: '#0B6E4F', healthy: '#2F7D5B', fair: '#B4720A', watch: '#C2580B', critical: '#B3261E' };
const TEMPLATE_LABEL = { paper: '纸张报告', dark: '控制台', brutal: '瑞士粗野' };

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const STATUS_TAGS = { pass: ['tag-pass', 'PASS'], warn: ['tag-warn', 'WARN'], fail: ['tag-fail', 'FAIL'], na: ['tag-na', 'N/A'] };
const statusTag = (s) => {
  const p = STATUS_TAGS[s] || STATUS_TAGS.na;
  return '<span class="tag ' + p[0] + '">' + p[1] + '</span>';
};

const scoreColor = (score) => {
  if (score === null || score === undefined) return 'var(--faint)';
  if (score >= 80) return 'var(--accent)';
  if (score >= 70) return 'var(--warn)';
  if (score >= 60) return '#C2580B';
  return 'var(--danger)';
};

let toastTimer = null;
const toast = (msg) => {
  let el = $('.toast');
  if (!el) { el = document.createElement('div'); el.className = 'toast'; document.body.appendChild(el); }
  el.textContent = msg;
  requestAnimationFrame(() => el.classList.add('is-show'));
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('is-show'), 2400);
};

const state = { report: null, template: 'paper', fixPlatform: 'nginx' };
let cleanupReportBar = null;
let authMode = PREVIEW_MODE ? 'legacy' : 'pending';
let authAvailable = false;
let currentUser = null;
let authEpoch = 0;
let authReady = Promise.resolve();

function normalizeUser(user) {
  if (!user || typeof user !== 'object' || typeof user.username !== 'string') return null;
  const username = user.username.trim();
  if (!username) return null;
  return { id: user.id == null ? null : user.id, username };
}

const needsAuthGate = () => authMode === 'account' || authMode === 'restricted';
const gateMessage = () => authMode === 'restricted' ? '请通过 HTTPS 入口登录或注册' : '请先登录';
const isViewActive = (name) => {
  const el = $('#view-' + name);
  return Boolean(el && !el.classList.contains('hidden'));
};

function promptLogin() {
  toast(gateMessage());
  openAccountDialog();
}

function activateView(name) {
  const target = $('#view-' + name);
  if (!target) return;
  $$('.view').forEach((v) => v.classList.toggle('hidden', v !== target));
  $$('.nav-item[data-view]').forEach((b) => b.classList.toggle('is-active', b.dataset.view === name));
  window.scrollTo({ top: 0, behavior: 'auto' });
}

function switchView(name) {
  const target = $('#view-' + name);
  if (!target) return;
  $$('.view').forEach((v) => v.classList.toggle('hidden', v !== target));
  $$('.nav-item[data-view]').forEach((b) => b.classList.toggle('is-active', b.dataset.view === name));
  if (name === 'history') loadHistory();
  if (name === 'about') renderMethod();
  if (name === 'dashboard') loadDashboard();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/* ---------------- SSE 实时体检 ---------------- */
const STAGE_LABELS = {
  transport: '建立 TLS 会话并读取证书',
  headers: '解析响应头与站点指纹',
  dns: '向 4 个公共解析器并发查询 DNS',
  discover: '抓取 robots.txt / security.txt / sitemap',
  deep: '探测敏感路径（已授权）',
};

function showProgress(target) {
  const box = $('#progress');
  const text = $('#progress-text');
  const bar = $('#progress-bar');
  const steps = $('#progress-steps');
  box.classList.remove('hidden');
  steps.innerHTML = '';
  text.textContent = '正在对 ' + target + ' 进行体检…';
  bar.style.width = '6%';
  const seen = new Set();
  let pct = 6;
  return {
    stage(event) {
      const label = STAGE_LABELS[event.stage] || event.message || event.stage;
      text.textContent = label + '…';
      pct = Math.min(94, pct + 17);
      bar.style.width = pct + '%';
      if (!seen.has(event.stage)) {
        seen.add(event.stage);
        steps.innerHTML += '<span class="step-pill">' + esc(label.split(' ')[0]) + '</span>';
      }
    },
    finish() {
      text.textContent = '体检完成';
      bar.style.width = '100%';
      $$('.step-pill').forEach((p) => p.classList.add('is-done'));
      setTimeout(() => box.classList.add('hidden'), 420);
    },
    stop() { box.classList.add('hidden'); },
  };
}

function scan(target, deepScan, onStage) {
  return new Promise((resolve, reject) => {
    const url = '/api/audit/stream?target=' + encodeURIComponent(target) + '&deep=' + (deepScan ? 1 : 0);
    const es = new EventSource(url);
    let settled = false;
    es.addEventListener('stage', (e) => {
      try { onStage(JSON.parse(e.data)); } catch { /* noop */ }
    });
    es.addEventListener('result', (e) => {
      settled = true;
      es.close();
      try { resolve(JSON.parse(e.data)); } catch (err) { reject(err); }
    });
    es.addEventListener('failure', (e) => {
      settled = true;
      es.close();
      try { const d = JSON.parse(e.data); reject(new Error(d.error || '体检失败')); } catch (err) { reject(err); }
    });
    es.onerror = () => {
      if (settled) return;
      settled = true;
      es.close();
      reject(new Error('SSE_UNAVAILABLE'));
    };
  });
}

function validateHomes(input, message, targets) {
  const error = targets.map(homeInputError).find(Boolean);
  message.textContent = error || message.dataset.defaultText;
  message.classList.toggle('is-error', Boolean(error));
  input.setAttribute('aria-invalid', String(Boolean(error)));
  if (error) input.focus();
  return !error;
}

async function runScan(target, { deepScan = false, rehearsal = false } = {}) {
  if (PREVIEW_MODE) { toast('这份预览只读取合成报告，不执行站点扫描。'); return; }
  await authReady;
  if (needsAuthGate() && !currentUser) { promptLogin(); return; }
  const btn = $('#scan-btn');
  const root = $('#report-root');
  if (btn.disabled) return;
  if (!validateHomes($('#target'), $('#target-scope'), [target])) return;
  const epoch = authEpoch;
  btn.disabled = true;
  closeInvestigation();
  root.innerHTML = '';
  document.body.classList.remove('has-report');
  const progress = showProgress(target);
  requestAnimationFrame(() => {
    const box = $('#progress');
    if (box && !box.classList.contains('hidden')) box.scrollIntoView({ behavior: 'smooth', block: 'center' });
  });
  try {
    let data;
    if (!rehearsal && typeof EventSource === 'function') {
      try { data = await scan(target, deepScan, progress.stage); }
      catch (err) { if (err.message !== 'SSE_UNAVAILABLE') throw err; }
    }
    if (!data) {
      if (rehearsal) progress.stage({ stage: 'rehearsal', message: '正在体检，完成首页记录后将离线演练第三方断供' });
      let lastErr = null;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
          const res = await fetch('/api/audit', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ target, deepScan, rehearsal }),
          });
          const payload = await res.json().catch(() => null);
          if (!res.ok) throw new Error(payload?.error || '体检失败');
          if (!payload?.report) throw new Error('体检服务返回异常，请稍后重试。');
          data = payload;
          lastErr = null;
          break;
        } catch (err) {
          lastErr = err;
          if (err instanceof TypeError && attempt === 0) {
            await new Promise((r) => setTimeout(r, 600));
            continue;
          }
          break;
        }
      }
      if (lastErr) throw lastErr instanceof TypeError ? new Error('网络连接中断，请稍后重试。') : lastErr;
    }
    if (epoch !== authEpoch || (needsAuthGate() && !currentUser)) { progress.stop(); return; }
    progress.finish();
    state.report = data.report;
    renderReport(data.report, data.tookMs);
  } catch (err) {
    progress.stop();
    if (epoch !== authEpoch) return;
    root.innerHTML = '<div class="error-box"><strong>没能完成体检</strong><br>' + esc(err.message) + '<br><span style="color:var(--muted);font-size:13px">请确认域名拼写正确、站点可公网访问，且不是内网地址。</span></div>';
  } finally {
    btn.disabled = false;
  }
}

function animateScore(target) {
  const el = $('#score-num');
  if (!Number.isFinite(target)) { if (el) el.textContent = '—'; return; }
  const circle = $('#gauge-value');
  const C = 829.38;
  const duration = 1400;
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    if (el) el.textContent = Math.round(target * eased);
    if (circle) circle.style.strokeDashoffset = String(C * (1 - (target * eased) / 100));
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function groupByDimension(report) {
  return report.dimensions.map((d) => ({
    id: d.id, name: d.name, score: d.score,
    items: report.checks.filter((c) => c.dimension === d.id),
  }));
}


const SECTION_NAV = [
  ['acceptance', '上线验收'],
  ['ai-summary', 'AI 摘要'],
  ['attack', '攻击链'],
  ['dimensions', '维度'],
  ['priorities', '优先级'],
  ['playbook', '路线图'],
  ['csp', 'CSP'],
  ['compliance', '合规'],
  ['checks', '全部检查'],
  ['investigation', '调查组'],
  ['agent', 'AI 解读'],
];

function renderReportBar(report, color) {
  return ['<div class="rbar" id="rbar">',
    '  <div class="rbar-left">',
    '    <span class="rbar-score" style="color:' + color + '">' + (report.score ?? '—') + '</span>',
    '    <span class="rbar-grade" style="background:' + color + '">' + esc(report.grade) + '</span>',
    '    <span class="rbar-host">' + esc(report.hostname) + '</span>',
    '  </div>',
    '  <div class="rbar-nav-wrap">',
    '    <nav class="rbar-nav" id="rbar-nav" aria-label="报告章节">',
    SECTION_NAV.map(([id, label]) => '<a class="rbar-link" data-target="' + id + '" href="#report-' + id + '">' + label + '</a>').join(''),
    '    </nav>',
    '    <span class="rbar-swipe-hint" aria-hidden="true">左右横滑 →</span>',
    '  </div>',
    '  <div class="rbar-actions">',
    '    <button class="rbar-btn" id="rbar-ticket" type="button">导出工单</button>',
    '    <button class="rbar-btn is-primary" id="rbar-verify" type="button">验证修复</button>',
    '  </div>',
    '</div>'].join('');
}

function bindReportBar(report) {
  if (cleanupReportBar) { cleanupReportBar(); cleanupReportBar = null; }
  const bar = $('#rbar');
  const nav = $('#rbar-nav');
  if (!bar || !nav) return;
  const links = $$('.rbar-link', bar);
  const sections = $$('#report-root [data-sec]');
  const hint = $('.rbar-swipe-hint', bar);
  const reducedMotion = () => Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
  const motion = () => reducedMotion() ? 'auto' : 'smooth';
  let activeId = null;
  let frame = 0;
  let resizeObserver = null;

  const setActive = (id) => {
    links.forEach((link) => {
      const on = link.dataset.target === id;
      link.classList.toggle('is-active', on);
      if (on) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
    activeId = id;
  };

  const revealLink = (link) => {
    if (!link) return;
    const lr = link.getBoundingClientRect();
    const nr = nav.getBoundingClientRect();
    if (lr.left >= nr.left - 1 && lr.right <= nr.right + 1) return;
    link.scrollIntoView({ behavior: motion(), block: 'nearest', inline: 'center' });
  };

  const syncHint = () => {
    if (hint) hint.hidden = nav.scrollWidth <= nav.clientWidth + 1;
  };

  const updateActive = () => {
    if (!sections.length) return;
    syncHint();
    if (!bar.getClientRects().length) return;
    const br = bar.getBoundingClientRect();
    if (br.bottom <= 0 || br.top >= window.innerHeight) return;
    const probe = br.bottom + 28;
    let id = sections[0].dataset.sec;
    for (const sec of sections) {
      if (sec.getBoundingClientRect().top <= probe) id = sec.dataset.sec;
      else break;
    }
    if (id === activeId) return;
    setActive(id);
    revealLink(links.find((link) => link.dataset.target === id));
  };

  const schedule = () => {
    if (frame) return;
    frame = requestAnimationFrame(() => { frame = 0; updateActive(); });
  };

  links.forEach((link) => {
    link.addEventListener('click', (event) => {
      event.preventDefault();
      const sec = sections.find((item) => item.dataset.sec === link.dataset.target);
      if (!sec) return;
      setActive(link.dataset.target);
      revealLink(link);
      const barH = bar.offsetHeight || 60;
      const y = Math.max(0, sec.getBoundingClientRect().top + window.scrollY - barH - ($('.topbar')?.offsetHeight || 0) - 16);
      window.scrollTo({ top: y, behavior: motion() });
      schedule();
    });
  });
  const ticket = $('#rbar-ticket');
  if (ticket) ticket.addEventListener('click', () => window.open('/api/report/' + report.id + '/ticket', '_blank'));
  const verify = $('#rbar-verify');
  if (verify) verify.addEventListener('click', () => openVerifyPanel(report));

  const updateStuck = () => bar.classList.toggle('is-stuck', window.scrollY > 300);
  window.addEventListener('scroll', schedule, { passive: true });
  window.addEventListener('scroll', updateStuck, { passive: true });
  window.addEventListener('resize', schedule);
  if (typeof ResizeObserver === 'function') {
    resizeObserver = new ResizeObserver(schedule);
    resizeObserver.observe(nav);
  }
  cleanupReportBar = () => {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    window.removeEventListener('scroll', schedule);
    window.removeEventListener('scroll', updateStuck);
    window.removeEventListener('resize', schedule);
    resizeObserver?.disconnect();
  };
  updateStuck();
  requestAnimationFrame(() => { syncHint(); updateActive(); });
}

function openVerifyPanel(report) {
  if (PREVIEW_MODE) { toast('预览已关闭再次探测。'); return; }
  const failed = report.checks.filter((c) => c.status === 'fail' || c.status === 'warn');
  const items = failed.map((c) => [
    '<label class="vf-item">',
    '  <input type="checkbox" class="vf-check" value="' + c.id + '" data-title="' + esc(c.title) + '">',
    '  <span class="vf-title">' + esc(c.title) + '</span>',
    '  <span class="vf-val">' + esc(String(c.value == null ? '缺失' : c.value).slice(0, 40)) + '</span>',
    '</label>',
  ].join('')).join('');

  const panel = document.createElement('div');
  panel.className = 'vf-modal';
  panel.id = 'vf-modal';
  panel.innerHTML = [
    '<div class="vf-backdrop" data-close="1"></div>',
    '<div class="vf-panel">',
    '  <button class="icon-btn vf-close" data-close="1">×</button>',
    '  <h3 class="vf-h">验证修复</h3>',
    '  <p class="vf-desc">勾选你已经改完的项，剖面会重新体检一次并逐项确认。仅在前后检查可比且本次通过时确认修复。</p>',
    '  <div class="vf-tools">',
    '    <button class="vf-all" id="vf-all" type="button">全选</button>',
    '    <span class="vf-count" id="vf-count">已选 0 / ' + failed.length + '</span>',
    '  </div>',
    '  <div class="vf-list">' + items + '</div>',
    '  <div class="vf-foot">',
    '    <button class="btn-primary" id="vf-run" type="button">重新体检并验证</button>',
    '  </div>',
    '  <div class="vf-result hidden" id="vf-result"></div>',
    '</div>',
  ].join('');
  document.body.appendChild(panel);
  document.body.style.overflow = 'hidden';

  const prevFocus = document.activeElement;
  const close = () => {
    panel.remove();
    document.body.style.overflow = '';
    document.removeEventListener('keydown', onKey);
    if (prevFocus && typeof prevFocus.focus === 'function') prevFocus.focus();
  };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  $$('[data-close]', panel).forEach((el) => el.addEventListener('click', close));

  const runBtn = $('#vf-run');
  const updateCount = () => {
    const n = $$('.vf-check', panel).filter((c) => c.checked).length;
    $('#vf-count').textContent = '已选 ' + n + ' / ' + failed.length;
    if (runBtn) runBtn.disabled = n === 0;
  };
  updateCount();
  setTimeout(() => { const all = $('#vf-all'); if (all) all.focus(); }, 50);
  $$('.vf-check', panel).forEach((c) => c.addEventListener('change', updateCount));
  $('#vf-all').addEventListener('click', () => {
    const boxes = $$('.vf-check', panel);
    const allOn = boxes.every((b) => b.checked);
    boxes.forEach((b) => { b.checked = !allOn; });
    updateCount();
  });

  $('#vf-run').addEventListener('click', async () => {
    const ids = $$('.vf-check', panel).filter((c) => c.checked).map((c) => c.value);
    if (ids.length === 0) { toast('先勾选至少一项'); return; }
    const btn = $('#vf-run');
    btn.disabled = true;
    btn.textContent = '正在重新体检…';
    const box = $('#vf-result');
    box.classList.remove('hidden');
    box.innerHTML = '<div class="ai-loading"><span class="ai-spinner"></span>正在重新体检 ' + esc(report.hostname) + '…</div>';
    try {
      const res = await fetch('/api/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ reportId: report.id, checkIds: ids }) });
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || '验证失败');
      const okList = d.verified.map((v) => '<div class="vf-ok"><span>✓</span>' + esc(v.title) + '</div>').join('');
      const badList = d.stillFailing.map((v) => '<div class="vf-bad"><span>✗</span>' + esc(v.title) + '<em>' + esc(v.detail || '') + '</em></div>').join('');
      const unknown = [...(d.unverified || []).map(i => i.title), ...(d.gone || [])];
      const deltaTxt = d.delta == null ? '不可比' : (d.delta >= 0 ? '+' : '') + d.delta + ' 分';
      box.innerHTML = [
        '<div class="vf-summary">',
        '  <div class="vf-sum-item"><b>' + (d.beforeScore ?? '—') + '</b><span>修复前</span></div>',
        '  <div class="vf-sum-arrow">→</div>',
        '  <div class="vf-sum-item is-after"><b>' + (d.afterScore ?? '—') + '</b><span>修复后</span></div>',
        '  <div class="vf-sum-delta ' + (d.delta == null ? '' : d.delta >= 0 ? 'up' : 'down') + '">' + deltaTxt + '</div>',
        '</div>',
        okList ? '<div class="vf-group"><h4>确实修好了 · ' + d.verified.length + ' 项</h4>' + okList + '</div>' : '',
        badList ? '<div class="vf-group"><h4>仍未通过 · ' + d.stillFailing.length + ' 项</h4>' + badList + '</div>' : '',
        unknown.length ? '<div class="vf-note">未验证或缺项：' + unknown.map(esc).join('、') + '。未计为修复。</div>' : '',
        d.alreadyPassed?.length ? '<div class="vf-note">原本已通过：' + d.alreadyPassed.map(i => esc(i.title)).join('、') + '</div>' : '',
        d.acceptance ? '<div class="vf-note">上线验收：' + esc(d.acceptance.label) + '</div>' : '',
      ].join('');
      toast('验证完成，已确认修复 ' + d.verified.length + ' 项');
    } catch (err) {
      box.innerHTML = '<div class="ai-fallback">' + esc(err.message) + '</div>';
    } finally {
      btn.disabled = false;
      btn.textContent = '重新体检并验证';
    }
  });
}

function renderGauge(report, color) {
  return [
    '<div class="gauge-wrap">',
    '  <div class="gauge">',
    '    <svg width="300" height="300" viewBox="0 0 300 300">',
    '      <circle class="track" cx="150" cy="150" r="132" stroke-width="9"></circle>',
    '      <circle class="value" id="gauge-value" cx="150" cy="150" r="132" stroke-width="9" style="stroke:' + color + ';stroke-dasharray:829.38;stroke-dashoffset:829.38"></circle>',
    '    </svg>',
    '    <div class="gauge-center">',
    '      <div class="score-num" id="score-num" style="color:' + color + '">0</div>',
    '      <div class="score-total">/ 100</div>',
    '    </div>',
    '  </div>',
    '  <div class="gauge-caption">',
    '    <span class="grade-badge" style="background:' + color + '">' + esc(report.grade) + ' · ' + esc(report.gradeLabel) + '</span>',
    '    <div class="grade-note">' + esc(report.gradeNote) + '</div>',
    '  </div>',
    '</div>',
  ].join('');
}

function renderSummary(report, tookMs) {
  const s = report.stats;
  const split = failureSplit(report.checks, s.fail);
  const stackList = (report.stack && report.stack.stack) || [];
  const stackBadges = stackList.length
    ? stackList.map((x) => '<span class="stack-badge"><span class="dot"></span>' + esc(x) + '</span>').join('')
    : '<span class="stack-badge">未识别技术栈</span>';
  return [
    '<div class="report-summary">',
    '  <div class="summary-host">',
    '    <span>' + esc(report.hostname) + '</span><span class="dot"></span>',
    '    <span>' + esc(fmtTime(report.createdAt)) + '</span><span class="dot"></span>',
    '    <span>' + esc(String(tookMs || report.elapsedMs)) + 'ms</span><span class="dot"></span>',
    '    <span class="dot"></span><span>页面范围：站点首页</span>',
    '    <span>' + (report.deepScan ? '深度探测已开启' : '标准体检') + '</span>',
    '  </div>',
    '  <div class="summary-host" style="margin-bottom:22px">' + stackBadges + '</div>',
    '  <h2 class="summary-headline">' + esc(report.diagnosis.headline) + '</h2>',
    '  <div class="summary-body">' + report.diagnosis.paragraphs.map((p) => '<p>' + esc(p) + '</p>').join('') + '</div>',
    '  <div class="summary-stats">',
    '    <div class="stat is-pass"><div class="stat-num">' + s.pass + '</div><div class="stat-label">通过</div></div>',
    '    <div class="stat is-warn"><div class="stat-num">' + s.warn + '</div><div class="stat-label">偏弱</div></div>',
    '    <div class="stat is-fail"><div class="stat-num">' + s.fail + '</div><div class="stat-label">未达标</div></div>',
    '    <div class="stat"><div class="stat-num" style="color:var(--faint)">' + s.na + '</div><div class="stat-label">未计分</div></div>',
    '    <div class="stat"><div class="stat-num">' + (Number.isFinite(report.diagnosis.projectedDelta) ? '+' + report.diagnosis.projectedDelta : '—') + '</div><div class="stat-label">前三项预估</div></div>',
    '  </div>',
    split ? `<p class="summary-split">未达标 ${s.fail} 项中：${esc(split)}</p>` : '',
    '</div>',
  ].join('');
}

function renderDimensions(report) {
  const cards = report.dimensions.map((d) => [
    '<div class="dim-card">',
    '  <div class="dim-top"><span class="dim-name">' + esc(d.name) + '</span>',
    '    <span class="dim-score" style="color:' + scoreColor(d.score) + '">' + (d.score === null ? 'N/A' : d.score) + '</span></div>',
    '  <div class="dim-blurb">' + esc(d.blurb) + '</div>',
    '  <div class="dim-bar"><i data-w="' + (d.score === null ? 0 : d.score) + '" style="background:' + scoreColor(d.score) + '"></i></div>',
    '  <div class="dim-counts">',
    '    <span class="dot-pass">● <b>' + d.counts.pass + '</b></span>',
    '    <span class="dot-warn">● <b>' + d.counts.warn + '</b></span>',
    '    <span class="dot-fail">● <b>' + d.counts.fail + '</b></span>',
    '    <span>' + (d.score === null ? '未计分' : '实际权重 <b>' + (d.effectiveWeight ?? d.weight) + '%</b>') + '</span>',
    '  </div>',
    '</div>',
  ].join('')).join('');
  return [
    '<section class="section">',
    '  <div class="section-head"><span class="section-index">02</span><h3 class="section-title">' + report.dimensions.length + ' 个维度</h3><span class="section-desc">维度分 = 维度内各项按权重平均；未计分项不参与计算</span></div>',
    '  <div class="dim-grid">' + cards + '</div>',
    '</section>',
  ].join('');
}

const PLATFORM_LABEL = { nginx: 'Nginx', apache: 'Apache', caddy: 'Caddy', vercel: 'Vercel', next: 'Next.js', express: 'Express', cloudflare: 'Cloudflare', traefik: 'Traefik' };

function renderCodeBlock(fix, idx) {
  if (!fix) return '';
  const variants = fix.variants || {};
  const keys = Object.keys(variants);
  if (keys.length === 0) {
    return ['<div class="code-block">',
      '  <div class="code-head"><span class="code-lang">' + esc(fix.lang) + '</span>',
      '    <button class="code-copy" data-code="' + esc(fix.code) + '">复制</button></div>',
      '  <pre>' + esc(fix.code) + '</pre>',
      '</div>'].join('');
  }
  const tabs = keys.map((k) => '<button class="fix-tab' + (k === fix.recommended ? ' is-active' : '') + '" data-platform="' + k + '" data-idx="' + idx + '">' + esc(PLATFORM_LABEL[k] || k) + '</button>').join('');
  const recommended = fix.recommended || keys[0];
  return [
    '<div class="fix-tabs" data-tabs="' + idx + '">' + tabs + '</div>',
    '<div class="code-block" data-block="' + idx + '">',
    '  <div class="code-head"><span class="code-lang">' + esc(recommended) + '</span>',
    '    <button class="code-copy" data-code="' + esc(variants[recommended]) + '">复制</button></div>',
    '  <pre>' + esc(variants[recommended]) + '</pre>',
    '</div>',
  ].join('');
}


const SEVERITY_CN = { critical: '严重', high: '高危', medium: '中危', low: '低危' };

function renderAttack(report) {
  const a = report.attack;
  if (!a?.active?.length) {
    return ['<section class="section">',
      '  <div class="section-head"><span class="section-index">01</span><h3 class="section-title">攻击路径推演</h3><span class="section-desc">当前样本未匹配到完整路径</span></div>',
      '  <div class="chain-empty">仅根据已取得的证据判断。未验证的环节不能视为已阻断。</div>',
      '</section>'].join('');
  }
  const chains = a.active.map((c) => {
    const steps = c.steps.map((s, i) => ['<li class="chain-step">',
      '  <span class="step-idx">' + String(i + 1).padStart(2, '0') + '</span>',
      '  <span class="step-who">' + esc(s.who) + '</span>',
      '  <span class="step-what">' + esc(s.what) + '</span>',
      '</li>'].join('')).join('');
    const breaks = c.breakpoints.map((b) => ['<div class="break-item">',
      '  <span class="break-tag">' + esc(b.title) + '</span>',
      '  <span class="break-how">' + esc(b.how) + '</span>',
      '</div>'].join('')).join('');
    return ['<div class="chain chain-' + c.severity + '">',
      '  <div class="chain-head">',
      '    <span class="chain-severity ' + c.severity + '">' + (SEVERITY_CN[c.severity] || c.severity) + '</span>',
      '    <h4 class="chain-name">' + esc(c.name) + '</h4>',
      '    <span class="chain-conf">置信度 ' + (c.confidence === 'high' ? '高' : '中') + '</span>',
      '  </div>',
      '  <p class="chain-tagline">「' + esc(c.tagline) + '」</p>',
      '  <div class="chain-impact"><b>最终影响</b> ' + esc(c.impact) + '</div>',
      '  <ol class="chain-steps">' + steps + '</ol>',
      '  <div class="chain-break">',
      '    <div class="break-label">断点 · 修任意一个即可断链</div>',
      '    <div class="break-items">' + breaks + '</div>',
      '  </div>',
      c.ref ? '  <div class="chain-ref">' + esc(c.ref) + '</div>' : '',
      '</div>'].join('');
  }).join('');
  const dormant = a.dormant.length
    ? '<div class="chain-dormant">另有 ' + a.dormant.length + ' 条攻击链被阻断（' + a.dormant.map((d) => esc(d.name)).slice(0, 3).join('、') + '）。一旦上述任一项回归，它们会立刻接通。</div>'
    : '';
  return ['<section class="section">',
    '  <div class="section-head"><span class="section-index">01</span><h3 class="section-title">攻击路径推演</h3>',
    '  <span class="section-desc">从 ' + a.total + ' 条已知攻击链里，' + a.active.length + ' 条可以完整走通</span></div>',
    '  <div class="chain-list">' + chains + '</div>',
    dormant,
    '</section>'].join('');
}


function renderPlaybook(report) {
  const p = report.playbook;
  if (!p || !p.stages || p.stages.length === 0) {
    return ['<section class="section">',
      '  <div class="section-head"><span class="section-index">05</span><h3 class="section-title">修复路线图</h3><span class="section-desc">没有待修项</span></div>',
      '  <div class="pb-empty">当前配置下没有需要修的项。</div>',
      '</section>'].join('');
  }
  const stages = p.stages.map((s, si) => {
    const rows = s.items.map((it) => [
      '<li class="pb-item">',
      '  <span class="pb-check"></span>',
      '  <span class="pb-title">' + esc(it.title) + '</span>',
      '  <span class="pb-effort">' + esc(it.effort) + '</span>',
      '  <span class="pb-points">+' + it.points + '</span>',
      '</li>',
    ].join('')).join('');
    const chains = s.chainsBroken.length
      ? '<div class="pb-chain">断链：' + s.chainsBroken.map((c) => esc(c)).join('、') + '</div>'
      : '';
    const dur = s.minutes >= 60 ? Math.round((s.minutes / 60) * 10) / 10 + ' 小时' : s.minutes + ' 分钟';
    return [
      '<div class="pb-stage">',
      '  <div class="pb-stage-head">',
      '    <span class="pb-stage-idx">' + String(si + 1).padStart(2, '0') + '</span>',
      '    <div class="pb-stage-meta">',
      '      <h4>' + esc(s.label) + '</h4>',
      '      <span>' + esc(s.hint) + ' · ' + s.items.length + ' 项 · 约 ' + dur + '</span>',
      '    </div>',
      '    <div class="pb-stage-score"><span class="pb-arrow">→</span><span class="pb-score">' + s.scoreAfter + '</span></div>',
      '  </div>',
      '  <ul class="pb-list">' + rows + '</ul>',
      chains,
      '</div>',
    ].join('');
  }).join('');
  const quick = p.quickWinMinutes >= 60 ? Math.round((p.quickWinMinutes / 60) * 10) / 10 + ' 小时' : p.quickWinMinutes + ' 分钟';
  return [
    '<section class="section">',
    '  <div class="section-head"><span class="section-index">05</span><h3 class="section-title">修复路线图</h3>',
    '  <span class="section-desc">三个阶段 · 累计 ' + p.totalHours + ' 小时 · 断掉 ' + p.chainsBroken + '/' + p.chainsTotal + ' 条攻击链</span></div>',
    '  <div class="pb-summary">',
    '    <div class="pb-sum-item"><div class="pb-sum-num">' + p.currentScore + '</div><div class="pb-sum-label">当前</div></div>',
    '    <div class="pb-sum-arrow">→</div>',
    '    <div class="pb-sum-item is-proj"><div class="pb-sum-num">' + p.projectedScore + '</div><div class="pb-sum-label">全部修完</div></div>',
    '    <div class="pb-sum-note">第一阶段只要 <b>' + quick + '</b>，就能到 <b>' + p.quickWinScore + ' 分</b>。</div>',
    '  </div>',
    '  <div class="pb-stages">' + stages + '</div>',
    '</section>',
  ].join('');
}

function renderCsp(report) {
  const c = report.csp;
  if (!c || !c.directives || c.directives.length === 0) return '';
  const directives = c.directives.map((d) => ['<tr>',
    '  <td class="dir-name">' + esc(d.name) + '</td>',
    '  <td class="dir-values">' + d.values.map((v) => '<code>' + esc(v) + '</code>').join(' ') + '</td>',
    '  <td class="dir-reason">' + esc(d.reason) + '</td>',
    '</tr>'].join('')).join('');
  const breaking = c.breaking.length
    ? c.breaking.map((b) => '<div class="brk"><span class="brk-count">' + b.count + '</span><span>' + esc(b.detail) + '</span></div>').join('')
    : '<div class="brk ok"><span class="brk-count">0</span><span>当前样本未发现冲突。请先使用仅报告模式复核动态资源。</span></div>';
  const rollout = c.rollout.map((r) => ['<div class="rollout-step">',
    '  <span class="rollout-idx">' + r.step + '</span>',
    '  <div><b>' + esc(r.title) + '</b><p>' + esc(r.detail) + '</p></div>',
    '</div>'].join('')).join('');
  return ['<section class="section">',
    '  <div class="section-head"><span class="section-index">06</span><h3 class="section-title">CSP 策略求解</h3>',
    '  <span class="section-desc">解析页面实际资源，反推最小可用策略 · ' + esc(c.strictness.label) + '</span></div>',
    '  <div class="csp-strict">' + esc(c.strictness.note) + '</div>',
    '  <div class="code-block">',
    '    <div class="code-head"><span class="code-lang">Content-Security-Policy</span>',
    '      <button class="code-copy" data-code="' + esc(c.policy) + '">复制</button></div>',
    '    <pre>' + esc(c.policy) + '</pre>',
    '  </div>',
    '  <div class="csp-cols">',
    '    <div class="csp-col">',
    '      <h5>逐条解析</h5>',
    '      <table class="csp-table"><tbody>' + directives + '</tbody></table>',
    '    </div>',
    '    <div class="csp-col">',
    '      <h5>会破坏什么</h5>',
    '      <div class="brk-list">' + breaking + '</div>',
    '      <h5 style="margin-top:28px">渐进式上线</h5>',
    '      <div class="rollout">' + rollout + '</div>',
    '    </div>',
    '  </div>',
    '</section>'].join('');
}

function renderCompliance(report) {
  const list = report.compliance;
  if (!list || list.length === 0) return '';
  const cards = list.map((fw) => {
    const rows = fw.controls.filter((c) => c.total > 0).map((c) => ['<tr>',
      '  <td class="ctrl-id">' + esc(c.id) + '</td>',
      '  <td>' + esc(c.name) + '</td>',
      '  <td class="ctrl-score ' + c.status + '">' + (c.score === null ? '—' : c.score + '%') + '</td>',
      '  <td class="ctrl-gap">' + (c.gaps.length ? esc(c.gaps.map((g) => g.title).slice(0, 2).join('、')) : '—') + '</td>',
      '</tr>'].join('')).join('');
    return ['<div class="fw-card">',
      '  <div class="fw-head">',
      '    <div><h4>' + esc(fw.name) + '</h4><span class="fw-blurb">' + esc(fw.blurb) + '</span></div>',
      '    <div class="fw-score ' + (fw.overall >= 80 ? 'good' : fw.overall >= 60 ? 'mid' : 'bad') + '">' + (fw.overall === null ? '—' : fw.overall + '%') + '</div>',
      '  </div>',
      '  <div class="fw-level">' + esc(fw.level) + ' · ' + fw.passedItems + '/' + fw.totalItems + ' 项符合</div>',
      '  <table class="fw-table"><tbody>' + rows + '</tbody></table>',
      '</div>'].join('');
  }).join('');
  return ['<section class="section">',
    '  <div class="section-head"><span class="section-index">07</span><h3 class="section-title">合规差距</h3>',
    '  <span class="section-desc">把技术项映射到审计语言——「CSP 缺失」不构成预算理由，这条才构成</span></div>',
    '  <div class="fw-grid">' + cards + '</div>',
    '</section>'].join('');
}

function renderPriorities(report) {
  const items = report.diagnosis.topPriorities.map((p, i) => [
    '<div class="priority-item">',
    '  <div class="priority-num">' + String(i + 1).padStart(2, '0') + '</div>',
    '  <div>',
    '    <div class="priority-title">' + esc(p.title) + statusTag(p.status) + '</div>',
    '    <div class="priority-detail">' + esc(p.detail) + '</div>',
    '    <div class="priority-why">' + esc(p.why) + '</div>',
    '    <div class="priority-meta">',
    '      <span>当前值 <b>' + esc(String(p.currentValue || '—')) + '</b></span>',
    '      <span>修复成本 <b>' + esc(p.effort) + '</b></span>',
    '      <span>预计 <b>+' + p.points + '</b> 分</span>',
    '    </div>',
    renderCodeBlock(p.fix, i),
    '  </div>',
    '</div>',
  ].join('')).join('');
  return [
    '<section class="section">',
    '  <div class="section-head"><span class="section-index">03</span><h3 class="section-title">修复优先级</h3><span class="section-desc">按「影响面 × 权重」排序，' + (Number.isFinite(report.projectedScore) ? '修复优先项后预计到 ' + report.projectedScore + ' 分' : '暂时无法估分') + '</span></div>',
    '  <div class="priority-list">' + items + '</div>',
    '</section>',
  ].join('');
}

function renderChecks(report) {
  const groups = groupByDimension(report);
  const blocks = groups.map((g, idx) => {
    const rows = g.items.map((c) => {
      const value = c.value ? '<span class="check-value">' + esc(String(c.value)) + '</span>' : '';
      const why = c.why ? '<div class="check-why">' + esc(c.why) + '</div>' : '';
      const idTag = '<span class="check-id">' + esc(c.id) + '</span>';
      const mark = c.status === 'na' ? evidenceLabel(c) : c.status === 'fail' && Number.isFinite(c.score)
        ? (c.score === 0 ? '未达标 · 零分' : '未达标 · 部分得分') : '';
      return ['<div class="check-item" data-check-id="' + esc(c.id) + '" data-check-title="' + esc(c.title.toLowerCase()) + '">',
        '  <div>',
        '    <div class="check-name">' + esc(c.title) + value + idTag + (mark ? '<span class="check-id">' + esc(mark) + '</span>' : '') + '</div>',
        '    <div class="check-detail">' + esc(c.detail) + '</div>',
        why,
        '  </div>',
        '  <div class="check-score" style="color:' + scoreColor(c.score) + '">' + (c.score === null ? '—' : c.score) + '</div>',
        '</div>'].join('');
    }).join('');
    return ['<div class="acc-group' + (idx === 0 ? ' is-open' : '') + '" data-dim="' + esc(g.id) + '">',
      '  <button class="acc-head" type="button">',
      '    <span class="acc-title">' + esc(g.name) + '</span>',
      '    <span class="acc-score" style="color:' + scoreColor(g.score) + '">' + (g.score === null ? 'N/A' : g.score) + '</span>',
      '    <svg class="acc-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>',
      '  </button>',
      '  <div class="acc-body">' + rows + '</div>',
      '</div>'].join('');
  }).join('');
  return ['<section class="section">',
    '  <div class="section-head"><span class="section-index">08</span><h3 class="section-title">全部检查项</h3><span class="section-desc">共 ' + report.checks.length + ' 项</span></div>',
    '  <div class="check-search-wrap"><input class="check-search" id="check-search" type="text" placeholder="搜索检查项（如 exec_ / hsts / csp）…" autocomplete="off"></div>',
    '  <div class="accordion">' + blocks + '</div>',
    '</section>'].join('');
}


const aiMeta = (data) => {
  const parts = [];
  if (data.model) parts.push('MODEL ' + data.model);
  if (data.elapsedMs) parts.push((data.elapsedMs / 1000).toFixed(1) + 's');
  if (data.usage && data.usage.total_tokens) parts.push(data.usage.total_tokens + ' tokens');
  return parts.join(' · ');
};

function renderAiSummary(report) {
  return ['<section class="section">',
    '  <div class="section-head"><span class="section-index">00</span><h3 class="section-title">AI 执行摘要</h3>',
    '  <span class="section-desc">由大模型基于本次体检数据生成 · 不编造未测项</span></div>',
    '  <div class="ai-summary" id="ai-summary">',
    '    <p>打开报告不会调用模型。生成摘要前，请从顶部选择模型。</p>',
    '  </div>',
    '  <div class="ai-actions">',
    '    <button class="ai-btn" id="ai-rerun" type="button">生成摘要</button>',
    '  </div>',
    '  <div class="ai-output hidden" id="ai-attack-out"></div>',
    '</section>'].join('');
}

async function loadAiSummary(report) {
  const box = $('#ai-summary');
  if (!box) return;
  box.innerHTML = '<div class="ai-loading"><span class="ai-spinner"></span>正在生成执行摘要…</div>';
  try {
    const res = await modelPost('/api/ai/summary', { reportId: report.id });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error === 'LLM_NOT_CONFIGURED' ? '当前没有启用模型，请从顶部打开模型设置。' : '模型请求未完成。');
    box.innerHTML = '<div class="ai-text md">' + renderMarkdown(data.content) + '</div>' +
      '<div class="ai-meta">' + esc(aiMeta(data)) + '</div>';
  } catch (err) {
    box.innerHTML = '<div class="ai-fallback">' + esc(err.message) + '<br><span style="color:var(--faint);font-size:12px">下面的规则引擎结果仍然可用。</span></div>';
  }
}




function renderAgent(report) {
  return ['<section class="section">',
    '  <div class="section-head"><span class="section-index">10</span><h3 class="section-title">AI 解读</h3><span class="section-desc">' + (PREVIEW_MODE ? '规则引擎 · 基于当前合成报告，不调用模型' : '基于本次体检数据回答，不编造') + '</span></div>',
    '  <div class="agent">',
    '    <div class="agent-chat">',
    '      <div class="agent-log" id="agent-log" role="log" aria-live="polite" aria-label="报告问答记录">',
    '        <div class="agent-msg"><div class="agent-avatar">SC</div><div class="agent-bubble">我读完了 ' + report.checks.length + ' 项检查。你可以问我：为什么是这个分数、先修什么、某条怎么改、修完能到多少分。</div></div>',
    '      </div>',
    '      <form class="agent-input" id="agent-form">',
    '        <input id="agent-q" placeholder="' + (PREVIEW_MODE ? '例如：现在能不能上线？' : '问点什么…') + '" aria-label="输入问题，向当前报告规则引擎提问" autocomplete="off">',
    '        <button class="agent-send" type="submit" aria-label="发送"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 19V5M5 12l7-7 7 7"/></svg></button>',
    '      </form>',
    '    </div>',
    '    <div class="agent-side">',
    '      <div class="agent-side-title">试试这样问</div>',
    '      <button class="suggest" type="button" data-q="为什么是这个分数">为什么是这个分数？</button>',
    '      <button class="suggest" type="button" data-q="先修什么">先修什么最划算？</button>',
    '      <button class="suggest" type="button" data-q="修完能到多少分">修完能到多少分？</button>',
    '      <button class="suggest" type="button" data-q="给我一段 nginx 配置">给我一段 nginx 配置</button>',
    '      <button class="suggest" type="button" data-q="现在能不能上线">现在能不能上线？</button>',
    '    </div>',
    '  </div>',
    '</section>'].join('');
}

function renderActions(report) {
  return ['<div class="report-actions">',
    '  <button class="btn-primary" id="make-card" type="button">生成体检卡</button>',
    '  <button class="btn-ghost" id="recheck" type="button">立即复检</button>',
    '  <a class="btn-ghost" href="/api/report/' + report.id + '/export?format=md">导出 Markdown</a>',
    '  <a class="btn-ghost" href="/api/report/' + report.id + '/export?format=json">导出 JSON</a>',
    '  <button class="btn-ghost" id="copy-link" type="button">复制报告链接</button>',
    '</div>'].join('');
}

function renderReport(report, tookMs) {
  closeInvestigation();
  const root = $('#report-root');
  const color = TONE[report.tone] || TONE.fair;
  root.innerHTML = [renderReportBar(report, color), '<div class="report">',
    '  <div class="report-head">' + renderGauge(report, color) + renderSummary(report, tookMs) + '</div>',
    renderAssurance(report),
    renderAiSummary(report),
    renderAttack(report),
    renderDimensions(report),
    renderPriorities(report),
    renderPlaybook(report),
    renderCsp(report),
    renderCompliance(report),
    renderChecks(report),
    renderInvestigation(report),
    renderAgent(report),
    renderActions(report),
    '</div>'].join('');
  animateScore(report.score);
  requestAnimationFrame(() => {
    $$('.dim-bar i').forEach((el, i) => setTimeout(() => { el.style.width = el.dataset.w + '%'; }, 120 + i * 70));
  });
  const SEC_MAP = {
    'AI 执行摘要': 'ai-summary',
    '攻击路径推演': 'attack',
    '修复优先级': 'priorities',
    '修复路线图': 'playbook',
    'CSP 策略求解': 'csp',
    '合规差距': 'compliance',
    '全部检查项': 'checks',
    '调查组': 'investigation',
    'AI 解读': 'agent',
  };
  // 用章节序号做兜底：改文案不会让锚点失效
  const SEC_BY_INDEX = {
    '00': 'ai-summary', '01': 'attack', '02': 'dimensions', '03': 'priorities',
    '05': 'playbook', '06': 'csp', '07': 'compliance', '08': 'checks',
    '09': 'investigation', '10': 'agent',
  };
  $$('#report-root .section').forEach((sec) => {
    const t = sec.querySelector('.section-title');
    const idxEl = sec.querySelector('.section-index');
    const byTitle = t ? SEC_MAP[t.textContent.trim()] : null;
    const byIndex = idxEl ? SEC_BY_INDEX[idxEl.textContent.trim()] : null;
    const key = byTitle || byIndex;
    if (key) sec.setAttribute('data-sec', key);
  });
  $$('#report-root [data-sec]').forEach(sec => { sec.id = 'report-' + sec.dataset.sec; });

  document.body.classList.add('has-report');
  const heroCount = $('#hero-count');
  if (heroCount) heroCount.textContent = String(report.checks.length);

  bindReportEvents(report);
  bindReportBar(report);
  bindCheckSearch();
  bindAssurance(report);
  state.report = report;
  requestAnimationFrame(() => {
    const bar = $('#rbar');
    if (bar) window.scrollTo({ top: Math.max(0, bar.getBoundingClientRect().top + window.scrollY - 8), behavior: 'smooth' });
  });
}

function bindCheckSearch() {
  const input = $('#check-search');
  if (!input) return;
  input.addEventListener('input', () => {
    const q = input.value.trim().toLowerCase();
    $$('.check-item').forEach((el) => {
      const id = (el.getAttribute('data-check-id') || '').toLowerCase();
      const title = el.getAttribute('data-check-title') || '';
      const match = !q || id.includes(q) || title.includes(q);
      el.style.display = match ? '' : 'none';
    });
    // 自动展开有匹配的分组
    $$('.acc-group').forEach((g) => {
      const visible = $$('.check-item', g).some((el) => el.style.display !== 'none');
      g.classList.toggle('is-open', visible);
    });
  });
}

function bindReportEvents(report) {
  $$('.acc-head').forEach((btn) => btn.addEventListener('click', () => btn.closest('.acc-group').classList.toggle('is-open')));

  $$('.fix-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      const idx = tab.dataset.idx;
      const platform = tab.dataset.platform;
      const fix = report.diagnosis.topPriorities[Number(idx)] && report.diagnosis.topPriorities[Number(idx)].fix;
      if (!fix || !fix.variants) return;
      $$('[data-tabs="' + idx + '"] .fix-tab').forEach((t) => t.classList.remove('is-active'));
      tab.classList.add('is-active');
      const block = $('[data-block="' + idx + '"]');
      if (!block) return;
      block.querySelector('.code-lang').textContent = platform;
      block.querySelector('pre').textContent = fix.variants[platform];
      block.querySelector('.code-copy').dataset.code = fix.variants[platform];
      state.fixPlatform = platform;
    });
  });

  $$('.code-copy').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const node = document.createElement('textarea');
      node.innerHTML = btn.dataset.code;
      try {
        await navigator.clipboard.writeText(node.value);
        toast('已复制到剪贴板');
      } catch { toast('复制失败，请手动选取'); }
    });
  });

  const form = $('#agent-form');
  if (form) {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const q = $('#agent-q').value.trim();
      if (!q) return;
      $('#agent-q').value = '';
      askAgent(report, q);
    });
  }
  $$('.suggest').forEach((btn) => btn.addEventListener('click', () => askAgent(report, btn.dataset.q)));

  const makeCard = $('#make-card');
  if (makeCard) makeCard.addEventListener('click', () => openShare(report));

  bindInvestigation(report);

  const aiRerun = $('#ai-rerun');
  if (aiRerun) aiRerun.disabled = PREVIEW_MODE;
  if (aiRerun && !PREVIEW_MODE) aiRerun.addEventListener('click', () => loadAiSummary(report));

  const recheck = $('#recheck');
  if (recheck) recheck.disabled = PREVIEW_MODE;
  if (recheck && !PREVIEW_MODE) recheck.addEventListener('click', () => {
    const target = report.target || report.hostname;
    $('#target').value = target.replace(/^https?:\/\//, '');
    runScan(target, { deepScan: Boolean(report.deepScan && $('#deep-scan').checked), rehearsal: Boolean(report.rehearsal) });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  const copyLink = $('#copy-link');
  if (copyLink) copyLink.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(location.origin + '/share/' + report.id);
      toast('报告链接已复制');
    } catch { toast('复制失败'); }
  });
}

async function askAgent(report, question) {
  const log = $('#agent-log');
  if (!log) return;
  log.insertAdjacentHTML('beforeend', '<div class="agent-msg user"><div class="agent-avatar">你</div><div class="agent-bubble">' + esc(question) + '</div></div>');
  log.scrollTop = log.scrollHeight;

  const msg = document.createElement('div');
  msg.className = 'agent-msg';
  msg.setAttribute('aria-busy', 'true');
  msg.innerHTML = '<div class="agent-avatar">AI</div><div class="agent-bubble md"><span class="ai-caret"></span>正在查询报告…</div>';
  log.appendChild(msg);
  const bubble = msg.querySelector('.agent-bubble');
  let text = '';
  let settled = false;

  const finish = (fallback) => {
    if (settled) return;
    settled = true;
    msg.removeAttribute('aria-busy');
    bubble.innerHTML = renderMarkdown(text || fallback || '（没有拿到回答）');
    log.scrollTop = log.scrollHeight;
  };

  const askRules = async () => {
    msg.querySelector('.agent-avatar').textContent = '规则';
    if (!settled) bubble.innerHTML = '<span class="ai-caret"></span>正在按报告规则查询…';
    try {
      const res = await fetch('/api/agent', { method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ reportId: report.id, question }) });
      if (!res.ok) throw new Error('RULES_UNAVAILABLE');
      const data = await res.json();
      finish(data.answer || '规则引擎没有匹配到答案。');
    } catch { finish('规则问答未完成，请稍后再试。'); }
  };
  if (modelSource() === 'rules' || isReleaseQuestion(question)) return askRules();

  try {
    const es = modelStream('/api/ai/chat', { reportId: report.id, question });
    es.addEventListener('delta', (e) => {
      try {
        const d = JSON.parse(e.data);
        text += d.text || '';
        bubble.innerHTML = renderMarkdown(text) + '<span class="ai-caret"></span>';
        log.scrollTop = log.scrollHeight;
      } catch { /* 忽略坏帧 */ }
    });
    es.addEventListener('done', () => { es.close(); finish(); });
    es.addEventListener('failure', () => {
      es.close();
      if (text.trim()) return finish();
      void askRules();
    });
    es.onerror = () => {
      if (settled) return;
      es.close();
      finish('连接中断，请重试。');
    };
  } catch {
    finish('请求失败，请稍后再试。');
  }
}

/* ---------------- 分享 ---------------- */
function openShare(report) {
  const base = location.origin + '/share/' + report.id;
  const apply = (template) => {
    state.template = template;
    $$('.template-chip').forEach((c) => c.classList.toggle('is-active', c.dataset.template === template));
    $('#share-open').href = base + '/' + template;
  };
  apply(state.template);
  $('#share-copy').onclick = async () => {
    try { await navigator.clipboard.writeText(base); toast('链接已复制'); } catch { toast('复制失败'); }
  };
  $('#export-md').href = '/api/report/' + report.id + '/export?format=md';
  $('#export-json').href = '/api/report/' + report.id + '/export?format=json';
  $$('.template-chip').forEach((chip) => {
    chip.onclick = () => apply(chip.dataset.template);
  });
  $('#share-modal').classList.remove('hidden');
  window.open(base + '/' + state.template, '_blank', 'noopener');
}

/* ---------------- 雷达图 ---------------- */
function renderRadar(dims) {
  const cx = 160;
  const cy = 152;
  const R = 104;
  const n = dims.length;
  const angle = (i) => (Math.PI * 2 * i) / n - Math.PI / 2;
  const pt = (i, ratio) => [cx + Math.cos(angle(i)) * R * ratio, cy + Math.sin(angle(i)) * R * ratio];
  const rings = [0.25, 0.5, 0.75, 1].map((k) => {
    const points = dims.map((_, i) => pt(i, k).map((v) => v.toFixed(1)).join(',')).join(' ');
    return '<polygon points="' + points + '" fill="none" stroke="var(--line-soft)" stroke-width="1"/>';
  }).join('');
  const axes = dims.map((_, i) => {
    const [x, y] = pt(i, 1);
    return '<line x1="' + cx + '" y1="' + cy + '" x2="' + x.toFixed(1) + '" y2="' + y.toFixed(1) + '" stroke="var(--line-soft)" stroke-width="1"/>';
  }).join('');
  const shape = dims.map((d, i) => pt(i, Math.max(0.03, (d.score || 0) / 100)).map((v) => v.toFixed(1)).join(',')).join(' ');
  const dots = dims.map((d, i) => {
    const [x, y] = pt(i, Math.max(0.03, (d.score || 0) / 100));
    return '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="3" fill="' + scoreColor(d.score) + '"/>';
  }).join('');
  const labels = dims.map((d, i) => {
    const [x, y] = pt(i, 1.19);
    const anchor = Math.abs(x - cx) < 6 ? 'middle' : x > cx ? 'start' : 'end';
    return '<text class="radar-label" x="' + x.toFixed(1) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="' + anchor + '">' + esc(d.name) + '</text>' +
      '<text class="radar-value" x="' + x.toFixed(1) + '" y="' + (y + 18).toFixed(1) + '" text-anchor="' + anchor + '">' + (d.score === null ? 'N/A' : d.score) + '</text>';
  }).join('');
  return '<svg width="360" height="360" viewBox="0 0 320 320">' + rings + axes +
    '<polygon points="' + shape + '" fill="rgba(11,110,79,.14)" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round"/>' +
    dots + labels + '</svg>';
}

/* ---------------- 看板 ---------------- */
async function loadDashboard() {
  if (!PREVIEW_MODE) await authReady;
  if (needsAuthGate() && !currentUser) { promptLogin(); renderViewLoginPrompt('dashboard'); return; }
  const epoch = authEpoch;
  try {
    const res = await fetch('/api/domains');
    if (epoch !== authEpoch) return;
    const data = await res.json();
    if (epoch !== authEpoch) return;
    renderStats(data.stats);
    renderDashDomains(data.domains);
    renderDashboardRadar(data.domains);
    loadSystemic(epoch);
  } catch (err) {
    if (epoch !== authEpoch) return;
    $('#dash-domains').innerHTML = '<div class="empty-state">读取失败：' + esc(err.message) + '</div>';
  }
}

const displayHost = (d) => String((d.latest && (d.latest.target || d.latest.hostname)) || d.domain || '').replace(/^https?:\/\//, '');


async function loadSystemic(epoch = authEpoch) {
  const root = document.querySelector('#systemic-root');
  if (!root) return;
  if (needsAuthGate() && !currentUser) return;
  root.innerHTML = '<div class="empty-state">分析中…</div>';
  try {
    const res = await fetch('/api/systemic');
    if (epoch !== authEpoch) return;
    const d = await res.json();
    if (epoch !== authEpoch) return;
    if (!d.enough) {
      root.innerHTML = '<div class="empty-state">' + esc(d.headline) + '</div>';
      return;
    }
    const shown = d.patterns.slice(0, 30);
    const rows = shown.map((p) => [
      '<div class="sys-row sys-' + p.pattern + '">',
      '  <div class="sys-main">',
      '    <span class="sys-ratio">' + (p.affectedCount ?? p.failCount) + '/' + p.siteCount + '</span>',
      '    <span class="sys-title">' + esc(p.title) + '</span>',
      '    <span class="sys-tag">' + (p.pattern === 'template' ? '全部失败' : p.pattern === 'majority' ? '多数' : '分散') + '</span>',
      '  </div>',
      '  <div class="sys-sites">' + p.failCount + ' 失败 · ' + (p.warnCount || 0) + ' 偏弱 · ' + (p.missingCount || 0) + ' 未计分｜' + p.failing.map((f) => esc(f.hostname)).slice(0, 6).join(' · ') + (p.failing.length > 6 ? ' 等 ' + p.failing.length + ' 站' : '') + '</div>',
      '</div>',
    ].join('')).join('');
    root.innerHTML = [
      '<div class="sys-head">',
      '  <div class="sys-headline">' + esc(d.headline) + '</div>',
      '  <div class="sys-dims">' + d.byDimension.slice(0, 5).map((x) => '<span>' + esc(x.dimension) + ' ×' + x.count + '</span>').join('') + '</div>',
      '</div>',
      '<div class="sys-list">' + rows + '</div>',
      d.patterns.length > shown.length ? '<div class="sys-more">另有 ' + (d.patterns.length - shown.length) + ' 项分散缺陷未列出</div>' : '',
    ].join('');
  } catch (err) {
    if (epoch !== authEpoch) return;
    root.innerHTML = '<div class="empty-state">读取失败：' + esc(err.message) + '</div>';
  }
}

function renderStats(stats) {
  const avg = stats.avgScore === null ? '—' : stats.avgScore;
  $('#dash-stats').innerHTML = [
    '<div class="stat-card"><div class="k">已体检站点</div><div class="v">' + stats.domains + '</div><div class="sub">个不同域名</div></div>',
    '<div class="stat-card"><div class="k">累计体检</div><div class="v">' + stats.totalScans + '</div><div class="sub">次扫描记录</div></div>',
    '<div class="stat-card"><div class="k">平均分</div><div class="v" style="color:' + scoreColor(stats.avgScore) + '">' + avg + '</div><div class="sub">所有站点均值</div></div>',
    '<div class="stat-card"><div class="k">最需要关注</div><div class="v" style="font-size:24px;color:' + (stats.worst ? scoreColor(stats.worst.score) : 'var(--faint)') + '">' + (stats.worst ? esc(stats.worst.domain) : '—') + '</div><div class="sub">' + (stats.worst ? stats.worst.score + ' 分 · ' + stats.worst.grade + ' 级' : '还没有记录') + '</div></div>',
  ].join('');
}

function renderDashboardRadar(domains) {
  const root = $('#radar-root');
  if (!domains.length) {
    root.innerHTML = '<div class="empty-state">还没有站点数据。<br>先做一次体检吧。</div>';
    return;
  }
  const latest = domains[0].latest;
  const epoch = authEpoch;
  fetch('/api/report/' + latest.id)
    .then((r) => r.json())
    .then((d) => {
      if (epoch !== authEpoch) return;
      if (!d.report) throw new Error('no report');
      root.innerHTML = renderRadar(d.report.dimensions);
      $('#radar-desc').textContent = d.report.hostname + ' · ' + d.report.score + ' 分';
    })
    .catch(() => { if (epoch === authEpoch) root.innerHTML = '<div class="empty-state">雷达图读取失败</div>'; });
}

function renderDashDomains(domains) {
  const root = $('#dash-domains');
  if (!domains.length) {
    root.innerHTML = '<div class="empty-state">还没有记录。回到「体检」做第一次吧。</div>';
    return;
  }
  root.innerHTML = domains.map((d) => {
    const delta = d.delta;
    const cls = delta === null ? 'flat' : delta > 0 ? 'up' : delta < 0 ? 'down' : 'flat';
    const text = delta === null ? (d.previous ? '总分不可比' : '首次体检') : delta === 0 ? '与上次持平' : (delta > 0 ? '▲ +' : '▼ ') + Math.abs(delta) + ' 分';
    const stack = (d.latest.id ? '' : '');
    return [
      '<div class="dash-card" data-id="' + d.latest.id + '">',
      '  <div class="name">' + esc(displayHost(d)) + '</div>',
      '  <div class="row">',
      '    <div class="score" style="color:' + scoreColor(d.latest.score) + '">' + (d.latest.score ?? '—') + '</div>',
      '    <div class="delta ' + cls + '">' + text + '</div>',
      '  </div>',
      '  <div class="stack"><span>' + esc(d.latest.grade) + (d.latest.deepScan ? ' 级 · 深度' : ' 级 · 标准') + '</span><span>' + d.count + ' 次体检</span><span>' + esc(fmtTime(d.latest.createdAt)) + '</span></div>',
      stack,
      '</div>',
    ].join('');
  }).join('');
  $$('.dash-card').forEach((card) => {
    card.addEventListener('click', async () => {
      if (!PREVIEW_MODE) await authReady;
      if (needsAuthGate() && !currentUser) { promptLogin(); return; }
      const epoch = authEpoch;
      const res = await fetch('/api/report/' + card.dataset.id);
      const data = await res.json();
      if (epoch !== authEpoch) return;
      if (data.report) {
        switchView('scan');
        $('#report-root').innerHTML = '';
        renderReport(data.report, data.report.elapsedMs);
      }
    });
  });
}

async function runBatch(targets) {
  if (!PREVIEW_MODE) await authReady;
  if (needsAuthGate() && !currentUser) { promptLogin(); return; }
  const box = $('#batch-progress');
  const btn = $('#batch-btn');
  const epoch = authEpoch;
  box.classList.remove('hidden');
  box.innerHTML = '<div class="batch-bar"><i id="batch-fill"></i></div><div class="batch-log" id="batch-log"></div>';
  btn.disabled = true;
  $('#batch-log').innerHTML = '<div>提交任务…</div>';
  try {
    const res = await fetch('/api/batch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ targets }) });
    const data = await res.json();
    if (epoch !== authEpoch) return;
    if (!res.ok) throw new Error(data.error || '批量任务失败');
    const jobId = data.jobId;
    const poll = async () => {
      if (epoch !== authEpoch) return;
      const r = await fetch('/api/batch/' + jobId);
      const job = await r.json();
      if (epoch !== authEpoch) return;
      const pct = job.total ? Math.round((job.done / job.total) * 100) : 0;
      const fill = $('#batch-fill');
      if (fill) fill.style.width = pct + '%';
      const log = $('#batch-log');
      if (log) {
        log.innerHTML = job.results.map((x) => '<div class="ok">✓ ' + esc(x.target) + ' — ' + x.score + ' 分 (' + esc(x.grade) + ')</div>').join('') +
          job.errors.map((x) => '<div class="err">✗ ' + esc(x.target) + ' — ' + esc(x.error) + '</div>').join('');
      }
      if (job.status === 'running') {
        setTimeout(poll, 1500);
      } else {
        toast('批量体检完成');
        loadDashboard();
        btn.disabled = false;
      }
    };
    setTimeout(poll, 1200);
  } catch (err) {
    if (epoch !== authEpoch) return;
    box.innerHTML = '<div class="batch-log err">' + esc(err.message) + '</div>';
    btn.disabled = false;
  }
}

async function loadHistory() {
  if (!PREVIEW_MODE) await authReady;
  if (needsAuthGate() && !currentUser) { promptLogin(); renderViewLoginPrompt('history'); return; }
  const root = $('#history-root');
  const epoch = authEpoch;
  root.innerHTML = '<div class="empty-state">读取档案中…</div>';
  try {
    const res = await fetch('/api/domains');
    if (epoch !== authEpoch) return;
    const data = await res.json();
    if (epoch !== authEpoch) return;
    if (!data.domains || data.domains.length === 0) {
      root.innerHTML = '<div class="empty-state">还没有体检记录。回到「体检」做第一次吧。</div>';
      return;
    }
    root.innerHTML = data.domains.map((d) => {
      const delta = d.delta;
      const cls = delta === null ? 'flat' : delta > 0 ? 'up' : delta < 0 ? 'down' : 'flat';
      const text = delta === null ? (d.previous ? '总分不可比' : '首次体检') : delta === 0 ? '与上次持平' : (delta > 0 ? '▲ +' : '▼ ') + Math.abs(delta) + ' 分';
      const trend = d.trend.length ? d.trend : [d.latest.score];
      const max = Math.max.apply(null, trend.concat([1]));
      const spark = trend.map((s) => '<i style="height:' + Math.max(4, Math.round((s / max) * 34)) + 'px;background:' + scoreColor(s) + '"></i>').join('');
      return ['<div class="history-card" data-id="' + d.latest.id + '">',
        '  <div class="history-domain">' + esc(displayHost(d)) + '</div>',
        '  <div class="history-row"><div>',
        '    <div class="history-score" style="color:' + scoreColor(d.latest.score) + '">' + (d.latest.score ?? '—') + '</div>',
        '    <div class="history-delta ' + cls + '">' + text + '</div>',
        '  </div><div class="spark">' + spark + '</div></div>',
        '  <div class="history-meta">' + esc(fmtTime(d.latest.createdAt)) + ' · 第 ' + d.count + ' 次 · ' + esc(d.latest.grade) + (d.latest.deepScan ? ' 级 · 深度' : ' 级 · 标准') + '</div>',
        '</div>'].join('');
    }).join('');
    $$('.history-card').forEach((card) => {
      card.addEventListener('click', async () => {
        if (!PREVIEW_MODE) await authReady;
        if (needsAuthGate() && !currentUser) { promptLogin(); return; }
        const clickEpoch = authEpoch;
        const res = await fetch('/api/report/' + card.dataset.id);
        const data = await res.json();
        if (clickEpoch !== authEpoch) return;
        if (data.report) {
          switchView('scan');
          $('#report-root').innerHTML = '';
          renderReport(data.report, data.report.elapsedMs);
        }
      });
    });
  } catch (err) {
    if (epoch !== authEpoch) return;
    root.innerHTML = '<div class="empty-state">读取失败：' + esc(err.message) + '</div>';
  }
}

const METHOD_DIMS = [
  ['传输安全', 13, 'HTTPS 本身值不值得信任：TLS 版本与密码套件、证书链、HSTS（含 preload）、明文跳转。'],
  ['浏览器防护', 11, '出事时浏览器能不能兜住：CSP、XFO、nosniff、Referrer、Permissions-Policy、COOP/COEP/CORP、混合内容、SRI。'],
  ['信息暴露', 9, '有没有把内部东西递给外人：版本号、调试头、CORS、错误堆栈、HTTP 方法、敏感路径。'],
  ['DNS 卫生', 7, '域名层面的可信度：CAA、DNSSEC、MX、TTL 合理性、泛解析、四家解析器一致性。'],
  ['邮件安全', 7, '品牌信任会不会被冒充变现：MTA-STS、BIMI、DKIM、DMARC 报告、SPF 查找次数。'],
  ['边缘就绪', 7, '全球访问时它跑得快不快：HTTP/2、HTTP/3、CDN 命中、缓存校验器、压缩、TTFB、重定向跳数。'],
  ['性能工程', 7, '首屏时间换不换得来转化率：预连接、preload、渲染阻塞、图片格式、font-display、DOM 规模。'],
  ['供应链', 6, '别人的事故会不会变成你的：第三方脚本来源、CDN 来源、过时依赖、内联占比、重复加载。'],
  ['隐私合规', 6, '每一次收集有没有告知依据：追踪器、CMP、GPC 信号、第三方 Cookie、指纹采集。'],
  ['可发现性', 4, '爬虫和安全研究者能不能读懂它：robots.txt、security.txt、sitemap。'],
  ['Cookie 卫生', 4, '会话令牌会不会被顺走：Secure、HttpOnly、SameSite。'],
  ['执行层', 8, '在临时浏览器中观察未登录首页。没有浏览器或加载失败时标为未验证。'],
  ['子域接管', 6, '子域托管归属线索，需与自有托管记录核对。覆盖不足时不作安全结论。'],
  ['证书透明度', 5, '签发记录概览。数据源受限时显示证据缺口，不把记录差异当作未授权签发。'],
];

let methodRendered = false;
function renderMethod() {
  if (methodRendered) return;
  methodRendered = true;
  $('#method-grid').innerHTML = METHOD_DIMS.map((row) => ['<div class="method-card">',
    '  <h3>' + esc(row[0]) + '</h3>',
    '  <div class="weight">权重 ' + row[1] + '%</div>',
    '  <p>' + esc(row[2]) + '</p>',
    '</div>'].join('')).join('');
}

async function openDrawer() {
  $('#drawer').classList.add('is-open');
  $('#drawer-backdrop').classList.remove('hidden');
  const body = $('#drawer-body');
  if (!PREVIEW_MODE) await authReady;
  if (needsAuthGate() && !currentUser) {
    body.replaceChildren(createLoginPrompt('notifications'));
    return;
  }
  const epoch = authEpoch;
  body.innerHTML = '<div class="empty-state">读取中…</div>';
  try {
    const res = await fetch('/api/notifications');
    if (epoch !== authEpoch) return;
    const data = await res.json();
    if (epoch !== authEpoch) return;
    if (!data.notifications || data.notifications.length === 0) {
      body.innerHTML = '<div class="empty-state">暂时没有通知。<br>复检发现分数下降 10 分以上时会出现在这里。</div>';
      return;
    }
    body.innerHTML = data.notifications.map((n) => ['<div class="notif">',
      '  <div class="notif-title">' + esc(n.title) + '</div>',
      '  <div class="notif-body">' + esc(n.body) + '</div>',
      '  <div class="notif-time">' + esc(fmtTime(n.createdAt)) + '</div>',
      '</div>'].join('')).join('');
    await fetch('/api/notifications/read', { method: 'POST' });
    if (epoch === authEpoch) $('#bell-dot').classList.add('hidden');
  } catch {
    if (epoch === authEpoch) body.innerHTML = '<div class="empty-state">读取失败</div>';
  }
}

function closeDrawer() {
  $('#drawer').classList.remove('is-open');
  $('#drawer-backdrop').classList.add('hidden');
}

function createLoginPrompt(kind) {
  const wrap = document.createElement('div');
  wrap.className = 'login-prompt';
  wrap.dataset.loginPrompt = kind || 'prompt';
  const title = document.createElement('h3');
  title.className = 'login-prompt-title';
  const text = document.createElement('p');
  text.className = 'login-prompt-text';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn-primary login-prompt-btn';
  if (authMode === 'restricted') {
    title.textContent = '请通过 HTTPS 入口登录或注册';
    text.textContent = '当前入口不是 HTTPS，无法登录、注册或保存个人 API Key。请改用 HTTPS 地址打开本站后再登录或注册；本页不会发送密码。';
    btn.textContent = '查看账号说明';
  } else {
    title.textContent = '请先登录账号';
    text.textContent = kind === 'report'
      ? '登录后即可开始站点体检；你的报告与个人配置只保存在当前账号下。'
      : '登录后即可查看属于你的站点数据、历史报告与复检通知。';
    btn.textContent = '登录 / 注册';
  }
  btn.addEventListener('click', () => openAccountDialog());
  wrap.append(title, text, btn);
  return wrap;
}

function clearLoginPrompts() {
  $$('.login-prompt').forEach((el) => el.remove());
}

function renderHomeLoginPrompt() {
  if (!needsAuthGate() || currentUser || state.report) return;
  const root = $('#report-root');
  if (!root) return;
  if (root.firstElementChild?.classList.contains('login-prompt')) return;
  root.replaceChildren(createLoginPrompt('report'));
}

function renderViewLoginPrompt(view) {
  if (!needsAuthGate() || currentUser) return;
  if (view === 'dashboard') {
    for (const sel of ['#dash-stats', '#radar-root', '#systemic-root']) {
      const el = $(sel);
      if (el) el.replaceChildren();
    }
    const desc = $('#radar-desc');
    if (desc) desc.textContent = '所有站点均值';
    const root = $('#dash-domains');
    if (root) root.replaceChildren(createLoginPrompt('dashboard'));
  } else if (view === 'history') {
    const root = $('#history-root');
    if (root) root.replaceChildren(createLoginPrompt('history'));
  } else {
    renderHomeLoginPrompt();
  }
}

function renderSignedOutPage() {
  const dot = $('#bell-dot');
  if (dot) dot.classList.add('hidden');
  if (isViewActive('dashboard')) renderViewLoginPrompt('dashboard');
  else if (isViewActive('history')) renderViewLoginPrompt('history');
  else renderHomeLoginPrompt();
}

function clearPrivateData() {
  closeInvestigation();
  if (cleanupReportBar) { cleanupReportBar(); cleanupReportBar = null; }
  state.report = null;
  document.body.classList.remove('has-report');
  const root = $('#report-root');
  if (root) root.replaceChildren();
  const progress = $('#progress');
  if (progress) {
    progress.classList.add('hidden');
    const steps = $('#progress-steps');
    if (steps) steps.replaceChildren();
  }
  for (const sel of ['#dash-stats', '#radar-root', '#systemic-root', '#dash-domains', '#history-root', '#drawer-body']) {
    const el = $(sel);
    if (el) el.replaceChildren();
  }
  const radarDesc = $('#radar-desc');
  if (radarDesc) radarDesc.textContent = '所有站点均值';
  const dot = $('#bell-dot');
  if (dot) dot.classList.add('hidden');
  const drawer = $('#drawer');
  if (drawer) drawer.classList.remove('is-open');
  const backdrop = $('#drawer-backdrop');
  if (backdrop) backdrop.classList.add('hidden');
  const share = $('#share-modal');
  if (share) share.classList.add('hidden');
  const batchBtn = $('#batch-btn');
  if (batchBtn) batchBtn.disabled = false;
  const batchProgress = $('#batch-progress');
  if (batchProgress) { batchProgress.classList.add('hidden'); batchProgress.replaceChildren(); }
  const scanBtn = $('#scan-btn');
  if (scanBtn) scanBtn.disabled = false;
}

async function refreshNotifications() {
  if (needsAuthGate() && !currentUser) {
    const dot = $('#bell-dot');
    if (dot) dot.classList.add('hidden');
    return;
  }
  const epoch = authEpoch;
  try {
    const res = await fetch('/api/notifications');
    if (!res || res.ok === false) return;
    const data = await res.json();
    if (epoch !== authEpoch || (needsAuthGate() && !currentUser)) return;
    const unread = (data.notifications || []).filter((n) => !n.read).length;
    const dot = $('#bell-dot');
    if (dot) dot.classList.toggle('hidden', unread <= 0);
  } catch { /* 通知红点不是关键路径 */ }
}

function applyAuthState({ mode, authAvailable: available, user }, { initial = false } = {}) {
  authMode = mode;
  authAvailable = mode === 'account' && available === true;
  currentUser = mode === 'account' ? normalizeUser(user) : null;
  setAuthSession({ mode, authAvailable, user: currentUser });
  if (!initial) return;
  authEpoch++;
  if (mode === 'legacy') {
    refreshNotifications();
    return;
  }
  if (currentUser) {
    clearLoginPrompts();
    refreshNotifications();
    if (isViewActive('dashboard')) loadDashboard();
    else if (isViewActive('history')) loadHistory();
  } else {
    clearPrivateData();
    renderSignedOutPage();
  }
}

function handleAuthChanged(event) {
  const detail = event?.detail || {};
  const available = detail.authAvailable === true;
  authMode = available ? 'account' : 'restricted';
  authAvailable = available;
  currentUser = available ? normalizeUser(detail.user) : null;
  authEpoch++;
  if (currentUser) {
    clearLoginPrompts();
    refreshNotifications();
    if (isViewActive('dashboard')) loadDashboard();
    else if (isViewActive('history')) loadHistory();
  } else {
    clearPrivateData();
    activateView('scan');
    renderSignedOutPage();
  }
}

async function loadAuthSession() {
  try {
    const res = await fetch('/api/auth/session', {
      mode: 'same-origin', redirect: 'error', cache: 'no-store', credentials: 'same-origin',
      signal: AbortSignal.timeout(5000),
    });
    const data = await res.json().catch(() => null);
    const hasAuthAvailable = Boolean(data && typeof data === 'object' && typeof data.authAvailable === 'boolean');
    if (!res.ok || !hasAuthAvailable) {
      applyAuthState({ mode: 'legacy', authAvailable: false, user: null }, { initial: true });
      return;
    }
    const available = data.authAvailable === true;
    const user = available && data.authenticated === true ? normalizeUser(data.user) : null;
    applyAuthState({ mode: available ? 'account' : 'restricted', authAvailable: available, user }, { initial: true });
  } catch {
    applyAuthState({ mode: 'legacy', authAvailable: false, user: null }, { initial: true });
  }
}


function configurePreview() {
  for (const id of ['scan-form', 'batch-form']) {
    const form = $('#' + id);
    if (form) for (const el of form.elements) el.disabled = true;
  }
  $$('.chip').forEach((el) => { el.disabled = true; });
  const targetScope = $('#target-scope');
  if (targetScope) targetScope.textContent = '原版界面预览 · 只读取合成报告；已关闭真实站点探测。';
  const batchScope = $('#batch-scope');
  if (batchScope) batchScope.textContent = '合成预览已关闭批量探测。';
  void openPreviewDemo();
}

async function openPreviewDemo() {
  const root = $('#report-root');
  try {
    const list = await fetch('/api/domains', { cache: 'no-store' });
    if (!list.ok) throw new Error();
    const { domains } = await list.json();
    const latest = domains?.[0]?.latest;
    if (!latest?.id) return;
    const res = await fetch('/api/report/' + encodeURIComponent(latest.id), { cache: 'no-store' });
    if (!res.ok) throw new Error();
    const data = await res.json();
    if (data.report) { switchView('scan'); renderReport(data.report, data.report.elapsedMs); }
  } catch {
    if (root) root.innerHTML = '<div class="error-box"><strong>合成示例读取失败</strong><br>原版界面已就绪，但报告服务暂未连接。</div>';
  }
}

function init() {
  if (!PREVIEW_MODE) setAuthPending();
  bindModelSettings();
  window.addEventListener('section-auth-changed', handleAuthChanged);
  if (!PREVIEW_MODE) authReady = loadAuthSession();
  if (PREVIEW_MODE) configurePreview();
  for (const [field, hint] of [['#target', '#target-scope'], ['#batch-input', '#batch-scope']]) {
    const input = $(field), message = $(hint);
    message.dataset.defaultText = message.textContent;
    input.addEventListener('input', () => {
      if (message.classList.contains('is-error')) validateHomes(input, message, []);
    });
  }
  $('#scan-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const value = $('#target').value.trim();
    if (!value) { $('#target').focus(); return; }
    runScan(value, { deepScan: $('#deep-scan').checked, rehearsal: $('#rehearsal').checked });
  });

  $$('.chip').forEach((chip) => chip.addEventListener('click', () => {
    $('#target').value = chip.dataset.target;
    runScan(chip.dataset.target);
  }));

  $$('.nav-item[data-view]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));

  const brand = document.querySelector('a.brand');
  if (brand) brand.addEventListener('click', (e) => { e.preventDefault(); switchView('scan'); });

  $('#bell').addEventListener('click', openDrawer);
  $('#drawer-close').addEventListener('click', closeDrawer);
  $('#drawer-backdrop').addEventListener('click', closeDrawer);
  $$('[data-close="share"]').forEach((el) => el.addEventListener('click', () => $('#share-modal').classList.add('hidden')));

  const batchForm = $('#batch-form');
  if (batchForm) {
    batchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const raw = $('#batch-input').value.split(/[\n,\s]+/).map((s) => s.trim()).filter(Boolean);
      if (raw.length === 0) { toast('请至少输入一个域名'); return; }
      if (!validateHomes($('#batch-input'), $('#batch-scope'), raw)) return;
      runBatch(raw.slice(0, 10));
    });
  }

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      $('#share-modal').classList.add('hidden');
      closeDrawer();
    }
  });

  const clock = $('#footer-clock');
  if (clock) {
    const tick = () => { clock.textContent = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'; };
    tick();
    setInterval(tick, 1000);
  }

  const params = new URLSearchParams(location.search);
  const preset = params.get('target');
  if (preset) {
    $('#target').value = preset;
    if (PREVIEW_MODE) runScan(preset);
    else authReady.then(() => { if (!needsAuthGate() || currentUser) runScan(preset); });
  }
}

document.addEventListener('DOMContentLoaded', init);
