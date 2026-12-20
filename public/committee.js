import { esc, fmtTime, focusCheck } from './report.js';
import { failureSplit } from './report-facts.js';
import { modelSource, modelStream } from './model-settings.js';

const modes = { quick: '快速', standard: '标准', deep: '深度' };
const engine = { llm: 'AI', reused: '复用初审', rules: '规则', 'rules-fallback': '规则兜底' };
const verdict = { fail: '有失败项', warn: '需注意', pass: '已评分项通过', na: '证据不足' };
const position = { support: '认可依据', object: '提出异议', insufficient: '材料不足' };
const list = value => Array.isArray(value) ? value : [];
const reasonText = row => row.reason === '模型超时或不可用' ? '模型调用失败（旧版未记录具体原因）' : row.reason;

function references(ids) {
  return [...new Set(list(ids))].map(id => `<button type="button" class="ag-ref" data-evidence-id="${esc(id)}">${esc(id)}</button>`).join('');
}

const countLabels = { pass: '通过', warn: '偏弱', fail: '未达标', gaps: '证据不足', na: '不适用', info: '信息项' };

// 按本报告的完整记录计数，不把最多三条重点引用当成全部检查，也不改写历史报告。
function checkCounts(a, checks) {
  if (!a.checkCount || !list(a.dimensions).length) return null;
  const group = list(checks).filter(c => c?.id && a.dimensions.includes(c.dimension));
  if (group.length !== a.checkCount) return null;
  const counts = { pass: 0, warn: 0, fail: 0, gaps: 0, na: 0, info: 0 };
  for (const c of group) {
    if (c.evidence === 'partial' || c.evidence === 'unknown') counts.gaps++;
    else if (c.evidence === 'na' || c.evidence === 'info') counts[c.evidence]++;
    else if (Number.isFinite(c.score) && ['pass', 'warn', 'fail'].includes(c.status)) counts[c.status]++;
    else return null;
  }
  if (counts.pass + counts.warn + counts.fail !== a.scored || counts.gaps !== a.gaps) return null;
  return { ...counts, split: failureSplit(group, counts.fail) };
}

function renderCounts(counts) {
  return `<dl class="ag-counts" aria-label="检查项统计">${Object.entries(countLabels).map(([key, label]) =>
    `<div class="${counts[key] ? key : 'zero'}"><dt>${label}</dt><dd>${counts[key]}</dd></div>`
  ).join('')}</dl>`;
}

function agentCard(a, checks) {
  // 卡片标记的是初审执行状态；检查结论只在下方分布和依据中展示。
  const state = a.status || 'idle';
  const counts = checkCounts(a, checks);
  const status = { 'no-data': '无可评项', running: '初审中…', done: '初审完成', error: '初审未完成' }[state] || verdict[a.verdict] || '待命';
  const source = counts && a.engine === 'llm' ? 'AI 初审已采纳' : engine[a.engine];
  const meta = [source, a.reusedFrom && `来自 ${a.reusedFrom}`, reasonText(a)].filter(Boolean).join(' · ');
  const rated = counts ? `${a.scored}/${a.checkCount} 项已评分` : '';
  const prefix = rated + (a.gaps ? `，${a.gaps} 项证据不足` : '') + '。';
  const summary = String(a.summary ?? '');
  const body = counts && summary.startsWith(prefix) ? summary.slice(prefix.length) : summary;
  return `<article class="ag-card is-${esc(state)}" data-agent="${esc(a.id)}">
    <div class="ag-head"><span class="ag-dot"></span><span class="ag-name">${esc(a.name)}</span><span class="ag-status">${esc(status)}</span></div>
    <div class="ag-role">${esc(a.role)}${counts ? `<span>${esc(rated)}</span>` : ''}</div>
    ${counts ? renderCounts(counts) : ''}
    ${counts?.split ? `<div class="ag-split">未达标 ${counts.fail} 项：${counts.split}</div>` : ''}
    <div class="ag-body">${counts && list(a.refs).length ? '重点依据：' : ''}${esc(body)}</div>
    <div class="ag-links">${references(a.refs)}</div>${meta ? `<div class="ag-meta">${esc(meta)}</div>` : ''}</article>`;
}

function reviewCard(r) {
  const notes = [engine[r.engine], position[r.position], reasonText(r)];
  const c = r.context || {};
  if (r.kind === 'conflict') notes.push(`初审提议：${verdict[c.proposed]}，记录：${verdict[c.measured]}`);
  if (r.kind === 'missing') notes.push('仅见于基线：' + list(c.ids).join('、'));
  if (r.kind === 'rehearsal' && c.controlsBefore != null) notes.push(`首页控件 ${c.controlsBefore} → ${c.controlsAfter ?? '—'}`);
  if (r.kind === 'rotation') notes.push(c.extended ? '有效期延长' : '有效期未延长', c.issuerChanged ? '签发者变化' : '签发者未变');
  if (r.count > list(r.refs).length) notes.push(`列出 ${r.refs.length}/${r.count} 项重点依据`);
  const refs = [...list(r.refs), ...list(r.peerRefs), ...list(c.refs)];
  return `<li class="ag-review"><div class="ag-head"><strong>${esc(r.label)}</strong><span>${esc(r.ownerName)} → ${esc(r.reviewerName)}</span></div>
    <div class="ag-body">${esc(r.resolution)}</div><div class="ag-meta">${esc(notes.filter(Boolean).join(' · '))}</div>
    ${references(refs)}</li>`;
}

function fallbackDetails(items) {
  const rows = items.filter(item => item.engine === 'rules-fallback');
  if (!rows.length) return '';
  const counts = new Map();
  const lines = rows.map(row => {
    const reason = reasonText(row) || '未记录原因';
    const label = row.reason === '模型超时或不可用' ? '模型调用失败'
      : row.reason === '初审与证据不符，保留报告事实' ? '与证据不符' : reason;
    counts.set(label, (counts.get(label) || 0) + 1);
    const task = row.reviewerName ? `复核 · ${row.ownerName} → ${row.reviewerName} · ${row.label}` : `初审 · ${row.name}`;
    const time = Number.isFinite(row.durationMs) ? ` · ${(row.durationMs / 1000).toFixed(1)} 秒` : '';
    return `<li><strong>${esc(task)}</strong><span>${esc(reason + time)}</span></li>`;
  }).join('');
  const summary = [...counts].sort((a, b) => b[1] - a[1])
    .map(([label, count]) => `${label} ${count} 次`).join(' · ');
  return `<details class="ag-record" data-ag-fallbacks>
    <summary>规则兜底 ${rows.length} 项：<span>${esc(summary)}</span></summary>
    <ul>${lines}</ul></details>`;
}

function renderResult(result, checks) {
  if (!result) return '';
  const agents = list(result.agents);
  const cards = `<div class="ag-grid">${agents.map(a => agentCard(a, checks)).join('')}</div>`;
  if (!result.decision) return `<details class="ag-record"><summary>旧版调查记录 · 未进行两轮复核</summary>
    <p>${esc(result.synthesis?.content)}</p>${cards}</details>`;
  const { decision: d, metrics: m = {} } = result;
  const reviews = list(result.reviews);
  const pending = reviews.filter(r => r.outcome === 'pending');
  const resolved = reviews.filter(r => r.outcome !== 'pending');
  const group = (items, title, open) => items.length ? `<details class="ag-record" ${open ? 'open' : ''}>
    <summary>${title} · ${items.length}</summary><ul>${items.map(reviewCard).join('')}</ul></details>` : '';
  const items = [...agents, ...reviews];
  const adopted = items.filter(item => item.engine === 'llm').length;
  // 旧版未把失败请求计入用量缺失。只统计本轮实际返回用量的调用，不计复用和常规规则处理。
  const metered = items.filter(item => ['llm', 'rules-fallback'].includes(item.engine) && Number.isSafeInteger(item.tokens)).length;
  const unmetered = Math.max(m.unmetered || 0, (m.calls || 0) - metered);
  const meta = [m.calls ? `模型调用 ${m.calls} 次 · 采纳 ${adopted} 次` : '未调用模型', m.reused && `复用 ${m.reused} 组`,
    m.tokens && `已统计 ${m.tokens} tokens`, unmetered && `${unmetered} 次用量未知`, `${(result.durationMs / 1000).toFixed(1)} 秒`];
  const completed = agents.filter(a => a.status === 'done').length;
  const initial = completed === result.done ? `完成 ${completed} 组` : `${esc(result.done)} 组`;
  return `<article class="ag-synthesis" data-committee-decision="${esc(d.status)}">
    <div class="ag-synth-head">${esc(modes[result.mode])}轮检 · ${esc(fmtTime(result.startedAt))} · ${esc(result.version)}</div>
    <h4>${esc(d.label)}</h4><p>初审 ${initial} · 无可评项 ${esc(result.noData)} 组${result.failed ? ` · 未完成 ${esc(result.failed)} 组` : ''} · 复核 ${reviews.length} 项 · 分歧 ${list(result.disagreements).length} 项</p>
    <ul>${list(d.reasons).map(text => `<li>${esc(text)}</li>`).join('')}</ul>
    ${references(result.unassigned)}<div class="ag-meta">原验收：${esc(d.original || '无')} · 默认基线：${esc(d.baselineId || '无')} · ${esc(d.ruleset || '未记录版本')}</div>
    <div class="ag-meta">${esc(meta.filter(Boolean).join(' · '))}</div>
    ${fallbackDetails(items)}</article>
    ${group(pending, '待人工核对', true)}${group(resolved, '已裁定的复核意见', false)}
    <details class="ag-record"><summary>初审记录 · ${agents.length} 组</summary>${cards}</details>`;
}

export function renderInvestigation(report) {
  return `<section class="section committee" data-committee>
    <div class="section-head"><span class="section-index">09</span><h3 class="section-title">调查组</h3>
    <span class="section-desc">独立初审 → 跨组复核 → 发布建议</span></div>
    <div class="ag-toolbar"><select id="ag-mode" aria-label="轮检模式">
      <option value="quick">快速 · 复用未变初审</option><option value="standard" selected>标准 · 重点复核</option>
      <option value="deep">深度 · 增加抽查</option></select>
      <button class="btn-primary" id="run-investigation" type="button">${report.investigation ? '重新轮检' : '启动多智能体轮检'}</button></div>
    <p class="ag-hint">只读本报告与默认基线，不再访问站点。配置 AI 时，快速模式用规则复核，标准和深度分别最多用 AI 复核 3、6 个议题，其余由规则处理。</p>
    <p class="ag-hint" role="status" data-ag-status></p><div data-ag-live></div>
    <div data-ag-result>${renderResult(report.investigation, report.checks)}</div></section>`;
}

const incompatible = '轮检服务与页面版本不匹配。请重启或更新后端服务，再刷新页面重试。';
let activeRun;
export function closeInvestigation() {
  activeRun?.stream?.close();
  activeRun = null;
}

export function bindInvestigation(report) {
  const panel = document.querySelector('[data-committee]');
  const button = panel.querySelector('#run-investigation');
  const mode = panel.querySelector('#ag-mode');
  const status = panel.querySelector('[data-ag-status]');
  const saved = panel.querySelector('[data-ag-result]');
  const live = panel.querySelector('[data-ag-live]');
  panel.addEventListener('click', event => {
    const ref = event.target.closest('[data-evidence-id]');
    if (ref) focusCheck(ref.dataset.evidenceId);
  });
  button.addEventListener('click', async () => {
    closeInvestigation();
    const run = { mode: mode.value };
    activeRun = run;
    button.disabled = mode.disabled = true;
    status.textContent = '正在连接轮检服务…';
    const agents = new Map();
    let finished = 0, count = 0, total = 0;
    function finish(message) {
      if (activeRun !== run) return;
      closeInvestigation();
      status.textContent = message;
      live.replaceChildren();
      button.disabled = mode.disabled = saved.hidden = false;
      button.textContent = report.investigation ? '重新轮检' : '重试轮检';
    }
    function listen(name, handler) {
      run.stream.addEventListener(name, event => {
        if (activeRun !== run) return;
        if (!panel.isConnected) return closeInvestigation();
        let data;
        try { data = JSON.parse(event.data); }
        catch { return finish(`轮检消息格式错误（${name}），请刷新报告后重试。`); }
        try { handler(data); }
        catch { finish(`轮检消息处理失败（${name}），请刷新报告后重试。`); }
      });
    }
    function showAgents() {
      live.innerHTML = `<div class="ag-grid">${[...agents.values()].map(a => agentCard(a, report.checks)).join('')}</div>`;
    }
    // 旧服务即使在浏览器断开后也可能写回旧结果，必须先确认版本再发起轮检。
    try {
      const res = await fetch('/healthz', { cache: 'no-store', signal: AbortSignal.timeout(5000) });
      if (!res.ok) return finish(`轮检服务暂不可用（HTTP ${res.status}），请稍后重试。`);
      const health = await res.json();
      if (activeRun !== run || !panel.isConnected) return;
      if (!String(health.committeeVersion).startsWith('committee-2.')) return finish(incompatible);
    } catch { return finish('无法确认轮检服务版本，请检查连接后重试。'); }
    const params = new URLSearchParams({ reportId: report.id, mode: run.mode });
    try { run.stream = modelSource() === 'rules' ? new EventSource('/api/investigate/stream?' + params)
      : modelStream('/api/investigate/stream', { reportId: report.id, mode: run.mode }); }
    catch { return finish('当前浏览器无法连接轮检服务。'); }
    status.textContent = '正在读取报告…';
    listen('start', data => {
      if (data?.mode !== run.mode || !list(data.specialists).length) return finish(incompatible);
      saved.hidden = true;
      for (const a of data.specialists) agents.set(a.id, a);
      status.textContent = (data.aiEnabled ? 'AI 辅助' : '仅规则') + ` · 独立初审 0/${agents.size}`;
      showAgents();
    });
    listen('agent-start', agent => { agents.set(agent.id, agent); showAgents(); });
    listen('agent-done', agent => {
      agents.set(agent.id, agent);
      status.textContent = `独立初审 ${++finished}/${agents.size}`;
      showAgents();
    });
    listen('review-start', data => { total = data.total; status.textContent = `跨组复核 0/${total}`; });
    listen('review-done', ({ review }) => { status.textContent = `跨组复核 ${++count}/${total} · ${review.label}`; });
    listen('synthesis-start', () => { status.textContent = '正在核对验收规则并保存…'; });
    listen('done', ({ investigation, saved: persisted }) => {
      if (!investigation?.decision?.status || investigation.mode !== run.mode) return finish(incompatible);
      if (investigation.reportId !== report.id) return finish('轮检结果与报告不匹配。');
      saved.innerHTML = renderResult(investigation, report.checks);
      report.investigation = investigation;
      finish(persisted === false ? '本次个人轮检仅在当前报告页面展示，未写入共享历史。' : '本次轮检已保存。点击检查项编号可回看原始依据。');
    });
    listen('failure', data => finish(data.error || '轮检未完成，请重试。'));
    run.stream.onerror = () => finish('轮检连接中断，未更新显示结果。请刷新报告或重试。');
  });
}
