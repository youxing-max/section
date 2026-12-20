import { scopeNotes } from './report-facts.js';

export const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export const fmtTime = (iso) => {
  const d = new Date(iso);
  const pad = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
};

const evidenceLabels = { scored: '已评分', na: '不适用', info: '信息项', unknown: '未验证', partial: '部分覆盖', missing: '缺项' };
export const evidenceLabel = c => evidenceLabels[c.evidence] || (c.status === 'na' ? '未计分' : '已评分');
const rehearsalLabels = { impact: '有明显影响', partial: '需人工复核', stable: '首页未见明显损失', no_dependencies: '未观察到站外依赖', unavailable: '未完成' };
const unavailable = { NO_CHROME: '当前环境未安装可用的 Chrome。', BROWSER_BUSY: '浏览器忙，请稍后再试。',
  BROWSER_TIMEOUT: '录制或回放超时。', LOAD_TIMEOUT: '页面加载超时。', NOT_HTML: '仅 HTML 页面可以演练。',
  PAGE_CHANGED: '主文档或站点范围发生变化。', NO_MIME: '缺少内容类型。', NAVIGATION_FAILED: '页面未能成功加载。' };

function renderCoverage(report) {
  const c = report.coverage;
  if (!c) return '<article><h3>报告覆盖率</h3><p>旧版报告未记录覆盖率。请再次体检以建立基线。</p></article>';
  const gaps = report.checks.filter(i => ['unknown', 'partial'].includes(i.evidence));
  const details = gaps.length ? `<details><summary>查看 ${gaps.length} 项证据缺口</summary><ul>${gaps.map(i =>
    `<li><button type="button" data-gap="${esc(i.id)}">${esc(i.title)}</button> · ${evidenceLabel(i)}：${esc(i.detail || i.value || '未取得样本')}</li>`).join('')}</ul></details>` : '';
  return `<article class="coverage-panel"><h3>报告覆盖率 <b>${c.percent == null ? '—' : esc(c.percent) + '%'}</b></h3>
    <div class="coverage-track" aria-hidden="true"><i style="width:${Number(c.percent) || 0}%"></i></div>
    <p>可评估 ${esc(c.eligible)} 项，已评分 ${esc(c.scored)} 项。未验证 ${esc(c.unknown)} 项，部分覆盖 ${esc(c.partial)} 项。</p>
    <p>不计入分母：${esc(c.na)} 项不适用，${esc(c.info)} 项仅供参考。</p>
    <p>计分维度 ${esc(c.activeDimensions)}/${esc(c.totalDimensions)} · 参与权重 ${esc(c.activeWeight)}/${esc(c.totalWeight)} · ${esc(report.ruleset)}</p>
    ${details}</article>`;
}

function releaseSummary(d, acceptance) {
  if (!acceptance) return '<p>旧版报告没有上线验收结论。</p>';
  const rows = [];
  if (d) {
    for (const [items, label] of [[d.regressions, '新增失败'], [d.fixed, '已修复'], [d.changed, '分值变化']]) {
      for (const c of items || []) rows.push(`<li>${label} · ${esc(c.title)}：${esc(c.prevValue ?? '—')} → ${esc(c.currValue ?? '—')}</li>`);
    }
    for (const c of d.coverageChanges || []) {
      const msg = c.beforeEvidence === c.afterEvidence ? '权重或维度变更' : `${evidenceLabels[c.beforeEvidence]} → ${evidenceLabels[c.afterEvidence]}`;
      rows.push(`<li>覆盖变化 · ${esc(c.title)}：${msg}</li>`);
    }
    if (d.rotation) rows.push(`<li>证书已更换 · ${d.rotation.issuerChanged ? '签发者变化' : '签发者未变'} · 到期日 ${esc(d.rotation.previousExpiry)} → ${esc(d.rotation.currentExpiry)}</li>`);
  }
  const delta = d?.scoreDelta;
  const score = Number.isFinite(delta) ? `总分 ${delta >= 0 ? '+' : ''}${delta}` : '总分不可比';
  return `<h3>上线变更验收 <b class="verdict-${esc(acceptance.status)}">${esc(acceptance.label)}</b></h3>
    ${d ? `<p>对比 ${esc(fmtTime(d.previousAt))} · 可比 ${esc(d.comparable)} 项 · ${score}</p><p>${esc(d.headline)}</p>` : ''}
    ${acceptance.reasons.map(s => `<p>${esc(s)}</p>`).join('')}
    ${rows.length ? `<details><summary>查看变更明细</summary><ul>${rows.join('')}</ul></details>` : ''}`;
}

function renderRehearsal(r) {
  if (!r) return '';
  const result = r.baseline && r.simulated;
  const metrics = [['text', '可见字数'], ['controls', '可见控件'], ['images', '已加载图片'], ['errors', '脚本异常']];
  return `<article class="rehearsal-panel"><h3>第三方断供演练 <b class="verdict-${esc(r.status)}">${esc(rehearsalLabels[r.status] || '未完成')}</b></h3>
    ${result ? `<p>同一份首页快照，两次离线回放。按根域近似划分站外资源，第二次拒绝所有站外请求。</p>
      <table><thead><tr><th>首页指标</th><th>对照</th><th>断供</th><th>变化</th></tr></thead><tbody>
      ${metrics.map(([key, label]) => { const diff = r.simulated[key] - r.baseline[key];
        return `<tr><th scope="row">${label}</th><td>${esc(r.baseline[key])}</td><td>${esc(r.simulated[key])}</td><td>${diff > 0 ? '+' : ''}${diff}</td></tr>`; }).join('')}
       </tbody></table><p>拦截 ${esc(r.blocked)} 次 · 快照未匹配 ${esc(r.missing)} 次 · 对照组站外主机 ${r.hosts.length} 个${r.hosts.length ? '：' + esc(r.hosts.join('、')) : ''}</p>` : ''}
    <p>${esc(r.reasons?.join('') || unavailable[r.reason] || '没有取得可回放的完整样本。')}</p></article>`;
}

export function renderAssurance(report) {
  const notes = scopeNotes(report);
  return `<section class="assurance" data-sec="acceptance" aria-label="报告覆盖率与上线变更验收">
    ${notes.length ? `<aside class="scope-note"><strong>页面范围 · 站点首页</strong><span>${esc(notes.join(''))}</span></aside>` : ''}
    ${renderCoverage(report)}
    <article><div data-release aria-live="polite">${releaseSummary(report.drift, report.acceptance)}</div>
    ${report.id && report.drift && report.ruleset ? '<button type="button" data-baselines>更换对比基线</button>' : ''}</article>
    ${renderRehearsal(report.rehearsal)}</section>`;
}

export function focusCheck(id) {
  const input = document.getElementById('check-search');
  if (!input) return;
  input.value = id;
  input.dispatchEvent(new Event('input'));
  input.focus({ preventScroll: true });
  input.scrollIntoView({ block: 'center', behavior: 'smooth' });
}

export function bindAssurance(report, { root = document, request = fetch, onCheck = focusCheck } = {}) {
  const panel = root.querySelector('.assurance');
  panel.querySelectorAll('[data-gap]').forEach(button => button.addEventListener('click', () => onCheck(button.dataset.gap)));
  const change = panel.querySelector('[data-baselines]');
  if (!change) return;
  change.addEventListener('click', async () => {
    change.disabled = true;
    try {
      const res = await request('/api/history?domain=' + encodeURIComponent(report.apex || report.hostname));
      if (!res.ok) throw new Error();
      const { history } = await res.json();
      const choices = history.filter(h => h.id !== report.id && h.target === report.target && Boolean(h.deepScan) === Boolean(report.deepScan)
        && h.createdAt <= report.createdAt);
      const picker = document.createElement('select');
      picker.setAttribute('aria-label', '选择历史报告作为基线');
      picker.add(new Option('默认 · 上次同源同模式体检', ''));
      for (const h of choices) if (h.id !== report.drift.previousId) picker.add(new Option(fmtTime(h.createdAt) + ' · ' + (h.score ?? '—') + ' 分 · ' + h.id.slice(-6), h.id));
      if (picker.length === 1) { change.textContent = '暂无其他可选基线'; return; }
      const note = document.createElement('p');
      const hint = '仅切换当前视图，不改变原报告和导出。';
      note.textContent = hint;
      change.replaceWith(picker, note);
      picker.addEventListener('change', async () => {
        picker.disabled = true;
        const view = panel.querySelector('[data-release]');
        try {
          note.textContent = hint;
          if (!picker.value) { view.innerHTML = releaseSummary(report.drift, report.acceptance); return; }
          const res = await request('/api/report/' + encodeURIComponent(report.id) + '/compare?with=' + encodeURIComponent(picker.value));
          if (!res.ok) throw new Error();
          const { comparison } = await res.json();
          if (!comparison.drift || !comparison.acceptance) throw new Error();
          view.innerHTML = releaseSummary(comparison.drift, comparison.acceptance);
        } catch {
          picker.value = '';
          view.innerHTML = releaseSummary(report.drift, report.acceptance);
          note.textContent = '该基线暂不可用，已还原默认对比。';
        } finally { picker.disabled = false; }
      });
    } catch { change.textContent = '读取失败，重试'; change.disabled = false; }
  });
}
