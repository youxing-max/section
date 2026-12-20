// lib/export.mjs —— 报告导出：Markdown / 纯文本
import { scopeNotes, failureSplit } from '../public/report-facts.js';
const TONE_CN = { excellent: '优秀', healthy: '健康', fair: '良好', watch: '亚健康', critical: '高危', unknown: '无法评分' };

const statusMark = (s) => ({ pass: '✅', warn: '⚠️', fail: '❌', na: '➖' }[s] || '➖');

export function toMarkdown(report) {
  const lines = [];
  lines.push('# ' + report.hostname + ' · 上线体检报告');
  lines.push('');
  lines.push('> ' + report.diagnosis.headline);
  lines.push('');
  lines.push('页面范围：站点首页，不包含指定文档或登录后内容。' + scopeNotes(report).join(''), '');
  lines.push('| 项目 | 值 |');
  lines.push('| --- | --- |');
  lines.push('| 总分 | **' + (report.score ?? '—') + ' / 100**（' + report.grade + ' · ' + TONE_CN[report.tone] + '） |');
  lines.push('| 体检时间 | ' + report.createdAt + ' |');
  lines.push('| 检查项 | ' + report.checks.length + ' 项（通过 ' + report.stats.pass + ' / 偏弱 ' + report.stats.warn + ' / 未达标 ' + report.stats.fail + ' / 未计分 ' + report.stats.na + '） |');
  const split = failureSplit(report.checks, report.stats.fail);
  if (split) lines.push('| 未达标构成 | ' + split + ' |');
  lines.push('| 技术栈 | ' + (((report.stack && report.stack.stack) || []).join(' / ') || '未识别') + ' |');
  lines.push('| 修复后预估 | ' + (report.projectedScore ?? '—') + ' 分 |');
  if (report.coverage) {
    const c = report.coverage;
    lines.push('| 规则版本 | ' + report.ruleset + ' |');
    lines.push('| 报告覆盖率 | ' + (c.percent == null ? '—' : c.percent + '%') + '（已评分 ' + c.scored + '/' + c.eligible + '，未验证 ' + c.unknown + '，部分覆盖 ' + c.partial + '） |');
    lines.push('| 分母以外 | 不适用 ' + c.na + '，信息项 ' + c.info + ' |');
    lines.push('| 参与计分 | ' + c.activeDimensions + '/' + c.totalDimensions + ' 维度，权重 ' + c.activeWeight + '/' + c.totalWeight + ' |');
  }
  if (report.acceptance) {
    lines.push('', '## 上线变更验收 · ' + report.acceptance.label, '');
    for (const reason of report.acceptance.reasons) lines.push('- ' + reason);
  }
  if (report.rehearsal) {
    const r = report.rehearsal;
    const labels = { impact: '有明显影响', partial: '需人工复核', unavailable: '未完成', stable: '首页未见明显损失', no_dependencies: '未观察到站外依赖' };
    lines.push('', '## 第三方断供演练 · ' + (labels[r.status] || '未完成'), '');
    if (r.baseline && r.simulated) {
      lines.push('| 首页指标 | 对照 | 断供 |', '| --- | --- | --- |');
      for (const [key, title] of Object.entries({ text: '可见字数', controls: '可见控件', images: '已加载图片', errors: '脚本异常' })) {
        lines.push('| ' + title + ' | ' + r.baseline[key] + ' | ' + r.simulated[key] + ' |');
      }
      lines.push('', '同一快照离线回放，拦截 ' + r.blocked + ' 次，快照未匹配 ' + r.missing + ' 次。');
    }
    lines.push('', r.reasons?.join('') || '本次没有取得有效的演练结果（' + (r.reason || 'NO_SAMPLE') + '）。');
  }
  const result = report.investigation;
  if (result?.decision) {
    const { decision, reviews, metrics } = result;
    lines.push('', '## 调查组轮检 · ' + decision.label, '',
      `版本 ${result.version} · 默认基线 ${decision.baselineId || '无'} · 原验收 ${decision.original || '无'} · 初审 ${result.done}/${result.total} 组 · 复核 ${reviews.length} 项 · 分歧 ${result.disagreements.length} 项`,
      `模型调用 ${metrics.calls} 次 · 复用 ${metrics.reused} 组 · 规则兜底 ${metrics.fallbacks} 次`, '');
    for (const reason of decision.reasons) lines.push('- ' + reason);
    for (const r of reviews) {
      const refs = [...new Set([...r.refs, ...(r.peerRefs || []), ...(r.context?.refs || [])])];
      const evidence = refs.length ? '；依据：' + refs.join('、') : '';
      lines.push(`- ${r.ownerName} → ${r.reviewerName}：${r.label}；${r.resolution}${evidence}`);
    }
    if (result.unassigned.length) lines.push('- 未分派：' + result.unassigned.join('、'));
  }
  lines.push('');
  lines.push('## 诊断');
  lines.push('');
  for (const p of report.diagnosis.paragraphs) {
    lines.push(p);
    lines.push('');
  }
  if (report.attack && report.attack.active.length > 0) {
    lines.push('## 攻击路径推演');
    lines.push('');
    lines.push('> ' + report.attack.headline);
    lines.push('');
    for (const chain of report.attack.active) {
      lines.push('### [' + chain.severity.toUpperCase() + '] ' + chain.name);
      lines.push('');
      lines.push('「' + chain.tagline + '」');
      lines.push('');
      lines.push('**最终影响**：' + chain.impact);
      lines.push('');
      chain.steps.forEach((s, i) => lines.push((i + 1) + '. **' + s.who + '** — ' + s.what));
      lines.push('');
      lines.push('**断点**（修任意一个即可断链）：');
      for (const b of chain.breakpoints) lines.push('- ' + b.title + '：' + b.how);
      lines.push('');
    }
  }

  if (report.csp && report.csp.directives && report.csp.directives.length) {
    lines.push('## CSP 策略求解');
    lines.push('');
    lines.push('> ' + report.csp.strictness.note);
    lines.push('');
    lines.push('```');
    lines.push(report.csp.policy);
    lines.push('```');
    lines.push('');
    if (report.csp.breaking.length) {
      lines.push('会破坏：');
      for (const b of report.csp.breaking) lines.push('- ' + b.detail);
      lines.push('');
    }
  }

  if (report.compliance && report.compliance.length) {
    lines.push('## 合规差距');
    lines.push('');
    lines.push('| 框架 | 符合率 | 结论 |');
    lines.push('| --- | --- | --- |');
    for (const fw of report.compliance) {
      lines.push('| ' + fw.name + ' | ' + (fw.overall === null ? '—' : fw.overall + '%') + ' | ' + fw.level + ' |');
    }
    lines.push('');
  }

  lines.push('## 维度评分（' + report.dimensions.length + ' 项）');
  lines.push('');
  lines.push('| 维度 | 分数 | 实际权重 | 通过 | 偏弱 | 未达标 |');
  lines.push('| --- | --- | --- | --- | --- | --- |');
  for (const d of report.dimensions) {
    lines.push('| ' + d.name + ' | ' + (d.score === null ? 'N/A' : d.score) + ' | ' + (d.effectiveWeight ?? (d.score === null ? 0 : d.weight)) + '% | ' + d.counts.pass + ' | ' + d.counts.warn + ' | ' + d.counts.fail + ' |');
  }
  lines.push('');
  lines.push('## 修复优先级');
  lines.push('');
  report.diagnosis.topPriorities.forEach((p, i) => {
    lines.push('### ' + (i + 1) + '. ' + p.title + '（' + p.effort + '，预计 +' + p.points + ' 分）');
    lines.push('');
    lines.push(p.detail);
    lines.push('');
    if (p.fix) {
      lines.push('```' + (p.fix.lang || ''));
      lines.push(p.fix.code);
      lines.push('```');
      lines.push('');
    }
  });
  lines.push('## 全部检查项');
  lines.push('');
  for (const d of report.dimensions) {
    lines.push('### ' + d.name);
    lines.push('');
    for (const c of d.items) {
      const kind = c.status === 'fail' && Number.isFinite(c.score) ? (c.score === 0 ? '未达标 · 零分' : `未达标 · 部分得分 ${c.score}`)
        : { partial: '部分覆盖', unknown: '未验证', info: '信息项', na: '不适用' }[c.evidence];
      lines.push('- ' + statusMark(c.status) + ' **' + c.title + '**' + (kind ? '（' + kind + '）' : '') + (c.value ? ' — `' + String(c.value).slice(0, 60) + '`' : ''));
      if (c.detail) lines.push('  ' + c.detail);
    }
    lines.push('');
  }
  if (report.drift) {
    lines.push('## 与上次相比');
    lines.push('');
    const d = report.drift;
    const delta = Number.isFinite(d.scoreDelta) ? (d.scoreDelta >= 0 ? '+' : '') + d.scoreDelta + ' 分' : '总分不可比';
    lines.push(d.headline + '（' + delta + '）');
    if (d.previousAt) lines.push('', '基线：' + d.previousAt + ' · ' + d.previousId);
    for (const change of d.coverageChanges || []) lines.push('- 覆盖变化：' + change.title);
    if (d.rotation) lines.push('- 证书已更换，到期日：' + d.rotation.previousExpiry + ' → ' + d.rotation.currentExpiry);
    lines.push('');
    for (const r of report.drift.regressions) lines.push('- ❌ 回归：' + r.title);
    for (const f of report.drift.fixed) lines.push('- ✅ 已修复：' + f.title);
    lines.push('');
  }
  lines.push('---');
  lines.push('');
  lines.push('剖面 · SECTION · 仅依据本次观察范围，不能替代业务验收');
  return lines.join('\n');
}
