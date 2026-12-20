import { createHash } from 'node:crypto';
import { evidenceOf } from '../coverage.mjs';
import { scopeKey } from '../drift.mjs';
import { SPECIALISTS } from './specialists.mjs';

// 修改角色、模型输入或裁定口径时更新；历史自由文本不作为复用依据。
export const VERSION = 'committee-2.2';
const hash = data => createHash('sha256').update(JSON.stringify(data)).digest('hex');
const list = rows => Array.isArray(rows) ? rows : [];
export const isGap = c => c.evidence === 'unknown' || c.evidence === 'partial';
const rank = c => c.change === 'regressions' ? 0 : c.status === 'fail' ? 1 : isGap(c) ? 2
  : c.delta < 0 ? 3 : c.status === 'warn' ? 4 : c.status === 'pass' ? 5 : 6;

export function prepare(report, model) {
  const changes = new Map();
  for (const key of ['regressions', 'fixed', 'changed', 'coverageChanges']) {
    for (const c of list(report.drift?.[key])) changes.set(c.id, { change: key, delta: c.delta });
  }
  const source = list(report.checks).filter(c => c && typeof c.id === 'string' && c.id);
  const scope = scopeKey(report);
  const roles = SPECIALISTS.map(s => {
    const raw = source.filter(c => s.dimensions.includes(c.dimension)).sort((a, b) => a.id.localeCompare(b.id));
    // 模型只看结构化摘要；原始值、详情、站点和演练快照不进入提示词。
    const checks = raw.map(c => {
      const evidence = evidenceOf(c);
      return { id: c.id, dimension: c.dimension, title: String(c.title || c.id).slice(0, 100), evidence,
        status: evidence === 'scored' ? c.status : 'na', score: evidence === 'scored' ? c.score : null,
        ...changes.get(c.id) };
    }).sort((a, b) => rank(a) - rank(b));
    const scored = checks.filter(c => c.evidence === 'scored');
    const gaps = checks.filter(isGap);
    const verdict = scored.some(c => c.status === 'fail') ? 'fail' : scored.some(c => c.status === 'warn') ? 'warn'
      : !scored.length || gaps.length ? 'na' : 'pass';
    const weights = list(report.dimensions).filter(d => s.dimensions.includes(d.id)).map(d => [d.id, d.weight]).sort();
    const fingerprint = hash([VERSION, scope, report.ruleset, model, s, weights, raw, checks]);
    return { specialist: s, checks, scored, gaps, verdict, fingerprint };
  });
  const assigned = new Set(SPECIALISTS.flatMap(s => s.dimensions));
  return { roles, scope, unassigned: source.filter(c => !assigned.has(c.dimension)).map(c => c.id) };
}

// 仅接受本次提供的检查项。承认意见相左，但绝不允许一个模型改写实测值。
export function validRefs(refs, checks) {
  return Array.isArray(refs) && refs.length >= 1 && refs.length <= 3 && new Set(refs).size === refs.length
    && refs.every(id => checks.some(c => c.id === id && (c.evidence === 'scored' || isGap(c))));
}

export function supports(verdict, refs, checks) {
  return validRefs(refs, checks) && checks.some(c => refs.includes(c.id) && (verdict === 'na' ? isGap(c) : c.status === verdict));
}

export function describe(c) {
  const state = isGap(c) ? (c.evidence === 'partial' ? '部分覆盖' : '未验证')
    : ({ fail: '失败', warn: '偏弱', pass: '通过' }[c.status] || '不计分');
  const change = ({ regressions: '新增失败', fixed: '已恢复', coverageChanges: '覆盖变化', changed: '分值或状态变化' })[c.change];
  return `${c.title}：${state}${change ? '（' + change + '）' : ''}`;
}

export function summarize(row, refs) {
  const { checks, scored, gaps } = row;
  if (!checks.length) return '报告中没有该组检查记录。';
  if (!scored.length && !gaps.length) return `${checks.length} 项仅供参考或不适用，不据此判定通过。`;
  const sample = `${scored.length}/${checks.length} 项已评分` + (gaps.length ? `，${gaps.length} 项证据不足` : '');
  return sample + '。' + refs.map(id => describe(checks.find(c => c.id === id))).join('；');
}

// 跨组复核只核对既有事实，不因两组分数不同就推断存在冲突。
const peer = { transport: 'dns', browser: 'privacy', exposure: 'discover', dns: 'transport', mail: 'dns',
  edge: 'perf', perf: 'edge', supply: 'browser', privacy: 'cookie', discover: 'exposure', cookie: 'privacy' };
export function reviewAgenda(report, rows, agents, mode, history) {
  const agenda = [];
  function add(row, kind, label, checks, priority, context) {
    const owner = row.specialist.id;
    const reviewer = peer[owner];
    const active = c => c.evidence === 'scored' || isGap(c);
    const focus = checks.filter(active);
    const sample = focus.slice(0, 3);
    const refs = sample.map(c => c.id);
    // 缺口只核对本议题样本，其他复核还需要初审引用和相邻组证据。
    let evidence = sample;
    if (kind !== 'gap') {
      const primary = agents.find(a => a.id === owner);
      const needed = new Set([...refs, ...primary.refs, ...(primary.objection?.refs || [])]);
      const related = rows.find(r => r.specialist.id === reviewer).checks;
      evidence = [...row.checks.filter(c => needed.has(c.id)), ...related.filter(active).slice(0, 2)];
    }
    agenda.push({ id: `${owner}-${kind}`, owner, reviewer, kind, label, refs, count: focus.length, evidence, priority, context });
  }
  for (const [index, row] of rows.entries()) {
    const agent = agents[index];
    if (agent.objection) add(row, 'conflict', '初审意见与报告不符', row.checks, 0, agent.objection);
    if (history.get(agent.id)?.disputed) add(row, 'revisit', '上次复核仍有异议', row.checks, 0);
    const regressions = row.checks.filter(c => c.change === 'regressions');
    if (regressions.length) add(row, 'regression', '新增失败需核对', regressions, 1);
    if (agent.id === 'supply' && ['impact', 'partial', 'unavailable'].includes(report.rehearsal?.status)) {
      const { status, blocked, missing, baseline, simulated } = report.rehearsal;
      add(row, 'rehearsal', status === 'impact' ? '演练显示首页受影响' : '演练样本不完整', row.checks, 1,
        { status, blocked, missing, controlsBefore: baseline?.controls, controlsAfter: simulated?.controls });
    }
    if (agent.id === 'transport' && report.drift?.rotation) {
      const { extended, issuerChanged } = report.drift.rotation;
      add(row, 'rotation', '证书更换需核对', row.checks, 2, { extended, issuerChanged });
    }
    const missing = list(report.drift?.coverageChanges).filter(c => c.afterEvidence === 'missing' && agent.dimensions.includes(c.dimension));
    if (missing.length) add(row, 'missing', `基线中的 ${missing.length} 项本次缺失`, [], 1, { ids: missing.map(c => c.id) });
    if (row.gaps.length) add(row, 'gap', `${row.gaps.length} 项证据不完整`, row.gaps, 2);
    const decline = row.checks.filter(c => c.delta < 0 && c.change === 'changed');
    if (decline.length) add(row, 'decline', '可比项降分', decline, 2);
    const existing = row.scored.filter(c => c.status === 'fail' && !regressions.includes(c) && !decline.includes(c));
    if (existing.length) add(row, 'failure', `${existing.length} 项现有失败需核对`, existing, 2);
    if (mode === 'deep' && !agenda.some(item => item.owner === agent.id) && row.scored.length) {
      add(row, 'sample', '独立抽查主审依据', row.scored, 3);
    }
  }
  return agenda.sort((a, b) => a.priority - b.priority);
}

export function decide(report, reviews, unassigned) {
  const release = report.acceptance;
  const manual = reviews.filter(r => r.outcome === 'pending');
  const notices = [];
  if (manual.length) notices.push(`${manual.length} 个议题待人工核对。`);
  if (unassigned.length) notices.push(`${unassigned.length} 项未分派，不据此判断通过。`);
  if (!release) notices.push('旧报告没有发布验收结论。');
  if (release?.status === 'pass') {
    const scored = list(report.checks).filter(c => evidenceOf(c) === 'scored');
    if (!scored.length) notices.push('缺少可评分的检查记录。');
    if (scored.some(c => c.status === 'fail')) notices.push('仍有已记录的失败项，请核对验收依据。');
    if (!report.drift?.sameRules || !report.drift.scoreComparable) notices.push('缺少可比基线。');
  }
  const needsReview = !release || (release.status === 'pass' && notices.length > 0);
  return { status: needsReview ? 'review' : release.status, label: needsReview ? '需人工复核' : release.label,
    reasons: [...list(release?.reasons), ...notices], baselineId: report.drift?.previousId || null,
    original: release?.label || null, ruleset: report.ruleset || null };
}
