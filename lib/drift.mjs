import { evidenceOf } from './coverage.mjs';

// 历史桶仍按根域保存；打分和发布验收严格按协议、主机、端口及检查模式对齐。
export function scopeKey(report) {
  try {
    const url = new URL(report.target || 'https://' + report.hostname);
    if (!['https:', 'http:'].includes(url.protocol) || (!report.target && !report.hostname)) return null;
    return url.origin + (report.deepScan ? '|deep' : '|standard');
  } catch { return null; }
}

const index = report => new Map((report.checks || []).filter(c => c?.id).map(c => [c.id, c]));
const weights = report => JSON.stringify((report.dimensions || []).map(d => [d.id, d.weight]).sort());
const summary = ({ id, hostname, score, grade, createdAt }) => ({ id, hostname, score, grade, createdAt });

export function diffReports(previous, current) {
  if (!previous || !scopeKey(current) || scopeKey(previous) !== scopeKey(current)) return null;
  const before = index(previous), after = index(current);
  const sameRules = Boolean(previous.ruleset) && previous.ruleset === current.ruleset && weights(previous) === weights(current);
  const regressions = [], fixed = [], changed = [], coverageChanges = [];
  let comparable = 0;
  for (const id of new Set([...before.keys(), ...after.keys()])) {
    const a = before.get(id), b = after.get(id);
    const from = evidenceOf(a), to = evidenceOf(b);
    const item = { id, title: (b || a).title, dimension: (b || a).dimension,
      from: a?.status, to: b?.status, prevValue: a?.value, currValue: b?.value };
    if (from !== to || (a && b && (a.dimension !== b.dimension || a.weight !== b.weight))) {
      coverageChanges.push({ ...item, beforeEvidence: from, afterEvidence: to });
      continue;
    }
    if (!sameRules || from !== 'scored') continue;
    comparable++;
    item.delta = b.score - a.score;
    if (b.status === 'fail' && a.status !== 'fail') regressions.push(item);
    else if (b.status === 'pass' && a.status !== 'pass') fixed.push(item);
    else if (b.status !== a.status || item.delta !== 0) changed.push(item);
  }
  const scoreComparable = sameRules && comparable > 0 && !coverageChanges.length
    && Number.isFinite(previous.score) && Number.isFinite(current.score);
  const scoreDelta = scoreComparable ? current.score - previous.score : null;
  const oldCert = previous.meta?.cert, newCert = current.meta?.cert;
  const rotation = oldCert?.fingerprint && newCert?.fingerprint && oldCert.fingerprint !== newCert.fingerprint
    ? { previousExpiry: oldCert.validTo, currentExpiry: newCert.validTo,
        issuerChanged: oldCert.issuer !== newCert.issuer, extended: Date.parse(newCert.validTo) > Date.parse(oldCert.validTo) } : null;
  const headline = !sameRules ? '评分规则发生变化，请重新建立基线'
    : [regressions.length && regressions.length + ' 项新增失败', fixed.length && fixed.length + ' 项修复',
      changed.length && changed.length + ' 项分值或状态变化', coverageChanges.length && coverageChanges.length + ' 项覆盖变化',
      rotation && '证书已更换'].filter(Boolean).join(' · ') || (comparable ? '可比项未见分值或状态变化' : '没有可比的检查项');
  return { previousId: previous.id, previousAt: previous.createdAt, previousScore: previous.score, currentScore: current.score,
    sameRules, scoreComparable, scoreDelta, comparable, regressions, fixed, changed, coverageChanges, rotation,
    headline, hasDrift: regressions.length > 0 };
}

// 发布建议只判断相对变化，不把初次检测或不可比的数据判为验收通过。
export function acceptanceFor(report, drift) {
  const reasons = [];
  const fails = report.checks.filter(c => c?.status === 'fail' && evidenceOf(c) === 'scored');
  const critical = fails.filter(c => ['tls_version', 'tls_cert_days', 'tls_chain', 'https_redirect'].includes(c.id));
  const impact = report.rehearsal?.status === 'impact';
  if (critical.length) reasons.push('关键传输检查失败：' + critical.map(c => c.title).join('、'));
  if (drift?.regressions.length) reasons.push('新增失败：' + drift.regressions.map(c => c.title).join('、'));
  if (impact) reasons.push('断供演练出现明显内容或控件损失，请检查降级方案。');
  if (reasons.length) return { status: 'hold', label: '建议暂停发布', reasons };
  if (!Number.isFinite(report.score)) reasons.push('没有可评分数据。');
  if (drift && !drift.sameRules) reasons.push('规则版本或权重不同。');
  else if (drift && !drift.scoreComparable) reasons.push('检查范围或可评分项变化，不比较总分。');
  if (drift?.changed.some(c => c.delta < 0)) reasons.push('已有检查出现降分。');
  if (fails.length) reasons.push('仍有 ' + fails.length + ' 项失败。');
  if (report.coverage?.unknown || report.coverage?.partial) reasons.push('部分检查未验证或仅覆盖样本。');
  if (['partial', 'unavailable'].includes(report.rehearsal?.status)) reasons.push('断供演练缺少完整样本。');
  if (drift?.rotation && (!drift.rotation.extended || drift.rotation.issuerChanged)) reasons.push('证书更换，需核对有效期与签发者。');
  if (!drift) reasons.push('没有同源同模式的历史报告，本次作为基线。');
  if (reasons.length) return { status: !drift && Number.isFinite(report.score) ? 'baseline' : 'review', label: !drift && Number.isFinite(report.score) ? '首次基线' : '需人工复核', reasons };
  return { status: 'pass', label: '未见新增回归', reasons: ['仅对本次可比检查负责，不代表所有业务流程可用。'] };
}

export function compareReports(a, b) {
  const drift = diffReports(a, b);
  const old = index(a);
  const rows = Array.from(index(b).values(), c => {
    const prev = old.get(c.id);
    const ok = drift?.sameRules && evidenceOf(prev) === 'scored' && evidenceOf(c) === 'scored'
      && prev.weight === c.weight && prev.dimension === c.dimension;
    return { id: c.id, title: c.title, dimension: c.dimension, a: prev?.score ?? null, b: c.score,
      bStatus: c.status, delta: ok ? c.score - prev.score : null };
  });
  return { a: summary(a), b: summary(b), scoreDelta: drift?.scoreDelta ?? null, rows, drift,
    acceptance: drift ? acceptanceFor(b, drift) : null,
    dimensions: (b.dimensions || []).map(d => ({ id: d.id, name: d.name,
      a: a.dimensions?.find(x => x.id === d.id)?.score ?? null, b: d.score })) };
}

export function verification(before, after, ids) {
  const a = index(before), b = index(after);
  const drift = diffReports(before, after);
  const verified = [], alreadyPassed = [], stillFailing = [], unverified = [], gone = [];
  for (const id of new Set(ids)) {
    const prev = a.get(id), c = b.get(id);
    if (!c) { gone.push(id); continue; }
    const item = { id, title: c.title, before: prev?.status, after: c.status, value: c.value, detail: c.detail };
    if (!drift?.sameRules || evidenceOf(prev) !== 'scored' || evidenceOf(c) !== 'scored'
        || prev.weight !== c.weight || prev.dimension !== c.dimension) unverified.push(item);
    else if (c.status !== 'pass') stillFailing.push(item);
    else if (prev.status === 'pass') alreadyPassed.push(item);
    else verified.push(item);
  }
  return { ok: true, beforeScore: before.score, afterScore: after.score, delta: drift?.scoreDelta ?? null,
    verified, alreadyPassed, stillFailing, unverified, gone, reportId: after.id, checkedAt: after.createdAt,
    acceptance: drift ? acceptanceFor(after, drift) : null };
}
