import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreReport } from '../lib/audit.mjs';
import { answerQuestion } from '../lib/advise.mjs';
import { checkExecution } from '../lib/checks-exec.mjs';
import { acceptanceFor, compareReports, diffReports, verification } from '../lib/drift.mjs';

const target = 'https://app.example.test';
const check = (id, score = 100, extra = {}) => ({
  id, title: id, dimension: 'transport', weight: 1, score,
  status: score === 100 ? 'pass' : score >= 60 ? 'warn' : 'fail', ...extra,
});
const report = (...checks) => ({ target, ...scoreReport(checks) });
const ids = rows => rows.map(row => row.id);

test('上线问答复用正式验收并说明结论边界', () => {
  const good = report(check('normal'));
  const comparable = diffReports(good, good);
  const blocked = { ...good, rehearsal: { status: 'impact' } };
  const missing = report(check('incomplete', null, { evidence: 'unknown' }));
  const cases = [
    [blocked, comparable, 'hold'],
    [missing, diffReports(good, missing), 'review'],
    [good, null, 'baseline'],
    [good, comparable, 'pass'],
  ];
  for (const [entry, drift, status] of cases) {
    const acceptance = acceptanceFor(entry, drift);
    assert.equal(acceptance.status, status);
    for (const question of [
      '现在能不能上线？',
      '分数很高，为什么还是不能发布？',
      '分数很高，为什么不建议上线？',
      '分数已经够了，为什么不能直接对外发布？',
      '是否建议现在正式上线？',
      '评分已经够了，是否 建议 现在 正式 上线？',
      '分数很高，为什么不能 直接 对外 发布？',
    ]) {
      const { answer } = answerQuestion({ ...entry, acceptance }, question);
      assert.ok(answer.includes(acceptance.label), `${status}: ${question} → ${answer}`);
      assert.ok(acceptance.reasons.every(reason => answer.includes(reason)));
      assert.doesNotMatch(answer, /^可以上线/);
    }
  }
  assert.match(answerQuestion(good, '现在可以上线吗？').answer, /没有正式验收结论/);
  assert.match(answerQuestion(good, '为什么是这个分数？').answer, /总分/);
  assert.match(answerQuestion(good, '上线前的总体分数是怎么算的？').answer, /总分/);
  assert.match(answerQuestion(good, '上线后评分下降怎么办？').answer, /总分/);
});

test('部分证据清除旧分数和修复项；信息和不适用项不进入覆盖率分母', () => {
  const r = report(check('ok', 100, { weight: 3 }), check('zero', 0),
    check('sample', 0, { evidence: 'partial', fix: 'old' }), check('missing', NaN),
    check('note', 100, { evidence: 'info' }), { id: 'cookie_present', status: 'na' });
  assert.equal(r.score, 75);
  assert.equal(r.dimensions.find(d => d.id === 'transport').effectiveWeight, 100);
  assert.deepEqual(ids(r.quickWins), ['zero']);
  assert.equal(r.projectedScore, 100);
  const { status, score, fix } = r.checks.find(c => c.id === 'sample');
  assert.deepEqual([status, score, fix], ['na', null, null]);
  const { scored, partial, unknown, info, na, eligible, percent } = r.coverage;
  assert.deepEqual([scored, partial, unknown, info, na, eligible, percent], [2, 1, 1, 1, 1, 4, 50]);
});

test('浏览器不可用与非 HTML 保留相同七项，均不误判为零分或通过', () => {
  const unknown = report(...checkExecution({}, { reason: 'NO_CHROME' }));
  const na = report(...checkExecution({}, { reason: 'NOT_HTML' }));
  assert.equal(new Set(ids(unknown.checks)).size, 7);
  assert.deepEqual(ids(na.checks), ids(unknown.checks));
  assert.equal(unknown.coverage.unknown, 7);
  assert.equal(unknown.coverage.percent, 0);
  assert.equal(na.coverage.na, 7);
  assert.equal(na.coverage.percent, null);
  for (const r of [unknown, na]) {
    assert.equal(r.score, null);
    assert.equal(r.tone, 'unknown');
    assert.equal(acceptanceFor(r, null).status, 'review');
  }
});

test('截断只影响网络证据；缺失计数不能按零处理', () => {
  const sample = { ok: true, requests: [{ type: 'Document', url: target }], pageState: { nodes: 1 } };
  const rows = extra => checkExecution({ apex: 'example.test' }, { ...sample, ...extra });
  assert.deepEqual(ids(rows({ setCookieCount: 0 }).filter(c => c.score === 100)),
    ['exec_third_party', 'exec_dom_real', 'exec_cookies', 'exec_supply']);
  assert.equal(rows({}).find(c => c.id === 'exec_cookies').evidence, 'unknown');
  const truncated = rows({ truncated: true, setCookieCount: 0 });
  assert.deepEqual(ids(truncated.filter(c => c.score !== null)), ['exec_dom_real']);
  assert.equal(truncated.find(c => c.id === 'exec_csp_runtime').evidence, 'na');
});

test('同源同模式才可验收，规则或维度权重变化需复核', () => {
  const a = report(check('a'));
  assert.equal(acceptanceFor(a, null).status, 'baseline');
  assert.equal(compareReports(a, { ...a, target: target + ':443/page' }).acceptance.status, 'pass');
  for (const change of [{ deepScan: true }, { target: target + ':444' },
    { target: 'http://app.example.test' }, { target: 'https://other.example.test' }]) {
    assert.equal(compareReports(a, { ...a, ...change }).acceptance, null);
  }
  const b = report(check('a', 0));
  for (const change of [{ ruleset: 'old' }, { dimensions: a.dimensions.map(d => ({ ...d, weight: 1 })) }]) {
    const c = compareReports({ ...a, ...change }, b);
    assert.equal(c.drift.sameRules, false);
    assert.deepEqual([c.scoreDelta, c.rows[0].delta, c.acceptance.status], [null, null, 'review']);
    assert.deepEqual(c.drift.regressions, []);
  }
});

test('新增失败、关键失败和演练损失暂停发布；降分或证据不全需复核', () => {
  const a = report(check('a'));
  const b = report(check('a', 0));
  const c = compareReports(a, b);
  assert.deepEqual(ids(c.drift.regressions), ['a']);
  assert.equal(c.scoreDelta, -100);
  assert.equal(c.acceptance.status, 'hold');
  assert.deepEqual(ids(diffReports(b, a).fixed), ['a']);
  assert.equal(acceptanceFor(report(check('tls_chain', 0)), null).status, 'hold');
  assert.equal(compareReports(a, { ...a, rehearsal: { status: 'impact' } }).acceptance.status, 'hold');
  assert.equal(compareReports(a, report(check('a', 80))).acceptance.status, 'review');
  for (const evidence of ['partial', 'unknown']) {
    const r = report(check('a'), check('b', 0, { evidence }));
    assert.equal(compareReports(r, r).acceptance.status, 'review');
  }
});

test('证书轮换：仅同签发者延长有效期可直接通过', () => {
  const cert = (fingerprint, validTo, issuer = 'A') => ({
    ...report(check('a')), meta: { cert: { fingerprint, validTo, issuer } },
  });
  const a = cert('old', '2030-01-01');
  assert.equal(diffReports(a, a).rotation, null);
  const renewed = compareReports(a, cert('new', '2031-01-01'));
  assert.equal(renewed.drift.rotation.extended, true);
  assert.equal(renewed.acceptance.status, 'pass');
  assert.equal(compareReports(a, cert('new', '2029-01-01')).acceptance.status, 'review');
  assert.equal(compareReports(a, cert('new', '2031-01-01', 'B')).acceptance.status, 'review');
});

test('复核按 ID 去重分组，缺项、权重和覆盖变化不算修复也不比较总分', () => {
  const a = report(check('fixed', 0), check('ok'), check('warn', 0), check('gone'),
    check('sample', 0), check('weight', 0));
  const b = report(check('fixed'), check('ok'), check('warn', 80), check('new'),
    check('sample', 100, { evidence: 'partial' }), check('weight', 100, { weight: 2 }));
  const v = verification(a, b, [...ids(a.checks), 'new', 'fixed']);
  assert.deepEqual(ids(v.verified), ['fixed']);
  assert.deepEqual(ids(v.alreadyPassed), ['ok']);
  assert.deepEqual(ids(v.stillFailing), ['warn']);
  assert.deepEqual(ids(v.unverified), ['sample', 'weight', 'new']);
  assert.deepEqual(v.gone, ['gone']);
  assert.equal(v.delta, null);
  assert.equal(v.acceptance.status, 'review');
  assert.deepEqual(ids(diffReports(a, b).coverageChanges).sort(), ['gone', 'new', 'sample', 'weight']);
  assert.deepEqual(ids(verification({ ...a, ruleset: 'old' }, b, ['fixed']).unverified), ['fixed']);
});
