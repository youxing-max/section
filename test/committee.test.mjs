import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { DIMENSIONS } from '../lib/checks.mjs';
import { scoreReport } from '../lib/audit.mjs';
import { SPECIALISTS } from '../lib/agents/specialists.mjs';
import { investigate, investigateSaved } from '../lib/agents/orchestrator.mjs';
import { acceptanceFor, diffReports } from '../lib/drift.mjs';
import { renderInvestigation } from '../public/committee.js';
import { toMarkdown } from '../lib/export.mjs';

function check(dimension, status = 'pass', id = dimension) {
  return { id, dimension, title: `检查 ${id}`, weight: 1, status, score: ({ pass: 100, warn: 70, fail: 0 })[status] ?? null };
}
function fixture(checks, id = 'current') {
  const current = { id, hostname: 'report.test', ruleset: 'v1', dimensions: DIMENSIONS, score: 90, checks };
  const before = { ...current, id: 'previous' };
  current.drift = diffReports(before, current);
  current.acceptance = acceptanceFor(current, current.drift);
  return current;
}
const result = data => ({ ok: true, content: JSON.stringify(data), usage: { total_tokens: 10 } });
const model = handler => ({ aiEnabled: true, model: 'offline', call: messages => handler(JSON.parse(messages[1].content)) });
const agree = data => data.phase === 'primary' ? result({ verdict: data.checks[0].status, refs: [data.checks[0].id] })
  : result({ position: 'support', refs: [data.refs[0]] });

test('14 个维度恰有一个主审；规则轮检不调用模型、不改报告、不虚构分歧', async () => {
  const ids = DIMENSIONS.map(d => d.id);
  assert.deepEqual(SPECIALISTS.flatMap(s => s.dimensions).sort(), [...ids].sort());
  const report = fixture(ids.map(id => check(id, id === 'exec' ? 'warn' : 'pass')));
  const before = structuredClone(report);
  const inv = await investigate(report, { aiEnabled: false, mode: 'invalid' });
  assert.deepEqual(report, before);
  assert.deepEqual([inv.mode, inv.done, inv.total, inv.unassigned, inv.disagreements, inv.metrics.calls], ['standard', 11, 11, [], [], 0]);
  assert.equal(inv.agents.find(a => a.id === 'browser').verdict, 'warn');
  assert.equal(inv.agents.reduce((n, a) => n + a.checkCount, 0), 14);
  assert.equal(inv.decision.status, 'pass');
});

test('未验证、部分覆盖、信息项、未分派维度与旧记录均不能提升结论', async () => {
  const r = fixture([check('browser'), { ...check('exec'), evidence: 'partial' }, { ...check('ct'), evidence: 'unknown' },
    { ...check('mail'), evidence: 'info' }, { ...check('cookie'), evidence: 'na' }, check('future')]);
  const inv = await investigate(r, { aiEnabled: false });
  assert.deepEqual(inv.unassigned, ['future']);
  assert.deepEqual(inv.agents.filter(a => a.gaps).map(a => a.verdict), ['na', 'na']);
  assert.equal(inv.noData, 9);
  assert.equal(inv.decision.status, 'review');
  assert.ok(inv.reviews.every(x => x.outcome === 'pending' && x.reviewer !== x.owner));
  const old = await investigate({ checks: [] }, { aiEnabled: false });
  assert.deepEqual([old.noData, old.byVerdict.pass, old.decision.status], [11, 0, 'review']);
  const empty = await investigate(fixture([]), { aiEnabled: false });
  assert.notEqual(empty.decision.status, 'pass');
});

test('初审之间隔离；第二轮在初审结束后启动，模型无权覆盖新增失败或拿到原始值', async () => {
  const report = fixture([{ ...check('perf', 'fail'), value: 'SENSITIVE_VALUE', detail: 'RAW_DETAIL' }, check('edge')]);
  report.drift = diffReports(fixture([check('perf'), check('edge')], 'start'), report);
  report.acceptance = acceptanceFor(report, report.drift);
  const seen = [], events = [];
  const inv = await investigate(report, { onEvent: e => events.push(e.type), ...model(input => {
    seen.push(input);
    if (input.phase === 'primary' && input.checks[0].id === 'perf') return result({ verdict: 'pass', refs: ['perf'] });
    return agree(input);
  }) });
  assert.doesNotMatch(JSON.stringify(seen), /SENSITIVE_VALUE|RAW_DETAIL|report.test/);
  assert.ok(seen.filter(i => i.phase === 'primary').every(i => i.checks.length === 1 && !i.initial));
  assert.equal(seen.filter(i => i.phase === 'review').length, 2);
  assert.equal(inv.disagreements.length, 1);
  assert.deepEqual(inv.reviews.map(r => [r.kind, r.outcome]), [['conflict', 'corrected'], ['regression', 'confirmed']]);
  assert.equal(inv.agents.find(a => a.id === 'perf').verdict, 'fail');
  assert.equal(inv.decision.status, 'hold');
  assert.equal(inv.decision.baselineId, 'start');
  assert.ok(events.indexOf('review-start') > events.lastIndexOf('agent-done'));
  assert.deepEqual(events.slice(-3), ['synthesis-start', 'synthesis-done', 'done']);
  assert.equal(inv.metrics.tokens, 40);
});

test('分歧与证据不足分别记录，复核不能拿相邻组的引用冒充本议题证据', async () => {
  const report = fixture([check('edge'), check('perf'), check('mail')]);
  const inv = await investigate(report, { mode: 'deep', ...model(i => {
    if (i.phase === 'primary') return agree(i);
    if (i.refs[0] === 'edge') return result({ position: 'support', refs: ['perf'] });
    return result({ position: i.refs[0] === 'mail' ? 'insufficient' : 'object', refs: i.refs });
  }) });
  assert.equal(inv.reviews.find(r => r.owner === 'edge').engine, 'rules-fallback');
  assert.equal(inv.reviews.filter(r => r.outcome === 'pending').length, 2);
  assert.equal(inv.disagreements.length, 1);
  assert.equal(inv.decision.status, 'review');
  assert.equal(report.acceptance.status, 'pass');
});

test('格式错误、越权引用、异常和超时都按规则降级，拒绝原样输出不可信文本', async () => {
  const report = fixture([check('perf', 'fail')]);
  for (const reply of [() => result({ verdict: 'fail', refs: ['unknown'] }), () => result({ verdict: 'fail', refs: ['perf', 'perf'] }),
    () => ({ ok: true, content: '<script>UNTRUSTED_REPLY()</script>' }), () => { throw Error('SECRET'); }, () => new Promise(() => {})]) {
    const inv = await investigate(report, { ...model(reply), budgetMs: 25 });
    const a = inv.agents.find(a => a.id === 'perf');
    assert.equal(a.engine, 'rules-fallback');
    assert.equal(inv.metrics.fallbacks, 2);
    assert.equal(inv.reviews[0].kind, 'failure');
    assert.equal(inv.reviews[0].engine, 'rules-fallback');
    assert.equal(a.verdict, 'fail');
    assert.doesNotMatch(JSON.stringify(inv), /UNTRUSTED_REPLY|SECRET/);
  }
});

test('快速轮检只复用同范围、版本、模型和证据的有效初审；原始取值改变只重审所属组', async () => {
  const previous = fixture([check('perf'), check('exec')], 'previous');
  const saved = await investigate(previous, model(agree));
  previous.investigation = saved;
  const current = fixture([check('perf'), check('exec')]);
  const options = { ...model(agree), mode: 'quick', previous };
  const reused = await investigate(current, options);
  assert.deepEqual([reused.metrics.calls, reused.metrics.reused], [0, 2]);
  assert.ok(reused.agents.filter(a => a.engine === 'reused').every(a => a.reusedFrom === previous.id));
  const changed = await investigate({ ...current, checks: [{ ...check('perf'), value: 'new' }, check('exec')] }, options);
  assert.deepEqual([changed.metrics.calls, changed.metrics.reused], [1, 1]);
  for (const changes of [{ hostname: 'sibling.test' }, { deepScan: true }, { ruleset: 'v2' }, { drift: { sameRules: false, previousId: 'previous' } }]) {
    assert.equal((await investigate({ ...current, ...changes }, options)).metrics.reused, 0);
  }
  assert.equal((await investigate(current, { ...options, model: 'new-model' })).metrics.reused, 0);
  assert.equal((await investigate(current, { ...options, mode: 'standard' })).metrics.reused, 0);
  previous.investigation = { ...saved, version: 'legacy' };
  assert.equal((await investigate(current, options)).metrics.reused, 0);
});

test('限制并发及 AI 复核数，预算用尽时规则仍处理所有议题', async () => {
  const r = fixture(SPECIALISTS.flatMap(s => [check(s.id, 'warn'), check(s.id, 'na', s.id + '_gap')]));
  for (const [mode, max] of [['quick', 0], ['standard', 3], ['deep', 6]]) {
    let running = 0, peak = 0;
    const inv = await investigate(r, { mode, concurrency: 88, ...model(async input => {
      peak = Math.max(peak, ++running);
      await delay(2);
      running--;
      return input.phase === 'primary' ? result({ verdict: 'warn', refs: [input.checks.find(c => c.status === 'warn').id] }) : agree(input);
    }) });
    assert.equal(peak, 4);
    assert.equal(inv.metrics.calls, 11 + max);
    assert.equal(inv.reviews.filter(item => item.engine === 'llm').length, max);
    assert.equal(inv.reviews.filter(item => item.outcome === 'pending').length, 11);
  }
  const expired = await investigate(r, { ...model(agree), budgetMs: 0 });
  assert.equal(expired.metrics.calls, 0);
  assert.equal(expired.reviews.length, 11);
  const html = renderInvestigation({ investigation: expired });
  assert.match(html, /未调用模型/);
  assert.doesNotMatch(html, /模型调用失败/);
});

test('基线缺项、证书轮换、降分和演练结果独立进入复核，暂停发布不得被覆盖', async () => {
  const before = fixture([check('mail'), check('transport'), check('perf')], 'older');
  const current = fixture([check('transport'), check('perf', 'warn')]);
  current.drift = diffReports(before, current);
  current.drift.rotation = { extended: false, issuerChanged: true };
  current.rehearsal = { status: 'impact', blocked: 2, missing: 0, baseline: { controls: 3 }, simulated: { controls: 0 } };
  current.acceptance = acceptanceFor(current, current.drift);
  const inv = await investigate(current, model(agree));
  assert.deepEqual(inv.reviews.map(r => r.kind).sort(), ['decline', 'missing', 'rehearsal', 'rotation']);
  assert.deepEqual(inv.reviews.find(r => r.kind === 'missing').context.ids, ['mail']);
  assert.equal(inv.reviews.find(r => r.kind === 'rehearsal').context.controlsAfter, 0);
  assert.ok(inv.reviews.every(r => r.outcome === 'pending'));
  assert.equal(inv.decision.status, 'hold');
  const md = toMarkdown({ ...current, ...scoreReport(current.checks), investigation: inv, diagnosis: { paragraphs: [], topPriorities: [] } });
  assert.match(md, /调查组轮检 · 建议暂停发布/);
  assert.match(md, /证书更换需核对.*依据：transport/);
});

test('保存失败不发送 done；成功只更新调查字段并在最后推送', async () => {
  const events = [], report = fixture([check('exec', 'na')]);
  const store = { getReport: async () => null, updateReport: async () => null };
  const send = (type, data) => events.push([type, data]);
  await assert.rejects(investigateSaved(report, 'quick', store, send), /过期/);
  assert.ok(!events.some(([type]) => type === 'done'));
  store.updateReport = async (id, changes) => {
    assert.equal(id, report.id);
    assert.deepEqual(Object.keys(changes), ['investigation']);
    events.push(['stored', changes]);
    return changes;
  };
  await investigateSaved(report, 'quick', store, send);
  assert.deepEqual(events.slice(-2).map(e => e[0]), ['stored', 'done']);
  assert.deepEqual(events.at(-1)[1], events.at(-2)[1]);
  assert.equal(events.find(e => e[0] === 'review-done')[1].review.kind, 'gap');
});

test('快速复用不得压掉未决异议；重新复核通过后才解除本轮待核标记', async () => {
  const r = fixture([check('perf')]);
  r.investigation = await investigate(r, { ...model(i => i.phase === 'primary' ? agree(i) : result({ position: 'object', refs: i.refs })), mode: 'deep' });
  assert.equal(r.investigation.decision.status, 'review');
  for (let attempt = 0; attempt < 2; attempt++) {
    r.investigation = await investigate(r, { ...model(agree), mode: 'quick' });
    assert.equal(r.investigation.metrics.reused, 0);
    assert.equal(r.investigation.reviews[0].kind, 'revisit');
    assert.equal(r.investigation.decision.status, 'review');
  }
  const checked = await investigate(r, model(agree));
  assert.equal(checked.reviews[0].position, 'support');
  assert.equal(checked.decision.status, 'pass');
});

test('证据缺口较多时，主审仍必须引用能支持结论的检查项', async () => {
  const report = fixture([check('exec', 'warn', 'warning'), ...[1, 2, 3, 4].map(n => check('exec', 'na', `unknown_${n}`))]);
  const inv = await investigate(report, { aiEnabled: false });
  const browser = inv.agents.find(a => a.id === 'browser');
  assert.equal(browser.verdict, 'warn');
  assert.ok(browser.refs.includes('warning'));
  assert.equal(inv.reviews[0].count, 4);
  assert.equal(inv.reviews[0].refs.length, 3);
  assert.equal(inv.decision.status, 'review');
});

test('专员卡统计整组而非三条引用：分开已评分、缺口、不适用和信息项，兼容已保存的两轮报告', async () => {
  const raw = ['pass', 'pass', 'warn', 'fail', 'fail', 'fail', 'fail', 'unknown', 'partial', 'na', 'info']
    .map((state, i) => ({ ...check(i % 2 ? 'browser' : 'exec', state, 'item' + i),
      ...(['unknown', 'partial', 'na', 'info'].includes(state) ? { evidence: state } : {}) }));
  const report = fixture(scoreReport([...raw, check('perf', 'pass', 'other')]).checks);
  const inv = await investigate(report, { mode: 'quick', ...model(({ checks }) =>
    result({ verdict: checks[0].status, refs: checks.slice(0, 3).map(c => c.id) })) });
  const a = inv.agents.find(row => row.id === 'browser');
  assert.equal(a.refs.length, 3);
  for (const version of ['committee-2.0', inv.version]) {
    const investigation = { ...inv, version, agents: [a] };
    const before = structuredClone(investigation);
    const html = renderInvestigation({ ...report, investigation });
    assert.match(html, /初审完成/);
    assert.doesNotMatch(html, /ag-card is-fail/);
    assert.match(html, /未达标 4 项：部分得分 0 项 · 零分 4 项/);
    assert.match(html, /7\/11 项已评分/);
    assert.match(html, /AI 初审已采纳/);
    const counts = html.match(/<dl class="ag-counts"[^>]*>(.*?)<\/dl>/s)?.[1];
    assert.ok(counts);
    assert.deepEqual([...counts.matchAll(/<dt>(.*?)<\/dt>\s*<dd>([0-9]+)<\/dd>/g)].map(m => m.slice(1)), [
      ['通过', '2'], ['偏弱', '1'], ['未达标', '4'], ['证据不足', '2'], ['不适用', '1'], ['信息项', '1'],
    ]);
    assert.deepEqual(investigation, before);
    const incomplete = renderInvestigation({ investigation, checks: report.checks.slice(1) });
    assert.doesNotMatch(incomplete, /ag-counts/);
    assert.ok(incomplete.includes(a.summary));
  }
});

test('旧记录、检查标题和引用以纯文本回显，不生成可执行 HTML', async () => {
  const text = '<img src=x onerror=boom()>';
  const old = renderInvestigation({ investigation: { synthesis: { content: text }, agents: [{ engine: 'llm', summary: text }] } });
  assert.match(old, /旧版调查记录/);
  assert.doesNotMatch(old, /AI 初审已采纳|ag-counts/);
  assert.doesNotMatch(old, /<img/);
  const r = fixture([check('perf', 'warn', text)]);
  r.investigation = await investigate(r, { aiEnabled: false, mode: 'deep' });
  const html = renderInvestigation(r);
  assert.match(html, /data-evidence-id="&lt;img/);
  assert.doesNotMatch(html, /<img/);
});

test('轮检区分调用失败、无效回复和证据冲突，初审和复核都不回显上游原文', async () => {
  const report = fixture([check('perf', 'fail')]);
  const cases = [
    [{ ok: false, error: 'TIMEOUT' }, 'TIMEOUT', /超时/],
    [{ ok: false, error: 'HTTP_429', detail: 'PRIVATE' }, 'HTTP_429', /限流.*429/],
    [{ ok: false, error: 'HTTP_503' }, 'HTTP_503', /503/],
    [{ ok: false, error: 'HTTP_401' }, 'HTTP_401', /401/],
    [{ ok: false, error: 'HTTP_500 PRIVATE' }, 'CALL_FAILED', /模型调用失败/],
    [{ ok: false, error: 'EMPTY_RESPONSE' }, 'EMPTY_RESPONSE', /空回复/],
    [{ ok: true, content: 'PRIVATE' }, 'INVALID_JSON', /格式不符/],
  ];
  for (const [reply, code, reason] of cases) {
    const events = [];
    const inv = await investigate(report, { ...model(() => reply), onEvent: event => events.push(event) });
    for (const row of [inv.agents.find(a => a.id === 'perf'), inv.reviews[0]]) {
      assert.equal(row.engine, 'rules-fallback');
      assert.equal(row.fallbackCode, code);
      assert.match(row.reason, reason);
    }
    assert.deepEqual([inv.metrics.calls, inv.metrics.fallbacks, inv.metrics.unmetered], [2, 2, 2]);
    assert.doesNotMatch(JSON.stringify(events), /PRIVATE/);
  }
  const conflict = await investigate(report, { mode: 'quick', ...model(() => result({ verdict: 'pass', refs: ['perf'] })) });
  const html = renderInvestigation({ investigation: conflict });
  assert.match(html, /与证据不符/);
  assert.doesNotMatch(html, /模型调用失败/);
  assert.equal(conflict.agents.find(a => a.id === 'perf').verdict, 'fail');
});

test('三项通过仍有两项未验证时，不能只凭通过项判整组通过', async () => {
  const passed = ['a', 'b', 'c'];
  for (const evidence of ['unknown', 'partial']) {
    const report = fixture([...passed.map(id => check('perf', 'pass', id)),
      ...['d', 'e'].map(id => ({ ...check('perf', 'na', id), evidence }))]);
    for (const [verdict, refs, code] of [['pass', passed, 'CONFLICT'], ['na', passed, 'CONFLICT'], ['na', ['d'], undefined]]) {
      const inv = await investigate(report, { mode: 'quick', ...model(() => result({ verdict, refs })) });
      const row = inv.agents.find(a => a.id === 'perf');
      assert.deepEqual([row.verdict, row.gaps, row.fallbackCode], ['na', 2, code]);
      assert.equal(row.engine, code ? 'rules-fallback' : 'llm');
      assert.equal(inv.reviews.find(r => r.kind === 'gap').outcome, 'pending');
      assert.equal(inv.metrics.calls, 1);
    }
  }
});

test('缺口复核只看议题样本，保留正文预算，不重试或把缺口改判为通过', async () => {
  const report = fixture([check('perf', 'fail', 'scored'), check('edge', 'pass', 'peer'),
    ...['unknown', 'partial', 'unknown', 'partial'].map((evidence, i) => ({ ...check('perf', 'na', 'gap' + i), evidence }))]);
  const requests = [];
  async function run(reply, budgetMs) {
    requests.length = 0;
    return investigate(report, { mode: 'deep', budgetMs, aiEnabled: true, model: 'offline', call(messages, opts) {
      const input = JSON.parse(messages[1].content);
      requests.push({ input, opts });
      if (input.phase === 'primary') return agree(input);
      // 模拟网关把推理计入输出，普通复核和缺口复核都在第 2800 个 token 才有完整正文。
      if (opts.maxTokens < 2800) return { ok: false, error: 'OUTPUT_LIMIT' };
      return reply || agree(input);
    } });
  }
  const inv = await run();
  const gap = inv.reviews.find(r => r.kind === 'gap');
  assert.deepEqual([gap.engine, gap.position, gap.outcome, gap.count], ['llm', 'support', 'pending', 4]);
  assert.equal(inv.reviews.find(r => r.kind === 'failure').engine, 'llm');
  const { input } = requests.find(r => r.input.kind === 'gap');
  for (const { input, opts } of requests) {
    assert.deepEqual([opts.maxTokens, opts.timeout], input.phase === 'primary' ? [1024, 10000] : [4096, 18000]);
  }
  assert.deepEqual(input.evidence.map(c => c.id), gap.refs);
  assert.equal(gap.refs.length, 3);
  assert.ok(input.evidence.every(c => ['unknown', 'partial'].includes(c.evidence)));
  assert.equal(input.initial, undefined);
  assert.ok(requests.find(r => r.input.kind === 'failure').input.initial.refs.includes('scored'));
  assert.equal(inv.metrics.calls, 5);
  await run(undefined, 3000);
  assert.ok(requests.some(r => r.input.phase === 'review'));
  assert.ok(requests.every(r => r.opts.timeout > 0 && r.opts.timeout <= 3000));
  const valid = result({ position: 'support', refs: ['gap0'] });
  for (const [reply, code] of [
    [{ ...valid, truncated: true }, 'OUTPUT_LIMIT'],
    [result({ position: 'support', refs: ['gap0', 'peer'] }), 'INVALID_REFS'],
    [result({ position: 'support', refs: ['gap0', 'scored'] }), 'INVALID_REFS'],
  ]) {
    const other = await run(reply);
    const row = other.reviews.find(r => r.kind === 'gap');
    assert.deepEqual([row.engine, row.fallbackCode, row.outcome], ['rules-fallback', code, 'pending']);
    assert.equal(other.metrics.calls, inv.metrics.calls);
    assert.deepEqual(other.decision, inv.decision);
  }
});

test('轮检保留推理模型的正文空间，区分截断和空回复并统计已返回用量', async t => {
  const env = process.env;
  const report = fixture([check('perf')]);
  let response, limit;
  t.mock.method(globalThis, 'fetch', async (_, { body }) => {
    limit = JSON.parse(body).max_tokens;
    const choice = response ?? (limit < 600 ? { finish_reason: 'length', message: {} } :
      { finish_reason: 'stop', message: { content: JSON.stringify({ verdict: 'pass', refs: ['perf'] }) } });
    return Response.json({ choices: [choice], usage: { total_tokens: 650 } });
  });
  try {
    process.env = { SHIPCHECK_LLM_BASE_URL: 'https://local.invalid', SHIPCHECK_LLM_API_KEY: 'offline' };
    const run = () => investigate(report, { mode: 'quick' });
    const success = await run();
    assert.equal(success.agents.find(a => a.id === 'perf').engine, 'llm');
    assert.equal(success.metrics.calls, 1);
    for (const [choice, code] of [
      [{ finish_reason: 'length', message: { content: '{' } }, 'OUTPUT_LIMIT'],
      [{ finish_reason: 'length', message: { content: '', reasoning_content: 'PRIVATE' } }, 'OUTPUT_LIMIT'],
      [{ finish_reason: 'stop', message: { content: '', reasoning_content: 'PRIVATE' } }, 'REASONING_ONLY'],
      [{ finish_reason: 'stop', message: { content: '' } }, 'EMPTY_RESPONSE'],
    ]) {
      response = choice;
      const inv = await run();
      assert.equal(inv.agents.find(a => a.id === 'perf').fallbackCode, code);
      assert.deepEqual([inv.metrics.calls, inv.metrics.tokens, inv.metrics.unmetered], [1, 650, 0]);
      assert.doesNotMatch(JSON.stringify(inv), /PRIVATE/);
    }
  } finally { process.env = env; }
});
