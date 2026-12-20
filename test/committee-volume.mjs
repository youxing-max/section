// 单独运行：node --test test/committee-volume.mjs（Node 22+）。只使用合成报告和内存中的模拟网关。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as flush } from 'node:timers/promises';
import { investigate } from '../lib/agents/orchestrator.mjs';
import { SPECIALISTS } from '../lib/agents/specialists.mjs';

// [完成回复所需的输出 tokens（含推理）, 模拟耗时秒数, 注入的异常]。等频边界样本，不代表真实流量分布。
const cases = [
  [250], [1024], [1025], [1300], [2048], [2049], [2800], [4096], [4097],
  [350, 9], [350, 11], [350, 14], [350, 17], [350, 21], [2800, 12], [2800, 17],
  [250, 2, 'HTTP_429'], [250, 2, 'INVALID_JSON'], [250, 2, 'INVALID_REFS'], [250, 2, 'OUTPUT_LIMIT'],
];

function sample(variant) {
  const checks = SPECIALISTS.flatMap(({ id }, i) => {
    const values = (i + variant) % 2 ? ['fail', 'pass'] : ['pass', 'pass', 'pass', 'unknown', variant % 3 ? 'partial' : 'unknown'];
    return values.map((value, j) => {
      const score = { pass: 100, fail: 0 }[value] ?? null;
      return { dimension: id, id: `c${i}_${j}`, score, status: score === null ? 'na' : value, evidence: score === null ? value : 'scored' };
    });
  });
  return { id: 'case', hostname: 'synthetic.invalid', ruleset: 'fixture', acceptance: { status: 'hold', label: 'hold' }, checks };
}

test('轮检批量回放：三种模式各 1000 轮，覆盖网关截断、超时取消和错误隔离', async t => {
  const env = process.env;
  t.after(() => { process.env = env; });
  process.env = { SHIPCHECK_LLM_BASE_URL: 'https://offline.invalid', SHIPCHECK_LLM_API_KEY: 'offline' };
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 1700000000000 });
  let seed, stride, calls, expected, active = 0, peak = 0;
  t.mock.method(globalThis, 'fetch', async (url, { body, signal }) => {
    const { messages, max_tokens } = JSON.parse(body);
    const input = JSON.parse(messages[1].content);
    const first = input.phase === 'primary';
    const index = expected.length;
    const [need, seconds = 3, fault] = first
      ? [200 + (seed * 37 + calls * 291) % 820, 1 + (seed * 31 + calls * 7 + Math.floor(seed / cases.length)) % 4]
      : cases[(seed + stride * index) % cases.length];
    const cut = need > max_tokens || fault === 'OUTPUT_LIMIT';
    if (!first) expected.push(cut ? 'OUTPUT_LIMIT' : fault || 'llm');
    calls++;
    peak = Math.max(peak, ++active);
    try {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, seconds * 1000);
        signal.addEventListener('abort', () => {
          clearTimeout(timer);
          if (!first) expected[index] = 'TIMEOUT';
          reject(signal.reason);
        }, { once: true });
      });
      if (fault === 'HTTP_429') return new Response('busy', { status: 429 });
      const proof = input.checks?.find(c => c.status !== 'pass');
      const data = first ? { verdict: proof.status, refs: [proof.id] }
        : { position: 'support', refs: [fault === 'INVALID_REFS' ? 'absent' : input.refs[0]] };
      const content = fault === 'INVALID_JSON' ? '{' : need > max_tokens ? '' : JSON.stringify(data);
      return Response.json({ choices: [{ finish_reason: cut ? 'length' : 'stop', message: { content } }],
        usage: { total_tokens: Math.min(need, max_tokens) + 100 } });
    } finally { active--; }
  });

  for (const [mode, reviews, seconds] of [['quick', 0, 15], ['standard', 3, 30], ['deep', 6, 45]]) {
    const stats = { mode, rounds: 1000, calls: 0, reviews: {} };
    for (seed = 0; seed < stats.rounds; seed++) {
      const variant = Math.floor(seed / cases.length);
      // 每 20 轮覆盖全部边界；轮换议题和调用顺序，让慢请求落在不同并发批次。
      stride = [1, 3, 7, 9, 11, 13, 17, 19][variant % 8];
      calls = 0;
      expected = [];
      let result;
      const run = investigate(sample(variant), { mode }).then(v => { result = v; });
      for (let s = 0; !result && s < seconds; s++) { t.mock.timers.tick(1000); await flush(); }
      assert.ok(result, `${mode} #${seed} 超出时间预算`);
      await run;
      assert.equal(active, 0);
      assert.equal(calls, 11 + reviews);
      assert.equal(result.metrics.calls, calls);
      assert.equal(result.agents.filter(a => a.engine === 'llm').length, 11);
      assert.equal(result.decision.status, 'hold');
      assert.equal(result.reviews.length, 11);
      assert.ok(result.reviews.every(r => r.kind !== 'gap' || r.outcome === 'pending'));
      const actual = result.reviews.slice(0, reviews).map(r => r.fallbackCode || r.engine);
      assert.deepEqual(actual, expected);
      assert.equal(result.metrics.fallbacks, actual.filter(v => v !== 'llm').length);
      stats.calls += calls;
      for (const code of actual) stats.reviews[code] = (stats.reviews[code] || 0) + 1;
    }
    assert.equal(peak, 4);
    t.diagnostic(JSON.stringify(stats));
  }
});
