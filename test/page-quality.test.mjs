import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import { normalizeTarget, probeOnce } from '../lib/probe.mjs';
import * as coverage from '../lib/coverage.mjs';
import { scoreReport } from '../lib/audit.mjs';
import { acceptanceFor, diffReports } from '../lib/drift.mjs';
import { renderInvestigation } from '../public/committee.js';
import { renderAssurance } from '../public/report.js';
import { toMarkdown } from '../lib/export.mjs';

const origin = 'http://site.example.test';
const limit = 128 * 1024;
const row = (id, dimension, score) => ({ id, title: id, dimension, score, weight: 1,
  status: score === 100 ? 'pass' : score >= 60 ? 'warn' : 'fail', value: 'sample', detail: 'sample', fix: 'old' });

test('离线正文采样：同一内容不同分块保留相同前缀，不截坏 UTF-8 字符', async t => {
  let chunks;
  t.mock.method(http, 'request', (_, receive) => {
    const req = new EventEmitter();
    req.end = () => {
      const res = Object.assign(new EventEmitter(), { headers: {}, statusCode: 200 });
      receive(res);
      for (const chunk of chunks) res.emit('data', chunk);
      res.emit('end');
    };
    return req;
  });
  const whole = Buffer.alloc(139686, 'x');
  for (const sizes of [[139686], [60000, 60000, 19686], [65536, 65536, 8614], [40000, 40000, 19000, 40686]]) {
    let start = 0;
    chunks = sizes.map(size => whole.subarray(start, start += size));
    const r = await probeOnce(origin);
    assert.equal(r.bodyPreview.length, limit);
    assert.equal(r.bodyBytes, whole.length);
    assert.equal(r.bodyTruncated, true);
  }
  chunks = [Buffer.alloc(limit - 1, 'a'), Buffer.from('中')];
  const cut = await probeOnce(origin);
  assert.equal(cut.bodyPreview.length, limit - 1);
  assert.ok(!cut.bodyPreview.includes('�'));
  chunks = [Buffer.alloc(limit - 3, 'a'), Buffer.from('中')];
  const exact = await probeOnce(origin);
  assert.ok(exact.bodyPreview.endsWith('中'));
  assert.equal(exact.bodyTruncated, false);
});

test('首页限定：路径、参数、片段和用户信息不被悄悄改成首页，也不回显原文', () => {
  for (const input of ['site.example.test/wiki/private', origin + '?private', origin + '/#private', 'http://private@site.example.test/']) {
    assert.throws(() => normalizeTarget(input), e => e.code === 'INVALID_TARGET' && /首页/.test(e.message) && !e.message.includes('private'));
  }
  assert.equal(normalizeTarget(origin + '/').origin, origin);
  assert.equal(normalizeTarget('site.example.test').origin, 'https://site.example.test');
});

test('截断的正文不计分，不抹掉独立证据，也不能把覆盖变化报为修复', () => {
  const checks = [row('dom_size', 'perf', 100), row('preload', 'perf', 0), row('inline_ratio', 'supply', 45),
    row('exec_dom_real', 'exec', 100), row('timing', 'edge', 75)];
  const before = { target: origin, ...scoreReport(checks) };
  const scoped = coverage.pageEvidence(checks, { scope: 'home', mime: 'text/html', truncated: true });
  const after = { target: origin, ...scoreReport(scoped) };
  assert.deepEqual(after.checks.map(c => c.score), [null, null, null, 100, 75]);
  assert.equal(after.coverage.partial, 3);
  assert.ok(after.checks.slice(0, 3).every(c => c.fix === null && c.status === 'na' && c.value !== 'sample'));
  assert.equal(after.stats.fail, 0);
  assert.equal(before.stats.fail, 2);
  const drift = diffReports(before, after);
  assert.equal(drift.fixed.length, 0);
  assert.equal(drift.scoreDelta, null);
  assert.equal(acceptanceFor(after, drift).status, 'review');
  const full = coverage.pageEvidence(checks, { scope: 'home', mime: 'text/html', truncated: false });
  assert.deepEqual(scoreReport(full).stats, before.stats);
});

test('登录页、异站跳转或无效响应不能代表目标页面，普通同站跳转仍有效', () => {
  const checks = [row('dom_size', 'perf', 0), row('exec_dom_real', 'exec', 100), row('timing', 'edge', 50), row('record', 'dns', 100)];
  for (const [url, status, expected] of [[origin + '/login?private', 200, 'login'], ['https://accounts.example.test/', 200, 'login'],
    ['https://other.example.test/', 200, 'other-host'], [origin, 403, 'restricted'], [origin, 500, 'http-error'],
    [origin + '/news/login-tips', 200, 'home'], [origin + '/?next=/login', 200, 'home']]) {
    const scope = coverage.pageScope(origin, { url, status });
    assert.equal(scope, expected);
    const rows = coverage.pageEvidence(checks, { scope, mime: 'text/html', truncated: false });
    if (expected === 'home') assert.deepEqual(rows, checks);
    else assert.deepEqual(scoreReport(rows).checks.map(c => c.score), [null, null, null, 100]);
  }
  const nonHtml = coverage.pageEvidence(checks, { scope: 'home', mime: 'application/json' });
  assert.equal(nonHtml[0].evidence, 'na');
  assert.equal(coverage.pageEvidence(checks, { scope: 'home', mime: '' })[0].evidence, 'unknown');
});

test('历史报告说明实际范围与低分构成，保留原分数，分组状态不等于最差一项', () => {
  const checks = [row('one', 'perf', 0), row('two', 'perf', 55), row('three', 'perf', 100), row('four', 'perf', 60)];
  const report = { target: origin, hostname: 'site.example.test', ...scoreReport(checks), ruleset: 'section-3.0',
    diagnosis: { headline: '示例', topPriorities: [], paragraphs: [] },
    meta: { redirects: [{ url: origin, status: 302 }, { url: 'https://passport.example.test/login?private', status: 200 }],
      sample: { truncated: true, bytes: 139686, limit } } };
  const before = structuredClone(report);
  for (const text of [renderAssurance(report), toMarkdown(report)]) {
    assert.match(text, /登录页/);
    assert.match(text, /截断/);
    assert.match(text, /历史|旧版/);
    assert.doesNotMatch(text, /private|passport[.]example/);
  }
  assert.match(toMarkdown(report), /部分得分 1 项.*零分 1 项/);
  const a = { id: 'perf', dimensions: ['perf'], status: 'done', name: '样例', engine: 'llm', verdict: 'fail', scored: 4, gaps: 0, checkCount: 4 };
  const html = renderInvestigation({ ...report, investigation: { decision: {}, agents: [a], done: 1, noData: 0, metrics: { calls: 1 } } });
  assert.doesNotMatch(html, /ag-card is-fail/);
  assert.match(html, /初审完成/);
  assert.match(html, /部分得分 1 项.*零分 1 项/);
  assert.deepEqual(report, before);
});
