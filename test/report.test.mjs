import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { scoreReport } from '../lib/audit.mjs';
import { checkCertificateTransparency } from '../lib/checks-ct.mjs';
import { withChrome, withPage } from '../lib/chrome-session.mjs';
import { acceptanceFor, compareReports, diffReports } from '../lib/drift.mjs';
import { toMarkdown } from '../lib/export.mjs';
import { loadPage } from '../lib/rehearsal.mjs';
import { analyzeSystemic } from '../lib/systemic.mjs';
import { renderAssurance } from '../public/report.js';
import { localFixture } from './local-fixture.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';

function example(id, day, score) {
  const metrics = { text: 100, controls: 4, images: 1, errors: 0 };
  return { id, target: 'https://site.example.test', hostname: 'site.example.test', apex: 'example.test',
    deepScan: false, createdAt: `2026-01-0${day}T00:00:00Z`,
    ...scoreReport([
      { id: 'sample', title: '示例', dimension: 'perf', weight: 1, score, value: String(score), status: score ? 'pass' : 'fail' },
      { id: 'gap', title: '缺少证据', dimension: 'exec', weight: 1, score: null, status: 'na', evidence: 'unknown', detail: '无样本' },
    ]),
    diagnosis: { headline: '本地示例', paragraphs: [], topPriorities: [], projectedDelta: 0 },
    attack: { active: [], total: 0 },
    rehearsal: { status: 'stable', baseline: metrics, simulated: metrics, blocked: 1, missing: 0, hosts: ['cdn.test'], reasons: ['仅观察首页'] },
  };
}

function fixtures() {
  const old = example('old', 1, 100), previous = example('previous', 2, 0), current = example('current', 3, 0);
  current.drift = diffReports(previous, current);
  current.acceptance = acceptanceFor(current, current.drift);
  return { old, previous, current };
}

test('导出保留覆盖率、未验证、默认验收结论和演练数据；旧版报告不补造结论', () => {
  const { current, old } = fixtures();
  const before = toMarkdown(current);
  assert.match(before, /报告覆盖率 [|] 50%.*未验证 1/);
  assert.match(before, /上线变更验收 · 需人工复核/);
  assert.match(before, /第三方断供演练/);
  assert.match(before, /可见控件 [|] 4 [|] 4/);
  assert.equal(compareReports(old, current).acceptance.status, 'hold');
  assert.equal(toMarkdown(current), before);
  assert.match(renderAssurance({}), /旧版报告未记录覆盖率/);
});

test('报告展示把存量统计字段里的标记当纯文本', () => {
  const { current } = fixtures();
  const marker = '<em>合成字段</em>';
  current.coverage.percent = current.coverage.eligible = marker;
  current.drift.comparable = current.rehearsal.blocked = marker;
  const view = renderAssurance(current);
  assert.ok(!view.includes(marker));
  assert.equal(view.split('&lt;em&gt;合成字段&lt;/em&gt;').length - 1, 4);
});

test('空证书样本、限流、单页截断均保留四个检查项，不给通过分', async t => {
  let response;
  t.mock.method(globalThis, 'fetch', async () => response);
  for (const [res, kind] of [[Response.json([]), 'unknown'], [new Response(null, { status: 429 }), 'unknown'],
    [Response.json(Array(100).fill({})), 'partial']]) {
    response = res;
    const rows = await checkCertificateTransparency({ apex: 'example.test' });
    assert.equal(new Set(rows.map(c => c.id)).size, 4);
    assert.ok(rows.every(c => c.evidence === kind && c.score === null && c.status === 'na'));
  }
});

test('多站点：两个警告和一个证据缺口不能判为全站失败', () => {
  const sites = ['warn', 'warn', 'na'].map((status, i) => ({ hostname: i + '.test', checks: [{ id: 'sample', status }] }));
  const [p] = analyzeSystemic(sites).patterns;
  assert.deepEqual([p.warnCount, p.failCount, p.missingCount], [2, 0, 1]);
  assert.notEqual(p.pattern, 'template');
});

async function committeeServer(t, reports) {
  const cwd = await localFixture();
  await copyFile(new URL('../server.mjs', import.meta.url), join(cwd, 'server.mjs'));
  await mkdir(join(cwd, 'data'));
  const child = spawn(process.execPath, ['server.mjs'], { cwd, env: { HOST: '127.0.0.1', PORT: '0' } });
  let diagnostics = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { diagnostics += chunk; });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const closed = once(child, 'close');
      child.kill();
      await closed;
    }
    await rm(cwd, { recursive: true, force: true });
  });
  const [ready] = await Promise.race([
    once(child.stdout, 'data', { signal: AbortSignal.timeout(5000) }),
    once(child, 'close').then(([code]) => { throw new Error('本机测试服务提前退出：' + code + ' ' + diagnostics); }),
  ]);
  const base = ready.toString().trim().split(' ').at(-1);
  assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
  const reg = await fetch(base + '/api/auth/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'report-fixture', password: 'Report-fixture-pass-2026!' }) });
  assert.equal(reg.status, 201);
  const cookie = reg.headers.getSetCookie()[0].split(';')[0];
  const user = (await reg.json()).user;
  const ownerKey = reportOwnerKey({ issuer: 'section.accounts.v1', subject: user.id });
  await mkdir(join(cwd, 'data/private'), { recursive: true, mode: 0o700 });
  await writeFile(join(cwd, 'data/private', ownerKey + '.json'), JSON.stringify({ reports, history: {}, notifications: [], domains: [] }), { mode: 0o600 });
  return { base, cookie };
}

test('本机接口：路径在创建任务前被拒绝，SSE 不包含原始链接', async t => {
  const { base, cookie } = await committeeServer(t, {});
  const target = 'https://site.example.test/wiki/private-demo?x=1';
  for (const [path, body] of [['/api/audit', { target }], ['/api/batch', { targets: [target] }]]) {
    const res = await fetch(base + path, { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).code, 'INVALID_TARGET');
  }
  const stream = await (await fetch(base + '/api/audit/stream?target=' + encodeURIComponent(target), { headers: { cookie } })).text();
  assert.match(stream, /event: failure/);
  assert.match(stream, /INVALID_TARGET/);
  assert.doesNotMatch(stream, /private-demo|event: result/);
});

test('离线 Chrome：手机提交演练、定位证据缺口、切换历史基线、两轮复核与失败回显', async t => {
  const { old, previous, current } = fixtures();
  current.meta = { sample: { truncated: true }, redirects: [{ url: 'https://passport.test/login', status: 200 }] };
  const { base, cookie } = await committeeServer(t, { previous, current });
  const files = new Map();
  for (const name of ['index.html', 'styles.css', 'app.js', 'report.js', 'report-facts.js', 'committee.js', 'md.js', 'model-settings.js']) {
    const mime = name.endsWith('js') ? 'text/javascript' : name.endsWith('css') ? 'text/css' : 'text/html';
    files.set(name === 'index.html' ? '/' : '/' + name, [mime, await readFile(new URL('../public/' + name, import.meta.url))]);
  }
  // 模拟只存了通用原因的旧版报告；仅供页面回显，不参与后端测试。
  const legacy = { mode: 'standard', version: 'committee-2.0', startedAt: current.createdAt, durationMs: 11030,
    decision: { status: 'review', label: '需人工复核' }, metrics: { calls: 4, fallbacks: 3, tokens: 123 },
    agents: [
      { name: '甲', engine: 'llm', tokens: 100 },
      { name: '乙', engine: 'rules-fallback', reason: '模型超时或不可用', tokens: null },
      { name: '丙', engine: 'rules-fallback', reason: '初审与证据不符，保留报告事实', tokens: 23 },
    ],
    reviews: [{ ownerName: '甲', reviewerName: '乙', label: '复核样例', engine: 'rules-fallback', reason: '模型超时或不可用', tokens: null }],
  };
  const api = new Map([
    ['/api/audit', { report: { ...current, investigation: legacy }, tookMs: 24 }],
    ['/api/history?domain=example.test', { history: [current, previous, old] }],
    ['/api/report/current/compare?with=old', { comparison: compareReports(old, current) }],
    ['/api/notifications', { notifications: [] }], ['/api/ai/summary', { ok: false, error: 'LLM_NOT_CONFIGURED' }],
  ]);
  const submissions = [], errors = [];
  const requests = [];
  const health = await (await fetch(base + '/healthz')).json();
  api.set('/healthz', health);
  const modelOptions = { enabled: false, local: false, providers: [
    { id: 'deepseek', name: 'DeepSeek', model: 'deepseek-chat' },
    { id: 'openai', name: 'OpenAI', model: 'gpt-4o-mini' },
  ] };
  api.set('/api/ai/status', modelOptions);
  const questions = [];
  let mockStream = 'event: start\ndata: {"total":11}\n\n';
  async function verify(page) {
    const { on, send } = page;
    on('Runtime.exceptionThrown', e => errors.push(e.exceptionDetails.exception?.description || e.exceptionDetails.text));
    on('Fetch.requestPaused', async ({ requestId, request }) => {
      const { pathname, search } = new URL(request.url);
      if (['/api/audit', '/api/audit/stream', '/api/batch'].includes(pathname) && /private-demo/.test(request.url + request.postData)) errors.push('跨范围输入被发送');
      if (pathname === '/api/audit') submissions.push(request.postData);
      if (pathname === '/api/ai/summary') errors.push('报告打开时自动调用模型');
      if (pathname === '/api/agent' || pathname === '/api/ai/chat') {
        const body = JSON.parse(request.postData);
        questions.push({ path: pathname, fields: Object.keys(body).sort(), reportId: body.reportId, question: body.question });
        if (pathname === '/api/agent') {
          const res = await fetch(base + pathname, { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: request.postData });
          api.set(pathname, await res.json());
        }
      }
      if (pathname === '/api/investigate/stream') {
        requests.push(search);
        if (mockStream !== null) files.set(pathname, ['text/event-stream', mockStream]);
        else {
          const res = await fetch(base + pathname + search, { headers: { cookie, accept: 'text/event-stream' } });
          files.set(pathname, [res.headers.get('content-type').split(';')[0], await res.text()]);
        }
      }
      const json = api.get(pathname + search);
      const [mime, data] = files.get(pathname) || ['application/json', JSON.stringify(json || {})];
      send('Fetch.fulfillRequest', { requestId, responseCode: files.has(pathname) || json ? 200 : 404,
        responseHeaders: [{ name: 'Content-Type', value: mime + '; charset=utf-8' }],
        body: Buffer.from(data).toString('base64') }).catch(err => errors.push(err.message));
    });
    await send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] });
    await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await loadPage(page, 'https://ui.test/', 100);
    async function evaluate(expression) {
      const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      assert.ok(!exceptionDetails, exceptionDetails?.exception?.description);
      return result.value;
    }
    async function until(selector) {
      for (let i = 0; i < 60; i++) {
        if (await evaluate(`!!document.querySelector('${selector}')`)) return;
        await delay(50);
      }
      assert.fail(selector + ' 未出现：' + errors.join(' / ') + await evaluate(`document.querySelector('.error-box')?.innerText || ''`));
    }
    assert.equal(await evaluate(`document.querySelector('#rehearsal').checked`), false);
    await evaluate(`document.querySelector('#model-open').click()`);
    await until('#model-own:not(:disabled)');
    assert.equal(await evaluate(`document.querySelector('#view-scan').classList.contains('hidden')`), false);
    assert.equal(await evaluate(`document.querySelector('.nav-item.is-active').dataset.view`), 'scan');
    assert.equal(await evaluate(`document.querySelector('#model-server').disabled`), true);
    await evaluate(`{ const s=document.querySelector('[name=source]');s.value='personal';s.dispatchEvent(new Event('change'));document.querySelector('#model-key').value='offline-demo-key'; }`);
    assert.equal(await evaluate(`Array.from(new FormData(document.querySelector('#model-dialog form')).values()).includes(document.querySelector('#model-key').value)`), false);
    const switched = await evaluate(`(async () => {
      const original = window.fetch;
      let signal;
      window.fetch = (path, opts) => {
        signal = opts.signal;
        return new Promise(resolve => signal.addEventListener('abort', () => resolve({ ok: true, json: async () => ({ ok: true, elapsedMs: 1 }) }), { once: true }));
      };
      try {
        document.querySelector('#model-test').click();
        const p = document.querySelector('[name=provider]');
        p.value = 'openai'; p.dispatchEvent(new Event('change'));
        await new Promise(resolve => setTimeout(resolve, 0));
        return { aborted: signal?.aborted, status: document.querySelector('#model-dialog [role=status]').textContent };
      } finally { window.fetch = original; }
    })()`);
    assert.deepEqual(switched, { aborted: true, status: '' });
    assert.equal(await evaluate(`document.querySelector('#model-key').value.length`), 0);
    assert.equal(await evaluate(`document.querySelector('[name=model]').value`), 'gpt-4o-mini');
    await evaluate(`document.querySelector('#model-dialog form').requestSubmit()`);
    assert.equal(await evaluate(`document.querySelector('#model-dialog').open`), true);
    await evaluate(`document.querySelector('#model-key').value='offline-second-key';document.querySelector('#model-dialog form').requestSubmit()`);
    assert.match(await evaluate(`document.querySelector('#model-open').textContent`), /个人/);
    assert.equal(await evaluate(`localStorage.length + sessionStorage.length`), 0);
    assert.equal(await evaluate(`document.querySelector('#view-scan').classList.contains('hidden')`), false);
    const options = await evaluate(`(async () => {
      const { modelPost } = await import('/model-settings.js');
      const original = window.fetch;
      window.fetch = async (path, opts) => ({ mode: opts.mode, redirect: opts.redirect, cache: opts.cache, bodyOnly: !path.includes('?') && !!JSON.parse(opts.body).ai.apiKey });
      try { return await modelPost('/api/ai/summary', { reportId:'fixture' }); } finally { window.fetch = original; }
    })()`);
    assert.deepEqual(options, { mode: 'same-origin', redirect: 'error', cache: 'no-store', bodyOnly: true });
    api.delete('/api/ai/status');
    await evaluate(`document.querySelector('#model-open').click()`);
    await until('#model-dialog[open] [type=submit]:not(:disabled)');
    assert.match(await evaluate(`document.querySelector('#model-dialog [role=status]').textContent`), /无法读取模型能力/);
    await evaluate(`document.querySelector('#model-reset').click()`);
    assert.match(await evaluate(`document.querySelector('#model-open').textContent`), /规则/);
    assert.equal(await evaluate(`document.querySelector('#model-key').value.length`), 0);
    await evaluate(`document.querySelector('#target').value = 'https://site.example.test/wiki/private-demo?x=1'; document.querySelector('#scan-form').requestSubmit()`);
    assert.match(await evaluate(`document.querySelector('#target-scope').textContent`), /仅支持站点首页/);
    assert.equal(await evaluate(`document.querySelector('#scan-btn').disabled`), false);
    await evaluate(`document.querySelector('#batch-input').value = 'site.example.test,site.example.test/wiki/private-demo'; document.querySelector('#batch-form').requestSubmit()`);
    assert.match(await evaluate(`document.querySelector('#batch-scope').textContent`), /仅支持站点首页/);
    assert.equal(submissions.length, 0);
    await evaluate(`document.querySelector('#target').value = 'site.example.test'; document.querySelector('#rehearsal').click(); document.querySelector('#scan-form').requestSubmit()`);
    await until('.assurance');
    assert.match(await evaluate(`document.querySelector('.scope-note').innerText`), /登录页.*截断/);
    assert.match(await evaluate(`document.querySelector('.summary-split').innerText`), /部分得分 0 项.*零分 1 项/);
    assert.match(await evaluate(`document.querySelector('[data-check-id=sample] .check-name').textContent`), /未达标 · 零分/);
    await until('[data-ag-fallbacks] summary');
    const breakdown = await evaluate(`document.querySelector('[data-ag-fallbacks] summary').innerText`);
    assert.match(breakdown, /模型调用失败 2 次/);
    assert.match(breakdown, /与证据不符 1 次/);
    assert.match(await evaluate(`document.querySelector('.ag-synthesis').innerText`), /模型调用 4 次.*采纳 1 次/);
    await evaluate(`document.querySelector('[data-ag-fallbacks] summary').click()`);
    const detail = await evaluate(`document.querySelector('[data-ag-fallbacks]').innerText`);
    assert.match(detail, /初审 · 乙\s*模型调用失败（旧版未记录具体原因）/);
    assert.match(detail, /复核.*甲.*乙.*复核样例/);
    assert.equal(await evaluate('document.documentElement.scrollWidth'), 390);
    assert.deepEqual(submissions.map(s => JSON.parse(s).rehearsal), [true]);
    assert.equal(await evaluate(`document.querySelector('.coverage-panel b').textContent`), '50%');
    assert.equal(await evaluate(`document.querySelectorAll('.rehearsal-panel tbody tr').length`), 4);
    await evaluate(`document.querySelector('.coverage-panel summary').click(); document.querySelector('[data-gap]').click()`);
    assert.equal(await evaluate(`document.querySelector('#check-search').value`), 'gap');
    assert.ok(await evaluate(`!!document.querySelector('.acc-group.is-open [data-check-id=gap]')`));
    const label = `document.querySelector('[data-release] b').textContent`;
    assert.equal(await evaluate(label), '需人工复核');
    api.set('/api/ai/status', modelOptions);
    await evaluate(`document.querySelector('#model-open').click()`);
    await until('#model-own:not(:disabled)');
    await evaluate(`{ const s=document.querySelector('[name=source]');s.value='personal';s.dispatchEvent(new Event('change'));document.querySelector('#model-key').value='offline-only-key';document.querySelector('#model-dialog form').requestSubmit(); }`);
    assert.match(await evaluate(`document.querySelector('#model-open').textContent`), /个人/);
    const question = '分数很高，为什么还是不建议直接对外发布？';
    await evaluate(`document.querySelector('#agent-q').value=${JSON.stringify(question)};document.querySelector('#agent-form').requestSubmit()`);
    await until('#agent-log .agent-msg:last-child .agent-bubble:not(:has(.ai-caret))');
    assert.deepEqual(questions, [{ path: '/api/agent', fields: ['question', 'reportId'], reportId: 'current', question }]);
    assert.match(await evaluate(`document.querySelector('#agent-log .agent-msg:last-child .agent-bubble').textContent`), /正式验收：需人工复核/);
    await evaluate(`document.querySelector('#model-open').click(); document.querySelector('#model-reset').click()`);
    await evaluate(`document.querySelector('#agent-q').value='为什么是这个分数？';document.querySelector('#agent-form').requestSubmit()`);
    await until('#agent-log .agent-msg:last-child .agent-bubble:not(:has(.ai-caret))');
    assert.equal(questions.length, 2);
    assert.deepEqual(questions[1], { path: '/api/agent', fields: ['question', 'reportId'], reportId: 'current', question: '为什么是这个分数？' });
    assert.match(await evaluate(`document.querySelector('#agent-log .agent-msg:last-child .agent-bubble').textContent`), /总分/);
    await evaluate(`document.querySelector('[data-baselines]').click()`);
    await until('.assurance select');
    for (const [id, expected] of [['old', '建议暂停发布'], ['', '需人工复核']]) {
      await evaluate(`{const picker = document.querySelector('.assurance select'); picker.value = '${id}'; picker.dispatchEvent(new Event('change'))}`);
      await until('.assurance select:not(:disabled)');
      assert.equal(await evaluate(label), expected);
    }
    async function run(mode) {
      await evaluate(`document.querySelector('#ag-mode').value = '${mode}'; document.querySelector('#run-investigation').click()`);
      await until('#run-investigation:not(:disabled)');
      return evaluate(`document.querySelector('[data-ag-status]').textContent`);
    }
    assert.match(await run('quick'), /版本.*重启/);
    api.set('/healthz', { ok: true });
    assert.match(await run('quick'), /版本.*重启/);
    assert.equal(requests.length, 1, '已知是旧服务时不能再启动写入');
    api.set('/healthz', health);
    mockStream = null;
    assert.match(await run('deep'), /已保存/);
    assert.equal(await evaluate(`!!document.querySelector('[data-ag-fallbacks]')`), false);
    await until('[data-committee-decision=review]');
    assert.deepEqual(requests, ['?reportId=current&mode=quick', '?reportId=current&mode=deep']);
    assert.ok(await evaluate(`document.querySelector('[data-ag-status]').textContent.includes('已保存')`));
    assert.equal(await evaluate(`document.querySelectorAll('[data-ag-result] .ag-card').length`), 11);
    await evaluate(`document.querySelector('#check-search').value = ''; document.querySelector('.ag-review [data-evidence-id=gap]').click()`);
    assert.equal(await evaluate(`document.querySelector('#check-search').value`), 'gap');
    await evaluate(`document.querySelectorAll('[data-ag-result] details').forEach(d => d.open = true)`);
    const cards = await evaluate(`Array.from(document.querySelectorAll('[data-ag-result] .ag-card'), card => ({
      id: card.dataset.agent, status: card.querySelector('.ag-status').innerText,
      counts: Array.from(card.querySelectorAll('.ag-counts dd'), n => Number(n.innerText)),
    }))`);
    assert.deepEqual(cards.find(a => a.id === 'perf').counts, [0, 0, 1, 0, 0, 0]);
    assert.deepEqual(cards.find(a => a.id === 'browser').counts, [0, 0, 0, 1, 0, 0]);
    assert.equal(cards.find(a => a.id === 'browser').status, '初审完成');
    assert.equal(cards.find(a => a.id === 'perf').status, '初审完成');
    assert.equal(await evaluate(`document.querySelectorAll('.ag-card.is-fail').length`), 0);
    assert.match(await evaluate(`document.querySelector('[data-agent=perf] .ag-split').innerText`), /未达标 1 项/);
    assert.ok(cards.filter(a => !a.counts.length).every(a => a.status === '无可评项'));
    assert.ok(await evaluate(`Array.from(document.querySelectorAll('.ag-counts, .ag-counts div')).every(el => el.scrollWidth <= el.clientWidth)`));
    assert.ok(await evaluate(`Array.from(document.querySelectorAll('.ag-card, .ag-ref, .ag-synthesis')).every(el => el.getBoundingClientRect().right <= innerWidth)`));
    mockStream = 'event: failure\ndata: {"error":"保存失败"}\n\n';
    assert.equal(await run('quick'), '保存失败');
    mockStream = 'event: start\ndata: {\n\n';
    assert.match(await run('quick'), /消息格式错误.*start/);
    mockStream = 'event: done\ndata: {"investigation":{"reportId":"current","mode":"quick"}}\n\n';
    assert.match(await run('quick'), /版本.*重启/);
    mockStream = ': disconnected\n\n';
    assert.match(await run('quick'), /连接中断/);
    assert.ok(await evaluate(`!!document.querySelector('[data-ag-result]:not([hidden]) [data-committee-decision=review]')`));
    mockStream = null;
    assert.match(await run('quick'), /已保存/);
    assert.match(await evaluate(`document.querySelector('.ag-synth-head').textContent`), /快速轮检/);
    const stored = await (await fetch(base + '/api/report/current', { headers: { cookie } })).json();
    assert.equal(stored.report.investigation.mode, 'quick');
    assert.equal(stored.report.investigation.metrics.calls, 0);
    assert.equal(await evaluate('document.documentElement.scrollWidth'), 390);
    assert.ok(await evaluate(`Array.from(document.querySelectorAll('.assurance article, .assurance select, .assurance table')).every(el => el.getBoundingClientRect().right <= innerWidth)`));

    api.set('/api/ai/status', { local: false, providers: [{ id: 'deepseek', name: 'DeepSeek', model: 'deepseek-chat' }] });
    await loadPage(page, 'http://ui.test/', 100);
    await evaluate(`document.querySelector('#model-open').click()`);
    await until('#model-dialog[open] [type=submit]:not(:disabled)');
    assert.equal(await evaluate(`document.querySelector('#model-own').disabled`), true);
    assert.equal(await evaluate(`document.querySelector('[name=source]').value`), 'rules');
    assert.deepEqual(errors, []);
  }
  try { await withChrome(50000, cdp => withPage(cdp, verify), { offline: true }); }
  catch (err) { if (err.message === 'NO_CHROME') return t.skip('未安装 Chrome'); throw err; }
});
