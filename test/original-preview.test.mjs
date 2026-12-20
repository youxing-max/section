import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { syntheticDemoSnapshot } from '../scripts/demo-fixtures.mjs';
import { previewAllowed } from '../lib/edge-preview.mjs';

test('预览只放行合成报告查看、比较、问答和规则分析', () => {
  for (const path of ['/api/domains','/api/history','/api/systemic','/api/notifications','/api/ai/status','/api/report/demo-current','/api/report/demo-current/compare','/api/report/demo-current/export','/api/report/demo-current/ticket','/api/investigate/stream','/share/demo-current','/share/demo-current/paper','/healthz']) assert.equal(previewAllowed('GET',path),true,path);
  for (const path of ['/api/audit','/api/audit/stream','/api/batch','/api/verify','/api/ai/summary','/api/ai/chat','/api/investigate/stream','/api/report/../data','/api/report/demo-current/../../thing','/api/report/demo-current/deep']) assert.equal(previewAllowed('POST',path),false,path);
  assert.equal(previewAllowed('POST','/api/agent'),true);
  assert.equal(previewAllowed('GET','/api/agent'),false);
});

test('原版服务预览模式：需要受控入口、只读取合成数据并阻断扫描及模型', async t => {
  const cwd = await mkdtemp(join(tmpdir(), 'section-original-test-'));
  await mkdir(join(cwd, 'data'));
  await writeFile(join(cwd, 'data', 'section.json'), await syntheticDemoSnapshot());
  const key = 'scgw_' + 'a'.repeat(64);
  const child = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { cwd, env: { PATH: process.env.PATH || '/usr/bin:/bin', HOST:'127.0.0.1', PORT:'0', SHIPCHECK_PREVIEW_ONLY:'1', SHIPCHECK_PREVIEW_KEY:key } });
  let diagnostics = ''; child.stderr.setEncoding('utf8').on('data', s => { diagnostics += s; });
  try {
    const [ready] = await Promise.race([once(child.stdout, 'data', { signal: AbortSignal.timeout(6000) }), once(child, 'close').then(([c]) => { throw new Error('server exit '+c+' '+diagnostics); })]);
    const base = String(ready).trim().split(' ').at(-1);
    assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
    const call = (path, { method='GET', body, auth=true } = {}) => fetch(base + path, { method, headers: { ...(auth ? { authorization:'Bearer '+key } : {}), ...(body ? { 'content-type':'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    assert.equal((await call('/api/domains', { auth:false })).status, 401);
    const domains = await call('/api/domains'); assert.equal(domains.status, 200);
    const list = await domains.json(); assert.equal(list.domains[0].latest.id, 'demo-current'); assert.equal(list.stats.totalScans, 2);
    const report = await (await call('/api/report/demo-current')).json(); assert.equal(report.report.hostname, 'demo.section.invalid'); assert.equal(report.report.acceptance.status,'hold');
    assert.equal(report.report.checks.length,28); assert.equal(report.report.dimensions.length,14);
    const history = await (await call('/api/history?domain=section.invalid')).json(); assert.equal(history.history.length,2);
    const cmp = await (await call('/api/report/demo-current/compare?with=demo-baseline')).json(); assert.equal(cmp.comparison.acceptance.status,'hold');
    assert.equal((await call('/api/report/demo-current/export?format=json')).status,200);
    assert.match(await (await call('/api/report/demo-current/export?format=md')).text(), /demo\.section\.invalid/);
    assert.match(await (await call('/share/demo-current/paper')).text(), /demo\.section\.invalid/);
    assert.match(await (await call('/api/report/demo-current/ticket')).text(), /CSP/);
    const status = await (await call('/api/ai/status')).json(); assert.equal(status.enabled,false); assert.deepEqual(status.providers,[]);
    const answer = await (await call('/api/agent', { method:'POST', body:{ reportId:'demo-current', question:'现在是否可以上线？' } })).json(); assert.match(answer.answer,/正式验收：建议暂停发布/);
    assert.equal((await call('/api/notifications/read',{method:'POST'})).status,200);
    for (const [path, method, body] of [['/api/audit','POST',{target:'https://example.com'}],['/api/audit/stream?target=example.com','GET'],['/api/batch','POST',{targets:['example.com']}],['/api/verify','POST',{reportId:'demo-current',checkIds:['csp']}],['/api/ai/summary','POST',{reportId:'demo-current'}],['/api/ai/fix','POST',{reportId:'demo-current'}],['/api/ai/attack','POST',{reportId:'demo-current'}],['/api/ai/chat','POST',{reportId:'demo-current'}],['/api/investigate/stream','POST',{reportId:'demo-current',mode:'quick'}]]) assert.equal((await call(path,{method,body})).status,403,path);
    const stream = await (await call('/api/investigate/stream?reportId=demo-current&mode=quick')).text(); assert.match(stream,/event: done/); assert.match(stream,/event: start/);
    const after = await (await call('/api/report/demo-current')).json(); assert.equal(after.report.investigation.mode,'quick'); assert.equal(after.report.investigation.aiEnabled,false);
  } finally { if (child.exitCode === null) { const end = once(child,'close'); child.kill(); await end; } await rm(cwd,{recursive:true,force:true}); }
});
