import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { test } from 'node:test';

const root = new URL('../', import.meta.url);
const exec = promisify(execFile);

test('Edge 函数全部通过只读入口，禁止访问业务数据及触发任务', async () => {
  const routes = new URL('node-functions/', root);
  const files = (await fs.readdir(routes, { recursive: true })).filter(file => file.endsWith('.js'));
  assert.ok(files.length > 10);
  for (const file of files) {
    const { onRequest } = await import(new URL(file, routes));
    for (const method of ['GET', 'POST', 'HEAD']) {
      const request = new Request('https://isolated.example.test/', { method });
      const response = await onRequest({ request });
      const health = ['healthz.js', 'api/healthz.js'].includes(file) && method !== 'POST';
      assert.equal(response.status, health ? 200 : 403, `${file} ${method}`);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      if (method === 'HEAD') assert.equal(await response.text(), '');
      else if (health) assert.equal((await response.json()).mode, 'read-only-preview');
      else assert.equal((await response.json()).code, 'PREVIEW_READ_ONLY');
    }
  }
  assert.equal(JSON.parse(await fs.readFile(new URL('edgeone.json', root), 'utf8')).schedules?.length ?? 0, 0);
  assert.doesNotMatch(await fs.readFile(new URL('edgeone.config.ts', root), 'utf8'), /schedules\s*:/);
});

test('发布预览只打包合成页面，正式部署命令故障关闭', async t => {
  const config = { cwd: fileURLToPath(root), env: {} };
  const { stdout } = await exec(process.execPath, ['scripts/prepare-preview.mjs'], config);
  const out = stdout.trim();
  assert.match(out, /[/]section-preview-[A-Za-z0-9]+$/);
  t.after(() => fs.rm(out, { recursive: true, force: true }));
  assert.deepEqual((await fs.readdir(out)).sort(), ['edgeone.json', 'public']);
  assert.deepEqual(await fs.readdir(join(out, 'public')), ['index.html']);
  const page = await fs.readFile(join(out, 'public/index.html'), 'utf8');
  assert.match(page, /合成报告/);
  assert.doesNotMatch(page, /<script|<form|<input|https?:[/][/]/i);
  const scripts = JSON.parse(await fs.readFile(new URL('package.json', root), 'utf8')).scripts;
  for (const name of ['deploy', 'deploy:json']) assert.equal(scripts[name], 'node scripts/release-guard.mjs');
  await assert.rejects(exec(process.execPath, ['scripts/release-guard.mjs'], config), err => err.code === 1 && /正式发布已锁定/.test(err.stderr));
});

test('隔离预发产物使用真实报告路由，不包含站点检测、调度、个人模型入口或运行数据', async t => {
  const { stdout } = await exec(process.execPath, ['scripts/prepare-private-preview.mjs'], { cwd: fileURLToPath(root), env: {} });
  const out = stdout.trim();
  assert.match(out, /[/]section-staging-[A-Za-z0-9]+$/);
  t.after(() => fs.rm(out, { recursive: true, force: true }));
  const entries = await fs.readdir(out, { recursive: true });
  assert.deepEqual((await fs.readdir(out)).sort(), ['edgeone.json', 'lib', 'node-functions', 'package.json', 'public']);
  assert.deepEqual((await fs.readdir(join(out, 'public'))).sort(), [
    'index.html', 'release-coverage.js', 'release-drift.js', 'release-lab.js', 'report-facts.js', 'report.js',
    'staging-build.js', 'staging.css', 'staging.js', 'styles.css',
  ]);
  assert.match(await fs.readFile(join(out, 'public/index.html'), 'utf8'), /私有报告预发/);
  assert.ok(!entries.some(p => /(?:^|[/])(?:[.]env(?:[.]|$)|data(?:[/]|$)|server[.]mjs$|probe[.]mjs$|preview[.]html$)/.test(p)));
  const routes = entries.filter(p => p.startsWith('node-functions/') && p.endsWith('.js')).sort();
  assert.deepEqual(routes, [
    'api/agent.js', 'api/domains.js', 'api/history.js', 'api/investigate/stream.js', 'api/report/[id]/compare.js',
    'api/report/[id]/export.js', 'api/report/[id]/index.js', 'healthz.js', 'share/[id].js', 'share/[id]/[template].js',
  ].map(x => 'node-functions/' + x).sort());
  const probe = [
    'import { pathToFileURL } from "node:url";',
    'const checks = [];',
    'for (const file of process.argv.slice(1)) {',
    '  const { onRequest } = await import(pathToFileURL(file));',
    '  const result = await onRequest({ request: new Request("https://section.example.test/healthz") });',
    '  checks.push([result.status, (await result.json()).code, result.headers.get("x-section-build-id")]);',
    '}',
    'process.stdout.write(JSON.stringify(checks));',
  ].join(' ');
  const outcome = await exec(process.execPath, ['--input-type=module', '-e', probe, ...routes.map(file => join(out, file))], { cwd: out, env: {} });
  const buildId = (await exec(process.execPath, ['scripts/staging-build.mjs', out], { cwd: fileURLToPath(root), env: {} })).stdout.trim();
  assert.deepEqual(JSON.parse(outcome.stdout), routes.map(() => [503, 'STAGING_NOT_CONFIGURED', buildId]));
  assert.equal(JSON.parse(await fs.readFile(join(out, 'edgeone.json'), 'utf8')).schedules, undefined);
});

test('打包的函数只使用本次 Makers 请求上下文的环境变量，不回退到进程配置', async t => {
  const cwd = fileURLToPath(root);
  const { stdout } = await exec(process.execPath, ['scripts/prepare-private-preview.mjs'], { cwd, env: {} });
  const out = stdout.trim();
  assert.match(out, /[/]section-staging-[A-Za-z0-9]+$/);
  t.after(() => fs.rm(out, { recursive: true, force: true }));
  const probe = [
    'import { pathToFileURL } from "node:url";',
    'import assert from "node:assert/strict";',
    'let external = 0;',
    'globalThis.fetch = async () => { external++; throw new Error("offline fixture"); };',
    'const health = (await import(pathToFileURL(process.argv[1]))).onRequest;',
    'const domains = (await import(pathToFileURL(process.argv[2]))).onRequest;',
    'const env = { ...process.env, SHIPCHECK_STAGING_ORIGIN: "https://bound.example.test" };',
    'const configured = await health({ request: new Request(env.SHIPCHECK_STAGING_ORIGIN + "/healthz"), env });',
    'assert.equal(configured.status, 200);',
    'assert.equal((await configured.json()).mode, "section-private-staging");',
    'assert.match(configured.headers.get("x-section-build-id"), /^[a-f0-9]{64}$/);',
    'const denied = await domains({ request: new Request(env.SHIPCHECK_STAGING_ORIGIN + "/api/domains"), env });',
    'assert.equal(denied.status, 401);',
    'assert.equal((await denied.json()).code, "AUTH_REQUIRED");',
    'for (const current of [undefined, { ...env, SHIPCHECK_SUPABASE_SECRET_KEY: "" }]) {',
    '  const blocked = await health({ request: new Request(process.env.SHIPCHECK_STAGING_ORIGIN + "/healthz"), env: current });',
    '  assert.equal(blocked.status, 503);',
    '  assert.equal((await blocked.json()).code, "STAGING_NOT_CONFIGURED");',
    '}',
    'assert.equal(external, 0);',
  ].join(' ');
  await exec(process.execPath, ['--input-type=module', '-e', probe, join(out, 'node-functions/healthz.js'),
    join(out, 'node-functions/api/domains.js')], { cwd: out, env: {
    SHIPCHECK_STAGING_ONLY: '1', SHIPCHECK_STAGING_ORIGIN: 'https://process.example.test',
    SHIPCHECK_STAGING_TESTERS: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa,bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    SHIPCHECK_SUPABASE_URL: 'https://abcdefghijklmnopqrst.supabase.co',
    SHIPCHECK_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_fixture', SHIPCHECK_SUPABASE_SECRET_KEY: 'sb_secret_fixture',
  } });
});

test('预发版本指纹可重现，校验拒绝改动和白名单外文件', async t => {
  const opts = { cwd: fileURLToPath(root), env: {} };
  async function make() {
    const out = (await exec(process.execPath, ['scripts/prepare-private-preview.mjs'], opts)).stdout.trim();
    assert.match(out, /[/]section-staging-[A-Za-z0-9]+$/);
    t.after(() => fs.rm(out, { recursive: true, force: true }));
    return out;
  }
  const first = await make(), second = await make();
  const verify = async out => (await exec(process.execPath, ['scripts/staging-build.mjs', out], opts)).stdout.trim();
  const buildId = await verify(first);
  assert.match(buildId, /^[a-f0-9]{64}$/);
  assert.equal(await verify(second), buildId);
  assert.match(await fs.readFile(join(first, 'public/staging-build.js'), 'utf8'), new RegExp(buildId));
  await fs.appendFile(join(second, 'public/index.html'), '<!-- fixture version mismatch -->');
  await assert.rejects(verify(second), err => err.code === 1 && /指纹不一致/.test(err.stderr));
  await fs.writeFile(join(first, 'extra.txt'), 'fixture unexpected file');
  await assert.rejects(verify(first), err => err.code === 1 && /白名单/.test(err.stderr));
});
