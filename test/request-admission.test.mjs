import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { localFixture } from './local-fixture.mjs';

test('来自两个进程的请求必须同时满足账户和全局预算，窗口重置且时钟回拨不放行', async t => {
  const root = await localFixture();
  t.after(() => rm(root, { recursive: true, force: true }));
  const lib = pathToFileURL(join(root, 'lib/request-admission.mjs')).href;
  const processCode = [
    'const { createLocalAdmission } = await import(process.argv[1]);',
    'const [owner, cost, ms] = process.argv.slice(2);',
    'const admit = createLocalAdmission({ perOwner: 18, total: 20, now: () => Number(ms) });',
    'process.stdout.write(JSON.stringify(await admit({ owner, cost: Number(cost) })));',
  ].join('\n');
  const exec = promisify(execFile);
  const opts = { cwd: root, env: {}, timeout: 10000 };
  const call = async (owner, cost, ms = 1001) => {
    const { stdout } = await exec(process.execPath, ['--input-type=module', '-e', processCode, lib, owner, String(cost), String(ms)], opts);
    return JSON.parse(stdout);
  };
  const a = 'a'.repeat(64), b = 'b'.repeat(64);
  const concurrent = await Promise.all([call(a, 17), call(a, 17)]);
  assert.equal(concurrent.filter(r => r.allowed).length, 1);
  assert.equal(concurrent.find(r => !r.allowed).retryAfter, 59);
  assert.equal((await call(a, 1)).allowed, true);
  assert.equal((await call(a, 1)).allowed, false);
  assert.equal((await call(b, 2)).allowed, true);
  assert.equal((await call(b, 1)).allowed, false);
  assert.equal((await call(a, 17, 60000)).allowed, true);
  await assert.rejects(call(a, 1, 1000), /预算时钟异常/);
});
