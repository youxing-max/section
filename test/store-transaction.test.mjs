import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { promisify } from 'node:util';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { localFixture } from './local-fixture.mjs';

const exec = promisify(execFile);
const example = id => ({ id, hostname: 'example.test', createdAt: '2026-01-01T00:00:00.000Z', score: 100, checks: [] });

async function fixture(t) {
  const root = await localFixture();
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const cwd = process.cwd();
  const moduleUrl = pathToFileURL(join(root, 'lib/store.mjs')).href;
  let store;
  try {
    process.chdir(root);
    store = await import(moduleUrl);
  } finally { process.chdir(cwd); }
  return { root, store, moduleUrl, file: join(root, 'data/section.json') };
}

test('独立进程写入同一合成报告库，不覆盖已提交的报告', async t => {
  const { root, moduleUrl, file } = await fixture(t);
  const command = [
    'const { load, saveReport } = await import(process.argv[1]);',
    'await load();',
    'process.stdout.write("ready");',
    'await new Promise(r => process.stdin.once("data", r));',
    'await saveReport(JSON.parse(process.argv[2]));',
  ].join('\n');
  const config = { cwd: root, env: {} };
  const start = id => exec(process.execPath, ['--input-type=module', '-e', command, moduleUrl, JSON.stringify(example(id))], config);
  const a = start('sample-a');
  const b = start('sample-b');
  for (const run of [a, b]) run.catch(() => {});
  try {
    await Promise.all([a, b].map(run => Promise.race([run, once(run.child.stdout, 'data', { signal: AbortSignal.timeout(5000) })])));
    a.child.stdin.end('commit');
    b.child.stdin.end('commit');
    await Promise.all([a, b]);
  } finally {
    for (const run of [a, b]) if (run.child.exitCode === null) run.child.kill();
    await Promise.allSettled([a, b]);
  }
  const { reports } = JSON.parse(await fs.readFile(file, 'utf8'));
  assert.deepEqual(Object.keys(reports).sort(), ['sample-a', 'sample-b']);
});

test('提交失败不发布内存中未落盘的报告，下一次写入可继续', async t => {
  const { store } = await fixture(t);
  await store.saveReport(example('before'));
  const rename = t.mock.method(fs, 'rename', async () => { throw new Error('injected-write-error'); });
  await assert.rejects(store.saveReport(example('not-committed')), /injected-write-error/);
  rename.mock.restore();
  assert.equal(await store.getReport('not-committed'), null);
  await store.saveReport(example('after'));
  assert.equal((await store.stats()).totalScans, 2);
});

test('坏库不能当新库被覆盖', async t => {
  const { root, store, file } = await fixture(t);
  await fs.mkdir(join(root, 'data'));
  await fs.writeFile(file, 'invalid fixture');
  await assert.rejects(store.saveReport(example('unwritten')));
  assert.equal(await fs.readFile(file, 'utf8'), 'invalid fixture');
});
