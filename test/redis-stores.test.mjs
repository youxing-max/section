import assert from 'node:assert/strict';
import { execFile, fork, spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { route } from '../lib/edge-api.mjs';
import { createRedisStores } from '../lib/redis-stores.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';

const exec = promisify(execFile);
const issuer = 'https://identity.example.test';
const identities = ['fixture-a', 'fixture-b'].map(subject => ({ issuer, subject }));
const [owner, other] = identities.map(reportOwnerKey);
const timestamp = 1760000040100;
const limits = { perOwner: 18, total: 20, now: () => timestamp };
const report = id => ({ id, hostname: 'redis-fixture.invalid', createdAt: '2026-01-01T00:00:00Z', score: 100, checks: [] });

test('Redis 写入响应丢失时不自动重试、不回显传输详情', async () => {
  let writes = 0;
  const store = createRedisStores({ ...limits, command: async ([operation], { signal }) => {
    assert.ok(signal instanceof AbortSignal);
    if (operation === 'GET') return null;
    assert.equal(operation, 'EVAL');
    writes++;
    throw new Error('fixture-private-transport-detail');
  } }).openStore(owner);
  await assert.rejects(store.saveReport(report('uncertain')), { message: '报告事务暂不可用。' });
  assert.equal(writes, 1);
  assert.throws(() => createRedisStores({ ...limits }), /Redis/);
});

test('隔离 Redis 上两个独立应用进程不丢写、不超扣，异常退出后可回读', { timeout: 30000 }, async t => {
  const bin = process.env.SHIPCHECK_TEST_REDIS_BIN;
  if (!bin) return t.skip('未指定隔离测试的 Redis 二进制目录');
  assert.ok(isAbsolute(bin));
  const dir = await mkdtemp('/tmp/section-redis-');
  const socket = join(dir, 'redis.sock');
  const command = async (args, { signal } = {}) => {
    const { stdout } = await exec(join(bin, 'redis-cli'), ['-e', '-s', socket, '--json', ...args],
      { signal, timeout: 6000, maxBuffer: 8 * 1024 * 1024, env: {} });
    return JSON.parse(stdout);
  };
  let running;
  async function stop() {
    if (!running) return;
    const { child, exited } = running;
    running = undefined;
    child.kill('SIGKILL');
    await exited;
  }
  t.after(async () => {
    await stop();
    await rm(dir, { recursive: true, force: true });
  });
  async function start() {
    const child = spawn(join(bin, 'redis-server'), [
      '--port', '0', '--unixsocket', socket, '--unixsocketperm', '700', '--dir', dir,
      '--appendonly', 'yes', '--appendfsync', 'always', '--save', '', '--maxmemory-policy', 'noeviction',
    ], { stdio: 'ignore', env: {} });
    let stopped = false;
    const exited = new Promise(resolve => {
      const finish = () => { stopped = true; resolve(); };
      child.once('error', finish);
      child.once('exit', finish);
    });
    running = { child, exited };
    for (let i = 0; i < 50 && !stopped; i++) {
      if (await command(['PING']).catch(() => null) === 'PONG') return;
      await delay(20);
    }
    throw new Error('隔离 Redis 未就绪');
  }
  await start();

  const client = () => createRedisStores({ ...limits, command });
  const observer = client();
  async function race(a, b) {
    const children = [];
    let readers = 0;
    const result = await Promise.allSettled([a, b].map(operation => new Promise((resolve, reject) => {
      const payload = JSON.stringify({ ...limits, owner, timestamp, ...operation });
      const child = fork(new URL('./redis-store-worker.mjs', import.meta.url), [join(bin, 'redis-cli'), socket, payload], {
        env: {}, execArgv: [], stdio: ['ignore', 'ignore', 'inherit', 'ipc'], timeout: 8000, killSignal: 'SIGKILL',
      });
      children.push(child);
      let receipt;
      child.on('message', message => {
        if (message === 'snapshot-read') {
          if (++readers === 2) for (const peer of children) peer.send('continue', () => {});
        } else receipt = message;
      });
      child.once('error', reject);
      child.once('exit', (code, signal) => {
        if (code === 0 && receipt) resolve(receipt);
        else reject(new Error('隔离 Redis 应用进程异常退出: ' + (signal || code)));
      });
    })));
    for (const outcome of result) if (outcome.status === 'rejected') throw outcome.reason;
    const receipts = result.map(outcome => outcome.value);
    assert.equal(readers, 2, '两个应用进程都先读取，之后才能竞争写入');
    assert.notEqual(receipts[0].pid, receipts[1].pid);
    for (const { pid } of receipts) assert.notEqual(pid, process.pid);
    return receipts.map(receipt => receipt.result);
  }
  const ownReports = observer.openStore(owner);
  for (const [a, b] of [['first', 'second'], ['third', 'fourth']]) {
    assert.deepEqual((await race({ report: report(a) }, { report: report(b) })).map(r => r.id), [a, b]);
    assert.equal((await ownReports.getReport(a))?.id, a);
    assert.equal((await ownReports.getReport(b))?.id, b);
  }
  assert.equal(await observer.openStore(other).getReport('first'), null);
  const charges = await race({ cost: 17 }, { cost: 17 });
  assert.equal(charges.filter(x => x.allowed).length, 1);
  assert.equal((await observer.admit({ owner, cost: 2 })).allowed, false, '全站还有额度时，账号限额也必须单独生效');
  assert.equal((await observer.admit({ owner: other, cost: 3 })).allowed, true);

  await stop();
  await start();
  const recovered = client();
  for (const id of ['first', 'second', 'third', 'fourth']) assert.equal((await recovered.openStore(owner).getReport(id))?.id, id);
  assert.equal((await recovered.admit({ owner: other, cost: 1 })).allowed, false, '账号还有额度时，全站限额也必须单独生效');
  const detail = route('api/report/:id', { ...recovered, authenticate: () => identities[0] });
  const request = new Request('https://section.example.test/api/report/first');
  assert.equal((await detail({ request, params: { id: 'first' } })).status, 429, '预算在重启后继续生效');

  await stop();
  const unavailable = await detail({ request, params: { id: 'first' } });
  assert.equal(unavailable.status, 503);
  assert.equal((await unavailable.json()).code, 'BUDGET_UNAVAILABLE');
});
