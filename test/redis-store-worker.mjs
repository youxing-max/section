import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { promisify } from 'node:util';
import { createRedisStores } from '../lib/redis-stores.mjs';

const [, , cli, socket, args] = process.argv;
const { owner, report, cost, perOwner, total, timestamp } = JSON.parse(args);
const exec = promisify(execFile);
let waiting = true;
const command = async (parts, { signal }) => {
  const { stdout } = await exec(cli, ['-e', '-s', socket, '--json', ...parts],
    { signal, timeout: 6000, maxBuffer: 8 * 1024 * 1024, env: {} });
  if (waiting && parts[0] === 'GET') {
    waiting = false;
    const next = once(process, 'message', { signal });
    process.send('snapshot-read');
    const [message] = await next;
    assert.equal(message, 'continue');
  }
  return JSON.parse(stdout);
};
const adapter = createRedisStores({ command, perOwner, total, now: () => timestamp });
try {
  const result = report ? await adapter.openStore(owner).saveReport(report) : await adapter.admit({ owner, cost });
  process.send({ result, pid: process.pid });
} finally {
  process.disconnect();
}
