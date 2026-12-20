import { randomUUID } from 'node:crypto';
import { createAdmission } from './request-admission.mjs';
import { createReportStore } from './store.mjs';

const ownerKey = /^[0-9a-f]{64}$/;
const revisionKey = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const snapshotLimit = 4 * 1024 * 1024;
const unavailable = () => new Error('报告事务暂不可用。');

// One key, one atomic condition and write. An empty expected revision only matches a missing key.
const compareAndSet = [
  "local current = redis.call('GET', KEYS[1])",
  "if current then",
  "  if string.sub(current, 1, 37) ~= ARGV[1] .. ':' then return 0 end",
  "elseif ARGV[1] ~= '' then return 0 end",
  "redis.call('SET', KEYS[1], ARGV[2])",
  "return 1",
].join(String.fromCharCode(10));

// Transport targets the same authoritative writer, honors the deadline, and never replays writes.
export function createRedisStores({ command, perOwner, total, now }) {
  if (typeof command !== 'function') throw new TypeError('Redis 事务传输未配置。');

  async function execute(args, signal) {
    try {
      signal.throwIfAborted();
      const result = await command(args, { signal });
      signal.throwIfAborted();
      return result;
    } catch { throw unavailable(); }
  }

  function documents(scope) {
    const key = 'section:staging:v1:' + scope;
    async function readRow(signal) {
      const row = await execute(['GET', key], signal);
      if (row === null) return null;
      if (typeof row !== 'string' || row[36] !== ':' || !revisionKey.test(row.slice(0, 36))) throw unavailable();
      const snapshot = row.slice(37);
      if (!snapshot || Buffer.byteLength(snapshot) > snapshotLimit) throw unavailable();
      return { revision: row.slice(0, 36), snapshot };
    }

    return {
      read: async () => (await readRow(AbortSignal.timeout(5000)))?.snapshot ?? null,
      commit: async change => {
        const signal = AbortSignal.timeout(5000);
        for (let attempt = 0; attempt < 5; attempt++) {
          const row = await readRow(signal);
          const { snapshot, result } = change(row?.snapshot ?? null);
          if (snapshot === null) return result;
          if (typeof snapshot !== 'string' || !snapshot || Buffer.byteLength(snapshot) > snapshotLimit) throw unavailable();
          const written = await execute(['EVAL', compareAndSet, '1', key, row?.revision ?? '', randomUUID() + ':' + snapshot], signal);
          if (written === 1) return result;
          if (written !== 0) throw unavailable();
          // Retry only a confirmed conflict; do not replay a write whose outcome is unknown.
        }
        throw unavailable();
      },
    };
  }

  return {
    openStore(owner) {
      if (typeof owner !== 'string' || !ownerKey.test(owner)) throw unavailable();
      return createReportStore(documents('report:' + owner));
    },
    admit: createAdmission(documents('admission'), { perOwner, total, now }),
  };
}
