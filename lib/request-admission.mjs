import { localAdmissionDocuments } from './persist.mjs';

const period = 60_000;
const validOwner = owner => typeof owner === 'string' && /^[a-f0-9]{64}$/.test(owner);
const counter = value => Number.isSafeInteger(value) && value >= 0;

function readLedger(raw, slot) {
  const ledger = raw === null ? { slot, used: 0, owners: {} } : JSON.parse(raw);
  if (!ledger || !counter(ledger.slot) || !counter(ledger.used) ||
      !ledger.owners || typeof ledger.owners !== 'object' || Array.isArray(ledger.owners)) {
    throw new Error('预算账本格式异常。');
  }
  if (ledger.slot > slot) throw new Error('预算时钟异常。');
  if (ledger.slot < slot) return { slot, used: 0, owners: {} };
  let total = 0;
  for (const [key, count] of Object.entries(ledger.owners)) {
    if (!validOwner(key) || !counter(count)) throw new Error('预算账本格式异常。');
    total += count;
  }
  if (total !== ledger.used) throw new Error('预算账本格式异常。');
  return ledger;
}

export function createAdmission({ commit }, { perOwner, total, now = Date.now }) {
  if (!counter(perOwner) || !counter(total) || perOwner < 1 || total < perOwner || typeof now !== 'function') {
    throw new TypeError('预算配置无效。');
  }
  return ({ owner, cost }) => {
    if (!validOwner(owner) || !counter(cost) || cost < 1) throw new TypeError('预算请求无效。');
    return commit(raw => {
      const ms = now();
      if (!counter(ms)) throw new Error('预算时钟异常。');
      const slot = Math.floor(ms / period);
      const ledger = readLedger(raw, slot);
      const usedByOwner = ledger.owners[owner] ?? 0;
      if (cost > perOwner - usedByOwner || cost > total - ledger.used) {
        return { snapshot: null, result: { allowed: false, retryAfter: Math.ceil((period - ms % period) / 1000) } };
      }
      ledger.owners[owner] = usedByOwner + cost;
      ledger.used += cost;
      return { snapshot: JSON.stringify(ledger), result: { allowed: true } };
    });
  };
}

// shortcut: 文件预算仅供同机预验，跨主机上线需要共享原子存储。
export const createLocalAdmission = options => createAdmission(localAdmissionDocuments, options);
