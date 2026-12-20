// lib/store.mjs —— 极简 JSON 持久化：报告、历史、通知、复检调度
import crypto from 'node:crypto';
import { isIP } from 'node:net';
import { localDocuments, ownerDocuments } from './persist.mjs';
import { scopeKey, diffReports, acceptanceFor } from './drift.mjs';

const MAX_REPORTS = 200;
const MAX_HISTORY = 40;
const MAX_NOTIFICATIONS = 60;

const emptyDb = () => ({ reports: {}, history: {}, notifications: [], domains: [] });

// Older releases bucketed IPv4 literals by their last two octets (for example
// 203.0.113.42 was stored under "113.42"). Re-key those entries from the
// report's real hostname on every read/transaction so old real reports remain
// visible, newest-first, without mixing unrelated IPs or leaving duplicate rows.
function normalizeHistory(db) {
  const buckets = {};
  const seen = new Set();
  for (const [bucketKey, entries] of Object.entries(db.history)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      if (!entry || typeof entry.id !== 'string' || seen.has(entry.id)) continue;
      const report = db.reports[entry.id];
      const rawHost = String(report?.hostname || entry.hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
      const key = isIP(rawHost) ? rawHost : bucketKey;
      if (!Array.isArray(buckets[key])) buckets[key] = [];
      buckets[key].push(entry);
      seen.add(entry.id);
    }
  }
  for (const key of Object.keys(buckets)) {
    buckets[key] = buckets[key].sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || ''))).slice(0, MAX_HISTORY);
  }
  db.history = buckets;
  db.domains = Object.keys(buckets);
  return db;
}

function parseDoc(raw) {
  if (raw === null) return emptyDb();
  const db = JSON.parse(raw);
  const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  if (!object(db) || !object(db.reports) || !object(db.history) || !Array.isArray(db.domains) || !Array.isArray(db.notifications)) {
    throw new Error('报告存储格式无效。');
  }
  return normalizeHistory(db);
}

export function newId(prefix = 'rpt') {
  return prefix + '_' + crypto.randomBytes(6).toString('hex');
}

// commit must read and commit the same owner's document atomically, or reject it without publishing.
export function createReportStore({ read, commit }) {
  async function load() { return parseDoc(await read()); }

  function transact(change) {
    return commit(raw => {
      const db = parseDoc(raw);
      const result = change(db);
      return { result, snapshot: result === null ? null : JSON.stringify(db) };
    });
  }

  function saveReport(report) {
    return transact(db => insertReport(db, report));
  }

  function insertReport(db, report) {
    const id = report.id || newId();
    const key = report.apex || report.hostname;
    const bucket = db.history[key] || [];
    const previous = bucket.map(h => db.reports[h.id]).find(r => r && r.id !== id && scopeKey(r) === scopeKey(report));
    const drift = diffReports(previous, report);
    const record = { ...report, id, drift, acceptance: acceptanceFor(report, drift) };
    db.reports[id] = record;
    bucket.unshift({ id, score: record.score, grade: record.grade, gradeLabel: record.gradeLabel, createdAt: record.createdAt,
      target: record.target, hostname: record.hostname, deepScan: record.deepScan, ruleset: record.ruleset });
    db.history[key] = bucket.slice(0, MAX_HISTORY);

    if (!db.domains.includes(key)) db.domains.push(key);

    const ids = Object.keys(db.reports);
    if (ids.length > MAX_REPORTS) {
      // 按域保留：每个域最多保留 MAX_PER_DOMAIN 条，而不是全局按时间淘汰。
      // 否则低频域会整个从看板消失，下次扫描 drift 变 null。
      const MAX_PER_DOMAIN = 20;
      const byDomain = {};
      for (const id of ids) {
        const h = db.reports[id].hostname || 'unknown';
        if (!byDomain[h]) byDomain[h] = [];
        byDomain[h].push(id);
      }
      const dropped = new Set();
      for (const domain of Object.keys(byDomain)) {
        const domainIds = byDomain[domain].sort((a, b) => String(db.reports[a].createdAt).localeCompare(String(db.reports[b].createdAt)));
        if (domainIds.length > MAX_PER_DOMAIN) {
          for (const oldId of domainIds.slice(0, domainIds.length - MAX_PER_DOMAIN)) dropped.add(oldId);
        }
      }
      for (const oldId of dropped) delete db.reports[oldId];
      // 只删 reports 会留下悬挂引用：history 指向已删报告、domain.latest 失效，
      // 前端点历史卡 404，下次扫描还会把 drift 误判成「首扫」。
      for (const key of Object.keys(db.history)) {
        db.history[key] = db.history[key].filter((h) => !dropped.has(h.id));
        if (db.history[key].length === 0) delete db.history[key];
      }
      db.domains = db.domains.filter((d) => db.history[d] && db.history[d].length > 0);
    }

    return record;
  }

  function updateReport(id, patch) {
    return transact(db => {
      if (!Object.hasOwn(db.reports, id)) return null;
      db.reports[id] = { ...db.reports[id], ...patch };
      return db.reports[id];
    });
  }

  async function getReport(id) {
    const db = await load();
    return Object.hasOwn(db.reports, id) ? db.reports[id] : null;
  }

  async function listHistory(domain) {
    const db = await load();
    return Object.hasOwn(db.history, domain) ? db.history[domain] : [];
  }

  async function listDomains() {
    const db = await load();
    // 兼容旧版根域分桶，但每条趋势线只收录同一站点和模式。
    const groups = new Map();
    for (const domain of db.domains) {
      for (const entry of db.history[domain] || []) {
        const report = db.reports[entry.id];
        const key = report && scopeKey(report);
        if (!key) continue;
        if (!groups.has(key)) groups.set(key, { domain, timeline: [] });
        groups.get(key).timeline.push({ ...entry, deepScan: Boolean(report.deepScan), ruleset: report.ruleset });
      }
    }
    return Array.from(groups.values(), ({ domain, timeline }) => {
      const [latest, previous = null] = timeline;
      const report = db.reports[latest.id];
      const comparable = timeline.filter(h => h.id === latest.id || diffReports(db.reports[h.id], report)?.scoreComparable);
      return { domain, latest, previous, timeline, count: timeline.length,
        delta: previous ? diffReports(db.reports[previous.id], report)?.scoreDelta ?? null : null,
        trend: comparable.slice(0, 12).map(h => h.score).filter(Number.isFinite).reverse() };
    }).sort((a, b) => String(b.latest.createdAt).localeCompare(String(a.latest.createdAt)));
  }

  function addNotification(notification) {
    return transact(db => {
      const record = { id: newId('ntf'), createdAt: new Date().toISOString(), read: false, ...notification };
      db.notifications = [record, ...db.notifications].slice(0, MAX_NOTIFICATIONS);
      return record;
    });
  }

  async function listNotifications({ unreadOnly = false } = {}) {
    const db = await load();
    return (db.notifications || []).filter((n) => (unreadOnly ? !n.read : true));
  }

  function markAllRead() {
    return transact(db => {
      db.notifications = db.notifications.map(n => ({ ...n, read: true }));
    });
  }

  async function stats() {
    const db = await load();
    const reports = Object.values(db.reports);
    const scores = reports.map((r) => r.score).filter((s) => typeof s === 'number');
    const avg = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null;
    const worst = reports.filter(r => Number.isFinite(r.score)).sort((a, b) => a.score - b.score)[0] || null;
    return {
      totalScans: reports.length,
      domains: db.domains.length,
      avgScore: avg,
      worst: worst ? { domain: worst.hostname, score: worst.score, grade: worst.grade } : null,
      unreadNotifications: (db.notifications || []).filter((n) => !n.read).length,
    };
  }

  return { load, saveReport, getReport, updateReport, listHistory, listDomains, addNotification, listNotifications, markAllRead, stats };
}

export function openPrivateStore(ownerKey) {
  return createReportStore(ownerDocuments(ownerKey));
}

export const { load, saveReport, getReport, updateReport, listHistory, listDomains, addNotification, listNotifications, markAllRead, stats } = createReportStore(localDocuments);

/* ===== 复检调度：默认 7 天，可用 SHIPCHECK_RECHECK_MINUTES 覆盖（演示用） ===== */
let schedulerHandle = null;

export function startScheduler({ runCheck, intervalMinutes } = {}) {
  if (schedulerHandle) return schedulerHandle;
  const raw = intervalMinutes === undefined
    ? Number(process.env.SHIPCHECK_RECHECK_MINUTES || 7 * 24 * 60)
    : Number(intervalMinutes);
  // 非法值（abc / NaN / 负数）会让 age < NaN 恒为 false，导致每 tick 全量复检。
  const minutes = Number.isFinite(raw) && raw > 0 ? raw : 7 * 24 * 60;
  const tick = async () => {
    if (typeof runCheck !== 'function') return;
    const db = await load();
    const now = Date.now();
    for (const domain of db.domains) {
      const bucket = db.history[domain] || [];
      const latest = bucket[0];
      if (!latest) continue;
      const ts = new Date(latest.createdAt).getTime();
      if (!Number.isFinite(ts)) continue;
      const ageMinutes = (now - ts) / 60000;
      if (ageMinutes < minutes) continue;
      try {
        const report = await runCheck(latest.target || latest.hostname || domain);
        // runCheck 返回 null 表示「这一轮被锁占用，跳过」，不是失败。
        // 之前没判空会抛 TypeError，然后被 catch 成「复检失败」通知，每个 tick 刷一次。
        if (!report) continue;
        const delta = report.drift?.previousId === latest.id ? report.drift.scoreDelta : null;
        if (Number.isFinite(delta) && delta <= -10) {
          await addNotification({
            type: 'score-drop',
            domain,
            title: domain + ' 体检分数下降 ' + Math.abs(delta) + ' 分',
            body: '从 ' + latest.score + ' 分变为 ' + report.score + ' 分，建议复看。',
            reportId: report.id,
          });
        }
      } catch {
        await addNotification({
          type: 'recheck-failed',
          domain,
          title: domain + ' 复检失败',
          body: '本次自动复检未能完成，请稍后手动重试。',
        });
      }
    }
  };
  schedulerHandle = setInterval(() => {
    tick().catch(() => {});
  }, 60 * 1000);
  if (schedulerHandle.unref) schedulerHandle.unref();
  return schedulerHandle;
}
