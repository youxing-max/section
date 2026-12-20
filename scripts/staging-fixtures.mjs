import { createReportStore } from '../lib/store.mjs';

export const ids = { baseline: 'staging-a-baseline', report: 'staging-a-current', other: 'staging-b-current' };
const domain = 'section-staging.invalid';
export const hosts = { a: 'a.' + domain, b: 'b.' + domain };
export const fixtureRuleset = 'staging-fixture-v1';

export async function syntheticSnapshots() {
  const report = (id, hostname, pass, day) => ({
    id, hostname, apex: domain, target: 'https://' + hostname, createdAt: `2026-01-${day}T00:00:00.000Z`,
    ruleset: fixtureRuleset, score: pass ? 100 : 0, grade: pass ? 'A' : 'F', tone: pass ? 'excellent' : 'critical',
    stats: { total: 1, pass: Number(pass), warn: 0, fail: Number(!pass), na: 0 }, dimensions: [],
    diagnosis: { headline: '合成预发报告，不代表真实站点', paragraphs: [], topPriorities: [] },
    checks: [{ id: 'tls_version', dimension: 'transport', title: '合成传输检查', status: pass ? 'pass' : 'fail',
      score: pass ? 100 : 0, weight: 1, value: '合成记录', evidence: 'scored' }],
  });
  const reports = [[report(ids.baseline, hosts.a, true, '01'), report(ids.report, hosts.a, false, '02')],
    [report(ids.other, hosts.b, true, '01')]];
  return Promise.all(reports.map(async entries => {
    let snapshot = null;
    const store = createReportStore({ read: () => snapshot, commit: change => {
      const next = change(snapshot);
      snapshot = next.snapshot ?? snapshot;
      return next.result;
    } });
    for (const entry of entries) await store.saveReport(entry);
    return snapshot;
  }));
}
