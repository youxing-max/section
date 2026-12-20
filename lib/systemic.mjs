// lib/systemic.mjs —— 多站点系统性分析
//
// 单站点报告回答「这个站哪里错」，系统性分析回答「我们的模板哪里错」。
// 企业里真正的成本不在单个站点，在「一套模板复制到 40 个站点」——
// 修一处等于修 40 处，漏一处等于漏 40 处。

export function analyzeSystemic(reports) {
  const valid = (reports || []).filter((r) => r && Array.isArray(r.checks) && r.checks.length > 0);
  if (valid.length < 2) {
    return { enough: false, totalSites: valid.length, patterns: [], headline: '至少需要 2 个站点才能做系统性分析。' };
  }

  const index = new Map();
  for (const report of valid) {
    for (const check of report.checks) {
      if (!check?.id) continue;
      if (!index.has(check.id)) {
        index.set(check.id, {
          id: check.id,
          title: check.title,
          dimension: check.dimension,
          why: check.why,
          fix: check.fix || null,
          failing: [],
          passing: [],
          applicable: 0,
        });
      }
      const entry = index.get(check.id);
      if (!['pass', 'warn', 'fail'].includes(check.status)) continue;
      entry.applicable += 1;
      if (check.status === 'fail' || check.status === 'warn') {
        entry.failing.push({ hostname: report.hostname, reportId: report.id, status: check.status, value: check.value, score: check.score });
      } else {
        entry.passing.push(report.hostname);
      }
    }
  }

  const patterns = Array.from(index.values())
    .filter((e) => e.applicable >= 2 && e.failing.length >= 2)
    .map((e) => {
      const ratio = e.failing.length / e.applicable;
      return {
        ...e,
        ratio,
        failCount: e.failing.filter(c => c.status === 'fail').length,
        warnCount: e.failing.filter(c => c.status === 'warn').length,
        affectedCount: e.failing.length, siteCount: e.applicable, missingCount: valid.length - e.applicable,
        pattern: e.failing.length === valid.length && e.failing.every(c => c.status === 'fail')
          ? 'template' : e.failing.length / valid.length >= 0.6 ? 'majority' : 'scattered',
      };
    })
    .sort((a, b) => b.ratio - a.ratio || b.failCount - a.failCount);

  const templates = patterns.filter((p) => p.pattern === 'template');
  const majority = patterns.filter((p) => p.pattern === 'majority');

  const byDimension = {};
  for (const p of patterns) {
    if (!byDimension[p.dimension]) byDimension[p.dimension] = { dimension: p.dimension, count: 0, worstRatio: 0 };
    byDimension[p.dimension].count += 1;
    byDimension[p.dimension].worstRatio = Math.max(byDimension[p.dimension].worstRatio, p.ratio);
  }

  return {
    enough: true,
    totalSites: valid.length,
    sites: valid.map((r) => ({ hostname: r.hostname, score: r.score, grade: r.grade, reportId: r.id })),
    patterns,
    templates,
    majority,
    scattered: patterns.filter((p) => p.pattern === 'scattered'),
    byDimension: Object.values(byDimension).sort((a, b) => b.count - a.count),
    headline: patterns.length ? patterns.length + ' 项在多个站点出现偏弱或失败，建议先核对是否共用配置。'
      : '已评分项中未见重复问题。',
  };
}
