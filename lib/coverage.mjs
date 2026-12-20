import { pageScope, scopeReason } from '../public/report-facts.js';
export { pageScope };

// 结论、证据和分数是三件事。旧版 status:na 保持兼容，另记原因。
export const RULESET = 'section-3.1';
const conditional = new Set(['hsts_subdomains', 'hsts_preload', 'spf_lookup', 'cookie_present']);

export function evidenceOf(check) {
  if (!check) return 'missing';
  if (['partial', 'unknown', 'na', 'info'].includes(check.evidence)) return check.evidence;
  if (Number.isFinite(check.score) && ['pass', 'warn', 'fail'].includes(check.status)) return 'scored';
  return conditional.has(check.id) ? 'na' : 'unknown';
}

export function normalizeEvidence(check) {
  const evidence = evidenceOf(check);
  return evidence === 'scored' ? { ...check, evidence }
    : { ...check, evidence, score: null, status: 'na', fix: null };
}

export function coverageOf(checks, dimensions) {
  const counts = { scored: 0, unknown: 0, partial: 0, na: 0, info: 0 };
  for (const c of checks) counts[evidenceOf(c)]++;
  const eligible = counts.scored + counts.unknown + counts.partial;
  const active = dimensions.filter(d => Number.isFinite(d.score));
  return { ...counts, eligible, total: checks.length,
    percent: eligible ? Math.round(counts.scored * 1000 / eligible) / 10 : null,
    activeDimensions: active.length, totalDimensions: dimensions.length,
    activeWeight: active.reduce((sum, d) => sum + d.weight, 0),
    totalWeight: dimensions.reduce((sum, d) => sum + d.weight, 0),
  };
}

// 静态正文、浏览器观察和响应元数据是三类独立证据；正文截断不能否定独立观察。
const bodyIds = new Set(['mixed_content', 'sri', 'error_leak']);
const staticGroups = new Set(['privacy', 'perf', 'supply']);
const htmlGroups = new Set(['browser', 'exec']);
const responseGroups = new Set(['cookie', 'edge']);
const responseIds = new Set(['hsts', 'hsts_subdomains', 'hsts_preload', 'header_coverage', 'server_banner',
  'x_powered_by', 'framework_headers', 'cors_wildcard', 'xss_protection']);
export const isHtml = mime => mime === 'text/html' || mime === 'application/xhtml+xml';

export function pageEvidence(checks, { scope, mime, truncated }) {
  const unavailable = scopeReason(scope);
  const html = isHtml(mime);
  return checks.map(c => {
    const body = bodyIds.has(c.id) || staticGroups.has(c.dimension);
    const page = body || htmlGroups.has(c.dimension) || c.id === 'xss_protection';
    let evidence, detail;
    if (unavailable && (page || responseGroups.has(c.dimension) || responseIds.has(c.id))) {
      evidence = 'unknown';
      detail = unavailable;
    } else if (!html && (page || c.id === 'error_page_leak')) {
      evidence = mime ? 'na' : 'unknown';
      detail = mime ? '此项仅适用于 HTML 页面。' : '缺少内容类型，无法确认是否为 HTML。';
    } else if (truncated && body) {
      evidence = 'partial';
      detail = '首页正文已截断，不能根据片段判断完整页面。';
    } else return c;
    const value = { partial: '部分覆盖', unknown: '未验证', na: '不适用' }[evidence];
    return { ...c, score: null, status: 'na', evidence, value, detail, fix: null };
  });
}
