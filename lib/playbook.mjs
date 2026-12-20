// lib/playbook.mjs —— 修复路线图：把「你有哪些问题」变成「按什么顺序修、修完怎样」
//
// 这是从「检测」走向「行动」的那一层。
// 输入是 67 项检查结果，输出是三个阶段：现在能做的、今天能做的、需要排期的。
// 每个阶段都给出：累计分数、断掉哪条攻击链、还剩什么风险。

import { DIMENSIONS } from './checks.mjs';

const MINUTES = {
  hsts: 5, hsts_preload: 5, hsts_subdomains: 3, https_redirect: 5,
  x_frame_options: 5, x_content_type_options: 3, referrer_policy: 3,
  permissions_policy: 5, cross_origin: 5, xss_protection: 2,
  server_banner: 3, x_powered_by: 3, framework_headers: 10,
  robots_txt: 5, robots_sensitive: 3, security_txt: 10, sitemap: 15,
  tls_version: 10, tls_cipher: 10,
  spf: 10, dmarc: 10, dmarc_rua: 10, caa: 5, mx: 5, dns_ttl: 5,
  mta_sts: 30, bimi: 60, dkim: 30, spf_lookup: 60,
  cookie_secure: 5, cookie_httponly: 5, cookie_samesite: 5, cookie_none_secure: 5,
  cache_control: 10, cache_validator: 5, compression: 10,
  http2: 10, http3: 30, cdn: 60,
  tls_cert_days: 15, tls_chain: 20, error_leak: 30, cors_wildcard: 20,
  csp: 120, mixed_content: 20, sri: 30, http_methods: 10,
  dnssec: 60, dns_consistency: 15, wildcard_dns: 10,
  trackers: 60, consent_manager: 120, gpc: 30, third_party_cookie: 60, fingerprinting: 60,
  resource_hints: 10, preload: 15, render_blocking: 45, image_format: 60,
  font_display: 5, dom_size: 120, ttfb: 90, redirect_hops: 10,
  third_party_scripts: 60, cdn_source: 30, outdated_libs: 45, inline_ratio: 60, script_dedup: 20,
  deep_git: 5, deep_env: 5, deep_ds_store: 3, deep_backup: 10,
  cert_san: 20, cert_issuer: 5, error_page_leak: 30, header_coverage: 20,
  subdomain_exposure: 90, subdomain_ip_diversity: 15, waf_protection: 90,
  cookie_present: 0,
};

const BUCKETS = [
  { id: 'now', label: '现在就能做', hint: '改配置或删文件，不需要动代码', max: 10 },
  { id: 'today', label: '今天能做完', hint: '需要改代码或改 DNS，单点可控', max: 60 },
  { id: 'plan', label: '需要排期', hint: '涉及架构或跨团队，先立计划', max: Infinity },
];

const baseHeadline = (c) => {
  const n = (MINUTES[c.id] === undefined ? 20 : MINUTES[c.id]);
  return n >= 60 ? Math.ceil(n / 60) + ' 小时' : n + ' 分钟';
};

function aggregate(checks) {
  const dims = DIMENSIONS.map((dim) => {
    const applicable = checks.filter((c) => c.dimension === dim.id && typeof c.score === 'number');
    const weight = applicable.reduce((s, c) => s + c.weight, 0);
    if (weight === 0) return null;
    return { weight: dim.weight, score: applicable.reduce((s, c) => s + c.score * c.weight, 0) / weight };
  }).filter(Boolean);
  const totalWeight = dims.reduce((s, d) => s + d.weight, 0);
  return totalWeight === 0 ? 0 : Math.round(dims.reduce((s, d) => s + d.score * d.weight, 0) / totalWeight);
}

function chainBroken(chain, fixedIds) {
  return (chain.breakpoints || []).some((b) => fixedIds.includes(b.checkId));
}

export function buildPlaybook(checks, attack) {
  const pending = checks
    .filter((c) => c.status === 'fail' || c.status === 'warn')
    .map((c) => {
      const minutes = MINUTES[c.id] === undefined ? 20 : MINUTES[c.id];
      return {
        id: c.id,
        title: c.title,
        dimension: c.dimension,
        status: c.status,
        currentValue: c.value,
        minutes: Math.max(1, minutes),
        effort: baseHeadline(c),
        gain: Math.round(((100 - c.score) * c.weight) / Math.max(1, minutes) * 10) / 10,
        points: Math.round(((100 - c.score) * c.weight) / 10) / 10,
      };
    })
    .sort((a, b) => a.minutes - b.minutes || b.points - a.points);

  if (pending.length === 0) {
    return { stages: [], pending: [], totalMinutes: 0, currentScore: aggregate(checks), projectedScore: aggregate(checks), chainsTotal: (attack && attack.total) || 0, chainsBroken: 0 };
  }

  const stages = BUCKETS.map((bucket, index) => {
    const lower = index === 0 ? 0 : BUCKETS[index - 1].max;
    const items = pending.filter((p) => p.minutes > lower && p.minutes <= bucket.max);
    return { ...bucket, items, lower };
  }).filter((s) => s.items.length > 0);

  const chains = (attack && attack.active) || [];
  const fixedSoFar = [];
  let elapsed = 0;
  const built = stages.map((stage) => {
    const stageFixed = [];
    let stageMinutes = 0;
    for (const item of stage.items) {
      fixedSoFar.push(item.id);
      stageFixed.push(item.id);
      stageMinutes += item.minutes;
    }
    elapsed += stageMinutes;
    const scoreAfter = aggregate(checks.map((c) => (fixedSoFar.includes(c.id) ? { ...c, score: 100 } : c)));
    return {
      ...stage,
      minutes: stageMinutes,
      elapsed,
      scoreAfter,
      scoreDelta: stageFixed.length,
      chainsBroken: chains.filter((ch) => chainBroken(ch, stageFixed)).map((ch) => ch.name),
    };
  });

  const allFixed = pending.map((p) => p.id);
  const finalScore = aggregate(checks.map((c) => (allFixed.includes(c.id) ? { ...c, score: 100 } : c)));

  return {
    stages: built,
    pending,
    currentScore: aggregate(checks),
    projectedScore: finalScore,
    totalMinutes: elapsed,
    totalHours: Math.round((elapsed / 60) * 10) / 10,
    chainsTotal: chains.length,
    chainsBroken: chains.filter((ch) => chainBroken(ch, allFixed)).length,
    quickWinMinutes: built.length > 0 ? built[0].minutes : 0,
    quickWinScore: built.length > 0 ? built[0].scoreAfter : aggregate(checks),
  };
}
