// lib/ticket.mjs —— 修复工单：给研发一个人不需要安全背景也能执行的单子
//
// 扫描器都在输出「问题清单」；工单输出的是「动作」。
// 每一项包含：现状带实测值、影响带攻击链、精确配置、一条能跑的验证命令、责任域、工时。

const OWNER_BY_DIMENSION = {
  transport: '运维 / 网关',
  browser: '后端 / 网关',
  exposure: '后端 / 运维',
  dns: 'DNS 管理员',
  mail: '邮件 / IT',
  edge: '运维 / CDN',
  perf: '前端',
  supply: '前端',
  privacy: '法务 / 前端',
  discover: '运维',
  cookie: '后端',
};

const OWNER_OVERRIDE = {
  csp: '前端 / 后端',
  sri: '前端',
  trackers: '法务 / 前端',
  consent_manager: '法务 / 前端',
  subdomain_exposure: '运维 / DNS 管理员',
  deep_git: '运维',
  deep_env: '运维',
  mixed_content: '前端',
  render_blocking: '前端',
  image_format: '前端',
  waf_protection: '运维',
};

const VERIFY_COMMANDS = {
  hsts: 'curl -sI https://<domain> | grep -i strict-transport-security',
  https_redirect: 'curl -sI http://<domain> | head -1   # 期望 301 / 308',
  csp: 'curl -sI https://<domain> | grep -i content-security-policy',
  x_frame_options: 'curl -sI https://<domain> | grep -i x-frame-options',
  x_content_type_options: 'curl -sI https://<domain> | grep -i x-content-type-options',
  referrer_policy: 'curl -sI https://<domain> | grep -i referrer-policy',
  permissions_policy: 'curl -sI https://<domain> | grep -i permissions-policy',
  server_banner: 'curl -sI https://<domain> | grep -i "^server:"',
  x_powered_by: 'curl -sI https://<domain> | grep -i x-powered-by || echo OK',
  tls_version: 'echo | openssl s_client -connect <domain>:443 -servername <domain> 2>/dev/null | grep "Protocol\|Cipher"',
  tls_cert_days: 'echo | openssl s_client -connect <domain>:443 -servername <domain> 2>/dev/null | openssl x509 -noout -enddate',
  cookie_httponly: 'curl -sI https://<domain> | grep -i set-cookie',
  cookie_secure: 'curl -sI https://<domain> | grep -i set-cookie',
  cookie_samesite: 'curl -sI https://<domain> | grep -i set-cookie',
  spf: 'dig +short TXT <apex> | grep spf1',
  dmarc: 'dig +short TXT _dmarc.<apex>',
  caa: 'dig +short CAA <apex>',
  dnssec: 'dig +dnssec <apex> | grep -i "flags:.*ad"',
  mta_sts: 'dig +short TXT _mta-sts.<apex> && curl -s https://mta-sts.<apex>/.well-known/mta-sts.txt',
  dkim: 'dig +short TXT default._domainkey.<apex>',
  dns_ttl: 'dig <apex> | grep -A1 "ANSWER SECTION"',
  wildcard_dns: 'dig +short random-does-not-exist.<apex>   # 有结果说明开了泛解析',
  robots_sensitive: 'curl -s https://<domain>/robots.txt',
  security_txt: 'curl -s https://<domain>/.well-known/security.txt | head -5',
  http2: 'curl -sI --http2 https://<domain> | head -1',
  http3: 'curl -sI https://<domain> | grep -i alt-svc',
  compression: 'curl -sI -H "accept-encoding: br,gzip" https://<domain> | grep -i content-encoding',
  cache_control: 'curl -sI https://<domain> | grep -i cache-control',
  cert_san: 'echo | openssl s_client -connect <domain>:443 -servername <domain> 2>/dev/null | openssl x509 -noout -text | grep -A1 "Subject Alternative Name"',
  waf_protection: 'curl -s -o /dev/null -w "%{http_code}" -A "sqlmap/1.7" "https://<domain>/?id=1%27"',
  error_page_leak: 'curl -s https://<domain>/nonexistent-abc123 | head -20',
  header_coverage: 'curl -sI https://<domain> | grep -iE "strict-transport|content-security|x-frame|x-content-type|referrer|permissions|cross-origin|cache-control|alt-svc"',
  mixed_content: 'curl -s https://<domain> | grep -c http://   # 非 0 即有明文资源',
  sri: 'curl -s https://<domain> | grep -oE "<script[^>]+src=[^>]*>" | grep -vc integrity',
};

// 单一工时表：摘要与逐项都用它，避免出现「总工时 522 分钟 / 逐项和 549 分钟」。
const MINUTE_TABLE = {
  hsts: 5, hsts_subdomains: 3, hsts_preload: 5, https_redirect: 5,
  x_frame_options: 5, x_content_type_options: 3, referrer_policy: 3, permissions_policy: 5,
  cross_origin: 5, xss_protection: 2, server_banner: 3, x_powered_by: 3, framework_headers: 10,
  robots_txt: 5, robots_sensitive: 3, security_txt: 10, sitemap: 15,
  tls_version: 10, tls_cipher: 10, tls_cert_days: 15, tls_chain: 20,
  spf: 10, dmarc: 10, dmarc_rua: 10, caa: 5, mx: 5, dns_ttl: 5, dnssec: 60, dns_consistency: 15, wildcard_dns: 10,
  mta_sts: 30, bimi: 60, dkim: 30, spf_lookup: 60,
  cookie_secure: 5, cookie_httponly: 5, cookie_samesite: 5, cookie_none_secure: 5,
  cache_control: 10, cache_validator: 5, compression: 10, http2: 10, http3: 30, cdn: 60,
  csp: 120, mixed_content: 20, sri: 30, http_methods: 10, error_leak: 30, cors_wildcard: 20,
  trackers: 60, consent_manager: 120, gpc: 30, third_party_cookie: 60, fingerprinting: 60,
  resource_hints: 10, preload: 15, render_blocking: 45, image_format: 60, font_display: 5,
  dom_size: 120, ttfb: 90, redirect_hops: 10,
  third_party_scripts: 60, cdn_source: 30, outdated_libs: 45, inline_ratio: 60, script_dedup: 20,
  deep_git: 5, deep_env: 5, deep_ds_store: 3, deep_backup: 10,
  cert_san: 20, cert_issuer: 5, waf_protection: 60, error_page_leak: 30, header_coverage: 20,
  subdomain_exposure: 90, subdomain_ip_diversity: 15,
};

const rawMinutes = (c) => (MINUTE_TABLE[c.id] === undefined ? 20 : MINUTE_TABLE[c.id]);

const HOURS = (c) => {
  const M = {
    hsts: 5, hsts_subdomains: 3, hsts_preload: 5, https_redirect: 5,
    x_frame_options: 5, x_content_type_options: 3, referrer_policy: 3, permissions_policy: 5,
    cross_origin: 5, xss_protection: 2, server_banner: 3, x_powered_by: 3, framework_headers: 10,
    robots_txt: 5, robots_sensitive: 3, security_txt: 10, sitemap: 15,
    tls_version: 10, tls_cipher: 10, tls_cert_days: 15, tls_chain: 20,
    spf: 10, dmarc: 10, dmarc_rua: 10, caa: 5, mx: 5, dns_ttl: 5, dnssec: 60, dns_consistency: 15, wildcard_dns: 10,
    mta_sts: 30, bimi: 60, dkim: 30, spf_lookup: 60,
    cookie_secure: 5, cookie_httponly: 5, cookie_samesite: 5, cookie_none_secure: 5,
    cache_control: 10, cache_validator: 5, compression: 10, http2: 10, http3: 30, cdn: 60,
    csp: 120, mixed_content: 20, sri: 30, http_methods: 10, error_leak: 30, cors_wildcard: 20,
    trackers: 60, consent_manager: 120, gpc: 30, third_party_cookie: 60, fingerprinting: 60,
    resource_hints: 10, preload: 15, render_blocking: 45, image_format: 60, font_display: 5, dom_size: 120, ttfb: 90, redirect_hops: 10,
    third_party_scripts: 60, cdn_source: 30, outdated_libs: 45, inline_ratio: 60, script_dedup: 20,
    deep_git: 5, deep_env: 5, deep_ds_store: 3, deep_backup: 10,
    cert_san: 20, cert_issuer: 5, waf_protection: 60, error_page_leak: 30, header_coverage: 20, subdomain_exposure: 60, subdomain_ip_diversity: 15,
  };
  const minutes = M[c.id] === undefined ? 20 : M[c.id];
  if (minutes >= 60) return Math.round((minutes / 60) * 10) / 10 + ' 小时';
  return minutes + ' 分钟';
};

const minutesOf = (c) => rawMinutes(c);

export function buildTicket(report, checkIds) {
  const byId = Object.fromEntries((report.checks || []).map((c) => [c.id, c]));
  const explicit = Array.isArray(checkIds) && checkIds.length > 0;
  const ids = Array.from(new Set(
    explicit
      ? checkIds.map(String)
      : (report.checks || []).filter((c) => c.status === 'fail' || c.status === 'warn').map((c) => c.id),
  ));
  const unknownIds = explicit ? ids.filter((id) => !byId[id]) : [];
  const items = ids.map((id) => byId[id]).filter(Boolean);
  const skippedPassed = explicit ? items.filter((c) => c.status === 'pass').map((c) => c.title) : [];

  const totalMinutes = items.reduce((s, c) => s + minutesOf(c), 0);
  const owners = Array.from(new Set(items.flatMap((c) => (OWNER_OVERRIDE[c.id] || OWNER_BY_DIMENSION[c.dimension] || '待定').split(' / '))));
  const blocked = [];
  for (const ch of (report.attack && report.attack.active) || []) {
    const bps = ch.breakpoints || [];
    // 空数组时 length===0 恒等，会把没有断点的链误判成「已断掉」
    if (bps.length === 0) continue;
    const hits = bps.filter((b) => ids.includes(b.checkId));
    if (hits.length === bps.length) blocked.push(ch.name);
  }

  const lines = [];
  lines.push('# 修复工单 · ' + report.hostname);
  lines.push('');
  lines.push('> 由剖面 SECTION 生成 · ' + new Date(report.createdAt).toISOString().slice(0, 10) + ' · 报告 ID `' + report.id + '`');
  lines.push('');
  lines.push('## 摘要');
  lines.push('');
  lines.push('| 项 | 值 |');
  lines.push('| --- | --- |');
  lines.push('| 站点 | `' + report.hostname + '` |');
  lines.push('| 待修项 | ' + items.length + ' |');
  lines.push('| 总工时 | 约 ' + (totalMinutes >= 60 ? (Math.round((totalMinutes / 60) * 10) / 10) + ' 小时' : totalMinutes + ' 分钟') + ' |');
  lines.push('| 责任方 | ' + (owners.length ? owners.join(' / ') : '—') + ' |');
  lines.push('| 当前分数 | ' + report.score + ' / 100（' + report.grade + ' · ' + report.gradeLabel + '） |');
  lines.push('| 修完预估 | ' + report.projectedScore + ' / 100 |');
  if (blocked.length) lines.push('| 断掉的攻击链 | ' + blocked.join('、') + ' |');
  lines.push('');
  if (unknownIds.length) {
    lines.push('> 已忽略 ' + unknownIds.length + ' 个本报告不存在的检查项：`' + unknownIds.slice(0, 5).join('`, `') + '`');
    lines.push('');
  }
  if (skippedPassed.length) {
    lines.push('> 其中 ' + skippedPassed.length + ' 项当前已通过（' + skippedPassed.slice(0, 5).join('、') + '），保留供复核。');
    lines.push('');
  }
  lines.push('');
  lines.push('**验收标准**：全部项完成后，用同一账号对 `' + report.hostname + '` 重新体检一次，分数应达到 ' + report.projectedScore + ' 分以上，且上述攻击链不再出现在「可走通」列表。');
  lines.push('');
  lines.push('---');
  lines.push('');
  lines.push('## 逐项');
  lines.push('');

  items.forEach((c, i) => {
    const owner = OWNER_OVERRIDE[c.id] || OWNER_BY_DIMENSION[c.dimension] || '待定';
    const verify = VERIFY_COMMANDS[c.id];
    lines.push('### ' + (i + 1) + '. ' + c.title);
    lines.push('');
    lines.push('| 项 | 值 |');
    lines.push('| --- | --- |');
    lines.push('| 维度 | ' + c.dimension + ' |');
    lines.push('| 当前值 | `' + String(c.value == null ? '缺失' : c.value).slice(0, 80) + '` |');
    lines.push('| 状态 | ' + c.status + ' |');
    lines.push('| 工时 | ' + HOURS(c) + ' |');
    lines.push('| 责任域 | ' + owner + ' |');
    lines.push('');
    lines.push('**现状**：' + c.detail);
    lines.push('');
    lines.push('**为什么重要**：' + c.why);
    lines.push('');
    if (c.fix && c.fix.code) {
      lines.push('**修复**（' + (c.fix.lang || 'text') + '）：');
      lines.push('');
      lines.push('```' + (c.fix.lang || ''));
      lines.push(c.fix.code);
      lines.push('```');
      lines.push('');
    }
    if (verify) {
      lines.push('**验证**：');
      lines.push('');
      lines.push('```bash');
      lines.push(verify.replace(/<apex>/g, report.apex || report.hostname).replace(/<domain>/g, report.hostname));
      lines.push('```');
      lines.push('');
    }
    lines.push('---');
    lines.push('');
  });

  lines.push('## 完成后');
  lines.push('');
  lines.push('1. 打开剖面，对同一域名重新体检');
  lines.push('2. 在「验证」模块确认上述检查项已由 `fail` 变为 `pass`');
  lines.push('3. 如果某一项仍显示 `fail`，说明配置未生效或存在多层覆盖（CDN / 反向代理 / 应用层）');
  lines.push('');
  lines.push('> 生成工具：剖面 SECTION · 被动检查，不发包扫描，不修改任何远端配置');

  return lines.join('\n');
}
