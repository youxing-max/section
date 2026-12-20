// lib/checks-v5.mjs —— 第二轮真实探测：子域名 / WAF / 错误页 / 证书 SAN / 安全头完整度
//
// 这五项全部来自真实网络请求：
//   subdomain_exposure → 第三方子域枚举 API（hackertarget）
//   waf_protection     → 中性访问仅作观察，不能证明防护效果
//   error_page_leak    → 请求一个不存在的路径，分析 404 页面
//   cert_san           → 读取真实证书的 SAN 扩展
//   header_coverage    → 统计 12 个标准安全响应头的覆盖数

const statusOf = (score) => {
  if (score === null || score === undefined) return 'na';
  if (score >= 100) return 'pass';
  if (score >= 60) return 'warn';
  return 'fail';
};
const mk = (id, dimension, title, weight, score, value, detail, why, fix) => ({
  id, dimension, title, weight, score,
  status: statusOf(score),
  value: value === undefined ? null : value,
  detail, why, fix: fix || null,
});
const TXT = (code) => ({ lang: 'text', code });
const NG = (code) => ({ lang: 'nginx', code });

const hdr = (probe, name) => {
  if (!probe || !probe.ok || !probe.headers) return null;
  const raw = probe.headers[String(name).toLowerCase()];
  if (raw === undefined) return null;
  return Array.isArray(raw) ? raw.join(', ') : String(raw);
};

// 只列真正的安全响应头。x-xss-protection 本工具自己判定为负收益，
// cache-control / alt-svc 不是安全头，都不该计入覆盖率。
const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
];

const STACK_SIGNATURES = [
  { re: /Cannot GET \//i, label: 'Express 默认 404' },
  { re: /\bWhitelabel Error Page\b/i, label: 'Spring Boot 默认错误页' },
  { re: /\bDjango\b.*\bDEBUG\b|Traceback \(most recent call last\)/i, label: 'Django 调试页' },
  { re: /<title>Ruby on Rails<\/title>|Routing Error/i, label: 'Rails 错误页' },
  { re: /\bnginx\/\d|Apache\/\d|Microsoft-IIS/i, label: '服务器版本号' },
  { re: /at [\w$.]+ \([^)]*\.js:\d+:\d+\)/, label: 'JS 堆栈' },
  { re: /\bphpinfo\(\)|PHP Version \d+/, label: 'PHP 版本泄漏' },
  { re: /\bSQLSTATE\[\d+\]/i, label: 'SQL 错误' },
  { re: /\/Users\/[a-z0-9_-]+\/|\/home\/[a-z0-9_-]+\/|C:\\\\[A-Za-z0-9_]+\\\\/i, label: '绝对路径泄漏' },
];

/* ===== 传输安全：证书 SAN ===== */
export function checkCertV5(ctx) {
  const out = [];
  const cert = (ctx.meta && ctx.meta.cert) || (ctx.cert || null);
  const san = cert && cert.san ? String(cert.san) : null;
  const hostname = ctx.info.hostname;

  let sanScore = null;
  let sanValue = null;
  let sanDetail = '未能读取证书 SAN 扩展。';
  if (san) {
    const names = san.split(',').map((s) => s.trim().replace(/^DNS:/i, '').toLowerCase()).filter(Boolean);
    const wildcards = names.filter((n) => n.startsWith('*.'));
    const covers = names.some((n) => n === hostname || (n.startsWith('*.') && hostname.endsWith(n.slice(1))));
    sanValue = names.length + ' 个域名' + (wildcards.length ? '（含 ' + wildcards.length + ' 个通配）' : '');
    if (!covers) {
      sanScore = 0;
      sanDetail = '证书 SAN 里没有 ' + hostname + '，浏览器会报证书不匹配。';
    } else if (names.length > 50) {
      sanScore = 55;
      sanDetail = '单张证书覆盖 ' + names.length + ' 个域名，说明使用了共享证书。可能与其他站点共享信任域。';
    } else if (wildcards.length > 0) {
      sanScore = 80;
      sanDetail = '证书覆盖 ' + names.length + ' 个域名，其中 ' + wildcards.length + ' 个通配符。通配证书一旦私钥泄漏，影响整个子域树。';
    } else {
      sanScore = 100;
      sanDetail = '证书只覆盖 ' + names.length + ' 个明确域名，范围可控。';
    }
  }
  out.push(mk('cert_san', 'transport', '证书 SAN 范围', 1, sanScore, sanValue, sanDetail,
    '通配证书方便，但把「一台机器被攻陷」的爆炸半径扩大到整个子域树。',
    sanScore === 100 ? null : TXT('# 为关键子域单独签发证书，限制通配符的使用范围')));

  const issuer = cert && cert.issuer ? String(cert.issuer) : null;
  const days = cert && typeof cert.daysRemaining === 'number' ? cert.daysRemaining : null;
  out.push(mk('cert_issuer', 'transport', '证书签发机构', 1,
    issuer ? 100 : null,
    issuer || null,
    issuer ? '由 ' + issuer + ' 签发' + (days !== null ? '，剩余 ' + days + ' 天。' : '。') : '未能读取签发机构。',
    '自签或小众 CA 的证书在部分客户端会被拒绝；主流 CA 的吊销状态可被 OCSP 实时查询。',
    null));

  return out;
}

/* ===== 信息暴露：WAF / 错误页 / 安全头覆盖 ===== */
export function checkExposureV5(ctx) {
  const out = [];
  const waf = ctx.waf || null;

  out.push({ ...mk('waf_protection', 'exposure', '边缘响应观察', 2, null,
    waf?.tested ? 'HTTP ' + waf.status : '未验证',
    '一次普通请求的状态码不能证明是否部署了 WAF，也不能衡量防护效果。',
    '请在自己的边缘服务控制台核对规则与日志。', null), evidence: waf?.tested ? 'info' : 'unknown' });

  const nf = ctx.notFound || null;
  if (nf && nf.ok) {
    const body = String(nf.bodyPreview || '');
    const hits = STACK_SIGNATURES.filter((s) => s.re.test(body)).map((s) => s.label);
    const isDefault = nf.status === 404;
    let score;
    if (!isDefault) score = 20;
    else if (hits.length === 0) score = 100;
    else if (hits.length <= 1) score = 60;
    else score = 25;
    out.push(mk('error_page_leak', 'exposure', '错误页信息泄漏', 2, score,
      'HTTP ' + nf.status + (hits.length ? ' · ' + hits.join('、') : ''),
      !isDefault
        ? '请求不存在的路径返回了 ' + nf.status + ' 而不是 404。软 404 会让爬虫索引大量无效页面，也掩盖了真实的探测行为。'
        : hits.length === 0
          ? '404 页面干净，没有暴露框架、版本或路径。'
          : '404 页面暴露了：' + hits.join('、') + '。攻击者靠错误页就能判断技术栈和目录结构。',
      '错误页是最好的侦察工具，比任何扫描器都准确。',
      isDefault && hits.length === 0 ? null : NG('error_page 404 /404.html;\n# 或自定义静态 404 页，不输出任何堆栈')));
  }

  const present = SECURITY_HEADERS.filter((h) => Boolean(hdr(ctx.root, h)));
  const coverage = Math.round((present.length / SECURITY_HEADERS.length) * 100);
  let covScore;
  if (coverage >= 75) covScore = 100;
  else if (coverage >= 50) covScore = 75;
  else if (coverage >= 25) covScore = 50;
  else covScore = 25;
  out.push(mk('header_coverage', 'exposure', '安全响应头覆盖度', 2, covScore,
    present.length + ' / ' + SECURITY_HEADERS.length + '（' + coverage + '%）',
    present.length + ' 个标准安全头已配置：' + (present.slice(0, 6).join('、') || '无') + (present.length > 6 ? ' 等' : '') + '。',
    '安全响应头是唯一「配一次、长期生效、零运行时成本」的防护。覆盖率是配置成熟度最直接的指标。',
    coverage >= 75 ? null : NG('# 一次性补齐标准安全头\nadd_header X-Content-Type-Options nosniff always;\nadd_header X-Frame-Options SAMEORIGIN always;\nadd_header Referrer-Policy strict-origin-when-cross-origin always;\nadd_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;')));

  return out;
}

/* ===== 可发现性：子域名暴露 ===== */
// 必须有边界：否则 github.com 会因为 git 前缀被判敏感。
const SENSITIVE_SUBDOMAIN = /^(dev|test|staging|stage|uat|preprod|qa|demo|admin|api|internal|jenkins|gitlab|git|jira|vpn|ftp|db|mysql|redis|mongo|backup|old|beta|sandbox|grafana|kibana|prometheus)([.-]|$)/i;

export function checkDiscoverV5(ctx) {
  const out = [];
  const sub = ctx.subdomains || null;

  if (!sub || !sub.ok) {
    out.push(mk('subdomain_exposure', 'discover', '子域名暴露面', 3, null, null,
      sub && sub.error ? '子域枚举失败：' + sub.error : '未能完成子域枚举（第三方 API 不可达）。',
      '看不见的子域，等于看不见的攻击面。dev / staging 往往比生产环境弱得多。',
      null));
    return out;
  }

  const hosts = Array.isArray(sub.hosts) ? sub.hosts : [];
  // 排除 apex 本身：主机名等于根域时不是子域
  const apexHost = ctx.apex || '';
  const sensitive = hosts.filter((h) => {
    if (!apexHost || h.toLowerCase() === apexHost.toLowerCase()) return false;
    return SENSITIVE_SUBDOMAIN.test(h.split('.')[0]);
  });
  const count = hosts.length;

  let score;
  if (count === 0) score = null;
  else if (sensitive.length === 0) score = 100;
  else if (sensitive.length <= 2) score = 55;
  else score = 20;

  out.push(mk('subdomain_exposure', 'discover', '子域名暴露面', 3, score,
    count === 0 ? '未发现' : count + ' 个子域' + (sensitive.length ? '（' + sensitive.length + ' 个敏感）' : ''),
    count === 0
      ? '证书透明度日志里没有查到子域记录，或 API 未返回。'
      : sensitive.length === 0
        ? '查到 ' + count + ' 个子域，没有明显的 dev/staging/admin 类命名。'
        : '查到 ' + count + ' 个子域，其中 ' + sensitive.length + ' 个是敏感命名：' + sensitive.slice(0, 5).join('、') + '。这些环境通常认证更弱、更新更慢。',
    'CT 日志是公开的，任何人都能拿到你的子域清单。dev/staging 往往是绕过生产的最近入口。',
    sensitive.length ? TXT('# 给非生产环境加 IP 白名单或 Basic Auth\n# 或直接下线不再使用的子域（记得同时清理 DNS 记录）') : null));

  const ipDiversity = new Set((sub.entries || []).map((e) => e.ip).filter(Boolean)).size;
  if (count > 0) {
    out.push(mk('subdomain_ip_diversity', 'discover', '子域 IP 分布', 1,
      ipDiversity <= 1 ? 90 : ipDiversity <= 5 ? 100 : 70,
      ipDiversity + ' 个独立 IP',
      ipDiversity <= 1 ? '所有子域指向同一个 IP，收敛度高，单点故障也是单点暴露。' : '子域分布在 ' + ipDiversity + ' 个 IP 上。',
      'IP 分布决定了攻击面宽度，也决定了故障域宽度。',
      null));
  }

  return out;
}
