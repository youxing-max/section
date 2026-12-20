// lib/checks-v2.mjs —— 第二轮扩充的 9 项检查（深度与可信度）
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
const hdr = (probe, name) => {
  if (!probe || !probe.ok || !probe.headers) return null;
  const raw = probe.headers[String(name).toLowerCase()];
  if (raw === undefined) return null;
  return Array.isArray(raw) ? raw.join(', ') : String(raw);
};
const NG = (code) => ({ lang: 'nginx', code });
const TXT = (code) => ({ lang: 'text', code });

const WEAK_CIPHERS = ['RC4', '3DES', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon'];

export function checkTransportV2(ctx) {
  const { root } = ctx;
  const out = [];

  const hsts = hdr(root, 'strict-transport-security');
  const preload = hsts ? /preload/i.test(hsts) : false;
  out.push(mk('hsts_preload', 'transport', 'HSTS Preload 清单', 1,
    hsts ? (preload ? 100 : 40) : null,
    hsts ? (preload ? '已声明 preload' : '未声明 preload') : null,
    preload
      ? '已声明 preload，域名可进入浏览器内置的 HSTS 预加载清单。'
      : '没有 preload 指令。首次访问（缓存为空）时仍有一次明文窗口。',
    'preload 是唯一能让「第一次访问」也强制 HTTPS 的机制。',
    preload ? null : NG('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;')));

  const cipher = root && root.tls && root.tls.cipher ? root.tls.cipher : null;
  const cipherName = cipher ? String(cipher.name || '') : null;
  let cipherScore = null;
  let cipherMode = null;
  if (cipherName) {
    const upper = cipherName.toUpperCase();
    const weak = WEAK_CIPHERS.filter((w) => upper.includes(w));
    // AEAD：GCM / CHACHA20 / CCM 都算，不区分 128/256——两者都是安全的
    const aead = /GCM|CHACHA20|CCM|POLY1305/i.test(upper);
    const cbc = /CBC/i.test(upper);
    if (weak.length) { cipherScore = 0; cipherMode = 'weak'; }
    else if (aead) { cipherScore = 100; cipherMode = 'aead'; }
    else if (cbc) { cipherScore = 85; cipherMode = 'cbc'; }
    else { cipherScore = 60; cipherMode = 'other'; }
  }
  out.push(mk('tls_cipher', 'transport', '协商密码套件', 1, cipherScore, cipherName,
    cipherMode === 'aead' ? '协商到 AEAD 套件（GCM / ChaCha20 / CCM），具备完整性校验。'
      : cipherMode === 'weak' ? '协商到已知弱套件，存在被降级破解的风险。'
      : cipherMode === 'cbc' ? '协商到 CBC 模式套件，可用但缺少 AEAD 的完整性保护。'
      : cipherMode === 'other' ? '协商到非 AEAD、非 CBC 的套件，强度无法归类。'
      : '未能读取密码协商结果。',
    'CBC 模式套件存在 BEAST / Lucky13 类侧信道历史，AEAD 是当前基线。',
    cipherScore === 100 ? null : NG('ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256;')));

  return out;
}

const SCRIPT_SRC = /<script[^>]+src=["']([^"']+)["'][^>]*>/gi;
const LINK_HREF = /<link[^>]+href=["'](https?:\/\/[^"']+)["'][^>]*>/gi;
// 只匹配子资源。`<a href="http://...">` 是普通导航链接，不属于混合内容。
const INSECURE_ASSET = /<(script|img|iframe|source|video|audio|embed|object|link)\b[^>]*?\b(?:src|href)=["'](http:\/\/[^"']+)["']/gi;

export function checkBrowserV2(ctx) {
  const body = (ctx.root && ctx.root.bodyPreview) || '';
  const out = [];

  const insecure = [];
  let m;
  INSECURE_ASSET.lastIndex = 0;
  while ((m = INSECURE_ASSET.exec(body)) !== null) {
    const tag = String(m[1] || '').toLowerCase();
    const asset = m[2];
    if (/w3\.org|schemas\.|xmlns/.test(asset)) continue;
    if (tag === 'link') {
      const rel = /rel=["']?([a-z-]+)/i.exec(m[0]);
      if (rel && /canonical|alternate|author|license|me$/.test(rel[1])) continue;
    }
    insecure.push(asset);
  }
  const uniqInsecure = Array.from(new Set(insecure)).slice(0, 3);
  out.push(mk('mixed_content', 'browser', '混合内容', 2,
    uniqInsecure.length === 0 ? 100 : 0,
    uniqInsecure.length ? uniqInsecure.join(', ').slice(0, 80) : '未发现',
    uniqInsecure.length
      ? 'HTTPS 页面里加载了 ' + uniqInsecure.length + ' 个明文 http 资源。浏览器会拦截或降级，且可被中间人替换。'
      : '页面没有加载明文 http 资源。',
    '混合内容是「看起来上了 HTTPS，实际仍可被投毒」的典型形态。',
    uniqInsecure.length ? TXT('# 把所有 http:// 资源改成 // 或 https://，并开启\nadd_header Content-Security-Policy "upgrade-insecure-requests" always;') : null));

  const externalScripts = [];
  SCRIPT_SRC.lastIndex = 0;
  while ((m = SCRIPT_SRC.exec(body)) !== null) {
    const src = m[1];
    if (!/^https?:\/\//i.test(src) || /integrity=/i.test(m[0])) continue;
    // 同源绝对地址不是第三方脚本，不需要 SRI
    try {
      if (new URL(src).origin === new URL(ctx.info.origin).origin) continue;
    } catch { continue; }
    externalScripts.push(src);
  }
  const uniqExt = Array.from(new Set(externalScripts)).slice(0, 3);
  out.push(mk('sri', 'browser', '第三方脚本完整性 (SRI)', 2,
    uniqExt.length === 0 ? 100 : uniqExt.length <= 2 ? 60 : 30,
    uniqExt.length ? uniqExt.length + ' 个外链脚本缺少 integrity' : '无需 SRI',
    uniqExt.length
      ? uniqExt.length + ' 个第三方脚本没有 integrity 属性。CDN 或上游一旦被投毒，你的站点会直接执行恶意代码。'
      : '所有外链脚本都带 SRI，或没有外链脚本。',
    '供应链攻击最省力的入口：打掉一个小众 CDN，全部引用方一起沦陷。',
    uniqExt.length ? TXT('<script src="https://cdn.example.com/lib.js"\n        integrity="sha384-..."\n        crossorigin="anonymous"></script>') : null));

  return out;
}

export function checkExposureV2(ctx) {
  const out = [];
  const methods = ctx.methods;
  if (!methods || !methods.ok) {
    out.push(mk('http_methods', 'exposure', 'HTTP 方法允许列表', 1, null, null,
      'OPTIONS 探测未返回可用结果。',
      'TRACE 开启会导致跨站追踪（XST），PUT/DELETE 暴露则放大了配置错误的后果。', null));
    return out;
  }
  const allow = String(methods.allow || '').toUpperCase();
  const hasTrace = allow.includes('TRACE');
  const hasDangerous = /\b(PUT|DELETE|PATCH)\b/.test(allow);
  out.push(mk('http_methods', 'exposure', 'HTTP 方法允许列表', 1,
    !allow ? null : hasTrace ? 0 : hasDangerous ? 70 : 100,
    allow || '未声明',
    hasTrace ? '允许 TRACE 方法，可被用于跨站追踪（XST）攻击。'
      : hasDangerous ? 'Allow 里包含写方法。若上游鉴权缺失，静态站点也可能被篡改。'
      : allow ? '只允许只读方法。' : '服务端没有返回 Allow 头，无法判断实际允许哪些方法。',
    'TRACE 是最容易被遗忘的一个开关，也是最容易自动化利用的一个。',
    allow && (hasTrace || hasDangerous) ? NG('if ($request_method !~ ^(GET|HEAD|POST)$ ) {\n    return 405;\n}') : null));
  return out;
}

export function checkDnsV2(ctx) {
  const { dns } = ctx;
  const out = [];
  const answers = (dns && dns.doh ? dns.doh : []).filter((d) => d && d.ok && d.answers && d.answers.length);
  const ttls = answers.flatMap((d) => d.answers.map((a) => a.ttl).filter((t) => typeof t === 'number'));
  const minTtl = ttls.length ? Math.min(...ttls) : null;
  let ttlScore = null;
  if (minTtl !== null) {
    if (minTtl < 30) ttlScore = 60;
    else if (minTtl < 120) ttlScore = 85;
    else if (minTtl <= 86400) ttlScore = 100;
    else ttlScore = 60;
  }
  out.push(mk('dns_ttl', 'dns', 'DNS TTL 合理性', 1, ttlScore,
    minTtl === null ? null : minTtl + 's',
    minTtl === null ? '本次没有取到任何解析结果的 TTL。'
      : ttlScore === 100 ? 'TTL ' + minTtl + 's 在合理区间，兼顾切换速度与解析压力。'
      : minTtl < 30 ? 'TTL 过短（' + minTtl + 's），解析器几乎每次都要回源，故障时会被放大。'
      : minTtl < 120 ? 'TTL 偏短（' + minTtl + 's）。故障切换快，但解析压力与抖动风险上升。'
      : 'TTL 过长（' + minTtl + 's），换 IP 时需要等很久才生效。',
    'TTL 是「切换速度」与「解析压力」的权衡；灾难切换时它直接决定你多久能恢复。',
    ttlScore === 100 ? null : TXT('your_domain.com.  600  IN  A  203.0.113.10')));

  const wildcard = ctx.wildcard;
  let wildcardScore = null;
  let wildcardValue = null;
  if (wildcard && typeof wildcard.resolved === 'boolean') {
    wildcardScore = wildcard.resolved ? 55 : 100;
    wildcardValue = wildcard.resolved ? '开启（' + (wildcard.answers || []).join(', ').slice(0, 48) + '）' : '未开启';
  }
  out.push(mk('wildcard_dns', 'dns', '泛解析', 1, wildcardScore, wildcardValue,
    wildcardScore === 100 ? '不存在的子域不会解析，减少了「任意子域都指向你」的钓鱼面。'
      : wildcardScore === 55 ? '开启了泛解析。任何不存在的子域都会解析到你的服务，常被用于钓鱼和 SEO 污染。'
      : '未能判断泛解析状态。',
    '泛解析会让「sub.your-domain.com」全部落到你的服务器，攻击者可以用它做可信域名钓鱼。',
    wildcardScore === 100 ? null : TXT('# 只显式声明需要的子域，不要用 *.your_domain.com 兜底')));

  return out;
}

export function checkEdgeV2(ctx) {
  const { root } = ctx;
  const out = [];

  const etag = hdr(root, 'etag');
  const lastMod = hdr(root, 'last-modified');
  const hasValidator = Boolean(etag || lastMod);
  out.push(mk('cache_validator', 'edge', '缓存校验器', 1,
    hasValidator ? 100 : 40,
    etag ? 'ETag' : lastMod ? 'Last-Modified' : '缺失',
    hasValidator
      ? '提供了 ' + (etag ? 'ETag' : 'Last-Modified') + '，浏览器与 CDN 可以做条件请求。'
      : '既没有 ETag 也没有 Last-Modified，每次回源都要重传完整的响应体。',
    '校验器是 304 的基础；没有它，边缘的带宽节省就少了一半。',
    hasValidator ? null : NG('etag on;\nif_modified_since exact;')));

  const altSvc = hdr(root, 'alt-svc');
  const hasH3 = altSvc ? /h3/i.test(altSvc) : false;
  out.push(mk('http3', 'edge', 'HTTP/3 (QUIC) 支持', 1,
    altSvc ? (hasH3 ? 100 : 45) : 45,
    altSvc ? altSvc.slice(0, 60) : '未声明',
    hasH3
      ? '已通过 alt-svc 声明 h3，弱网与移动网络下的握手更快。'
      : '未声明 HTTP/3。在丢包率高的移动网络上，QUIC 的收益非常明显。',
    'HTTP/3 把 TCP 握手换成 QUIC，是弱网首屏最直接的一次提升。',
    hasH3 ? null : NG('add_header Alt-Svc \'h3=":443"; ma=86400\' always;')));

  return out;
}
