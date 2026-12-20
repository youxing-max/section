// lib/checks.mjs —— 各维度的被动检查实现（零依赖，只读）
// check 形状：{ id, dimension, title, weight, score, status, value, detail, why, fix }
// score: 0-100；null 表示不适用，不参与加权，避免「没这项就扣分」的误伤。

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
const JS = (code) => ({ lang: 'javascript', code });
const TXT = (code) => ({ lang: 'text', code });

export const DIMENSIONS = [
  { id: 'transport', name: '传输安全', weight: 13, blurb: 'HTTPS 本身值不值得信任' },
  { id: 'browser', name: '浏览器防护', weight: 11, blurb: '出事时浏览器能不能兜住' },
  { id: 'exposure', name: '信息暴露', weight: 9, blurb: '有没有把内部东西递给外人' },
  { id: 'dns', name: 'DNS 卫生', weight: 7, blurb: '域名层面的可信度' },
  { id: 'mail', name: '邮件安全', weight: 7, blurb: '品牌信任会不会被冒充变现' },
  { id: 'edge', name: '边缘就绪', weight: 7, blurb: '全球访问时它跑得快不快' },
  { id: 'perf', name: '性能工程', weight: 7, blurb: '首屏时间换不换得来转化率' },
  { id: 'supply', name: '供应链', weight: 6, blurb: '别人的事故会不会变成你的' },
  { id: 'privacy', name: '隐私合规', weight: 6, blurb: '每一次收集有没有告知依据' },
  { id: 'discover', name: '可发现性', weight: 4, blurb: '爬虫和安全研究者能不能读懂它' },
  { id: 'cookie', name: 'Cookie 卫生', weight: 4, blurb: '会话令牌会不会被顺走' },
  { id: 'exec', name: '执行层', weight: 8, blurb: '真跑一遍页面才能发现的东西' },
  { id: 'takeover', name: '子域接管', weight: 6, blurb: '子域归属线索，需与托管记录核对' },
  { id: 'ct', name: '证书透明度', weight: 5, blurb: '证书签发记录与覆盖范围' },
];

/* ===== 1. 传输安全 ===== */
export function checkTransport(ctx) {
  const { root, chain } = ctx;
  const tls = root && root.tls ? root.tls : null;
  const out = [];

  let tlsScore = null;
  if (tls && tls.protocol === 'TLSv1.3') tlsScore = 100;
  else if (tls && tls.protocol === 'TLSv1.2') tlsScore = 80;
  else if (tls && tls.protocol) tlsScore = 0;
  out.push(mk('tls_version', 'transport', 'TLS 协议版本', 3, tlsScore,
    tls ? tls.protocol : null,
    tlsScore === 100 ? '已协商到 TLS 1.3，具备前向保密与一次往返握手。'
      : tlsScore === 80 ? '仍是 TLS 1.2。可用，但比 1.3 多一次往返，密码套件也更老旧。'
      : tlsScore === 0 ? '使用了已淘汰的协议版本。'
      : '未能建立 TLS 会话。',
    'TLS 版本决定加密强度与性能上限；TLS 1.0/1.1 已被 RFC 8996 正式弃用。',
    tlsScore === 100 ? null : NG('ssl_protocols TLSv1.2 TLSv1.3;')));

  let certDays = null;
  let certScore = null;
  if (ctx.cert && typeof ctx.cert.daysRemaining === 'number') {
    certDays = ctx.cert.daysRemaining;
    if (certDays < 0) certScore = 0;
    else if (certDays < 7) certScore = 20;
    else if (certDays < 30) certScore = 60;
    else if (certDays < 60) certScore = 85;
    else certScore = 100;
  }
  out.push(mk('tls_cert_days', 'transport', '证书有效期', 2, certScore,
    certDays === null ? null : certDays + ' 天',
    certDays === null ? '未能读取证书信息。'
      : certDays < 0 ? '证书已过期。浏览器会直接拦截，这是最严重的一类故障。'
      : certDays < 30 ? '证书 ' + certDays + ' 天内到期；自动续期一旦失败，整站立即不可访问。'
      : '证书剩余 ' + certDays + ' 天，续期窗口充裕。',
    '证书过期是最典型的「无声宕机」：服务器还活着，但所有 HTTPS 请求全部失败。',
    certDays !== null && certDays < 30 ? NG('# 开启自动续期，并让 nginx 重载\ncertbot renew --quiet --deploy-hook "nginx -s reload"') : null));

  const chainOk = tls ? tls.authorized === true : null;
  out.push(mk('tls_chain', 'transport', '证书链完整性', 2,
    chainOk === null ? null : chainOk ? 100 : 0,
    chainOk === null ? null : chainOk ? '校验通过' : '校验失败：' + (tls.authorizationError || '未知'),
    chainOk === false
      ? '证书链校验失败（' + (tls.authorizationError || '未知原因') + '）。部分客户端会直接拒绝连接。'
      : '证书链可被完整验证到受信任根。',
    '中间证书缺失时，桌面浏览器可能正常，但 Android、小程序和部分 SDK 会在握手阶段失败。',
    chainOk === false ? NG('# 把中间证书拼到域名证书后面再引用\ncat your_domain.crt intermediate.crt > fullchain.crt') : null));

  // chain 里只有 HTTPS 探测；80 端口的结果在 ctx.httpProbe 上。
  // 只找 chain 会让这一项永远是 N/A —— 那等于从没检查过「HTTP 是否强制跳转」。
  const httpHop = (chain || []).find((h) => h && h.ok && h.url && h.url.indexOf('http://') === 0)
    || (ctx.httpProbe && ctx.httpProbe.ok ? ctx.httpProbe : null);
  let redirectScore = null;
  let redirectValue = null;
  if (httpHop) {
    const loc = hdr(httpHop, 'location') || '';
    if (httpHop.status === 301 || httpHop.status === 308) {
      redirectScore = loc.indexOf('https://') === 0 ? 100 : 60;
      redirectValue = httpHop.status + ' → ' + (loc || '?');
    } else if (httpHop.status >= 300 && httpHop.status < 400) {
      redirectScore = 70;
      redirectValue = httpHop.status + '（临时跳转）';
    } else {
      redirectScore = 0;
      redirectValue = 'HTTP ' + httpHop.status + '，未跳转';
    }
  }
  out.push(mk('https_redirect', 'transport', 'HTTP → HTTPS 强制跳转', 3, redirectScore, redirectValue,
    redirectScore === null ? '未能完成 80 端口探测（可能被防火墙拦截或不接受明文连接）。'
      : redirectScore === 100 ? '明文 HTTP 会以 301/308 永久跳转到 HTTPS。'
      : redirectScore === 0 ? '80 端口仍在直接返回内容，同一站点存在两条协议入口，HSTS 与 Cookie 都可能被绕过。'
      : 'HTTP 有跳转，但不是永久跳转，或目标不是 HTTPS。',
    '只要 80 端口还返回 200，中间人就有窗口在跳转前注入内容。',
    redirectScore === null || redirectScore === 100 ? null : NG('server {\n    listen 80;\n    server_name your_domain.com;\n    return 301 https://$host$request_uri;\n}')));

  const hsts = hdr(root, 'strict-transport-security');
  let hstsScore = 0;
  if (hsts) {
    const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
    const seconds = m ? Number(m[1]) : 0;
    if (seconds >= 15552000) hstsScore = 100;
    else if (seconds >= 2592000) hstsScore = 70;
    else if (seconds > 0) hstsScore = 40;
    else hstsScore = 0;
  }
  out.push(mk('hsts', 'transport', 'HSTS 强制 HTTPS', 3, hstsScore, hsts || '缺失',
    hstsScore === 100 ? 'HSTS 已生效，max-age 达到 180 天以上，浏览器会记住这条规则。'
      : hstsScore === 0 ? '没有 HSTS。用户首次访问仍可能走明文，遭遇 SSL 剥离时浏览器不会报警。'
      : 'HSTS 存在，但 max-age 偏短，保护窗口不足。',
    'HSTS 是唯一能让浏览器「主动拒绝明文」的机制，也是 HTTPS 拿满分的前提。',
    hstsScore === 100 ? null : NG('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;')));

  const hstsSub = hsts ? /includeSubDomains/i.test(hsts) : false;
  out.push(mk('hsts_subdomains', 'transport', 'HSTS 覆盖子域', 1,
    hsts ? (hstsSub ? 100 : 50) : null,
    hsts ? (hstsSub ? '已覆盖' : '未覆盖') : null,
    hstsSub ? '所有子域一并受 HSTS 保护。' : '子域不受 HSTS 保护，api. 或 admin. 子域仍是薄弱面。',
    '主站满分、子域裸奔，是渗透测试里最常见的低成本入口。',
    hstsSub ? null : NG('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')));

  return out;
}

/* ===== 2. 浏览器防护 ===== */
export function checkBrowser(ctx) {
  const { root } = ctx;
  const out = [];

  const csp = hdr(root, 'content-security-policy');
  const cspRO = hdr(root, 'content-security-policy-report-only');
  let cspScore = 0;
  let cspValue = csp ? '已配置' : cspRO ? '仅 Report-Only' : '缺失';
  if (csp) {
    const uInline = /unsafe-inline/i.test(csp);
    const uEval = /unsafe-eval/i.test(csp);
    const wild = /(^|[\s;])\*([\s;]|$)/.test(csp);
    if (uInline && uEval) cspScore = 45;
    else if (uInline || uEval) cspScore = 70;
    else if (wild) cspScore = 60;
    else cspScore = 100;
    cspValue = csp.length > 76 ? csp.slice(0, 76) + '…' : csp;
  } else if (cspRO) {
    cspScore = 30;
  }
  out.push(mk('csp', 'browser', '内容安全策略 CSP', 4, cspScore, cspValue,
    cspScore === 100 ? 'CSP 已生效，且未放行 unsafe-inline / unsafe-eval，XSS 利用面被显著压缩。'
      : cspScore >= 60 ? 'CSP 存在，但含 unsafe-* 或通配符，实际防护被大幅削弱。'
      : '没有实质生效的 CSP。XSS 一旦发生，浏览器没有任何第二道闸门。',
    'CSP 不是「有就行」，而是「有多严才算数」。',
    cspScore === 100 ? null : NG("add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" always;")));

  const xfo = hdr(root, 'x-frame-options');
  const frameAncestors = csp ? /frame-ancestors/i.test(csp) : false;
  let xfoScore = 0;
  if (xfo && /deny|sameorigin/i.test(xfo)) xfoScore = 100;
  else if (frameAncestors) xfoScore = 100;
  else if (xfo) xfoScore = 50;
  out.push(mk('x_frame_options', 'browser', '点击劫持防护', 2, xfoScore,
    xfo || (frameAncestors ? '由 CSP frame-ancestors 提供' : '缺失'),
    xfoScore === 100 ? '已禁止被第三方 iframe 嵌套。' : '页面可被任意站点套 iframe，诱导用户点击。',
    '点击劫持不需要任何漏洞，只需要你少一个响应头。',
    xfoScore === 100 ? null : NG('add_header X-Frame-Options "SAMEORIGIN" always;')));

  const xcto = hdr(root, 'x-content-type-options');
  const xctoOk = xcto ? /nosniff/i.test(xcto) : false;
  out.push(mk('x_content_type_options', 'browser', 'MIME 嗅探防护', 2,
    xctoOk ? 100 : 0, xcto || '缺失',
    xctoOk ? '已开启 nosniff。' : '浏览器可能把上传的 .txt 当 HTML 执行，形成存储型 XSS。',
    '可上传目录 + 无 nosniff = 一句话木马的经典组合。',
    xctoOk ? null : NG('add_header X-Content-Type-Options "nosniff" always;')));

  const referrer = hdr(root, 'referrer-policy');
  let refScore = 0;
  if (referrer) {
    // 精确到 token。用子串匹配会让推荐值 strict-origin-when-cross-origin
    // 被 strict-origin 命中，70 分分支永远不可达。
    const v = String(referrer).trim().toLowerCase().split(',')[0].trim();
    if (v === 'no-referrer' || v === 'same-origin' || v === 'strict-origin') refScore = 100;
    else if (v === 'strict-origin-when-cross-origin') refScore = 90;
    else if (v === 'no-referrer-when-downgrade') refScore = 70;
    else if (v === 'origin' || v === 'origin-when-cross-origin') refScore = 60;
    else if (v === 'unsafe-url') refScore = 20;
    else refScore = 40;
  }
  out.push(mk('referrer_policy', 'browser', 'Referrer 策略', 2, refScore, referrer || '缺失',
    refScore === 100 ? '跨站跳转时不会泄漏完整 URL。'
      : refScore === 0 ? '默认策略会把完整 URL（含查询参数里的 token）带给第三方。'
      : '策略偏宽松，仍可能泄漏路径信息。',
    '分享链接、密码重置 token 常常就躺在 Referer 里。',
    refScore === 100 ? null : NG('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')));

  const pp = hdr(root, 'permissions-policy');
  out.push(mk('permissions_policy', 'browser', '浏览器能力授权', 2, pp ? 100 : 0, pp ? (pp.length > 64 ? pp.slice(0, 64) + '…' : pp) : '缺失',
    pp ? '已显式声明摄像头、麦克风、地理位置等敏感能力。' : '未声明 Permissions-Policy，第三方脚本可任意调用设备能力。',
    '被注入的广告脚本能偷偷开摄像头，靠的就是这里没写。',
    pp ? null : NG('add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;')));

  const coop = hdr(root, 'cross-origin-opener-policy');
  const coep = hdr(root, 'cross-origin-embedder-policy');
  const corp = hdr(root, 'cross-origin-resource-policy');
  const crossOriginCount = [coop, coep, corp].filter(Boolean).length;
  out.push(mk('cross_origin', 'browser', '跨源隔离 (COOP/COEP/CORP)', 1, crossOriginCount === 3 ? 100 : crossOriginCount === 0 ? 0 : 50,
    crossOriginCount + '/3',
    crossOriginCount === 3 ? '三个跨源头齐备，站点处于跨源隔离状态。' : '未形成完整跨源隔离，Spectre 类侧信道风险仍然存在。',
    '跨源隔离是启用 SharedArrayBuffer 等高性能能力的前提，也是纵深防御的一层。',
    crossOriginCount === 3 ? null : NG('add_header Cross-Origin-Opener-Policy "same-origin" always;\nadd_header Cross-Origin-Embedder-Policy "require-corp" always;\nadd_header Cross-Origin-Resource-Policy "same-origin" always;')));

  return out;
}
