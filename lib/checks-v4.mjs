// lib/checks-v4.mjs —— 四个新维度：邮件安全 / 隐私合规 / 性能工程 / 供应链
//
// 为什么加这四个：
// 前面几个维度回答「配置对不对」，后面几个回答「业务会不会出事」。
// 邮件安全关乎品牌信任，隐私合规关乎法律风险，性能工程关乎转化率，供应链关乎「别人的事故会不会变成你的」。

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

const body = (ctx) => String((ctx.root && ctx.root.bodyPreview) || '');
const hdr = (probe, name) => {
  if (!probe || !probe.ok || !probe.headers) return null;
  const raw = probe.headers[String(name).toLowerCase()];
  if (raw === undefined) return null;
  return Array.isArray(raw) ? raw.join(', ') : String(raw);
};
const uniq = (arr) => Array.from(new Set(arr.filter(Boolean)));

/* ===== 8. 邮件安全 ===== */
export function checkMail(ctx) {
  const mail = ctx.mail || {};
  const out = [];

  const mta = mail.mtaSts || {};
  const hasMta = Boolean(mta.txt);
  const mtaMode = mta.policy ? (/mode:\s*(enforce)/i.test(mta.policy) ? 'enforce' : /mode:\s*testing/i.test(mta.policy) ? 'testing' : /mode:\s*none/i.test(mta.policy) ? 'none' : 'unknown') : null;
  let mtaScore = 0;
  if (hasMta && mtaMode === 'enforce') mtaScore = 100;
  else if (hasMta && mtaMode === 'testing') mtaScore = 70;
  else if (hasMta) mtaScore = 40;
  out.push(mk('mta_sts', 'mail', 'MTA-STS 传输加密策略', 3, mtaScore,
    hasMta ? 'mode=' + (mtaMode || '未知') : '缺失',
    mtaScore === 100 ? 'MTA-STS 已进入 enforce 模式，收件方会拒绝明文投递。'
      : mtaScore === 70 ? 'MTA-STS 处于 testing 模式，只上报不阻断。'
      : mtaScore === 40 ? 'MTA-STS 记录存在但策略不可解析。'
      : '没有 MTA-STS。SMTP 默认是明文的，邮件在传输途中可被读取与篡改。',
    'STARTTLS 是「机会加密」——攻击者只要剥离能力通告就能降级为明文。MTA-STS 把它变成强制。',
    mtaScore === 100 ? null : TXT('_mta-sts.your_domain.com.  TXT  "v=STSv1; id=20261215000000"\n\n# https://mta-sts.your_domain.com/.well-known/mta-sts.txt\nversion: STSv1\nmode: enforce\nmx: mx1.your-esp.com\nmax_age: 604800')));

  const bimi = mail.bimi || null;
  out.push(mk('bimi', 'mail', 'BIMI 品牌标识', 1,
    bimi ? 100 : 40,
    bimi ? String(bimi).slice(0, 60) : '缺失',
    bimi ? '已发布 BIMI 记录，邮件客户端可展示品牌 Logo。' : '没有 BIMI。收件箱里的邮件只有文字，用户无法一眼确认是不是你。',
    'BIMI 是把「品牌信任」可视化到收件箱的唯一标准，也是反钓鱼的强信号。',
    bimi ? null : TXT('default._bimi.your_domain.com.  TXT  "v=BIMI1; l=https://your_domain.com/logo.svg; a=https://your_domain.com/vmc.pem"')));

  const dkim = mail.dkim || [];
  const foundDkim = dkim.filter((d) => d.found);
  let dkimScore = dkim.length === 0 ? null : foundDkim.length > 0 ? 100 : 20;
  out.push(mk('dkim', 'mail', 'DKIM 签名选择器', 2, dkimScore,
    dkim.length === 0 ? null : foundDkim.length + '/' + dkim.length + ' 个常见选择器可解析',
    foundDkim.length > 0 ? '找到可用的 DKIM 公钥：' + foundDkim.map((d) => d.selector).join(', ') + '。'
      : dkim.length > 0 ? '探测了 ' + dkim.length + ' 个常见选择器都没有结果。若你确实配了 DKIM，可能是自定义选择器名。'
      : '未能探测。',
    '没有 DKIM，DMARC 就失去了一半判断依据，转发场景下的邮件会被误判为伪造。',
    foundDkim.length > 0 ? null : TXT('selector._domainkey.your_domain.com.  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBg..."')));

  const dmarcTxt = (mail.dmarc || []).join(' ');
  const hasRua = /rua\s*=\s*mailto:/i.test(dmarcTxt);
  const pct = /pct\s*=\s*(\d+)/i.exec(dmarcTxt);
  const pctValue = pct ? Number(pct[1]) : 100;
  let ruaScore = null;
  if (dmarcTxt) {
    if (!hasRua) ruaScore = 30;
    else if (pctValue < 100) ruaScore = 60;
    else ruaScore = 100;
  }
  out.push(mk('dmarc_rua', 'mail', 'DMARC 汇总报告', 2, ruaScore,
    !dmarcTxt ? null : hasRua ? '已配置 rua' + (pctValue < 100 ? '（pct=' + pctValue + '）' : '') : '未配置 rua',
    ruaScore === 100 ? '已配置汇总报告地址，可以持续观测伪造来源。'
      : ruaScore === 60 ? 'pct=' + pctValue + ' 意味着只有部分邮件应用策略，剩余的是盲区。'
      : ruaScore === 30 ? '没有 rua，你无法知道谁在冒充你发信。'
      : '未配置 DMARC。',
    'DMARC 报告是「谁在冒充我」的唯一数据来源，没有它就只能被动防守。',
    ruaScore === 100 ? null : TXT('_dmarc.your_domain.com.  TXT  "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@your_domain.com; fo=1"')));

  const spf = (mail.spf || '').trim();
  const lookupCount = spf ? (spf.match(/\b(include|a|mx|ptr|exists|redirect)\b/gi) || []).length : 0;
  let lookupScore = null;
  if (spf) {
    if (lookupCount > 10) lookupScore = 20;
    else if (lookupCount > 7) lookupScore = 55;
    else lookupScore = 100;
  }
  out.push(mk('spf_lookup', 'mail', 'SPF DNS 查找次数', 2, lookupScore,
    spf ? lookupCount + ' / 10 次' : null,
    lookupScore === 100 ? 'SPF 查找次数在 RFC 7208 的 10 次上限内。'
      : lookupScore === 55 ? '接近上限（' + lookupCount + ' 次）。再增加一个 include 就可能超限。'
      : lookupScore === 20 ? '已超过 10 次上限，收件方会返回 permerror，SPF 直接失效——这是最隐蔽的一类失效。'
      : '未配置 SPF。',
    'SPF 超限不会报错，只会静默失败。很多公司在加第 11 个 include 的那天才发现邮件全进垃圾箱。',
    lookupScore === 100 ? null : TXT('# 用 SPF 扁平化（flattening）把 include 展开成 IP 段\n# 或用子域拆分：marketing 走独立子域')));

  return out;
}

/* ===== 9. 隐私合规 ===== */
const TRACKERS = [
  { id: 'google-analytics', re: /googletagmanager\.com|google-analytics\.com|gtag\(/i, label: 'Google Analytics' },
  { id: 'meta-pixel', re: /connect\.facebook\.net|fbq\(/i, label: 'Meta Pixel' },
  { id: 'baidu', re: /hm\.baidu\.com|_hmt\.push/i, label: '百度统计' },
  { id: 'hotjar', re: /static\.hotjar\.com|hj\(/i, label: 'Hotjar' },
  { id: 'clarity', re: /clarity\.ms/i, label: 'Microsoft Clarity' },
  { id: 'sentry', re: /sentry\.io|@sentry\//i, label: 'Sentry' },
  { id: 'segment', re: /cdn\.segment\.com|analytics\.js/i, label: 'Segment' },
  { id: 'tiktok', re: /analytics\.tiktok\.com/i, label: 'TikTok Pixel' },
];

const CMP = /onetrust|cookiebot|osano|iubenda|quantcast|trustarc|funding-choices|ccpa|gdpr-consent|cookieyes/i;

export function checkPrivacy(ctx) {
  const html = body(ctx);
  const out = [];

  const found = TRACKERS.filter((t) => t.re.test(html));
  const score = found.length === 0 ? 100 : found.length <= 2 ? 75 : found.length <= 4 ? 45 : 20;
  out.push(mk('trackers', 'privacy', '第三方追踪器', 3, score,
    found.length ? found.map((f) => f.label).join(', ') : '未发现',
    found.length === 0 ? '首页没有加载已知的第三方追踪脚本。'
      : '首页加载了 ' + found.length + ' 个追踪器：' + found.map((f) => f.label).join('、') + '。每一个都在向第三方同步用户行为。',
    '追踪器本身不违法，违法的是「没有告知就收集」。GDPR 最高可罚全球营收 4%。',
    found.length ? TXT('# 在用户同意前不加载任何追踪脚本\n# 推荐用 Google Consent Mode v2 或自建 CMP') : null));

  const hasCmp = CMP.test(html);
  out.push(mk('consent_manager', 'privacy', '同意管理平台 (CMP)', 3,
    found.length === 0 ? null : hasCmp ? 100 : 15,
    found.length === 0 ? null : hasCmp ? '已检测到 CMP' : '未检测到',
    found.length === 0 ? '没有追踪器，无需 CMP。'
      : hasCmp ? '已接入同意管理平台，可以在用户同意前拦截追踪脚本。'
      : '有 ' + found.length + ' 个追踪器，但没有 CMP。这意味着追踪脚本在用户点「同意」之前就已经加载了。',
    '「先加载后弹窗」是监管处罚里最常见的一类 —— 弹窗只是形式，数据早就出去了。',
    found.length > 0 && !hasCmp ? TXT('<!-- 用 CMP 阻断开箱即用的追踪脚本 -->\n<script type="text/plain" data-consent="analytics" src="https://www.googletagmanager.com/gtag/js"></script>') : null));

  const hasGpc = /sec-gpc|globalprivacycontrol|navigator\.globalPrivacyControl/i.test(html);
  out.push(mk('gpc', 'privacy', 'GPC 全局隐私控制', 2,
    found.length === 0 ? null : hasGpc ? 100 : 50,
    found.length === 0 ? null : hasGpc ? '已处理 GPC 信号' : '未处理',
    found.length === 0 ? '无需处理。' : hasGpc ? '页面会响应 Sec-GPC: 1 请求头，尊重用户的选择退出。' : '没有处理 GPC 信号。加州 CPRA 要求企业必须响应该信号。',
    'GPC 是「浏览器级的 Do Not Track」，且已有法律效力（CPRA §1798.135）。',
    found.length > 0 && !hasGpc ? TXT("if (navigator.globalPrivacyControl) {\n  // 不加载非必要追踪脚本\n}") : null));

  const thirdPartyCookies = /document\.cookie\s*=|Set-Cookie:[^\n]*domain=/i.test(html);
  out.push(mk('third_party_cookie', 'privacy', '第三方 Cookie 使用', 2,
    thirdPartyCookies ? 40 : 100,
    thirdPartyCookies ? '检测到跨域 Cookie 写入' : '未检测到',
    thirdPartyCookies ? '页面里有跨域 Cookie 写入逻辑，可能构成「跨站追踪」。' : '未检测到第三方 Cookie 写入。',
    'Chrome 已在逐步淘汰第三方 Cookie，依赖它的方案会同时面临合规与技术双重风险。',
    thirdPartyCookies ? TXT('# 改用第一方 Cookie + 服务端转发，或 Privacy Sandbox API') : null));

  const fp = /fingerprintjs|canvas\.toDataURL|navigator\.hardwareConcurrency|AudioContext\(\).*createOscillator/i.test(html);
  out.push(mk('fingerprinting', 'privacy', '浏览器指纹采集', 2,
    fp ? 25 : 100,
    fp ? '检测到指纹采集特征' : '未检测到',
    fp ? '页面包含浏览器指纹采集特征（Canvas / AudioContext / 硬件并发数），可跨会话追踪用户。' : '未检测到指纹采集特征。',
    '指纹追踪不需要 Cookie，用户清除数据也躲不掉，属于隐蔽性最强的一类追踪。',
    fp ? TXT('# 如非反欺诈必需，移除指纹采集；确需时须单独取得明示同意') : null));

  return out;
}

/* ===== 10. 性能工程 ===== */
export function checkPerf(ctx) {
  const html = body(ctx);
  const out = [];

  const preconnect = (html.match(/rel=["']?(preconnect|dns-prefetch)/gi) || []).length;
  out.push(mk('resource_hints', 'perf', '资源预连接提示', 2,
    preconnect === 0 ? 40 : preconnect <= 6 ? 100 : 75,
    preconnect + ' 个',
    preconnect === 0 ? '没有 preconnect / dns-prefetch。首屏请求要重新走 DNS + TCP + TLS 三轮握手。'
      : preconnect <= 6 ? '已对关键第三方源做预连接，省掉 3 次往返。'
      : '预连接过多（' + preconnect + ' 个），会与首屏关键资源抢带宽。',
    'preconnect 是投入产出比最高的一行 HTML —— 平均省 100–300ms。',
    preconnect === 0 ? TXT('<link rel="preconnect" href="https://cdn.example.com">\n<link rel="dns-prefetch" href="https://api.example.com">') : null));

  const preload = (html.match(/rel=["']?preload/gi) || []).length;
  out.push(mk('preload', 'perf', '关键资源预加载', 2,
    preload === 0 ? 55 : 100,
    preload + ' 个',
    preload === 0 ? '没有 preload，关键字体/首图要等到 CSS/JS 解析完才被发现。' : '已预加载 ' + preload + ' 个关键资源。',
    'preload 让浏览器在解析 HTML 时就开始下载，是 LCP 优化的核心手段。',
    preload === 0 ? TXT('<link rel="preload" as="image" href="/hero.avif" fetchpriority="high">\n<link rel="preload" as="font" href="/font.woff2" crossorigin>') : null));

  const blocking = (html.match(/<link[^>]+rel=["']?stylesheet/gi) || []).length;
  const scripts = (html.match(/<script[^>]+src=/gi) || []).length;
  // 必须匹配属性名，否则 src="/assets/async-loader.js" 会被误判为已异步
  const deferred = (html.match(/<script\b[^>]*\s(defer|async)(\s|=|>|\/)/gi) || []).length;
  let blockScore = 100;
  if (scripts > 0) blockScore = Math.round((deferred / scripts) * 100);
  out.push(mk('render_blocking', 'perf', '渲染阻塞资源', 3, blockScore,
    deferred + '/' + scripts + ' 个脚本已异步',
    blockScore === 100 ? '所有外部脚本都带 defer 或 async，不阻塞解析。'
      : blockScore >= 60 ? '仍有 ' + (scripts - deferred) + ' 个同步脚本会阻塞 HTML 解析。'
      : '只有 ' + deferred + ' / ' + scripts + ' 个脚本异步加载，首屏被 JS 串行拖慢。',
    '每个同步 <script> 都是一次完整的解析暂停，移动端尤其明显。',
    blockScore === 100 ? null : TXT('<script src="/app.js" defer></script><!-- 或 type="module" 天然 defer -->')));

  const modernImg = (html.match(/\.(avif|webp)([?"'\s]|$)/gi) || []).length;
  const legacyImg = (html.match(/\.(png|jpe?g)([?"'\s]|$)/gi) || []).length;
  let imgScore = null;
  const allLegacy = modernImg === 0 && legacyImg > 0;
  if (legacyImg + modernImg > 0) {
    imgScore = allLegacy ? 30 : Math.round((modernImg / (modernImg + legacyImg)) * 100);
  }
  out.push(mk('image_format', 'perf', '现代图片格式', 2, imgScore,
    imgScore === null ? null : modernImg + ' 现代 / ' + legacyImg + ' 传统',
    imgScore === 100 ? '图片全部使用 AVIF/WebP 等现代格式。'
      : allLegacy ? '全部是 PNG/JPEG，平均比 AVIF 大 50% 以上。'
      : '部分图片仍是传统格式，首屏图片体积有优化空间。',
    '图片通常占页面体积的 60%+，换格式是收益最大的一步。',
    imgScore !== 100 ? TXT('<picture>\n  <source srcset="/hero.avif" type="image/avif">\n  <source srcset="/hero.webp" type="image/webp">\n  <img src="/hero.jpg" alt="" loading="lazy">\n</picture>') : null));

  const fontDisplay = /font-display\s*:/i.test(html);
  out.push(mk('font_display', 'perf', '字体加载策略', 2,
    !ctx.perf || !ctx.perf.fontCss ? null : fontDisplay ? 100 : 40,
    !ctx.perf || !ctx.perf.fontCss ? null : fontDisplay ? '已声明 font-display' : '未声明',
    fontDisplay ? '字体声明了 font-display，文字不会长时间不可见。' : '没有 font-display，自定义字体加载期间文字会「闪白」。',
    'FOIT（Flash of Invisible Text）是首屏体验最刺眼的一类问题，一行 CSS 就能解决。',
    fontDisplay ? null : TXT('@font-face {\n  font-family: "Brand";\n  src: url("/brand.woff2") format("woff2");\n  font-display: swap;\n}')));

  const domNodes = (html.match(/<[a-z][a-z0-9-]*/gi) || []).length;
  out.push(mk('dom_size', 'perf', 'DOM 规模', 1,
    domNodes === 0 ? null : domNodes < 400 ? 100 : domNodes < 800 ? 75 : domNodes < 1500 ? 45 : 20,
    domNodes + ' 个节点（首屏片段）',
    domNodes < 400 ? '首屏 DOM 规模轻量。' : domNodes < 800 ? 'DOM 规模可接受，仍有精简空间。' : 'DOM 节点偏多，样式计算与重排成本上升。',
    'Lighthouse 建议 DOM < 1500 节点；每增加 1000 个节点，移动端内存占用显著上升。',
    domNodes >= 800 ? TXT('# 虚拟滚动长列表；拆分折叠区块；移除隐藏的冗余节点') : null));

  return out;
}

/* ===== 11. 供应链 ===== */
const KNOWN_CDN = [
  { re: /cdn\.jsdelivr\.net/i, label: 'jsDelivr' },
  { re: /unpkg\.com/i, label: 'unpkg' },
  { re: /cdnjs\.cloudflare\.com/i, label: 'cdnjs' },
  { re: /code\.jquery\.com/i, label: 'jQuery CDN' },
  { re: /fonts\.googleapis\.com|fonts\.gstatic\.com/i, label: 'Google Fonts' },
  { re: /polyfill\.io/i, label: 'polyfill.io' },
];

const OUTDATED = [
  { re: /jquery[-.]?([12])\./i, label: 'jQuery 1.x/2.x（已停止维护，存在已知 XSS）' },
  { re: /bootstrap[-.]?([23])\./i, label: 'Bootstrap 2/3（已停止维护）' },
  { re: /lodash[-.]?([34])\./i, label: 'Lodash 3/4（4.17.21 以下有原型污染）' },
  { re: /moment[-.]?2\.(\d|1\d)\./i, label: 'Moment.js 旧版本（已进入维护模式）' },
  { re: /react@?1[0-6]\./i, label: 'React 16 及以下（已停止维护）' },
];

export function checkSupply(ctx) {
  const html = body(ctx);
  const out = [];

  const scriptSrcs = [];
  const re = /<script[^>]+src=["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) if (/^https?:\/\//i.test(m[1])) scriptSrcs.push(m[1]);
  const origins = uniq(scriptSrcs.map((s) => { try { return new URL(s).origin; } catch { return null; } }));
  const own = (() => { try { return new URL(ctx.info.origin).origin; } catch { return null; } })();
  const thirdParty = origins.filter((o) => o !== own);

  let countScore = thirdParty.length === 0 ? 100 : thirdParty.length <= 2 ? 85 : thirdParty.length <= 5 ? 60 : 30;
  out.push(mk('third_party_scripts', 'supply', '第三方脚本来源', 3, countScore,
    thirdParty.length + ' 个外部源',
    thirdParty.length === 0 ? '所有脚本都由自己托管，供应链面最小。'
      : '从 ' + thirdParty.length + ' 个外部源加载脚本：' + thirdParty.slice(0, 4).join('、') + (thirdParty.length > 4 ? ' 等' : '') + '。每个源都是一次信任委托。',
    '每一个第三方脚本都在你的页面里以你的身份执行 —— 它被投毒，等于你被投毒。',
    thirdParty.length > 2 ? TXT('# 尽可能自托管；必须外链时加 integrity + crossorigin\n# 并配合 CSP 的 script-src 白名单') : null));

  const cdns = KNOWN_CDN.filter((c) => c.re.test(html));
  const hasPolyfill = /polyfill\.io/i.test(html);
  let cdnScore = 100;
  if (hasPolyfill) cdnScore = 0;
  else if (cdns.length > 0) cdnScore = 85;
  out.push(mk('cdn_source', 'supply', 'CDN 来源', 2, cdnScore,
    cdns.length ? cdns.map((c) => c.label).join(', ') : '自托管',
    hasPolyfill ? '引用了 polyfill.io —— 该域名在 2024 年被转手后投毒，影响 10 万+ 站点。'
      : cdns.length ? '使用了公共 CDN：' + cdns.map((c) => c.label).join('、') + '。便利性换来了共同故障域。'
      : '脚本自托管，不共享他人故障域。',
    '2024 年 polyfill.io 事件证明：CDN 域名易手 = 所有引用方的页面被注入。',
    cdnScore < 100 ? TXT('# 自托管关键库；或锁定精确版本 + SRI 校验') : null));

  const outdated = OUTDATED.filter((o) => o.re.test(html));
  out.push(mk('outdated_libs', 'supply', '已知过时依赖', 3,
    outdated.length === 0 ? 100 : 0,
    outdated.length ? outdated.map((o) => o.label).join('；').slice(0, 90) : '未发现',
    outdated.length ? '检测到：' + outdated.map((o) => o.label).join('；') + '。' : '未发现已知停止维护的前端库。',
    '过时依赖是扫描器最喜欢的低垂果实 —— 版本号写在 URL 里，等于把 CVE 编号贴在门口。',
    outdated.length ? TXT('# 升级到受维护的版本，并从 URL 中去掉版本号（用构建产物哈希）') : null));

  const inline = (html.match(/<script(?![^>]*\bsrc=)[^>]*>[\s\S]{1,4000}?<\/script>/gi) || []).length;
  const totalScripts = inline + scriptSrcs.length;
  const ratio = totalScripts === 0 ? 0 : Math.round((inline / totalScripts) * 100);
  out.push(mk('inline_ratio', 'supply', '内联脚本占比', 1,
    totalScripts === 0 ? null : ratio <= 20 ? 100 : ratio <= 50 ? 70 : 35,
    ratio + '%',
    ratio <= 20 ? '绝大多数脚本是外链文件，便于 SRI 与 CSP nonce 治理。' : '内联脚本占 ' + ratio + '%，无法用 SRI 校验，也让 CSP 更难收紧。',
    '内联脚本是 CSP 落地的最大障碍，也是供应链校验的盲区。',
    ratio > 20 ? TXT('# 把内联脚本抽成外部文件；必须内联时用 nonce') : null));

  const normalized = uniq(scriptSrcs.map((s) => s.split('?')[0]));
  const dup = scriptSrcs.length - normalized.length;
  out.push(mk('script_dedup', 'supply', '脚本重复加载', 1,
    scriptSrcs.length === 0 ? null : dup === 0 ? 100 : 50,
    dup === 0 ? '无重复' : dup + ' 个重复',
    dup === 0 ? '没有重复加载同一个脚本。' : '有 ' + dup + ' 个脚本被重复加载（同一 URL 不同查询串）。',
    '重复加载既浪费带宽，也可能导致全局变量互相覆盖。',
    dup > 0 ? TXT('# 用打包器统一管理依赖，避免多处 <script> 引入同一库') : null));

  return out;
}
