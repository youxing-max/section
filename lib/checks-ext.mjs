// lib/checks-ext.mjs —— 其余五个维度的被动检查实现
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

/* ===== 3. 信息暴露 ===== */
export function checkExposure(ctx) {
  const { root, deep } = ctx;
  const out = [];

  const server = hdr(root, 'server');
  const serverLeaksVersion = server ? /[\/]\s*\d+(\.\d+)*/.test(server) : false;
  out.push(mk('server_banner', 'exposure', 'Server 版本号', 2,
    !server ? 100 : serverLeaksVersion ? 20 : 70,
    server || '未暴露',
    !server ? 'Server 头已移除，攻击者无法直接判断你是 nginx 还是 Apache。'
      : serverLeaksVersion ? 'Server 头精确暴露了 ' + server + '，攻击者可以直接对着 CVE 库打。'
      : 'Server 头返回了产品名但没有版本号，信息量有限。',
    '版本号是攻击链的第一步：知道你是 nginx 1.18.0，才知道该试哪个 CVE。',
    !server ? null : NG('server_tokens off;\n# 或彻底移除\nmore_clear_headers Server;')));

  const xpb = hdr(root, 'x-powered-by');
  out.push(mk('x_powered_by', 'exposure', 'X-Powered-By 技术栈', 2, !xpb ? 100 : 0, xpb || '未暴露',
    !xpb ? '已关闭技术栈指纹。' : '直接告诉外界你用的是 ' + xpb + '，等于把攻击面清单贴在门口。',
    'PHP / Express / ASP.NET 的版本信息是自动化扫描器最爱收集的指纹。',
    !xpb ? null : NG('more_clear_headers X-Powered-By;')));

  const frameworkHeaders = ['x-aspnet-version', 'x-runtime', 'x-generator', 'x-drupal-cache', 'x-laravel-version', 'x-debug-token', 'x-debug-token-link'];
  const leaked = frameworkHeaders.map((h) => [h, hdr(root, h)]).filter(([, v]) => Boolean(v));
  out.push(mk('framework_headers', 'exposure', '框架调试头', 2, leaked.length === 0 ? 100 : 0,
    leaked.length ? leaked.map(([h, v]) => h + ': ' + v).join(' | ').slice(0, 90) : '未暴露',
    leaked.length ? '存在框架级调试 / 版本响应头，其中 x-debug-token 在 Symfony 上可直接读到堆栈和配置。'
      : '未发现框架级调试响应头。',
    '调试头在生产环境属于信息泄漏；Symfony 的 debug token 甚至能换到完整报错页。',
    leaked.length ? null : null));

  const acao = hdr(root, 'access-control-allow-origin');
  const acac = hdr(root, 'access-control-allow-credentials');
  const corsWildcard = acao === '*' && acac === 'true';
  out.push(mk('cors_wildcard', 'exposure', 'CORS 跨域策略', 2,
    !acao ? 100 : corsWildcard ? 0 : acao === '*' ? 55 : 100,
    acao ? 'Access-Control-Allow-Origin: ' + acao + (acac ? ' (credentials)' : '') : '未开启跨域',
    corsWildcard ? '通配符 + 携带凭据同时出现，任何站点都能以用户身份读取接口返回值。'
      : acao === '*' ? '通配符允许任意站点读取公开资源，若接口本身含敏感数据则有风险。'
      : '未开启 CORS，或已精确白名单。',
    'CORS 配错是「越权读取」最常见的来源，且不会产生任何告警。',
    corsWildcard || acao === '*' ? NG('# 精确白名单，不要用 *\nadd_header Access-Control-Allow-Origin "https://your-app.com" always;') : null));

  const body = root && root.bodyPreview ? root.bodyPreview : '';
  const stackPatterns = [
    [/Traceback \(most recent call last\)/, 'Python Traceback'],
    [/at [\w$.]+ \(.*?:\d+:\d+\)/, 'JavaScript 堆栈'],
    [/Warning: mysqli?_/, 'PHP MySQL 错误'],
    [/SQLSTATE\[\d+\]/, 'SQLSTATE 错误'],
    [/java\.lang\.[A-Za-z]+Exception/, 'Java 异常'],
    [/Stack trace:/, 'Java/.NET 堆栈'],
  ];
  const hits = stackPatterns.filter(([re]) => re.test(body)).map(([, name]) => name);
  out.push(mk('error_leak', 'exposure', '错误页堆栈泄漏', 2, hits.length === 0 ? 100 : 0,
    hits.length ? hits.join(', ') : '未发现',
    hits.length ? '首页响应里包含 ' + hits.join('、') + '，攻击者可据此推断路径、框架版本和数据库类型。'
      : '首页未返回到可识别的错误堆栈。',
    '报错页是最好的侦察工具，比任何扫描器都准确。',
    hits.length ? null : null));

  const xssp = hdr(root, 'x-xss-protection');
  out.push(mk('xss_protection', 'exposure', '过时的 X-XSS-Protection', 1,
    !xssp ? 100 : /0/.test(xssp) ? 100 : 60,
    xssp || '未设置',
    !xssp ? '未使用这个已废弃的响应头。' : (/0/.test(xssp) ? '已显式关闭（正确做法）。' : '仍开启旧式 XSS 过滤器，在部分旧浏览器上反而引入侧信道漏洞。'),
    '现代浏览器已移除该过滤器；保留 1; mode=block 属于负收益。',
    !xssp || /0/.test(xssp) ? null : NG('add_header X-XSS-Protection "0" always;')));

  if (deep && Array.isArray(deep.probes) && deep.probes.length) {
    const map = {};
    for (const p of deep.probes) map[p.path] = p;
    const item = (id, path, title, weight, why, fixCode) => {
      const p = map[path];
      if (!p) return;
      const exposed = p.ok && p.status === 200;
      const soft = p.ok && p.status >= 200 && p.status < 300;
      out.push(mk(id, 'exposure', title, weight,
        exposed ? 0 : soft ? 30 : 100,
        p.ok ? 'HTTP ' + p.status : '不可达',
        exposed ? path + ' 可直接访问，内容可被任何人下载。'
          : soft ? path + ' 返回了 2xx 但内容为空或非敏感。'
          : path + ' 无法访问（' + (p.ok ? 'HTTP ' + p.status : p.error) + '），符合预期。',
        why, exposed ? TXT('# 在 nginx 里直接拒绝这类路径\nlocation ~ /\\.(git|env|svn|DS_Store) {\n    return 404;\n}') : null));
    };
    item('deep_git', '/.git/config', '版本库目录可达', 3,
      '.git/config 泄漏意味着源码、提交历史和硬编码密钥全部暴露，是最严重的单点风险之一。');
    item('deep_env', '/.env', '环境变量文件可达', 3,
      '.env 通常包含数据库密码、云厂商 AK/SK 和第三方 token，拿到即等于拿到整条业务链。');
    item('deep_ds_store', '/.DS_Store', 'macOS 元数据文件可达', 2,
      '.DS_Store 会列出目录下的文件名，帮助攻击者做目录爆破。');
    item('deep_backup', '/backup.zip', '备份文件可达', 2,
      '备份包往往包含完整数据库导出，且几乎不设访问控制。');
  }
  return out;
}

/* ===== 4. DNS 卫生 ===== */
export function checkDns(ctx) {
  const { dns } = ctx;
  const out = [];
  const txt = (dns && dns.txt) || [];
  const caa = (dns && dns.caa) || [];
  const mx = (dns && dns.mx) || [];
  const doh = (dns && dns.doh) || [];

  const spf = txt.find((t) => /^v=spf1/i.test(String(t).trim()));
  const spfCount = txt.filter((t) => /^v=spf1/i.test(String(t).trim())).length;
  let spfScore = 0;
  if (spf) {
    if (spfCount > 1) spfScore = 30;
    else if (/-all\s*$/.test(spf.trim())) spfScore = 100;
    else if (/~all\s*$/.test(spf.trim())) spfScore = 80;
    else if (/\?all/.test(spf)) spfScore = 40;
    else spfScore = 10;
  }
  out.push(mk('spf', 'dns', 'SPF 发信策略', 3, spfScore, spf ? String(spf).slice(0, 72) : '缺失',
    spfScore === 100 ? 'SPF 以 -all 结尾，未授权服务器发送的邮件会被直接拒收。'
      : spfScore === 30 ? '存在多条 SPF 记录，超出 RFC 7208 限制，收件方会判定为无效。'
      : spfScore === 80 ? 'SPF 使用 ~all（软失败），伪造邮件进入垃圾箱而不是被拒收。'
      : spfScore === 0 ? '没有 SPF。任何人都能以你的域名发信，受害者看到的是真域名。'
      : 'SPF 策略过宽，等于没有防护。',
    '没有 SPF 的域名是钓鱼邮件的首选马甲，品牌信任会被直接透支。',
    spfScore === 100 ? null : TXT('your_domain.com.  TXT  "v=spf1 include:_spf.your-esp.com -all"')));

  // 只取真正的那条 DMARC 记录。把所有 TXT 拼在一起会让 score/value/detail
  // 来自不同记录 —— 实测出现过 score=100(p=reject) 但 value=p=quarantine。
  const dmarcRecord = txt.map(String).find((t) => /v=DMARC1/i.test(t)) || '';
  const dmarcTxt = dmarcRecord;
  const dmarc = /v=DMARC1/i.test(dmarcTxt);
  let dmarcScore = 0;
  let dmarcValue = '缺失';
  if (dmarc) {
    if (/p\s*=\s*reject/i.test(dmarcTxt)) dmarcScore = 100;
    else if (/p\s*=\s*quarantine/i.test(dmarcTxt)) dmarcScore = 80;
    else if (/p\s*=\s*none/i.test(dmarcTxt)) dmarcScore = 35;
    else dmarcScore = 20;
    const p = /p\s*=\s*(\w+)/i.exec(dmarcTxt);
    dmarcValue = p ? 'p=' + p[1] : '已配置';
  }
  out.push(mk('dmarc', 'dns', 'DMARC 策略', 3, dmarcScore, dmarcValue,
    dmarcScore === 100 ? 'DMARC 为 p=reject，伪造邮件会被直接拒收，并能收到汇总报告。'
      : dmarcScore === 35 ? 'p=none 只做监控不拦截，钓鱼邮件仍能进收件箱。'
      : dmarcScore === 0 ? '没有 DMARC。即使配了 SPF/DKIM，收件方也没有明确的处置策略。'
      : 'DMARC 策略偏保守。',
    'DMARC 是把 SPF / DKIM 的检查结果变成「拒收」动作的那一环。',
    dmarcScore === 100 ? null : TXT('_dmarc.your_domain.com.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@your_domain.com; pct=100"')));

  out.push(mk('caa', 'dns', 'CAA 证书颁发授权', 2, caa.length > 0 ? 100 : 0,
    caa.length ? caa.map((c) => c.issue || c.issuer || JSON.stringify(c)).join(', ').slice(0, 80) : '缺失',
    caa.length ? '已通过 CAA 限定只有指定 CA 能为你签发证书。'
      : '没有 CAA。任何 CA 只要通过域名验证就能给你签发证书，为「误签发」留了门。',
    'CAA 是证书生态里最便宜的一道门：一行记录，挡住整类误签发。',
    caa.length ? null : TXT('your_domain.com.  CAA  0 issue "letsencrypt.org"')));

  const adFlags = doh.filter((d) => d && d.ok && d.ad === true).length;
  const resolversOk = doh.filter((d) => d && d.ok).length;
  out.push(mk('dnssec', 'dns', 'DNSSEC 签名', 2,
    resolversOk === 0 ? null : adFlags > 0 ? 100 : 0,
    resolversOk === 0 ? null : adFlags + '/' + resolversOk + ' 个解析器返回 AD 标记',
    adFlags > 0 ? '解析器确认记录已签名且校验通过。' : '未检测到 DNSSEC 签名，DNS 响应可被中间人篡改。',
    'DNS 劫持是国家级攻击的常规手段，DNSSEC 是唯一在协议层的防御。',
    adFlags > 0 ? null : TXT('# 在域名注册商开启 DNSSEC，并发布 DS 记录')));

  out.push(mk('mx', 'dns', '邮件交换记录', 1, mx.length > 0 ? 100 : null,
    mx.length ? mx.map((m) => m.exchange).slice(0, 3).join(', ') : null,
    mx.length ? '已配置 MX，域名可正常接收邮件。' : '没有 MX 记录。若你不打算收信这没有问题，但也会让 DMARC 汇总报告无处可去。',
    'MX 与 SPF/DMARC 是配套的：声明了发信能力，却没有收信通道，策略会失衡。',
    null));

  const okResolvers = doh.filter((d) => d && d.ok && d.answers && d.answers.length);
  let consistencyScore = null;
  let consistencyValue = null;
  if (okResolvers.length >= 2) {
    const sets = okResolvers.map((d) => d.answers.map((a) => a.data).sort().join('|'));
    const unique = new Set(sets);
    consistencyScore = unique.size === 1 ? 100 : 70;
    consistencyValue = unique.size === 1 ? okResolvers.length + ' 个解析器结果一致' : '存在 ' + unique.size + ' 种不同结果';
  }
  out.push(mk('dns_consistency', 'dns', '多地域解析一致性', 3, consistencyScore, consistencyValue,
    consistencyScore === 100 ? '四个不同厂商的公共解析器返回了完全相同的记录，DNS 传播正常。'
      : consistencyScore === 70 ? '不同解析器返回了不同结果。若刚改过解析，可能需要等待 TTL 过期；否则存在分线路解析差异。'
      : '解析器信息不足，无法判断一致性。',
    '「我这里能打开，用户打不开」绝大多数时候就是解析不一致。',
    null));

  return out;
}

/* ===== 5. 边缘就绪 ===== */
export function checkEdge(ctx) {
  const { root, alpn, compression, chain } = ctx;
  const out = [];

  const h2 = alpn && (alpn.alpn === 'h2' || alpn.alpn === 'h3' || alpn.alpn === 'h2c');
  out.push(mk('http2', 'edge', 'HTTP/2 多路复用', 3,
    alpn && alpn.alpn ? (h2 ? 100 : 60) : null,
    alpn && alpn.alpn ? 'ALPN ' + alpn.alpn : '未协商',
    h2 ? '已协商 HTTP/2，单连接多路复用，首屏并发请求不再受 6 连接数限制。'
      : '仅支持 HTTP/1.1。并发资源多时会出现队头阻塞。',
    'HTTP/2 是移动端首屏性能的分水岭，也是 HTTP/3 的前置条件。',
    h2 ? null : NG('listen 443 ssl http2;')));

  const cdnHeaders = ['cf-ray', 'x-cache', 'x-served-by', 'x-vercel-id', 'x-nf-request-id', 'x-edgeone-request-id', 'eo-log-uuid', 'x-amz-cf-id', 'x-fastly-request-id', 'server-timing']
    .map((h) => [h, hdr(root, h)])
    .filter(([, v]) => Boolean(v));
  out.push(mk('cdn', 'edge', 'CDN / 边缘加速', 3,
    cdnHeaders.length > 0 ? 100 : 40,
    cdnHeaders.length ? cdnHeaders.map(([h]) => h).join(', ') : '未检测到边缘节点标识',
    cdnHeaders.length ? '命中边缘节点，静态资源可由就近节点直接返回。'
      : '未检测到 CDN 特征头，所有请求都由源站处理，跨地域访问延迟高且容易被流量打垮。',
    '边缘加速不只是快，更是抗量的第一层：源站 IP 不暴露，DDoS 才有缓冲。',
    cdnHeaders.length ? null : TXT('# 把域名接入 EdgeOne / 任意 CDN，源站只对回源 IP 放行')));

  const cc = hdr(root, 'cache-control');
  const ccOk = cc ? !/no-store|private/i.test(cc) : false;
  out.push(mk('cache_control', 'edge', '缓存策略', 2,
    cc ? (ccOk ? 100 : 55) : 20,
    cc || '缺失',
    !cc ? '没有 Cache-Control，浏览器和 CDN 只能猜测何时该回源。'
      : ccOk ? '缓存策略明确，边缘可安全缓存。'
      : 'Cache-Control 禁止缓存，静态资源无法命中边缘，每次都回源。',
    'HTML 不缓存、哈希静态资源长缓存，是边缘成本与性能的基本功。',
    cc ? null : NG('add_header Cache-Control "public, max-age=3600" always;')));

  const enc = compression && compression.headers ? compression.headers['content-encoding'] : null;
  const encValue = Array.isArray(enc) ? enc.join(',') : enc;
  out.push(mk('compression', 'edge', '文本压缩', 2,
    encValue ? (/br/.test(encValue) ? 100 : /gzip/.test(encValue) ? 80 : 40) : 0,
    encValue || '未压缩',
    encValue ? '响应使用 ' + encValue + ' 压缩。' : '响应未压缩，HTML/CSS/JS 按原始体积传输。',
    'Brotli 相比 gzip 平均再省 15–20% 字节，首屏收益直接。',
    encValue ? null : NG('brotli on;\nbrotli_types text/html text/css application/javascript application/json;')));

  const ttfb = root && typeof root.elapsedMs === 'number' ? root.elapsedMs : null;
  let ttfbScore = null;
  if (ttfb !== null) {
    if (ttfb < 200) ttfbScore = 100;
    else if (ttfb < 500) ttfbScore = 85;
    else if (ttfb < 1000) ttfbScore = 65;
    else if (ttfb < 2000) ttfbScore = 40;
    else ttfbScore = 15;
  }
  out.push(mk('ttfb', 'edge', '首字节响应时间', 3, ttfbScore,
    ttfb === null ? null : ttfb + ' ms',
    ttfb === null ? '未取得响应时间。'
      : ttfbScore >= 85 ? '首字节在 ' + ttfb + ' ms 内返回，处于健康区间。'
      : ttfbScore >= 65 ? '首字节 ' + ttfb + ' ms，可以接受，但仍有优化空间。'
      : '首字节 ' + ttfb + ' ms，用户已经能感知到等待。',
    'Google 的 Core Web Vitals 里，TTFB 直接决定 LCP 的下限。',
    ttfbScore >= 85 ? null : TXT('# 优先排查：数据库慢查询、未回源的静态资源、单点源站')));

  const hops = (chain || []).length;
  out.push(mk('redirect_hops', 'edge', '重定向跳数', 1,
    hops === 0 ? null : hops <= 2 ? 100 : hops <= 3 ? 65 : 30,
    hops + ' 跳',
    hops <= 2 ? '跳转链路干净，没有多余往返。' : '存在 ' + hops + ' 次重定向，每次都是一次完整的 RTT。',
    '每一次重定向都是移动端首屏的额外 100–300ms。',
    hops <= 2 ? null : NG('# 合并规则，直接 301 到最终 https 地址\nreturn 301 https://$host$request_uri;')));

  return out;
}

/* ===== 6. 可发现性 ===== */
export function checkDiscover(ctx) {
  const { robots, securityTxt, sitemap } = ctx;
  const out = [];

  const robotsOk = robots && robots.ok && robots.status === 200;
  out.push(mk('robots_txt', 'discover', 'robots.txt 存在', 2,
    robotsOk ? 100 : 30,
    robotsOk ? 'HTTP 200' : (robots && robots.ok ? 'HTTP ' + robots.status : '不可达'),
    robotsOk ? '爬虫可读取抓取规则。' : '没有可用的 robots.txt，爬虫只能按默认策略全量抓取，也可能抓到不该抓的路径。',
    'robots.txt 是最低成本的抓取治理手段，也是安全研究者判断范围的第一站。',
    robotsOk ? null : TXT('User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/internal\nSitemap: https://your_domain.com/sitemap.xml')));

  const body = robotsOk ? String(robots.bodyPreview || '') : '';
  const sensitive = ['/admin', '/backup', '/config', '/.git', '/api/internal', '/database', '/private', '/debug']
    .filter((p) => body.toLowerCase().includes(p));
  out.push(mk('robots_sensitive', 'discover', 'robots.txt 敏感路径', 3,
    !robotsOk ? null : sensitive.length === 0 ? 100 : 0,
    !robotsOk ? null : sensitive.length ? sensitive.join(', ') : '未发现',
    !robotsOk ? null
      : sensitive.length ? 'robots.txt 里列出了 ' + sensitive.join('、') + '。这等于给攻击者一份「重点检查」清单。'
      : 'robots.txt 没有暴露管理路径。',
    'Disallow 不是访问控制。把管理后台写进 robots.txt，等于在门口贴一张「这里有好东西」。',
    sensitive.length ? TXT('# 用鉴权保护管理路径，而不是靠 robots.txt\n# robots.txt 只应描述抓取策略，不应列举内部路径') : null));

  const secOk = securityTxt && securityTxt.ok && securityTxt.status === 200;
  out.push(mk('security_txt', 'discover', 'security.txt 漏洞披露入口', 2,
    secOk ? 100 : 0,
    secOk ? 'HTTP 200' : '缺失',
    secOk ? '已提供 RFC 9116 标准的安全联系信息。' : '没有 security.txt，安全研究者找不到你的联系方式，最坏情况是直接公开漏洞。',
    '一个 90 字节的文件，决定了一个漏洞是走「私下修复」还是「公开披露」。',
    secOk ? null : TXT('Contact: mailto:security@your_domain.com\nExpires: 2027-12-31T23:59:59.000Z\nPreferred-Languages: zh, en\nCanonical: https://your_domain.com/.well-known/security.txt')));

  const siteOk = sitemap && sitemap.ok && sitemap.status === 200;
  out.push(mk('sitemap', 'discover', 'Sitemap 站点地图', 1,
    siteOk ? 100 : 40,
    siteOk ? 'HTTP 200' : '缺失',
    siteOk ? '已提供站点地图，搜索引擎可完整索引。' : '没有 sitemap，新页面收录依赖外链，冷启动慢。',
    'Sitemap 直接影响 SEO 收录速度，也方便你做「哪些页面该被索引」的治理。',
    siteOk ? null : TXT('Sitemap: https://your_domain.com/sitemap.xml')));

  return out;
}

/* ===== 7. Cookie 卫生 ===== */
export function checkCookie(ctx) {
  const { root } = ctx;
  const out = [];
  const raw = root && root.headers ? root.headers['set-cookie'] : null;
  const cookies = Array.isArray(raw) ? raw : raw ? [raw] : [];

  if (cookies.length === 0) {
    out.push(mk('cookie_present', 'cookie', '会话 Cookie', 1, null, '首页未下发 Cookie',
      '首页没有 Set-Cookie。这可能是正常的（未登录状态），也可能是会话完全放在内存或 JWT 里。本维度按不适用处理，不扣分。',
      '不冤枉任何一个「本来就不该在首页下发 Cookie」的站点。', null));
    return out;
  }

  const nameOf = (c) => String(c).split('=')[0].trim();
  const insecure = cookies.filter((c) => !/;\s*secure/i.test(c));
  const noHttpOnly = cookies.filter((c) => !/;\s*httponly/i.test(c));
  const noSameSite = cookies.filter((c) => !/;\s*samesite/i.test(c));
  const noneWithoutSecure = cookies.filter((c) => /;\s*samesite\s*=\s*none/i.test(c) && !/;\s*secure/i.test(c));

  const ratio = (bad, total) => (bad === 0 ? 100 : bad === total ? 0 : Math.round(100 - (bad / total) * 100));

  out.push(mk('cookie_secure', 'cookie', 'Cookie Secure 标记', 2, ratio(insecure.length, cookies.length),
    insecure.length + '/' + cookies.length + ' 缺少 Secure',
    insecure.length === 0 ? '所有 Cookie 都带 Secure，只会在 HTTPS 上传输。'
      : '有 ' + insecure.length + ' 个 Cookie 没有 Secure 标记，会在明文 HTTP 请求中被一并发送。',
    'Secure 标记是防止「降级泄漏」的最后一道保险。',
    insecure.length === 0 ? null : NG('add_header Set-Cookie "session=$session_id; Path=/; Secure; HttpOnly; SameSite=Lax" always;')));

  out.push(mk('cookie_httponly', 'cookie', 'Cookie HttpOnly 标记', 2, ratio(noHttpOnly.length, cookies.length),
    noHttpOnly.length + '/' + cookies.length + ' 缺少 HttpOnly',
    noHttpOnly.length === 0 ? '所有 Cookie 都禁止 JS 读取，XSS 拿不到会话令牌。'
      : '有 ' + noHttpOnly.length + ' 个 Cookie 可被 document.cookie 读取，一次 XSS 就能完整接管会话。',
    'HttpOnly 把「XSS」从「账号接管」降级为「页面篡改」。',
    noHttpOnly.length === 0 ? null : NG('add_header Set-Cookie "session=$session_id; Path=/; Secure; HttpOnly; SameSite=Lax" always;')));

  out.push(mk('cookie_samesite', 'cookie', 'Cookie SameSite 标记', 2, ratio(noSameSite.length, cookies.length),
    noSameSite.length + '/' + cookies.length + ' 缺少 SameSite',
    noSameSite.length === 0 ? '已声明 SameSite，跨站请求默认不带 Cookie。'
      : '有 ' + noSameSite.length + ' 个 Cookie 未声明 SameSite，浏览器按 Lax 处理但行为因浏览器而异，CSRF 面仍然存在。',
    'SameSite 是 CSRF 的默认防线；不写等于把决定权交给浏览器厂商。',
    noSameSite.length === 0 ? null : NG('add_header Set-Cookie "session=$session_id; Path=/; Secure; HttpOnly; SameSite=Lax" always;')));

  if (noneWithoutSecure.length > 0) {
    out.push(mk('cookie_none_secure', 'cookie', 'SameSite=None 缺少 Secure', 1, 0,
      noneWithoutSecure.map(nameOf).join(', '),
      'SameSite=None 必须同时带 Secure，否则浏览器会直接丢弃该 Cookie，跨站登录会随机失效。',
      '这是一条规范级的硬约束，配错时表现是「偶发登不上」，极难排查。',
      NG('add_header Set-Cookie "session=$session_id; Path=/; Secure; HttpOnly; SameSite=None" always;')));
  }

  return out;
}
