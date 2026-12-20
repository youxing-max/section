// lib/audit.mjs —— 体检编排：探测 → 检查 → 评分 → 建议
import { SAMPLE_LIMIT, probeOnce, probeChain, alpnProbe, normalizeTarget, resolveTxt, resolveCaa, resolveMx, resolveAcrossProviders, dohQuery, DOH_PROVIDERS, UA, COMPAT_UA } from './probe.mjs';
import { isIP } from 'node:net';
import { certInfo } from './cert.mjs';
import { DIMENSIONS, checkTransport, checkBrowser } from './checks.mjs';
import { checkExposure, checkDns, checkEdge, checkDiscover, checkCookie } from './checks-ext.mjs';
import { checkTransportV2, checkBrowserV2, checkExposureV2, checkDnsV2, checkEdgeV2 } from './checks-v2.mjs';
import { checkMail, checkPrivacy, checkPerf, checkSupply } from './checks-v4.mjs';
import { checkCertV5, checkExposureV5, checkDiscoverV5 } from './checks-v5.mjs';
import { inspectInBrowser } from './browser.mjs';
import { checkExecution } from './checks-exec.mjs';
import { checkTakeover } from './checks-takeover.mjs';
import { checkCertificateTransparency } from './checks-ct.mjs';
import { detectStack, buildFixes } from './stack.mjs';
import { RULESET, coverageOf, normalizeEvidence, pageScope, isHtml, pageEvidence } from './coverage.mjs';
import { buildDiagnosis } from './advise.mjs';
import { evaluateChains } from './attack.mjs';
import { solveCsp } from './csp.mjs';
import { mapCompliance } from './compliance.mjs';
import { buildPlaybook } from './playbook.mjs';

const MULTI_LABEL_TLDS = new Set(['co.uk', 'com.cn', 'com.hk', 'com.tw', 'co.jp', 'co.kr', 'com.au', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn']);

export function registrableDomain(hostname) {
  const host = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return '';
  // IP literals are already complete origins: never treat the final labels as a public suffix.
  // This keeps 203.0.113.42 distinct from other IPv4 addresses and leaves IPv6 intact.
  if (isIP(host)) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_LABEL_TLDS.has(lastTwo)) return parts.slice(-3).join('.');
  return lastTwo;
}

const DEEP_PATHS = ['/.git/config', '/.env', '/.DS_Store', '/backup.zip'];
const WELL_KNOWN = [
  { key: 'robots', path: '/robots.txt' },
  { key: 'securityTxt', path: '/.well-known/security.txt' },
  { key: 'sitemap', path: '/sitemap.xml' },
];

const safe = (p) => p.catch((err) => ({ ok: false, error: String((err && err.message) || err) }));

/** 失败重试一次：网络抖动不该被误判成「配置有问题」 */
async function withRetry(factory, { attempts = 2, delay = 400 } = {}) {
  let last = null;
  for (let i = 0; i < attempts; i += 1) {
    last = await safe(factory());
    const chainOk = Array.isArray(last) && last.some((h) => h && h.ok);
    if (last && (last.ok || chainOk)) return last;
    if (i < attempts - 1) await new Promise((r) => setTimeout(r, delay));
  }
  return last;
}

export async function probeTarget(target, { deepScan = false, onStage = () => {} } = {}) {
  const info = normalizeTarget(target);
  const { origin, hostname } = info;
  const apex = registrableDomain(hostname);
  const httpOrigin = origin.replace(/^https:/, 'http:');

  onStage({ stage: 'transport', message: '建立 TLS 会话并读取证书' });
  const [initialChain, cert, alpn] = await Promise.all([
    withRetry(() => probeChain(origin)),
    withRetry(() => certInfo(hostname)),
    safe(alpnProbe(hostname)),
  ]);

  let chain = initialChain;
  let fallbackUserAgent = null;
  const lastOf = list => (Array.isArray(list) && list.length ? list[list.length - 1] : null);
  if (!lastOf(chain)?.ok) {
    const compatChain = await withRetry(() => probeChain(origin, { userAgent: COMPAT_UA }));
    if (lastOf(compatChain)?.ok) { chain = compatChain; fallbackUserAgent = COMPAT_UA; }
  }
  const p = (url, options = {}) => probeOnce(url, fallbackUserAgent ? { ...options, userAgent: fallbackUserAgent } : options);

  const httpsChain = Array.isArray(chain) ? chain : [];
  const root = httpsChain.length ? httpsChain[httpsChain.length - 1] : null;
  if (!root || !root.ok) {
    const err = new Error('无法建立 HTTPS 连接：' + ((root && root.error) || '未知原因'));
    err.code = 'PROBE_FAILED';
    throw err;
  }

  onStage({ stage: 'headers', message: '解析响应头与站点指纹' });
  const randomSub = 'sc-' + Math.random().toString(36).slice(2, 10) + '.' + apex;
  const [httpProbe, compression, methodsProbe, wildcardProbe] = await Promise.all([
    withRetry(() => p(httpOrigin)),
    withRetry(() => p(origin, { acceptEncoding: 'gzip, br, deflate' })),
    safe(p(origin, { method: 'OPTIONS' })),
    safe(dohQuery(DOH_PROVIDERS[0], randomSub, 'A')),
  ]);

  onStage({ stage: 'dns', message: '向 4 个公共解析器并发查询 DNS' });
  const [txt, dmarcTxt, caa, mx, doh] = await Promise.all([
    safe(resolveTxt(apex)),
    safe(resolveTxt('_dmarc.' + apex)),
    safe(resolveCaa(apex)),
    safe(resolveMx(apex)),
    safe(resolveAcrossProviders(apex, 'A')),
  ]);

  onStage({ stage: 'discover', message: '抓取 robots.txt / security.txt / sitemap' });
  const wellKnown = {};
  await Promise.all(
    WELL_KNOWN.map(async (item) => {
      wellKnown[item.key] = await safe(p(origin + item.path));
    }),
  );

  onStage({ stage: 'mail', message: '检查邮件安全策略（MTA-STS / BIMI / DKIM）' });
  const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 's1', 'k1'];
  const [mtaStsTxt, bimiTxt] = await Promise.all([
    safe(resolveTxt('_mta-sts.' + apex)),
    safe(resolveTxt('default._bimi.' + apex)),
  ]);
  const dkim = await Promise.all(
    DKIM_SELECTORS.map(async (selector) => {
      const records = await safe(resolveTxt(selector + '._domainkey.' + apex));
      return { selector, found: Array.isArray(records) && records.length > 0, value: Array.isArray(records) && records[0] ? String(records[0]).slice(0, 80) : null };
    }),
  );
  const mtaTxtValue = Array.isArray(mtaStsTxt) ? mtaStsTxt.find((t) => /v=STSv1/i.test(String(t))) || null : null;
  let mtaPolicy = null;
  if (mtaTxtValue) {
    const policyRes = await safe(p('https://mta-sts.' + apex + '/.well-known/mta-sts.txt'));
    if (policyRes && policyRes.ok && policyRes.status === 200) mtaPolicy = String(policyRes.bodyPreview || '').slice(0, 600);
  }

  onStage({ stage: 'perf', message: '解析样式表与关键资源提示' });
  let fontCss = null;
  const inlineStyle = /<style[^>]*>([\s\S]{0,20000}?)<\/style>/i.exec((root && root.bodyPreview) || '');
  if (inlineStyle) fontCss = inlineStyle[1];
  const sheetHref = /<link[^>]+rel=["']?stylesheet[^>]+href=["']([^"']+)["']/i.exec((root && root.bodyPreview) || '');
  if (sheetHref) {
    const sheetUrl = (() => { try { return new URL(sheetHref[1], origin).toString(); } catch { return null; } })();
    if (sheetUrl) {
      const sheetRes = await safe(p(sheetUrl));
      if (sheetRes && sheetRes.ok && sheetRes.status === 200) fontCss = (fontCss || '') + String(sheetRes.bodyPreview || '').slice(0, 20000);
    }
  }

  onStage({ stage: 'waf', message: '用中性指纹探测 WAF 与错误页' });
  const notFoundPath = '/section-' + Math.random().toString(36).slice(2, 12);
  const [wafProbe, notFoundProbe, subdomainRes] = await Promise.all([
    // 只发一个普通 GET，用公开的爬虫标识看是否被拦。
    // 不发 SQLi payload、不发攻击特征 —— 首页承诺「不发包扫描」，这里必须一致。
    safe(p(origin + '/', {
      acceptEncoding: 'identity',
      extraHeaders: { 'user-agent': 'Mozilla/5.0 (compatible; SectionAudit/1.0)', Accept: 'text/html,*/*' },
    })),
    safe(p(origin + notFoundPath)),
    (async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      try {
        const res = await fetch('https://api.hackertarget.com/hostsearch/?q=' + encodeURIComponent(apex), {
          signal: controller.signal,
          headers: { 'user-agent': UA },
        });
        if (!res.ok) return { ok: false, error: 'HTTP_' + res.status };
        const text = await res.text();
        if (/error|API count exceeded|No matches/i.test(text.slice(0, 80))) return { ok: false, error: text.slice(0, 60) };
        const entries = text
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => {
            const [host, ip] = line.split(',');
            return { host, ip };
          })
          .filter((e) => e.host && e.host.endsWith(apex));
        return { ok: true, hosts: entries.map((e) => e.host), entries };
      } catch (err) {
        return { ok: false, error: err.name === 'AbortError' ? 'ETIMEDOUT' : String((err && err.message) || err) };
      } finally {
        clearTimeout(timer);
      }
    })(),
  ]);

  let deep = null;
  if (deepScan) {
    onStage({ stage: 'deep', message: '探测敏感路径（已授权）' });
    const probes = await Promise.all(
      DEEP_PATHS.map(async (path) => {
        const res = await safe(p(origin + path, { method: 'GET' }));
        return { path, ok: Boolean(res && res.ok), status: res && res.status, error: res && res.error };
      }),
    );
    deep = { probes };
  }

  return {
    info,
    apex,
    root,
    chain: httpsChain,
    httpProbe,
    cert: cert && cert.ok ? cert : null,
    alpn,
    compression,
    dns: {
      txt: [].concat(Array.isArray(txt) ? txt : [], Array.isArray(dmarcTxt) ? dmarcTxt : []),
      caa: Array.isArray(caa) ? caa : [],
      mx: Array.isArray(mx) ? mx : [],
      doh: Array.isArray(doh) ? doh : [],
    },
    robots: wellKnown.robots,
    securityTxt: wellKnown.securityTxt,
    sitemap: wellKnown.sitemap,
    methods: methodsProbe && methodsProbe.ok ? { ok: true, allow: methodsProbe.headers ? methodsProbe.headers.allow || null : null } : { ok: false },
    wildcard: wildcardProbe && wildcardProbe.ok ? { resolved: (wildcardProbe.answers || []).length > 0, answers: (wildcardProbe.answers || []).map((a) => a.data) } : { resolved: null },
    mail: {
      mtaSts: { txt: mtaTxtValue, policy: mtaPolicy },
      bimi: Array.isArray(bimiTxt) && bimiTxt.length > 0 ? String(bimiTxt[0]).slice(0, 200) : null,
      dkim,
      spf: Array.isArray(txt) ? txt.find((t) => /^v=spf1/i.test(String(t).trim())) || '' : '',
      dmarc: Array.isArray(dmarcTxt) ? dmarcTxt.map(String) : [],
    },
    perf: { fontCss },
    waf: wafProbe && wafProbe.ok
      ? { tested: true, status: wafProbe.status, blocked: [403, 406, 429, 501, 503].includes(wafProbe.status) }
      : { tested: false },
    notFound: notFoundProbe && notFoundProbe.ok ? { ok: true, status: notFoundProbe.status, bodyPreview: String(notFoundProbe.bodyPreview || '').slice(0, 8000) } : { ok: false },
    subdomains: subdomainRes,
    deep,
  };
}

export function runChecks(ctx) {
  return [
    ...checkTransport(ctx),
    ...checkBrowser(ctx),
    ...checkExposure(ctx),
    ...checkDns(ctx),
    ...checkEdge(ctx),
    ...checkDiscover(ctx),
    ...checkCookie(ctx),
    ...checkTransportV2(ctx),
    ...checkBrowserV2(ctx),
    ...checkExposureV2(ctx),
    ...checkDnsV2(ctx),
    ...checkEdgeV2(ctx),
    ...checkMail(ctx),
    ...checkPrivacy(ctx),
    ...checkPerf(ctx),
    ...checkSupply(ctx),
    ...checkCertV5(ctx),
    ...checkExposureV5(ctx),
    ...checkDiscoverV5(ctx),
  ];
}

const GRADE_BANDS = [
  { min: 90, grade: 'S', label: '优秀', tone: 'excellent', note: '已测项表现优秀，发布前仍需核对覆盖范围和变更。' },
  { min: 80, grade: 'A', label: '健康', tone: 'healthy', note: '已测项整体良好，请结合验收建议判断是否发布。' },
  { min: 70, grade: 'B', label: '良好', tone: 'fair', note: '已测项仍有改进空间，请优先核对失败项。' },
  { min: 60, grade: 'C', label: '亚健康', tone: 'watch', note: '实测配置有明显缺口，应结合证据排期复核。' },
  { min: 0, grade: 'D', label: '高危', tone: 'critical', note: '有多项配置需要优先处理，分数不代表已验证的漏洞。' },
];

export function gradeOf(score) {
  // 全部维度不适用时 score 为 null，不能落进 D「高危」档
  if (score === null || score === undefined) {
    return { grade: '—', label: '无法评分', tone: 'unknown', note: '本次探测没有拿到任何可评估的项目，无法给出分数。' };
  }
  return GRADE_BANDS.find((b) => score >= b.min) || GRADE_BANDS[GRADE_BANDS.length - 1];
}

function aggregate(checks) {
  const dims = DIMENSIONS.map((dim) => {
    const items = checks.filter((c) => c.dimension === dim.id);
    const applicable = items.filter((c) => typeof c.score === 'number');
    const weight = applicable.reduce((sum, c) => sum + c.weight, 0);
    const earned = applicable.reduce((sum, c) => sum + c.score * c.weight, 0);
    return {
      weight: dim.weight,
      score: weight === 0 ? null : earned / weight,
      applicable, 
    };
  }).filter((d) => d.score !== null);
  const totalWeight = dims.reduce((sum, d) => sum + d.weight, 0);
  // 全部维度都不适用时不能给 0 分（那会被读成「高危」），应标为无法评分
  if (totalWeight === 0) return null;
  return Math.round(dims.reduce((sum, d) => sum + d.score * d.weight, 0) / totalWeight);
}

export function scoreReport(input) {
  const checks = input.map(normalizeEvidence);
  const dimensions = DIMENSIONS.map((dim) => {
    const items = checks.filter((c) => c.dimension === dim.id);
    const applicable = items.filter((c) => typeof c.score === 'number');
    const weight = applicable.reduce((sum, c) => sum + c.weight, 0);
    const earned = applicable.reduce((sum, c) => sum + c.score * c.weight, 0);
    return {
      ...dim,
      score: weight === 0 ? null : Math.round(earned / weight),
      weightSum: weight,
      items,
      counts: {
        pass: items.filter((i) => i.status === 'pass').length,
        warn: items.filter((i) => i.status === 'warn').length,
        fail: items.filter((i) => i.status === 'fail').length,
        na: items.filter((i) => i.status === 'na').length,
      },
    };
  });

  const coverage = coverageOf(checks, dimensions);
  for (const d of dimensions) {
    d.effectiveWeight = d.score === null ? 0 : Math.round(d.weight * 1000 / coverage.activeWeight) / 10;
  }
  const score = aggregate(checks);
  const failed = checks.filter((c) => c.status === 'fail' || c.status === 'warn');
  const quickWins = failed
    .map((c) => ({ ...c, roi: Math.round((100 - c.score) * c.weight) }))
    .sort((a, b) => b.roi - a.roi)
    .slice(0, 5);

  const projectedScore = aggregate(
    checks.map((c) => (quickWins.slice(0, 3).some((w) => w.id === c.id) ? { ...c, score: 100 } : c)),
  );
  const grade = gradeOf(score);

  return {
    ruleset: RULESET, coverage, checks, score,
    grade: grade.grade,
    gradeLabel: grade.label,
    tone: grade.tone,
    gradeNote: grade.note,
    dimensions,
    quickWins,
    projectedScore,
    stats: {
      total: checks.length,
      pass: checks.filter((c) => c.status === 'pass').length,
      warn: checks.filter((c) => c.status === 'warn').length,
      fail: checks.filter((c) => c.status === 'fail').length,
      na: checks.filter((c) => c.status === 'na').length,
    },
  };
}

export async function audit(target, options = {}) {
  const startedAt = Date.now();
  const ctx = await probeTarget(target, options);
  const scope = pageScope(ctx.info.origin, ctx.root);
  const usable = scope === 'home';
  const stack = usable ? detectStack(ctx) : { stack: [] };

  const mime = String(ctx.root?.headers?.['content-type'] || '').split(';')[0].trim().toLowerCase();
  const looksHtml = usable && isHtml(mime);
  const rehearsal = options.rehearsal === true;
  if (looksHtml) options.onStage?.({ stage: 'browser', message: rehearsal ? '在隔离浏览器内记录首页并离线演练' : '在隔离浏览器内观察首页' });
  const browserResult = looksHtml
    ? await inspectInBrowser(ctx.info.origin, { rehearsal, apex: ctx.apex })
    : { ok: false, reason: !usable ? 'NO_SAMPLE' : mime ? 'NOT_HTML' : 'NO_MIME' };
  const execChecks = checkExecution(ctx, browserResult);

  // 子域接管 + 证书透明度：这两个是并发跑的，避免串行拖慢
  const [takeoverChecks, ctChecks] = await Promise.all([
    checkTakeover(ctx),
    checkCertificateTransparency(ctx),
  ]);

  const rawChecks = [...runChecks(ctx), ...execChecks, ...takeoverChecks, ...ctChecks];
  const scoped = pageEvidence(rawChecks, { scope, mime, truncated: ctx.root.bodyTruncated });
  const scored = scoreReport(buildFixes(scoped, stack));
  const { checks } = scored;
  const diagnosis = buildDiagnosis({ checks, scored, ctx });
  const attack = evaluateChains(checks);
  const csp = looksHtml && !ctx.root.bodyTruncated ? solveCsp(ctx.root.bodyPreview || '', ctx.info.origin) : null;
  const compliance = mapCompliance(checks);
  const playbook = buildPlaybook(checks, attack);
  return {
    id: null,
    target: ctx.info.origin,
    hostname: ctx.info.hostname,
    apex: ctx.apex,
    deepScan: Boolean(options.deepScan),
    createdAt: new Date().toISOString(),
    elapsedMs: Date.now() - startedAt,
    ...scored,
    rehearsal: browserResult.rehearsal || (rehearsal ? { status: 'unavailable', reason: browserResult.reason || 'NO_SAMPLE' } : null),
    diagnosis,
    stack,
    attack,
    csp,
    compliance,
    playbook,
    meta: {
      cert: ctx.cert,
      alpn: ctx.alpn ? { alpn: ctx.alpn.alpn, protocol: ctx.alpn.protocol } : null,
      remoteAddress: ctx.root ? ctx.root.remoteAddress : null,
      dns: {
        providers: (ctx.dns.doh || []).map((d) => ({
          provider: d.provider,
          label: d.label,
          ok: d.ok,
          answers: (d.answers || []).map((a) => a.data),
          ad: d.ad,
        })),
      },
      pageScope: scope,
      // 不把登录回跳中的路径、参数或片段保存到新报告。
      redirects: ctx.chain.map(h => ({ url: new URL(h.url).origin, status: h.status })),
      sample: { bytes: ctx.root.bodyBytes ?? null, truncated: Boolean(ctx.root.bodyTruncated), limit: SAMPLE_LIMIT },
    },
  };
}
