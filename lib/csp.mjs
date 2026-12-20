// lib/csp.mjs —— CSP 策略求解器：不是「你没有 CSP」，而是「这是能用的那一份」
//
// 大多数工具只会说「缺少 Content-Security-Policy」。但一份随手写的 CSP 会把站点打挂，
// 所以真正的交付物是：解析页面里实际用到的资源 → 反推出**最小可用策略** → 标注会破坏什么。

const SRC_ATTR = /<(script|link|img|iframe|source|video|audio|embed|object)\b[^>]*?\b(?:src|href)=["']([^"']+)["'][^>]*>/gi;
const INLINE_SCRIPT = /<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;
const INLINE_HANDLER = /\son[a-z]+\s*=\s*["']/gi;
const STYLE_ATTR = /\sstyle\s*=\s*["']/gi;

const DIRECTIVE_BY_TAG = {
  script: 'script-src',
  link: 'style-src',
  img: 'img-src',
  iframe: 'frame-src',
  source: 'media-src',
  video: 'media-src',
  audio: 'media-src',
  embed: 'object-src',
  object: 'object-src',
};

const originOf = (raw, base) => {
  try {
    const u = new URL(raw, base);
    if (u.protocol === 'data:') return 'data:';
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin;
  } catch {
    return null;
  }
};

export function solveCsp(html, baseUrl) {
  const body = String(html || '');
  const byDirective = new Map();
  let m;

  SRC_ATTR.lastIndex = 0;
  while ((m = SRC_ATTR.exec(body)) !== null) {
    const tag = m[1].toLowerCase();
    const raw = m[2].trim();
    if (!raw || raw.startsWith('#') || raw.startsWith('javascript:')) continue;
    const directive = DIRECTIVE_BY_TAG[tag];
    if (!directive) continue;
    const origin = originOf(raw, baseUrl);
    if (!origin) continue;
    if (!byDirective.has(directive)) byDirective.set(directive, new Set());
    byDirective.get(directive).add(origin);
  }

  let inlineScripts = 0;
  INLINE_SCRIPT.lastIndex = 0;
  while ((m = INLINE_SCRIPT.exec(body)) !== null) {
    if (m[1] && m[1].trim().length > 0) inlineScripts += 1;
  }
  const inlineHandlers = (body.match(INLINE_HANDLER) || []).length;
  const inlineStyles = (body.match(STYLE_ATTR) || []).length;

  const ownOrigin = (() => {
    try { return new URL(baseUrl).origin; } catch { return null; }
  })();

  const external = (set) => Array.from(set || []).filter((o) => o !== ownOrigin && o !== 'data:');
  const hasData = (set) => Boolean(set && set.has('data:'));

  const directives = [];
  const breaking = [];

  const scriptOrigins = external(byDirective.get('script-src'));
  const scriptValues = ["'self'"];
  if (inlineScripts > 0 || inlineHandlers > 0) scriptValues.push("'unsafe-inline'");
  scriptValues.push(...scriptOrigins);
  directives.push({
    name: 'script-src',
    values: scriptValues,
    reason: scriptOrigins.length
      ? '页面引用了 ' + scriptOrigins.length + ' 个外部脚本源'
      : '页面没有外部脚本，可以收到最紧',
  });
  if (inlineScripts > 0) breaking.push({ type: 'inline-script', count: inlineScripts, detail: inlineScripts + ' 段内联 <script> 会被拦截，需要改成 nonce 或抽成外部文件' });
  if (inlineHandlers > 0) breaking.push({ type: 'inline-handler', count: inlineHandlers, detail: inlineHandlers + ' 个内联事件处理器（onclick 等）会被拦截，这是最难改的一类' });

  const styleOrigins = external(byDirective.get('style-src'));
  const styleValues = ["'self'"];
  if (inlineStyles > 0) styleValues.push("'unsafe-inline'");
  styleValues.push(...styleOrigins);
  directives.push({ name: 'style-src', values: styleValues, reason: styleOrigins.length ? '引用了 ' + styleOrigins.length + ' 个外部样式源' : '无外部样式表' });
  if (inlineStyles > 0) breaking.push({ type: 'inline-style', count: inlineStyles, detail: inlineStyles + ' 个 style 属性会被拦截，需要改用 class' });

  const imgSet = byDirective.get('img-src');
  const imgValues = ["'self'", 'data:'].concat(external(imgSet));
  directives.push({ name: 'img-src', values: imgValues, reason: hasData(imgSet) ? '页面使用了 data: URI 图片' : '常规图片资源' });

  const frameOrigins = external(byDirective.get('frame-src'));
  if (frameOrigins.length) directives.push({ name: 'frame-src', values: ["'self'"].concat(frameOrigins), reason: '嵌入了 ' + frameOrigins.length + ' 个外部 iframe' });

  const mediaOrigins = external(byDirective.get('media-src'));
  if (mediaOrigins.length) directives.push({ name: 'media-src', values: ["'self'"].concat(mediaOrigins), reason: '音视频资源' });

  directives.push({ name: 'connect-src', values: ["'self'"], reason: 'XHR / fetch / WebSocket 目标，按实际 API 域名补充' });
  directives.push({ name: 'font-src', values: ["'self'"], reason: '字体文件，用了 Google Fonts 等需补充' });
  directives.push({ name: 'object-src', values: ["'none'"], reason: '禁用 Flash / Java 插件，现代站点不需要' });
  directives.push({ name: 'base-uri', values: ["'self'"], reason: '防止 <base> 标签劫持相对路径' });
  directives.push({ name: 'frame-ancestors', values: ["'self'"], reason: '等价于 X-Frame-Options，防点击劫持' });

  const policy = 'default-src \'self\'; ' + directives.map((d) => d.name + ' ' + d.values.join(' ')).join('; ') + ';';

  const strictness = (() => {
    if (inlineScripts === 0 && inlineHandlers === 0 && inlineStyles === 0) return { level: 'strict', label: '可直接强制', note: '页面没有内联脚本/样式，这份策略可以立刻上强制模式。' };
    if (inlineScripts + inlineHandlers > 10) return { level: 'loose', label: '需先重构', note: '内联脚本数量较多，建议先上 report-only 收集 2 周违规报告。' };
    return { level: 'moderate', label: '建议渐进', note: '存在少量内联脚本，可用 nonce 或 hash 逐步收敛。' };
  })();

  return {
    policy,
    directives,
    breaking,
    strictness,
    stats: {
      inlineScripts,
      inlineHandlers,
      inlineStyles,
      externalScriptOrigins: scriptOrigins.length,
      externalStyleOrigins: styleOrigins.length,
    },
    rollout: [
      { step: 1, title: '先上 Report-Only', detail: 'Content-Security-Policy-Report-Only 只收集违规不拦截，零风险。' },
      { step: 2, title: '观察 7 天', detail: '把 report-uri 接到一个收集端点，看真实流量里哪些资源会被拦。' },
      { step: 3, title: '切强制模式', detail: '把 Report-Only 换成强制头，保留 report-uri 继续观测。' },
    ],
  };
}
