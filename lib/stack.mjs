// lib/stack.mjs —— 技术栈识别 + 多平台修复片段生成
// 核心思路：报告不该只给 nginx 片段。你用什么栈，就给你什么栈的配置。

const SIGNALS = [
  { id: 'vercel', label: 'Vercel', test: (h, b) => Boolean(h['x-vercel-id'] || h['x-vercel-cache']) },
  { id: 'netlify', label: 'Netlify', test: (h) => Boolean(h['x-nf-request-id'] || h['x-netlify-id']) },
  { id: 'cloudflare', label: 'Cloudflare', test: (h) => Boolean(h['cf-ray'] || h['cf-cache-status']) },
  { id: 'edgeone', label: 'EdgeOne', test: (h) => Boolean(h['eo-log-uuid'] || h['x-edgeone-request-id'] || h['eo-cache-status']) },
  { id: 'cloudfront', label: 'CloudFront', test: (h) => Boolean(h['x-amz-cf-id'] || h['x-amz-cf-pop']) },
  { id: 'fastly', label: 'Fastly', test: (h) => Boolean(h['x-fastly-request-id'] || h['x-served-by']) },
  { id: 'github', label: 'GitHub', test: (h) => Boolean(h['x-github-request-id'] || h['x-github-edge-region']) },
];

const SERVERS = [
  { id: 'openresty', label: 'OpenResty', test: (s) => /openresty/i.test(s) },
  { id: 'tengine', label: 'Tengine', test: (s) => /tengine/i.test(s) },
  { id: 'nginx', label: 'Nginx', test: (s) => /nginx/i.test(s) },
  { id: 'apache', label: 'Apache', test: (s) => /apache/i.test(s) },
  { id: 'caddy', label: 'Caddy', test: (s) => /caddy/i.test(s) },
  { id: 'envoy', label: 'Envoy', test: (s) => /envoy/i.test(s) },
  { id: 'iis', label: 'IIS', test: (s) => /microsoft-iis|iis/i.test(s) },
  { id: 'gunicorn', label: 'Gunicorn', test: (s) => /gunicorn/i.test(s) },
  { id: 'cloudflare', label: 'Cloudflare', test: (s) => /cloudflare/i.test(s) },
  { id: 'github', label: 'GitHub.com', test: (s) => /github\.com/i.test(s) },
  { id: 's3', label: 'Amazon S3', test: (s) => /amazons3|awselb|amazon\.com/i.test(s) },
  { id: 'vercel', label: 'Vercel', test: (s) => /vercel/i.test(s) },
  { id: 'netlify', label: 'Netlify', test: (s) => /netlify/i.test(s) },
];

const FRAMEWORKS = [
  { id: 'next', label: 'Next.js', test: (h, b) => /__NEXT_DATA__|\/_next\//.test(b) || /next\.js/i.test(h['x-powered-by'] || '') },
  { id: 'nuxt', label: 'Nuxt', test: (h, b) => /__NUXT__|\/_nuxt\//.test(b) },
  { id: 'express', label: 'Express', test: (h) => /^express$/i.test((h['x-powered-by'] || '').trim()) },
  { id: 'php', label: 'PHP', test: (h) => /php/i.test(h['x-powered-by'] || '') },
  { id: 'aspnet', label: 'ASP.NET', test: (h) => Boolean(h['x-aspnet-version'] || /asp\.net/i.test(h['x-powered-by'] || '')) },
  { id: 'wordpress', label: 'WordPress', test: (h, b) => /wp-content|wp-includes/.test(b) },
  { id: 'drupal', label: 'Drupal', test: (h) => Boolean(h['x-generator'] || h['x-drupal-cache']) },
  { id: 'vite', label: 'Vite', test: (h, b) => /\/assets\/index-[A-Za-z0-9_-]+\.js/.test(b) },
  { id: 'gatsby', label: 'Gatsby', test: (h, b) => /___gatsby/.test(b) },
  { id: 'hugo', label: 'Hugo', test: (h) => /hugo/i.test(h['x-generator'] || '') },
];

const LANGUAGES = [
  { id: 'java', label: 'Java', cookie: /JSESSIONID/i },
  { id: 'php', label: 'PHP', cookie: /PHPSESSID/i },
  { id: 'laravel', label: 'Laravel', cookie: /laravel_session/i },
  { id: 'django', label: 'Django', cookie: /csrftoken/i },
  { id: 'rails', label: 'Ruby on Rails', cookie: /_rails|_session_id/i },
  { id: 'aspnet', label: 'ASP.NET', cookie: /ASP\.NET_SessionId/i },
  { id: 'nextauth', label: 'NextAuth', cookie: /next-auth/i },
];

const lowerKeys = (headers) => {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  return out;
};

export function detectStack(ctx) {
  const h = lowerKeys(ctx.root && ctx.root.headers);
  const body = (ctx.root && ctx.root.bodyPreview) || '';
  const cookieHeader = Array.isArray(h['set-cookie']) ? h['set-cookie'].join(';') : String(h['set-cookie'] || '');
  const evidence = [];

  const server = SERVERS.find((s) => s.test(h.server || ''));
  if (server) evidence.push('Server: ' + (h.server || '').slice(0, 40));

  const hosting = SIGNALS.find((s) => s.test(h, body));
  if (hosting) evidence.push('平台特征头命中 ' + hosting.label);

  const framework = FRAMEWORKS.find((f) => f.test(h, body));
  if (framework) evidence.push('页面特征命中 ' + framework.label);

  const language = LANGUAGES.find((l) => l.cookie.test(cookieHeader));
  if (language) evidence.push('Cookie 特征命中 ' + language.label);

  const platform = ['vercel', 'netlify', 'cloudflare', 'edgeone', 'cloudfront', 'fastly', 'github'].includes(hosting && hosting.id)
    ? hosting.id
    : server
      ? server.id
      : 'generic';

  const labels = [hosting && hosting.label, server && server.label, framework && framework.label].filter(Boolean);
  return {
    platform,
    platformLabel: labels[0] || '未知',
    stack: Array.from(new Set(labels)),
    server: server ? server.label : (h.server ? String(h.server).slice(0, 40) : null),
    hosting: hosting ? hosting.label : null,
    framework: framework ? framework.label : null,
    language: language ? language.label : null,
    evidence,
    confidence: Math.min(100, evidence.length * 32),
  };
}

const VARIANTS = (name, value) => ({
  nginx: 'add_header ' + name + ' "' + value + '" always;',
  apache: 'Header always set ' + name + ' "' + value + '"',
  caddy: 'header ' + name + ' "' + value + '"',
  vercel: JSON.stringify({ headers: [{ source: '/(.*)', headers: [{ key: name, value }] }] }, null, 2),
  next: "// next.config.js\nmodule.exports = {\n  async headers() {\n    return [{\n      source: '/(.*)',\n      headers: [{ key: '" + name + "', value: '" + value + "' }],\n    }];\n  },\n};",
  express: "app.use(helmet());\n// 或手动\napp.use((req, res, next) => {\n  res.setHeader('" + name + "', '" + value + "');\n  next();\n});",
  cloudflare: '// Cloudflare 规则 → Transform Response Header\n// Set: ' + name + ' = ' + value,
  traefik: '# middleware.headers.customResponseHeaders\n' + name + ': "' + value + '"',
});

const HEADER_NAMES = {
  hsts: ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload'],
  hsts_preload: ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload'],
  hsts_subdomains: ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains'],
  csp: ['Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"],
  x_frame_options: ['X-Frame-Options', 'SAMEORIGIN'],
  x_content_type_options: ['X-Content-Type-Options', 'nosniff'],
  referrer_policy: ['Referrer-Policy', 'strict-origin-when-cross-origin'],
  permissions_policy: ['Permissions-Policy', 'geolocation=(), microphone=(), camera=()'],
  cross_origin: ['Cross-Origin-Opener-Policy', 'same-origin'],
  server_banner: ['Server', 'EdgeOne'],
  x_powered_by: ['X-Powered-By', ''],
  xss_protection: ['X-XSS-Protection', '0'],
  http3: ['Alt-Svc', 'h3=":443"; ma=86400'],
};

const PRIMARY = {
  vercel: 'vercel',
  netlify: 'generic',
  cloudflare: 'cloudflare',
  edgeone: 'cloudflare',
  cloudfront: 'generic',
  fastly: 'generic',
  github: 'generic',
  nginx: 'nginx',
  openresty: 'nginx',
  tengine: 'nginx',
  apache: 'apache',
  caddy: 'caddy',
  envoy: 'traefik',
  iis: 'generic',
  gunicorn: 'generic',
  generic: 'nginx',
};

export function buildFixes(checks, stack) {
  const primary = PRIMARY[stack.platform] || 'nginx';
  return checks.map((c) => {
    if (!c.fix || !c.fix.lang || c.fix.lang !== 'nginx') return c;
    const mapped = HEADER_NAMES[c.id];
    if (!mapped) return c;
    const variants = VARIANTS(mapped[0], mapped[1]);
    return {
      ...c,
      fix: {
        ...c.fix,
        recommended: primary,
        variants,
        code: variants[primary] || c.fix.code,
        lang: primary === 'vercel' ? 'vercel.json' : primary === 'next' ? 'next.config.js' : primary,
      },
    };
  });
}
