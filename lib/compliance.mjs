// lib/compliance.mjs —— 合规差距映射：把技术项翻译成审计语言
//
// 对 B 端客户而言，「CSP 缺失」不构成预算理由；「等保 2.0 三级 8.1.4.2 不满足」才构成。

const STATUS_RANK = { fail: 0, warn: 1, pass: 2, na: 3 };

export const FRAMEWORKS = [
  {
    id: 'djbh',
    name: '等保 2.0 三级',
    blurb: 'GB/T 22239-2019 安全通用要求',
    controls: [
      { id: '8.1.4.1', name: '通信传输', checks: ['tls_version', 'tls_cipher', 'tls_cert_days', 'tls_chain'] },
      { id: '8.1.4.2', name: '通信完整性', checks: ['hsts', 'https_redirect', 'mixed_content'] },
      { id: '8.1.4.3', name: '通信保密性', checks: ['hsts_preload', 'hsts_subdomains'] },
      { id: '8.1.4.4', name: '访问控制', checks: ['cors_wildcard', 'http_methods', 'deep_git', 'deep_env'] },
      { id: '8.1.4.5', name: '入侵防范', checks: ['server_banner', 'x_powered_by', 'framework_headers'] },
      { id: '8.1.4.6', name: '恶意代码防范', checks: ['csp', 'sri', 'x_content_type_options'] },
      { id: '8.1.4.7', name: '安全审计', checks: ['security_txt', 'error_leak'] },
    ],
  },
  {
    id: 'owasp',
    name: 'OWASP ASVS 4.0',
    blurb: 'Application Security Verification Standard',
    controls: [
      { id: 'V2.1', name: 'V2 认证 · 密码安全', checks: ['cookie_secure', 'cookie_httponly', 'cookie_samesite'] },
      { id: 'V3.4', name: 'V3 会话管理 · Cookie 属性', checks: ['cookie_secure', 'cookie_httponly', 'cookie_none_secure'] },
      { id: 'V8.3', name: 'V8 数据保护 · 传输层', checks: ['tls_version', 'tls_cipher', 'hsts', 'https_redirect'] },
      { id: 'V9.1', name: 'V9 通信 · 客户端安全', checks: ['csp', 'x_frame_options', 'referrer_policy', 'permissions_policy'] },
      { id: 'V14.4', name: 'V14 配置 · HTTP 安全头', checks: ['x_content_type_options', 'cross_origin', 'server_banner', 'x_powered_by'] },
      { id: 'V14.5', name: 'V14 配置 · HTTP 方法', checks: ['http_methods', 'cors_wildcard'] },
    ],
  },
  {
    id: 'iso',
    name: 'ISO 27001:2022',
    blurb: 'Annex A 技术控制项',
    controls: [
      { id: 'A.8.20', name: '网络安全', checks: ['tls_version', 'hsts', 'https_redirect', 'http3'] },
      { id: 'A.8.24', name: '密码学使用', checks: ['tls_cipher', 'tls_cert_days', 'tls_chain', 'caa'] },
      { id: 'A.8.9', name: '配置管理', checks: ['csp', 'x_frame_options', 'x_content_type_options', 'referrer_policy'] },
      { id: 'A.8.12', name: '数据防泄漏', checks: ['cors_wildcard', 'error_leak', 'deep_env', 'deep_git'] },
      { id: 'A.8.23', name: 'Web 过滤', checks: ['csp', 'mixed_content', 'sri'] },
      { id: 'A.5.14', name: '信息传输', checks: ['spf', 'dmarc', 'dnssec', 'mx'] },
    ],
  },
];

export function mapCompliance(checks) {
  const byId = Object.fromEntries(checks.map((c) => [c.id, c]));

  return FRAMEWORKS.map((fw) => {
    const controls = fw.controls.map((ctrl) => {
      const items = ctrl.checks.map((id) => byId[id]).filter(Boolean);
      const scored = items.filter((i) => i.status !== 'na');
      const passed = scored.filter((i) => i.status === 'pass').length;
      const worst = scored
        .slice()
        .sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status])[0];
      const score = scored.length === 0 ? null : Math.round((passed / scored.length) * 100);
      return {
        ...ctrl,
        total: scored.length,
        passed,
        score,
        status: score === null ? 'na' : score === 100 ? 'pass' : score >= 60 ? 'warn' : 'fail',
        worst: worst ? { id: worst.id, title: worst.title } : null,
        gaps: scored.filter((i) => i.status !== 'pass').map((i) => ({ id: i.id, title: i.title, status: i.status })),
      };
    });

    const scoredControls = controls.filter((c) => c.total > 0);
    const totalItems = scoredControls.reduce((s, c) => s + c.total, 0);
    const passedItems = scoredControls.reduce((s, c) => s + c.passed, 0);
    const overall = totalItems === 0 ? null : Math.round((passedItems / totalItems) * 100);

    return {
      id: fw.id,
      name: fw.name,
      blurb: fw.blurb,
      controls,
      overall,
      totalItems,
      passedItems,
      failedControls: scoredControls.filter((c) => c.status === 'fail').length,
      level: overall === null ? 'na' : overall >= 95 ? '基本符合' : overall >= 80 ? '有条件符合' : overall >= 60 ? '存在明显差距' : '不符合',
    };
  });
}
