// Synthetic fixtures for the read-only SECTION preview. No live probes or saved user data.
import { DIMENSIONS } from '../lib/checks.mjs';
import { scoreReport, gradeOf } from '../lib/audit.mjs';
import { buildDiagnosis } from '../lib/advise.mjs';
import { buildPlaybook } from '../lib/playbook.mjs';
import { createReportStore } from '../lib/store.mjs';

const target = 'https://demo.section.invalid';
const rows = {
  transport: [['tls_version', 'TLS 协议版本', 4, 100, 'TLS 1.3', '合成样本：已协商 TLS 1.3。'], ['tls_cert_days', '证书有效期', 3, 100, '90 天', '合成样本：证书仍在有效期内。']],
  browser: [['csp', 'CSP 策略', 4, 100, '已配置', '合成样本：已配置内容安全策略。'], ['x_frame_options', '点击劫持防护', 2, 100, 'SAMEORIGIN', '合成样本：设置了 X-Frame-Options。']],
  exposure: [['server_banner', 'Server 版本头', 2, 70, 'server: sample', '合成样本：响应头暴露了版本号。'], ['x_content_type_options', 'MIME 嗅探防护', 2, 100, 'nosniff', '合成样本：已设置 nosniff。']],
  dns: [['caa', 'CAA 记录', 3, 100, '限制签发机构', '合成样本：已限制可签发证书的机构。'], ['dns_consistency', '解析一致性', 2, 100, '一致', '合成样本：合成解析结果一致。']],
  mail: [['spf', 'SPF 记录', 3, 100, '10 次以内', '合成样本：SPF 策略完整。'], ['dmarc', 'DMARC 记录', 3, 100, 'p=reject', '合成样本：DMARC 启用拒绝策略。']],
  edge: [['cache_control', '缓存策略', 3, 100, 'no-store', '合成样本：敏感页面禁止缓存。'], ['http2', 'HTTP/2', 2, 100, 'h2', '合成样本：支持 HTTP/2。']],
  perf: [['compression', '响应压缩', 3, 70, '未启用', '合成样本：可压缩资源未发现压缩。'], ['render_blocking', '渲染阻塞资源', 3, 100, '未发现', '合成样本：未发现阻塞脚本。']],
  supply: [['third_party_scripts', '第三方脚本来源', 3, 100, '仅本站', '合成样本：未引用第三方脚本。'], ['sri', '子资源完整性', 3, 70, '未使用外部脚本', '合成样本：没有需要验证的外部脚本。']],
  privacy: [['trackers', '追踪器', 3, 100, '未发现', '合成样本：未发现已知追踪器。'], ['gpc', 'GPC 信号', 3, 100, '已尊重', '合成样本：遵守 Global Privacy Control。']],
  discover: [['security_txt', 'security.txt', 2, 100, '已提供', '合成样本：已提供安全联系信息。'], ['sitemap', '站点地图', 2, 70, '未发现', '合成样本：未发现 sitemap。']],
  cookie: [['cookie_secure', 'Cookie Secure', 2, 100, 'Secure', '合成样本：Cookie 仅经 HTTPS 发送。'], ['cookie_httponly', 'Cookie HttpOnly', 2, 100, 'HttpOnly', '合成样本：脚本无法读取会话 Cookie。']],
  exec: [['exec_dom', 'DOM 规模', 4, 100, '合成样本', '合成样本：未进行浏览器执行。'], ['runtime_errors', '运行时异常', 4, 100, '合成样本', '合成样本：未进行浏览器执行。']],
  takeover: [['subdomain_takeover', '子域接管线索', 3, 100, '合成样本', '合成样本：未查询托管记录。'], ['dangling_dns', '悬挂解析线索', 3, 100, '合成样本', '合成样本：未查询托管记录。']],
  ct: [['ct_presence', '证书透明度记录', 3, 100, '合成样本', '合成样本：未查询证书透明度日志。'], ['ct_dates', '证书签发时间', 2, 100, '合成样本', '合成样本：未查询证书透明度日志。']],
};

function statusOf(score) { return score === null ? 'na' : score >= 100 ? 'pass' : score >= 60 ? 'warn' : 'fail'; }
function checksFor(mode) {
  return DIMENSIONS.flatMap(dim => rows[dim.id].map(([id, title, weight, passScore, value, detail]) => ({
    id, dimension: dim.id, title, weight, value, detail,
    status: statusOf(mode === 'current' && id === 'csp' ? 0 : mode === 'current' && ['server_banner', 'compression', 'sri', 'sitemap'].includes(id) ? 70 : passScore),
    score: mode === 'current' && id === 'csp' ? 0 : mode === 'current' && ['server_banner', 'compression', 'sri', 'sitemap'].includes(id) ? 70 : passScore,
    value: mode === 'current' && id === 'csp' ? '未配置' : value,
    detail: mode === 'current' && id === 'csp' ? '合成样本：页面没有内容安全策略。' : detail,
    evidence: 'scored',
    why: '这是合成的预览样本，不是实际体检记录。',
    fix: id === 'csp' ? { lang: 'nginx', code: 'add_header Content-Security-Policy \"default-src \'self\'\" always;' } : null,
  })));
}
function report(id, mode, createdAt) {
  const scored = scoreReport(checksFor(mode));
  const build = { ...scored, id, hostname: 'demo.section.invalid', apex: 'section.invalid', target, deepScan: false,
    createdAt, elapsedMs: 0, ruleset: 'section-3.1', stack: { stack: ['Node.js', 'EdgeOne Makers'] },
    meta: { sample: { synthetic: true } }, rehearsal: null };
  build.diagnosis = buildDiagnosis({ checks: build.checks, scored: build, ctx: build });
  build.playbook = buildPlaybook(build.checks, { active: [], dormant: [], total: 0 });
  build.attack = { active: [], dormant: [], total: 0 };
  build.csp = null;
  build.compliance = [];
  return build;
}

export async function syntheticDemoSnapshot() {
  let snapshot = null;
  const store = createReportStore({ read: () => snapshot, commit: change => {
    const next = change(snapshot);
    snapshot = next.snapshot ?? snapshot;
    return next.result;
  } });
  await store.saveReport(report('demo-baseline', 'baseline', '2026-12-18T08:00:00.000Z'));
  await store.saveReport(report('demo-current', 'current', '2026-12-18T09:00:00.000Z'));
  return snapshot;
}
