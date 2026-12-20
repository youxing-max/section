// lib/advise.mjs —— 把检查结果翻译成人话：诊断、修复优先级、预估提升、追问应答
import { isReleaseQuestion } from '../public/report-facts.js';

const EFFORT = {
  tls_version: '改一行 nginx 配置',
  tls_cert_days: '配置自动续期',
  tls_chain: '重新拼证书链',
  https_redirect: '加一个 server 块',
  hsts: '加一行响应头',
  hsts_subdomains: '加一个参数',
  csp: '需要梳理资源来源，工作量最大',
  x_frame_options: '加一行响应头',
  x_content_type_options: '加一行响应头',
  referrer_policy: '加一行响应头',
  permissions_policy: '加一行响应头',
  cross_origin: '加三行响应头',
  server_banner: '关闭版本号',
  x_powered_by: '关闭技术栈头',
  framework_headers: '关闭调试头',
  cors_wildcard: '收敛白名单',
  error_leak: '关闭生产环境调试模式',
  xss_protection: '删掉这个头',
  deep_git: '在 nginx 里拒绝该路径',
  deep_env: '在 nginx 里拒绝该路径',
  deep_ds_store: '在 nginx 里拒绝该路径',
  deep_backup: '移出 Web 根目录',
  spf: '加一条 TXT 记录',
  dmarc: '加一条 TXT 记录',
  caa: '加一条 CAA 记录',
  dnssec: '在注册商开启',
  mx: '加 MX 记录',
  dns_consistency: '等 TTL 过期或检查分线路配置',
  http2: '改一行 listen',
  cdn: '接入边缘加速',
  cache_control: '加一行响应头',
  compression: '开启 brotli',
  ttfb: '需要排查源站',
  redirect_hops: '合并重定向规则',
  robots_txt: '新建一个文本文件',
  robots_sensitive: '从 robots.txt 里删掉这些路径',
  security_txt: '新建一个文本文件',
  sitemap: '生成站点地图',
  cookie_secure: '加一个属性',
  cookie_httponly: '加一个属性',
  cookie_samesite: '加一个属性',
  cookie_none_secure: '加一个属性',
  cookie_present: '无需处理',
};

const byIdOf = (checks) => Object.fromEntries(checks.map((c) => [c.id, c]));

const joinCn = (arr) => {
  const list = arr.filter(Boolean);
  if (list.length === 0) return '';
  if (list.length === 1) return list[0];
  if (list.length === 2) return list[0] + ' 和 ' + list[1];
  return list.slice(0, -1).join('、') + ' 和 ' + list[list.length - 1];
};

export function buildDiagnosis({ checks, scored, ctx }) {
  const fails = checks.filter((c) => c.status === 'fail');
  const warns = checks.filter((c) => c.status === 'warn');
  const passes = checks.filter((c) => c.status === 'pass');
  const applicable = checks.filter((c) => c.status !== 'na');

  const impact = (c) => (100 - c.score) * c.weight;
  const ranked = [...fails, ...warns].sort((a, b) => impact(b) - impact(a));
  const worst = ranked[0] || null;

  const headline = !worst
    ? (scored.coverage?.unknown || scored.coverage?.partial ? '已评分项未见异常，仍有项目待核实' : '已评分项未见需要立即处理的缺口')
    : worst.status === 'fail'
      ? '先修 ' + worst.title
      : '建议复核 ' + worst.title;

  const top = ranked.slice(0, 3).map((c) => ({
    id: c.id,
    title: c.title,
    dimension: c.dimension,
    status: c.status,
    currentValue: c.value,
    detail: c.detail,
    why: c.why,
    fix: c.fix,
    effort: EFFORT[c.id] || '需要手工处理',
    impact: c.weight,
    points: Math.round(((100 - c.score) * c.weight) / 10) / 10,
  }));

  const paragraphs = [];

  let p1 = applicable.length + ' 项有结论：' + passes.length + ' 项通过，' + fails.length + ' 项不合格，' + warns.length + ' 项警告。';
  p1 += fails.length === 0
    ? '已评分项中没有失败项。'
    : '影响最大的是 ' + joinCn(fails.slice(0, 3).map((c) => c.title)) + '。';
  paragraphs.push(p1);

  if (worst) paragraphs.push(worst.detail + ' ' + worst.why);

  if (ctx && ctx.stack && ctx.stack.stack && ctx.stack.stack.length > 0) {
    paragraphs.push('技术栈：' + ctx.stack.stack.join(' / ') + '。下面的配置片段按这个栈生成。');
  }

  if (top.length > 0) {
    const steps = top.map((t, i) => (i + 1) + '. 修「' + t.title + '」（' + t.effort + '）').join('；');
    paragraphs.push('优先处理 ' + top.length + ' 项：' + steps + '。若均达到满分，预计 ' + scored.score + ' → ' + scored.projectedScore + ' 分。');
  }

  if (passes.length > 0) {
    paragraphs.push('已经配好的：' + joinCn(passes.slice(0, 4).map((c) => c.title)) + '。');
  }

  const dimensionTable = scored.dimensions.map((d) => ({
    id: d.id,
    name: d.name,
    score: d.score,
    weight: d.weight,
    counts: d.counts,
  }));

  return {
    headline,
    paragraphs,
    topPriorities: top,
    dimensionTable,
    projectedScore: scored.projectedScore,
    projectedDelta: scored.projectedScore - scored.score,
    summary: { applicable: applicable.length, fails: fails.length, warns: warns.length, passes: passes.length },
  };
}

/* ===== 追问应答：把报告变成可对话的对象 ===== */
const has = (s, ...words) => words.some((w) => s.includes(w));

function releaseAdvice(acceptance) {
  if (!['hold', 'review', 'baseline', 'pass'].includes(acceptance?.status) || !acceptance.label) {
    return { answer: '这份报告没有正式验收结论，不能据此判断是否可以上线。', refs: [] };
  }
  const reasons = Array.isArray(acceptance.reasons) ? acceptance.reasons.join(' ') : '';
  return {
    answer: ['正式验收：' + acceptance.label + '。', reasons, '仅依据本报告及其默认基线，不替代正式上线审批。'].filter(Boolean).join(' '),
    refs: [],
  };
}

export function answerReleaseQuestion(report, question) {
  return isReleaseQuestion(question) ? releaseAdvice(report.acceptance) : null;
}

export function answerQuestion(report, question) {
  const q = String(question || '').trim().toLowerCase();
  const release = answerReleaseQuestion(report, q);
  if (release) return release;
  const checks = report.checks || [];
  const byId = byIdOf(checks);
  const ranked = [...checks]
    .filter((c) => c.status !== 'na' && c.status !== 'pass')
    .sort((a, b) => (100 - b.score) * b.weight - (100 - a.score) * a.weight);

  if (!q) {
    return { answer: '你可以问我：为什么是这个分数、先修什么、某条怎么改、修完能到多少分。', refs: [] };
  }

  if (has(q, '分数', '为什么', '怎么算', '评分', '多少分')) {
    const dims = (report.dimensions || [])
      .filter((d) => d.score !== null)
      .map((d) => d.name + ' ' + d.score + ' 分（权重 ' + d.weight + '%）');
    return {
      answer:
        '总分 ' + report.score + ' 是十四个维度按权重加权后的结果：' + dims.join('，') + '。' +
        '每项检查先算 0–100 的单项分，再按「维度内权重」平均成维度分，最后按「维度权重」合成总分。' +
        '不适用（N/A）的项目不参与计算，所以不会因为「你本来就没有 Cookie」而被扣分。',
      refs: [],
    };
  }

  if (has(q, '先修', '优先', '最严重', '先做', '从哪')) {
    const top = (report.diagnosis && report.diagnosis.topPriorities) || [];
    if (top.length === 0) return { answer: '目前没有需要优先处理的项，保持现状即可。', refs: [] };
    const lines = top.map(
      (t, i) => i + 1 + '. ' + t.title + ' —— ' + t.detail + '（' + t.effort + '，修好约 +' + t.points + ' 分）',
    );
    return { answer: '按「影响面 × 权重」排序，建议这个顺序：\n' + lines.join('\n'), refs: top.map((t) => t.id) };
  }

  if (has(q, '能到', '提升', '修完', '多少分', '涨')) {
    return {
      answer:
        '修完排名前三项后，预计从 ' + report.score + ' 分提升到 ' + report.projectedScore + ' 分（+' +
        (report.projectedScore - report.score) + '）。' +
        '如果十四个维度全部拉满，理论最高是 100 分；但实际业务里通常停在 92–96 分，因为 CSP 很难完全去掉 unsafe-inline。',
      refs: [],
    };
  }

  if (has(q, '代码', '配置', '怎么改', '怎么写', '给个', '模板')) {
    const target = ranked.find((c) => c.fix) || checks.find((c) => c.fix);
    if (!target) return { answer: '当前没有需要给出配置片段的项。', refs: [] };
    return {
      answer: '以「' + target.title + '」为例，nginx 下这样写：\n\n' + target.fix.code,
      refs: [target.id],
    };
  }

  if (has(q, '证书', 'https', 'tls', 'ssl')) {
    const c = byId.tls_cert_days;
    const v = byId.tls_version;
    const certText = c && c.value ? '剩余 ' + c.value : '信息不可读';
    const advice = c && typeof c.score === 'number' && c.score < 100
      ? ' 证书过期是最容易被忽略的全站故障：服务器还活着，但所有 HTTPS 请求都会失败。建议现在就配好自动续期。'
      : ' 证书状态健康，保持自动续期即可。';
    return {
      answer: '当前 TLS 版本是 ' + (v && v.value ? v.value : '未知') + '，证书' + certText + '。' + advice,
      refs: ['tls_version', 'tls_cert_days', 'tls_chain'].filter((id) => byId[id]),
    };
  }

  if (has(q, 'dns', '解析', '域名', 'spf', 'dmarc', '邮件')) {
    const spf = byId.spf;
    const dmarc = byId.dmarc;
    return {
      answer: 'SPF：' + (spf ? (spf.value || '缺失') + '（' + spf.detail + '）' : '未知') + '\n' +
        'DMARC：' + (dmarc ? (dmarc.value || '缺失') + '（' + dmarc.detail + '）' : '未知'),
      refs: ['spf', 'dmarc', 'caa', 'dnssec'].filter((id) => byId[id]),
    };
  }

  if (has(q, 'csp', 'xss', '注入')) {
    const c = byId.csp;
    return { answer: c ? c.detail + ' ' + c.why : '未采集到 CSP 结果。', refs: ['csp'].filter((id) => byId[id]) };
  }

  if (has(q, '快', '性能', '速度', 'ttfb', '边缘', 'cdn')) {
    const ttfb = byId.ttfb;
    const cdn = byId.cdn;
    return {
      answer: '首字节 ' + (ttfb && ttfb.value ? ttfb.value : '未知') + '；' + (cdn ? cdn.detail : '未检测到边缘节点。') + ' 边缘加速的价值不只是快，更是源站 IP 不直接暴露、流量有缓冲。',
      refs: ['ttfb', 'cdn', 'http2', 'compression'].filter((id) => byId[id]),
    };
  }

  if (has(q, '安全吗', '风险')) return releaseAdvice(report.acceptance);

  const matched = checks.filter((c) => {
    const hay = (c.title + ' ' + c.detail + ' ' + c.why + ' ' + String(c.value || '')).toLowerCase();
    return q.split(/\s+/).some((token) => token.length >= 2 && hay.includes(token));
  });

  if (matched.length > 0) {
    return {
      answer: matched.slice(0, 3).map((c) => '「' + c.title + '」：' + c.detail).join('\n'),
      refs: matched.slice(0, 3).map((c) => c.id),
    };
  }

  return {
    answer: '这个问题我没法从体检数据里回答。可以试试问：为什么是这个分数 / 先修什么 / 修完能到多少分 / 给我一段 nginx 配置 / 现在能不能上线。',
    refs: [],
  };
}
