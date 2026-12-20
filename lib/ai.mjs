// lib/ai.mjs —— AI 分析层：把体检数据变成可执行的判断
//
// 三条约束（写在 system prompt 里，也写在代码里）：
// 1. 只根据给定数据回答，不编造检查项、分数或配置。
// 2. 数据不足时明确说「体检数据里没有这一项」，不猜测。
// 3. 输出必须可执行：给命令、给配置、给优先级，不给形容词。
import { chat, chatStream, isLlmEnabled, llmConfig } from './llm.mjs';
import { answerQuestion, answerReleaseQuestion } from './advise.mjs';

const SYSTEM = [
  '你在分析一份网站配置检查报告。',
  '',
  '规则：',
  '1. 只用 <report> 里的数据。不编造检查项、分数、响应头、配置。',
  '2. 数据不够就直说缺哪一项，然后说明要补测什么。',
  '3. 不说客套话，不重复问题，不加免责声明。',
  '4. 中文，短句。给配置给完整片段，给顺序给理由。',
  '5. 不用「建议」「可能」「或许」。确定就说确定，不确定就说不知道。',
].join('\n');

const trim = (s, n) => (s == null ? '' : String(s).length > n ? String(s).slice(0, n) + '…' : String(s));

/** 把报告压缩成模型能高效读取的结构化上下文（只保留判断所需字段） */
export function buildContext(report) {
  const dims = (report.dimensions || [])
    .filter((d) => d.score !== null)
    .map((d) => d.name + '=' + d.score + '(权重' + d.weight + '%)');

  const findings = (report.checks || [])
    .filter((c) => c.status === 'fail' || c.status === 'warn')
    .sort((a, b) => (100 - b.score) * b.weight - (100 - a.score) * a.weight)
    .slice(0, 22)
    .map((c) => ({
      id: c.id,
      dimension: c.dimension,
      title: c.title,
      status: c.status,
      score: c.score,
      value: trim(c.value, 70),
      detail: trim(c.detail, 180),
      why: trim(c.why, 160),
    }));

  const passing = (report.checks || []).filter((c) => c.status === 'pass').map((c) => c.title).slice(0, 12);

  return {
    hostname: report.hostname,
    score: report.score,
    grade: report.grade + ' ' + report.gradeLabel,
    gradeNote: report.gradeNote,
    stack: (report.stack && report.stack.stack) || [],
    dimensions: dims,
    stats: report.stats,
    projectedScore: report.projectedScore,
    topPriorities: ((report.diagnosis && report.diagnosis.topPriorities) || []).map((p) => ({
      title: p.title,
      effort: p.effort,
      points: p.points,
      detail: trim(p.detail, 160),
    })),
    failing: findings,
    passing,
    attackChains: ((report.attack && report.attack.active) || []).map((c) => ({
      name: c.name,
      severity: c.severity,
      impact: c.impact,
      steps: c.steps.map((s) => s.who + ': ' + s.what),
    })),
    compliance: (report.compliance || []).map((f) => ({ name: f.name, overall: f.overall, level: f.level })),
    cspPolicy: report.csp ? report.csp.policy : null,
    cert: report.meta && report.meta.cert ? { issuer: report.meta.cert.issuer, daysRemaining: report.meta.cert.daysRemaining } : null,
  };
}

const userMessage = (report, instruction) => [
  { role: 'system', content: SYSTEM },
  { role: 'user', content: '<report>\n' + JSON.stringify(buildContext(report)) + '\n</report>\n\n' + instruction },
];

/* ---------- 1. 执行摘要 ---------- */
export async function generateSummary(report, cfg = llmConfig()) {
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED' };
  const res = await chat(
    userMessage(report,
      '写一份状态摘要，按这个格式：\n' +
      '第一段，80 字以内：现在什么状态，最该担心什么。\n' +
      '然后三行，每行 `- 【维度】问题 → 影响 → 修复成本`。\n' +
      '最后一行：今天只做一件事的话，做哪件。必须是 topPriorities[0] 的那一项，不要自己另选。'),
    { maxTokens: 4000, temperature: 0.25 },
    cfg,
  );
  if (!res.ok) return res;
  return { ok: true, content: res.content, model: res.model, usage: res.usage, elapsedMs: res.elapsedMs };
}

/* ---------- 2. 追问（流式） ---------- */
export async function askStream(report, question, onDelta, cfg = llmConfig()) {
  const rules = cfg === null ? answerQuestion(report, question) : answerReleaseQuestion(report, question);
  if (rules) {
    onDelta?.(rules.answer);
    return { ok: true, content: rules.answer, model: null };
  }
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED', content: '' };
  return chatStream(
    userMessage(report, '回答这个问题：' + String(question || '').slice(0, 500)),
    onDelta,
    { maxTokens: 5000, temperature: 0.3 },
    cfg,
  );
}

/* ---------- 3. 针对技术栈生成修复代码 ---------- */
export async function generateFix(report, checkId, cfg = llmConfig()) {
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED' };
  const check = (report.checks || []).find((c) => c.id === checkId);
  if (!check) return { ok: false, error: 'CHECK_NOT_FOUND' };
  const stack = (report.stack && report.stack.stack) || [];
  const res = await chat(
    userMessage(report,
      '针对检查项 `' + checkId + '`（' + check.title + '，当前值：' + trim(check.value, 60) + '）生成可直接使用的修复代码。\n' +
      '识别到的技术栈：' + (stack.join(' / ') || '未知') + '。\n' +
      '严格按下面格式，不要多余解释：\n' +
      '```<语言>\n<代码>\n```\n' +
      '然后一行：`生效方式：<一句话>`\n' +
      '然后一行：`验证命令：<一条可复制的命令>`'),
    { maxTokens: 4500, temperature: 0.15 },
    cfg,
  );
  if (!res.ok) return res;
  return { ok: true, content: res.content, checkId, model: res.model, usage: res.usage, elapsedMs: res.elapsedMs };
}

/* ---------- 4. AI 推演该站点的攻击路径 ---------- */
export async function simulateAttack(report, cfg = llmConfig()) {
  if (!isLlmEnabled(cfg)) return { ok: false, error: 'LLM_NOT_CONFIGURED' };
  const res = await chat(
    userMessage(report,
      '基于这份体检数据，推演一条**针对这个站点最可能**的攻击路径。要求：\n' +
      '1. 只使用报告里真实存在的失败项作为前提，不要引入报告外的假设。\n' +
      '2. 4–6 步，每步格式 `步骤N | 攻击者做什么 | 为什么这一步能成立（引用具体检查项）`。\n' +
      '3. 最后一行：`断点：<修哪一项即可断链>`\n' +
      '4. 如果失败项不足以构成完整链条，直接说「不足以构成完整攻击链」，并列出缺哪一环。'),
    { maxTokens: 4500, temperature: 0.35 },
    cfg,
  );
  if (!res.ok) return res;
  return { ok: true, content: res.content, model: res.model, usage: res.usage, elapsedMs: res.elapsedMs };
}

/* ---------- 5. 非流式问答 ---------- */
export async function ask(report, question) {
  const release = answerReleaseQuestion(report, question);
  if (release) return { ok: true, content: release.answer, model: null };
  if (!isLlmEnabled()) return { ok: false, error: 'LLM_NOT_CONFIGURED' };
  const res = await chat(
    userMessage(report, '回答：' + String(question || '').slice(0, 500)),
    { maxTokens: 4500, temperature: 0.3 },
  );
  if (!res.ok) return res;
  return { ok: true, content: res.content, model: res.model, usage: res.usage, elapsedMs: res.elapsedMs };
}
