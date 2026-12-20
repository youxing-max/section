// 浏览器和服务端共用的报告事实及问答分流，不读取页面。
export const HOME_ONLY = '仅支持站点首页。请只填写域名或首页地址，不要包含文档路径、参数、片段或账号信息。';
const releaseDecision = /(?:能不能|不能|能否|能|可不可以|可否|可以|是否|适合|建议|暂停|暂缓|允许|不宜)\s*(?:(?:现在|目前|先|立即|直接|对外|公开|正式|继续)\s*){0,4}(?:上线|发布)(?![前后])|(?:上线|发布)\s*(?:吗|验收|审批|建议|结论)/;
export const isReleaseQuestion = question => releaseDecision.test(String(question ?? ''));

export function homeInputError(input) {
  const raw = String(input || '').trim();
  if (!raw) return '';
  try {
    const url = new URL(/^https?:[/][/]/i.test(raw) ? raw : 'https://' + raw);
    if (url.username || url.password || url.pathname !== '/' || /[?#]/.test(raw)) return HOME_ONLY;
    return '';
  } catch { return '请输入有效的站点首页地址。'; }
}

export function pageScope(target, response) {
  if (!response) return 'home';
  const { status, url } = response;
  if ([401, 403, 407].includes(status)) return 'restricted';
  if (status >= 300 || status < 200) return 'http-error';
  try {
    const final = new URL(url);
    if (/^(?:login|passport|sso|accounts|auth)[.]/i.test(final.hostname) ||
      /(?:^|[/])(?:login|log-in|signin|sign-in|passport|sso|oauth2?)(?:[/]|$)/i.test(final.pathname)) return 'login';
    if (final.hostname !== new URL(target).hostname) return 'other-host';
  } catch { return 'unconfirmed'; }
  if (response.bodyBytes === 0 || status === 204) return 'empty';
  return 'home';
}

const reasons = {
  login: '首页疑似登录页，未验证登录后的内容。',
  restricted: '首页访问受限，未取得可验证的页面。',
  'other-host': '首页跳转到其他主机，无法确认目标页面。',
  'http-error': '首页未返回成功响应，无法确认目标页面。',
  empty: '首页没有可用正文。', unconfirmed: '无法确认首页响应的来源。',
};
export function scopeReason(scope) {
  return Object.hasOwn(reasons, scope) ? reasons[scope] : '';
}

export function scopeNotes(report) {
  const { meta, target } = report;
  const redirects = Array.isArray(meta?.redirects) ? meta.redirects : [];
  const reason = scopeReason(meta?.pageScope || pageScope(target, redirects.at(-1)));
  const notes = [];
  if (reason) notes.push(reason);
  if (meta?.sample?.truncated) notes.push('首页正文已截断，静态样本不完整。');
  if (notes.length) notes.push(meta?.pageScope ? '受影响的检查不计分。' : '历史报告按原口径展示，相关分数仅供参考。');
  return notes;
}

export function failureSplit(checks, total) {
  if (!total || !Array.isArray(checks)) return '';
  const failed = checks.filter(c => c?.status === 'fail' && Number.isFinite(c.score) && c.score >= 0);
  if (failed.length !== total) return '';
  const zero = failed.filter(c => c.score === 0).length;
  return `部分得分 ${total - zero} 项 · 零分 ${zero} 项`;
}
