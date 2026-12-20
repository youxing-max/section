// 采集不可用时保留七个稳定的检查 ID；不把缺字段解读成零。
const specs = [
  ['exec_third_party', '第三方源发现', 3], ['exec_fingerprint', '设备相关 API 调用', 2],
  ['exec_csp_runtime', 'CSP 运行时违规', 3], ['exec_storage', '本地存储与 ServiceWorker', 2],
  ['exec_dom_real', '真实 DOM 规模', 1], ['exec_cookies', 'Set-Cookie 响应观察', 2],
  ['exec_supply', '供应链脚本请求', 2],
];
const count = n => Number.isSafeInteger(n) && n >= 0;
const reasons = { NO_CHROME: '当前环境没有可用的 Chrome。', LOAD_TIMEOUT: '页面加载超时。',
  BROWSER_TIMEOUT: '浏览器观察超时。', NAVIGATION_FAILED: '页面导航失败。', NOT_HTML: '此项仅适用于 HTML 页面。',
  NO_MIME: '无法确认文档类型。', NO_SAMPLE: '未能取得完整页面样本。' };

export function checkExecution(ctx, result) {
  function row(i, score, value, detail, evidence = score === null ? 'unknown' : 'scored') {
    const [id, title, weight] = specs[i];
    return { id, dimension: 'exec', title, weight, score, value, detail, evidence, fix: null,
      status: score === null ? 'na' : score === 100 ? 'pass' : score >= 60 ? 'warn' : 'fail',
      why: '仅描述本次隔离浏览器首页观察窗口，未登录、未点击或提交表单。' };
  }
  if (!result?.ok) {
    const na = result?.reason === 'NOT_HTML';
    return specs.map((_, i) => row(i, null, na ? '不适用' : '未验证',
      reasons[result?.reason] || '浏览器采集未完成。', na ? 'na' : 'unknown'));
  }
  const unknown = i => row(i, null, '未验证', '本次没有取得有效的观测数据。');
  const ps = result.pageState || {};
  const req = Array.isArray(result.requests) ? result.requests : [];
  const network = req.some(r => r.type === 'Document') && !result.truncated;
  const apex = ctx.apex || ctx.info.hostname;
  const hosts = [...new Set(req.map(r => {
    try { return new URL(r.url).hostname; } catch { return null; }
  }).filter(h => h && h !== apex && !h.endsWith('.' + apex)))];
  const scripts = req.filter(r => r.type === 'Script');
  const dynamic = scripts.filter(r => r.initiator === 'script').length;
  const fp = ['canvas','webgl','audio','hardware','fonts'].map(k => ps.fp?.[k]);
  const calls = fp.every(count) ? fp.reduce((a,b) => a+b, 0) : null;
  const policy = result.enforcingCsp ?? Boolean(ctx.root?.headers?.['content-security-policy']);
  const { nodes, sw, cookies, storage: { ls, ss } = {} } = ps;
  const headers = result.setCookieCount;
  return [
    !network ? unknown(0) : row(0, !hosts.length ? 100 : hosts.length <= 3 ? 85 : hosts.length <= 6 ? 70 : 40,
      hosts.length + ' 个第三方主机', '按根域近似区分，观测到的站外请求主机：' + (hosts.slice(0, 8).join('、') || '无') + '。'),
    calls === null ? unknown(1) : row(1, !calls ? 100 : calls <= 3 ? 85 : calls <= 10 ? 60 : 25,
      calls + ' 次调用', 'Canvas / WebGL / 音频 / 硬件并发 / 字体：' + fp.join(' / ') + '。这些 API 也用于正常渲染，不证明追踪行为。'),
    !policy ? row(2, null, '无强制策略', '没有可评估的强制 CSP，报告模式不代表拦截。', 'na')
      : !count(ps.enforced) || !count(ps.reportOnly) ? unknown(2)
      : row(2, !ps.enforced ? 100 : ps.enforced <= 2 ? 70 : 40, ps.enforced + ' 次强制违规', '另观测到 ' + ps.reportOnly + ' 次仅报告事件。'),
    ![ls, ss, cookies].every(count) || typeof sw !== 'boolean' ? unknown(3)
      : row(3, !sw && !ls && !ss && !cookies ? 100 : sw || ls > 5 || cookies > 10 ? 60 : 80,
        'LS ' + ls + ' · SS ' + ss + ' · 可读 Cookie ' + cookies, '当前页面' + (sw ? '已' : '未') + '受 ServiceWorker 控制。只统计末次快照，不代表写入次数。'),
    !count(nodes) || !nodes ? unknown(4) : row(4, nodes < 1500 ? 100 : nodes < 3000 ? 85 : nodes < 5000 ? 70 : 40,
      nodes + ' 个节点', '统计主文档加载后的元素，不含子文档。'),
    !network || !count(headers) ? unknown(5) : row(5, !headers ? 100 : headers <= 3 ? 85 : 70,
      headers + ' 条响应头', '只统计浏览器网络事件可见的 Set-Cookie，不代表已存储，也不包含 JS 写入。'),
    !network ? unknown(6) : row(6, !dynamic ? 100 : dynamic <= 3 ? 85 : dynamic <= 8 ? 70 : 50,
      scripts.length + ' 次脚本请求', '其中 ' + dynamic + ' 次由脚本发起；请求不代表成功加载或执行。'),
  ];
}
