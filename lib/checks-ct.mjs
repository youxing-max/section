// CT 为证书观察样本。单页可能不完整；当前 CAA 不能还原签发时策略。

const CT_API = 'https://api.certspotter.com/v1/issuances';
const PAGE_LIMIT = 100;

function classifyError(err) {
  const msg = String((err && err.message) || err);
  if (/timeout|aborted/i.test(msg)) return '查询超时';
  if (/JSON|Unexpected token/i.test(msg)) return '返回内容不是 JSON';
  if (/429|rate/i.test(msg)) return '触发频率限制';
  if (/5\d\d/.test(msg)) return '服务端错误';
  return '网络错误';
}

async function fetchIssuances(apex) {
  const url = CT_API + '?domain=' + encodeURIComponent(apex) +
    '&include_subdomains=true&expand=dns_names&expand=issuer&expand=not_before&expand=not_after';
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(15000),
      headers: { accept: 'application/json', 'user-agent': 'Mozilla/5.0 (compatible; SectionAudit/1.0)' },
    });
    if (res.status === 429) return { ok: false, reason: 'RATE_LIMITED' };
    if (!res.ok) return { ok: false, reason: 'HTTP_' + res.status };
    let data;
    try { data = await res.json(); } catch { return { ok: false, reason: 'NOT_JSON' }; }
    if (!Array.isArray(data)) return { ok: false, reason: 'BAD_RESPONSE' };
    return { ok: true, entries: data, truncated: data.length >= PAGE_LIMIT };
  } catch (err) {
    return { ok: false, reason: 'FETCH_ERROR', message: classifyError(err) };
  }
}

const items = [ ['ct_recent', '近期证书记录', 2], ['ct_issuers', '证书签发者概览', 2],
  ['ct_subdomains', '证书子域覆盖', 3], ['ct_wildcard', '通配符证书', 1] ];

function row(i, score, value, detail, evidence = score === null ? 'unknown' : 'scored') {
  const [id, title, weight] = items[i];
  return { id, dimension: 'ct', title, weight, score, value, detail, evidence, fix: null,
    status: score === null ? 'na' : score === 100 ? 'pass' : score >= 60 ? 'warn' : 'fail',
    why: 'CT 仅反映查询时可见的证书记录。请结合自有证书台账、签发时策略与续期计划复核。' };
}

const unavailable = (value, detail, kind) => items.map((_, i) => row(i, null, value, detail, kind));

export async function checkCertificateTransparency(ctx) {
  const apex = String(ctx?.apex || ctx?.info?.hostname || '').toLowerCase();
  if (!apex) return unavailable('未验证', '没有可用的证书查询范围。');
  const r = await fetchIssuances(apex);
  if (!r.ok) {
    const reason = { RATE_LIMITED: '证书服务限流，请稍后再试', FETCH_ERROR: r.message,
      NOT_JSON: '返回内容不是 JSON', BAD_RESPONSE: '数据格式异常' }[r.reason] || r.reason;
    return unavailable('未验证', 'CT 查询未完成：' + reason + '。');
  }
  if (r.truncated) return unavailable('可能截断', 'CT 样本达到单页上限（' + PAGE_LIMIT + ' 条），无法判断全量或近期情况。', 'partial');
  if (!r.entries.length) return unavailable('无记录', '本次查询未返回可用证书记录。');
  const seen = new Set(), issuers = new Set(), subs = new Set(), wildcards = new Set();
  const now = Date.now();
  let seven = 0, thirty = 0, missingDate = false, missingIssuer = false, missingNames = false;
  for (const item of r.entries) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return unavailable('数据不完整', 'CT 样本包含无法解析的记录。', 'partial');
    const key = item.cert_sha256 || item.id;
    if (key && seen.has(key)) continue;
    if (key) seen.add(key);
    const age = now - (typeof item.not_before === 'string' ? Date.parse(item.not_before) : NaN);
    if (!Number.isFinite(age) || age < 0) missingDate = true;
    else { if (age <= 7 * 864e5) seven++; if (age <= 30 * 864e5) thirty++; }
    const issuer = item.issuer?.friendly_name || item.issuer?.name;
    if (typeof issuer === 'string' && issuer.trim()) issuers.add(issuer.trim().slice(0, 100));
    else missingIssuer = true;
    const names = Array.isArray(item.dns_names) ? item.dns_names : [item.dns_names];
    let matched = false;
    for (const n of names) {
      if (typeof n !== 'string' || !n.trim()) { missingNames = true; continue; }
      const name = n.toLowerCase().trim().replace(/[.]$/, '');
      const host = name.replace(/^[*][.]/, '');
      if (host !== apex && !host.endsWith('.' + apex)) continue;
      matched = true;
      if (name.startsWith('*.')) wildcards.add(name);
      else if (host !== apex) subs.add(host);
    }
    if (!matched) missingNames = true;
  }
  const noNames = i => row(i, null, '名称不完整', '样本缺少可核对的证书名称。', 'partial');
  return [
    missingDate ? row(0, null, '时间不完整', '存在缺失、无效或尚未生效的日期。', 'partial')
      : row(0, seven <= 2 ? 100 : seven <= 5 ? 85 : seven <= 15 ? 60 : 40, '7 天 ' + seven + ' 张 / 30 天 ' + thirty + ' 张',
        '按证书生效日期统计活跃度，批量续期也会增加数量，不代表异常签发。'),
    row(1, null, issuers.size + ' 种签发者名称', (Array.from(issuers).slice(0, 4).join('、') || '无可用名称') +
      '。当前 CAA 和历史签发者名称不能证明当时的授权关系。', missingIssuer ? 'partial' : 'info'),
    missingNames ? noNames(2) : row(2, null, subs.size + ' 个子域名', '证书名称不等于在用资产，也不能据此判定安全性。', 'info'),
    missingNames ? noNames(3) : row(3, wildcards.size === 0 ? 100 : wildcards.size <= 2 ? 85 : 65,
      wildcards.size + ' 个通配符名', '按本域去重统计，核对私钥保管和覆盖范围。'),
  ];
}
