// lib/checks-takeover.mjs —— 子域接管检测
//
// 子域 dev.example.com 的 CNAME 指向 xxx.herokuapp.com，但 Heroku 应用已删除。
// 任何人注册这个 Heroku 应用名，就能接管 dev.example.com。
//
// 关键区分：只有 Pages 类服务（GitHub/GitLab Pages）是「组织内唯一」，
// 应用名挂在组织下，第三方抢不走；Heroku/S3/Vercel/Netlify 等的应用名
// 是全局可抢注的，同组织判断不能套用。

import dns from 'node:dns/promises';

const TAKEOVER_FINGERPRINTS = [
  { name: 'Heroku', cname: /\.herokuapp\.com$/i, fingerprint: /No such app|there is no app here|doesn't exist/i, orgScoped: false },
  { name: 'GitHub Pages', cname: /\.github\.io$/i, fingerprint: /There isn't a GitHub Pages site here/i, orgScoped: true },
  { name: 'AWS S3', cname: /\.s3[.-][^.]*\.amazonaws\.com$/i, fingerprint: /NoSuchBucket|The specified bucket does not exist/i, orgScoped: false },
  { name: 'Azure', cname: /\.azurewebsites\.net$|\.cloudapp\.net$/i, fingerprint: /404 Web Site not found|Error 404/i, orgScoped: false },
  { name: 'Fastly', cname: /\.fastly\.net$/i, fingerprint: /Fastly error: unknown domain/i, orgScoped: false },
  { name: 'Shopify', cname: /\.myshopify\.com$/i, fingerprint: /Sorry, this shop is currently unavailable/i, orgScoped: false },
  { name: 'WordPress.com', cname: /\.wordpress\.com$/i, fingerprint: /does not exist|do you want to register/i, orgScoped: false },
  { name: 'Tumblr', cname: /\.tumblr\.com$/i, fingerprint: /There's nothing here|Whatever you were looking for/i, orgScoped: false },
  { name: 'Surge.sh', cname: /\.surge\.sh$/i, fingerprint: /project not found/i, orgScoped: false },
  { name: 'Bitbucket', cname: /\.bitbucket\.io$/i, fingerprint: /Repository not found/i, orgScoped: false },
  { name: 'Netlify', cname: /\.netlify\.app$|\.netlify\.com$/i, fingerprint: /Not Found - Request ID|page not found/i, orgScoped: false },
  { name: 'Vercel', cname: /\.vercel\.app$/i, fingerprint: /The deployment could not be found|DEPLOYMENT_NOT_FOUND/i, orgScoped: false },
  { name: 'Render', cname: /\.onrender\.com$/i, fingerprint: /not found/i, orgScoped: false },
  { name: 'GitLab Pages', cname: /\.gitlab\.io$/i, fingerprint: /404.*Page Not Found|The page you're looking for could not be found/i, orgScoped: true },
  { name: 'Cloudflare Pages', cname: /\.pages\.dev$/i, fingerprint: /not found/i, orgScoped: false },
];

async function getCname(hostname) {
  try {
    const records = await dns.resolveCname(hostname);
    return records && records[0] ? records[0].toLowerCase() : null;
  } catch {
    return null;
  }
}

// 只对「组织内唯一」的服务做同组织排除。
// GitHub Pages 的 org 名、GitLab Pages 的 namespace 名只有本人能创建；
// Heroku 应用名、S3 bucket 名、Vercel 项目名都是全局先到先得，任何人都能抢。
function isSameOrgTarget(cname, apex) {
  const apexLabel = String(apex || '').split('.')[0].toLowerCase();
  const cnameLabel = String(cname || '').split('.')[0].toLowerCase();
  if (!apexLabel || !cnameLabel) return false;
  return cnameLabel === apexLabel;
}

async function probeTakeover(hostname, fingerprint) {
  try {
    const res = await fetch('https://' + hostname, {
      signal: AbortSignal.timeout(8000),
      redirect: 'follow',
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; SectionAudit/1.0)' },
    });
    const body = (await res.text()).slice(0, 20000);
    return fingerprint.test(body);
  } catch {
    return false;
  }
}

// 并发池：避免 15 个子域串行探测拖到 20 秒以上
async function mapPool(items, limit, fn) {
  const results = new Array(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const i = cursor++;
      if (i >= items.length) return;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

export async function checkTakeover(ctx) {
  const sub = ctx?.subdomains;
  const apex = ctx?.apex || ctx?.info?.hostname;
  const list = sub?.ok && Array.isArray(sub.hosts) ? sub.hosts : [];
  const names = list.map(s => typeof s === 'string' ? s : s?.hostname)
    .filter(h => apex && typeof h === 'string' && h.endsWith('.' + apex));
  const candidates = names.slice(0, 20);
  const total = new Set(names).size;
  const sampled = new Set(candidates).size;

  // 第一步：并发解析 CNAME（DNS 很便宜，但串行 20 次也要几秒）
  const withCname = await mapPool(candidates, 6, async (hostname) => {
    const cname = await getCname(hostname);
    if (!cname) return null;
    const fp = TAKEOVER_FINGERPRINTS.find((f) => f.cname.test(cname));
    if (!fp) return null;
    return { hostname, cname, fp };
  });

  const resolved = withCname.filter(Boolean);
  const sameOrgSkipped = [];
  const toProbe = [];

  // 第二步：同组织判断前置——只对 orgScoped 的服务生效，避免误排除全局可抢注的服务
  for (const item of resolved) {
    if (item.fp.orgScoped && isSameOrgTarget(item.cname, apex)) {
      sameOrgSkipped.push(item);
      continue;
    }
    toProbe.push(item);
  }

  // 第三步：并发探测（限 5 并发），只对需要确认的做 HTTP 请求
  const probed = await mapPool(toProbe, 5, async (item) => {
    const hit = await probeTakeover(item.hostname, item.fp.fingerprint);
    return hit ? { hostname: item.hostname, cname: item.cname, service: item.fp.name } : null;
  });

  // 仅修正报告口径：错误、跳过、名称相似与页面特征都不是归属证明。
  const signals = new Set(probed.filter(Boolean).map(item => item.hostname)).size;
  const value = !total ? '未验证' : '抽样 ' + sampled + ' / ' + total + ' · 待核对 ' + signals;
  const detail = !total ? '没有可用的子域样本，无法判断托管关系。'
    : '候选中未抽样 ' + (total - sampled) + ' 个；抽样不代表已验证。页面响应和命名相似均不能证明托管归属。';
  return [{ id: 'takeover_scan', dimension: 'takeover', title: '子域托管归属复核', weight: 3,
    status: 'na', score: null, evidence: sampled ? 'partial' : 'unknown', value, detail,
    why: '请资产负责人对照 DNS 和托管平台的自有绑定清单。未验证的线索不计分。',
    sample: { total, sampled, skipped: total - sampled, signals }, fix: null }];
}
