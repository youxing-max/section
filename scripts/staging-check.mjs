import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { isStagingBuildId, STAGING_BUILD_HEADER, STAGING_MODE } from '../lib/edge-staging.mjs';
import { reportOwnerKey } from '../lib/report-scope.mjs';
import { syntheticSnapshots, fixtureRuleset, hosts, ids } from './staging-fixtures.mjs';
import { eligibleSession, supabaseIssuer } from '../lib/supabase-adapters.mjs';
import { testSessionSlot } from '../lib/staging-origin.mjs';

const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const newline = String.fromCharCode(10);

function fixtureAccounts(env) {
  const { SHIPCHECK_STAGING_ONLY, SHIPCHECK_STAGING_TESTERS, SHIPCHECK_SUPABASE_URL } = env;
  const issuer = supabaseIssuer(SHIPCHECK_SUPABASE_URL);
  const testers = (SHIPCHECK_STAGING_TESTERS ?? '').split(',').map(s => s.trim());
  if (SHIPCHECK_STAGING_ONLY !== '1' || !issuer ||
      testers.length !== 2 || new Set(testers).size !== 2 || testers.some(s => !uuid.test(s))) {
    throw new Error('生成合成报告需要剖面专用预发项目和两个不同的测试账号 ID。');
  }
  return { issuer, testers };
}

export async function stagingFixtureRows(env) {
  const { issuer, testers } = fixtureAccounts(env);
  const snapshots = await syntheticSnapshots();
  return testers.map((subject, i) => ({
    scope: 'report:' + reportOwnerKey({ issuer, subject }), revision: randomUUID(), snapshot: snapshots[i],
  }));
}

export function stagingFixtureSql(rows) {
  const marker = '$section_fixture$';
  if (rows.length !== 2 || new Set(rows.map(row => row.scope)).size !== 2 || rows.some(row =>
    !/^report:[a-f0-9]{64}$/.test(row.scope) || !uuid.test(row.revision) ||
    typeof row.snapshot !== 'string' || row.snapshot.includes(marker))) throw new Error('合成报告行无效。');
  return [
    '-- Run only in an empty, dedicated SECTION staging database.',
    'BEGIN;',
    'LOCK TABLE public.section_private_documents IN SHARE ROW EXCLUSIVE MODE;',
    'DO $section_guard$ BEGIN IF EXISTS (SELECT 1 FROM public.section_private_documents) THEN',
    "  RAISE EXCEPTION 'Staging fixtures require an empty database';",
    'END IF; END; $section_guard$;',
    'INSERT INTO public.section_private_documents (scope, revision, snapshot) VALUES',
    rows.map(({ scope, revision, snapshot }) => `('${scope}', '${revision}', ${marker}${snapshot}${marker})`).join(',' + newline) + ';',
    'COMMIT;',
    '',
  ].join(newline);
}

function stagingVerifier(env, fetchImpl) {
  if (typeof fetchImpl !== 'function') throw new Error('必须提供独立预发验收传输。');
  if (env.SHIPCHECK_STAGING_ONLY !== '1') throw new Error('回读仅适用于独立预发环境。');
  const origin = env.SHIPCHECK_STAGING_ORIGIN;
  let target;
  try { target = new URL(origin); } catch { throw new Error('必须明确提供预发 HTTPS 源。'); }
  if (target.protocol !== 'https:' || target.origin !== origin) throw new Error('必须明确提供预发 HTTPS 源。');
  const buildId = env.SHIPCHECK_STAGING_EXPECTED_BUILD;
  if (!isStagingBuildId(buildId)) throw new Error('须提供本地已校验的预发包版本指纹。');
  const storage = env.SHIPCHECK_STAGING_STORAGE ?? 'supabase';
  if (!['origin', 'supabase'].includes(storage)) throw new Error('预发存储类型无效。');
  const results = [];
  async function check(label, path, expected, session, body, verify) {
    try {
      const headers = {};
      if (session) headers.authorization = 'Bearer ' + session;
      if (body) headers['content-type'] = 'application/json';
      const response = await fetchImpl(new URL(path, target), {
        method: body ? 'POST' : 'GET', headers, body: body ? JSON.stringify(body) : undefined,
        redirect: 'error', credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(10000),
      });
      if (response.status !== expected || response.headers.get(STAGING_BUILD_HEADER) !== buildId ||
          !response.headers.get('cache-control')?.split(',').some(s => s.trim() === 'no-store')) throw new Error();
      if (verify && !await verify(response)) throw new Error();
      results.push(label);
    } catch { throw new Error(label + '未通过；未输出响应、会话或报告内容。'); }
  }
  const checkHealth = () => check('预发标识', '/healthz', 200, null, null, async r => {
    const data = await r.json();
    return data?.ok === true && data.mode === STAGING_MODE && data.storage === storage;
  });
  return { origin, buildId, check, checkHealth, results };
}

export async function probeStagingApi(env, fetchImpl) {
  const { origin, buildId, checkHealth } = stagingVerifier(env, fetchImpl);
  await checkHealth();
  return { origin, buildId, check: 'staging-version' };
}

export async function verifyStagingApi(env, fetchImpl, { now = Date.now } = {}) {
  const { check, checkHealth, results } = stagingVerifier(env, fetchImpl);
  const { SHIPCHECK_STAGING_SESSION_A: sessionA, SHIPCHECK_STAGING_SESSION_B: sessionB } = env;
  if (env.SHIPCHECK_STAGING_STORAGE === 'origin') {
    if (testSessionSlot(sessionA) !== 'a' || testSessionSlot(sessionB) !== 'b') throw new Error('需要两名指定源站测试账号。');
  } else {
    const { issuer, testers } = fixtureAccounts(env);
    if ([sessionA, sessionB].some((session, i) => typeof session !== 'string' || session.length > 8192 ||
        eligibleSession('Bearer ' + session, issuer, now())?.subject !== testers[i])) {
      throw new Error('预发会话无效，或不属于指定项目和测试账号。');
    }
  }
  const reportPath = '/api/report/' + ids.report;
  const sharePath = '/share/' + ids.report;
  const exportPath = reportPath + '/export?format=json';
  const agentBody = { reportId: ids.report, question: '现在是否允许上线？' };
  const hidden = async r => {
    const content = (r.headers.get('content-disposition') || '') + await r.text();
    return ![ids.baseline, ids.report, hosts.a].some(value => content.includes(value));
  };
  const isFixture = (report, id, hostname) => report?.id === id && report.ruleset === fixtureRuleset &&
    report.hostname === hostname && report.target === 'https://' + hostname;
  await checkHealth();
  await check('匿名报告拒绝', reportPath, 401, null, null, hidden);
  await check('跨账号报告拒绝', reportPath, 404, sessionB, null, hidden);
  await check('跨账号导出拒绝', exportPath, 404, sessionB, null, hidden);
  await check('跨账号分享卡拒绝', sharePath, 404, sessionB, null, hidden);
  await check('跨账号问答拒绝', '/api/agent', 404, sessionB, agentBody, hidden);
  await check('第二账号报告回读', '/api/report/' + ids.other, 200, sessionB, null, async r => isFixture((await r.json()).report, ids.other, hosts.b));
  await check('报告导出', exportPath, 200, sessionA, null, async r => isFixture(await r.json(), ids.report, hosts.a));
  await check('私有分享卡', sharePath, 200, sessionA, null, async r =>
    r.headers.get('content-security-policy')?.includes("frame-ancestors 'none'") && (await r.text()).includes(hosts.a));
  await check('正式验收对比', reportPath + '/compare?with=' + ids.baseline, 200, sessionA, null, async r =>
    (await r.json()).comparison?.acceptance?.status === 'hold');
  await check('正式验收问答', '/api/agent', 200, sessionA, agentBody, async r =>
    (await r.json()).answer?.includes('正式验收：建议暂停发布'));
  let committed;
  await check('规则轮检已提交', '/api/investigate/stream', 200, sessionA, { reportId: ids.report, mode: 'quick' }, async r => {
    if (!r.headers.get('content-type')?.startsWith('text/event-stream')) return false;
    const events = (await r.text()).split(/\r?\n\r?\n/).map(frame => frame.split(/\r?\n/));
    const done = events.filter(([event]) => event === 'event: done');
    if (done.length !== 1 || events.some(([event]) => event === 'event: failure')) return false;
    const data = done[0][1];
    if (!data?.startsWith('data: ')) return false;
    committed = JSON.parse(data.slice(6)).investigation;
    return committed?.reportId === ids.report && committed.mode === 'quick' && committed.aiEnabled === false;
  });
  await check('规则轮检回读', reportPath, 200, sessionA, null, async r => {
    const report = (await r.json()).report;
    return isFixture(report, ids.report, hosts.a) && report.acceptance?.status === 'hold' && isDeepStrictEqual(report.investigation, committed);
  });
  return results;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    const env = process.env;
    if (process.argv[2] === 'fixture-sql') process.stdout.write(stagingFixtureSql(await stagingFixtureRows(env)));
    else if (process.argv[2] === 'probe') process.stdout.write(JSON.stringify(await probeStagingApi(env, fetch)) + newline);
    else if (process.argv[2] === 'verify') {
      if (env.SHIPCHECK_STAGING_SYNTHETIC_APPROVED !== '1') throw new Error('须显式确认已授权合成验收及预发日志核查。');
      const cases = await verifyStagingApi(env, fetch);
      process.stdout.write(JSON.stringify({ origin: env.SHIPCHECK_STAGING_ORIGIN, buildId: env.SHIPCHECK_STAGING_EXPECTED_BUILD,
        check: 'staging-synthetic', passed: cases }) + newline);
    } else throw new Error('仅支持 fixture-sql、probe 或 verify；不执行部署。');
  } catch (err) {
    process.stderr.write(String(err.message || '预发检查失败。') + newline);
    process.exitCode = 1;
  }
}
