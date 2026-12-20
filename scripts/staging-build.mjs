import { createHash } from 'node:crypto';
import { lstat, readdir, readFile, writeFile } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { stagingEntries } from '../lib/edge-staging.mjs';

export const stagingSources = Object.freeze([
  'public/staging.html', 'public/staging.js', 'public/staging.css', 'public/styles.css', 'public/report.js', 'public/report-facts.js',
  'public/release-lab.js',
  'lib/edge-staging.mjs', 'lib/edge-api.mjs', 'lib/supabase-adapters.mjs',
  'lib/staging-origin.mjs',
  'lib/advise.mjs', 'lib/drift.mjs', 'lib/export.mjs', 'lib/sharecard.mjs', 'lib/coverage.mjs',
  'lib/report-scope.mjs', 'lib/ai.mjs', 'lib/llm.mjs', 'lib/custom-endpoint.mjs', 'lib/model-policy.mjs', 'lib/ticket.mjs', 'lib/systemic.mjs',
  'lib/agents/orchestrator.mjs', 'lib/agents/evidence.mjs', 'lib/agents/specialists.mjs',
  'lib/request-admission.mjs', 'lib/store.mjs', 'lib/persist.mjs',
]);
export const stagingDestination = relative => relative === 'public/staging.html' ? 'public/index.html' : relative;
export const stagingBuildFile = 'public/staging-build.js';
const payload = [
  ...stagingSources.map(stagingDestination), ...Object.keys(stagingEntries).map(file => 'node-functions/' + file),
  'public/release-drift.js', 'public/release-coverage.js',
  'edgeone.json', 'package.json',
].sort();
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const marker = id => 'export const STAGING_BUILD_ID = ' + JSON.stringify(id) + ';' + String.fromCharCode(10);

async function fingerprint(directory, sealed) {
  if (!directory || !/^section-staging-[A-Za-z0-9]+$/.test(basename(directory)) || !(await lstat(directory)).isDirectory()) {
    throw new Error('仅校验由预发打包脚本生成的目录。');
  }
  const expected = new Set(sealed ? [...payload, stagingBuildFile] : payload);
  async function checkTree(prefix = '') {
    for (const item of await readdir(join(directory, prefix), { withFileTypes: true })) {
      const relative = prefix + item.name;
      const nested = relative + '/';
      if (item.isDirectory() && [...expected].some(name => name.startsWith(nested))) await checkTree(nested);
      else if (!item.isFile() || !expected.delete(relative)) throw new Error('预发目录包含白名单之外的项目。');
    }
  }
  await checkTree();
  if (expected.size) throw new Error('预发目录缺少白名单文件。');
  // The marker is derived from the ordered relative paths and byte hashes, so it is not part of its own input.
  const rows = await Promise.all(payload.map(async relative => [relative, sha256(await readFile(join(directory, relative)))]));
  return sha256(JSON.stringify(rows));
}

export async function sealStagingBuild(directory) {
  const id = await fingerprint(directory, false);
  await writeFile(join(directory, stagingBuildFile), marker(id), { flag: 'wx' });
  return id;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    const directory = process.argv[2];
    const id = await fingerprint(directory, true);
    if (await readFile(join(directory, stagingBuildFile), 'utf8') !== marker(id)) throw new Error('预发包版本指纹不一致。');
    console.log(id);
  } catch (error) {
    // Filesystem diagnostics can include non-release paths.
    console.error(error.code ? '无法读取预发目录。' : error.message);
    process.exitCode = 1;
  }
}
