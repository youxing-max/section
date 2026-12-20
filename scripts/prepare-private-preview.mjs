import { copyFile, mkdir, mkdtemp, readFile, realpath, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stagingEntries } from '../lib/edge-staging.mjs';
import { sealStagingBuild, stagingBuildFile, stagingDestination, stagingSources } from './staging-build.mjs';

const root = await realpath(fileURLToPath(new URL('../', import.meta.url)));
const out = await mkdtemp(join(tmpdir(), 'section-staging-'));

for (const relative of stagingSources) {
  const input = join(root, relative);
  if (await realpath(input) !== input || !(await stat(input)).isFile()) throw new Error('源码白名单包含无效路径。');
  const file = join(out, stagingDestination(relative));
  await mkdir(dirname(file), { recursive: true });
  await copyFile(input, file);
}

// Ship the same pure rules to browsers and functions; no server or persistence modules in the lab.
for (const [module, from, to] of [
  ['coverage', '../public/report-facts.js', './report-facts.js'],
  ['drift', './coverage.mjs', './release-coverage.js'],
]) {
  const code = await readFile(join(out, 'lib', module + '.mjs'), 'utf8');
  if (!code.includes(from)) throw new Error('浏览器验收规则依赖发生变化。');
  await writeFile(join(out, 'public', 'release-' + module + '.js'), code.replace(from, to));
}

for (const [file, name] of Object.entries(stagingEntries)) {
  const relative = posix.join('node-functions', file);
  const entry = join(out, relative);
  const impl = posix.relative(posix.dirname(relative), 'lib/edge-staging.mjs');
  const version = posix.relative(posix.dirname(relative), stagingBuildFile);
  await mkdir(dirname(entry), { recursive: true });
  await writeFile(entry, [
    'import { stagingRoute } from ' + JSON.stringify(impl) + ';',
    'import { STAGING_BUILD_ID } from ' + JSON.stringify(version) + ';',
    'export const onRequest = context => stagingRoute(' + JSON.stringify(name) + ', context?.env, { buildId: STAGING_BUILD_ID })(context);',
    '',
  ].join(String.fromCharCode(10)));
}

await writeFile(join(out, 'package.json'), JSON.stringify({ name: 'section-private-staging', type: 'module', private: true }));
await writeFile(join(out, 'edgeone.json'), JSON.stringify({ outputDirectory: 'public', nodeVersion: '20' }, null, 2));
await sealStagingBuild(out);
process.stdout.write(out + String.fromCharCode(10));
