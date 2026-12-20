// Build a full-project EdgeOne Makers artifact: original frontend + proxy for actual APIs.
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const out = await mkdtemp(join(tmpdir(), 'section-edge-production-'));
const assets = ['index.html', 'styles.css', 'app.js', 'report.js', 'report-facts.js', 'committee.js', 'md.js', 'model-settings.js', 'preview.css'];
await mkdir(join(out, 'public'), { recursive: true });
for (const name of assets) await copyFile(join(root, 'public', name), join(out, 'public', name));
// Fixes for Edge preview-domain overlay and sticky-nav hit areas; no synthetic-mode marker or banner.
const originalIndex = await readFile(join(out, 'public', 'index.html'), 'utf8');
const linkedIndex = originalIndex.replace('</head>', '  <link rel="stylesheet" href="/preview.css">\n</head>');
if (linkedIndex === originalIndex) throw new Error('index head not patched');
await writeFile(join(out, 'public', 'index.html'), linkedIndex);
const routes = [
  'api/domains.js', 'api/history.js', 'api/systemic.js', 'api/agent.js', 'api/verify.js',
  'api/notifications/index.js', 'api/notifications/read.js',
  'api/ai/status.js', 'api/ai/summary.js', 'api/ai/fix.js', 'api/ai/attack.js', 'api/ai/chat.js', 'api/model/config.js',
  'api/auth/session.js', 'api/auth/login.js', 'api/auth/register.js', 'api/auth/logout.js',
  'api/audit.js', 'api/audit/stream.js', 'api/batch/index.js', 'api/batch/[id].js',
  'api/investigate/stream.js', 'api/report/[id]/index.js', 'api/report/[id]/compare.js',
  'api/report/[id]/export.js', 'api/report/[id]/ticket.js', 'healthz.js', 'share/[id].js', 'share/[id]/[template].js',
];
for (const file of routes) {
  const entry = join(out, 'node-functions', file);
  await mkdir(dirname(entry), { recursive: true });
  const rel = posix.join('node-functions', file);
  const impl = posix.relative(posix.dirname(rel), 'lib/edge-app-proxy.mjs');
  const build = posix.relative(posix.dirname(rel), 'public/app-build.js');
  await writeFile(entry, [
    'import { appRoute } from ' + JSON.stringify(impl) + ';',
    'import { APP_BUILD_ID } from ' + JSON.stringify(build) + ';',
    'export const onRequest = context => appRoute(' + JSON.stringify(file) + ', context?.env, { buildId: APP_BUILD_ID })(context);',
    '',
  ].join(String.fromCharCode(10)));
}
await mkdir(join(out, 'lib'), { recursive: true });
await copyFile(join(root, 'lib', 'edge-app-proxy.mjs'), join(out, 'lib', 'edge-app-proxy.mjs'));
await writeFile(join(out, 'package.json'), JSON.stringify({ name: 'section-edge-production', type: 'module', private: true }));
await writeFile(join(out, 'edgeone.json'), JSON.stringify({ outputDirectory: 'public', nodeVersion: '20' }, null, 2));
const files = [['edgeone.json', await readFile(join(out, 'edgeone.json'))], ['package.json', await readFile(join(out, 'package.json'))]];
for (const name of assets) files.push(['public/' + name, await readFile(join(out, 'public', name))]);
files.push(['lib/edge-app-proxy.mjs', await readFile(join(out, 'lib/edge-app-proxy.mjs'))]);
for (const file of routes) files.push(['node-functions/' + file, await readFile(join(out, 'node-functions', file))]);
files.sort(([a], [b]) => a.localeCompare(b));
const hash = createHash('sha256');
for (const [name, data] of files) hash.update(name).update(String.fromCharCode(0)).update(data).update(String.fromCharCode(0));
const buildId = hash.digest('hex');
await writeFile(join(out, 'public', 'app-build.js'), 'export const APP_BUILD_ID = ' + JSON.stringify(buildId) + ';' + String.fromCharCode(10));
process.stdout.write(out + String.fromCharCode(10) + buildId + String.fromCharCode(10));
