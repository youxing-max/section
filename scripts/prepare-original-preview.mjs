// Build an Edge preview of the original SECTION interface, using the synthetic only backend.
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const out = await mkdtemp(join(tmpdir(), 'section-original-'));
const entries = {
  'api/domains.js': 'api/domains', 'api/history.js': 'api/history', 'api/systemic.js': 'api/systemic',
  'api/notifications.js': 'api/notifications', 'api/notifications/read.js': 'api/notifications/read',
  'api/agent.js': 'api/agent', 'api/ai/status.js': 'api/ai/status', 'api/investigate/stream.js': 'api/investigate/stream',
  'api/report/[id]/index.js': 'api/report/:id', 'api/report/[id]/compare.js': 'api/report/:id/compare',
  'api/report/[id]/export.js': 'api/report/:id/export', 'api/report/[id]/ticket.js': 'api/report/:id/ticket',
  'share/[id].js': 'share/:id', 'share/[id]/[template].js': 'share/:id/:template', 'healthz.js': 'healthz',
};
const assetNames = ['styles.css', 'app.js', 'report.js', 'report-facts.js', 'committee.js', 'md.js', 'model-settings.js', 'preview.css'];
for (const name of assetNames) { await mkdir(join(out, 'public'), { recursive: true }); await copyFile(join(root, 'public', name), join(out, 'public', name)); }
const originalHtml = await readFile(join(root, 'public', 'index.html'), 'utf8');
const patchedHtml = originalHtml
  .replace('</head>', '  <meta name="section-preview-mode" content="synthetic-readonly">\n  <link rel="stylesheet" href="/preview.css">\n</head>')
  .replace('<body>', '<body>\n  <div class="preview-banner" role="note"><strong>原版界面 · 合成报告预览</strong><span>不扫描真实站点 · 不调用模型 · 不执行自动复检</span></div>');
if (patchedHtml === originalHtml || !patchedHtml.includes('section-preview-mode')) throw new Error('index preview markers not applied');
await writeFile(join(out, 'public', 'index.html'), patchedHtml);

for (const [file, label] of Object.entries(entries)) {
  const entry = join(out, 'node-functions', file);
  await mkdir(dirname(entry), { recursive: true });
  const relativeEntry = posix.join('node-functions', file);
  const impl = posix.relative(posix.dirname(relativeEntry), 'lib/edge-preview.mjs');
  const version = posix.relative(posix.dirname(relativeEntry), 'public/preview-build.js');
  await writeFile(entry, [
    'import { previewRoute } from ' + JSON.stringify(impl) + ';',
    'import { PREVIEW_BUILD_ID } from ' + JSON.stringify(version) + ';',
    'export const onRequest = context => previewRoute(' + JSON.stringify(label) + ', context?.env, { buildId: PREVIEW_BUILD_ID })(context);',
    '',
  ].join(String.fromCharCode(10)));
}
await mkdir(join(out, 'lib'), { recursive: true });
await copyFile(join(root, 'lib', 'edge-preview.mjs'), join(out, 'lib', 'edge-preview.mjs'));
await writeFile(join(out, 'package.json'), JSON.stringify({ name: 'section-original-preview', type: 'module', private: true }));
await writeFile(join(out, 'edgeone.json'), JSON.stringify({ outputDirectory: 'public', nodeVersion: '20' }, null, 2));

const files = [];
for (const name of ['edgeone.json', 'package.json', 'lib/edge-preview.mjs']) files.push([name, await readFile(join(out, name))]);
for (const name of assetNames) files.push(['public/' + name, await readFile(join(out, 'public', name))]);
files.push(['public/index.html', Buffer.from(patchedHtml)]);
for (const file of Object.keys(entries)) files.push(['node-functions/' + file, await readFile(join(out, 'node-functions', file))]);
files.sort(([a], [b]) => a.localeCompare(b));
const hash = createHash('sha256');
for (const [name, data] of files) hash.update(name).update('\0').update(data).update('\0');
const buildId = hash.digest('hex');
await writeFile(join(out, 'public', 'preview-build.js'), 'export const PREVIEW_BUILD_ID = ' + JSON.stringify(buildId) + ';' + String.fromCharCode(10));
process.stdout.write(out + String.fromCharCode(10) + buildId + String.fromCharCode(10));
