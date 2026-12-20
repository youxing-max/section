import { copyFile, mkdir, mkdtemp, realpath, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = await realpath(fileURLToPath(new URL('../', import.meta.url)));
const dir = await mkdtemp(join(tmpdir(), 'section-origin-'));
for (const name of [
  'scripts/staging-origin-server.mjs', 'scripts/staging-fixtures.mjs', 'lib/request-admission.mjs',
  'lib/store.mjs', 'lib/persist.mjs', 'lib/drift.mjs', 'lib/coverage.mjs', 'public/report-facts.js',
]) {
  const source = join(root, name);
  if (await realpath(source) !== source || !(await stat(source)).isFile()) throw new Error('源站白名单包含无效路径。');
  await mkdir(dirname(join(dir, name)), { recursive: true });
  await copyFile(source, join(dir, name));
}
console.log(dir);
