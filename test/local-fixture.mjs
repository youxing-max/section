import { cp, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export async function localFixture() {
  const root = await mkdtemp(join(tmpdir(), 'shipcheck-test-'));
  // 隔离模块和数据目录，不读取运行服务的数据库。
  const lib = join(root, 'lib');
  await cp(fileURLToPath(new URL('../lib/', import.meta.url)), lib, {
    recursive: true,
    filter: path => ['lib', 'agents'].includes(basename(path)) || path.endsWith('.mjs'),
  });
  await cp(new URL('../public/report-facts.js', import.meta.url), join(root, 'public/report-facts.js'));
  await writeFile(join(root, 'package.json'), JSON.stringify({ type: 'module' }));
  return root;
}
