import { copyFile, mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = new URL('../', import.meta.url);
const out = await mkdtemp(join(tmpdir(), 'section-preview-'));
await mkdir(join(out, 'public'));
await copyFile(new URL('public/preview.html', root), join(out, 'public', 'index.html'));
await writeFile(join(out, 'edgeone.json'), JSON.stringify({ outputDirectory: 'public' }, null, 2));
process.stdout.write(out + '\n');
