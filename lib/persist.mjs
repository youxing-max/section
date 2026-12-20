// 本地文档事务；每个分区独立加锁，不访问旧的云 Blob。
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

const DATA_DIR = path.resolve(process.cwd(), 'data');

function fileDocuments(directory, filename) {
  const file = path.join(directory, filename);
  const lock = file + '.lock';

  async function read() {
    try { return await fs.readFile(file, 'utf8'); }
    catch (err) { if (err?.code === 'ENOENT') return null; throw err; }
  }

  async function commit(change) {
    await fs.mkdir(directory, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + 5000;
    for (;;) {
      try { await fs.mkdir(lock, { mode: 0o700 }); break; }
      catch (err) {
        if (err?.code !== 'EEXIST') throw err;
        // 不按时间抢锁；崩溃残留的锁由管理员确认无写入进程后清理。
        if (Date.now() >= deadline) throw new Error('报告存储正在写入或存在待恢复的锁。');
        await delay(25);
      }
    }
    try {
      const { snapshot, result } = change(await read());
      if (snapshot !== null) {
        const temp = file + '.' + randomUUID() + '.tmp';
        try {
          await fs.writeFile(temp, snapshot, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
          await fs.rename(temp, file);
        } finally {
          await fs.unlink(temp).catch(err => { if (err?.code !== 'ENOENT') throw err; });
        }
      }
      return result;
    } finally {
      await fs.rmdir(lock);
    }
  }

  return { read, commit };
}

export const localDocuments = fileDocuments(DATA_DIR, 'section.json');
export const localAdmissionDocuments = fileDocuments(DATA_DIR, 'private-admission.json');

export function ownerDocuments(ownerKey) {
  if (typeof ownerKey !== 'string' || !/^[0-9a-f]{64}$/.test(ownerKey)) throw new TypeError('无效的报告存储分区。');
  return fileDocuments(path.join(DATA_DIR, 'private'), ownerKey + '.json');
}
