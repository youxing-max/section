// Isolated synthetic staging only. No app passwords, visitor tokens, target checks or model configuration.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdir, readFile, lstat, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createAdmission } from '../lib/request-admission.mjs';
import { syntheticSnapshots, fixtureRuleset } from './staging-fixtures.mjs';

const hash = text => createHash('sha256').update(text).digest('hex');
const cap = 256 * 1024;
const slots = ['a', 'b'];
const keyFile = dir => join(dir, 'gateway.key');
const dbFile = dir => join(dir, 'synthetic.sqlite');
const refuse = () => new Error('隔离预发配置或存储无效。');

function transaction(db, work) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    db.exec('COMMIT');
    return result;
  } catch (error) { db.exec('ROLLBACK'); throw error; }
}

export async function initializeOrigin(dir) {
  if (!isAbsolute(dir)) throw refuse();
  const snapshots = await syntheticSnapshots();
  // Atomic creation: never initialize an existing directory, even when it looks empty.
  await mkdir(dir, { mode: 0o700 });
  const db = new DatabaseSync(dbFile(dir));
  try {
    db.exec('PRAGMA synchronous=FULL;');
    transaction(db, () => {
      db.exec(`CREATE TABLE reports (slot TEXT PRIMARY KEY CHECK(slot IN ('a','b')), revision INTEGER NOT NULL, snapshot TEXT NOT NULL) STRICT;
        CREATE TABLE sessions (digest TEXT PRIMARY KEY, slot TEXT NOT NULL UNIQUE REFERENCES reports(slot), expires INTEGER NOT NULL) STRICT;
        CREATE TABLE budget (id INTEGER PRIMARY KEY CHECK(id=1), snapshot TEXT NOT NULL) STRICT;
        PRAGMA user_version=1;`);
      const add = db.prepare('INSERT INTO reports VALUES (?, 1, ?)');
      slots.forEach((s, i) => add.run(s, snapshots[i]));
      db.prepare('INSERT INTO budget VALUES (1, ?)').run(JSON.stringify({ slot: 0, used: 0, owners: {} }));
    });
  } finally { db.close(); }
  await writeFile(keyFile(dir), 'scgw_' + randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
}

export async function openOrigin(dir, now = Date.now, requireBinding = false) {
  if (!isAbsolute(dir)) throw refuse();
  const [folder, data, secret] = await Promise.all([dir, dbFile(dir), keyFile(dir)].map(path => lstat(path)));
  if (!folder.isDirectory() || (folder.mode & 0o077) || !data.isFile() || !secret.isFile() || (secret.mode & 0o077)) throw refuse();
  const key = await readFile(keyFile(dir), 'utf8');
  if (!/^scgw_[a-f0-9]{64}$/.test(key)) throw refuse();
  const auth = Buffer.from('Bearer ' + key);
  const db = new DatabaseSync(dbFile(dir));
  try {
    db.exec('PRAGMA busy_timeout=1000; PRAGMA synchronous=FULL;');
    if (db.prepare('PRAGMA user_version').get().user_version !== 1 || db.prepare('SELECT count(*) AS n FROM reports').get().n !== 2) throw refuse();
    const getSession = db.prepare('SELECT slot FROM sessions WHERE digest=? AND expires>?');
    const getRow = db.prepare('SELECT slot AS subject, revision, snapshot FROM reports WHERE slot=?');
    const write = db.prepare('UPDATE reports SET snapshot=?, revision=revision+1 WHERE slot=? AND revision=? RETURNING revision');
    const getBudget = db.prepare('SELECT snapshot FROM budget WHERE id=1');
    const putBudget = db.prepare('UPDATE budget SET snapshot=? WHERE id=1');
    const admit = createAdmission({ commit: change => transaction(db, () => {
      const { snapshot, result } = change(getBudget.get().snapshot);
      if (snapshot !== null && putBudget.run(snapshot).changes !== 1) throw refuse();
      return result;
    }) }, { perOwner: 36, total: 60, now });

    function issue() {
      const sessions = slots.map(s => 'sct_' + s + '_' + randomBytes(32).toString('base64url'));
      const expires = now() + 15 * 60_000;
      transaction(db, () => {
        db.exec('DELETE FROM sessions');
        const insert = db.prepare('INSERT INTO sessions VALUES (?,?,?)');
        slots.forEach((s, i) => insert.run(hash(sessions[i]), s, expires));
      });
      return { sessions, expires };
    }

    function dispatch({ digest, action, id, revision, investigation, cost }, reply) {
      if (typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) return reply(401);
      const slot = getSession.get(digest, now())?.slot;
      if (!slot) return reply(401);
      if (action === 'identity') return reply(200, { subject: slot });
      if (action === 'admit' && [1,17].includes(cost)) return reply(200, admit({ owner: hash('section-staging:' + slot), cost }));
      if (action === 'read') return reply(200, getRow.get(slot));
      if (action !== 'save' || typeof id !== 'string' || !Number.isSafeInteger(revision) ||
          investigation?.reportId !== id || investigation.aiEnabled !== false || !['quick','standard','deep'].includes(investigation.mode)) return reply(400);
      const row = getRow.get(slot);
      if (row.revision !== revision) return reply(409);
      const doc = JSON.parse(row.snapshot);
      if (!Object.hasOwn(doc.reports, id) || doc.reports[id].ruleset !== fixtureRuleset) return reply(404);
      doc.reports[id].investigation = investigation;
      const saved = write.get(JSON.stringify(doc), slot, revision);
      return saved ? reply(200, saved) : reply(409);
    }

    const server = createServer({ headersTimeout: 5000, requestTimeout: 6000, maxHeaderSize: 8192 }, async (req, res) => {
      const reply = (status, data = { ok: false }) => {
        res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        res.end(JSON.stringify(data));
      };
      try {
        if (req.method !== 'POST' || req.url !== '/section/v1') return reply(404);
        const supplied = Buffer.from(req.headers.authorization || '');
        if (req.headers['x-forwarded-proto'] !== 'https' || supplied.length !== auth.length || !timingSafeEqual(supplied, auth)) return reply(403);
        if (req.headers['content-type'] !== 'application/json') return reply(415);
        if (Number(req.headers['content-length']) > cap) return reply(413);
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > cap) return reply(413);
          chunks.push(chunk);
        }
        let body;
        try { body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))); }
        catch { return reply(400); }
        if (!body || typeof body !== 'object' || Array.isArray(body)) return reply(400);
        if (requireBinding || body.binding !== undefined || body.action === 'binding') {
          // Recheck every operation: a deployment can be superseded between identity and commit.
          if (!body.binding) return reply(403);
          const pinned = JSON.parse(await readFile(join(dir, 'preview.json'), 'utf8'));
          if (!/^https:[/][/][a-z0-9-]+-dp[a-z0-9]{10}[.]edgeone[.]run$/.test(pinned.origin) ||
              !/^[0-9a-f]{64}$/.test(pinned.buildId)) return reply(503);
          const matched = pinned.origin === body.binding.origin && pinned.buildId === body.binding.buildId;
          if (body.action === 'binding') return reply(200, { matched });
          if (!matched) return reply(403);
        }
        return dispatch(body, reply);
      } catch { if (!res.headersSent) reply(503); else res.destroy(); }
    });
    server.maxConnections = 32;
    server.setTimeout(6000, socket => socket.destroy());
    return { server, issue, close: () => db.close() };
  } catch (error) { db.close(); throw error; }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    process.umask(0o077);
    const dir = process.env.SHIPCHECK_ORIGIN_DIR;
    const action = process.argv[2];
    if (process.env.SHIPCHECK_STAGING_ONLY !== '1' || !dir || !isAbsolute(dir)) throw refuse();
    if (action === 'init') await initializeOrigin(dir);
    else if (action === 'issue') {
      const origin = await openOrigin(dir);
      try {
        const { sessions, expires } = origin.issue();
        const text = sessions.map((s, i) => 'SHIPCHECK_STAGING_SESSION_' + slots[i].toUpperCase() + '=' + s).join('\n') + '\n';
        await writeFile(join(dir, 'sessions-' + expires + '.env'), text, { flag: 'wx', mode: 0o600 });
        console.log('测试会话已写入受保护的目录，失效时间：' + new Date(expires).toISOString());
      } finally { origin.close(); }
    } else if (action === 'serve') {
      const mode = process.env.SHIPCHECK_ORIGIN_BINDING ?? 'fixed';
      if (!['fixed', 'pinned'].includes(mode)) throw refuse();
      const origin = await openOrigin(dir, Date.now, mode === 'pinned');
      origin.server.on('error', () => { console.error('源站启动或运行失败。'); process.exitCode = 1; });
      origin.server.listen(8787, '127.0.0.1', () => console.log('隔离预发源站已就绪，仅监听本机 8787。'));
    } else throw refuse();
  } catch { console.error('预发操作失败；检查模式、目录权限与初始化状态。'); process.exitCode = 1; }
}
