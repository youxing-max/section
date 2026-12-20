// SQLite-backed account and session storage for shipcheck.
// Passwords are derived with async scrypt; only SHA-256 token digests are persisted.
import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { chmod, lstat, mkdir, open } from 'node:fs/promises';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const MAX_SESSIONS_PER_USER = 20;

const DEFAULT_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const DEFAULT_MAX_USERS = 500;
const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const PASSWORD_MIN_LENGTH = 10;
const PASSWORD_MAX_LENGTH = 128;
const SALT_BYTES = 16;
const HASH_BYTES = 64;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;
const HASH_PREFIX = `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$`;
const HASH_RE = /^scrypt\$(\d{1,6})\$(\d{1,3})\$(\d{1,3})\$([A-Za-z0-9_-]{22})\$([A-Za-z0-9_-]{86})$/;

const MESSAGES = Object.freeze({
  AUTH_STORAGE_UNAVAILABLE: '账号存储暂不可用。',
  INVALID_USERNAME: '用户名格式无效。',
  WEAK_PASSWORD: '密码长度须为 10 至 128 个字符。',
  USERNAME_TAKEN: '用户名已被占用。',
  REGISTRATION_CLOSED: '注册已关闭。',
  INVALID_CREDENTIALS: '用户名或密码错误。',
});
const BUSINESS_CODES = new Set(['INVALID_USERNAME', 'WEAK_PASSWORD', 'USERNAME_TAKEN', 'REGISTRATION_CLOSED', 'INVALID_CREDENTIALS']);

function storeError(code) {
  const error = new Error(MESSAGES[code]);
  error.code = code;
  return error;
}
const unavailable = () => storeError('AUTH_STORAGE_UNAVAILABLE');
const mapStorageError = error => error && BUSINESS_CODES.has(error.code) ? error : unavailable();

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL
  )`,
  'CREATE INDEX IF NOT EXISTS idx_sessions_user_created ON sessions(user_id, created DESC)',
].join(';\n');
const SCHEMA_CHECKS = [
  'SELECT id, username, password_hash, created FROM users LIMIT 0',
  'SELECT token_hash, user_id, created, expires FROM sessions LIMIT 0',
];

const DUMMY_SALT = Buffer.alloc(SALT_BYTES, 0x6d);
const DUMMY_HASH = Buffer.alloc(HASH_BYTES, 0x9e);
const DUMMY_PASSWORD_HASH = `${HASH_PREFIX}${DUMMY_SALT.toString('base64url')}$${DUMMY_HASH.toString('base64url')}`;

export function normalizeUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim();
  return USERNAME_RE.test(username) ? username.toLowerCase() : null;
}

function validPasswordShape(password) {
  return typeof password === 'string' && password.length >= PASSWORD_MIN_LENGTH && password.length <= PASSWORD_MAX_LENGTH;
}

function derivePassword(password, salt, N, r, p) {
  const maxmem = Math.max(SCRYPT_MAXMEM, 256 * N * r);
  return new Promise((resolve, reject) => {
    scrypt(password, salt, HASH_BYTES, { N, r, p, maxmem }, (error, key) => error ? reject(error) : resolve(key));
  });
}

export async function hashPassword(password) {
  if (typeof password !== 'string') throw new TypeError('password must be a string');
  const salt = randomBytes(SALT_BYTES);
  const derived = await derivePassword(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P);
  return `${HASH_PREFIX}${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

function parsePasswordHash(encoded) {
  if (typeof encoded !== 'string') return null;
  const match = HASH_RE.exec(encoded);
  if (!match) return null;
  const N = Number(match[1]);
  const r = Number(match[2]);
  const p = Number(match[3]);
  if (!Number.isInteger(N) || N < 1024 || N > 32768 || (N & (N - 1)) !== 0) return null;
  if (!Number.isInteger(r) || r < 1 || r > 16) return null;
  if (!Number.isInteger(p) || p < 1 || p > 4) return null;
  const salt = Buffer.from(match[4], 'base64url');
  const hash = Buffer.from(match[5], 'base64url');
  if (salt.length !== SALT_BYTES || hash.length !== HASH_BYTES) return null;
  if (salt.toString('base64url') !== match[4] || hash.toString('base64url') !== match[5]) return null;
  return { N, r, p, salt, hash };
}

export async function verifyPassword(password, encoded) {
  const candidate = typeof password === 'string' ? password : '';
  const parsed = parsePasswordHash(encoded);
  if (!parsed) {
    // Malformed or missing hashes still pay one scrypt derivation.
    await derivePassword(candidate, DUMMY_SALT, SCRYPT_N, SCRYPT_R, SCRYPT_P);
    return false;
  }
  const derived = await derivePassword(candidate, parsed.salt, parsed.N, parsed.r, parsed.p);
  return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
}

function hashToken(token) {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function newToken() {
  return randomBytes(32).toString('base64url');
}

function isValidToken(token) {
  return typeof token === 'string' && TOKEN_RE.test(token);
}

async function tightenDatabaseFiles(file) {
  await chmod(file, 0o600);
  for (const suffix of ['-wal', '-shm', '-journal']) {
    try {
      await chmod(file + suffix, 0o600);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }
}

export function createAccountStore({ file, now = Date.now, sessionTtlMs = DEFAULT_SESSION_TTL_MS, maxUsers = DEFAULT_MAX_USERS } = {}) {
  let db = null;
  let lifecycle = Promise.resolve();

  function requireDb() {
    if (!db) throw unavailable();
    return db;
  }

  function readNow() {
    const value = now();
    if (typeof value !== 'number' || !Number.isFinite(value)) throw unavailable();
    return Math.trunc(value);
  }

  function transact(conn, work) {
    conn.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      conn.exec('COMMIT');
      return result;
    } catch (error) {
      try { conn.exec('ROLLBACK'); } catch { /* already rolled back */ }
      throw error;
    }
  }

  function addSession(conn, userId, tokenHash, timestamp) {
    conn.prepare('INSERT INTO sessions (token_hash, user_id, created, expires) VALUES (?, ?, ?, ?)')
      .run(tokenHash, userId, timestamp, timestamp + sessionTtlMs);
    conn.prepare('DELETE FROM sessions WHERE user_id = ? AND expires <= ?').run(userId, timestamp);
    // Keep only the newest MAX_SESSIONS_PER_USER rows for this user.
    conn.prepare(`DELETE FROM sessions WHERE user_id = ? AND token_hash IN (
      SELECT token_hash FROM sessions WHERE user_id = ? ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET ?
    )`).run(userId, userId, MAX_SESSIONS_PER_USER);
  }

  async function openStore() {
    if (typeof file !== 'string' || !file) throw unavailable();
    let conn = null;
    try {
      const parent = dirname(file);
      let parentExists = true;
      try {
        await lstat(parent);
      } catch (error) {
        if (error?.code === 'ENOENT') parentExists = false;
        else throw error;
      }
      if (!parentExists) {
        await mkdir(parent, { recursive: true, mode: 0o700 });
        await chmod(parent, 0o700);
      }
      // Pre-create with 0600 so a fresh database is never group/world readable.
      const handle = await open(file, 'a', 0o600);
      await handle.close();
      await tightenDatabaseFiles(file);
      conn = new DatabaseSync(file);
      conn.exec('PRAGMA busy_timeout = 5000');
      conn.exec('PRAGMA foreign_keys = ON');
      conn.exec('PRAGMA journal_mode = WAL');
      conn.exec('PRAGMA synchronous = FULL');
      conn.exec(SCHEMA);
      for (const sql of SCHEMA_CHECKS) conn.prepare(sql).all();
      await tightenDatabaseFiles(file);
      return conn;
    } catch {
      if (conn) {
        try { conn.close(); } catch { /* best effort */ }
      }
      throw unavailable();
    }
  }

  function enqueueLifecycle(work) {
    const run = lifecycle.then(work, work);
    lifecycle = run.then(() => undefined, () => undefined);
    return run;
  }

  function init() {
    return enqueueLifecycle(async () => {
      if (db) return;
      const conn = await openStore();
      db = conn;
    });
  }

  function close() {
    return enqueueLifecycle(() => {
      const conn = db;
      db = null;
      if (conn) {
        try { conn.close(); } catch { /* idempotent close */ }
      }
    });
  }

  async function register(input) {
    const username = normalizeUsername(input && typeof input === 'object' ? input.username : undefined);
    if (!username) throw storeError('INVALID_USERNAME');
    const password = input && typeof input === 'object' ? input.password : undefined;
    if (!validPasswordShape(password)) throw storeError('WEAK_PASSWORD');
    const conn = requireDb();
    try {
      const existing = conn.prepare('SELECT id FROM users WHERE username = ?').get(username);
      if (existing) throw storeError('USERNAME_TAKEN');
      const counted = conn.prepare('SELECT COUNT(*) AS count FROM users').get();
      if (Number(counted.count) >= maxUsers) throw storeError('REGISTRATION_CLOSED');
    } catch (error) {
      throw mapStorageError(error);
    }
    let passwordHash;
    try {
      passwordHash = await hashPassword(password);
    } catch {
      throw unavailable();
    }
    const id = randomUUID();
    const token = newToken();
    const tokenHash = hashToken(token);
    try {
      transact(conn, () => {
        const existing = conn.prepare('SELECT id FROM users WHERE username = ?').get(username);
        if (existing) throw storeError('USERNAME_TAKEN');
        const counted = conn.prepare('SELECT COUNT(*) AS count FROM users').get();
        if (Number(counted.count) >= maxUsers) throw storeError('REGISTRATION_CLOSED');
        const timestamp = readNow();
        conn.prepare('INSERT INTO users (id, username, password_hash, created) VALUES (?, ?, ?, ?)')
          .run(id, username, passwordHash, timestamp);
        addSession(conn, id, tokenHash, timestamp);
      });
    } catch (error) {
      throw mapStorageError(error);
    }
    return { user: { id, username }, token };
  }

  async function burnPasswordCheck(password) {
    const candidate = typeof password === 'string' ? password.slice(0, PASSWORD_MAX_LENGTH) : '';
    try {
      await verifyPassword(candidate, DUMMY_PASSWORD_HASH);
    } catch {
      throw unavailable();
    }
  }

  async function login(input) {
    const conn = requireDb();
    const username = normalizeUsername(input && typeof input === 'object' ? input.username : undefined);
    const password = input && typeof input === 'object' ? input.password : undefined;
    if (!username || !validPasswordShape(password)) {
      await burnPasswordCheck(password);
      throw storeError('INVALID_CREDENTIALS');
    }
    let row;
    try {
      row = conn.prepare('SELECT id, username, password_hash FROM users WHERE username = ?').get(username);
    } catch (error) {
      throw mapStorageError(error);
    }
    if (!row) {
      await burnPasswordCheck(password);
      throw storeError('INVALID_CREDENTIALS');
    }
    let valid = false;
    try {
      valid = await verifyPassword(password, row.password_hash);
    } catch {
      throw unavailable();
    }
    if (!valid) throw storeError('INVALID_CREDENTIALS');
    const token = newToken();
    const tokenHash = hashToken(token);
    try {
      transact(conn, () => {
        addSession(conn, row.id, tokenHash, readNow());
      });
    } catch (error) {
      throw mapStorageError(error);
    }
    return { user: { id: row.id, username: row.username }, token };
  }

  async function authenticate(token) {
    const conn = requireDb();
    if (!isValidToken(token)) return null;
    try {
      const row = conn.prepare(`SELECT u.id AS id, u.username AS username
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.expires > ?`).get(hashToken(token), readNow());
      if (!row) return null;
      return { id: row.id, username: row.username };
    } catch (error) {
      throw mapStorageError(error);
    }
  }

  async function logout(token) {
    const conn = requireDb();
    if (!isValidToken(token)) return false;
    try {
      const result = conn.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
      return Number(result.changes) > 0;
    } catch (error) {
      throw mapStorageError(error);
    }
  }

  return { init, register, login, authenticate, logout, close };
}
