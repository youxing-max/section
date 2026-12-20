// Encrypted per-visitor user model configuration. Raw tokens never serve as file names.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const KEY = /^[a-f0-9]{64}$/;
const providerId = /^[a-z][a-z0-9-]{0,24}$/;
const modelName = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,95}$/;
const secretFormat = /^[!-~]{1,512}$/;
const unavailable = () => Object.assign(new Error('模型配置存储暂不可用。'), { code: 'MODEL_STORAGE_UNAVAILABLE' });
const invalidConfig = () => Object.assign(new Error('模型配置格式无效。'), { code: 'INVALID_MODEL_CONFIG' });
const isProvider = value => typeof value === 'string' && providerId.test(value);
const isModel = value => typeof value === 'string' && modelName.test(value);
const isSecret = value => typeof value === 'string' && secretFormat.test(value);
const isBaseUrl = value => {
  if (typeof value !== 'string' || value.length === 0 || value.length > 512) return false;
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(value)) return false;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && Boolean(parsed.hostname);
  } catch { return false; }
};

export function createModelStore({ dir, key }) {
  if (typeof dir !== 'string' || !dir || typeof key !== 'string' || !KEY.test(key)) throw unavailable();
  const cipherKey = Buffer.from(key, 'hex');
  const digest = token => TOKEN.test(token) ? createHash('sha256').update(token).digest('hex') : null;
  const file = id => join(dir, id + '.json');
  function decode(record, id) {
    if (!record || typeof record !== 'object' || record.version !== 1 || record.alg !== 'aes-256-gcm' ||
        typeof record.iv !== 'string' || typeof record.tag !== 'string' || typeof record.data !== 'string') throw unavailable();
    try {
      const decipher = createDecipheriv('aes-256-gcm', cipherKey, Buffer.from(record.iv, 'base64url'));
      decipher.setAAD(Buffer.from(id, 'utf8'));
      decipher.setAuthTag(Buffer.from(record.tag, 'base64url'));
      const parsed = JSON.parse(Buffer.concat([decipher.update(Buffer.from(record.data, 'base64url')), decipher.final()]).toString('utf8'));
      if (!parsed || typeof parsed !== 'object' || !isProvider(parsed.provider) || !isModel(parsed.model) ||
          !isSecret(parsed.apiKey) || typeof parsed.active !== 'boolean' || typeof parsed.updatedAt !== 'string') throw unavailable();
      if (parsed.provider === 'custom') {
        if (!isBaseUrl(parsed.baseUrl)) throw unavailable();
      } else if (Object.hasOwn(parsed, 'baseUrl')) {
        throw unavailable();
      }
      return parsed;
    } catch (err) { if (err?.code === 'MODEL_STORAGE_UNAVAILABLE') throw err; throw unavailable(); }
  }
  function encode(config, id) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', cipherKey, iv);
    cipher.setAAD(Buffer.from(id, 'utf8'));
    const encrypted = Buffer.concat([cipher.update(JSON.stringify(config), 'utf8'), cipher.final()]);
    return JSON.stringify({ version: 1, alg: 'aes-256-gcm', iv: iv.toString('base64url'), tag: cipher.getAuthTag().toString('base64url'), data: encrypted.toString('base64url') });
  }
  async function write(id, record) {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = file(id) + '.' + randomBytes(8).toString('hex') + '.tmp';
    try { await writeFile(temp, encode(record, id), { encoding: 'utf8', mode: 0o600, flag: 'wx' }); await rename(temp, file(id)); }
    finally { await unlink(temp).catch(() => {}); }
  }
  async function read(id) {
    try { return decode(JSON.parse(await readFile(file(id), 'utf8')), id); }
    catch (err) { if (err?.code === 'ENOENT') return null; throw unavailable(); }
  }
  return {
    issueToken: () => randomBytes(32).toString('base64url'),
    async get(token) {
      const id = digest(token); if (!id) return null;
      return read(id);
    },
    async save(token, config) {
      const id = digest(token); if (!id) throw unavailable();
      if (!config || typeof config !== 'object' || Array.isArray(config)) throw invalidConfig();
      if (!isProvider(config.provider) || !isModel(config.model) || !isSecret(config.apiKey)) throw invalidConfig();
      const record = { provider: config.provider, model: config.model, apiKey: config.apiKey };
      if (record.provider === 'custom') {
        if (!isBaseUrl(config.baseUrl)) throw invalidConfig();
        record.baseUrl = config.baseUrl;
      } else if (Object.hasOwn(config, 'baseUrl')) {
        throw invalidConfig();
      }
      record.active = config.active !== false;
      record.updatedAt = new Date().toISOString();
      try { await write(id, record); return record; } catch { throw unavailable(); }
    },
    // Re-key a visitor session: issue a fresh random token, write the same record under
    // a fresh IV and new token AAD, then remove the old file. Returns null when absent.
    async rotate(token) {
      const oldId = digest(token); if (!oldId) return null;
      const record = await read(oldId); if (!record) return null;
      const nextToken = randomBytes(32).toString('base64url');
      const nextId = digest(nextToken);
      try {
        await write(nextId, record);
        try { await unlink(file(oldId)); }
        catch (err) { if (err?.code !== 'ENOENT') { await unlink(file(nextId)).catch(() => {}); throw err; } }
      } catch { throw unavailable(); }
      return nextToken;
    },
    async remove(token) {
      const id = digest(token); if (!id) return false;
      try { await unlink(file(id)); return true; } catch (err) { if (err?.code === 'ENOENT') return false; throw unavailable(); }
    },
  };
}
