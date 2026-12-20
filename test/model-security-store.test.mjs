// Focused security regression tests for model storage and model policy boundaries.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { chmod, lstat, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createModelStore } from '../lib/model-store.mjs';
import {
  MODEL_PROVIDERS, localAccess, modelStatus, personalConfigFromSaved,
  publicModelProviders, requestModel, validModelKey, validModelName,
} from '../lib/model-policy.mjs';

const masterKey = '31'.repeat(32);
const otherKey = '42'.repeat(32);
const fakeKey = 'sk-section-FAKE-ONLY-security-test-not-a-real-key';
const tokenRe = /^[A-Za-z0-9_-]{43}$/;
const hash = value => createHash('sha256').update(value).digest('hex');
const pathOf = (dir, token) => join(dir, hash(token) + '.json');

async function freshRoot(t) {
  const root = await mkdtemp(join(tmpdir(), 'section-model-sec-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

const errorIs = (code, message, secret) => err => {
  assert.equal(err.code, code);
  assert.equal(err.message, message);
  if (secret) assert.ok(!err.message.includes(secret));
  return true;
};
const unavailable = secret => errorIs('MODEL_STORAGE_UNAVAILABLE', '模型配置存储暂不可用。', secret);
const invalid = secret => errorIs('INVALID_MODEL_CONFIG', '模型配置格式无效。', secret);

test('model-store: hashed filenames, 0600/0700 permissions, fresh IV and safe overwrite', async t => {
  const root = await freshRoot(t);
  const dir = join(root, 'model-configs');
  const store = createModelStore({ dir, key: masterKey });
  const tokenA = store.issueToken();
  const tokenB = store.issueToken();
  assert.match(tokenA, tokenRe);
  assert.equal(Buffer.from(tokenA, 'base64url').length, 32);
  assert.notEqual(tokenA, tokenB);
  assert.equal(await store.get('not-a-token'), null);
  await store.save(tokenA, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true });
  const fileA = pathOf(dir, tokenA);
  assert.deepEqual(await readdir(dir), [hash(tokenA) + '.json']);
  assert.equal((await stat(dir)).mode & 0o777, 0o700);
  assert.equal((await stat(fileA)).mode & 0o777, 0o600);
  const c1 = await readFile(fileA, 'utf8');
  const r1 = JSON.parse(c1);
  assert.deepEqual(Object.keys(r1).sort(), ['alg', 'data', 'iv', 'tag', 'version']);
  assert.equal(r1.version, 1);
  assert.equal(r1.alg, 'aes-256-gcm');
  for (const needle of [fakeKey, 'deepseek', 'deepseek-chat']) assert.ok(!c1.includes(needle));
  assert.equal(await store.get(tokenB), null);
  assert.equal(await store.remove(tokenB), false);
  // A pre-existing broader file mode must not survive an overwrite.
  await chmod(fileA, 0o644);
  await store.save(tokenA, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true });
  assert.equal((await stat(fileA)).mode & 0o777, 0o600);
  const c2 = await readFile(fileA, 'utf8');
  const r2 = JSON.parse(c2);
  assert.notEqual(r2.iv, r1.iv);
  assert.notEqual(c2, c1);
  const names = await readdir(dir);
  assert.equal(names.length, 1);
  assert.equal(names.filter(name => name.endsWith('.tmp')).length, 0);
  // Invalid token shapes never reach a file path.
  for (const bad of ['', 'x'.repeat(42), 'x'.repeat(44), '../' + tokenA, tokenA + '/', tokenA.slice(0, -1) + '.', 'A'.repeat(42) + '=']) {
    assert.equal(await store.get(bad), null);
    assert.equal(await store.remove(bad), false);
  }
  await assert.rejects(store.save('../escape', { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey }), unavailable(fakeKey));
  assert.deepEqual(await readdir(dir), [hash(tokenA) + '.json']);
  assert.equal(await store.remove(tokenA), true);
  assert.deepEqual(await readdir(dir), []);
  assert.equal(await store.get(tokenA), null);
});

test('model-store: AAD binding, tamper/format rejection, and wrong-key failures do not echo secrets', async t => {
  const root = await freshRoot(t);
  const dir = join(root, 'model-configs');
  const store = createModelStore({ dir, key: masterKey });
  const other = createModelStore({ dir, key: otherKey });
  const tokenA = store.issueToken();
  const tokenB = store.issueToken();
  await store.save(tokenA, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true });
  const fileA = pathOf(dir, tokenA);
  const good = await readFile(fileA, 'utf8');
  // Copying another session's ciphertext to a different AAD must fail authentication.
  await writeFile(pathOf(dir, tokenB), good, { mode: 0o600 });
  await assert.rejects(store.get(tokenB), unavailable(fakeKey));
  await rm(pathOf(dir, tokenB));
  await assert.rejects(other.get(tokenA), unavailable(fakeKey));
  const cases = [
    ['tampered-data', rec => { rec.data = (rec.data[0] === 'A' ? 'B' : 'A') + rec.data.slice(1); }],
    ['tampered-tag', rec => { rec.tag = Buffer.alloc(16).toString('base64url'); }],
    ['version', rec => { rec.version = 2; }],
    ['algorithm', rec => { rec.alg = 'aes-128-gcm'; }],
    ['missing-iv', rec => { delete rec.iv; }],
    ['short-tag', rec => { rec.tag = 'AA'; }],
  ];
  for (const [name, mutate] of cases) {
    const rec = JSON.parse(good);
    mutate(rec);
    await writeFile(fileA, JSON.stringify(rec));
    await assert.rejects(store.get(tokenA), unavailable(fakeKey), name);
  }
  await writeFile(fileA, 'not json');
  await assert.rejects(store.get(tokenA), unavailable(fakeKey));
  const wrongType = JSON.parse(good);
  wrongType.data = 123;
  await writeFile(fileA, JSON.stringify(wrongType));
  await assert.rejects(store.get(tokenA), unavailable(fakeKey));
  // A failed read must not destroy the file; restoring it makes it readable again.
  assert.equal((await readdir(dir)).length, 1);
  await writeFile(fileA, good);
  assert.equal((await store.get(tokenA)).apiKey, fakeKey);
});

test('model-store: save input validation and filesystem failures are generic and leave no temp files', async t => {
  const root = await freshRoot(t);
  const dir = join(root, 'model-configs');
  const store = createModelStore({ dir, key: masterKey });
  const token = store.issueToken();
  const bads = [
    null, [], 'x',
    { provider: 'bad provider', model: 'deepseek-chat', apiKey: fakeKey },
    { provider: 'deepseek', model: 'bad model', apiKey: fakeKey },
    { provider: 'deepseek', model: 123, apiKey: fakeKey },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: 123 },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: 'has space' },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: 'x'.repeat(513) },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: '' },
  ];
  for (const bad of bads) await assert.rejects(store.save(token, bad), invalid(fakeKey));
  await assert.rejects(stat(dir), err => err.code === 'ENOENT');
  await assert.rejects(store.save('short', { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey }), unavailable(fakeKey));
  await assert.rejects(stat(dir), err => err.code === 'ENOENT');
  // A path blocked by a regular file must fail closed without echoing the key.
  const blocked = join(root, 'blocked');
  await writeFile(blocked, 'x');
  const badStore = createModelStore({ dir: blocked, key: masterKey });
  await assert.rejects(badStore.save(token, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey }), unavailable(fakeKey));
  assert.equal(await readFile(blocked, 'utf8'), 'x');
  await store.save(token, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey });
  const names = await readdir(dir);
  assert.equal(names.filter(name => name.endsWith('.tmp')).length, 0);
  assert.equal(names.length, 1);
});

test('model-store: rotate rekeys the same record, removes the old file, and leaves no plaintext', async t => {
  const root = await freshRoot(t);
  const dir = join(root, 'model-configs');
  const store = createModelStore({ dir, key: masterKey });
  const oldToken = store.issueToken();
  assert.equal(await store.rotate(oldToken), null);
  await assert.rejects(stat(dir), err => err.code === 'ENOENT');
  await store.save(oldToken, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true });
  const original = await store.get(oldToken);
  const oldFile = pathOf(dir, oldToken);
  const before = await readFile(oldFile, 'utf8');
  const nextToken = await store.rotate(oldToken);
  assert.match(nextToken, tokenRe);
  assert.notEqual(nextToken, oldToken);
  assert.equal(await store.get(oldToken), null);
  assert.deepEqual(await store.get(nextToken), original);
  await assert.rejects(stat(oldFile), err => err.code === 'ENOENT');
  const newFile = pathOf(dir, nextToken);
  const after = await readFile(newFile, 'utf8');
  assert.notEqual(after, before);
  assert.ok(!after.includes(fakeKey));
  assert.equal((await stat(newFile)).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(dir), [hash(nextToken) + '.json']);
  assert.equal(await store.rotate('bogus'), null);
  // A corrupted source must not produce a new usable file or remove the source.
  const third = store.issueToken();
  await store.save(third, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true });
  await writeFile(pathOf(dir, third), '{');
  await assert.rejects(store.rotate(third), unavailable(fakeKey));
  assert.equal((await readdir(dir)).length, 2);
});

test('model-store: symlinks at a record path cannot expose targets or survive overwrite/remove', async t => {
  const root = await freshRoot(t);
  const dir = join(root, 'model-configs');
  const victim = join(root, 'victim.txt');
  await writeFile(victim, 'outside-file');
  await mkdir(dir, { mode: 0o700 });
  const store = createModelStore({ dir, key: masterKey });
  const token = store.issueToken();
  const recPath = pathOf(dir, token);
  await symlink(victim, recPath);
  await assert.rejects(store.get(token), unavailable());
  assert.equal(await readFile(victim, 'utf8'), 'outside-file');
  // save replaces the symlink entry with a regular 0600 file; the target is untouched.
  await store.save(token, { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true });
  assert.equal(await readFile(victim, 'utf8'), 'outside-file');
  assert.equal((await lstat(recPath)).isSymbolicLink(), false);
  assert.equal((await lstat(recPath)).mode & 0o777, 0o600);
  await rm(recPath);
  await symlink(victim, recPath);
  assert.equal(await store.remove(token), true);
  assert.equal(await readFile(victim, 'utf8'), 'outside-file');
  await assert.rejects(lstat(recPath), err => err.code === 'ENOENT');
});

test('model-policy: provider allowlist, no baseUrl override or env fallback, local-only gates', () => {
  assert.equal(validModelName('deepseek-chat'), true);
  assert.equal(validModelName('x'.repeat(96)), true);
  assert.equal(validModelName('x'.repeat(97)), false);
  assert.equal(validModelName('-x'), false);
  assert.equal(validModelName('bad model'), false);
  assert.equal(validModelName(123), false);
  assert.equal(validModelKey('sk-test-FAKE'), true);
  assert.equal(validModelKey('x'.repeat(512)), true);
  assert.equal(validModelKey('x'.repeat(513)), false);
  assert.equal(validModelKey('has space'), false);
  assert.equal(validModelKey('non-ascii-é'), false);
  assert.equal(validModelKey(123), false);
  const publicProviders = publicModelProviders();
  assert.equal(publicProviders.length, MODEL_PROVIDERS.length);
  assert.deepEqual(publicProviders.find(p => p.id === 'custom'), { id: 'custom', name: '自定义（OpenAI 兼容）', model: '' });
  for (const provider of publicProviders) {
    assert.deepEqual(Object.keys(provider).sort(), ['id', 'model', 'name']);
    assert.ok(!('baseUrl' in provider));
  }
  const good = { source: 'personal', provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey };
  assert.equal(requestModel(null, { local: false, secure: true }), null);
  assert.equal(requestModel({ source: 'rules' }, { local: false, secure: true }), null);
  assert.deepEqual(requestModel(good, { local: false, secure: true }), {
    source: 'personal', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', apiKey: fakeKey,
  });
  assert.throws(() => requestModel(good, { local: false, secure: false }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...good, baseUrl: 'https://evil.example/v1' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...good, provider: 'evil' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...good, model: 'bad model' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...good, apiKey: 'has space' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ source: 'server' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  // Invalid personal input must not fall back to a server-side env model, even locally.
  assert.throws(() => requestModel({ source: 'personal', provider: 'deepseek', model: 'deepseek-chat' }, { local: true, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.equal(personalConfigFromSaved(null), null);
  assert.equal(personalConfigFromSaved({ active: false, provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey }), null);
  assert.equal(personalConfigFromSaved({ active: true, provider: 'evil', model: 'deepseek-chat', apiKey: fakeKey }), null);
  assert.equal(personalConfigFromSaved({ active: true, provider: 'deepseek', model: 'bad model', apiKey: fakeKey }), null);
  assert.equal(personalConfigFromSaved({ active: true, provider: 'deepseek', model: 'deepseek-chat', apiKey: 'has space' }), null);
  assert.deepEqual(personalConfigFromSaved({ active: true, provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, baseUrl: 'https://evil.example/v1' }), {
    source: 'personal', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', apiKey: fakeKey,
  });
  const edgeStatus = modelStatus({ local: false, secure: true });
  assert.equal(edgeStatus.enabled, false);
  assert.equal(edgeStatus.local, false);
  assert.equal(edgeStatus.model, null);
  assert.equal(edgeStatus.endpoint, null);
  assert.equal(edgeStatus.providers.length, 4);
  assert.deepEqual(modelStatus({ local: false, secure: false }).providers, []);
  const req = (over = {}) => ({ socket: { remoteAddress: '127.0.0.1' }, headers: {}, ...over });
  const localUrl = new URL('http://127.0.0.1:8080/api/ai/status');
  assert.deepEqual(localAccess(req(), '127.0.0.1', localUrl), { local: true, secure: true });
  assert.deepEqual(localAccess(req(), '0.0.0.0', localUrl), { local: false, secure: false });
  assert.deepEqual(localAccess(req({ headers: { forwarded: 'for=127.0.0.1' } }), '127.0.0.1', localUrl), { local: false, secure: false });
  assert.deepEqual(localAccess(req({ headers: { 'x-forwarded-for': '127.0.0.1' } }), '127.0.0.1', localUrl), { local: false, secure: false });
  assert.deepEqual(localAccess(req({ socket: { remoteAddress: '203.0.113.9' } }), '127.0.0.1', localUrl), { local: false, secure: false });
  assert.deepEqual(localAccess(req(), '127.0.0.1', new URL('http://evil.example/')), { local: false, secure: false });
  assert.deepEqual(localAccess(req({ socket: { remoteAddress: '::1' } }), '::1', new URL('http://[::1]:8080/')), { local: true, secure: true });
});

test('model-policy: custom provider requires explicit validated baseUrl and stays fixed-provider compatible', async () => {
  const explicit = {
    source: 'personal', provider: 'custom', model: 'my-model', apiKey: fakeKey,
    baseUrl: 'https://api.example.com/v1/chat/completions/',
  };
  const cfg = requestModel(explicit, { local: false, secure: true });
  assert.equal(cfg.source, 'personal');
  assert.equal(cfg.baseUrl, 'https://api.example.com/v1');
  assert.equal(cfg.model, 'my-model');
  assert.equal(cfg.apiKey, fakeKey);
  assert.equal(cfg.custom, true);
  assert.equal(typeof cfg.fetchImpl, 'function');
  // The custom config's fetchImpl is URL-locked to the canonical endpoint.
  await assert.rejects(cfg.fetchImpl('https://api.example.com/v1/models', { method: 'POST' }), err => err.code === 'INVALID_ENDPOINT');
  assert.throws(() => requestModel(explicit, { local: false, secure: false }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel(explicit, { local: true, secure: false }), err => err.code === 'INVALID_MODEL');

  const { baseUrl: omittedBaseUrl, ...withoutBaseUrl } = explicit;
  void omittedBaseUrl;
  assert.throws(() => requestModel(withoutBaseUrl, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  for (const badBase of [undefined, null, 123, '', 'http://api.example.com/v1', 'https://user:pass@api.example.com/v1', 'https://api.example.com/v1?x=1', 'https://api.example.com/v1#x', 'https://api.example.com/v1/../admin']) {
    assert.throws(() => requestModel({ ...explicit, baseUrl: badBase }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL', String(badBase));
  }
  assert.throws(() => requestModel({ ...explicit, model: 'bad model' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...explicit, model: 123 }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...explicit, apiKey: 'has space' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ ...explicit, apiKey: 'x'.repeat(513) }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  for (const injected of ['fetchImpl', 'fetch', 'lookup', 'requestTransport', 'agent', 'headers', 'evil']) {
    assert.throws(
      () => requestModel({ ...explicit, [injected]: injected === 'lookup' ? () => [] : () => {} }, { local: false, secure: true }),
      err => err.code === 'INVALID_MODEL',
      injected,
    );
  }

  // Loopback plain HTTP is only accepted in local mode; non-local rejects it.
  const localExplicit = { ...explicit, baseUrl: 'http://127.0.0.1:8080/v1/' };
  assert.throws(() => requestModel(localExplicit, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  const localCfg = requestModel(localExplicit, { local: true, secure: true });
  assert.equal(localCfg.baseUrl, 'http://127.0.0.1:8080/v1');
  assert.equal(localCfg.custom, true);
  assert.equal(typeof localCfg.fetchImpl, 'function');
  assert.throws(() => requestModel({ ...explicit, baseUrl: 'http://10.0.0.1/v1' }, { local: true, secure: true }), err => err.code === 'INVALID_MODEL');

  // Fixed providers keep their original shape and still reject any baseUrl override.
  const fixed = requestModel({ source: 'personal', provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey }, { local: true, secure: true });
  assert.deepEqual(fixed, { source: 'personal', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', apiKey: fakeKey });
  assert.equal('fetchImpl' in fixed, false);
  assert.equal('custom' in fixed, false);
  assert.throws(() => requestModel({ ...explicit, provider: 'deepseek' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');
  assert.throws(() => requestModel({ source: 'personal', provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, baseUrl: 'https://api.example.com/v1' }, { local: false, secure: true }), err => err.code === 'INVALID_MODEL');

  const saved = { active: true, provider: 'custom', baseUrl: 'https://api.example.com/v1/chat/completions/', model: 'my-model', apiKey: fakeKey };
  const fromSaved = personalConfigFromSaved(saved);
  assert.equal(fromSaved.source, 'personal');
  assert.equal(fromSaved.baseUrl, 'https://api.example.com/v1');
  assert.equal(fromSaved.model, 'my-model');
  assert.equal(fromSaved.apiKey, fakeKey);
  assert.equal(fromSaved.custom, true);
  assert.equal(typeof fromSaved.fetchImpl, 'function');
  assert.equal(personalConfigFromSaved({ ...saved, active: false }), null);
  assert.equal(personalConfigFromSaved({ ...saved, baseUrl: 'http://127.0.0.1:8080/v1' }), null);
  const fromLocalSaved = personalConfigFromSaved({ ...saved, baseUrl: 'http://127.0.0.1:8080/v1/' }, { allowLocal: true });
  assert.equal(fromLocalSaved.baseUrl, 'http://127.0.0.1:8080/v1');
  assert.equal(fromLocalSaved.custom, true);
  assert.equal(typeof fromLocalSaved.fetchImpl, 'function');
  for (const badSaved of [
    { ...saved, baseUrl: undefined },
    { ...saved, baseUrl: '' },
    { ...saved, baseUrl: 123 },
    { ...saved, baseUrl: 'ftp://api.example.com/v1' },
    { ...saved, baseUrl: 'https://user:pass@api.example.com/v1' },
    { ...saved, baseUrl: 'https://api.example.com/v1?x=1' },
    { ...saved, baseUrl: 'http://api.example.com/v1' },
    { ...saved, model: 'bad model' },
    { ...saved, apiKey: 'has space' },
  ]) {
    assert.equal(personalConfigFromSaved(badSaved), null);
  }
  assert.equal(personalConfigFromSaved({ ...saved, baseUrl: 'http://api.example.com/v1' }, { allowLocal: true }), null);
  assert.equal(personalConfigFromSaved({ ...saved, baseUrl: 'http://10.0.0.1/v1' }, { allowLocal: true }), null);
  const fixedSaved = personalConfigFromSaved({ active: true, provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, baseUrl: 'https://evil.example/v1' });
  assert.deepEqual(fixedSaved, { source: 'personal', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat', apiKey: fakeKey });
  assert.equal('fetchImpl' in fixedSaved, false);
  assert.equal('custom' in fixedSaved, false);
});

test('model-store: custom provider baseUrl is encrypted and structurally validated on save and decode', async t => {
  const root = await freshRoot(t);
  const dir = join(root, 'model-configs');
  const store = createModelStore({ dir, key: masterKey });
  const token = store.issueToken();
  const customUrl = 'https://api.example.com/v1';
  const saved = await store.save(token, { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: customUrl, active: true });
  assert.equal(saved.provider, 'custom');
  assert.equal(saved.baseUrl, customUrl);
  assert.equal(saved.model, 'custom-model');
  assert.equal(saved.active, true);
  const raw = await readFile(pathOf(dir, token), 'utf8');
  for (const needle of [fakeKey, customUrl, 'api.example.com', 'custom-model', 'custom']) {
    assert.ok(!raw.includes(needle), needle);
  }
  const loaded = await store.get(token);
  assert.deepEqual({
    provider: loaded.provider, model: loaded.model, apiKey: loaded.apiKey, baseUrl: loaded.baseUrl, active: loaded.active,
  }, { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: customUrl, active: true });

  const nextToken = await store.rotate(token);
  assert.notEqual(nextToken, token);
  const rotated = await store.get(nextToken);
  assert.equal(rotated.baseUrl, customUrl);
  assert.equal(rotated.apiKey, fakeKey);
  const rotatedRaw = await readFile(pathOf(dir, nextToken), 'utf8');
  for (const needle of [fakeKey, customUrl, 'api.example.com', 'custom-model']) {
    assert.ok(!rotatedRaw.includes(needle), needle);
  }

  const badToken = store.issueToken();
  const badConfigs = [
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: '' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 123 },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'ftp://api.example.com/v1' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'not a url' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: ' https://api.example.com/v1' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'https://api.example.com/v1 ' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'https://api.example.com/v 1' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'https://api.example.com/v1\n' },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'https://api.example.com/' + 'a'.repeat(500) },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, baseUrl: customUrl },
    { provider: 'openai', model: 'gpt-4o-mini', apiKey: fakeKey, baseUrl: customUrl },
    { provider: 'qwen', model: 'qwen-plus', apiKey: fakeKey, baseUrl: customUrl },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, baseUrl: undefined },
  ];
  for (const bad of badConfigs) await assert.rejects(store.save(badToken, bad), invalid(fakeKey));
  await assert.rejects(stat(pathOf(dir, badToken)), err => err.code === 'ENOENT');

  // Structural storage accepts plain HTTP loopback (strict policy decides usage later).
  const localToken = store.issueToken();
  const httpSaved = await store.save(localToken, { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'http://127.0.0.1:8080/v1' });
  assert.equal(httpSaved.baseUrl, 'http://127.0.0.1:8080/v1');
  assert.equal((await store.get(localToken)).baseUrl, 'http://127.0.0.1:8080/v1');

  const writeCrafted = async payload => {
    const craftedToken = store.issueToken();
    const id = hash(craftedToken);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', Buffer.from(masterKey, 'hex'), iv);
    cipher.setAAD(Buffer.from(id, 'utf8'));
    const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
    const record = {
      version: 1, alg: 'aes-256-gcm', iv: iv.toString('base64url'),
      tag: cipher.getAuthTag().toString('base64url'), data: data.toString('base64url'),
    };
    await writeFile(pathOf(dir, craftedToken), JSON.stringify(record), { mode: 0o600 });
    return craftedToken;
  };
  const now = new Date().toISOString();
  const validCustom = await writeCrafted({ provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: customUrl, active: true, updatedAt: now });
  assert.equal((await store.get(validCustom)).baseUrl, customUrl);
  const validFixed = await writeCrafted({ provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, active: true, updatedAt: now });
  assert.equal((await store.get(validFixed)).provider, 'deepseek');
  for (const crafted of [
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, active: true, updatedAt: now },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: '', active: true, updatedAt: now },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 123, active: true, updatedAt: now },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'ftp://api.example.com/v1', active: true, updatedAt: now },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'https://api.example.com/v 1', active: true, updatedAt: now },
    { provider: 'custom', model: 'custom-model', apiKey: fakeKey, baseUrl: 'https://api.example.com/' + 'a'.repeat(500), active: true, updatedAt: now },
    { provider: 'deepseek', model: 'deepseek-chat', apiKey: fakeKey, baseUrl: customUrl, active: true, updatedAt: now },
  ]) {
    const craftedToken = await writeCrafted(crafted);
    await assert.rejects(store.get(craftedToken), unavailable(fakeKey));
  }
});
