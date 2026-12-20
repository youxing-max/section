// Security and lifecycle tests for the SQLite account/session store.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  MAX_SESSIONS_PER_USER,
  createAccountStore,
  hashPassword,
  normalizeUsername,
  verifyPassword,
} from '../lib/account-store.mjs';

const PASSWORD = 'correct horse battery staple';
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HASH_RE = /^scrypt\$16384\$8\$1\$([A-Za-z0-9_-]{22})\$([A-Za-z0-9_-]{86})$/;
const DAY_MS = 24 * 60 * 60 * 1000;
const STORAGE_MESSAGE = '账号存储暂不可用。';
const CREDENTIALS_MESSAGE = '用户名或密码错误。';

async function tempContext(t) {
  const root = await mkdtemp(join(tmpdir(), 'shipcheck-account-store-'));
  const stores = [];
  t.after(async () => {
    for (const store of stores.reverse()) await store.close().catch(() => {});
    await rm(root, { recursive: true, force: true });
  });
  return {
    root,
    track(store) { stores.push(store); return store; },
  };
}

function openStore(ctx, overrides = {}) {
  const { file = join(ctx.root, 'state', 'accounts.sqlite'), ...rest } = overrides;
  const store = ctx.track(createAccountStore({ file, ...rest }));
  return { store, file, dir: dirname(file) };
}

function hasCode(code, message) {
  return error => {
    assert.ok(error instanceof Error);
    assert.equal(error.code, code);
    if (message !== undefined) assert.equal(error.message, message);
    return true;
  };
}

const rejectsCode = (promise, code, message) => assert.rejects(promise, hasCode(code, message));
const rejectsStorage = promise => assert.rejects(promise, error => {
  hasCode('AUTH_STORAGE_UNAVAILABLE', STORAGE_MESSAGE)(error);
  assert.equal(error.cause, undefined);
  return true;
});

async function readUsersAndSessions(file) {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    return {
      users: db.prepare('SELECT id, username, password_hash, created FROM users').all(),
      sessions: db.prepare('SELECT token_hash, user_id, created, expires FROM sessions').all(),
    };
  } finally {
    db.close();
  }
}

const sha256 = value => createHash('sha256').update(value, 'utf8').digest('hex');
const delayTick = () => new Promise(resolve => setImmediate(resolve));

test('account-store: permissions, hashed-only secrets, lifecycle, and tampered tokens', async t => {
  const ctx = await tempContext(t);
  const { store, file, dir } = openStore(ctx);
  await store.init();

  assert.equal((await stat(dir)).mode & 0o777, 0o700);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  const before = Date.now();
  const registered = await store.register({ username: '  Alice.Dev  ', password: PASSWORD });

  assert.deepEqual(Object.keys(registered).sort(), ['token', 'user']);
  assert.deepEqual(Object.keys(registered.user).sort(), ['id', 'username']);
  assert.equal(registered.user.username, 'alice.dev');
  assert.match(registered.user.id, UUID_RE);
  assert.match(registered.token, TOKEN_RE);
  assert.equal(Buffer.from(registered.token, 'base64url').length, 32);
  assert.deepEqual(await store.authenticate(registered.token), { id: registered.user.id, username: 'alice.dev' });
  assert.deepEqual(Object.keys(await store.authenticate(registered.token)).sort(), ['id', 'username']);

  const bob = await store.register({ username: 'Bob', password: PASSWORD });
  const after = Date.now();
  assert.notEqual(bob.user.id, registered.user.id);
  assert.notEqual(bob.token, registered.token);

  for (const name of await readdir(dir)) {
    const info = await stat(join(dir, name));
    if (info.isFile()) assert.equal(info.mode & 0o777, 0o600, name + ' must be 0600');
  }

  const { users, sessions } = await readUsersAndSessions(file);
  assert.equal(users.length, 2);
  assert.equal(sessions.length, 2);
  const byName = new Map(users.map(user => [user.username, user]));
  assert.deepEqual([...byName.keys()].sort(), ['alice.dev', 'bob']);
  for (const user of users) {
    const match = HASH_RE.exec(user.password_hash);
    assert.ok(match, 'scrypt parameters and salt/hash must be encoded in the stored hash');
    assert.equal(Buffer.from(match[1], 'base64url').length, 16);
    assert.equal(Buffer.from(match[2], 'base64url').length, 64);
    assert.ok(!user.password_hash.includes(PASSWORD));
    assert.equal(user.username, user.username.toLowerCase());
    assert.ok(user.created >= before && user.created <= after);
    assert.equal(await verifyPassword(PASSWORD, user.password_hash), true);
    assert.equal(await verifyPassword(PASSWORD + 'x', user.password_hash), false);
  }
  assert.notEqual(byName.get('alice.dev').password_hash, byName.get('bob').password_hash, 'salts must differ');
  for (const session of sessions) {
    assert.match(session.token_hash, /^[a-f0-9]{64}$/);
    assert.equal(session.expires - session.created, 30 * DAY_MS);
    assert.ok(session.created >= before && session.created <= after);
    for (const token of [registered.token, bob.token]) {
      assert.notEqual(session.token_hash, token);
      assert.ok(!Object.values(session).map(String).join('|').includes(token));
    }
  }
  assert.ok(sessions.some(session => session.token_hash === sha256(registered.token) && session.user_id === registered.user.id));
  assert.ok(sessions.some(session => session.token_hash === sha256(bob.token) && session.user_id === bob.user.id));

  // Raw database, WAL, and SHM bytes must never contain the plaintext password or bearer token.
  for (const name of await readdir(dir)) {
    const raw = await readFile(join(dir, name));
    for (const secret of [PASSWORD, registered.token, bob.token]) {
      assert.equal(raw.includes(Buffer.from(secret, 'utf8')), false, name + ' leaked a plaintext secret');
    }
  }

  const loggedIn = await store.login({ username: ' ALICE.DEV ', password: PASSWORD });
  assert.deepEqual(Object.keys(loggedIn).sort(), ['token', 'user']);
  assert.deepEqual(loggedIn.user, registered.user);
  assert.match(loggedIn.token, TOKEN_RE);
  assert.notEqual(loggedIn.token, registered.token);
  assert.deepEqual(await store.authenticate(loggedIn.token), registered.user);
  assert.deepEqual(await store.authenticate(registered.token), registered.user);

  const tampered = (loggedIn.token[0] === 'A' ? 'B' : 'A') + loggedIn.token.slice(1);
  const invalidTokens = [
    '', null, undefined, 0, 123, {}, [], 'x'.repeat(42), 'x'.repeat(44),
    tampered, loggedIn.token.slice(0, -1), loggedIn.token + 'A', loggedIn.token.slice(0, -1) + '=',
    loggedIn.token.slice(0, 21) + '.' + loggedIn.token.slice(22),
  ];
  for (const token of invalidTokens) {
    assert.equal(await store.authenticate(token), null);
    assert.equal(await store.logout(token), false);
  }
  assert.deepEqual(await store.authenticate(loggedIn.token), registered.user, 'tampered attempts must not revoke a valid session');

  assert.equal(await store.logout(loggedIn.token), true);
  assert.equal(await store.logout(loggedIn.token), false);
  assert.equal(await store.authenticate(loggedIn.token), null);
  assert.deepEqual(await store.authenticate(registered.token), registered.user, 'logout revokes only the current session');
  assert.deepEqual(await store.authenticate(bob.token), bob.user);
  assert.equal(await store.logout(registered.token), true);
  assert.equal(await store.authenticate(registered.token), null);
});

test('account-store: registration input validation and case-insensitive duplicate usernames', async t => {
  const ctx = await tempContext(t);
  const { store, file } = openStore(ctx);
  await store.init();

  const badUsernames = [
    undefined, null, 42, true, {}, [], '', 'ab', '  ab  ', 'a'.repeat(33), '.abc', '_abc', '-abc',
    'ab c', 'ab\tc', 'ab\nc', 'abc@def', 'abc/def', 'abc:def', '用户名abc', 'álice',
  ];
  for (const username of badUsernames) {
    await assert.rejects(store.register({ username, password: PASSWORD }), error => {
      hasCode('INVALID_USERNAME', '用户名格式无效。')(error);
      assert.ok(!error.message.includes(PASSWORD));
      return true;
    });
  }
  for (const input of [undefined, null, 'alice', 42, []]) {
    await rejectsCode(store.register(input), 'INVALID_USERNAME', '用户名格式无效。');
  }

  const badPasswords = [
    '', 'short', 'x'.repeat(9), 'x'.repeat(129), null, undefined, 1234567890, ['x'.repeat(10)], { length: 10 },
  ];
  for (const password of badPasswords) {
    await assert.rejects(store.register({ username: 'validname', password }), error => {
      hasCode('WEAK_PASSWORD', '密码长度须为 10 至 128 个字符。')(error);
      if (typeof password === 'string' && password) assert.ok(!error.message.includes(password));
      return true;
    });
  }
  // Username validation runs before password validation.
  await rejectsCode(store.register({ username: '!', password: 'short' }), 'INVALID_USERNAME');

  const { users } = await readUsersAndSessions(file);
  assert.equal(users.length, 0, 'invalid registrations must not create rows');

  const min = await store.register({ username: 'abc', password: 'x'.repeat(10) });
  assert.equal(min.user.username, 'abc');
  const max = await store.register({ username: 'A'.repeat(32), password: 'p'.repeat(128) });
  assert.equal(max.user.username, 'a'.repeat(32));
  assert.deepEqual((await store.login({ username: 'A'.repeat(32), password: 'p'.repeat(128) })).user, max.user);
  const punctuation = await store.register({ username: 'User_Name.01-x', password: PASSWORD });
  assert.equal(punctuation.user.username, 'user_name.01-x');
  assert.deepEqual((await store.login({ username: '  USER_NAME.01-X  ', password: PASSWORD })).user, punctuation.user);

  for (const duplicate of ['user_name.01-x', 'USER_NAME.01-X', '  user_name.01-X  ']) {
    await rejectsCode(store.register({ username: duplicate, password: 'another valid password' }), 'USERNAME_TAKEN', '用户名已被占用。');
  }
  const { users: after } = await readUsersAndSessions(file);
  assert.equal(after.length, 3);
});

test('account-store: login failures are uniform and scrypt work stays asynchronous', async t => {
  const ctx = await tempContext(t);
  const { store, file } = openStore(ctx);
  await store.init();
  const registered = await store.register({ username: 'Alice', password: PASSWORD });

  let ticks = 0;
  const timer = setInterval(() => { ticks += 1; }, 1);
  try {
    const wrongStarted = performance.now();
    await assert.rejects(store.login({ username: 'alice', password: 'totally wrong password' }), error => {
      hasCode('INVALID_CREDENTIALS', CREDENTIALS_MESSAGE)(error);
      return true;
    });
    assert.ok(performance.now() - wrongStarted >= 1, 'wrong-password check should perform scrypt');

    // Unknown accounts and malformed credential inputs share one opaque error shape,
    // and the unknown-account path still spends one asynchronous scrypt derivation.
    const unknownStarted = performance.now();
    await assert.rejects(store.login({ username: 'nobody_here', password: 'totally wrong password' }), error => {
      hasCode('INVALID_CREDENTIALS', CREDENTIALS_MESSAGE)(error);
      return true;
    });
    assert.ok(performance.now() - unknownStarted >= 1, 'unknown-account dummy scrypt should run');

    for (const credential of [
      { username: 'ab', password: PASSWORD },
      { username: '.bad', password: PASSWORD },
      { username: 'bad name', password: PASSWORD },
      { username: null, password: PASSWORD },
      { username: 123, password: PASSWORD },
      { username: 'alice', password: '' },
      { username: 'alice', password: 'short' },
      { username: 'alice', password: 'x'.repeat(129) },
      { username: 'alice', password: null },
      { username: 'alice', password: 1234567890 },
      { username: 'nobody_here', password: 'short' },
      undefined, null, 'alice', [], {},
    ]) {
      await assert.rejects(store.login(credential), hasCode('INVALID_CREDENTIALS', CREDENTIALS_MESSAGE));
    }
    assert.ok(ticks > 0, 'timers must tick while login scrypt work is pending');
  } finally {
    clearInterval(timer);
  }

  const { sessions, users } = await readUsersAndSessions(file);
  assert.equal(users.length, 1);
  assert.equal(sessions.length, 1, 'failed logins must not create sessions');
  assert.deepEqual(await store.authenticate(registered.token), registered.user);

  let registerTicks = 0;
  const registerTimer = setInterval(() => { registerTicks += 1; }, 1);
  try {
    await store.register({ username: 'Bob', password: PASSWORD });
    assert.ok(registerTicks > 0, 'timers must tick while register scrypt work is pending');
  } finally {
    clearInterval(registerTimer);
  }

  // A pending login must not settle synchronously before the event loop can run.
  const pending = store.login({ username: 'nobody_here', password: 'another wrong password' });
  let settled = false;
  pending.then(() => { settled = true; }, () => { settled = true; });
  await delayTick();
  await assert.rejects(pending, hasCode('INVALID_CREDENTIALS'));
  assert.equal(settled, true);
});

test('account-store: injected UTC epoch-ms clock controls expiry and expired sessions are pruned', async t => {
  const ctx = await tempContext(t);
  let clock = Date.UTC(2026, 0, 2, 3, 4, 5, 678);
  const ttl = 5_000;
  const { store, file } = openStore(ctx, { now: () => clock, sessionTtlMs: ttl });
  await store.init();

  const registered = await store.register({ username: 'alice', password: PASSWORD });
  let state = await readUsersAndSessions(file);
  assert.equal(state.users[0].created, clock);
  assert.equal(state.sessions[0].created, clock);
  assert.equal(state.sessions[0].expires, clock + ttl);
  assert.notEqual(await store.authenticate(registered.token), null);

  clock += ttl - 1;
  assert.deepEqual(await store.authenticate(registered.token), registered.user);
  clock += 1;
  assert.equal(await store.authenticate(registered.token), null, 'session is invalid exactly at expires');

  const loggedIn = await store.login({ username: 'alice', password: PASSWORD });
  assert.deepEqual(await store.authenticate(loggedIn.token), registered.user);
  state = await readUsersAndSessions(file);
  assert.equal(state.sessions.length, 1, 'expired sessions are removed when a new session is issued');
  assert.equal(state.sessions[0].created, clock);
  assert.equal(state.sessions[0].expires, clock + ttl);

  clock += ttl;
  assert.equal(await store.authenticate(loggedIn.token), null);
});

test('account-store: init/close idempotency and restart persistence', async t => {
  const ctx = await tempContext(t);
  const file = join(ctx.root, 'persist', 'accounts.sqlite');
  const first = ctx.track(createAccountStore({ file }));

  await Promise.all([first.init(), first.init()]);
  await first.init();
  const registered = await first.register({ username: 'Alice', password: PASSWORD });
  const loggedIn = await first.login({ username: 'ALICE', password: PASSWORD });
  const plainAgain = await first.login({ username: 'alice', password: PASSWORD });
  assert.equal(await first.logout(plainAgain.token), true);

  await first.close();
  await first.close();
  await rejectsStorage(first.register({ username: 'carol', password: PASSWORD }));
  await rejectsStorage(first.login({ username: 'alice', password: PASSWORD }));
  await rejectsStorage(first.authenticate(registered.token));
  await rejectsStorage(first.logout(registered.token));

  // The same instance may safely reopen after close.
  await first.init();
  assert.deepEqual(await first.authenticate(registered.token), registered.user);
  await first.close();

  // An external permission broadening is corrected on the next init.
  await chmod(file, 0o644);
  const second = ctx.track(createAccountStore({ file }));
  await second.init();
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  for (const name of await readdir(dirname(file))) {
    const info = await stat(join(dirname(file), name));
    if (info.isFile()) assert.equal(info.mode & 0o777, 0o600, name);
  }
  assert.deepEqual(await second.authenticate(registered.token), registered.user);
  assert.deepEqual(await second.authenticate(loggedIn.token), registered.user);
  const again = await second.login({ username: 'alice', password: PASSWORD });
  assert.deepEqual(again.user, registered.user);
  await rejectsCode(second.register({ username: 'ALICE', password: PASSWORD }), 'USERNAME_TAKEN');
  await second.close();

  const third = ctx.track(createAccountStore({ file }));
  await third.init();
  assert.deepEqual(await third.authenticate(again.token), registered.user);
  await third.close();
  await third.close();

  // Closing an unopened store is a no-op and must not create storage.
  const unopenedFile = join(ctx.root, 'never-created', 'accounts.sqlite');
  const unopened = ctx.track(createAccountStore({ file: unopenedFile }));
  await unopened.close();
  await unopened.close();
  await assert.rejects(stat(dirname(unopenedFile)), error => error.code === 'ENOENT');

  // Interleaved init/close calls complete in call order, leaving the final init active.
  const queued = ctx.track(createAccountStore({ file: join(ctx.root, 'queued', 'accounts.sqlite') }));
  await Promise.all([queued.init(), queued.close(), queued.init()]);
  const queuedUser = await queued.register({ username: 'queued', password: PASSWORD });
  assert.match(queuedUser.token, TOKEN_RE);
  assert.deepEqual(await queued.authenticate(queuedUser.token), queuedUser.user);
  await queued.close();
  await rejectsStorage(queued.authenticate(queuedUser.token));
});

test('account-store: maxUsers closes registration and concurrent attempts cannot overshoot', async t => {
  const ctx = await tempContext(t);
  const limited = openStore(ctx, { maxUsers: 2 });
  await limited.store.init();
  const one = await limited.store.register({ username: 'one', password: PASSWORD });
  const two = await limited.store.register({ username: 'two', password: PASSWORD });
  await rejectsCode(limited.store.register({ username: 'three', password: PASSWORD }), 'REGISTRATION_CLOSED', '注册已关闭。');
  await rejectsCode(limited.store.register({ username: 'ONE', password: PASSWORD }), 'USERNAME_TAKEN');
  assert.deepEqual((await limited.store.login({ username: 'one', password: PASSWORD })).user, one.user);
  assert.deepEqual((await limited.store.login({ username: 'two', password: PASSWORD })).user, two.user);
  let state = await readUsersAndSessions(limited.file);
  assert.deepEqual(state.users.map(user => user.username).sort(), ['one', 'two']);

  const concurrent = openStore(ctx, { file: join(ctx.root, 'concurrent', 'accounts.sqlite'), maxUsers: 1 });
  await concurrent.store.init();
  const results = await Promise.allSettled([
    concurrent.store.register({ username: 'first', password: PASSWORD }),
    concurrent.store.register({ username: 'second', password: PASSWORD }),
  ]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  const failures = results.filter(result => result.status === 'rejected');
  assert.equal(failures.length, 1);
  hasCode('REGISTRATION_CLOSED')(failures[0].reason);
  state = await readUsersAndSessions(concurrent.file);
  assert.equal(state.users.length, 1);
  assert.equal(state.sessions.length, 1);

  const names = openStore(ctx, { file: join(ctx.root, 'race-names', 'accounts.sqlite'), maxUsers: 5 });
  await names.store.init();
  const raced = await Promise.allSettled([
    names.store.register({ username: 'RaceName', password: PASSWORD }),
    names.store.register({ username: 'racename', password: PASSWORD }),
  ]);
  assert.equal(raced.filter(result => result.status === 'fulfilled').length, 1);
  const losses = raced.filter(result => result.status === 'rejected');
  assert.equal(losses.length, 1);
  assert.equal(losses[0].reason.code, 'USERNAME_TAKEN');
  state = await readUsersAndSessions(names.file);
  assert.equal(state.users.length, 1);
  assert.equal(state.sessions.length, 1);
});

test('account-store: at most 20 sessions per user, pruning oldest and expired independently', async t => {
  const ctx = await tempContext(t);
  let clock = 1_800_000_000_000;
  const ttl = 10_000;
  const { store, file } = openStore(ctx, { now: () => clock, sessionTtlMs: ttl });
  await store.init();
  assert.equal(MAX_SESSIONS_PER_USER, 20);

  const alice = await store.register({ username: 'alice', password: PASSWORD });
  const bob = await store.register({ username: 'bob', password: PASSWORD });
  const tokens = [alice.token];
  for (let index = 0; index < 24; index += 1) {
    clock += 100;
    tokens.push((await store.login({ username: 'alice', password: PASSWORD })).token);
  }
  assert.equal(tokens.length, 25);
  let state = await readUsersAndSessions(file);
  const aliceRows = state.sessions.filter(session => session.user_id === alice.user.id);
  assert.equal(aliceRows.length, MAX_SESSIONS_PER_USER);
  assert.equal(new Set(aliceRows.map(session => session.token_hash)).size, 20);
  const keptHashes = new Set(aliceRows.map(session => session.token_hash));
  for (const token of tokens.slice(-20)) assert.ok(keptHashes.has(sha256(token)));
  for (const token of tokens.slice(0, 5)) assert.ok(!keptHashes.has(sha256(token)));

  for (let index = 0; index < tokens.length; index += 1) {
    const authenticated = await store.authenticate(tokens[index]);
    if (index < tokens.length - MAX_SESSIONS_PER_USER) {
      assert.equal(authenticated, null, 'pruned token ' + index + ' must be invalid');
    } else {
      assert.deepEqual(authenticated, alice.user, 'newest token ' + index + ' must remain valid');
    }
  }
  assert.deepEqual(await store.authenticate(bob.token), bob.user, 'another user is not pruned by alice logins');
  assert.equal(state.sessions.filter(session => session.user_id === bob.user.id).length, 1);

  // Advance beyond every TTL: authentication fails closed and the next login removes expired rows.
  clock += ttl;
  assert.equal(await store.authenticate(tokens.at(-1)), null);
  assert.equal(await store.authenticate(bob.token), null);
  const renewed = await store.login({ username: 'alice', password: PASSWORD });
  assert.deepEqual(await store.authenticate(renewed.token), alice.user);
  state = await readUsersAndSessions(file);
  assert.equal(state.sessions.filter(session => session.user_id === alice.user.id).length, 1);
  const bobRenewed = await store.login({ username: 'bob', password: PASSWORD });
  assert.deepEqual(await store.authenticate(bobRenewed.token), bob.user);
  state = await readUsersAndSessions(file);
  assert.equal(state.sessions.filter(session => session.user_id === bob.user.id).length, 1);
});

test('account-store: SQLite/filesystem failures map to one generic AUTH_STORAGE_UNAVAILABLE error', async t => {
  const ctx = await tempContext(t);
  const isStorageError = error => {
    hasCode('AUTH_STORAGE_UNAVAILABLE', STORAGE_MESSAGE)(error);
    for (const leak of ['SQLITE', 'ENOTDIR', 'EISDIR', 'EACCES', 'database', ctx.root, 'blocked']) {
      assert.ok(!error.message.includes(leak), 'error message leaked ' + leak);
    }
    assert.equal(error.cause, undefined);
    return true;
  };

  const blockedPath = join(ctx.root, 'blocked');
  await writeFile(blockedPath, 'not a directory');
  const blocked = ctx.track(createAccountStore({ file: join(blockedPath, 'accounts.sqlite') }));
  await assert.rejects(blocked.init(), isStorageError);
  await rejectsStorage(blocked.register({ username: 'alice', password: PASSWORD }));
  await rejectsStorage(blocked.login({ username: 'alice', password: PASSWORD }));
  await rejectsStorage(blocked.authenticate('x'.repeat(43)));
  await rejectsStorage(blocked.logout('x'.repeat(43)));
  await blocked.close();
  await blocked.close();

  const fileIsDir = join(ctx.root, 'accounts.sqlite');
  await mkdir(fileIsDir, { mode: 0o700 });
  const dirStore = ctx.track(createAccountStore({ file: fileIsDir }));
  await assert.rejects(dirStore.init(), isStorageError);
  await dirStore.close();

  const corruptFile = join(ctx.root, 'corrupt.sqlite');
  await writeFile(corruptFile, Buffer.alloc(4096, 0x7a), { mode: 0o600 });
  const corrupt = ctx.track(createAccountStore({ file: corruptFile }));
  await assert.rejects(corrupt.init(), isStorageError);
  await rejectsStorage(corrupt.authenticate('x'.repeat(43)));
  await corrupt.close();

  const wrongSchemaFile = join(ctx.root, 'wrong-schema.sqlite');
  const raw = new DatabaseSync(wrongSchemaFile);
  try {
    raw.exec('CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT)');
  } finally {
    raw.close();
  }
  await chmod(wrongSchemaFile, 0o600);
  const wrongSchema = ctx.track(createAccountStore({ file: wrongSchemaFile }));
  await assert.rejects(wrongSchema.init(), isStorageError);
  await wrongSchema.close();

  for (const invalidFile of [undefined, null, '', 42, {}, []]) {
    const invalid = ctx.track(createAccountStore({ file: invalidFile }));
    await assert.rejects(invalid.init(), isStorageError);
    await invalid.close();
  }
  const missingArgument = ctx.track(createAccountStore());
  await assert.rejects(missingArgument.init(), isStorageError);
  await missingArgument.close();

  // An operational SQLite failure after a successful init is also classified, not leaked.
  const live = openStore(ctx, { file: join(ctx.root, 'broken-later', 'accounts.sqlite') });
  await live.store.init();
  const user = await live.store.register({ username: 'alice', password: PASSWORD });
  const saboteur = new DatabaseSync(live.file);
  try {
    saboteur.exec('DROP TABLE sessions');
  } finally {
    saboteur.close();
  }
  await assert.rejects(live.store.login({ username: 'alice', password: PASSWORD }), isStorageError);
  await assert.rejects(live.store.authenticate(user.token), isStorageError);
  await assert.rejects(live.store.logout(user.token), isStorageError);
  await assert.rejects(live.store.register({ username: 'bob', password: PASSWORD }), isStorageError);
  await live.store.close();
});

test('account-store helpers: encoded scrypt parameters, salts, and malformed hashes fail closed', async () => {
  const first = await hashPassword(PASSWORD);
  const second = await hashPassword(PASSWORD);
  assert.match(first, HASH_RE);
  assert.match(second, HASH_RE);
  assert.notEqual(first, second);
  assert.equal(await verifyPassword(PASSWORD, first), true);
  assert.equal(await verifyPassword(PASSWORD + '!', first), false);
  assert.equal(await verifyPassword(null, first), false);

  const hashField = first.split('$')[5];
  const flippedLast = hashField.at(-1) === 'A' ? 'B' : 'A';
  const tampered = first.slice(0, -1) + flippedLast;
  const malformed = [
    undefined, null, '', 'plain-text', first.slice(0, -1), first + 'x',
    first.replace('scrypt$16384$8$1$', 'scrypt$16385$8$1$'),
    first.replace('scrypt$16384$8$1$', 'scrypt$16384$8$1$A'),
    tampered,
  ];
  for (const encoded of malformed) {
    let ticks = 0;
    const timer = setInterval(() => { ticks += 1; }, 1);
    try {
      assert.equal(await verifyPassword(PASSWORD, encoded), false);
    } finally {
      clearInterval(timer);
    }
    assert.ok(ticks > 0, 'malformed-hash verification still performs async dummy scrypt');
  }

  assert.equal(normalizeUsername('  Alice.Dev  '), 'alice.dev');
  assert.equal(normalizeUsername('ab'), null);
  assert.equal(normalizeUsername(null), null);
  await assert.rejects(hashPassword(null), TypeError);
});



