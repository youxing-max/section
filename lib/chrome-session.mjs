import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

// 每次体检独占一个临时配置和私有管道。绝不搜寻或连接用户已开的调试端口。
const binaries = [process.env.SECTION_CHROME,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].filter(Boolean);
let running = 0;

function connection(proc, deadline) {
  const pending = new Map(), listeners = new Set();
  let next = 0, buffer = '', error;
  function close(reason) {
    error = reason;
    for (const entry of pending.values()) entry.reject(reason);
    pending.clear();
    listeners.clear();
  }
  const disconnected = () => close(new Error('CHROME_CLOSED'));
  proc.on('error', disconnected).on('exit', disconnected);
  proc.stdio[3].on('error', disconnected);
  proc.stdio[4].on('error', disconnected).on('end', disconnected).setEncoding('utf8').on('data', part => {
    if (error) return;
    buffer += part;
    if (buffer.length > 16 * 1024 * 1024) return close(new Error('CDP_LIMIT'));
    let i;
    while ((i = buffer.indexOf('\0')) >= 0) {
      let msg;
      try { msg = JSON.parse(buffer.slice(0, i)); } catch { return close(new Error('BAD_FRAME')); }
      buffer = buffer.slice(i + 1);
      if (msg.id) {
        const entry = pending.get(msg.id);
        if (!entry) continue;
        if (msg.error) entry.reject(new Error('CDP_ERROR'));
        else entry.resolve(msg.result);
      } else {
        for (const listener of listeners) listener(msg);
      }
    }
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    if (error) return reject(error);
    const remaining = deadline - Date.now();
    if (remaining <= 0) return reject(new Error('BROWSER_TIMEOUT'));
    const id = ++next;
    const finish = fn => value => { clearTimeout(timer); pending.delete(id); fn(value); };
    const commandLimit = method === 'Target.createBrowserContext' ? 30000 : 10000;
    const timer = setTimeout(() => finish(reject)(new Error('BROWSER_TIMEOUT')), Math.min(remaining, commandLimit));
    pending.set(id, { resolve: finish(resolve), reject: finish(reject) });
    proc.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
  return { send, listeners, deadline };
}

export async function withChrome(timeout, callback, { offline = false } = {}) {
  if (running >= 2) throw new Error('BROWSER_BUSY');
  running++;
  let profile, proc, timer, exited;
  const deadline = Date.now() + timeout;
  try {
    let binary;
    for (const candidate of binaries) {
      try { await fs.access(candidate, fs.constants.X_OK); binary = candidate; break; } catch { /* try next binary */ }
    }
    if (!binary) throw new Error('NO_CHROME');
    profile = await fs.mkdtemp(path.join(os.tmpdir(), 'section-audit-'));
    proc = spawn(binary, [
      '--headless=new', '--remote-debugging-pipe', '--user-data-dir=' + profile, '--no-first-run',
      '--no-default-browser-check', '--disable-background-networking', '--disable-sync', '--disable-extensions',
      '--disable-component-update', '--disable-default-apps', '--disable-gpu', '--disable-breakpad',
      ...(offline ? ['--host-resolver-rules=MAP * ~NOTFOUND', '--proxy-server=http://127.0.0.1:0', '--proxy-bypass-list=<-loopback>'] : []),
      'about:blank',
    ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
    exited = new Promise(resolve => proc.once('close', resolve));
    const cdp = connection(proc, deadline);
    return await Promise.race([callback(cdp), new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('BROWSER_TIMEOUT')), Math.max(0, deadline - Date.now()));
    })]);
  } finally {
    clearTimeout(timer);
    if (proc && proc.exitCode === null && !proc.signalCode) {
      proc.kill('SIGTERM');
      const kill = setTimeout(() => proc.kill('SIGKILL'), 800);
      await Promise.race([exited, delay(1400, null, { ref: false })]);
      clearTimeout(kill);
    }
    running--;
    if (profile) await fs.rm(profile, { recursive: true, force: true, maxRetries: 2 }).catch(() => {});
  }
}

export async function withPage(cdp, callback) {
  const { browserContextId } = await cdp.send('Target.createBrowserContext', { disposeOnDetach: true });
  const subscriptions = [];
  try {
    await cdp.send('Browser.setDownloadBehavior', { browserContextId, behavior: 'deny' });
    const { targetId } = await cdp.send('Target.createTarget', { browserContextId, url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    const send = (method, params) => cdp.send(method, params, sessionId);
    const on = (method, handler) => {
      const listener = msg => { if (msg.sessionId === sessionId && msg.method === method) handler(msg.params); };
      subscriptions.push(listener);
      cdp.listeners.add(listener);
    };
    await Promise.all([send('Page.enable'), send('Runtime.enable'), send('Network.enable'),
      send('Network.setBypassServiceWorker', { bypass: true }), send('Network.setCacheDisabled', { cacheDisabled: true })]);
    return await callback({ send, on, deadline: cdp.deadline });
  } finally {
    for (const sub of subscriptions) cdp.listeners.delete(sub);
    await cdp.send('Target.disposeBrowserContext', { browserContextId }).catch(() => {});
  }
}
