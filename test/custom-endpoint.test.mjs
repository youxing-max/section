import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { chat, chatStream } from '../lib/llm.mjs';
import {
  createSafeEndpointFetch,
  isLoopbackHost,
  normalizeCustomBaseUrl,
  resolvePublicEndpoint,
} from '../lib/custom-endpoint.mjs';

async function startServer(t, handler) {
  const server = http.createServer(handler);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(async () => {
    server.closeAllConnections?.();
    await new Promise(resolve => server.close(() => resolve()));
  });
  return { server, port: server.address().port };
}

const invalidEndpoint = err => {
  assert.equal(err.code, 'INVALID_ENDPOINT');
  assert.ok(!/\.example|secret|token|user:pass/.test(err.message));
  return true;
};
const codeIs = code => err => {
  assert.equal(err.code, code);
  assert.ok(err instanceof Error);
  return true;
};

test('normalizeCustomBaseUrl: canonicalizes HTTPS and rejects unsafe URL shapes', () => {
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/v1'), 'https://api.example.com/v1');
  assert.equal(normalizeCustomBaseUrl('  https://api.example.com/v1  '), 'https://api.example.com/v1');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/'), 'https://api.example.com');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/v1/'), 'https://api.example.com/v1');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/v1///'), 'https://api.example.com/v1');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/v1/chat/completions'), 'https://api.example.com/v1');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/v1/chat/completions/'), 'https://api.example.com/v1');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/chat/completions'), 'https://api.example.com');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com/v1/chat/completions/extra'), 'https://api.example.com/v1/chat/completions/extra');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com:8443/v1'), 'https://api.example.com:8443/v1');
  assert.equal(normalizeCustomBaseUrl('https://api.example.com:443/v1'), 'https://api.example.com/v1');
  // normalize is syntax-only: non-loopback private literals are rejected at resolve/request time.
  assert.equal(normalizeCustomBaseUrl('https://10.0.0.1/v1'), 'https://10.0.0.1/v1');
  assert.equal(normalizeCustomBaseUrl('https://127.0.0.1/v1'), 'https://127.0.0.1/v1');

  const bad = [
    '', '   ', null, undefined, 123, {},
    'http://api.example.com/v1',
    'ftp://api.example.com/v1',
    'https://user:pass@api.example.com/v1',
    'https://user@api.example.com/v1',
    'https://api.example.com/v1?x=1',
    'https://api.example.com/v1?',
    'https://api.example.com/v1#frag',
    'https://api.example.com/v1#',
    'https://api.example.com/v\n1',
    'https://api.example.com/v\u00001',
    'https://api.example.com/v 1',
    'https://api.example.com/v1/../admin',
    'https://api.example.com/v1/%2e%2e/admin',
    'https://api.example.com/v1//admin',
    'https://api.example.com\\v1',
    'https:///v1',
    'https://api.example.com/' + 'a'.repeat(520),
    'http://10.0.0.1/v1',
    'http://192.168.1.1/v1',
    'http://172.16.0.1/v1',
    'http://127.0.0.2/v1',
    'https://api.example.com/v1/chat/completions?x=1',
  ];
  for (const raw of bad) assert.throws(() => normalizeCustomBaseUrl(raw, { allowLocal: true }), invalidEndpoint, String(raw).slice(0, 60));

  // allowLocal only allows plain HTTP to explicit loopback hosts.
  assert.equal(normalizeCustomBaseUrl('http://127.0.0.1:8080/v1/', { allowLocal: true }), 'http://127.0.0.1:8080/v1');
  assert.equal(normalizeCustomBaseUrl('http://localhost:8080/v1/chat/completions', { allowLocal: true }), 'http://localhost:8080/v1');
  assert.equal(normalizeCustomBaseUrl('http://[::1]:8080/v1', { allowLocal: true }), 'http://[::1]:8080/v1');
  assert.throws(() => normalizeCustomBaseUrl('http://127.0.0.1:8080/v1'), invalidEndpoint);
  assert.throws(() => normalizeCustomBaseUrl('http://localhost:8080/v1', { allowLocal: false }), invalidEndpoint);
  assert.throws(() => normalizeCustomBaseUrl('http://10.0.0.1/v1', { allowLocal: true }), invalidEndpoint);
  assert.throws(() => normalizeCustomBaseUrl('http://api.example.com/v1', { allowLocal: true }), invalidEndpoint);

  const secretUrl = 'https://user:topsecret@evil.example/v1?token=abc';
  assert.throws(() => normalizeCustomBaseUrl(secretUrl), err => {
    assert.equal(err.code, 'INVALID_ENDPOINT');
    assert.ok(!err.message.includes('topsecret'));
    assert.ok(!err.message.includes('evil.example'));
    assert.ok(!err.message.includes('token'));
    assert.ok(err.message.length > 0);
    return true;
  });
});

test('isLoopbackHost and resolvePublicEndpoint: loopback, private, public, mixed and DNS failures', async () => {
  for (const host of ['127.0.0.1', '::1', '[::1]', 'localhost', 'LOCALHOST']) {
    assert.equal(isLoopbackHost(host), true, host);
  }
  for (const host of ['127.0.0.2', '10.0.0.1', 'localhost.evil.example', '127.0.0.1.evil.example', '[::2]', '', null, 123]) {
    assert.equal(isLoopbackHost(host), false, String(host));
  }

  const seen = [];
  const publicResult = await resolvePublicEndpoint('https://api.example.com/v1/chat/completions/', {
    lookup: async (host, options) => {
      seen.push([host, options]);
      return [
        { address: '93.184.216.34', family: 4 },
        { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
      ];
    },
  });
  assert.deepEqual(publicResult, {
    url: 'https://api.example.com/v1',
    hostname: 'api.example.com',
    addresses: [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    ],
  });
  assert.deepEqual(seen, [['api.example.com', { all: true, verbatim: true }]]);

  for (const address of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111', '2001:4860:4860::8888']) {
    const result = await resolvePublicEndpoint('https://api.example.com/v1', {
      lookup: async () => [{ address, family: address.includes(':') ? 6 : 4 }],
    });
    assert.deepEqual(result.addresses.map(item => item.address), [address]);
  }

  const blocked = [
    '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '127.1.2.3', '169.254.169.254',
    '172.16.0.1', '192.0.0.1', '192.0.2.1', '192.168.1.1', '198.18.0.1', '198.51.100.1',
    '203.0.113.1', '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:8.8.8.8', '64:ff9b::7f00:1',
    '100::1', '2001::1', '2001:db8::1', '2002:7f00:1::1', '3ffe::1', '3fff::1',
    'fc00::1', 'fd00::1', 'fe80::1', 'fec0::1', 'ff02::1',
  ];
  for (const address of blocked) {
    await assert.rejects(
      resolvePublicEndpoint('https://api.example.com/v1', { lookup: async () => [{ address, family: 4 }] }),
      err => {
        assert.equal(err.code, 'ENDPOINT_BLOCKED', address);
        assert.ok(!err.message.includes(address));
        return true;
      },
    );
  }

  await assert.rejects(resolvePublicEndpoint('https://api.example.com/v1', {
    lookup: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '10.0.0.5', family: 4 },
    ],
  }), codeIs('ENDPOINT_BLOCKED'));

  const unavailable = [
    async () => [],
    async () => null,
    async () => [{}],
    async () => [{ address: 'not-an-ip' }],
    async () => [{ address: '127.0.0.1%lo0' }],
    async () => { throw new Error('dns secret resolver detail'); },
    () => { throw new Error('sync lookup failure'); },
  ];
  for (const lookup of unavailable) {
    await assert.rejects(
      resolvePublicEndpoint('https://api.example.com/v1', { lookup }),
      err => {
        assert.equal(err.code, 'ENDPOINT_UNAVAILABLE');
        assert.ok(!err.message.includes('secret'));
        assert.ok(!err.message.includes('resolver'));
        return true;
      },
    );
  }

  // Callback-style lookup injection is accepted.
  const callbackResult = await resolvePublicEndpoint('https://api.example.com/v1', {
    lookup: (host, options, callback) => {
      assert.equal(host, 'api.example.com');
      callback(null, [{ address: '93.184.216.34', family: 4 }]);
    },
  });
  assert.equal(callbackResult.addresses[0].address, '93.184.216.34');

  const started = Date.now();
  await assert.rejects(
    resolvePublicEndpoint('https://api.example.com/v1', {
      lookup: () => new Promise(() => {}),
      timeoutMs: 25,
    }),
    codeIs('ENDPOINT_UNAVAILABLE'),
  );
  assert.ok(Date.now() - started < 1000);

  // Literal loopback/private/public hosts.
  assert.deepEqual(
    await resolvePublicEndpoint('http://127.0.0.1:8080/v1', { allowLocal: true }),
    { url: 'http://127.0.0.1:8080/v1', hostname: '127.0.0.1', addresses: [{ address: '127.0.0.1', family: 4 }] },
  );
  assert.deepEqual(
    await resolvePublicEndpoint('http://[::1]:8080/v1', { allowLocal: true }),
    { url: 'http://[::1]:8080/v1', hostname: '[::1]', addresses: [{ address: '::1', family: 6 }] },
  );
  assert.equal(
    (await resolvePublicEndpoint('https://1.1.1.1/v1', { lookup: () => { throw new Error('should not lookup'); } })).addresses[0].address,
    '1.1.1.1',
  );
  await assert.rejects(resolvePublicEndpoint('http://127.0.0.1:8080/v1'), codeIs('INVALID_ENDPOINT'));
  await assert.rejects(resolvePublicEndpoint('https://127.0.0.1/v1'), codeIs('ENDPOINT_BLOCKED'));
  await assert.rejects(resolvePublicEndpoint('https://10.0.0.1/v1', { allowLocal: true }), codeIs('ENDPOINT_BLOCKED'));
  await assert.rejects(resolvePublicEndpoint('https://10.0.0.1/v1'), codeIs('ENDPOINT_BLOCKED'));

  const localhost = await resolvePublicEndpoint('http://localhost:8080/v1', {
    allowLocal: true,
    lookup: async () => [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }],
  });
  assert.deepEqual(localhost.addresses, [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }]);
  await assert.rejects(resolvePublicEndpoint('http://localhost:8080/v1', {
    allowLocal: true,
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
  }), codeIs('ENDPOINT_BLOCKED'));
  await assert.rejects(resolvePublicEndpoint('https://api.example.com/v1', {
    allowLocal: true,
    lookup: async () => [{ address: '127.0.0.1', family: 4 }],
  }), codeIs('ENDPOINT_BLOCKED'));
  await assert.rejects(resolvePublicEndpoint('https://api.example.com/v1', {
    allowLocal: true,
    lookup: async () => [
      { address: '127.0.0.1', family: 4 },
      { address: '93.184.216.34', family: 4 },
    ],
  }), codeIs('ENDPOINT_BLOCKED'));
});

test('createSafeEndpointFetch: real local mock server supports POST, non-2xx, 204/304, no redirects and SSE', async t => {
  const hits = [];
  const handler = async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    hits.push({ url: req.url, method: req.method, headers: req.headers, body });
    let parsed = null;
    try { parsed = JSON.parse(body || '{}'); } catch { /* ignore */ }
    if (req.headers['x-case'] === 'redirect') {
      res.writeHead(302, { location: '/v1/evil' });
      res.end('redirect-body');
      return;
    }
    if (req.headers['x-case'] === '204') { res.writeHead(204); res.end(); return; }
    if (req.headers['x-case'] === '304') { res.writeHead(304); res.end(); return; }
    if (req.headers['x-case'] === 'slow') {
      await new Promise(resolve => setTimeout(resolve, 300));
      if (!res.destroyed) { res.writeHead(200); res.end('late'); }
      return;
    }
    if (parsed && parsed.model === 'rate-me') {
      res.writeHead(429, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'rate limited' }));
      return;
    }
    if (parsed && parsed.model === 'slow-model') {
      await new Promise(resolve => setTimeout(resolve, 300));
      if (!res.destroyed) { res.writeHead(200); res.end('late'); }
      return;
    }
    if (parsed && parsed.model === 'stall-stream') {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"choices":[{"delta":{"content":"first"}}]}\n\n');
      await new Promise(resolve => setTimeout(resolve, 180));
      if (!res.destroyed) res.end('data: [DONE]\n\n');
      return;
    }
    if (parsed && parsed.stream) {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"choices":[{"delta":{"content":"你好"}}]}\n\n');
      await new Promise(resolve => setTimeout(resolve, 20));
      res.write('data: {"choices":[{"delta":{"content":"，世界"}}]}\n\n');
      res.end('data: [DONE]\n\n');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json', 'x-mock': 'yes' });
    res.end(JSON.stringify({ choices: [{ message: { content: 'mock reply' }, finish_reason: 'stop' }], model: 'server-model', usage: { total_tokens: 3 } }));
  };
  const { port } = await startServer(t, handler);
  const base = 'http://127.0.0.1:' + port + '/v1';
  const expected = base + '/chat/completions';
  const safeFetch = createSafeEndpointFetch(base, { allowLocal: true });

  const res = await safeFetch(expected, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer sk-test-secret' },
    body: JSON.stringify({ model: 'my-model', messages: [{ role: 'user', content: 'hi' }] }),
  });
  assert.equal(res.status, 200);
  assert.equal(res.ok, true);
  assert.equal(res.headers.get('content-type'), 'application/json');
  assert.equal(res.headers.get('x-mock'), 'yes');
  const json = await res.json();
  assert.equal(json.choices[0].message.content, 'mock reply');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].method, 'POST');
  assert.equal(hits[0].url, '/v1/chat/completions');
  assert.equal(hits[0].headers.authorization, 'Bearer sk-test-secret');
  assert.equal(hits[0].headers['content-type'], 'application/json');
  assert.equal(JSON.parse(hits[0].body).model, 'my-model');

  // URL input objects are accepted only when they exactly match the expected URL.
  const urlRes = await safeFetch(new URL(expected), { method: 'POST', body: '{}' });
  assert.equal(urlRes.status, 200);
  await urlRes.text();

  const beforeBad = hits.length;
  for (const wrong of [
    base + '/chat/completions?x=1',
    base + '/chat/completions#x',
    base + '/models',
    expected + '/',
    'https://api.example.com/v1/chat/completions',
    'http://127.0.0.1:' + port + '/v1/chat/completions/../chat/completions',
  ]) {
    await assert.rejects(safeFetch(wrong, { method: 'POST', body: '{}', headers: { authorization: 'Bearer sk-test-secret' } }), err => {
      assert.equal(err.code, 'INVALID_ENDPOINT');
      assert.ok(!err.message.includes('sk-test-secret'));
      return true;
    });
  }
  assert.equal(hits.length, beforeBad);

  const nonOk = await safeFetch(expected, { method: 'POST', headers: { 'x-case': 'redirect' }, body: '{}' });
  assert.equal(nonOk.status, 302);
  assert.equal(nonOk.ok, false);
  assert.equal(nonOk.headers.get('location'), '/v1/evil');
  assert.equal(await nonOk.text(), 'redirect-body');
  assert.equal(hits.filter(hit => hit.url === '/v1/evil').length, 0);

  const noContent = await safeFetch(expected, { method: 'POST', headers: { 'x-case': '204' }, body: '{}' });
  assert.equal(noContent.status, 204);
  assert.equal(noContent.body, null);
  assert.equal(await noContent.text(), '');
  const notModified = await safeFetch(expected, { method: 'POST', headers: { 'x-case': '304' }, body: '{}' });
  assert.equal(notModified.status, 304);
  assert.equal(notModified.body, null);
  assert.equal(await notModified.text(), '');

  const cfg = {
    source: 'personal', baseUrl: base, apiKey: 'sk-test-secret', model: 'custom-model', custom: true,
    fetchImpl: createSafeEndpointFetch(base, { allowLocal: true }),
  };
  const chatResult = await chat([{ role: 'user', content: 'hi' }], { timeout: 5000 }, cfg);
  assert.equal(chatResult.ok, true);
  assert.equal(chatResult.content, 'mock reply');
  assert.equal(chatResult.model, 'custom-model');
  assert.deepEqual(chatResult.usage, { total_tokens: 3 });

  const rateLimited = await chat([{ role: 'user', content: 'hi' }], { timeout: 5000 }, { ...cfg, model: 'rate-me' });
  assert.deepEqual({ ok: rateLimited.ok, error: rateLimited.error }, { ok: false, error: 'HTTP_429' });

  const deltas = [];
  const streamed = await chatStream([{ role: 'user', content: 'hi' }], piece => deltas.push(piece), { timeout: 5000 }, cfg);
  assert.deepEqual(streamed, { ok: true, content: '你好，世界', model: 'custom-model' });
  assert.deepEqual(deltas, ['你好', '，世界']);

  const aborted = await chat([{ role: 'user', content: 'hi' }], { timeout: 40 }, { ...cfg, model: 'slow-model' });
  assert.deepEqual({ ok: aborted.ok, error: aborted.error }, { ok: false, error: 'TIMEOUT' });

  const partialDeltas = [];
  const partial = await chatStream([{ role: 'user', content: 'hi' }], piece => partialDeltas.push(piece), { timeout: 40 }, { ...cfg, model: 'stall-stream' });
  assert.deepEqual(partial, { ok: true, error: 'TIMEOUT', content: 'first' });
  assert.deepEqual(partialDeltas, ['first']);
});

test('createSafeEndpointFetch: rejects private hosts, re-resolves per request and pins validated lookup', async t => {
  let hits = 0;
  const handler = async (req, res) => {
    hits++;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (req.headers['x-case'] === 'slow') {
      await new Promise(resolve => setTimeout(resolve, 180));
      if (!res.destroyed) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      }
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  };
  const { port } = await startServer(t, handler);
  const base = 'http://localhost:' + port + '/v1';
  const expected = base + '/chat/completions';

  let lookupCalls = 0;
  let current = [{ address: '127.0.0.1', family: 4 }];
  const lookup = async () => {
    lookupCalls++;
    return current;
  };
  const safeFetch = createSafeEndpointFetch(base, { allowLocal: true, lookup });
  const okRes = await safeFetch(expected, { method: 'POST', body: '{}' });
  assert.equal(okRes.status, 200);
  assert.equal((await okRes.json()).ok, true);
  assert.equal(hits, 1);
  assert.equal(lookupCalls, 1);

  // On the next request the injected resolver flips to a private address: must fail closed.
  current = [{ address: '10.0.0.5', family: 4 }];
  await assert.rejects(safeFetch(expected, { method: 'POST', body: '{}' }), codeIs('ENDPOINT_BLOCKED'));
  assert.equal(hits, 1);
  assert.equal(lookupCalls, 2);

  // Non-loopback public-looking host must be blocked whenever DNS answers with a private address.
  let transportCalls = 0;
  const spyTransport = () => { transportCalls++; throw new Error('transport must not be called'); };
  const privateEndpoint = createSafeEndpointFetch('https://api.example.com/v1', {
    lookup: async () => [{ address: '10.0.0.5', family: 4 }],
    requestTransport: spyTransport,
  });
  await assert.rejects(privateEndpoint('https://api.example.com/v1/chat/completions', { method: 'POST', body: '{}' }), codeIs('ENDPOINT_BLOCKED'));
  assert.equal(transportCalls, 0);
  const emptyEndpoint = createSafeEndpointFetch('https://api.example.com/v1', {
    lookup: async () => [],
    requestTransport: spyTransport,
  });
  await assert.rejects(emptyEndpoint('https://api.example.com/v1/chat/completions', { method: 'POST', body: '{}' }), codeIs('ENDPOINT_UNAVAILABLE'));
  assert.equal(transportCalls, 0);
  const literalPrivate = createSafeEndpointFetch('https://10.0.0.5/v1', { requestTransport: spyTransport });
  await assert.rejects(literalPrivate('https://10.0.0.5/v1/chat/completions', { method: 'POST', body: '{}' }), codeIs('ENDPOINT_BLOCKED'));
  assert.equal(transportCalls, 0);

  // Injected transport lets us inspect TLS options and the pinned lookup callback.
  let capturedOptions = null;
  let capturedCallback = null;
  let externalLookupCalls = 0;
  const validatedTransport = (options, callback) => {
    capturedOptions = options;
    capturedCallback = callback;
    const req = new EventEmitter();
    req.write = () => {};
    req.destroy = () => {};
    req.end = () => {
      process.nextTick(() => {
        const incoming = Readable.from([Buffer.from('{"ok":true}')]);
        incoming.statusCode = 200;
        incoming.statusMessage = 'OK';
        incoming.headers = { 'content-type': 'application/json' };
        callback(incoming);
      });
    };
    return req;
  };
  const publicLookup = async (host, options) => {
    externalLookupCalls++;
    assert.equal(host, 'api.example.com');
    assert.deepEqual(options, { all: true, verbatim: true });
    return [{ address: '93.184.216.34', family: 4 }];
  };
  const httpsFetch = createSafeEndpointFetch('https://api.example.com/v1/chat/completions', {
    lookup: publicLookup,
    requestTransport: validatedTransport,
  });
  const httpsRes = await httpsFetch('https://api.example.com/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: 'Bearer sk-pinned-secret', 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'm' }),
  });
  assert.equal(httpsRes.status, 200);
  assert.deepEqual(await httpsRes.json(), { ok: true });
  assert.equal(externalLookupCalls, 1);
  assert.equal(capturedOptions.agent, false);
  assert.equal(capturedOptions.rejectUnauthorized, true);
  assert.equal(capturedOptions.servername, 'api.example.com');
  assert.equal(capturedOptions.hostname, 'api.example.com');
  assert.equal(capturedOptions.path, '/v1/chat/completions');
  assert.equal(capturedOptions.method, 'POST');
  assert.equal(capturedOptions.headers.authorization, 'Bearer sk-pinned-secret');
  assert.equal(capturedOptions.port, undefined);
  assert.equal(typeof capturedOptions.lookup, 'function');

  const all = await new Promise((resolve, reject) => {
    capturedOptions.lookup('api.example.com', { all: true }, (err, list) => err ? reject(err) : resolve(list));
  });
  assert.deepEqual(all, [{ address: '93.184.216.34', family: 4 }]);
  const one = await new Promise((resolve, reject) => {
    capturedOptions.lookup('api.example.com', {}, (err, address, family) => err ? reject(err) : resolve([address, family]));
  });
  assert.deepEqual(one, ['93.184.216.34', 4]);
  // Even a mismatched host passed to the pinned callback can only receive the validated address.
  const pinnedForOtherHost = await new Promise((resolve, reject) => {
    capturedOptions.lookup('evil.example.com', { all: true }, (err, list) => err ? reject(err) : resolve(list));
  });
  assert.deepEqual(pinnedForOtherHost, [{ address: '93.184.216.34', family: 4 }]);
  const noFamily = await new Promise(resolve => {
    capturedOptions.lookup('api.example.com', { family: 6, all: true }, (err) => resolve(err ? err.code : 'NO_ERROR'));
  });
  assert.equal(noFamily, 'ENOTFOUND');
  assert.equal(externalLookupCalls, 1);

  // IPv4+IPv6 answers keep both validated addresses but prefer IPv4 for the first attempt.
  let dualLookupCalls = 0;
  let dualOptions = null;
  const dualTransport = (options, callback) => {
    dualOptions = options;
    const req = new EventEmitter();
    req.write = () => {};
    req.destroy = () => {};
    req.end = () => {
      process.nextTick(() => {
        const incoming = Readable.from([Buffer.from('{"ok":true}')]);
        incoming.statusCode = 200;
        incoming.statusMessage = 'OK';
        incoming.headers = { 'content-type': 'application/json' };
        callback(incoming);
      });
    };
    return req;
  };
  const dualFetch = createSafeEndpointFetch('https://dual.example.com/v1', {
    lookup: async () => {
      dualLookupCalls++;
      return [
        { address: '2606:4700:4700::1111', family: 6 },
        { address: '93.184.216.34', family: 4 },
      ];
    },
    requestTransport: dualTransport,
  });
  const dualRes = await dualFetch('https://dual.example.com/v1/chat/completions', { method: 'POST', body: '{}' });
  assert.equal(dualRes.status, 200);
  assert.deepEqual(await dualRes.json(), { ok: true });
  const dualAll = await new Promise((resolve, reject) => {
    dualOptions.lookup('dual.example.com', { all: true }, (err, list) => err ? reject(err) : resolve(list));
  });
  assert.deepEqual(dualAll, [
    { address: '93.184.216.34', family: 4 },
    { address: '2606:4700:4700::1111', family: 6 },
  ]);
  const dualOne = await new Promise((resolve, reject) => {
    dualOptions.lookup('dual.example.com', {}, (err, address, family) => err ? reject(err) : resolve([address, family]));
  });
  assert.deepEqual(dualOne, ['93.184.216.34', 4]);
  const dualV6 = await new Promise((resolve, reject) => {
    dualOptions.lookup('dual.example.com', { all: true, family: 6 }, (err, list) => err ? reject(err) : resolve(list));
  });
  assert.deepEqual(dualV6, [{ address: '2606:4700:4700::1111', family: 6 }]);
  assert.equal(dualLookupCalls, 1);

  // Wrong input URL fails before DNS/transport.
  await assert.rejects(
    httpsFetch('https://api.example.com/v1/chat/completions?x=1', { method: 'POST', body: '{}' }),
    codeIs('INVALID_ENDPOINT'),
  );
  assert.equal(externalLookupCalls, 1);

  // Request abort via external AbortSignal rejects with AbortError.
  const ac = new AbortController();
  const slowSafeFetch = createSafeEndpointFetch('http://127.0.0.1:' + port + '/v1', { allowLocal: true });
  const pending = slowSafeFetch('http://127.0.0.1:' + port + '/v1/chat/completions', {
    method: 'POST',
    headers: { 'x-case': 'slow' },
    body: '{}',
    signal: ac.signal,
  });
  setTimeout(() => ac.abort(), 20);
  await assert.rejects(pending, err => err.name === 'AbortError');
  const already = new AbortController();
  already.abort();
  await assert.rejects(slowSafeFetch('http://127.0.0.1:' + port + '/v1/chat/completions', { method: 'POST', body: '{}', signal: already.signal }), err => err.name === 'AbortError');
});
