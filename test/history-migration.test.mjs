import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createReportStore } from '../lib/store.mjs';
test('旧 IPv4 历史桶迁移并按真实主机分组，不混淆共享末两段的 IP', async () => {
  const docs = new Map([['doc', JSON.stringify({
    reports: {
      a: { id: 'a', hostname: '203.0.113.42', target: 'http://203.0.113.42:8080', createdAt: '2026-12-19T03:00:00.000Z', score: 58, grade: 'D' },
      b: { id: 'b', hostname: '203.0.113.42', target: 'http://203.0.113.42:8080', createdAt: '2026-12-19T02:00:00.000Z', score: 57, grade: 'D' },
      c: { id: 'c', hostname: '10.0.113.42', target: 'http://10.0.113.42', createdAt: '2026-12-19T01:00:00.000Z', score: 30, grade: 'F' },
    },
    history: {
      '113.42': [
        { id: 'a', score: 58, grade: 'D', createdAt: '2026-12-19T03:00:00.000Z', hostname: '203.0.113.42' },
        { id: 'b', score: 57, grade: 'D', createdAt: '2026-12-19T02:00:00.000Z', hostname: '203.0.113.42' },
        { id: 'c', score: 30, grade: 'F', createdAt: '2026-12-19T01:00:00.000Z', hostname: '10.0.113.42' },
      ],
    },
    notifications: [], domains: ['113.42'],
  })]]);
  const store = createReportStore({ read: async () => docs.get('doc'), commit: async change => { const step = change(docs.get('doc')); if (step.snapshot) docs.set('doc', step.snapshot); return step.result; } });
  const history = await store.listHistory('203.0.113.42');
  assert.deepEqual(history.map(x => x.id), ['a', 'b']);
  assert.deepEqual((await store.load()).domains.sort(), ['10.0.113.42', '203.0.113.42']);
  assert.equal((await store.listHistory('113.42')).length, 0);
  const domains = await store.listDomains();
  const ip = domains.find(d => d.domain === '203.0.113.42'); assert.equal(ip.count, 2); assert.equal(ip.latest.id, 'a');
});