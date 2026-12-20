import { coverageOf } from './release-coverage.js';
import { acceptanceFor, diffReports } from './release-drift.js';
import { bindAssurance, renderAssurance } from './report.js';

const byId = id => document.getElementById('lab-' + id);
const inputs = [ ['tls', 'tls_version'], ['cert', 'tls_cert_days'], ['https', 'https_redirect'] ].map(([field, id]) => ({ id, input: byId(field) }));
const sample = baseline => {
  const checks = inputs.map(({ id, input }) => {
    const status = baseline ? 'pass' : input.value;
    const value = { pass: '通过', fail: '失败', unknown: '未验证' }[status];
    return { id, title: input.labels[0].textContent, dimension: 'transport', weight: 1, value,
      evidence: status === 'unknown' ? 'unknown' : 'scored', status: status === 'unknown' ? 'na' : status,
      score: status === 'unknown' ? null : status === 'pass' ? 100 : 0 };
  });
  const scored = checks.filter(check => check.score !== null);
  const score = scored.length ? Math.round(scored.reduce((sum, check) => sum + check.score, 0) / scored.length) : null;
  const dimensions = [{ id: 'transport', name: '传输', weight: 100, score }];
  return { synthetic: true, hostname: 'release.section.invalid', ruleset: '合成验收 · 三项等权', checks, score, dimensions,
    createdAt: baseline ? '2026-01-01T04:00:00Z' : '2026-01-02T04:00:00Z', coverage: coverageOf(checks, dimensions) };
};

const previous = sample(true);
const panel = byId('result');
let current;
function update() {
  current = sample(false);
  current.drift = diffReports(previous, current);
  current.acceptance = acceptanceFor(current, current.drift);
  panel.innerHTML = renderAssurance(current);
  bindAssurance(current, { root: panel, onCheck: id => inputs.find(item => item.id === id)?.input.focus() });
}
for (const { input } of inputs) input.addEventListener('change', update);
byId('reset').addEventListener('click', () => {
  for (const { input } of inputs) input.selectedIndex = 0;
  update();
});
byId('export').addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([JSON.stringify({ previous, current }, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'section-synthetic-acceptance.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
update();
