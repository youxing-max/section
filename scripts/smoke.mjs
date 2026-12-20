import { audit } from '../lib/audit.mjs';
const targets = process.argv.slice(2);
for (const t of targets) {
  const report = await audit(t, { deepScan: false });
  console.log('===== ' + t + ' =====');
  console.log('score=' + report.score + ' grade=' + report.grade + ' ' + report.gradeLabel + ' elapsed=' + report.elapsedMs + 'ms checks=' + report.checks.length);
  for (const d of report.dimensions) console.log('  ' + d.name.padEnd(6, ' ') + ' ' + String(d.score).padStart(3, ' ') + '  ' + JSON.stringify(d.counts));
  console.log('  headline: ' + report.diagnosis.headline);
  console.log('  projected: ' + report.projectedScore);
  console.log('  top: ' + report.diagnosis.topPriorities.map((p) => p.title).join(' | '));
}
