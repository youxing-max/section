// lib/sharecard.mjs —— 3:4 竖版体检卡（1080×1440），三套视觉模板
const esc = (s) =>
  String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const TONE = {
  excellent: '#0B6E4F',
  healthy: '#2F7D5B',
  fair: '#B4720A',
  watch: '#C2580B',
  critical: '#B3261E',
};

export const SHARE_TEMPLATES = { paper: '纸张报告', dark: '控制台', brutal: '瑞士粗野' };

const THEMES = {
  paper: {
    bg: '#F4F1EA',
    ink: '#14110F',
    sub: '#3A342C',
    muted: '#6B6459',
    faint: '#9A9284',
    line: 'rgba(20,17,15,.14)',
    track: '#E0DACD',
    serif: '"Songti SC","Noto Serif SC",Serif',
    sans: '"PingFang SC","Hiragino Sans GB","Noto Sans SC",system-ui,sans-serif',
    mono: 'ui-monospace,"SF Mono",Menlo,monospace',
    radius: '14px',
    badge: 'background',
  },
  dark: {
    bg: '#0E0F12',
    ink: '#F2EFE8',
    sub: '#C9C4B8',
    muted: '#8A857A',
    faint: '#5C5850',
    line: 'rgba(242,239,232,.14)',
    track: '#22252B',
    serif: '"Songti SC","Noto Serif SC",Serif',
    sans: '"PingFang SC","Hiragino Sans GB","Noto Sans SC",system-ui,sans-serif',
    mono: 'ui-monospace,"SF Mono",Menlo,monospace',
    radius: '16px',
    badge: 'outline',
  },
  brutal: {
    bg: '#F2F0EB',
    ink: '#000000',
    sub: '#000000',
    muted: '#333333',
    faint: '#666666',
    line: 'rgba(0,0,0,.9)',
    track: '#D8D4CB',
    serif: '"Helvetica Neue",Arial,"PingFang SC",sans-serif',
    sans: '"Helvetica Neue",Arial,"PingFang SC",sans-serif',
    mono: 'ui-monospace,"SF Mono",Menlo,monospace',
    radius: '0px',
    badge: 'solid',
  },
};

const bar = (score, t) => {
  if (score === null || score === undefined) {
    return '<div class="bar"><i style="width:0;background:repeating-linear-gradient(90deg,' + t.track + ' 0 6px,transparent 6px 12px)"></i></div>';
  }
  const color = score >= 80 ? TONE.healthy : score >= 70 ? TONE.fair : score >= 60 ? TONE.watch : TONE.critical;
  return '<div class="bar"><i style="width:' + score + '%;background:' + color + '"></i></div>';
};

export function renderShareCard(report, template = 'paper') {
  const t = THEMES[template] || THEMES.paper;
  const tone = TONE[report.tone] || TONE.fair;
  const date = new Date(report.createdAt);
  const stamp = date.getFullYear() + '.' + String(date.getMonth() + 1).padStart(2, '0') + '.' + String(date.getDate()).padStart(2, '0');
  const dims = (report.dimensions || []).slice(0, 7);
  const top = (report.diagnosis && report.diagnosis.topPriorities && report.diagnosis.topPriorities[0]) || null;
  const stack = ((report.stack && report.stack.stack) || []).join(' · ');
  const badgeStyle = t.badge === 'solid'
    ? 'background:' + tone + ';color:#fff;'
    : t.badge === 'outline'
      ? 'border:1.5px solid ' + tone + ';color:' + tone + ';'
      : 'background:' + tone + ';color:#fff;';

  const dimRows = dims.map((d) => [
    '<div class="dim">',
    '  <div class="dim-head"><span class="dim-name">' + esc(d.name) + '</span><span class="dim-score">' + (d.score === null ? 'N/A' : d.score) + '</span></div>',
    '  ' + bar(d.score, t),
    '</div>',
  ].join('')).join('');

  const isBrutal = template === 'brutal';

  return [
    '<!doctype html>',
    '<html lang="zh-CN"><head><meta charset="utf-8">',
    '<title>' + esc(report.hostname) + ' 体检卡 · ' + esc(SHARE_TEMPLATES[template] || '') + '</title>',
    '<style>',
    '  * { margin:0; padding:0; box-sizing:border-box; }',
    '  body { width:1080px; height:1440px; overflow:hidden; background:' + t.bg + '; color:' + t.ink + '; font-family:' + t.sans + '; }',
    '  .card { position:relative; width:1080px; height:1440px; padding:72px 76px 64px; display:flex; flex-direction:column; }',
    '  .grain { position:absolute; inset:0; pointer-events:none; opacity:.55; background-image:radial-gradient(circle at 12% 18%, ' + tone + '14, transparent 42%), radial-gradient(circle at 88% 82%, ' + tone + '10, transparent 46%); }',
    '  .rule { position:absolute; left:76px; right:76px; height:1px; background:' + t.line + '; }',
    '  header { display:flex; align-items:flex-start; justify-content:space-between; }',
    '  .brand { display:flex; align-items:center; gap:14px; }',
    '  .mark { width:34px; height:34px; border:2px solid ' + t.ink + '; border-radius:' + (isBrutal ? '0' : '50%') + '; display:grid; place-items:center; font-size:14px; font-weight:700; }',
    '  .brand-text { font-size:15px; letter-spacing:.34em; text-transform:uppercase; font-weight:600; }',
    '  .stamp { text-align:right; font-family:' + t.mono + '; font-size:13px; line-height:1.7; color:' + t.faint + '; letter-spacing:.04em; }',
    '  .hero { margin-top:78px; }',
    '  .domain { font-size:26px; letter-spacing:.01em; color:' + t.sub + '; font-weight:500; }',
    '  .domain .proto { color:' + t.faint + '; }',
    '  .score-row { display:flex; align-items:flex-end; gap:26px; margin-top:14px; }',
    '  .score { font-family:' + t.serif + '; font-size:250px; line-height:.82; font-weight:700; letter-spacing:-.045em; color:' + tone + '; }',
    '  .score-unit { padding-bottom:26px; font-family:' + t.mono + '; font-size:22px; color:' + t.faint + '; letter-spacing:.06em; }',
    '  .grade { margin-left:auto; margin-bottom:34px; text-align:right; }',
    '  .grade-badge { display:inline-block; padding:9px 20px; border-radius:' + t.radius + '; ' + badgeStyle + ' font-size:19px; font-weight:700; letter-spacing:.12em; }',
    '  .grade-note { margin-top:12px; font-size:15px; color:' + t.muted + '; max-width:300px; line-height:1.6; }',
    '  .headline { margin-top:46px; font-size:31px; line-height:1.55; font-weight:600; }',
    '  .dims { margin-top:52px; display:grid; gap:26px; }',
    '  .dim-head { display:flex; justify-content:space-between; align-items:baseline; margin-bottom:9px; }',
    '  .dim-name { font-size:19px; color:' + t.sub + '; }',
    '  .dim-score { font-family:' + t.mono + '; font-size:19px; font-weight:700; }',
    '  .bar { height:3px; background:' + t.track + '; border-radius:2px; overflow:hidden; }',
    '  .bar i { display:block; height:100%; border-radius:2px; }',
    '  .footer { margin-top:auto; padding-top:34px; }',
    '  .priority { padding:24px 26px; border:1px solid ' + t.ink + '; border-radius:' + t.radius + '; display:flex; gap:20px; align-items:flex-start; }',
    '  .priority .num { font-family:' + t.serif + '; font-size:40px; line-height:1; color:' + tone + '; font-weight:700; }',
    '  .priority .txt { font-size:17px; line-height:1.65; color:' + t.sub + '; }',
    '  .priority .txt b { display:block; font-size:19px; margin-bottom:6px; color:' + t.ink + '; }',
    '  .meta { display:flex; justify-content:space-between; align-items:flex-end; margin-top:28px; }',
    '  .meta-left { font-family:' + t.mono + '; font-size:13px; color:' + t.faint + '; line-height:1.9; }',
    '  .cta { text-align:right; }',
    '  .cta .big { font-size:21px; font-weight:700; }',
    '  .cta .small { font-size:13px; color:' + t.faint + '; margin-top:6px; letter-spacing:.08em; }',
    '</style></head><body>',
    '<div class="card">',
    '  <div class="grain"></div>',
    '  <header>',
    '    <div class="brand"><div class="mark">SC</div><div class="brand-text">剖面 · SECTION</div></div>',
    '    <div class="stamp">' + esc(stamp) + '<br>' + esc(report.id || '') + (stack ? '<br>' + esc(stack) : '') + '</div>',
    '  </header>',
    '  <div class="rule" style="top:172px"></div>',
    '  <section class="hero">',
    '    <div class="domain"><span class="proto">https://</span>' + esc(report.hostname) + '</div>',
    '    <div class="score-row">',
    '      <div class="score">' + report.score + '</div>',
    '      <div class="score-unit">/ 100</div>',
    '      <div class="grade"><span class="grade-badge">' + esc(report.grade) + ' · ' + esc(report.gradeLabel) + '</span>',
    '      <div class="grade-note">' + esc(report.gradeNote) + '</div></div>',
    '    </div>',
    '    <div class="headline">' + esc(report.diagnosis ? report.diagnosis.headline : '') + '</div>',
    '  </section>',
    '  <section class="dims">' + dimRows + '</section>',
    '  <div class="footer">',
    '    <div class="rule" style="position:static; margin-bottom:30px"></div>',
    top ? '    <div class="priority"><div class="num">01</div><div class="txt"><b>' + esc(top.title) + '</b>' + esc(top.detail) + ' 修复成本：' + esc(top.effort) + '。</div></div>' : '',
    '    <div class="meta">',
    '      <div class="meta-left">SCAN ' + esc((report.stats && report.stats.total) || 0) + ' 项指标 · ' + esc(String(report.elapsedMs || 0)) + 'ms<br>证书签发 ' + esc((report.meta && report.meta.cert && report.meta.cert.issuer) || '未知') + ' · 剩余 ' + esc((report.meta && report.meta.cert && report.meta.cert.daysRemaining) != null ? report.meta.cert.daysRemaining + ' 天' : '—') + '</div>',
    '      <div class="cta"><div class="big">你的网站，多少分？</div><div class="small">EDGEONE MAKERS · SHIPCHECK</div></div>',
    '    </div>',
    '  </div>',
    '</div></body></html>',
  ].join('\n');
}
