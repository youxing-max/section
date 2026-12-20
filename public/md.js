// public/md.js —— 极简 Markdown 渲染器（AI 输出专用）
//
// 为什么自己写：AI 输出的是 Markdown，直接 innerHTML 会 XSS，
// 只做 replace(/\n/g,'<br>') 又会把 **加粗**、## 标题、``` 代码块全变成字面量。
// 这里先转义再解析，保证安全且结构正确。

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ESC[c]);

const inline = (raw) => {
  let s = escapeHtml(raw);
  s = s.replace(/`([^`]+)`/g, (_, code) => '<code>' + code + '</code>');
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/__([^_]+)__/g, '<strong>$1</strong>');
  s = s.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  return s;
};

const renderCode = (block) => {
  const lang = block.lang ? '<span class="md-lang">' + escapeHtml(block.lang) + '</span>' : '';
  return '<div class="md-code">' + lang + '<pre><code>' + escapeHtml(block.code.replace(/\n$/, '')) + '</code></pre></div>';
};

const isTableRow = (line) => /^\s*\|.*\|\s*$/.test(line);
const isTableSep = (line) => /^\s*\|?[\s:-]*-[\s:|-]*\|?\s*$/.test(line) && line.includes('-');

const splitRow = (line) => line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());

export function renderMarkdown(source) {
  const text = String(source || '').replace(/\r\n/g, '\n');
  const blocks = [];
  const withPlaceholders = text.replace(/```([a-zA-Z0-9_+-]*)\n?([\s\S]*?)```/g, (_, lang, code) => {
    const idx = blocks.push({ lang, code }) - 1;
    return '\u0000B' + idx + '\u0000';
  });

  const lines = withPlaceholders.split('\n');
  const out = [];
  let para = [];
  let listType = null;
  let listItems = [];

  const flushPara = () => {
    if (para.length) {
      out.push('<p>' + inline(para.join(' ')) + '</p>');
      para = [];
    }
  };
  const flushList = () => {
    if (listItems.length) {
      out.push('<' + listType + '>' + listItems.map((i) => '<li>' + inline(i) + '</li>').join('') + '</' + listType + '>');
      listItems = [];
      listType = null;
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const line = raw.replace(/\s+$/, '');
    const trimmed = line.trim();

    if (!trimmed) { flushPara(); flushList(); continue; }

    const ph = /^\u0000B(\d+)\u0000$/.exec(trimmed);
    if (ph) { flushPara(); flushList(); out.push(renderCode(blocks[Number(ph[1])])); continue; }

    const heading = /^(#{1,6})\s+(.*)$/.exec(trimmed);
    if (heading) {
      flushPara(); flushList();
      // ## → h3（+1 而非 +2），标题与正文才有层级差
      const level = Math.min(6, heading[1].length + 1);
      out.push('<h' + level + '>' + inline(heading[2]) + '</h' + level + '>');
      continue;
    }

    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) { flushPara(); flushList(); out.push('<hr>'); continue; }

    if (isTableRow(line) && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      flushPara(); flushList();
      const head = splitRow(line);
      i += 2;
      const body = [];
      while (i < lines.length && isTableRow(lines[i])) { body.push(splitRow(lines[i])); i += 1; }
      i -= 1;
      out.push(
        '<div class="md-table-wrap"><table class="md-table"><thead><tr>' +
        head.map((c) => '<th>' + inline(c) + '</th>').join('') +
        '</tr></thead><tbody>' +
        body.map((row) => '<tr>' + row.map((c) => '<td>' + inline(c) + '</td>').join('') + '</tr>').join('') +
        '</tbody></table></div>',
      );
      continue;
    }

    const quote = /^>\s?(.*)$/.exec(trimmed);
    if (quote) { flushPara(); flushList(); out.push('<blockquote>' + inline(quote[1]) + '</blockquote>'); continue; }

    const ul = /^[-*+]\s+(.*)$/.exec(trimmed);
    if (ul) { flushPara(); if (listType !== 'ul') { flushList(); listType = 'ul'; } listItems.push(ul[1]); continue; }

    const ol = /^\d+[.)]\s+(.*)$/.exec(trimmed);
    if (ol) { flushPara(); if (listType !== 'ol') { flushList(); listType = 'ol'; } listItems.push(ol[1]); continue; }

    para.push(trimmed);
  }

  flushPara();
  flushList();
  return out.join('');
}
