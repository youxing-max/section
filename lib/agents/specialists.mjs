// 一项只归一位主审。复核员从另一个职责域分派，不重复计票。
export const SPECIALISTS = [
  ['transport', '传输专员', '证书与签发记录', ['transport', 'ct']],
  ['browser', '浏览器专员', '页面配置与执行记录', ['browser', 'exec']],
  ['exposure', '信息专员', '公开信息与披露范围', ['exposure']],
  ['dns', '域名专员', '域名记录与归属材料', ['dns', 'takeover']],
  ['mail', '邮件专员', '邮件配置', ['mail']],
  ['edge', '边缘专员', '交付与缓存', ['edge']],
  ['perf', '性能专员', '页面加载与资源表现', ['perf']],
  ['supply', '依赖专员', '外部依赖与可用性', ['supply']],
  ['privacy', '隐私专员', '隐私与告知记录', ['privacy']],
  ['discover', '可发现性专员', '公开说明与索引', ['discover']],
  ['cookie', '存储专员', '存储策略', ['cookie']],
].map(([id, name, role, dimensions]) => ({ id, name, role, dimensions, dimension: dimensions[0] }));

export const SPECIALIST_MAP = Object.fromEntries(SPECIALISTS.map(s => [s.id, s]));
