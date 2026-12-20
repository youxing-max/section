# 剖面 SECTION

> 把你的网站剖开看一遍，哪里是错的。

剖面 SECTION 是一个面向网站上线前的安全体检工具。输入一个已获授权的站点，它做真实探测，给出 0 到 100 分的总分、等级、覆盖率、逐项证据，以及按优先级排好的修复行动。

- 完整在线体验：<https://43-159-133-213.sslip.io/>
- GitHub Pages 静态展示：<https://youxing-max.github.io/section/>
- 仓库地址：<https://github.com/youxing-max/section>

> GitHub Pages 只托管静态内容。Pages 上的展示页与自带 `preview.html` 仅展示合成样本或界面截图，不执行真实站点探测、账号登录、私有报告和模型调用；这些功能由 Node 后端提供，需在完整环境中运行。

![剖面 SECTION 首页](docs/assets/article-01-home-desktop.png)

## 它解决什么问题

网站上线前，团队通常会检查证书、TLS、DNS、邮件记录、CSP、HSTS、页面性能、供应链和浏览器权限。信息分散在不同工具里，报告越堆越长，真正要上线的人却难判断：现在能不能发，今天先修哪一项。

剖面 SECTION 把真实检测结果翻译成四件事：

- **看清全貌**：把检测结果汇总为总分、等级与覆盖率，区分通过、未达标、未验证与不适用。
- **行动优先**：每条建议包含当前状态、风险、修复动作和预计分数提升，首页直接给出优先修复项。
- **有据追问**：报告内可直接问“为什么是这个分数”“最应该先修什么”。规则模式无需模型也能回答；接入自己的模型后可生成摘要和流式解读，上下文仍来自同一次真实体检。
- **安全边界**：报告、历史记录和配额按账号隔离；模型 Key 经后端加密保存且不回显；自定义模型接口只允许公网 HTTPS（本机开发可用回环 HTTP）。

![产品价值与能力概览](docs/assets/diagram-02-value-map.png)

## 真实界面

| 一次真实体检概览 | 基于报告的规则问答 |
| --- | --- |
| ![真实体检报告](docs/assets/article-02-report-overview.png) | ![规则问答](docs/assets/article-05-report-qa.png) |
| **自定义模型设置** | **手机首页** |
| ![自定义模型设置](docs/assets/article-04-custom-model-settings.png) | ![手机首页](docs/assets/article-07-mobile-home.png) |

## 主要能力

- 多维度的真实网站探测与评分：传输安全、浏览器防护、信息暴露、DNS 与邮件、边缘就绪、性能、供应链、隐私与 Cookie 等。
- N/A 不按 0 分计算；全部不适用时显示无法评分，避免制造虚假的高危。
- 修复优先级、配置建议与预计提升；支持自定义 OpenAI 兼容完整接口、模型名与 Key。
- 账号注册与登录、私有报告与历史记录、每账号调用配额、按账号加密保存模型配置。
- 服务端使用随机盐 scrypt 密码摘要、会话 Token 摘要存储、HttpOnly 与 SameSite 等 Cookie 保护；模型配置使用 AES-256-GCM 加密。
- 自定义模型接口地址的 DNS 与公网地址校验、解析结果固定和重定向防护。

## 本地运行

需要 Node.js 20 或更新版本。运行与测试主要使用 Node 内置模块，不安装第三方依赖也可以启动和跑测试。

```bash
git clone https://github.com/youxing-max/section.git
cd section
cp .env.example .env
# 可选：在 .env 填写 SHIPCHECK_LLM_*，不配置时自动使用规则模式
npm test
npm start
```

默认访问 `http://127.0.0.1:7077`。生产或公网部署时请设置自己的 HTTPS 反向代理、独立存储密钥和管理数据目录权限，不要把 `.env`、`data/` 或用户报告提交进仓库。

当前测试规模：全量 125 项，124 项通过，1 项因本机环境依赖跳过，0 失败。此数字对应仓库冻结时的本地验证，后续改动请重新运行 `npm test`。

## 配置说明

配置通过环境变量或 `.env` 注入。`.env.example` 只含占位值。

| 变量 | 说明 |
| --- | --- |
| `PORT`、`HOST` | 本地监听端口与地址，默认 `127.0.0.1:7077` |
| `SHIPCHECK_LLM_BASE_URL` | OpenAI 兼容接口地址，可选 |
| `SHIPCHECK_LLM_API_KEY` | 模型接口密钥，可选；不要提交真实值 |
| `SHIPCHECK_LLM_MODEL` | 模型名称，可选 |

用户也可以在站内“模型设置”里保存自己的模型配置，选择固定供应商或自定义 OpenAI 兼容接口。

## 架构

![系统结构图](docs/assets/diagram-01-architecture.png)

- **浏览器**：使用完整前端完成注册登录、提交获授权目标、查看报告与追问。
- **EdgeOne Makers Production**：托管静态前端和 `node-functions/api/**` 代理入口，检查方法、路径、Origin 与 Cookie 白名单后，经证书钉扎的 HTTPS 转发至授权源站。
- **授权源站 Node 服务**：`server.mjs` 与 `lib/` 承载真实 DNS、TLS、HTTP 探测、评分、账号和私有报告、模型调用与配额。
- **数据**：账号与会话在 `data/accounts.sqlite`，私有报告与模型配置按账号分区保存；真实运行数据绝不提交到版本库。

## 部署方式

完整版本需要 Node 常驻服务，GitHub Pages 只能托管 `docs/` 静态展示页。当前线上完整版通过 EdgeOne Makers Skills CLI 发布到 Production：

```bash
node scripts/prepare-edge-production.mjs
PAGES_SOURCE=skills makers deploy <build-dir> --platform skill-unknown -e production --json
```

部署前请使用自己的环境变量、密钥和域名，并在真实入口验证注册、登录、模型配置、体检、跨源拒绝与静态资源加载。部署回执和内部运维资料不包含在这个公开源码仓库中。

## 目录

```text
.
├── public/           前端页面、样式与交互
├── lib/              探测、检查、评分、存储、模型、代理等模块
├── node-functions/   EdgeOne Makers 函数入口
├── scripts/          构建、部署准备与合成测试夹具
├── sql/              数据库结构参考
├── test/             Node 原生测试套件
├── docs/             GitHub Pages 静态展示页（合成样本与截图，不含后端）
├── server.mjs        Node HTTP 服务入口
├── .env.example      环境变量占位示例
└── package.json
```

## 使用边界

- 仅对你拥有或已获明确授权的站点执行探测。
- 体检结果是上线前配置与暴露面的辅助检查，不替代渗透测试、代码审计或正式安全评估。
- 本项目公开副本不包含任何真实用户账号、报告、模型密钥、部署凭据或服务器运维记录。

## License

当前仓库暂未声明开源许可证。未经作者许可，请勿将代码用于商业再分发；欢迎阅读、体验与提交问题。
