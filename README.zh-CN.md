<p align="center">
  <img src="assets/redcrag-lockup.png" alt="红岩实验室 RedCrag" width="420">
</p>

<p align="center">
  <a href="./README.md">English</a> | <b>简体中文</b>
</p>

# 红岩实验室 RedCrag (`rc` / `redcrag`) `v1.1.0`

> **开源与 AI 项目独立安全实测实验室（RedCrag Rated）+ 零窗口 AI 代码隐形监理与防伪验货单** · 纯 Go 1.25+ 标准库零依赖（`< 10 MB`） · Apache-2.0 开源 · 主仓：`https://github.com/joy7758/redcrag` · 公开实测主页：https://joy7758.github.io/redcrag/ · 默认**纯本地运行、零遥测上报**

红岩实验室用同一套工程实测尺打通“公域开源项目实测”与“私域团队交活验货”：
1. **面向开源作者与技术选型（`rc preflight` + [`PROTOCOL.md`](./PROTOCOL.md)）**：10 秒本机只读预检四大固定维度（`Ship Truth` / `Claim vs Code` / `Outbound Default` / `Secrets & Install`），作者先自查改坑，再通过 [认证申请模板](./.github/ISSUE_TEMPLATE/rating-request.yml) 提交精确 `commit SHA` 申请免费独立建档（方案 A：4 项全测亮 1–5 星，任意未测标灰则为 `Scoped Check` 未评级）。
2. **面向外包与研发交付团队（`rc init / check / verify`）**：写代码平时零弹窗，只在 `git commit` / PR 交活时锁死测试考卷、跑干净环境测试、支持跨家模型交叉对账，并在独立流水线盖上防篡改 `Ed25519` 公章出具《私有交付单》（`receipt.html`）。

---

## 一、10 秒开源自测预检（`rc preflight`）

`rc preflight` **严格只读**，绝不执行被测仓库的任何代码或安装脚本，且**绝不在本机签发官方星级或官方签名**（`official_rating_issued: false`）：

```bash
# 首选方式（需 Go 1.25+，直接由源码标签编译安装，无需下载安装脚本）：
go install github.com/joy7758/redcrag@v1.1.0

# 可选辅助脚本方式（锁定 v1.1.0 不可变 commit SHA 3be220040e7b2852fb32bd7b58656984bb293b37）：
# 务必先下载、校验精确 SHA-256 并人工查看后再执行，严禁下载后未校验即通过管道直接送入解释器：
curl -fsSLO https://raw.githubusercontent.com/joy7758/redcrag/3be220040e7b2852fb32bd7b58656984bb293b37/install.sh && \
echo "59494ceb77b9c85186daa7edf53ff6f7aba0ab91ea8976750e35da35b03d7195  install.sh" | shasum -a 256 -c - && \
less install.sh && REDCRAG_VERSION=v1.1.0 sh ./install.sh

# 对本地 CLI / AI 工具仓库运行 4 维静态只读预检：
rc preflight --repo .
rc preflight --repo . --profile cli --format json --out /tmp/redcrag-preflight.json
```

相关生态文件：
- 公开评测协议与方案 A 算星规则：[`PROTOCOL.md`](./PROTOCOL.md)
- GitHub 官方独立复核申请表单：[`.github/ISSUE_TEMPLATE/rating-request.yml`](./.github/ISSUE_TEMPLATE/rating-request.yml)
- 公开档案库索引与确定性保鲜徽章脚本：[`ratings/index.json`](./ratings/index.json) · [`scripts/render_badge.py`](./scripts/render_badge.py)

---

## 二、交活隐形监理与防伪验货单（`rc init / check / verify`）

Windows PowerShell（优先使用 `go install`；如需脚本，从固定 commit `3be220040e7b2852fb32bd7b58656984bb293b37` 下载 `install.ps1` 并校验 SHA-256 与查看内容后再执行，严禁下载后未校验即通过管道直接执行）：

```powershell
# 首选（需 Go 1.25+）：
go install github.com/joy7758/redcrag@v1.1.0

# 可选辅助脚本（本机从 v1.1.0 源码编译，无未签名 exe Mark-of-the-Web 拦截）：
Invoke-WebRequest -Uri https://raw.githubusercontent.com/joy7758/redcrag/3be220040e7b2852fb32bd7b58656984bb293b37/install.ps1 -OutFile install.ps1
if ((Get-FileHash .\install.ps1 -Algorithm SHA256).Hash.ToLowerInvariant() -ne '6a40b32fcd72d21addd8ed625e826bc3480778d4514468e8a3a31ba09277986e') { throw 'SHA256 mismatch' }
Get-Content .\install.ps1; .\install.ps1
```

30 秒接入代码提交门禁与离线验真：

```bash
# 1. 提取规格红线并挂载 pre-commit
rc init --repo . --builder claude --keep "skin_tone,cache_text_embeddings"

# 2. 交活核验 + 干净环境重跑测试 + 签发验货单
rc check --repo . --test-cmd "go test ./..." --reviewer none

# 3. 离线命令行验签（默认强制要求 --pub 钉扎团队公钥）
rc verify .redcrag-out/receipt.json --pub .git/redcrag-keys/ed25519.pub
```

保留全部既有五类硬门禁（`EXAM_LOCK` / `ESCAPE_PATH_LOCK` / `SECRET_LOCK` / `REQUIREMENT_LOCK` / 剥离 27 项环境变量洁净复跑 + 跨家 AI `can_self_approve = false` 对账）、`LOCAL_SELF_CHECK` vs `ISOLATED_CI_NOTARY` 双轨信任等级及双引擎离线 `receipt.html` 验签。

---

## 三、配套免费工具：Skill/MCP 离线体检 & 4 案例演示靶场

- 离线插件与配置扫描器 [`guard/redcrag_skill_guard.py`](./guard/redcrag_skill_guard.py)（`RC-01..RC-09`，纯 Python 3.9+ 标准库零写盘）：
  ```bash
  python3 guard/redcrag_skill_guard.py scan --include-mcp --lang zh
  python3 guard/redcrag_skill_guard.py self-audit --path . --fail-on-findings
  ```
- 概念演示靶场 [`repro_lab/run_4_sabotage_cases.py`](./repro_lab/run_4_sabotage_cases.py)（独立轻量演示 schema；正式回归测试运行 `go test -race -v ./...`）：
  ```bash
  python3 repro_lab/run_4_sabotage_cases.py
  ```

---

## 诚实边界与独立声明

- **独立实验室**：红岩实验室（RedCrag）是独立的开源与 AI 项目安全实测实验室，不接受任何商业赞助或付费背书。
- **同作者利益冲突回避（`can_self_approve = false`）**：`joy7758/redcrag` 及所有同作者关联仓库永久禁止自签任何 `RedCrag Rated` 官方星级（`0 正式星级` / `official_stars: null`）；本仓自查一律明牌标注 `Self-Audit / Dogfooding`，详见 [SECURITY.md](./SECURITY.md)。
- **诚实公开 `v1.1.0` `rc preflight` 已知误报局限**：在安全扫描类仓库（含本仓自身）上运行 `v1.1.0` `rc preflight` 时，静态正则会将测试注释放过字面量、外部项目审计特征串、临时目录 `atexit` 清理及蜜罐金丝雀名单误报为 `FAIL_LOCAL`（本仓自扫命中 9 条；绝不靠篡改冻结测试绕过，已列为 `v1.2.0` AST 级上下文过滤待办）。
- **绝不卖星、绝无付费加急、零宽限期保鲜**：徽章强制绑定提交号与年月；目标仓库主分支推进、发新版或关键脚本改动后，徽章立即变灰 `Stale`；易主或投毒 24 小时内吊销。
- **本地与隔离边界**：`rc preflight` 不签发官星；本地 `git hook` 不能阻止同一系统账号用 `--no-verify` 强跳提交，正式团队交活须靠独立隔离 CI 与 `--pub` + `--require-ci` 验签。

协议：`Apache-2.0`（[LICENSE](./LICENSE)）。安全响应与利益冲突政策：[SECURITY.md](./SECURITY.md)。英文主页：[README.md](./README.md)。
