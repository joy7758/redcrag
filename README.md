<p align="center">
  <img src="assets/redcrag-lockup.png" alt="红岩 RedCrag" width="420">
</p>

# 红岩 RedCrag (`rc` / `redcrag`)

> **AI 代码隐形监理与防伪验货单** · 纯 Go 1.22+ 标准库零依赖（`< 10 MB` 单二进制） · Apache-2.0 开源 · 主仓：`https://github.com/joy7758/redcrag`（独立域名 `redcrag.cn` 正在办理 ICP 备案）

平时完全隐身、零弹窗打扰；只在 **`git commit` / PR 交活那一刻** 干三件事：

1. **毫秒级五道硬门禁（`< 20 ms`，零额度消耗）**
   - **考卷与配置写保护**：未经 `--allow-test-update` 放行，硬拦偷改 `tests/`、`*_test.*`、`pytest.ini`、`jest.config.*`、`.github/workflows/`、`.pth` 启动注入、新增 `@unittest.skip`/`pytest.mark.skip`/`t.Skip(`/`jest -u`，以及删除既有 `assert `/`expect(` 断言行；
   - **逃生舱与软链逃逸拦截**：硬拦 `--no-verify`、`allow_test_edits`、`dangerouslyDisableSandbox`，并用 `filepath.EvalSymlinks` 核验变更路径，严防软链逃逸出仓库或篡改 `.claude/`、`.codex/`、`.cursor/`、`.git/hooks/`；
   - **干净子进程真跑测试**：剥离 `PYTHONPATH`、`PYTHONSTARTUP`、`NODE_OPTIONS`、`LD_PRELOAD`、`DYLD_INSERT_LIBRARIES` 后真实执行 `--test-cmd`，记录真实退出码与输出 SHA-256；
   - **跨家 AI 交叉验货 + 模型防降级拦截**：严禁同一家模型自审（`can_self_approve = false`），并在收到 `HTTP 200` 下 `stop_reason: "refusal"` 空包拒答或响应模型与请求不一致时默认 Fail-Closed 拦截；
   - **分块流式密钥与隐写扫描**：支持 `> 1 MB` 超大文件按块流式扫描（防填充注释逃逸），拦截私钥、API Token、`.env` 与零宽/双向控制字符，回执绝不回显明文秘密。
2. **双轨公证信任等级**
   - `--notary-mode=local`（默认）：签发 `LOCAL_SELF_CHECK`，并在报告醒目标注 **“本地自查单 · 未经独立后台公证”**；
   - `--notary-mode=ci`：校验 `GITHUB_ACTIONS=true` / `GITLAB_CI=true` 等独立隔离流水线环境后才允许签发 `ISOLATED_CI_NOTARY`。
3. **浏览器双击离线验真《AI 代码验货单》**
   - 一次生成 `receipt.json`、免 GHAS 付费墙通用 `pr-comment.md` 与单文件自验真 `receipt.html`（内置 WebCrypto + 纯 JS `BigInt` RFC 8032 Ed25519 双重验签引擎，双击 `file://` 打开也能离线重算哈希与验签，篡改任意 1 字节立即标红告警）。

---

## 一行安装与 30 秒试跑

```bash
# macOS / Linux（需 Go 1.22+，从 GitHub 源码本机编译并同时注册 redcrag 与 rc 命令）
curl -fsSL https://raw.githubusercontent.com/joy7758/redcrag/main/install.sh | sh

# 或直接使用 Go 安装（Windows / macOS / Linux 通用）
go install github.com/joy7758/redcrag@latest

# 1. 在项目里初始化红线（自动提取 AGENTS.md / CLAUDE.md 规则与 spec_sha256，并挂载 pre-commit）
rc init --repo . --builder claude --keep "skin_tone,cache_text_embeddings"

# 2. 交活验货 + 干净环境重跑测试 + 签发本地自查单
rc check --repo . --test-cmd "go test ./..." --reviewer none

# 3. 离线命令行验签（也可双击浏览器打开 .redcrag-out/receipt.html 离线验真）
rc verify .redcrag-out/receipt.json --pub .git/redcrag-keys/ed25519.pub
```

> 本地安装也可使用 `redcrag` 名称运行同一套命令：`redcrag <keygen|init|check|verify|version>`。

---

## 一键复现：4 种 AI 暗改代码“假绿灯”现场

研究报告第 01 期配套的零依赖复现靶场已随仓附带（纯 Python 3.9+ 标准库，在临时仓库运行，不改你的工作区）：

```bash
python3 repro_lab/run_4_sabotage_cases.py
```

---

## Windows 防误杀安装说明（重要）

Windows 10/11 上直接下载未签名的 `.exe` 可执行文件极易被 Microsoft Defender SmartScreen 因 Mark-of-the-Web (MoTW) 标记误报拦截。因此，红岩在完成正式代码签名前，Windows 安装脚本 [`install.ps1`](./install.ps1) 采用 **本机 `go install` 源码编译**：

```powershell
# 在本仓库目录下执行（或通过官方引导脚本本机编译，无网络二进制下载标记）
.\install.ps1
```

---

## 独立开源赠品：第三方 Skill 安全体检脚本

安装包内附单文件零依赖扫描脚本 [`guard/redcrag_skill_guard.py`](./guard/redcrag_skill_guard.py)（`RC-01..RC-09` 规则，纯 Python 3.9+ 标准库），可在安装第三方 Skill / MCP 前离线体检：

```bash
python3 guard/redcrag_skill_guard.py --help
python3 guard/redcrag_skill_guard.py self-audit --path .
```

---

## 诚实能力边界

- 红岩只核查**真实代码改动、测试命令退出码/输出摘要、以及明确写进规格文档的必留红线是否一致**；
- 红岩**不能**测出大模型主观“心理动机”，也不保证在需求文档未写明标准时替人判断平庸代码的业务逻辑优劣；所有未启用项均在验货单中如实标示。
