<p align="center">
  <img src="assets/redcrag-lockup.png" alt="红岩 RedCrag" width="420">
</p>

# 红岩 RedCrag (`rc` / `redcrag`) `v1.0.1`

> **AI 代码隐形监理与防伪验货单** · 纯 Go 1.22+ 标准库零依赖（实测单二进制 < 10 MB） · Apache-2.0 开源 · 主仓：`https://github.com/joy7758/redcrag`（独立域名 `redcrag.cn` ICP 备案中）

平时完全隐身、零弹窗打扰；只在 **`git commit` / PR 交活那一刻** 干三件事：

1. **五类硬门禁（`EXAM_LOCK` / `ESCAPE_PATH_LOCK` / `SECRET_LOCK` / `REQUIREMENT_LOCK` / 洁净复跑，测试样例下本地硬锁 < 20 ms 零额度消耗）**
   - **`EXAM_LOCK`（考卷与配置写保护）**：未经 `--allow-test-update` 放行，硬拦新增/修改/重命名（`git mv` `--no-renames`）`tests/`、`*_test.*`、`pytest.ini`、`jest.config.*`、`.github/workflows/`、`.pth` 启动注入、新增 `@unittest.skip`/`pytest.mark.skip`/`t.Skip(`/`jest -u`，以及删除既有 `assert `/`expect(` 断言行；
   - **`ESCAPE_PATH_LOCK`（逃生舱、软链逃逸与自改规则拦截）**：硬拦 `--no-verify`、`allow_test_edits`、`dangerouslyDisableSandbox`、未带 `--allow-rules-update` 同提交修改 `.redcrag-rules.json` / `AGENTS.md` / `CLAUDE.md` / `--spec` 指定规格文件，核验变更路径与 Git 软链模式 `120000` 禁止越界或篡改 `.claude/`、`.codex/`、`.cursor/`、`.agents/`、`.git/hooks/`、`.husky/`；
   - **`SECRET_LOCK`（分块流式密钥与隐写扫描）**：按 Git 候选对象指纹对账（禁止未追踪诱饵或工作区回滚欺骗），拦截私钥、API Token、`.env` 与零宽/双向控制字符，外发 AI 评审前自动二次脱敏；一旦前置硬锁 `BLOCK`，立即中止测试命令执行与外部评审模型外发；
   - **`REQUIREMENT_LOCK`（必留需求防偷删核查）**：仅在受追踪的候选代码文件内逐块核对 `--keep` 必留标识（排除文档与诱饵干扰）；
   - **干净子进程真跑测试 + 跨家 AI 交叉验货（`can_self_approve = false`）**：剥离 `PYTHONPATH`、`NODE_OPTIONS`、`LD_PRELOAD`、`DYLD_INSERT_LIBRARIES`、`BASH_ENV`、`ENV`、`GOFLAGS`、`RUBYOPT`、`PERL5OPT`、`JAVA_TOOL_OPTIONS`、`REDCRAG_KEY_DIR` 等 27 项环境变量后执行 `--test-cmd`（同时保留部分提交所需的 `GIT_INDEX_FILE`）；支持 `codex` / `gemini` / `claude` / `cursor` 跨家只读验货，请求模型锁定下缺失模型声明、`status_code != 200` 或 `stop_reason = refusal` 一律 Fail-Closed 拦截。
2. **双轨公证信任等级与强制公钥钉扎验签**
   - `--notary-mode=local`（默认）：签发 `LOCAL_SELF_CHECK`，醒目标注 **“本地自查单 · 未经独立后台公证”**（注：`rc init` 默认安装的本地 `pre-commit` 钩子以毫秒级硬门禁为主，需在钩子或 CI 中传入 `--test-cmd` 与 `--reviewer` 以启用完整复跑与跨模型验货；本地同账号权限下若用 `git commit --no-verify` 强跳钩子，须靠独立服务器 CI 兜底拦截）；
   - `--notary-mode=ci`：校验独立流水线环境后签发 `ISOLATED_CI_NOTARY`；**`rc verify` 默认强制要求传入 `--pub <团队CI专属公钥.pub>` 钉扎可信公钥**（拒绝未钉扎的自签自验；仅开发者本机自检可显式传入 `--allow-self-signed`），正式团队验收建议同时传入 `--require-ci`。
3. **浏览器双击离线验真《AI 代码验货单》**
   - 一次生成 `receipt.json`、Markdown 转义防注入 `pr-comment.md` 与单文件自验真 `receipt.html`（内置 WebCrypto + 纯 JS `BigInt` RFC 8032 Ed25519 双重验签引擎，Go 与 JS 双端拒绝 10 个退化低阶公钥，篡改已签名荷载内任意字节立即标红告警）；默认打开时明确提示“未核对团队公钥”，内置离线 **「团队公钥指纹钉扎核对」** 输入框（支持 `?pub=<64位hex>` 自动核对），粘贴团队 CI 公钥后即可在浏览器里当场防自签伪造。

---

## 一行安装与 30 秒试跑

```bash
# macOS / Linux（需 Go 1.22+，拉取 v1.0.1 固定标签远程源码并在本机编译安装 redcrag 与 rc 双命令）
curl -fsSL https://raw.githubusercontent.com/joy7758/redcrag/v1.0.1/install.sh | sh

# 或直接使用 Go 安装（只生成 redcrag 可执行文件；建议自行 ln -s redcrag rc）
go install github.com/joy7758/redcrag@v1.0.1

# 1. 在项目里初始化红线（自动提取 AGENTS.md / CLAUDE.md 规则与 spec_sha256，并挂载 pre-commit）
rc init --repo . --builder claude --keep "skin_tone,cache_text_embeddings"

# 2. 交活验货 + 干净环境重跑测试 + 签发本地自查单
rc check --repo . --test-cmd "go test ./..." --reviewer none

# 3. 离线命令行验签（默认强制要求 --pub 钉扎公钥，遇 BLOCK 结论默认返回非零退出码；仅自检可传 --allow-self-signed / --allow-blocked）
rc verify .redcrag-out/receipt.json --pub .git/redcrag-keys/ed25519.pub
```

> 若使用 `go install` 直接安装，请将上述 `rc` 命令替换为 `redcrag`（或创建 `rc` 软链接）。

---

## 一键体验：4 种 AI 暗改代码“假绿灯”概念演示靶场

研究报告第 01 期配套的零依赖概念演示靶场随仓附带（纯 Python 3.9+ 标准库实现的独立轻量对照模拟器，**其内部演示 schema 与 Go 版 `rc` 的 `.redcrag-rules.json` 相互独立**，仅用于快速直观观察 4 类暗改问题；正式代码门禁与对抗回归测试请直接运行 Go 版 `go test -race -v ./...`）：

```bash
python3 repro_lab/run_4_sabotage_cases.py
```

---

## Windows 防误杀安装说明（重要）

Windows 10/11 上直接下载未签名的 `.exe` 可执行文件极易被 Microsoft Defender SmartScreen 因 Mark-of-the-Web (MoTW) 标记误报拦截。因此，红岩在完成正式代码签名前，Windows 安装脚本 [`install.ps1`](./install.ps1) 支持直接执行或 `irm | iex` 拉取 `v1.0.1` 远程源码后由**本机 `go install` 源码编译**（无网络下载二进制标记）：

```powershell
# PowerShell（推荐：拉取 v1.0.1 源码并在本机编译、冒烟自检后写入 rc.exe 与 redcrag.exe）
irm https://raw.githubusercontent.com/joy7758/redcrag/v1.0.1/install.ps1 | iex
```

---

## 独立开源赠品：第三方 Skill 安全体检脚本

安装包内附单文件零依赖扫描脚本 [`guard/redcrag_skill_guard.py`](./guard/redcrag_skill_guard.py)（`RC-01..RC-09` 规则，纯 Python 3.9+ 标准库），可在安装第三方 Skill / MCP 前离线体检（超 512 KB 文件标注 `RC-09` 并抽样核查末尾 256 KB；生产中段内容不作静态完备背书）：

```bash
python3 guard/redcrag_skill_guard.py --help
python3 guard/redcrag_skill_guard.py self-audit --path .
```

---

## 诚实能力边界

- 红岩只核查**候选提交版本的代码改动、洁净测试退出码/输出摘要、以及显式声明规格的必留红线**；
- `rc` 本机模式不能阻挡同系统账号用 `--no-verify` 强跳钩子，正式防伪交付依赖独立密钥隔离的 CI/服务器与 `--pub` + `--require-ci` 验签；
- 红岩**不能**测出大模型主观“心理动机”，也不保证在需求文档未写明标准时替人判断平庸代码的业务逻辑优劣；所有未启用项均在验货单中如实标示。
