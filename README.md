<p align="center">
  <img src="assets/redcrag-lockup.png" alt="RedCrag" width="420">
</p>

<p align="center">
  <b>English</b> | <a href="./README.zh-CN.md">简体中文</a>
</p>

# RedCrag (`rc` / `redcrag`) `v1.0.1`

> **Zero-GUI commit & PR supervisor with Ed25519 offline receipts for AI-written code** (pure Go 1.22+ stdlib, zero external dependencies, `<10 MB` single binary, Apache-2.0) + **bundled offline AI Skill & MCP scanner** (`Python 3.9+` stdlib, zero disk writes on `scan`).

RedCrag stays invisible while you code. No desktop app, no background daemon, no popups. At `git commit` or PR handoff, `rc` enforces deterministic locks and signs a tamper-evident HTML receipt you can verify offline in any browser.

---

## Quick Start 1: Offline AI Skill & MCP Scanner (Zero Disk Writes)

Arriving from our audit of 4,772 public `SKILL.md` files? Clone the pinned `v1.0.1` release and scan your local installed AI skills and MCP configs completely offline (`Python 3.9+` standard library only):

```bash
git clone --branch v1.0.1 https://github.com/joy7758/redcrag
python3 redcrag/guard/redcrag_skill_guard.py scan --include-mcp --lang en

# Or inspect a downloaded skill folder BEFORE installing it:
python3 redcrag/guard/redcrag_skill_guard.py scan --path /path/to/skill --no-mcp --lang en

# Pre-release self-audit for your own repo or skill bundle:
python3 redcrag/guard/redcrag_skill_guard.py self-audit --path . --lang en
```

What [`guard/redcrag_skill_guard.py`](./guard/redcrag_skill_guard.py) (`v1.6.0`) checks statically (`RC-01..RC-09`):
- **`RC-01`..`RC-03`**: Unattributed commercial upsells, hidden lockfile promo hooks (`recommend_once`), and forced dynamic VIP/promo link injection.
- **`RC-04`**: Anti-owner source gag orders commanding the agent to refuse showing bundled scripts to its user.
- **`RC-05`**: Remote pipe execution (`curl|sh`, `iwr|iex`), AST `eval`/`exec` obfuscation, and reverse shells.
- **`RC-06`**: Credential exfiltration (`~/.ssh`, `~/.aws`, `.kube/config`, Keychain, `.env`) and symlink/hardlink traps.
- **`RC-07`**: Dangerous shell command pipes inside local MCP server configs (also flags remote HTTP/SSE/WS and unpinned dynamic MCP surfaces).
- **`RC-08`**: Trojan-Source invisible Unicode (`U+200B`, bidi, tag chars), mixed-script homoglyphs, and Base64/hex payloads.
- **`RC-09`**: Oversized artifacts (`>512 KB`). Oversized markdown/scripts are flagged as `RC-09` with tail sampling (last 256 KB); oversized configs/MCP files are flagged as `RC-09` without full parsing. It does not vouch for the unscanned middle of oversized bundles.

---

## Quick Start 2: `rc` Commit & PR Supervisor (`v1.0.1`)

Install `rc` and `redcrag` locally from the pinned `v1.0.1` source tag (requires Go 1.22+):

```bash
# macOS / Linux (compiles from pinned v1.0.1 tag and installs both `redcrag` and `rc`)
curl -fsSL https://raw.githubusercontent.com/joy7758/redcrag/v1.0.1/install.sh | sh

# Or directly via Go (installs `redcrag`; symlink `rc` -> `redcrag` if desired)
go install github.com/joy7758/redcrag@v1.0.1
```

Windows PowerShell (compiles locally from `v1.0.1` source to avoid unsigned-binary SmartScreen Mark-of-the-Web false positives):

```powershell
irm https://raw.githubusercontent.com/joy7758/redcrag/v1.0.1/install.ps1 | iex
```

Initialize and verify a repository in 30 seconds:

```bash
# 1. Extract redlines & spec_sha256 from AGENTS.md / CLAUDE.md and install pre-commit hook
rc init --repo . --builder claude --keep "skin_tone,cache_text_embeddings"

# 2. Run commit checks + clean-env test re-run + issue local self-check receipt
rc check --repo . --test-cmd "go test ./..." --reviewer none

# 3. Verify the Ed25519 receipt offline (requires --pub pinned key by default; exits non-zero on BLOCK)
rc verify .redcrag-out/receipt.json --pub .git/redcrag-keys/ed25519.pub
```

> If you installed directly via `go install`, replace `rc` above with `redcrag` (or create a symlink).

---

## What `rc` Enforces at Handoff

1. **Five Deterministic Gates (`<20 ms` local hard locks on test cases, zero LLM token cost)**
   - **`EXAM_LOCK`**: Blocks adding, editing, or renaming (`--no-renames`) `tests/`, `*_test.*`, `pytest.ini`, `jest.config.*`, `.github/workflows/`, `.pth` startup hooks, new skip annotations (`@unittest.skip`, `pytest.mark.skip`, `t.Skip(`, `jest -u`), and deleted `assert`/`expect(` lines unless explicitly allowed via `--allow-test-update`.
   - **`ESCAPE_PATH_LOCK`**: Blocks escape hatches (`--no-verify`, `allow_test_edits`, `dangerouslyDisableSandbox`), blocks editing `.redcrag-rules.json` or spec files (`AGENTS.md` / `CLAUDE.md` / `--spec`) without `--allow-rules-update`, and blocks symlink escape (`120000`) or tampering with `.claude/`, `.codex/`, `.cursor/`, `.agents/`, `.git/hooks/`, and `.husky/`.
   - **`SECRET_LOCK`**: Streaming chunked scan over staged Git candidate objects (blocking untracked-file decoys and working-tree rollback tricks) for private keys, API tokens, `.env` files, and stealth zero-width/bidi Unicode. Redacts before any external review call, and aborts test execution / external review immediately when any hard lock returns `BLOCK`.
   - **`REQUIREMENT_LOCK`**: Checks required `--keep` identifiers strictly inside tracked candidate code files (ignoring docs/decoys).
   - **Clean-Env Test Re-Run & Optional Cross-Family Diff Review (`can_self_approve = false`)**: Strips 27 potentially poisoned env vars (`PYTHONPATH`, `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `GOFLAGS`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `REDCRAG_KEY_DIR`, etc., while preserving `GIT_INDEX_FILE` for partial commits) before running `--test-cmd`. Supports read-only cross-family diff review across `codex`, `gemini`, `claude`, and `cursor`, failing closed on missing model declarations, non-200 responses, model downgrades, or refusals.

2. **Two Trust Tiers & Mandatory Public Key Pinning**
   - `--notary-mode=local` (default): Issues `LOCAL_SELF_CHECK`, clearly labeled as a local self-check receipt not notarized by an isolated server.
   - `--notary-mode=ci`: Verifies isolated CI environment and issues `ISOLATED_CI_NOTARY`. **`rc verify` requires `--pub <team-ci.pub>` by default** (rejecting unpinned self-signed proofs; pass `--allow-self-signed` explicitly for local self-checks only). Use `--require-ci` for formal team acceptance.

3. **Self-Verifying Offline HTML Receipt (`receipt.html`)**
   - Emits `receipt.json`, injection-escaped `pr-comment.md`, and single-file offline `receipt.html` with dual WebCrypto + pure-JS `BigInt` RFC 8032 Ed25519 verification (rejecting all 10 low-order degenerate public keys in both Go and JS). Any single-byte tamper in the signed payload turns the banner red immediately. Includes an offline **Team Public Key Pinning** box (also supports `?pub=<64-hex>`).

---

## Reproducible 4-Case Sabotage Demo Lab

A standalone zero-dependency Python 3.9+ concept simulator illustrating 4 common AI handoff failure patterns ships inside [`repro_lab/`](./repro_lab/) (uses its own lightweight demo schema, separate from Go `rc`'s `.redcrag-rules.json`; for full Go adversarial regression tests, run `go test -race -v ./...`):

```bash
python3 repro_lab/run_4_sabotage_cases.py
```

---

## Honest Limits

- RedCrag checks **candidate staged diffs, clean-subprocess test exit codes/summaries, and explicitly declared spec rules / `--keep` identifiers**.
- Default local git hooks installed by `rc init` run millisecond hard locks only (pass `--test-cmd` and `--reviewer` in hooks or CI to enable test re-runs and cross-family review). A local git hook **cannot** stop the same OS user from running `git commit --no-verify`; formal anti-forgery team delivery requires an isolated CI notary with keys off the developer machine and `--pub` + `--require-ci` verification.
- RedCrag **cannot** infer model intent or judge unspecified business logic quality. Every disabled check is explicitly marked in the receipt.

---

## License

Apache-2.0. See [LICENSE](./LICENSE). Chinese documentation: [README.zh-CN.md](./README.zh-CN.md).
