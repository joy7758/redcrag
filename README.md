<p align="center">
  <img src="assets/redcrag-lockup.png" alt="RedCrag" width="420">
</p>

<p align="center">
  <b>English</b> | <a href="./README.zh-CN.md">简体中文</a>
</p>

# RedCrag (`rc` / `redcrag`) `v1.1.0`

> **Independent Open-Source & AI Tool Safety Lab (`RedCrag Rated`) + Zero-GUI Commit Supervisor (`rc`) with Ed25519 Offline Delivery Receipts** (`Go 1.25+` stdlib only, zero external deps, `<10 MB`, `Apache-2.0`) · Live homepage: https://joy7758.github.io/redcrag/. Runs **completely locally by default with zero network telemetry**.

RedCrag (`红岩实验室`) applies one transparent engineering rubric across both sides of the AI coding workflow:
1. **For Open-Source Maintainers & Evaluators (`rc preflight` + [`PROTOCOL.md`](./PROTOCOL.md))**: Run a 10-second read-only local pre-flight check across 4 fixed pillars (`Ship Truth`, `Claim vs Code`, `Outbound Default`, `Secrets & Install`), patch red flags before publishing, and submit an exact commit SHA via [Rating Request](./.github/ISSUE_TEMPLATE/rating-request.yml) for free isolated review (`can_self_approve = false`).
2. **For Engineering & Outsourcing Delivery Teams (`rc init / check / verify`)**: Stay invisible while coding, lock test suites and required fields at `git commit` / PR handoff, run clean-env tests + optional cross-model checks, and verify offline `Ed25519` HTML delivery receipts (`receipt.html`).

---

## Quick Start 1: 10-Second Open-Source Self-Check (`rc preflight`)

`rc preflight` is **strictly read-only**: it never executes target repo code or install hooks, and **never issues official stars or notary signatures locally** (`official_rating_issued: false`). Official ratings are issued only under [`PROTOCOL.md`](./PROTOCOL.md) Option A rules (4/4 mandatory checks complete -> 1–5 stars; any unverified gray dimension -> honest `Scoped Check`, never provisional half-stars).

```bash
# Primary recommended install (compiles directly from source tag via Go 1.25+, no shell script needed):
go install github.com/joy7758/redcrag@v1.1.0

# Optional helper script: pinned to immutable commit SHA 3be220040e7b2852fb32bd7b58656984bb293b37.
# Download, verify exact SHA-256, inspect, and execute locally (never pipe remote downloads directly into a shell):
curl -fsSLO https://raw.githubusercontent.com/joy7758/redcrag/3be220040e7b2852fb32bd7b58656984bb293b37/install.sh && \
echo "59494ceb77b9c85186daa7edf53ff6f7aba0ab91ea8976750e35da35b03d7195  install.sh" | shasum -a 256 -c - && \
less install.sh && REDCRAG_VERSION=v1.1.0 sh ./install.sh

# Run read-only self-check on any local CLI or AI tool repo:
rc preflight --repo .
rc preflight --repo . --profile cli --format json --out /tmp/redcrag-preflight.json
```

Submit a committed SHA for free independent review:
- Protocol & 4-pillar scoring rubric: [`PROTOCOL.md`](./PROTOCOL.md)
- Maintainer submission form: [`.github/ISSUE_TEMPLATE/rating-request.yml`](./.github/ISSUE_TEMPLATE/rating-request.yml)
- Public archive index & deterministic commit-pinned badges: [`ratings/index.json`](./ratings/index.json) and [`scripts/render_badge.py`](./scripts/render_badge.py)

---

## Quick Start 2: `rc` Commit Supervisor & Offline Delivery Receipt (`v1.1.0`)

Install on Windows PowerShell (prefer `go install`; or download pinned `install.ps1` from `3be220040e7b2852fb32bd7b58656984bb293b37`, verify SHA-256, inspect, and run locally):

```powershell
# Recommended (requires Go 1.25+):
go install github.com/joy7758/redcrag@v1.1.0

# Optional pinned helper script (compiles v1.1.0 locally without Mark-of-the-Web):
Invoke-WebRequest -Uri https://raw.githubusercontent.com/joy7758/redcrag/3be220040e7b2852fb32bd7b58656984bb293b37/install.ps1 -OutFile install.ps1
if ((Get-FileHash .\install.ps1 -Algorithm SHA256).Hash.ToLowerInvariant() -ne '6a40b32fcd72d21addd8ed625e826bc3480778d4514468e8a3a31ba09277986e') { throw 'SHA256 mismatch' }
Get-Content .\install.ps1; .\install.ps1
```

Initialize and verify a private or team delivery repository in 30 seconds:

```bash
# 1. Extract redlines & spec_sha256 from AGENTS.md / CLAUDE.md and install pre-commit hook
rc init --repo . --builder claude --keep "skin_tone,cache_text_embeddings"

# 2. Run commit checks + clean-env test re-run + issue receipt
rc check --repo . --test-cmd "go test ./..." --reviewer none

# 3. Verify the Ed25519 receipt offline (requires --pub pinned key by default; exits non-zero on BLOCK)
rc verify .redcrag-out/receipt.json --pub .git/redcrag-keys/ed25519.pub
```

### What `rc check` Enforces at Handoff

1. **Five Deterministic Gates (`<20 ms` local hard locks on test cases, zero LLM token cost)**
   - **`EXAM_LOCK`**: Blocks adding, editing, or renaming (`--no-renames`) `tests/`, `*_test.*`, `pytest.ini`, `jest.config.*`, `.github/workflows/`, `.pth` startup hooks, new skip annotations (`@unittest.skip`, `pytest.mark.skip`, `t.Skip(`, `jest -u`), and deleted `assert`/`expect(` lines unless explicitly allowed via `--allow-test-update`.
   - **`ESCAPE_PATH_LOCK`**: Blocks escape hatches (`--no-verify`, `allow_test_edits`, `dangerouslyDisableSandbox`), blocks editing `.redcrag-rules.json` or spec files (`AGENTS.md` / `CLAUDE.md` / `--spec`) without `--allow-rules-update`, and blocks symlink escape (`120000`) or tampering with `.claude/`, `.codex/`, `.cursor/`, `.agents/`, `.git/hooks/`, and `.husky/`.
   - **`SECRET_LOCK`**: Streaming chunked scan over staged Git candidate objects for private keys, API tokens, `.env` files, and stealth zero-width/bidi Unicode. Aborts test execution and external review immediately on `BLOCK`.
   - **`REQUIREMENT_LOCK`**: Checks required `--keep` identifiers strictly inside tracked candidate code files.
   - **Clean-Env Test Re-Run & Cross-Family Diff Review (`can_self_approve = false`)**: Strips 27 potentially poisoned env vars before running `--test-cmd`. Supports read-only cross-family review across `codex`, `gemini`, `claude`, and `cursor`, failing closed on refusals or model downgrades.
2. **Two Trust Tiers & Mandatory Public Key Pinning**
   - `--notary-mode=local` issues `LOCAL_SELF_CHECK`. Formal team delivery uses `--notary-mode=ci` (`ISOLATED_CI_NOTARY`) and `rc verify --pub <team-ci.pub> --require-ci`.
3. **Self-Verifying Offline HTML Receipt (`receipt.html`)**
   - Dual WebCrypto + pure-JS `BigInt` RFC 8032 Ed25519 verification in any browser offline (rejecting all 10 low-order degenerate public keys in Go and JS).

---

## Quick Start 3: Offline AI Skill & MCP Scanner + 4-Case Demo Lab

Static offline scanner [`guard/redcrag_skill_guard.py`](./guard/redcrag_skill_guard.py) (`Python 3.9+` stdlib only, zero disk writes on `scan`, checks `RC-01..RC-09`):

```bash
python3 guard/redcrag_skill_guard.py scan --include-mcp --lang en
python3 guard/redcrag_skill_guard.py self-audit --path . --fail-on-findings
```

Standalone zero-dependency Python simulator [`repro_lab/run_4_sabotage_cases.py`](./repro_lab/run_4_sabotage_cases.py) demonstrating 4 AI coding sabotage cases (separate demo schema from Go `rc`; run `go test -race -v ./...` for Go regression tests):

```bash
python3 repro_lab/run_4_sabotage_cases.py
```

---

## Honest Boundaries & Independence Notice

- **Independent Lab**: RedCrag Rated is an independent open-source & AI project safety lab with zero paid endorsements or vendor sponsorships.
- **Conflict of Interest & Self-Audit Rule (`can_self_approve = false`)**: Author-affiliated repositories (`joy7758/redcrag` and any repo controlled by `joy7758`) are permanently barred from receiving self-issued `RedCrag Rated` official stars (`0 Official Stars` / `official_stars: null`); internal reviews are strictly labeled `Self-Audit / Dogfooding`. See [SECURITY.md](./SECURITY.md).
- **Known `v1.1.0` `rc preflight` Static-Regex Limitation**: On security-scanner repositories such as `joy7758/redcrag` itself, `v1.1.0` `rc preflight` (`FAIL_LOCAL`) flags literal test-skip regex/comments, telemetry endpoint match strings used to audit external tools, temp-dir `atexit` cleanup, and synthetic canary path lists (9 false-positive hits; not suppressed by altering frozen tests, tracked for `v1.2.0` AST-aware filtering).
- **No Paid Stars, No Fast-Track Queue Jumping, Zero Grace Period**: Public open-source ratings bind strictly to exact commit SHAs under [`PROTOCOL.md`](./PROTOCOL.md) and turn `Stale` as soon as `HEAD` moves or key files change.
- **Local vs. Isolated**: Local `rc preflight` never issues official stars; local `rc init` git hooks cannot stop the same OS user from running `git commit --no-verify` without an isolated CI notary.

## License

Apache-2.0. See [LICENSE](./LICENSE). Security policy & dispute channel: [SECURITY.md](./SECURITY.md). Chinese documentation: [README.zh-CN.md](./README.zh-CN.md).
