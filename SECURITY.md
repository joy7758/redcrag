# Security Policy & Conflict-of-Interest Boundary / 安全响应与利益冲突声明

## 1. Supported Versions

| Version / Branch | Security & CI Status | Notes |
| --- | --- | --- |
| `main` | Active (`ci.yml`) | Public documentation and CI updates |
| `v1.1.0` (`3be220040e7b2852fb32bd7b58656984bb293b37`) | Frozen release tag | Compiled locally from Go 1.25+ source |
| `< v1.1.0` | Unsupported | Upgrade to `v1.1.0` or `main` |

## 2. Reporting a Vulnerability

Please report suspected vulnerabilities in `redcrag` (`rc`), its GitHub Actions workflows, or its receipt verifier privately via GitHub Security Advisories on `https://github.com/joy7758/redcrag/security/advisories/new` (or open a non-sensitive public issue at `https://github.com/joy7758/redcrag/issues` if the issue is already public in source).

Please include:
- Target commit SHA and command invoked (`rc preflight`, `rc check`, `rc verify`, or script path);
- Minimal reproduction input and expected vs. observed fail-closed behavior;
- No private keys, personal tokens, or secret `.env` contents.

## 3. Free Maintainer Retest & Dispute Channel (`PROTOCOL.md`)

- **Free Commit-Pinned Retests**: Any upstream open-source maintainer whose project appears in [`ratings/index.json`](./ratings/index.json) may submit a fixed commit SHA via [`.github/ISSUE_TEMPLATE/rating-request.yml`](./.github/ISSUE_TEMPLATE/rating-request.yml) for a free retest under [`PROTOCOL.md`](./PROTOCOL.md).
- **Zero Paid Fast-Track / Zero Paid Stars**: RedCrag does not sell stars, expedited queue placement, or deletion of verified `POOR` findings.

## 4. Strict Conflict-of-Interest Policy (`Self-Audit / Dogfooding`, `can_self_approve = false`)

- Author-affiliated repositories (`joy7758/redcrag` and any other repository owned or controlled by `joy7758`) are **permanently barred from receiving self-issued `RedCrag Rated` official stars** (`official_stars: null`, `0 Official Stars`).
- Any audit run by the RedCrag team against `joy7758/redcrag` must be explicitly labeled **`Self-Audit / Dogfooding` (`can_self_approve = false`)** across issues, PRs, docs, and public posts, and must never impersonate an independent third-party rating.

---

## 中文简要说明

- **支持版本**：当前支持 `main` 分支与冻结源码发行版 `v1.1.0`（`3be220040e7b2852fb32bd7b58656984bb293b37`）。
- **漏洞反馈**：可通过本仓库 GitHub Security Advisories 私密提交，非敏感问题或公开源码核查也可直接在 Issues 公开提交。
- **外部维护者免费复测**：任何已在公开档案库收录的开源项目维护者，均可使用 `.github/ISSUE_TEMPLATE/rating-request.yml` 提交修复后的精确 Commit SHA 申请免费独立复测，无付费插队与付费删红灯通道。
- **永久利益冲突回避（`can_self_approve = false`）**：`joy7758/redcrag` 及所有同作者关联仓库**永久禁止自签任何 `RedCrag Rated` 官方星级**（`0 Official Stars` / `official_stars: null`）。本仓库自检只能明牌标注为 `Self-Audit / Dogfooding`，不得冒充独立第三方评星。
