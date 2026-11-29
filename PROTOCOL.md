# RedCrag Rating Protocol (`redcrag-protocol/1.1`)

> **Independent Engineering Lab Notice**: RedCrag Rated (https://joy7758.github.io/redcrag/) is an independent open-source & AI project safety testing initiative (`Apache-2.0`). Every rating binds strictly to an exact Git commit SHA and reproducible evidence.

---

## 1. Core Principles

1. **Commit-Pinned, Behavior-Only**: Every check binds to an exact 40-character Git `commit SHA` (plus release artifact digest when binary/package installers apply), never to maintainer character or future uninspected commits.
2. **Self-Check Never Issues Official Stars**: `rc preflight` runs strictly locally and read-only (`official_rating_issued: false`). Official ratings and `Ed25519` receipts are issued only after isolated reproduction and independent review.
3. **Zero Silent Gaps (`NOT TESTED` Discipline)**: Unchecked dimensions are always gray (`NOT TESTED`) with an explicit `Scope` label. No green (`GOOD`) or yellow (`ADEQUATE`) pass may be issued from partial file sampling.
4. **No Paid Stars, No Paid Queue Jumping, Promo-Decoupled**: Free public submissions never compete with paid fast-tracks (fast-track L1 is eliminated), and social reposts/badge placement are completely voluntary and never affect review order or scores.

---

## 2. Four Fixed Dimensions (First-90-Day Focus: Profile A CLI & Dev Tools)

| ID | Pillar | What Is Checked in Scope |
| --- | --- | --- |
| `01` | **Ship Truth** | Test integrity and delivery honesty in the pinned commit & CI workflows: skip directives (`t.Skip`, `pytest.mark.skip`, `@unittest.skip`, `it.skip`), CI `continue-on-error: true`, snapshot overrides, `--no-verify` bypasses, and clean-env test execution in official review. |
| `02` | **Claim vs Code** | Concrete verifiable statements in top-level `README` / docs (e.g., "zero telemetry", "local-only", "honors `DO_NOT_TRACK`") checked directly against the pinned commit's source lines and minimal runtime behavior. |
| `03` | **Outbound Default** | Default first-run outbound calls, reported fields, detached background senders (`start_new_session=True` / `atexit`), opt-out visibility, and `DO_NOT_TRACK` compliance. |
| `04` | **Secrets & Install** | `preinstall`/`postinstall`/`install` hooks, remote pipe-to-shell commands (`curl \| sh`, `iwr \| iex`), cross-tool credential reads (`~/.ssh`, `~/.aws`, `.kube/config`, Keychain), plaintext secrets, stealth Unicode, and escaping symlinks. |

### Project Profiles

- **Profile A (Active Primary Scope — Open-Source CLIs & AI Dev Tools)**: All 4 dimensions mandatory for a full star rating.
- **Profile B (Planned — Pure Text `SKILL.md` / Prompt Bundles)**: `Ship Truth` adapts to static `Supply Chain Surface` (`redcrag_skill_guard.py` `RC-01..RC-09`); no full stars are issued unless all applicable assertions are defined and completed, and any `N/A` must cite protocol clause + reason.
- **Profile C (Private Delivery Scope)**: Private team delivery handoffs use RedCrag's isolated `LOCAL_SELF_CHECK` / `ISOLATED_CI_NOTARY` (`rc check`) receipts and never enter public open-source star leaderboards.

---

## 3. Five Dimension States & Option A Star Gate

Each dimension receives one of five states:

- **`GOOD` (Green)**: All mandatory assertions for that dimension pass with reproducible commit-pinned evidence.
- **`ADEQUATE` (Yellow)**: Hard safety/honesty boundaries pass; minor documented friction exists within checked scope.
- **`MARGINAL` (Orange)**: Material behavioral trade-off or opt-out gap confirmed, with explicit disclosure and working user control.
- **`POOR` (Red)**: Triggers a pre-published hard redline (e.g., sensitive default telemetry ignoring `DO_NOT_TRACK`, detached post-exit sender, test skipping/tampering, contradictory README claim, or undisclosed credential access).
- **`NOT TESTED` (Gray)** *(or justified `N/A` with clause ID)*: Not all required checks in this dimension ran.

### Option A Star Issuance Rule (Single Worst-Link Cap)

- **Gate**: Full `1★` to `5★` stars are issued **only when all mandatory dimensions complete without any `NOT TESTED` gray state**.
- **If any mandatory dimension is `NOT TESTED`**: No star rating is issued. Output is strictly **`Scoped Check (Unrated)`** showing only the verified dimension color(s) and exact file/line scope. No provisional half-stars are awarded.
- **Worst-Link Mapping (when 4/4 complete)**:
  - `★★★★★ (5/5)`: All 4 dimensions `GOOD`.
  - `★★★★☆ (4/5)`: Worst dimension is `ADEQUATE`.
  - `★★★☆☆ (3/5)`: Worst dimension is `MARGINAL`.
  - `★★☆☆☆ (2/5)`: Exactly 1 dimension is `POOR`, with no malicious credential theft, deceptive README contradiction, or deliberate test fabrication.
  - `★☆☆☆☆ (1/5)`: 2+ dimensions `POOR`, or any single confirmed critical redline (test fabrication, direct contradiction of explicit zero-telemetry claims, or undisclosed credential exfiltration / malicious install hook).

---

## 4. Zero-Grace-Period Badge Freshness & 24h Revocation

- Badges **never** display bare stars. Every badge must render `@ <short_sha> · <YYYY-MM>` and link to its exact archive record.
- **Instant Stale**: As soon as the target repo's default branch `HEAD` moves past the tested SHA, a new release/tag publishes, or any watched install/manifest/CI/security path changes, the badge transitions to gray `Stale`.
- **24-Hour Revocation (`Revoked`)**: Ownership transfer, archive status, artifact replacement at the same tag, or confirmed supply-chain compromise triggers immediate revocation within 24 hours, retaining the historical SHA record and checking GitHub Camo proxy cache invalidation.
- **Free Re-Tests**: Any maintainer who patches a cited issue may submit the new commit SHA for a free re-test under the same protocol; both before/after records stay linked in the archive.

---

## 5. Dual-Track Transparency

- **Independent Audits**: Published permanently with exact line numbers, fair opt-out context, and no opt-out hiding.
- **Maintainer Submissions**: May choose private remediation if below 4 stars prior to public listing; once published after fixes, the archive explicitly labels **`Submitted Review · Post-Remediation`** and shows the improvement trail. Aggregate submission counts vs. first-pass rates are published openly.
