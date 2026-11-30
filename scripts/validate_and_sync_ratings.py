#!/usr/bin/env python3
"""
RedCrag Protocol v1.2 / v2.1 FDO Ratings Validator, Dual-Target Site Sync, and Stage 1/2 Gate.

Stage 1 (--stage pre-review):
  - Does NOT require --review-receipt, redcrag-v2-release-locked.md, or release-attestation.json.
  - Enforces Step A (strict JSON, SAFE_FDO_COMPONENT_RE, USTAR lengths, unique ids/slugs,
    short_sha, calendar YYYY-MM, non-empty 64-hex canonical digest, ledger recompute) ->
    Step B (anchored dirfd container evidence reads + mixed-phase policy validation) ->
    Step C (pre-write full-path conflict/case-alias check + pre-write dual clean-room gate ->
    atomic dirfd writes -> managed projects/ orphan convergence preserving 4 locked badges).

Stage 2 (--stage post-review):
  - Verifies ALL Stage 1 checks without mutating audited files, verifies ALL-PASS three-party
    --review-receipt hashes (including v21-verification-evidence.md and all evidence bundles),
    and creates/rebuilds release-attestation.json and .agents/rules/redcrag-v2-release-locked.md
    (never touching redcrag-v1-release-locked.md).
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from isolated_container_audit import evaluate_full_repo_evidence
from rating_policy_v12 import (
    ARCHIVE_STATUS_VALUES,
    FDO_HEADER_REQUIRED_KEYS,
    INTEROP_ROOT,
    PolicyError,
    REPO_ROOT,
    SAFE_FDO_COMPONENT_RE,
    canonical_json_bytes_pretty,
    compute_record_canonical_digests,
    find_forbidden_terms,
    loads_strict_json,
    parse_iso8601_utc,
    read_bytes_dirfd_from_root,
    read_bytes_nofollow,
    resolve_safe_repo_path,
    sha256_file_nofollow,
    sha256_hex,
    validate_live_monitoring_attestation,
    validate_monitoring_git_dir,
    validate_public_link_url,
    validate_record_policy_and_lifecycle,
    validate_safe_rel_path,
)
from render_badge import render_badge_svg
from render_project_page import render_project_detail_html

DATA_START_MARKER = "<!-- REDCRAG_RATINGS_DATA_START -->"
DATA_END_MARKER = "<!-- REDCRAG_RATINGS_DATA_END -->"

LOCKED_HISTORICAL_BADGE_NAMES: frozenset[str] = frozenset({
    "browser-use-456ff15.svg",
    "example-5star-demo.svg",
    "example-stale.svg",
    "example-revoked.svg",
})

P0_VISIBLE_FORBIDDEN_RE = re.compile(
    r"([★☆]|\b\d+\s*/\s*5(?:\s*REF)?\b|\d+[–-]\d+\s*颗?星|(?:预估|参考|暂定)[^。；;\n]{0,16}\d+\s*颗?星|"
    r"\d+\s*颗?星(?:预估|预警)|参考星级|预估星级|预估定级|试运行预估|正式(?:公证)?签章将与第\s*\d+\s*批)",
    re.IGNORECASE,
)

CLEAN_ROOM_SCAN_TEXT_EXTS: frozenset[str] = frozenset({
    ".html", ".md", ".json", ".svg", ".yml", ".yaml", ".jsonl", ".js", ".css", ".txt", ".xml", ".toml"
})

REQUIRED_FROZEN_BASELINE_PATHS: frozenset[str] = frozenset({
    ".agents/rules/offloop-web-style-locked.md",
    ".agents/rules/redcrag-v1-release-locked.md",
    "design/工作台v2.0/v2.0.0-天将盾极简治理台与大减法重构开发方案.md",
    "design/工作台v2.0/v2.1.0-天将盾隐形监理与两周市场试水方案.md",
    "docs/项目宪法与开发计划.md",
    "interop/redcrag/adversarial_test.go",
    "interop/redcrag/checks.go",
    "interop/redcrag/go.mod",
    "interop/redcrag/guard/redcrag_skill_guard.py",
    "interop/redcrag/install.ps1",
    "interop/redcrag/install.sh",
    "interop/redcrag/main.go",
    "interop/redcrag/main_test.go",
    "interop/redcrag/preflight.go",
    "interop/redcrag/preflight_other.go",
    "interop/redcrag/preflight_test.go",
    "interop/redcrag/preflight_unix.go",
    "interop/redcrag/receipt.go",
    "interop/redcrag/repro_lab/run_4_sabotage_cases.py",
    "interop/tianjiang-skill-guard/LICENSE",
    "interop/tianjiang-skill-guard/NOTICE",
    "interop/tianjiang-skill-guard/README.md",
    "interop/tianjiang-skill-guard/__pycache__/tianjiang_skill_guard.cpython-314.pyc",
    "interop/tianjiang-skill-guard/scan_public_market.py",
    "interop/tianjiang-skill-guard/tianjiang_skill_guard.py",
    "interop/tjs/README.md",
    "interop/tjs/checks.go",
    "interop/tjs/go.mod",
    "interop/tjs/main.go",
    "interop/tjs/main_test.go",
    "interop/tjs/receipt.go",
    "project-status.json",
})

AUTHOR_CONFLICT_ALIASES: tuple[str, ...] = (
    "workbuddy",
    "codebuddy",
    "tencent",
    "cursor",
    "cursor-agent",
    "codex",
    "openai",
)


def _check_ustar_path(rel_path: str) -> None:
    try:
        ti = tarfile.TarInfo(name=rel_path)
        ti.tobuf(tarfile.USTAR_FORMAT)
    except Exception as exc:
        raise PolicyError(f"Derived target path incompatible with USTAR_FORMAT: {rel_path!r} ({exc})") from exc


def escape_json_for_html_script(obj: Any) -> str:
    """Serialize JSON and escape HTML/JS-breaking characters per OWASP XSS guidance."""
    raw = json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _extract_runtime_summary(ev: dict[str, Any]) -> dict[str, Any] | None:
    if not ev:
        return None
    d2 = ev.get("d2_test", {})
    runs = ev.get("runs", {})
    return {
        "runner_kind": d2.get("runner_kind"),
        "suite_id": d2.get("suite_id"),
        "protocol_clause": d2.get("protocol_clause"),
        "external_per_case_exec_proof_status": d2.get("external_per_case_exec_proof_status"),
        "passed": d2.get("passed"),
        "failed": d2.get("failed"),
        "skipped": d2.get("skipped"),
        "confirmed_runtime_observations": d2.get("confirmed_runtime_observations"),
        "runs_summary": {
            k: {
                "inotify_healthy": v.get("inotify_healthy"),
                "sinkhole_flow_count": v.get("sinkhole_flow_count"),
                "ptrace_errors": v.get("ptrace_errors"),
                "unexpected_sigtrap_count": v.get("unexpected_sigtrap_count"),
                "isolation_ok": bool(
                    v.get("observer_volume_isolation", {}).get("target_has_zero_observer_mount")
                    and v.get("observer_volume_isolation", {}).get("target_mountinfo_clean")
                    and v.get("observer_volume_isolation", {}).get("target_uid10001_probe_errno") == "ENOENT"
                ),
            }
            for k, v in runs.items()
        },
    }


def build_site_payload(
    index_data: dict[str, Any],
    evidence_by_slug: dict[str, dict[str, Any]],
    historical_evidence_by_id: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build sanitized site-embedded payload combining index records & historical_records with audited evidence."""
    hist_raw = index_data.get("historical_records")
    if not isinstance(hist_raw, list):
        raise PolicyError("ratings/index.json must explicitly declare top-level list 'historical_records'")
    payload: dict[str, Any] = {
        "schema_version": index_data.get("schema_version"),
        "protocol_version": index_data.get("protocol_version"),
        "release_phase": index_data.get("release_phase"),
        "updated_at": index_data.get("updated_at"),
        "transparency_ledger": index_data.get("transparency_ledger", {}),
        "historical_records": [],
        "records": [],
    }
    for rec in index_data.get("records", []):
        slug = rec.get("slug", "")
        ev = evidence_by_slug.get(slug, {})
        enriched = dict(rec)
        rs = _extract_runtime_summary(ev)
        if rs is not None:
            enriched["runtime_summary"] = rs
        payload["records"].append(enriched)

    hev_map = historical_evidence_by_id or {}
    for item in hist_raw:
        if not isinstance(item, dict) or not isinstance(item.get("record"), dict) or not isinstance(item.get("archive_meta"), dict):
            raise PolicyError("Each historical_records entry must be {'record': {...}, 'archive_meta': {...}}")
        h_rec = dict(item["record"])
        h_meta = dict(item["archive_meta"])
        hid = str(h_rec.get("id") or "")
        hev = hev_map.get(hid, {})
        hrs = _extract_runtime_summary(hev)
        if hrs is not None:
            h_rec["runtime_summary"] = hrs
        payload["historical_records"].append({"record": h_rec, "archive_meta": h_meta})
    return payload


def inject_html_data(html_text: str, payload: dict[str, Any]) -> str:
    s_idx = html_text.find(DATA_START_MARKER)
    e_idx = html_text.find(DATA_END_MARKER)
    if s_idx < 0 or e_idx < 0 or e_idx <= s_idx:
        raise PolicyError("index.html missing REDCRAG_RATINGS_DATA_START/END markers")
    escaped = escape_json_for_html_script(payload)
    block = (
        f"{DATA_START_MARKER}\n"
        f'<script id="redcrag-ratings-json" type="application/json">\n'
        f"{escaped}\n"
        f"</script>\n"
        f"  {DATA_END_MARKER}"
    )
    return html_text[:s_idx] + block + html_text[e_idx + len(DATA_END_MARKER) :]


def build_fdo_header_dict(
    record: dict[str, Any],
    *,
    record_bytes: bytes,
    output_depth: str,
) -> dict[str, Any]:
    """Construct the exact 23-key redcrag-fdo-header/1.0 object."""
    slug = str(record["slug"])
    rid = str(record["id"])
    csha = str(record.get("commit_sha") or record.get("tested_commit_sha"))
    is_hist = output_depth == "history"
    header = {
        "schema_version": "redcrag-fdo-header/1.0",
        "fdo_pid": f"redcrag:fdo:{rid}",
        "slug": slug,
        "id": rid,
        "repo": record["repo"],
        "repo_url": record["repo_url"],
        "commit_sha": csha,
        "short_sha": record["short_sha"],
        "tested_month": record["tested_month"],
        "protocol_version": record["protocol_version"],
        "profile": record["profile"],
        "category": record["category"],
        "assessment_track": record["assessment_track"],
        "rating_mode": record["rating_mode"],
        "notary_status": (record.get("notary_attestation") or {}).get("status"),
        "official_stars": record.get("official_stars"),
        "freshness_state": record.get("freshness_state"),
        "canonical_record_sha256": record["canonical_record_sha256"],
        "evidence_bundle_sha256": record["evidence_bundle_sha256"],
        "record_file_sha256": sha256_hex(record_bytes),
        "record_rel": "./record.json",
        "badge_root_rel": "./badge.svg" if is_hist else f"ratings/badges/{slug}.svg",
        "detail_page_site_rel": f"projects/{slug}/history/{rid}/index.html" if is_hist else f"projects/{slug}/index.html",
    }
    if frozenset(header.keys()) != FDO_HEADER_REQUIRED_KEYS:
        raise PolicyError(f"Internal FDO header key mismatch: {sorted(header.keys())}")
    return header


def compute_site_deploy_manifest(
    *,
    repo_root: Path,
    interop_root: Path,
    site_dir: Path,
    records: list[dict[str, Any]],
    historical_records: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    site_memory_overrides: dict[str, bytes] | None = None,
    interop_memory_overrides: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Build exact 2-target manifest covering current & historical FDO modules and badges."""
    gh_pages_files: dict[str, dict[str, Any]] = {}
    main_repo_files: dict[str, dict[str, Any]] = {}
    repo_res = repo_root.resolve()
    site_res = site_dir.resolve()
    interop_res = interop_root.resolve()
    site_ov = site_memory_overrides or {}
    interop_ov = interop_memory_overrides or {}

    def _add_site(dest_rel: str, site_rel: str) -> None:
        _check_ustar_path(dest_rel)
        src_rel = (site_res / site_rel).relative_to(repo_res).as_posix()
        data = site_ov[site_rel] if site_rel in site_ov else read_bytes_dirfd_from_root(site_res, site_rel)
        gh_pages_files[dest_rel] = {
            "source_rel": src_rel,
            "sha256": sha256_hex(data),
            "size_bytes": len(data),
        }

    def _add_interop_to_target(target_map: dict[str, dict[str, Any]], dest_rel: str, interop_rel: str) -> None:
        _check_ustar_path(dest_rel)
        src_rel = (interop_res / interop_rel).relative_to(repo_res).as_posix()
        data = interop_ov[interop_rel] if interop_rel in interop_ov else read_bytes_dirfd_from_root(interop_res, interop_rel)
        target_map[dest_rel] = {
            "source_rel": src_rel,
            "sha256": sha256_hex(data),
            "size_bytes": len(data),
        }

    # gh_pages_site mappings
    _add_site("index.html", "index.html")
    _add_interop_to_target(gh_pages_files, "ratings/index.json", "ratings/index.json")
    _add_interop_to_target(gh_pages_files, "PROTOCOL.md", "PROTOCOL.md")
    for inst_name in ("install.sh", "install.ps1"):
        inst_p = interop_res / inst_name
        if inst_p.exists():
            _add_interop_to_target(gh_pages_files, inst_name, inst_name)
    for rec in records:
        slug = rec["slug"]
        _add_site(f"ratings/badges/{slug}.svg", f"ratings/badges/{slug}.svg")
        for fname in ("index.html", "fdo-header.json", "record.json"):
            _add_site(f"projects/{slug}/{fname}", f"projects/{slug}/{fname}")
    for h_entry in historical_records:
        h_rec = h_entry["record"]
        slug = str(h_rec["slug"])
        hid = str(h_rec["id"])
        for fname in ("index.html", "fdo-header.json", "record.json", "badge.svg"):
            _add_site(f"projects/{slug}/history/{hid}/{fname}", f"projects/{slug}/history/{hid}/{fname}")

    assets_dir = site_res / "assets"
    if assets_dir.exists():
        for ap in sorted(assets_dir.iterdir()):
            if not ap.name.startswith("."):
                if ap.is_symlink() or not ap.is_file():
                    raise PolicyError(f"Non-regular or symlink file forbidden in site assets: {ap}")
                _add_site(f"assets/{ap.name}", f"assets/{ap.name}")

    # github_main_repo mappings
    _add_interop_to_target(main_repo_files, "PROTOCOL.md", "PROTOCOL.md")
    _add_interop_to_target(main_repo_files, "ratings/index.json", "ratings/index.json")
    _add_interop_to_target(main_repo_files, "ratings/published-camo-inventory.json", "ratings/published-camo-inventory.json")
    _add_interop_to_target(main_repo_files, "ratings/drift-events.jsonl", "ratings/drift-events.jsonl")
    _add_interop_to_target(main_repo_files, ".github/workflows/freshness-monitor.yml", ".github/workflows/freshness-monitor.yml")
    _add_interop_to_target(main_repo_files, ".github/ISSUE_TEMPLATE/rating-request.yml", ".github/ISSUE_TEMPLATE/rating-request.yml")
    for rec in records:
        slug = rec["slug"]
        _add_interop_to_target(main_repo_files, f"ratings/badges/{slug}.svg", f"ratings/badges/{slug}.svg")
        for fname in ("fdo-header.json", "record.json"):
            _add_interop_to_target(main_repo_files, f"ratings/projects/{slug}/{fname}", f"ratings/projects/{slug}/{fname}")
    for h_entry in historical_records:
        h_rec = h_entry["record"]
        slug = str(h_rec["slug"])
        hid = str(h_rec["id"])
        for fname in ("fdo-header.json", "record.json", "badge.svg"):
            _add_interop_to_target(
                main_repo_files,
                f"ratings/projects/{slug}/history/{hid}/{fname}",
                f"ratings/projects/{slug}/history/{hid}/{fname}",
            )

    for sname in (
        "rating_policy_v12.py",
        "render_badge.py",
        "render_project_page.py",
        "validate_and_sync_ratings.py",
        "check_freshness.py",
        "isolated_container_audit.py",
        "go_test_ast_scan.go",
        "pid_observer.c",
        "run_batch01_container_audits.py",
        "test_isolated_container_audit.py",
        "test_render_badge.py",
        "test_render_project_page.py",
        "test_validate_and_sync_ratings.py",
        "test_check_freshness.py",
    ):
        sp = interop_res / "scripts" / sname
        if sp.exists():
            _add_interop_to_target(main_repo_files, f"scripts/{sname}", f"scripts/{sname}")

    return {
        "schema_version": "redcrag-site-manifest/2.1",
        "protocol_version": "redcrag-protocol/1.3",
        "targets": {
            "gh_pages_site": {
                "dest_root_hint": "gh-pages",
                "files": gh_pages_files,
            },
            "github_main_repo": {
                "dest_root_hint": "main",
                "files": main_repo_files,
            },
        },
    }


def required_review_artifact_paths(
    repo_root: Path,
    manifest: dict[str, Any],
    records: list[dict[str, Any]],
    *,
    historical_records: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    precomputed_hashes: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return every release-critical file whose SHA-256 MUST be bound inside Stage 2/3 review receipts."""
    req: dict[str, str] = {}
    for t in manifest.get("targets", {}).values():
        for e in t.get("files", {}).values():
            req[e["source_rel"]] = e["sha256"]

    extra_rels = [
        "design/redcrag-brand-and-site/site-deploy-manifest.json",
        "design/redcrag-brand-and-site/DEPLOYMENT-AND-BRAND-CHECKLIST.md",
        "scripts/redcrag_l3_verify_and_stage.py",
        "scripts/test_redcrag_l3_verify_and_stage.py",
        "reports/redcrag-series/batch-01-ratings/batch-01-audit-report.md",
        "reports/redcrag-series/batch-01-ratings/frozen-baseline-sha256.json",
        "reports/redcrag-series/batch-01-ratings/v21-verification-evidence.md",
    ]
    for rec in records:
        slug = str(rec.get("slug") or "")
        if slug:
            extra_rels.append(f"reports/redcrag-series/batch-01-ratings/container-evidence/{slug}.json")
    for h_entry in historical_records:
        h_rec = h_entry.get("record") or {}
        h_slug = str(h_rec.get("slug") or "")
        h_id = str(h_rec.get("id") or "")
        if h_slug and h_id:
            extra_rels.append(f"reports/redcrag-series/batch-01-ratings/container-evidence/history/{h_slug}/{h_id}.json")

    for rel in extra_rels:
        if precomputed_hashes and rel in precomputed_hashes:
            req[rel] = precomputed_hashes[rel]
        else:
            req[rel] = sha256_hex(read_bytes_dirfd_from_root(repo_root, rel))
    return req


def verify_frozen_baseline_snapshot(repo_root: Path) -> int:
    """Verify exact 32-path coverage and SHA-256 integrity of frozen-baseline-sha256.json."""
    snap_bytes = read_bytes_dirfd_from_root(repo_root, "reports/redcrag-series/batch-01-ratings/frozen-baseline-sha256.json")
    snap_obj = loads_strict_json(snap_bytes.decode("utf-8"), label="frozen-baseline-sha256.json")
    if not isinstance(snap_obj, dict) or not snap_obj:
        raise PolicyError("frozen-baseline-sha256.json must be a non-empty JSON object")
    snap_keys = set(snap_obj.keys())
    if snap_keys != REQUIRED_FROZEN_BASELINE_PATHS:
        missing = sorted(REQUIRED_FROZEN_BASELINE_PATHS - snap_keys)
        extra = sorted(snap_keys - REQUIRED_FROZEN_BASELINE_PATHS)
        raise PolicyError(f"Frozen baseline key set mismatch (missing={missing}, extra={extra})")
    for rel, exp_sha in snap_obj.items():
        if not isinstance(exp_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
            raise PolicyError(f"Invalid SHA-256 entry in frozen baseline for {rel!r}")
        got_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, rel))
        if got_sha != exp_sha:
            raise PolicyError(f"Frozen baseline mismatch for {rel}: {got_sha} != {exp_sha}")
    return len(snap_obj)


def author_conflicts_with_review_engine(author: str) -> bool:
    """Match scripts/three_party_review.py author_conflicts_with_engine identity/family check."""
    norm = re.sub(r"[^a-z0-9]+", " ", author.lower()).strip()
    tokens = set(norm.split())
    for alias in AUTHOR_CONFLICT_ALIASES:
        alias_norm = re.sub(r"[^a-z0-9]+", " ", alias.lower()).strip()
        if alias_norm == norm or alias_norm in tokens or alias in author.lower():
            return True
    return False


def _parse_strict_md_table(lines: list[str], *, expected_cols: int, section_name: str) -> tuple[list[str], list[list[str]]]:
    non_empty = [ln.strip() for ln in lines if ln.strip()]
    if len(non_empty) < 3:
        raise PolicyError(f"Section `{section_name}` must contain header, separator, and >=1 data row")
    parsed_rows: list[list[str]] = []
    for s in non_empty:
        if not s.startswith("|") or not s.endswith("|"):
            raise PolicyError(f"Non-table line prohibited inside formal section `{section_name}`: {s!r}")
        cells = [c.strip() for c in s[1:-1].split("|")]
        if len(cells) != expected_cols:
            raise PolicyError(f"Expected {expected_cols} columns in `{section_name}`, got {len(cells)}: {s!r}")
        parsed_rows.append(cells)
    header = parsed_rows[0]
    sep = parsed_rows[1]
    if not all(re.fullmatch(r":?-{3,}:?", c) for c in sep):
        raise PolicyError(f"Malformed {expected_cols}-column Markdown separator row in `{section_name}`: {sep!r}")
    data_rows = parsed_rows[2:]
    if not data_rows:
        raise PolicyError(f"Table in `{section_name}` contains zero data rows")
    for dr in data_rows:
        if all(re.fullmatch(r":?-{3,}:?", c) for c in dr):
            raise PolicyError(f"Duplicate separator row in `{section_name}`: {dr!r}")
    return header, data_rows


def _parse_atx_h2(ln: str) -> str | None:
    m = re.match(r"^ {0,3}##(?:[ \t]+(.*?))?[ \t]*$", ln)
    if not m:
        return None
    inner = (m.group(1) or "").strip()
    return re.sub(r"(?:^|[ \t]+)#+$", "", inner).strip()


def _split_receipt_markdown_sections(rcpt_txt: str) -> tuple[list[str], list[tuple[str, list[str], bool]], list[str]]:
    preamble: list[str] = []
    sections: list[list[Any]] = []
    non_fenced_lines: list[str] = []
    preamble_had_fence = False
    in_fence = False
    fence_char = ""
    fence_len = 0

    for ln in rcpt_txt.splitlines():
        if not in_fence:
            fm = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", ln)
            if fm and not (fm.group(1)[0] == "`" and "`" in fm.group(2)):
                in_fence = True
                fence_char = fm.group(1)[0]
                fence_len = len(fm.group(1))
                if sections:
                    sections[-1][2] = True
                    sections[-1][1].append(ln)
                else:
                    preamble_had_fence = True
                    preamble.append(ln)
                continue
            non_fenced_lines.append(ln)
            h2 = _parse_atx_h2(ln)
            if h2 is not None:
                sections.append([h2, [], False])
                continue
        else:
            cm = re.match(rf"^ {{0,3}}({re.escape(fence_char)}{{{fence_len},}})\s*$", ln)
            if cm:
                in_fence = False
        if sections:
            sections[-1][1].append(ln)
        else:
            preamble.append(ln)

    if in_fence:
        raise PolicyError("Unclosed Markdown code fence in review receipt")
    if preamble_had_fence:
        raise PolicyError("Code fence prohibited in review receipt preamble")
    return preamble, [(h, sl, hf) for h, sl, hf in sections], non_fenced_lines


def parse_and_verify_three_party_receipt(rcpt_txt: str, required_artifacts: dict[str, str]) -> dict[str, str]:
    """Fence-aware strict parser enforcing unique metadata/sections, exit-code 0, and author independence."""
    preamble, sections, non_fenced_lines = _split_receipt_markdown_sections(rcpt_txt)
    non_empty_pre = [ln.strip() for ln in preamble if ln.strip()]
    if not non_empty_pre or not non_empty_pre[0].startswith("# "):
        raise PolicyError("Receipt preamble must start with top-level '# ' title")

    all_non_fenced_stripped = [ln.strip() for ln in non_fenced_lines if ln.strip()]
    stage_all = [s for s in all_non_fenced_stripped if re.match(r"^[-*+]\s*\*\*审查阶段\*\*:", s)]
    verdict_all = [s for s in all_non_fenced_stripped if re.match(r"^[-*+]\s*\*\*最终判定\*\*:", s)]
    author_all = [s for s in all_non_fenced_stripped if re.match(r"^[-*+]\s*\*\*送审制作方\*\*:", s)]

    stage_lines = [s for s in non_empty_pre if re.match(r"^[-*+]\s*\*\*审查阶段\*\*:", s)]
    if stage_all != ["- **审查阶段**: `post-build`"] or stage_lines != stage_all:
        raise PolicyError(f"Receipt must contain unique non-fenced preamble `- **审查阶段**: `post-build``, got {stage_all!r}")

    verdict_lines = [s for s in non_empty_pre if re.match(r"^[-*+]\s*\*\*最终判定\*\*:", s)]
    if verdict_all != ["- **最终判定**: `PASS`"] or verdict_lines != verdict_all:
        raise PolicyError(f"Receipt must contain unique non-fenced preamble `- **最终判定**: `PASS``, got {verdict_all!r}")

    author_lines = [s for s in non_empty_pre if re.match(r"^[-*+]\s*\*\*送审制作方\*\*:", s)]
    if len(author_all) != 1 or author_lines != author_all:
        raise PolicyError(f"Receipt must contain unique non-fenced preamble `- **送审制作方**:`, got {len(author_all)}")
    am = re.fullmatch(r"- \*\*送审制作方\*\*:\s*`([^`]+)`(?:\s*\(`can_self_approve = false`\))?", author_lines[0])
    if not am or not am.group(1).strip():
        raise PolicyError(f"Malformed author line in receipt preamble: {author_lines[0]!r}")
    author = am.group(1).strip()
    if author_conflicts_with_review_engine(author):
        raise PolicyError(f"Author cannot self-approve (engine/family conflict): {author!r}")

    headings = [h for h, _, _ in sections]
    if headings.count("送审对象与指纹绑定") != 1 or headings.count("各引擎结果汇总") != 1:
        raise PolicyError("Formal receipt sections `送审对象与指纹绑定` and `各引擎结果汇总` must each appear exactly once")
    if len(headings) < 2 or headings[0] != "送审对象与指纹绑定" or headings[1] != "各引擎结果汇总":
        raise PolicyError(f"Unexpected formal H2 section order: {headings[:4]!r}")
    _, art_lines, art_fence = sections[0]
    _, eng_lines, eng_fence = sections[1]
    if art_fence or eng_fence:
        raise PolicyError("Code fences prohibited inside formal receipt sections")

    eng_hdr, eng_rows = _parse_strict_md_table(eng_lines, expected_cols=6, section_name="各引擎结果汇总")
    if (
        eng_hdr[0] != "引擎"
        or eng_hdr[1] not in {"运行形态（只读）", "运行形态"}
        or eng_hdr[2] != "状态"
        or eng_hdr[3] not in {"耗时 (s)", "耗时"}
        or eng_hdr[4] != "退出码"
        or eng_hdr[5] != "说明"
    ):
        raise PolicyError(f"Invalid 6-column header in `各引擎结果汇总`: {eng_hdr!r}")
    if len(eng_rows) != 3:
        raise PolicyError(f"Expected exactly 3 engine rows in `各引擎结果汇总`, got {len(eng_rows)}")

    eng_states: dict[str, tuple[str, str]] = {}
    for eng, mode_col, st_col, elapsed_col, rc_col, note_col in eng_rows:
        if eng not in {"WorkBuddy", "Cursor", "Codex"}:
            raise PolicyError(f"Unknown engine in receipt summary: {eng!r}")
        if eng in eng_states:
            raise PolicyError(f"Duplicate engine row in receipt summary: {eng}")
        if not mode_col or not elapsed_col or not note_col:
            raise PolicyError(f"Empty metadata column in engine summary row for {eng}")
        m_st = re.fullmatch(r"`([A-Z_]+)`", st_col)
        m_rc = re.fullmatch(r"`([0-9]+|-)`", rc_col)
        if not m_st or not m_rc:
            raise PolicyError(f"Malformed status/exit_code cell in engine summary row for {eng}: {st_col!r}, {rc_col!r}")
        eng_states[eng] = (m_st.group(1), m_rc.group(1))
    for eng in ("WorkBuddy", "Cursor", "Codex"):
        pair = eng_states.get(eng)
        if pair != ("PASS", "0"):
            raise PolicyError(f"Three-party summary row for {eng} must have PASS and exit code `0`, got {pair!r}")

    art_hdr, art_rows = _parse_strict_md_table(art_lines, expected_cols=2, section_name="送审对象与指纹绑定")
    if art_hdr != ["文件路径", "SHA-256"]:
        raise PolicyError(f"Invalid 2-column header in `送审对象与指纹绑定`: {art_hdr!r}")
    bound_map: dict[str, str] = {}
    for path_col, digest_col in art_rows:
        m_p = re.fullmatch(r"`([^`]+)`", path_col)
        m_d = re.fullmatch(r"`([0-9a-f]{64})`", digest_col)
        if not m_p or not m_d:
            raise PolicyError(f"Malformed artifact binding row: {path_col!r} | {digest_col!r}")
        rel, digest = m_p.group(1), m_d.group(1)
        if rel in bound_map:
            raise PolicyError(f"Duplicate artifact row in receipt binding table: {rel}")
        bound_map[rel] = digest

    for src_rel, exp_sha in required_artifacts.items():
        if src_rel not in bound_map:
            raise PolicyError(f"Receipt missing SHA-256 binding for required release artifact: {src_rel}")
        if bound_map[src_rel] != exp_sha:
            raise PolicyError(f"Receipt SHA mismatch for {src_rel}: {bound_map[src_rel]} != {exp_sha}")
    return bound_map


def _scan_text_view(path_hint: str, raw_bytes: bytes) -> None:
    ext = Path(path_hint).suffix.lower()
    if ext not in CLEAN_ROOM_SCAN_TEXT_EXTS:
        return
    txt = raw_bytes.decode("utf-8", errors="strict")
    hits = find_forbidden_terms(
        txt,
        is_svg=(ext == ".svg"),
        is_html=(ext == ".html"),
        is_json=(ext == ".json"),
        is_jsonl=(ext == ".jsonl"),
        path_hint=path_hint,
    )
    if hits:
        raise PolicyError(f"Clean-room forbidden terms found in {path_hint}: {hits}")


def _scan_deliverables_clean_room(
    repo_root: Path,
    manifest: dict[str, Any],
    *,
    repo_res_overrides: dict[str, bytes] | None = None,
) -> None:
    """Pre-write / post-check dual clean-room scanner over ALL manifest deliverables across both targets."""
    ov = repo_res_overrides or {}
    seen: set[str] = set()
    for target_obj in manifest.get("targets", {}).values():
        for dest_rel, entry in target_obj.get("files", {}).items():
            src_rel = str(entry["source_rel"])
            if src_rel in ov:
                data = ov[src_rel]
            elif not seen.__contains__(src_rel):
                data = read_bytes_dirfd_from_root(repo_root, src_rel)
            else:
                data = None
            if data is not None and src_rel not in seen:
                seen.add(src_rel)
                _scan_text_view(src_rel, data)
            # Also check destination route path itself for forbidden peer-brand/clean-room terms
            hits = find_forbidden_terms("", path_hint=str(dest_rel))
            if hits:
                raise PolicyError(f"Clean-room forbidden terms found in destination path {dest_rel}: {hits}")

    rep_rel = "reports/redcrag-series/batch-01-ratings/batch-01-audit-report.md"
    if (repo_root / rep_rel).exists():
        rep_bytes = ov[rep_rel] if rep_rel in ov else read_bytes_dirfd_from_root(repo_root, rep_rel)
        _scan_text_view(rep_rel, rep_bytes)


def _walk_managed_subtree_nofollow(
    root_dir: Path,
    rel_prefix: str,
    out_files: set[str],
    out_dirs: set[str],
) -> None:
    """Enumerate existing nodes under rel_prefix without following symlinks; reject ALL special/non-regular types."""
    parts = validate_safe_rel_path(rel_prefix)
    cur = root_dir
    for part in parts:
        # Check exact case-sensitive child existence in cur
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except FileNotFoundError:
            return
        matched = [e for e in entries if e.name == part]
        if not matched:
            aliases = [e.name for e in entries if e.name.casefold() == part.casefold()]
            if aliases:
                raise PolicyError(f"Case-alias conflict for directory segment {part!r}: existing {aliases!r}")
            return
        ent = matched[0]
        if ent.is_symlink():
            raise PolicyError(f"Symlink prohibited inside managed subtree: {ent.path}")
        if not ent.is_dir(follow_symlinks=False):
            raise PolicyError(f"Directory slot occupied by non-directory {ent.path}")
        cur = Path(ent.path)

    out_dirs.add(rel_prefix)

    def _recurse(cur_path: Path, cur_rel: str) -> None:
        with os.scandir(cur_path) as it:
            entries = list(it)
        for ent in entries:
            child_rel = f"{cur_rel}/{ent.name}"
            if ent.is_symlink():
                raise PolicyError(f"Symlink prohibited inside managed namespace: {child_rel}")
            st = ent.stat(follow_symlinks=False)
            import stat
            if stat.S_ISDIR(st.st_mode):
                out_dirs.add(child_rel)
                _recurse(Path(ent.path), child_rel)
            elif stat.S_ISREG(st.st_mode):
                out_files.add(child_rel)
            else:
                raise PolicyError(f"Special/non-regular file (FIFO/socket/device) prohibited: {child_rel}")

    _recurse(cur, rel_prefix)


def _preflight_target_tree(
    root_dir: Path,
    expected_files: dict[str, bytes],
    managed_prefixes: tuple[str, ...],
) -> None:
    """
    Pre-write whole-path conflict & case-alias detector across expected writes and managed subtrees.
    MUST run before ANY write byte lands on disk.
    """
    if root_dir.is_symlink() or not root_dir.is_dir():
        raise PolicyError(f"Target root must be an existing real directory: {root_dir}")

    expected_dirs: set[str] = set()
    folded_files: dict[str, str] = {}
    for rel in expected_files:
        parts = validate_safe_rel_path(rel)
        f_key = rel.casefold()
        if f_key in folded_files and folded_files[f_key] != rel:
            raise PolicyError(f"Case-alias collision in expected files: {rel!r} vs {folded_files[f_key]!r}")
        folded_files[f_key] = rel
        for i in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:i]))

    folded_dirs: dict[str, str] = {}
    for drel in expected_dirs:
        dk = drel.casefold()
        if dk in folded_dirs and folded_dirs[dk] != drel:
            raise PolicyError(f"Case-alias collision in expected dirs: {drel!r} vs {folded_dirs[dk]!r}")
        folded_dirs[dk] = drel
        if dk in folded_files:
            raise PolicyError(f"Path slot used as both dir and file: {drel!r}")

    # Check every expected file/dir path slot on disk for symlinks, special files, type conflicts, or case aliases
    import stat
    checked_paths: set[str] = set()
    for drel in sorted(expected_dirs):
        parts = drel.split("/")
        cur = root_dir
        for depth, part in enumerate(parts, start=1):
            sub_rel = "/".join(parts[:depth])
            if sub_rel in checked_paths:
                cur = cur / part
                continue
            checked_paths.add(sub_rel)
            entries = list(os.scandir(cur)) if cur.exists() and cur.is_dir() else []
            exact = [e for e in entries if e.name == part]
            if not exact:
                aliases = [e.name for e in entries if e.name.casefold() == part.casefold()]
                if aliases:
                    raise PolicyError(f"Disk case-alias conflict for directory {sub_rel!r}: found {aliases!r}")
                break
            ent = exact[0]
            if ent.is_symlink():
                raise PolicyError(f"Symlink along target path {sub_rel!r}")
            st = ent.stat(follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                raise PolicyError(f"Expected directory slot {sub_rel!r} occupied by non-directory")
            cur = Path(ent.path)

    for rel in sorted(expected_files):
        parts = rel.split("/")
        cur = root_dir
        parent_exists = True
        for part in parts[:-1]:
            entries = list(os.scandir(cur)) if cur.exists() and cur.is_dir() else []
            exact = [e for e in entries if e.name == part]
            if not exact:
                parent_exists = False
                break
            cur = Path(exact[0].path)
        if parent_exists:
            entries = list(os.scandir(cur))
            leaf = parts[-1]
            exact = [e for e in entries if e.name == leaf]
            if not exact:
                aliases = [e.name for e in entries if e.name.casefold() == leaf.casefold()]
                if aliases:
                    raise PolicyError(f"Disk case-alias conflict for file {rel!r}: found {aliases!r}")
            else:
                ent = exact[0]
                if ent.is_symlink():
                    raise PolicyError(f"Symlink at target file {rel!r}")
                st = ent.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    raise PolicyError(f"Target file slot {rel!r} occupied by non-regular node (dir/FIFO/socket)")

    # Scan managed prefixes recursively for orphan symlinks/FIFOs/case-aliases
    for prefix in managed_prefixes:
        disk_files: set[str] = set()
        disk_dirs: set[str] = set()
        _walk_managed_subtree_nofollow(root_dir, prefix, disk_files, disk_dirs)
        for df in disk_files:
            fk = df.casefold()
            if fk in folded_files and folded_files[fk] != df:
                raise PolicyError(f"Orphan file case-alias conflict under {prefix}: {df!r} vs {folded_files[fk]!r}")
            if fk in folded_dirs:
                raise PolicyError(f"Orphan file collides case-insensitively with expected dir: {df!r}")
        for dd in disk_dirs:
            dk = dd.casefold()
            if dk in folded_dirs and folded_dirs[dk] != dd:
                raise PolicyError(f"Orphan dir case-alias conflict under {prefix}: {dd!r} vs {folded_dirs[dk]!r}")
            if dk in folded_files:
                raise PolicyError(f"Orphan dir collides case-insensitively with expected file: {dd!r}")


def _atomic_write_bytes_dirfd(root_dir: Path, rel_path: str, data: bytes) -> None:
    """Atomically create/replace rel_path inside root_dir via component-wise O_NOFOLLOW dirfd."""
    parts = validate_safe_rel_path(rel_path)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    cur_fd = os.open(os.fspath(root_dir), os.O_RDONLY | o_dir | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            try:
                nxt = os.open(part, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                nxt = os.open(part, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt

        leaf = parts[-1]
        tmp_name = f".redcrag-tmp-{os.getpid()}-{sha256_hex(leaf.encode('utf-8'))[:10]}"
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=cur_fd)
        try:
            with os.fdopen(tmp_fd, "wb") as f:
                tmp_fd = -1
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, leaf, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
        except Exception:
            if tmp_fd >= 0:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            raise
    finally:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def _prune_managed_projects_orphans(root_dir: Path, prefix: str, expected_rel_files: set[str]) -> None:
    """Remove undeclared regular files and stale empty dirs ONLY inside managed projects/ prefix."""
    disk_files: set[str] = set()
    disk_dirs: set[str] = set()
    _walk_managed_subtree_nofollow(root_dir, prefix, disk_files, disk_dirs)
    exp_folded = {p.casefold() for p in expected_rel_files}
    exp_dirs: set[str] = {prefix}
    for rel in expected_rel_files:
        if rel == prefix or rel.startswith(prefix + "/"):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                exp_dirs.add("/".join(parts[:i]))
    exp_dir_folded = {d.casefold() for d in exp_dirs}

    o_dir = getattr(os, "O_DIRECTORY", 0)

    def _open_dir(rel_dir: str) -> int:
        fd = os.open(os.fspath(root_dir), os.O_RDONLY | o_dir | os.O_NOFOLLOW)
        try:
            for p in rel_dir.split("/"):
                nfd = os.open(p, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nfd
            return fd
        except Exception:
            os.close(fd)
            raise

    for df in sorted(disk_files):
        if df not in expected_rel_files and df.casefold() not in exp_folded:
            parent_rel, leaf = df.rsplit("/", 1)
            dfd = _open_dir(parent_rel)
            try:
                os.unlink(leaf, dir_fd=dfd)
            finally:
                os.close(dfd)

    for dd in sorted(disk_dirs, key=lambda s: s.count("/"), reverse=True):
        if dd == prefix:
            continue
        if dd not in exp_dirs and dd.casefold() not in exp_dir_folded:
            parent_rel, leaf = dd.rsplit("/", 1)
            dfd = _open_dir(parent_rel)
            try:
                os.rmdir(leaf, dir_fd=dfd)
            finally:
                os.close(dfd)


def verify_fdo_trees_against_index(
    *,
    index_data: dict[str, Any],
    expected_site_files: dict[str, bytes],
    expected_interop_files: dict[str, bytes],
    site_dir: Path,
    interop_root: Path,
) -> None:
    """Shared FDO tree verifier used across Stage 1, Stage 2, and L3 Stage 3a/3b."""
    # Check all expected files match disk byte-for-byte via anchored dirfd
    for rel, exp_bytes in sorted(expected_site_files.items()):
        got = read_bytes_dirfd_from_root(site_dir, rel)
        if got != exp_bytes:
            raise PolicyError(f"Site deliverable out of sync: {site_dir / rel}")

    for rel, exp_bytes in sorted(expected_interop_files.items()):
        got = read_bytes_dirfd_from_root(interop_root, rel)
        if got != exp_bytes:
            raise PolicyError(f"Interop deliverable out of sync: {interop_root / rel}")

    # Ensure zero orphan files inside site_dir/projects and interop_root/ratings/projects
    site_disk_files: set[str] = set()
    site_disk_dirs: set[str] = set()
    _walk_managed_subtree_nofollow(site_dir, "projects", site_disk_files, site_disk_dirs)
    exp_site_proj = {p for p in expected_site_files if p.startswith("projects/")}
    if site_disk_files != exp_site_proj:
        extra = sorted(site_disk_files - exp_site_proj)
        missing = sorted(exp_site_proj - site_disk_files)
        raise PolicyError(f"Site projects/ FDO tree mismatch (missing={missing}, extra={extra})")

    interop_disk_files: set[str] = set()
    interop_disk_dirs: set[str] = set()
    _walk_managed_subtree_nofollow(interop_root, "ratings/projects", interop_disk_files, interop_disk_dirs)
    exp_interop_proj = {p for p in expected_interop_files if p.startswith("ratings/projects/")}
    if interop_disk_files != exp_interop_proj:
        extra = sorted(interop_disk_files - exp_interop_proj)
        missing = sorted(exp_interop_proj - interop_disk_files)
        raise PolicyError(f"Interop ratings/projects/ FDO tree mismatch (missing={missing}, extra={extra})")


def _validate_archive_record_group(
    *,
    index_data: dict[str, Any],
    release_phase: str,
    expected_pubkey_sha256: str,
    monitoring_git_dir: str,
    repo_root: Path,
    interop_root: Path,
    evidence_dir: Path,
    pub_der: bytes | None,
    live_att: dict[str, Any] | None,
    inv: dict[str, Any] | None,
    drill: bool,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, bytes]],
    dict[str, dict[str, bytes]],
    dict[str, str],
]:
    records = index_data.get("records")
    if not isinstance(records, list) or not records:
        raise PolicyError("ratings/index.json contains zero records")
    hist_list = index_data.get("historical_records")
    if not isinstance(hist_list, list):
        raise PolicyError("ratings/index.json missing top-level 'historical_records' list")

    ledger = index_data.get("transparency_ledger")
    if not isinstance(ledger, dict):
        raise PolicyError("ratings/index.json missing transparency_ledger")
    if release_phase == "p0_archive":
        note_zh = str(ledger.get("note_zh") or "")
        if P0_VISIBLE_FORBIDDEN_RE.search(note_zh):
            raise PolicyError(f"transparency_ledger.note_zh contains forbidden P0 star/schedule wording: {note_zh!r}")

    # Step A: Structural / SAFE_FDO_COMPONENT_RE / USTAR / uniqueness / canonical / ledger BEFORE any evidence file open
    seen_slugs: set[str] = set()
    seen_ids: set[str] = set()
    current_by_slug: dict[str, dict[str, Any]] = {}
    history_by_slug: dict[str, list[dict[str, Any]]] = {}

    for rec in records:
        if not isinstance(rec, dict):
            raise PolicyError("Record entry must be JSON object")
        slug = rec.get("slug")
        rid = rec.get("id")
        if not isinstance(slug, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(slug):
            raise PolicyError(f"Invalid current record slug: {slug!r}")
        if not isinstance(rid, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(rid):
            raise PolicyError(f"Invalid current record id: {rid!r}")
        if slug in seen_slugs:
            raise PolicyError(f"Duplicate current record slug: {slug!r}")
        if rid in seen_ids:
            raise PolicyError(f"Duplicate record id across index: {rid!r}")
        seen_slugs.add(slug)
        seen_ids.add(rid)
        current_by_slug[slug] = rec

        for p in (
            f"projects/{slug}/index.html",
            f"projects/{slug}/fdo-header.json",
            f"projects/{slug}/record.json",
            f"ratings/badges/{slug}.svg",
            f"ratings/projects/{slug}/fdo-header.json",
            f"ratings/projects/{slug}/record.json",
        ):
            _check_ustar_path(p)

        canon_sha, _ = compute_record_canonical_digests(rec)
        rec_canon = rec.get("canonical_record_sha256")
        if not isinstance(rec_canon, str) or not re.fullmatch(r"[0-9a-f]{64}", rec_canon):
            raise PolicyError(f"[{slug}] canonical_record_sha256 must be non-empty 64-hex string, got {rec_canon!r}")
        if rec_canon != canon_sha:
            raise PolicyError(f"[{slug}] canonical_record_sha256 mismatch: {rec_canon} != {canon_sha}")
        if release_phase == "p0_archive":
            for fld in ("fair_note", "headline_zh"):
                txt = str(rec.get(fld) or "")
                if P0_VISIBLE_FORBIDDEN_RE.search(txt):
                    raise PolicyError(f"[{slug}] {fld} contains forbidden P0 star/schedule wording: {txt!r}")

    for item in hist_list:
        if not isinstance(item, dict) or not isinstance(item.get("record"), dict) or not isinstance(item.get("archive_meta"), dict):
            raise PolicyError("historical_records entries must be {'record': {...}, 'archive_meta': {...}}")
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = hrec.get("slug")
        hid = hrec.get("id")
        if not isinstance(hslug, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(hslug):
            raise PolicyError(f"Invalid historical record slug: {hslug!r}")
        if not isinstance(hid, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(hid):
            raise PolicyError(f"Invalid historical record id: {hid!r}")
        if hid in seen_ids:
            raise PolicyError(f"Duplicate id between current and historical records: {hid!r}")
        if hslug not in seen_slugs:
            raise PolicyError(f"Orphaned historical record slug {hslug!r} missing from current records[]")
        seen_ids.add(hid)
        history_by_slug.setdefault(hslug, []).append(item)

        orig_phase = hmeta.get("original_release_phase")
        if orig_phase not in {"p0_archive", "p1_live_monitored"}:
            raise PolicyError(f"[{hid}] Invalid archive_meta.original_release_phase: {orig_phase!r}")
        astatus = hmeta.get("archive_status")
        if astatus not in ARCHIVE_STATUS_VALUES:
            raise PolicyError(f"[{hid}] Invalid archive_meta.archive_status: {astatus!r}")
        parse_iso8601_utc(hmeta.get("archived_at"))

        for p in (
            f"projects/{hslug}/history/{hid}/index.html",
            f"projects/{hslug}/history/{hid}/fdo-header.json",
            f"projects/{hslug}/history/{hid}/record.json",
            f"projects/{hslug}/history/{hid}/badge.svg",
            f"ratings/projects/{hslug}/history/{hid}/fdo-header.json",
            f"ratings/projects/{hslug}/history/{hid}/record.json",
            f"ratings/projects/{hslug}/history/{hid}/badge.svg",
        ):
            _check_ustar_path(p)

        h_canon_sha, _ = compute_record_canonical_digests(hrec)
        h_rec_canon = hrec.get("canonical_record_sha256")
        if not isinstance(h_rec_canon, str) or not re.fullmatch(r"[0-9a-f]{64}", h_rec_canon) or h_rec_canon != h_canon_sha:
            raise PolicyError(f"[{hid}] Historical canonical_record_sha256 missing/mismatch")
        if astatus == "revoked_archive":
            if not hmeta.get("reason") or not hmeta.get("revocation_notice_ref"):
                raise PolicyError(f"[{hid}] revoked_archive requires non-empty reason and revocation_notice_ref")
            parse_iso8601_utc(hmeta.get("revoked_at_utc"))
            rev_ev_sha = hmeta.get("revocation_evidence_sha256")
            if not isinstance(rev_ev_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", rev_ev_sha):
                raise PolicyError(f"[{hid}] revoked_archive requires non-empty 64-hex archive_meta.revocation_evidence_sha256")
            rev_ev_path = hmeta.get("revocation_evidence_path")
            if rev_ev_path is not None:
                if not isinstance(rev_ev_path, str) or not rev_ev_path:
                    raise PolicyError(f"[{hid}] Invalid archive_meta.revocation_evidence_path for {hid}")
                if sha256_hex(read_bytes_dirfd_from_root(repo_root, rev_ev_path)) != rev_ev_sha:
                    raise PolicyError(f"[{hid}] revocation_evidence_path SHA-256 mismatch vs revocation_evidence_sha256")

    # Ledger counts recomputation
    exp_total = len(records)
    exp_pending = sum(1 for r in records if r.get("rating_mode") == "pending_notary_signature")
    exp_scoped = sum(1 for r in records if r.get("rating_mode") == "scoped_unrated")
    exp_rated = sum(1 for r in records if r.get("rating_mode") == "rated")
    for k, exp_v in (
        ("audited_repos_total", exp_total),
        ("complete_4_of_4_pending_notary", exp_pending),
        ("scoped_unrated_count", exp_scoped),
        ("official_rated_count", exp_rated),
    ):
        if ledger.get(k) != exp_v:
            raise PolicyError(f"transparency_ledger.{k} mismatch: {ledger.get(k)!r} != {exp_v!r}")

    # Step B: Evidence reading via anchored dirfd + lifecycle & cryptographic verification
    evidence_by_slug: dict[str, dict[str, Any]] = {}
    historical_evidence_by_id: dict[str, dict[str, Any]] = {}
    evidence_hashes: dict[str, str] = {}
    rendered_current_svgs: dict[str, bytes] = {}
    rendered_history_svgs: dict[str, bytes] = {}

    def _verify_ev(rec: dict[str, Any], ev_rel: str) -> dict[str, Any]:
        ev_bytes = read_bytes_dirfd_from_root(evidence_dir, ev_rel)
        ev_sha = sha256_hex(ev_bytes)
        if rec.get("evidence_bundle_sha256") != ev_sha:
            raise PolicyError(f"[{rec['id']}] evidence_bundle_sha256 mismatch vs {ev_rel}")
        raw_ev = loads_strict_json(ev_bytes.decode("utf-8"), label=ev_rel)
        if raw_ev.get("repo") != rec.get("repo"):
            raise PolicyError(f"[{rec['id']}] Evidence repo {raw_ev.get('repo')!r} != {rec.get('repo')!r}")
        rec_sha = rec.get("commit_sha") or rec.get("tested_commit_sha")
        if raw_ev.get("sha") != rec_sha:
            raise PolicyError(f"[{rec['id']}] Evidence sha {raw_ev.get('sha')!r} != {rec_sha!r}")
        if raw_ev.get("profile") != rec.get("profile") or rec.get("profile_short") != rec.get("profile"):
            raise PolicyError(f"[{rec['id']}] Profile mismatch vs container evidence")
        validate_public_link_url(rec.get("repo_url"), label=f"{rec['id']}.repo_url")
        for idx_l, evl in enumerate(rec.get("evidence_links") or []):
            validate_public_link_url(evl.get("url") if isinstance(evl, dict) else None, label=f"{rec['id']}.evidence_links[{idx_l}]")
        recomputed = evaluate_full_repo_evidence(raw_ev)
        rec_dims = rec.get("dimensions", {})
        for dkey in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install"):
            r_state = rec_dims.get(dkey, {}).get("state") or rec_dims.get(dkey, {}).get("status")
            e_state = recomputed["dimensions"][dkey]["state"]
            if r_state != e_state:
                raise PolicyError(f"[{rec['id']}] Dimension {dkey} mismatch: {r_state!r} != {e_state!r}")
        if rec.get("assessment_track") != recomputed["assessment_track"]:
            raise PolicyError(f"[{rec['id']}] assessment_track mismatch")
        if rec.get("preview_stars") != recomputed["preview_stars"]:
            raise PolicyError(f"[{rec['id']}] preview_stars mismatch")
        rec_eff = rec.get("effective_dimensions", {})
        for dkey in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install"):
            r_ed = rec_eff.get(dkey, {})
            e_ed = recomputed["effective_dimensions"][dkey]
            if r_ed.get("state") != e_ed["state"] or r_ed.get("source") != e_ed["source"]:
                raise PolicyError(f"[{rec['id']}] effective_dimensions.{dkey} mismatch")
        if rec.get("computed_candidate_stars") != recomputed["computed_candidate_stars"]:
            raise PolicyError(f"[{rec['id']}] computed_candidate_stars mismatch")
        try:
            ev_root_rel = (evidence_dir.resolve() / ev_rel).relative_to(repo_root.resolve()).as_posix()
            evidence_hashes[ev_root_rel] = ev_sha
        except ValueError:
            pass
        return raw_ev

    for rec in records:
        slug = rec["slug"]
        raw_ev = _verify_ev(rec, f"{slug}.json")
        evidence_by_slug[slug] = raw_ev
        if release_phase == "p0_archive" and rec.get("rating_mode") != evaluate_full_repo_evidence(raw_ev)["rating_mode"]:
            raise PolicyError(f"[{slug}] p0_archive rating_mode mismatch")

        validate_record_policy_and_lifecycle(
            rec,
            release_phase=release_phase,
            expected_pubkey_sha256=expected_pubkey_sha256,
            monitoring_git_dir=monitoring_git_dir,
            repo_root=repo_root,
            interop_root=interop_root,
            pub_der=pub_der,
            inventory=inv,
            drill=drill,
            allow_legacy_homepage_route=False,
            allow_legacy_notary_v10=False,
        )
        svg = render_badge_svg(
            rec,
            release_phase=release_phase,
            expected_pubkey_sha256=expected_pubkey_sha256,
            monitoring_git_dir=monitoring_git_dir,
            pub_der=pub_der,
            live_attestation=live_att,
            inventory=inv,
            repo_root=repo_root,
            interop_root=interop_root,
            drill=drill,
            output_depth="current",
            allow_legacy_homepage_route=False,
            allow_legacy_notary_v10=False,
        )
        rendered_current_svgs[slug] = svg.encode("utf-8")

    for item in hist_list:
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = str(hrec["slug"])
        hid = str(hrec["id"])
        raw_hev = _verify_ev(hrec, f"history/{hslug}/{hid}.json")
        historical_evidence_by_id[hid] = raw_hev

        orig_phase = str(hmeta["original_release_phase"])
        if orig_phase == "p0_archive":
            h_pub_sha = "none"
            h_gdir = "none"
            h_pub = None
            h_att = None
            h_inv = None
            h_allow_legacy = False
        else:
            if not drill:
                req_pinned = (
                    "pinned_notary_pubkey_sha256",
                    "pinned_notary_pubkey_der_path",
                    "pinned_monitoring_git_dir",
                    "pinned_inventory_path",
                    "pinned_live_monitoring_attestation_path",
                )
                for pkey in req_pinned:
                    if not hmeta.get(pkey):
                        raise PolicyError(f"[{hid}] Historical p1_live_monitored requires explicit archive_meta.{pkey}; current batch fallback forbidden")
            h_pub_sha = str(hmeta.get("pinned_notary_pubkey_sha256") or expected_pubkey_sha256)
            h_gdir = str(hmeta.get("pinned_monitoring_git_dir") or monitoring_git_dir)
            if not drill and (h_pub_sha == "none" or h_gdir == "none"):
                raise PolicyError(f"[{hid}] Historical p1_live_monitored pinned_notary_pubkey_sha256 and pinned_monitoring_git_dir cannot be 'none'")
            h_pub = (
                read_bytes_dirfd_from_root(repo_root, str(hmeta["pinned_notary_pubkey_der_path"]))
                if hmeta.get("pinned_notary_pubkey_der_path")
                else pub_der
            )
            h_att = (
                loads_strict_json(
                    read_bytes_dirfd_from_root(repo_root, str(hmeta["pinned_live_monitoring_attestation_path"])).decode("utf-8"),
                    label=f"[{hid}] pinned_live_monitoring_attestation",
                )
                if hmeta.get("pinned_live_monitoring_attestation_path")
                else live_att
            )
            h_inv = (
                loads_strict_json(
                    read_bytes_dirfd_from_root(repo_root, str(hmeta["pinned_inventory_path"])).decode("utf-8"),
                    label=f"[{hid}] pinned_inventory",
                )
                if hmeta.get("pinned_inventory_path")
                else inv
            )
            h_allow_legacy = True

        validate_record_policy_and_lifecycle(
            hrec,
            release_phase=orig_phase,
            expected_pubkey_sha256=h_pub_sha,
            monitoring_git_dir=h_gdir,
            repo_root=repo_root,
            interop_root=interop_root,
            pub_der=h_pub,
            inventory=h_inv,
            drill=drill,
            allow_legacy_homepage_route=h_allow_legacy,
            allow_legacy_notary_v10=True,
        )
        hist_origin = str((h_inv or {}).get("site_origin") or "https://joy7758.github.io/redcrag").rstrip("/")
        h_svg = render_badge_svg(
            hrec,
            release_phase=orig_phase,
            expected_pubkey_sha256=h_pub_sha,
            monitoring_git_dir=h_gdir,
            pub_der=h_pub,
            live_attestation=h_att,
            inventory=h_inv,
            repo_root=repo_root,
            interop_root=interop_root,
            drill=drill,
            output_depth="history",
            archive_meta=hmeta,
            allow_legacy_homepage_route=h_allow_legacy,
            allow_legacy_notary_v10=True,
            target_page_url=f"{hist_origin}/projects/{hslug}/history/{hid}/",
        )
        rendered_history_svgs[hid] = h_svg.encode("utf-8")

    # Render current & historical FDO modules in memory
    site_origin_str = str((inv or {}).get("site_origin") or "https://joy7758.github.io/redcrag").rstrip("/")
    site_files: dict[str, bytes] = {}
    interop_files: dict[str, bytes] = {}

    for rec in records:
        slug = rec["slug"]
        svg_b = rendered_current_svgs[slug]
        site_files[f"ratings/badges/{slug}.svg"] = svg_b
        interop_files[f"ratings/badges/{slug}.svg"] = svg_b

        rec_bytes = canonical_json_bytes_pretty(rec)
        hdr_bytes = canonical_json_bytes_pretty(build_fdo_header_dict(rec, record_bytes=rec_bytes, output_depth="current"))
        page_bytes = render_project_detail_html(
            rec,
            all_records=records,
            transparency_ledger=ledger,
            release_phase=release_phase,
            output_depth="current",
            same_slug_history=history_by_slug.get(slug, ()),
            runtime_summary=_extract_runtime_summary(evidence_by_slug.get(slug, {})),
            site_origin=site_origin_str,
        ).encode("utf-8")

        for target_dict, prefix in ((site_files, f"projects/{slug}"), (interop_files, f"ratings/projects/{slug}")):
            target_dict[f"{prefix}/record.json"] = rec_bytes
            target_dict[f"{prefix}/fdo-header.json"] = hdr_bytes
        site_files[f"projects/{slug}/index.html"] = page_bytes

    for item in hist_list:
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = str(hrec["slug"])
        hid = str(hrec["id"])
        h_svg_b = rendered_history_svgs[hid]
        h_rec_bytes = canonical_json_bytes_pretty(hrec)
        h_hdr_bytes = canonical_json_bytes_pretty(build_fdo_header_dict(hrec, record_bytes=h_rec_bytes, output_depth="history"))
        h_origin = str((hmeta.get("site_origin") or site_origin_str)).rstrip("/")
        h_page_bytes = render_project_detail_html(
            hrec,
            all_records=records,
            transparency_ledger=ledger,
            release_phase=release_phase,
            output_depth="history",
            archive_meta=hmeta,
            runtime_summary=_extract_runtime_summary(historical_evidence_by_id.get(hid, {})),
            site_origin=h_origin,
        ).encode("utf-8")

        for target_dict, prefix in (
            (site_files, f"projects/{hslug}/history/{hid}"),
            (interop_files, f"ratings/projects/{hslug}/history/{hid}"),
        ):
            target_dict[f"{prefix}/record.json"] = h_rec_bytes
            target_dict[f"{prefix}/fdo-header.json"] = h_hdr_bytes
            target_dict[f"{prefix}/badge.svg"] = h_svg_b
        site_files[f"projects/{hslug}/history/{hid}/index.html"] = h_page_bytes

    return evidence_by_slug, historical_evidence_by_id, site_files, interop_files, evidence_hashes


def validate_and_sync(
    *,
    stage: str,
    release_phase: str,
    expected_pubkey_sha256: str,
    monitoring_git_dir: str,
    repo_root: Path = REPO_ROOT,
    interop_root: Path = INTEROP_ROOT,
    site_dir: Path | None = None,
    evidence_dir: Path | None = None,
    notary_pubkey_der: Path | None = None,
    live_monitoring_attestation: Path | None = None,
    review_receipt: Path | None = None,
    drill: bool = False,
    do_sync: bool = False,
    do_check: bool = False,
    attestation_out: Path | None = None,
    lock_rule_out: Path | None = None,
) -> dict[str, Any]:
    """Run Stage 1 (pre-review) or Stage 2 (post-review) validation and dual-target atomic sync."""
    if stage not in {"pre-review", "post-review"}:
        raise PolicyError(f"Invalid --stage: {stage!r}")
    if stage == "post-review" and do_sync:
        raise PolicyError("--stage post-review must NOT mutate audited files via --sync; verify unchanged Stage 1 outputs only")

    site_dir = site_dir or (repo_root / "design" / "redcrag-brand-and-site")
    evidence_dir = evidence_dir or (repo_root / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence")
    raw_index_bytes = read_bytes_dirfd_from_root(interop_root, "ratings/index.json")
    index_data = loads_strict_json(raw_index_bytes.decode("utf-8"), label="ratings/index.json")
    if index_data.get("protocol_version") != "redcrag-protocol/1.3":
        raise PolicyError(f"ratings/index.json must declare protocol_version 'redcrag-protocol/1.3', got {index_data.get('protocol_version')!r}")
    if index_data.get("release_phase") != release_phase:
        raise PolicyError(f"ratings/index.json release_phase {index_data.get('release_phase')!r} != CLI {release_phase!r}")

    pub_der = read_bytes_nofollow(notary_pubkey_der) if notary_pubkey_der else None
    live_att = loads_strict_json(read_bytes_nofollow(live_monitoring_attestation).decode("utf-8"), label="live_attestation") if live_monitoring_attestation else None
    inv_path = interop_root / "ratings" / "published-camo-inventory.json"
    inv = loads_strict_json(read_bytes_dirfd_from_root(interop_root, "ratings/published-camo-inventory.json").decode("utf-8"), label="published-camo-inventory.json") if inv_path.exists() else None

    if release_phase == "p1_live_monitored":
        if pub_der is None:
            raise PolicyError("--notary-pubkey-der required under p1_live_monitored")
        gdir = validate_monitoring_git_dir(monitoring_git_dir)
        if live_att is None:
            raise PolicyError("--live-monitoring-attestation required under p1_live_monitored")
        validate_live_monitoring_attestation(
            live_att,
            repo_root=repo_root,
            interop_root=interop_root,
            monitoring_git_dir=gdir,
            pub_der=pub_der,
            expected_pubkey_sha256=expected_pubkey_sha256,
        )
    else:
        if expected_pubkey_sha256 != "none" or monitoring_git_dir != "none":
            raise PolicyError("p0_archive requires --expected-notary-pubkey-sha256 none --monitoring-git-dir none")

    evidence_by_slug, hist_ev_by_id, expected_site_files, expected_interop_files, evidence_hashes = _validate_archive_record_group(
        index_data=index_data,
        release_phase=release_phase,
        expected_pubkey_sha256=expected_pubkey_sha256,
        monitoring_git_dir=monitoring_git_dir,
        repo_root=repo_root,
        interop_root=interop_root,
        evidence_dir=evidence_dir,
        pub_der=pub_der,
        live_att=live_att,
        inv=inv,
        drill=drill,
    )
    records = index_data["records"]
    hist_list = index_data["historical_records"]

    # Prepare injected index.html in memory
    html_orig_bytes = read_bytes_dirfd_from_root(site_dir, "index.html")
    site_payload = build_site_payload(index_data, evidence_by_slug, hist_ev_by_id)
    candidate_html_bytes = inject_html_data(html_orig_bytes.decode("utf-8"), site_payload).encode("utf-8")
    expected_site_files["index.html"] = candidate_html_bytes

    # Compute candidate manifest from in-memory bytes (for pre-write clean-room scan!)
    cand_manifest = compute_site_deploy_manifest(
        repo_root=repo_root,
        interop_root=interop_root,
        site_dir=site_dir,
        records=records,
        historical_records=hist_list,
        site_memory_overrides=expected_site_files,
        interop_memory_overrides=expected_interop_files,
    )
    cand_manifest_bytes = canonical_json_bytes_pretty(cand_manifest)

    repo_res = repo_root.resolve()
    site_res = site_dir.resolve()
    interop_res = interop_root.resolve()
    repo_overrides: dict[str, bytes] = {}
    for rel, b in expected_site_files.items():
        repo_overrides[(site_res / rel).relative_to(repo_res).as_posix()] = b
    for rel, b in expected_interop_files.items():
        repo_overrides[(interop_res / rel).relative_to(repo_res).as_posix()] = b
    repo_overrides[(site_res / "site-deploy-manifest.json").relative_to(repo_res).as_posix()] = cand_manifest_bytes

    # Step C gate 1 & 2 BEFORE writing ANY byte on disk:
    _scan_deliverables_clean_room(repo_root, cand_manifest, repo_res_overrides=repo_overrides)

    if do_sync:
        _preflight_target_tree(site_res, expected_site_files | {"site-deploy-manifest.json": cand_manifest_bytes}, ("projects", "ratings/badges"))
        _preflight_target_tree(interop_res, expected_interop_files, ("ratings/projects", "ratings/badges"))

        for rel, b in sorted(expected_site_files.items()):
            _atomic_write_bytes_dirfd(site_res, rel, b)
        _atomic_write_bytes_dirfd(site_res, "site-deploy-manifest.json", cand_manifest_bytes)
        for rel, b in sorted(expected_interop_files.items()):
            _atomic_write_bytes_dirfd(interop_res, rel, b)

        _prune_managed_projects_orphans(site_res, "projects", {p for p in expected_site_files if p.startswith("projects/")})
        _prune_managed_projects_orphans(interop_res, "ratings/projects", {p for p in expected_interop_files if p.startswith("ratings/projects/")})

    if do_check or stage == "post-review":
        verify_fdo_trees_against_index(
            index_data=index_data,
            expected_site_files=expected_site_files,
            expected_interop_files=expected_interop_files,
            site_dir=site_res,
            interop_root=interop_res,
        )
        on_disk_manifest_bytes = read_bytes_dirfd_from_root(site_res, "site-deploy-manifest.json")
        on_disk_manifest = loads_strict_json(on_disk_manifest_bytes.decode("utf-8"), label="site-deploy-manifest.json")
        if on_disk_manifest != cand_manifest or on_disk_manifest_bytes != cand_manifest_bytes:
            raise PolicyError("site-deploy-manifest.json is stale or drifts from canonical serialization")
        _scan_deliverables_clean_room(repo_root, on_disk_manifest)
    else:
        on_disk_manifest = cand_manifest

    manifest_sha = sha256_hex(read_bytes_dirfd_from_root(site_res, "site-deploy-manifest.json")) if (site_res / "site-deploy-manifest.json").exists() else None
    result: dict[str, Any] = {
        "stage": stage,
        "release_phase": release_phase,
        "record_count": len(records),
        "historical_record_count": len(hist_list),
        "zero_forbidden_terms": True,
        "manifest_sha256": manifest_sha,
    }

    if stage == "post-review":
        if review_receipt is None:
            raise PolicyError("--review-receipt is required in --stage post-review")
        rcpt_resolved = (
            review_receipt.resolve()
            if review_receipt.is_absolute()
            else resolve_safe_repo_path(repo_root, review_receipt.as_posix())
        )
        if repo_res not in rcpt_resolved.parents:
            raise PolicyError(f"--review-receipt must live inside repo_root: {rcpt_resolved}")
        rcpt_rel = rcpt_resolved.relative_to(repo_res).as_posix()
        rcpt_bytes = read_bytes_dirfd_from_root(repo_root, rcpt_rel)
        rcpt_sha = sha256_hex(rcpt_bytes)
        rcpt_txt = rcpt_bytes.decode("utf-8", errors="strict")

        verify_frozen_baseline_snapshot(repo_root)
        req_files = required_review_artifact_paths(
            repo_root,
            on_disk_manifest,
            records,
            historical_records=hist_list,
        )
        parse_and_verify_three_party_receipt(rcpt_txt, req_files)

        att_path = attestation_out or (repo_root / "reports" / "redcrag-series" / "batch-01-ratings" / "release-attestation.json")
        lock_path = lock_rule_out or (repo_root / ".agents" / "rules" / "redcrag-v2-release-locked.md")
        if not isinstance(manifest_sha, str) or len(manifest_sha) != 64:
            raise PolicyError("Missing or invalid site-deploy-manifest.json SHA-256")
        l3_entry_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, "scripts/redcrag_l3_verify_and_stage.py"))

        att_obj: dict[str, Any] = {
            "schema_version": "redcrag-release-attestation/2.1",
            "protocol_version": "redcrag-protocol/1.3",
            "release_phase": release_phase,
            "expected_notary_pubkey_sha256": expected_pubkey_sha256,
            "review_receipt_path": rcpt_rel,
            "review_receipt_sha256": rcpt_sha,
            "site_deploy_manifest_sha256": manifest_sha,
            "l3_entry_script_sha256": l3_entry_sha,
            "ratings_index_sha256": sha256_hex(raw_index_bytes),
            "published_camo_inventory_sha256": sha256_hex(read_bytes_dirfd_from_root(interop_res, "ratings/published-camo-inventory.json")),
            "evidence_bundles": evidence_hashes,
            "targets": on_disk_manifest["targets"],
            "live_monitoring_attestation": live_att,
        }
        att_path.parent.mkdir(parents=True, exist_ok=True)
        att_path.write_bytes(canonical_json_bytes_pretty(att_obj))
        att_sha = sha256_file_nofollow(att_path)

        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_text = (
            "# RedCrag v2.1 Batch-01 Release Lock Rule\n\n"
            f"- **Protocol**: `redcrag-protocol/1.3`\n"
            f"- **Release Phase**: `{release_phase}`\n"
            f"- **Review Receipt**: `{rcpt_rel}`\n"
            f"- **Review Receipt SHA-256**: `{rcpt_sha}`\n"
            f"- **Release Attestation**: `{att_path.resolve().relative_to(repo_res).as_posix()}`\n"
            f"- **Release Attestation SHA-256**: `{att_sha}`\n"
            f"- **Manifest SHA-256**: `{manifest_sha}`\n"
            f"- **Locked L3 Entry SHA-256 (`scripts/redcrag_l3_verify_and_stage.py`)**: `{l3_entry_sha}`\n"
            f"- **Expected Notary Pubkey SHA-256**: `{expected_pubkey_sha256}`\n"
            f"- **v1 Baseline Lock (`redcrag-v1-release-locked.md`)**: `UNCHANGED`\n"
        )
        lock_path.write_text(lock_text, encoding="utf-8")
        lock_sha = sha256_file_nofollow(lock_path)

        re_att = loads_strict_json(read_bytes_nofollow(att_path).decode("utf-8"), label="release-attestation.json")
        re_lock = read_bytes_nofollow(lock_path).decode("utf-8")
        if re_att.get("review_receipt_sha256") != rcpt_sha or att_sha not in re_lock or rcpt_sha not in re_lock or l3_entry_sha not in re_lock:
            raise PolicyError("Stage 2 mutual digest self-check failed")

        result.update({
            "release_attestation_sha256": att_sha,
            "lock_rule_sha256": lock_sha,
            "review_receipt_sha256": rcpt_sha,
        })

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedCrag Protocol v2.1 FDO Ratings Validator & Stage 1/2 Release Gate")
    parser.add_argument("--stage", required=True, choices=["pre-review", "post-review"])
    parser.add_argument("--release-phase", required=True, choices=["p0_archive", "p1_live_monitored"])
    parser.add_argument("--expected-notary-pubkey-sha256", required=True)
    parser.add_argument("--monitoring-git-dir", required=True)
    parser.add_argument("--notary-pubkey-der", type=Path, default=None)
    parser.add_argument("--live-monitoring-attestation", type=Path, default=None)
    parser.add_argument("--review-receipt", type=Path, default=None)
    parser.add_argument("--drill", action="store_true")
    parser.add_argument("--sync", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    res = validate_and_sync(
        stage=args.stage,
        release_phase=args.release_phase,
        expected_pubkey_sha256=args.expected_notary_pubkey_sha256,
        monitoring_git_dir=args.monitoring_git_dir,
        notary_pubkey_der=args.notary_pubkey_der,
        live_monitoring_attestation=args.live_monitoring_attestation,
        review_receipt=args.review_receipt,
        drill=args.drill,
        do_sync=args.sync,
        do_check=args.check,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PolicyError as exc:
        print(f"POLICY_ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
