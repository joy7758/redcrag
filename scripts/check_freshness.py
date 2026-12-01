#!/usr/bin/env python3
"""
RedCrag Freshness Monitor, Audited Read-Back & Camo Cache Invalidation Verifier (Protocol v2.1 §4.1).

Supports:
- `--purge-camo --verify-readback --index ... --inventory ... --manifest ... --site-root-dir ...
   --attestation ... --expected-attestation-sha256 ... --receipt-log ...`
- `--check-upstream-readonly`: probes upstream commits + read-only Camo readback without mutating index or purging.
  Under `p1_live_monitored`, unconditionally requires all 5 audited inputs before issuing any HTTP call (`http_requests == 0`).
- `--drill`: self-contained local HTTP server simulation using FDO `/projects/<slug>/` routes & manifest artifacts.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import html
import http.server
import io
import ipaddress
import json
import math
import os
import re
import socketserver
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rating_policy_v12 import (
    HEARTBEAT_STATUS_VALUES,
    P0_ALLOWED_MODES,
    PolicyError,
    SAFE_FDO_COMPONENT_RE,
    STALE_SNAPSHOT_SOURCE_KINDS,
    canonical_json_bytes_pretty,
    loads_strict_json,
    parse_iso8601_utc,
    read_bytes_nofollow,
    resolve_expected_artifact_from_manifest,
    sha256_hex,
    validate_p1_probe_targets_doc,
    validate_stale_drift_snapshot_obj,
)

SENSITIVE_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)(install|setup|uninstall|bootstrap)[^/]*$", re.IGNORECASE),
    re.compile(r"(^|/)(setup\.py|pyproject\.toml|package\.json|package-lock\.json|Cargo\.toml|go\.mod|Makefile|Dockerfile[^/]*)$", re.IGNORECASE),
    re.compile(r"^\.github/workflows/"),
    re.compile(r"(^|/)README[^/]*$", re.IGNORECASE),
    re.compile(r"(telemetry|analytics|beacon|posthog|sentry|auth|secret|credential|token)", re.IGNORECASE),
)


def _is_sensitive_repo_path(path_str: str) -> bool:
    norm = str(path_str or "").strip().lstrip("/")
    return any(p.search(norm) for p in SENSITIVE_PATH_PATTERNS)


def parse_utc(s: str) -> dt.datetime:
    if not s or not isinstance(s, str):
        raise ValueError(f"Empty/non-string UTC timestamp: {s!r}")
    norm = s.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(norm)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include UTC timezone offset: {s!r}")
    return parsed.astimezone(dt.timezone.utc)


def fmt_utc(ts: dt.datetime | None = None) -> str:
    val = (ts or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    return val.strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_now(override: dt.datetime | None = None) -> dt.datetime:
    return (override or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)


def is_public_https_url(url: str) -> bool:
    if not isinstance(url, str):
        return False
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or not p.hostname:
        return False
    host = p.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
            return False
    except ValueError:
        pass
    return True


def is_zero_star_revocation_svg(svg_bytes: bytes) -> bool:
    txt = svg_bytes.decode("utf-8", errors="replace")
    if "★" in txt or "☆" in txt or "redcrag-star-filled" in txt:
        return False
    if 'data-star-count="' in txt and 'data-star-count="0"' not in txt:
        return False
    return ("STALE @" in txt) or ("REVOKED @" in txt) or ("SUPERSEDED · ARCHIVE @" in txt) or ("P0 ARCHIVE · SNAPSHOT @" in txt) or ("REVOKED · ARCHIVE @" in txt)


def is_zero_star_archive_svg(svg_bytes: bytes) -> bool:
    txt = svg_bytes.decode("utf-8", errors="replace")
    if "★" in txt or "☆" in txt or "redcrag-star-filled" in txt:
        return False
    if 'data-star-count="' in txt and 'data-star-count="0"' not in txt:
        return False
    return is_zero_star_revocation_svg(svg_bytes) or ("SCOPED · UNRATED @" in txt) or ("PENDING NOTARY SIGN-OFF @" in txt)


def _html_has_official_stars(html_bytes: bytes) -> bool:
    txt = html_bytes.decode("utf-8", errors="replace")
    return ("★" in txt) or ("☆" in txt)


class _PurgeRequest(urllib.request.Request):
    def get_method(self) -> str:
        return "PURGE"


def http_get_bytes(url: str, timeout: float = 10.0) -> tuple[int, bytes]:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), resp.read()


def http_purge(url: str, timeout: float = 10.0) -> tuple[int, bytes]:
    req = _PurgeRequest(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), resp.read()


def _resolve_revocation_sla_hours(attestation: dict[str, Any], *, drill: bool) -> float:
    """Validate and return finite revocation SLA hours strictly in (0, 24] BEFORE any HTTP call."""
    live_att_inner = attestation.get("live_monitoring_attestation")
    candidates: list[tuple[str, Any]] = []
    if isinstance(live_att_inner, dict) and "revocation_sla_hours" in live_att_inner:
        candidates.append(("live_monitoring_attestation.revocation_sla_hours", live_att_inner["revocation_sla_hours"]))
    if isinstance(attestation, dict) and "revocation_sla_hours" in attestation:
        candidates.append(("revocation_sla_hours", attestation["revocation_sla_hours"]))
    if not candidates:
        if drill and not attestation:
            return 24.0
        raise ValueError("Missing revocation_sla_hours in attestation")
    parsed: list[float] = []
    for label, raw_val in candidates:
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise ValueError(f"Invalid {label} (must be finite number in (0, 24]): {raw_val!r}")
        num = float(raw_val)
        if not math.isfinite(num) or num <= 0.0 or num > 24.0:
            raise ValueError(f"Invalid {label} (must be finite number in (0, 24]): {raw_val!r}")
        parsed.append(num)
    if len(parsed) == 2 and parsed[0] != parsed[1]:
        raise ValueError(f"Conflicting revocation_sla_hours in attestation: {parsed[0]} vs {parsed[1]}")
    return parsed[0]


def _resolve_stale_sla_hours(attestation: dict[str, Any], *, drill: bool) -> float | None:
    """
    Resolve Constitution v1.8.0 authorized stale SLA budget = min(6.0, authorized_static_stale_sla_hours).
    Hard-rejects legacy v1.5 constitutional_waiver BEFORE any HTTP request.
    """
    live_att_inner = attestation.get("live_monitoring_attestation")
    if (isinstance(attestation, dict) and "constitutional_waiver" in attestation) or (
        isinstance(live_att_inner, dict) and "constitutional_waiver" in live_att_inner
    ):
        raise ValueError("Legacy v1.5 constitutional_waiver is forbidden under Constitution v1.8.0")

    gov_candidates: list[tuple[str, Any]] = []
    if isinstance(live_att_inner, dict) and isinstance(live_att_inner.get("governance_authorization"), dict):
        gov = live_att_inner["governance_authorization"]
        if "authorized_static_stale_sla_hours" in gov:
            gov_candidates.append(("live_monitoring_attestation.governance_authorization.authorized_static_stale_sla_hours", gov["authorized_static_stale_sla_hours"]))
    if isinstance(attestation, dict) and isinstance(attestation.get("governance_authorization"), dict):
        gov_top = attestation["governance_authorization"]
        if "authorized_static_stale_sla_hours" in gov_top:
            gov_candidates.append(("governance_authorization.authorized_static_stale_sla_hours", gov_top["authorized_static_stale_sla_hours"]))

    if not gov_candidates:
        if drill and not attestation:
            return 6.0
        return None

    parsed: list[float] = []
    for label, raw_val in gov_candidates:
        if isinstance(raw_val, bool) or not isinstance(raw_val, int) or not (1 <= raw_val <= 6):
            raise ValueError(f"Invalid {label} (must be integer in 1..6): {raw_val!r}")
        parsed.append(min(6.0, float(raw_val)))
    if len(parsed) == 2 and parsed[0] != parsed[1]:
        raise ValueError(f"Conflicting authorized_static_stale_sla_hours: {parsed[0]} vs {parsed[1]}")
    return parsed[0]


def extract_signal_flags_from_gz_bytes(
    raw_gz: bytes,
) -> tuple[dict[str, dict[str, bool | int | None]], dict[str, dict[str, bool | int | None]]]:
    """Extract audited signal flags (dnt_supported, has_curl_pipe, skip_count) from gzipped all.jsonl.gz bytes."""
    cur_sig: dict[str, dict[str, bool | int | None]] = {}
    hist_sig: dict[str, dict[str, bool | int | None]] = {}
    with gzip.GzipFile(fileobj=io.BytesIO(raw_gz), mode="rb") as gz:
        txt = gz.read().decode("utf-8", errors="strict")
    for ln in txt.splitlines():
        s = ln.strip()
        if not s:
            continue
        obj = json.loads(s)
        sig = {
            "dnt_supported": obj.get("dnt_supported"),
            "has_curl_pipe": obj.get("has_curl_pipe"),
            "skip_count": obj.get("skip_count"),
        }
        if obj.get("record_depth") == "history" and obj.get("id"):
            hist_sig[str(obj["id"])] = sig
        elif obj.get("slug"):
            cur_sig[str(obj["slug"])] = sig
    return cur_sig, hist_sig


def extract_prior_signal_flags(
    site_root_dir: Path,
) -> tuple[dict[str, dict[str, bool | int | None]], dict[str, dict[str, bool | int | None]]]:
    """Fallback signal flag extraction from a local site directory when baseline_all_jsonl_gz_bytes is omitted."""
    gz_p = site_root_dir / "ratings" / "all.jsonl.gz"
    if gz_p.exists():
        return extract_signal_flags_from_gz_bytes(read_bytes_nofollow(gz_p))
    cur_sig: dict[str, dict[str, bool | int | None]] = {}
    cat_p = site_root_dir / "ratings" / "catalog-lite.json"
    if cat_p.exists():
        cat_obj = loads_strict_json(read_bytes_nofollow(cat_p).decode("utf-8"), label="catalog-lite.json")
        for rec in cat_obj.get("records") or []:
            if isinstance(rec, dict) and rec.get("slug"):
                cur_sig[str(rec["slug"])] = {
                    "dnt_supported": rec.get("dnt_supported"),
                    "has_curl_pipe": rec.get("has_curl_pipe"),
                    "skip_count": rec.get("skip_count"),
                }
    return cur_sig, {}


def compute_expected_stale_projection(
    *,
    index_data: dict[str, Any],
    downgraded_slugs: set[str],
    site_root_dir: Path | None = None,
    inventory_data: dict[str, Any] | None = None,
    baseline_manifest: dict[str, Any] | None = None,
    baseline_homepage_bytes: bytes | None = None,
    baseline_all_jsonl_gz_bytes: bytes | None = None,
    drill: bool = False,
) -> dict[str, bytes]:
    """
    Deterministically compute the COMPLETE public site projection from replayed index_data
    and signed baseline inputs (NEVER trusting mutable current site_root_dir for non-downgraded
    records, homepage template, or baseline signal flags when baseline inputs are bound):
      - ratings/index.json
      - For every downgraded slug: ratings/badges/<slug>.svg, projects/<slug>/{record.json,fdo-header.json,index.html}
      - Derived exports: ratings/catalog-lite.json, ratings/modified.csv, ratings/all.jsonl.gz
      - Public homepage: index.html (with refreshed catalog_lite_sha256 / modified_csv_sha256 / all_jsonl_gz_sha256)
    """
    import render_badge
    import render_project_page
    import validate_and_sync_ratings as vs

    idx_bytes = canonical_json_bytes_pretty(index_data)
    records = index_data.get("records") or []
    hist_list = index_data.get("historical_records") or []
    site_origin = str((inventory_data or {}).get("site_origin") or "https://joy7758.github.io/redcrag").rstrip("/")
    base_gh_files = ((baseline_manifest or {}).get("targets") or {}).get("gh_pages_site", {}).get("files", {})

    out_files: dict[str, bytes] = {"ratings/index.json": idx_bytes}
    all_record_bytes: dict[str, bytes] = {}

    for rec in records:
        slug = str(rec["slug"])
        rec_rel = f"projects/{slug}/record.json"
        rec_b = canonical_json_bytes_pretty(rec)
        all_record_bytes[rec_rel] = rec_b
        if slug in downgraded_slugs:
            hdr_b = canonical_json_bytes_pretty(vs.build_fdo_header_dict(rec, record_bytes=rec_b, output_depth="current"))
            svg_b = render_badge.render_stale_badge_svg(rec, inventory=inventory_data, drill=drill).encode("utf-8")
            page_b = render_project_page.render_project_detail_html(
                rec,
                all_records=records,
                transparency_ledger=index_data["transparency_ledger"],
                release_phase="p1_live_monitored",
                output_depth="current",
                site_origin=site_origin,
            ).encode("utf-8")
            out_files[f"ratings/badges/{slug}.svg"] = svg_b
            out_files[f"projects/{slug}/record.json"] = rec_b
            out_files[f"projects/{slug}/fdo-header.json"] = hdr_b
            out_files[f"projects/{slug}/index.html"] = page_b
        elif base_gh_files and rec_rel in base_gh_files:
            exp_base_sha = str(base_gh_files[rec_rel].get("sha256") or "")
            if sha256_hex(rec_b) != exp_base_sha:
                raise ValueError(
                    f"Non-downgraded record {rec_rel} diverges from signed baseline manifest: {sha256_hex(rec_b)[:12]} != {exp_base_sha[:12]}"
                )

    for h_item in hist_list:
        hrec = h_item["record"]
        hslug = str(hrec["slug"])
        hid = str(hrec["id"])
        h_rel = f"projects/{hslug}/history/{hid}/record.json"
        h_b = canonical_json_bytes_pretty(hrec)
        all_record_bytes[h_rel] = h_b
        if base_gh_files and h_rel in base_gh_files:
            exp_base_hsha = str(base_gh_files[h_rel].get("sha256") or "")
            if sha256_hex(h_b) != exp_base_hsha:
                raise ValueError(
                    f"Historical record {h_rel} diverges from signed baseline manifest: {sha256_hex(h_b)[:12]} != {exp_base_hsha[:12]}"
                )

    if baseline_all_jsonl_gz_bytes is not None:
        if base_gh_files and "ratings/all.jsonl.gz" in base_gh_files:
            exp_gz_sha = str(base_gh_files["ratings/all.jsonl.gz"].get("sha256") or "")
            if sha256_hex(baseline_all_jsonl_gz_bytes) != exp_gz_sha:
                raise ValueError("baseline all.jsonl.gz SHA-256 mismatch vs signed baseline manifest")
        cur_sig, hist_sig = extract_signal_flags_from_gz_bytes(baseline_all_jsonl_gz_bytes)
    elif site_root_dir is not None:
        cur_sig, hist_sig = extract_prior_signal_flags(site_root_dir)
    else:
        raise ValueError("Either baseline_all_jsonl_gz_bytes or site_root_dir required to derive signal flags")

    derived = vs.build_layered_derived_files(
        index_data=index_data,
        evidence_by_slug={},
        expected_site_files=all_record_bytes,
        hist_ev_by_id={},
        signal_flags_by_slug=cur_sig,
        hist_signal_flags_by_id=hist_sig,
    )
    out_files["ratings/catalog-lite.json"] = derived["catalog_lite_bytes"]
    out_files["ratings/modified.csv"] = derived["modified_csv_bytes"]
    out_files["ratings/all.jsonl.gz"] = derived["all_jsonl_gz_bytes"]

    if baseline_homepage_bytes is not None:
        if base_gh_files and "index.html" in base_gh_files:
            exp_home_sha = str(base_gh_files["index.html"].get("sha256") or "")
            if sha256_hex(baseline_homepage_bytes) != exp_home_sha:
                raise ValueError("baseline index.html SHA-256 mismatch vs signed baseline manifest")
        orig_html = baseline_homepage_bytes.decode("utf-8", errors="strict")
    elif site_root_dir is not None:
        homepage_p = site_root_dir / "index.html"
        if not homepage_p.exists():
            raise ValueError(f"Missing site homepage index.html inside {site_root_dir}")
        orig_html = read_bytes_nofollow(homepage_p).decode("utf-8", errors="strict")
    else:
        raise ValueError("Either baseline_homepage_bytes or site_root_dir required to rebuild index.html")

    site_payload = vs.build_site_payload(
        index_data,
        {},
        catalog_lite_sha256=derived["catalog_lite_sha256"],
        modified_csv_sha256=derived["modified_csv_sha256"],
        all_jsonl_gz_sha256=derived["all_jsonl_gz_sha256"],
    )
    out_files["index.html"] = vs.inject_html_data(orig_html, site_payload).encode("utf-8")
    return out_files


def verify_deterministic_baseline_replay(
    *,
    baseline_index_bytes: bytes,
    current_index_bytes: bytes,
    overlay_obj: dict[str, Any],
    expected_attestation_sha256: str,
    repo_root: Path,
    site_root_dir: Path | None = None,
    manifest: dict[str, Any] | None = None,
    inventory_data: dict[str, Any] | None = None,
    baseline_manifest: dict[str, Any] | None = None,
    baseline_homepage_bytes: bytes | None = None,
    baseline_all_jsonl_gz_bytes: bytes | None = None,
    drill: bool = False,
) -> dict[str, Any]:
    """
    Deterministically replay downgrade-state-overlay.json['downgrades'] (ignoring cursor_state)
    on top of the trusted L3 baseline ratings/index.json and independently recompute & verify
    EXACT byte-level equality across ratings/index.json, homepage index.html, derived exports
    (catalog-lite.json, modified.csv, all.jsonl.gz), and every downgraded repo's STALE badge,
    detail page, record.json, and fdo-header.json against BOTH site_root_dir and manifest.
    """
    if not isinstance(overlay_obj, dict):
        raise ValueError("downgrade-state-overlay.json must be a JSON object")
    if overlay_obj.get("schema_version") != "redcrag-downgrade-overlay/1.0":
        raise ValueError(f"Unsupported downgrade-state-overlay schema_version: {overlay_obj.get('schema_version')!r}")
    if overlay_obj.get("baseline_release_attestation_sha256") != expected_attestation_sha256:
        raise ValueError("downgrade-state-overlay baseline_release_attestation_sha256 mismatch")

    baseline_idx = loads_strict_json(baseline_index_bytes.decode("utf-8"), label="baseline ratings/index.json")
    current_idx = loads_strict_json(current_index_bytes.decode("utf-8"), label="current ratings/index.json")
    downgrades = overlay_obj.get("downgrades")
    if not isinstance(downgrades, list):
        raise ValueError("downgrade-state-overlay.downgrades must be a list")

    replayed_idx = json.loads(json.dumps(baseline_idx))
    by_slug = {str(r["slug"]): r for r in (replayed_idx.get("records") or []) if isinstance(r, dict)}
    seen_earliest: dict[str, dt.datetime] = {}

    for d_idx, entry in enumerate(downgrades):
        if not isinstance(entry, dict):
            raise ValueError(f"downgrades[{d_idx}] must be an object")
        slug = str(entry.get("slug") or "")
        rec = by_slug.get(slug)
        if rec is None:
            raise ValueError(f"downgrades[{d_idx}] unknown slug: {slug!r}")
        if rec.get("rating_mode") != "rated":
            raise ValueError(f"downgrades[{d_idx}] cannot downgrade non-rated record {slug!r}")
        if entry.get("id") != rec.get("id"):
            raise ValueError(f"downgrades[{d_idx}] id mismatch for {slug!r}")
        if entry.get("target_state") != "stale":
            raise ValueError(f"downgrades[{d_idx}] target_state must be 'stale', got {entry.get('target_state')!r}")
        transition = str(entry.get("transition_kind") or "live_to_stale")
        if transition not in {"live_to_stale", "backfill_earlier_drift"}:
            raise ValueError(f"downgrades[{d_idx}] invalid transition_kind: {transition!r}")

        ov = rec.get("lifecycle_overlay") or {}
        cur_state = ov.get("operational_state")
        if transition == "live_to_stale" and cur_state != "live_monitored":
            raise ValueError(f"downgrades[{d_idx}] live_to_stale requires prior live_monitored, got {cur_state!r}")
        if transition == "backfill_earlier_drift" and cur_state != "stale":
            raise ValueError(f"downgrades[{d_idx}] backfill_earlier_drift requires prior stale, got {cur_state!r}")

        snap_rel = str(entry.get("drift_evidence_snapshot_path") or "")
        snap_sha = str(entry.get("drift_evidence_snapshot_sha256") or "")
        if not snap_rel or not re.fullmatch(r"[0-9a-f]{64}", snap_sha):
            raise ValueError(f"downgrades[{d_idx}] missing drift_evidence_snapshot path/sha256")
        snap_path = (repo_root / snap_rel).resolve()
        if repo_root.resolve() not in snap_path.parents:
            raise ValueError(f"downgrades[{d_idx}] snapshot path escapes repo_root: {snap_rel!r}")
        snap_bytes = read_bytes_nofollow(snap_path)
        if sha256_hex(snap_bytes) != snap_sha:
            raise ValueError(f"downgrades[{d_idx}] snapshot SHA-256 mismatch: {snap_rel}")
        snap = loads_strict_json(snap_bytes.decode("utf-8"), label=snap_rel)
        det_dt, earliest_dt = validate_stale_drift_snapshot_obj(
            snap,
            expected_repo=str(rec.get("repo") or ""),
            expected_commit_sha=str(rec.get("commit_sha") or rec.get("tested_commit_sha") or ""),
            label=f"downgrades[{d_idx}]",
        )

        drift_utc = str(entry.get("drift_detected_at_utc") or "")
        sla_utc = str(entry.get("sla_clock_start_utc") or "")
        upd_utc = str(entry.get("updated_at_utc") or "")
        drift_dt = parse_iso8601_utc(drift_utc)
        sla_dt = parse_iso8601_utc(sla_utc)
        upd_dt = parse_iso8601_utc(upd_utc)
        if not (sla_dt == drift_dt == earliest_dt <= det_dt <= upd_dt):
            raise ValueError(f"downgrades[{d_idx}] monotonic drift timestamp invariant violated")
        if slug in seen_earliest:
            if transition != "backfill_earlier_drift" or not (earliest_dt < seen_earliest[slug]):
                raise ValueError(f"downgrades[{d_idx}] backfill_earlier_drift must strictly move earliest timestamp earlier")
        seen_earliest[slug] = earliest_dt

        rec["freshness_state"] = "stale"
        rec["sla_clock_start_utc"] = sla_utc
        ov["operational_state"] = "stale"
        ov["drift_detected_at_utc"] = drift_utc
        ov["updated_at_utc"] = upd_utc
        ov["drift_evidence_snapshot_path"] = snap_rel
        ov["drift_evidence_snapshot_sha256"] = snap_sha
        rec["lifecycle_overlay"] = ov

    replayed_bytes = canonical_json_bytes_pretty(replayed_idx)
    if sha256_hex(replayed_bytes) != sha256_hex(current_index_bytes) or replayed_idx != current_idx:
        raise ValueError("Deterministic baseline replay mismatch vs current ratings/index.json (unauthorized mutation outside downgrades[])")

    # Independently recompute & verify COMPLETE public projection anchored to signed baseline inputs
    verified_projection_files = 0
    if site_root_dir is not None and manifest is not None:
        downgraded_slugs = set(seen_earliest.keys())
        expected_proj = compute_expected_stale_projection(
            index_data=replayed_idx,
            downgraded_slugs=downgraded_slugs,
            site_root_dir=site_root_dir,
            inventory_data=inventory_data,
            baseline_manifest=baseline_manifest,
            baseline_homepage_bytes=baseline_homepage_bytes,
            baseline_all_jsonl_gz_bytes=baseline_all_jsonl_gz_bytes,
            drill=drill,
        )
        for rel_p, exp_bytes in sorted(expected_proj.items()):
            disk_bytes, mf_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, rel_p)
            exp_sha = sha256_hex(exp_bytes)
            if mf_sha != exp_sha or sha256_hex(disk_bytes) != exp_sha:
                raise ValueError(
                    f"Deterministic baseline replay mismatch for {rel_p}: expected={exp_sha[:12]} manifest={mf_sha[:12]} disk={sha256_hex(disk_bytes)[:12]}"
                )
            if rel_p.startswith("ratings/badges/") and rel_p.endswith(".svg") and not is_zero_star_revocation_svg(disk_bytes):
                raise ValueError(f"Replayed downgraded badge {rel_p} is not zero-star STALE")
            verified_projection_files += 1
        # Verify EVERY non-rebuilt file in current manifest matches signed baseline_manifest verbatim!
        if baseline_manifest is not None:
            cur_gh = (manifest.get("targets") or {}).get("gh_pages_site", {}).get("files", {})
            base_gh = (baseline_manifest.get("targets") or {}).get("gh_pages_site", {}).get("files", {})
            if set(cur_gh.keys()) != set(base_gh.keys()):
                raise ValueError("Current site-deploy-manifest file set diverges from signed baseline_manifest")
            for rel_k, base_ent in base_gh.items():
                if rel_k in expected_proj:
                    continue
                if cur_gh[rel_k] != base_ent:
                    raise ValueError(f"Unauthorized mutation of non-downgraded manifest entry {rel_k} outside replayed projection")
                # Also verify unchanged disk bytes for non-downgraded current records & badges
                if rel_k.startswith("projects/") or rel_k.startswith("ratings/"):
                    d_bytes, d_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, rel_k)
                    if sha256_hex(d_bytes) != base_ent.get("sha256") or d_sha != base_ent.get("sha256"):
                        raise ValueError(f"Unauthorized disk drift on non-downgraded artifact {rel_k}")

    return {
        "replayed_downgrades": len(downgrades),
        "downgraded_slugs": sorted(seen_earliest.keys()),
        "replayed_index_sha256": sha256_hex(replayed_bytes),
        "verified_projection_files": verified_projection_files,
    }


def _verify_audited_p1_inputs(
    *,
    index_path: Path,
    inventory_path: Path | None,
    manifest_path: Path | None,
    site_root_dir: Path | None,
    attestation_path: Path | None,
    expected_attestation_sha256: str | None,
    overlay_path: Path | None = None,
    baseline_index_path: Path | None = None,
    baseline_manifest_path: Path | None = None,
    baseline_homepage_path: Path | None = None,
    baseline_all_jsonl_gz_path: Path | None = None,
    repo_root: Path | None = None,
    drill: bool = False,
) -> tuple[dict[str, Any], bytes, dict[str, Any], dict[str, Any], bytes, dict[str, Any], dict[str, tuple[bytes, str]]]:
    """
    Fail-closed verification of ALL 5 audited inputs BEFORE any HTTP request is issued.
    When downgrade-state-overlay.json contains downgrades[], verifies current index.json & manifest
    via deterministic replay from the trusted L3 baseline index (ignoring cursor_state).
    Returns (index_data, index_bytes, inventory, manifest, manifest_bytes, attestation, expected_artifacts_by_dest).
    """
    if not expected_attestation_sha256 or not re.fullmatch(r"[0-9a-f]{64}", expected_attestation_sha256):
        raise ValueError("--expected-attestation-sha256 must be a valid 64-hex digest")
    for name, p in (
        ("--attestation", attestation_path),
        ("--manifest", manifest_path),
        ("--inventory", inventory_path),
        ("--index", index_path),
    ):
        if p is None or not p.exists():
            raise ValueError(f"Missing required audited input {name}: {p}")
    if site_root_dir is None or not site_root_dir.exists() or site_root_dir.is_symlink() or not site_root_dir.is_dir():
        raise ValueError(f"Missing or invalid --site-root-dir: {site_root_dir}")

    att_bytes = read_bytes_nofollow(attestation_path)  # type: ignore[arg-type]
    if sha256_hex(att_bytes) != expected_attestation_sha256:
        raise ValueError("--attestation SHA-256 mismatch vs --expected-attestation-sha256")
    attestation = loads_strict_json(att_bytes.decode("utf-8"), label="release-attestation.json")
    if attestation.get("release_phase") != "p1_live_monitored":
        raise ValueError(f"Attestation release_phase must be 'p1_live_monitored', got {attestation.get('release_phase')!r}")
    _resolve_revocation_sla_hours(attestation, drill=drill)
    _resolve_stale_sla_hours(attestation, drill=drill)

    manifest_bytes = read_bytes_nofollow(manifest_path)  # type: ignore[arg-type]
    manifest = loads_strict_json(manifest_bytes.decode("utf-8"), label="site-deploy-manifest.json")
    index_bytes = read_bytes_nofollow(index_path)

    inv_bytes = read_bytes_nofollow(inventory_path)  # type: ignore[arg-type]
    if sha256_hex(inv_bytes) != attestation.get("published_camo_inventory_sha256"):
        raise ValueError("--inventory SHA-256 mismatch vs attestation.published_camo_inventory_sha256")
    inventory = loads_strict_json(inv_bytes.decode("utf-8"), label="published-camo-inventory.json")
    inv_ver = str(inventory.get("schema_version") or "")
    if inv_ver not in {"1.0", "redcrag-camo-inventory/2.0"}:
        raise ValueError(f"Unsupported published-camo-inventory schema_version: {inv_ver!r}")
    if inv_ver == "1.0" and inventory.get("historical_entries"):
        raise ValueError("published-camo-inventory 1.0 forbids non-empty historical_entries")

    overlay_obj: dict[str, Any] | None = None
    if overlay_path is not None and overlay_path.exists():
        overlay_obj = loads_strict_json(read_bytes_nofollow(overlay_path).decode("utf-8"), label="downgrade-state-overlay.json")
        if not isinstance(overlay_obj, dict):
            raise ValueError("downgrade-state-overlay.json must be a JSON object")
        if overlay_obj.get("schema_version") != "redcrag-downgrade-overlay/1.0":
            raise ValueError(f"Unsupported downgrade-state-overlay schema_version: {overlay_obj.get('schema_version')!r}")
        if overlay_obj.get("baseline_release_attestation_sha256") != expected_attestation_sha256:
            raise ValueError("downgrade-state-overlay baseline_release_attestation_sha256 mismatch")
        if not isinstance(overlay_obj.get("downgrades"), list):
            raise ValueError("downgrade-state-overlay.downgrades must be a list")

    if overlay_obj is not None and overlay_obj.get("downgrades"):
        if baseline_index_path is None or not baseline_index_path.exists():
            raise ValueError("--baseline-index required when downgrade-state-overlay.json has downgrades[]")
        base_bytes = read_bytes_nofollow(baseline_index_path)
        if sha256_hex(base_bytes) != attestation.get("ratings_index_sha256"):
            raise ValueError("--baseline-index SHA-256 mismatch vs attestation.ratings_index_sha256")
        if baseline_manifest_path is None or not baseline_manifest_path.exists():
            raise ValueError("--baseline-manifest required when downgrade-state-overlay.json has downgrades[]")
        base_mf_bytes = read_bytes_nofollow(baseline_manifest_path)
        if sha256_hex(base_mf_bytes) != attestation.get("site_deploy_manifest_sha256"):
            raise ValueError("--baseline-manifest SHA-256 mismatch vs attestation.site_deploy_manifest_sha256")
        base_mf = loads_strict_json(base_mf_bytes.decode("utf-8"), label="baseline site-deploy-manifest.json")
        if baseline_homepage_path is None or not baseline_homepage_path.exists():
            raise ValueError("--baseline-homepage required when downgrade-state-overlay.json has downgrades[]")
        if baseline_all_jsonl_gz_path is None or not baseline_all_jsonl_gz_path.exists():
            raise ValueError("--baseline-all-jsonl-gz required when downgrade-state-overlay.json has downgrades[]")
        base_home_b = read_bytes_nofollow(baseline_homepage_path)
        base_gz_b = read_bytes_nofollow(baseline_all_jsonl_gz_path)
        rr = repo_root or index_path.resolve().parents[3]
        verify_deterministic_baseline_replay(
            baseline_index_bytes=base_bytes,
            current_index_bytes=index_bytes,
            overlay_obj=overlay_obj,
            expected_attestation_sha256=expected_attestation_sha256,
            repo_root=rr,
            site_root_dir=site_root_dir,
            manifest=manifest,
            inventory_data=inventory,
            baseline_manifest=base_mf,
            baseline_homepage_bytes=base_home_b,
            baseline_all_jsonl_gz_bytes=base_gz_b,
            drill=drill,
        )
    else:
        if sha256_hex(manifest_bytes) != attestation.get("site_deploy_manifest_sha256"):
            raise ValueError("--manifest SHA-256 mismatch vs attestation.site_deploy_manifest_sha256")
        if sha256_hex(index_bytes) != attestation.get("ratings_index_sha256"):
            raise ValueError("--index SHA-256 mismatch vs attestation.ratings_index_sha256")

    index_data = loads_strict_json(index_bytes.decode("utf-8"), label="ratings/index.json")
    if index_data.get("release_phase") != "p1_live_monitored":
        raise ValueError(f"Index release_phase must be 'p1_live_monitored', got {index_data.get('release_phase')!r}")

    records = index_data.get("records")
    hist_list = index_data.get("historical_records", [])
    if not isinstance(records, list) or not isinstance(hist_list, list):
        raise ValueError("ratings/index.json must contain records and historical_records lists")
    if not records and not hist_list:
        raise ValueError("P1 target set (records + historical_records) cannot be empty")

    # Resolve every current and historical SVG + HTML artifact from audited manifest & site_root_dir before network
    expected_artifacts: dict[str, tuple[bytes, str]] = {}
    entries = inventory.get("entries", {})
    hist_entries = inventory.get("historical_entries", {})
    for rec in records:
        slug = str(rec.get("slug") or "")
        if not SAFE_FDO_COMPONENT_RE.fullmatch(slug):
            raise ValueError(f"Invalid record slug: {slug!r}")
        rmode = rec.get("rating_mode")
        if rmode in P0_ALLOWED_MODES:
            ent = entries.get(slug) or {}
        else:
            if slug not in entries:
                raise ValueError(f"Current slug {slug!r} missing from inventory.entries")
            ent = entries[slug]
        b_rel = str(ent.get("badge_dest_rel_path") or f"ratings/badges/{slug}.svg")
        p_rel = str(ent.get("page_dest_rel_path") or f"projects/{slug}/index.html")
        expected_artifacts[b_rel] = resolve_expected_artifact_from_manifest(manifest, site_root_dir, b_rel)
        expected_artifacts[p_rel] = resolve_expected_artifact_from_manifest(manifest, site_root_dir, p_rel)

    for item in hist_list:
        hrec = item["record"]
        hmeta = item.get("archive_meta") or {}
        hslug = str(hrec.get("slug") or "")
        hid = str(hrec.get("id") or "")
        astatus = str(hmeta.get("archive_status") or "")
        if not SAFE_FDO_COMPONENT_RE.fullmatch(hslug) or not SAFE_FDO_COMPONENT_RE.fullmatch(hid):
            raise ValueError(f"Invalid historical record slug/id: {hslug!r}/{hid!r}")
        if astatus == "promoted_p0_snapshot":
            hent = hist_entries.get(hid) or {}
        else:
            if hid not in hist_entries:
                raise ValueError(f"Historical id {hid!r} missing from inventory.historical_entries")
            hent = hist_entries[hid]
        hb_rel = str(hent.get("badge_dest_rel_path") or f"projects/{hslug}/history/{hid}/badge.svg")
        hp_rel = str(hent.get("page_dest_rel_path") or f"projects/{hslug}/history/{hid}/index.html")
        expected_artifacts[hb_rel] = resolve_expected_artifact_from_manifest(manifest, site_root_dir, hb_rel)
        expected_artifacts[hp_rel] = resolve_expected_artifact_from_manifest(manifest, site_root_dir, hp_rel)

    return index_data, index_bytes, inventory, manifest, manifest_bytes, attestation, expected_artifacts


def _verify_revocation_trigger_in_log(
    drift_events_path: Path | None,
    *,
    trigger_sha256: str,
    repo: str,
    commit_sha: str,
    expected_detected_at: dt.datetime,
) -> None:
    if not trigger_sha256 or not re.fullmatch(r"[0-9a-f]{64}", trigger_sha256):
        raise ValueError(f"Invalid revocation_trigger_event_sha256: {trigger_sha256!r}")
    if drift_events_path is None or not drift_events_path.exists():
        raise ValueError(f"Missing drift-events.jsonl for revocation trigger check: {drift_events_path}")
    raw = read_bytes_nofollow(drift_events_path).decode("utf-8", errors="strict")
    for ln in raw.splitlines():
        s = ln.strip()
        if not s:
            continue
        if sha256_hex(s.encode("utf-8")) == trigger_sha256:
            ev = loads_strict_json(s, label="drift-events.jsonl line")
            ev_repo = ev.get("repo")
            ev_sha = ev.get("pinned_commit_sha", ev.get("commit_sha"))
            ev_ts = ev.get("drift_detected_at_utc") or ev.get("detected_at_utc") or ev.get("revoked_at_utc")
            if ev_repo != repo or ev_sha != commit_sha:
                raise ValueError(f"Revocation trigger event repo/commit mismatch: {ev_repo}@{ev_sha} != {repo}@{commit_sha}")
            if not ev_ts or not isinstance(ev_ts, str):
                raise ValueError("Revocation trigger event missing required detected/revoked timestamp")
            if parse_utc(ev_ts) != expected_detected_at:
                raise ValueError(f"Revocation trigger event timestamp mismatch: {ev_ts} != {expected_detected_at}")
            return
    raise ValueError(f"revocation_trigger_event_sha256 {trigger_sha256} not found in {drift_events_path}")


def _verify_prior_revocation_readback_log(
    prior_log_path: Path | None,
    expected_log_sha256: str | None,
    *,
    batch_id: str,
    rid: str,
    commit_sha: str,
    expected_ts_utc: str,
    expected_svg_sha: str,
    valid_urls: set[str],
) -> None:
    if not batch_id or not isinstance(batch_id, str):
        raise ValueError("Non-empty batch_id required when verifying prior revocation readback log")
    if not expected_log_sha256 or not re.fullmatch(r"[0-9a-f]{64}", expected_log_sha256):
        raise ValueError("--expected-prior-readback-log-sha256 required when reusing first_revocation_readback_ok_utc")
    if prior_log_path is None or not prior_log_path.exists():
        raise ValueError(f"Missing prior readback log: {prior_log_path}")
    raw_b = read_bytes_nofollow(prior_log_path)
    if sha256_hex(raw_b) != expected_log_sha256:
        raise ValueError("Prior readback log SHA-256 mismatch vs --expected-prior-readback-log-sha256")
    exp_dt = parse_utc(expected_ts_utc)
    for ln in raw_b.decode("utf-8", errors="strict").splitlines():
        s = ln.strip()
        if not s:
            continue
        row = loads_strict_json(s, label="prior readback log row")
        if (
            row.get("id") == rid
            and row.get("commit_sha") == commit_sha
            and isinstance(row.get("batch_id"), str)
            and bool(row.get("batch_id"))
            and row.get("batch_id") == batch_id
            and row.get("sla_status") in {"WITHIN_SLA", "PROMOTION_READBACK_OK"}
            and row.get("old_starred_svg_invalidated") is True
            and row.get("sla_clock_end_utc")
            and parse_utc(str(row["sla_clock_end_utc"])) == exp_dt
        ):
            c_rows = row.get("camo_results") or []
            if any(
                isinstance(cr, dict)
                and cr.get("camo_url") in valid_urls
                and cr.get("get_http_status") == 200
                and isinstance(cr.get("get_svg_sha256"), str)
                and cr.get("get_svg_sha256") == expected_svg_sha
                for cr in c_rows
            ):
                return
    raise ValueError(f"No verified prior revocation readback entry found for id={rid}, commit={commit_sha}, ts={expected_ts_utc}")


def verify_and_purge_batch(
    *,
    index_path: Path,
    inventory_path: Path | None,
    attestation_path: Path | None,
    receipt_log_path: Path,
    manifest_path: Path | None = None,
    site_root_dir: Path | None = None,
    expected_attestation_sha256: str | None = None,
    expected_svg_dir: Path | None = None,
    prior_inventory_path: Path | None = None,
    expected_prior_inventory_sha256: str | None = None,
    prior_readback_log_path: Path | None = None,
    expected_prior_readback_log_sha256: str | None = None,
    drift_events_path: Path | None = None,
    overlay_path: Path | None = None,
    baseline_index_path: Path | None = None,
    baseline_manifest_path: Path | None = None,
    baseline_homepage_path: Path | None = None,
    baseline_all_jsonl_gz_path: Path | None = None,
    repo_root: Path | None = None,
    promotion_manifest_path: Path | None = None,
    purge_camo: bool = True,
    verify_readback: bool = True,
    drill: bool = False,
    now_override: dt.datetime | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Execute fail-closed audited readback + Camo PURGE & GET union verification with atomic receipt commit."""
    if not drill and not (purge_camo and verify_readback):
        raise ValueError("Both --purge-camo and --verify-readback are unconditionally required outside --drill")

    manifest_bytes_before: bytes | None = None
    manifest: dict[str, Any] = {}
    if not drill:
        (
            index_data,
            index_bytes_before,
            inventory,
            manifest,
            manifest_bytes_before,
            attestation,
            expected_artifacts,
        ) = _verify_audited_p1_inputs(
            index_path=index_path,
            inventory_path=inventory_path,
            manifest_path=manifest_path,
            site_root_dir=site_root_dir,
            attestation_path=attestation_path,
            expected_attestation_sha256=expected_attestation_sha256,
            overlay_path=overlay_path,
            baseline_index_path=baseline_index_path,
            baseline_manifest_path=baseline_manifest_path,
            baseline_homepage_path=baseline_homepage_path,
            baseline_all_jsonl_gz_path=baseline_all_jsonl_gz_path,
            repo_root=repo_root,
            drill=False,
        )
    else:
        index_bytes_before = index_path.read_bytes()
        index_data = loads_strict_json(index_bytes_before.decode("utf-8"), label="drill index.json")
        if inventory_path is None or not inventory_path.exists():
            raise ValueError("inventory_path required in --drill")
        inventory = loads_strict_json(inventory_path.read_text(encoding="utf-8"), label="drill inventory.json")
        attestation = loads_strict_json(attestation_path.read_text(encoding="utf-8")) if attestation_path and attestation_path.exists() else {}
        expected_artifacts = {}
        if manifest_path and site_root_dir:
            manifest_bytes_before = manifest_path.read_bytes()
            manifest = loads_strict_json(manifest_bytes_before.decode("utf-8"))

    site_origin = str(inventory.get("site_origin", "")).rstrip("/")
    if not drill and not is_public_https_url(site_origin):
        raise ValueError(f"site_origin must be public https:// outside --drill: {site_origin!r}")
    revocation_sla_budget = _resolve_revocation_sla_hours(attestation, drill=drill)
    stale_sla_budget = _resolve_stale_sla_hours(attestation, drill=drill)

    promo_manifest_obj: dict[str, Any] | None = None
    if promotion_manifest_path is not None and promotion_manifest_path.exists():
        pm_bytes = read_bytes_nofollow(promotion_manifest_path)
        if attestation.get("promotion_manifest_sha256") and sha256_hex(pm_bytes) != attestation.get("promotion_manifest_sha256"):
            raise ValueError("--promotion-manifest SHA-256 mismatch vs attestation.promotion_manifest_sha256")
        promo_manifest_obj = loads_strict_json(pm_bytes.decode("utf-8"), label="phase33-promotion-manifest.json")

    records = index_data.get("records") if isinstance(index_data, dict) else None
    hist_list = index_data.get("historical_records", []) if isinstance(index_data, dict) else []
    if not isinstance(records, list) or not isinstance(hist_list, list):
        raise ValueError("ratings index must contain records and historical_records lists")

    inv_entries = inventory.get("entries", {})
    hist_entries = inventory.get("historical_entries", {})
    batch_id = str((index_data.get("transparency_ledger") or {}).get("batch_id") or "")
    de_path = drift_events_path or (index_path.parent / "drift-events.jsonl")

    # Prior-inventory union check (before any network call)
    has_prior_reuse = any(
        isinstance(he, dict) and bool(he.get("first_revocation_readback_ok_utc"))
        for he in hist_entries.values()
    )
    if not drill and (hist_list or has_prior_reuse):
        if prior_inventory_path is None or not expected_prior_inventory_sha256:
            raise ValueError("--prior-inventory and --expected-prior-inventory-sha256 are required when verifying historical records or prior revocation reuse")
    if (prior_inventory_path is not None) != (expected_prior_inventory_sha256 is not None):
        raise ValueError("--prior-inventory and --expected-prior-inventory-sha256 must be provided together")
    prior_required_camo_urls: set[str] = set()
    if prior_inventory_path is not None:
        if not expected_prior_inventory_sha256 or not re.fullmatch(r"[0-9a-f]{64}", expected_prior_inventory_sha256):
            raise ValueError("--expected-prior-inventory-sha256 required with --prior-inventory")
        p_bytes = read_bytes_nofollow(prior_inventory_path)
        if sha256_hex(p_bytes) != expected_prior_inventory_sha256:
            raise ValueError("--prior-inventory SHA-256 mismatch vs --expected-prior-inventory-sha256")
        p_inv = loads_strict_json(p_bytes.decode("utf-8"), label="prior-inventory")
        for _, pe in (p_inv.get("entries") or {}).items():
            for u in pe.get("active_camo_urls") or []:
                prior_required_camo_urls.add(str(u))
        for _, phei in (p_inv.get("historical_entries") or {}).items():
            for u in phei.get("active_camo_urls") or []:
                prior_required_camo_urls.add(str(u))

    # Build unified target specs & check unique URL->expected_svg_sha+owner mapping BEFORE any HTTP request
    target_specs: list[dict[str, Any]] = []
    url_digest_owner: dict[str, tuple[str, str]] = {}
    covered_camo_urls: set[str] = set()

    def _register_url_digest(u: str, exp_svg_sha: str, label: str) -> None:
        prev = url_digest_owner.get(u)
        if prev is not None and (prev[0] != exp_svg_sha or prev[1] != label):
            raise ValueError(f"Shared/conflicting owner or digest for URL {u!r}: {prev[1]} ({prev[0]}) vs {label} ({exp_svg_sha})")
        url_digest_owner[u] = (exp_svg_sha, label)

    for rec in records:
        slug = str(rec.get("slug") or "")
        rid = str(rec.get("id") or "")
        rmode = rec.get("rating_mode")
        overlay = rec.get("lifecycle_overlay", {})
        op_state = overlay.get("operational_state", rec.get("freshness_state"))
        is_unpromoted_archive = (rmode in P0_ALLOWED_MODES)

        if is_unpromoted_archive:
            if op_state != "archive_snapshot" or rec.get("official_stars") is not None:
                raise ValueError(f"[{rid}] Unpromoted P1 mixed-index record must be archive_snapshot with official_stars=null")
            entry = inv_entries.get(slug) or {}
            b_rel = str(entry.get("badge_dest_rel_path") or f"ratings/badges/{slug}.svg")
            p_rel = str(entry.get("page_dest_rel_path") or f"projects/{slug}/index.html")
            expected_badge_url = f"{site_origin}/{b_rel}"
            expected_page_url = f"{site_origin}/projects/{slug}/"
            pub_badge_url = expected_badge_url
            pub_page_url = expected_page_url
            active_camo = list(entry.get("active_camo_urls") or [])
            camo_urls = list(overlay.get("camo_purge_urls") or [])
            if not drill:
                for u in [pub_badge_url, pub_page_url, *camo_urls, *active_camo]:
                    if not is_public_https_url(u):
                        raise ValueError(f"Non-HTTPS or loopback URL forbidden without --drill: {u!r}")
            if not drill:
                exp_svg_bytes, exp_svg_sha = expected_artifacts[b_rel]
                exp_page_bytes, exp_page_sha = expected_artifacts[p_rel]
            elif manifest and site_root_dir:
                exp_svg_bytes, exp_svg_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, b_rel)
                exp_page_bytes, exp_page_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, p_rel)
            else:
                if expected_svg_dir is None:
                    raise ValueError("Missing manifest/site_root_dir or expected_svg_dir in drill")
                exp_svg_bytes = (expected_svg_dir / f"{slug}.svg").read_bytes()
                exp_svg_sha = sha256_hex(exp_svg_bytes)
                exp_page_bytes, exp_page_sha = b"", ""
            if not is_zero_star_archive_svg(exp_svg_bytes):
                raise ValueError(f"[{rid}] Unpromoted mixed-index SVG MUST be zero-star archive badge")
            purge_targets = sorted(set(camo_urls) | set(active_camo))
            covered_camo_urls.update(purge_targets)
            _register_url_digest(pub_badge_url, exp_svg_sha, f"current:{rid}")
            for cu in purge_targets:
                _register_url_digest(cu, exp_svg_sha, f"current:{rid}")
            target_specs.append({
                "kind": "current",
                "slug": slug,
                "id": rid,
                "repo": rec["repo"],
                "commit_sha": rec.get("commit_sha") or rec.get("tested_commit_sha") or "",
                "op_state": "archive_snapshot",
                "record": rec,
                "overlay": overlay,
                "pub_badge_url": pub_badge_url,
                "pub_page_url": pub_page_url,
                "exp_svg_bytes": exp_svg_bytes,
                "exp_svg_sha": exp_svg_sha,
                "exp_page_sha": exp_page_sha,
                "purge_targets": purge_targets,
                "require_zero_star_page": True,
                "reason": "",
                "revocation_notice_ref": "",
                "prior_rev_ok_utc": None,
            })
            continue

        if not drill and op_state not in {"live_monitored", "stale", "revoked"}:
            raise ValueError(f"P1 record {rid!r} has non-P1 operational_state {op_state!r}")
        if drill and op_state not in {"live_monitored", "stale", "revoked"}:
            continue
        if op_state == "stale" and not drill and stale_sla_budget is None:
            raise ValueError(f"[{rid}] Stale SLA evaluation requires governance_authorization.authorized_static_stale_sla_hours (1..6)")
        entry = inv_entries.get(slug)
        if not entry:
            raise ValueError(f"Missing inventory entry for slug {slug!r}")
        b_rel = str(entry.get("badge_dest_rel_path") or f"ratings/badges/{slug}.svg")
        p_rel = str(entry.get("page_dest_rel_path") or f"projects/{slug}/index.html")
        expected_badge_url = f"{site_origin}/{b_rel}"
        expected_page_url = f"{site_origin}/projects/{slug}/"
        pub_badge_url = str(overlay.get("public_site_badge_url", ""))
        pub_page_url = str(overlay.get("public_site_page_url", ""))
        camo_urls = list(overlay.get("camo_purge_urls", []))
        active_camo = list(entry.get("active_camo_urls", []))

        if not drill:
            for u in [pub_badge_url, pub_page_url, *camo_urls, *active_camo]:
                if not is_public_https_url(u):
                    raise ValueError(f"Non-HTTPS or loopback URL forbidden without --drill: {u!r}")
        if pub_badge_url != expected_badge_url or pub_page_url != expected_page_url:
            raise ValueError(f"[{rid}] URL mismatch: badge={pub_badge_url!r}/{expected_badge_url!r}, page={pub_page_url!r}/{expected_page_url!r}")
        if not active_camo or not set(camo_urls).issuperset(set(active_camo)):
            raise ValueError(f"[{rid}] camo_purge_urls does not cover all active_camo_urls")

        if not drill:
            exp_svg_bytes, exp_svg_sha = expected_artifacts[b_rel]
            exp_page_bytes, exp_page_sha = expected_artifacts[p_rel]
        else:
            if manifest and site_root_dir:
                exp_svg_bytes, exp_svg_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, b_rel)
                exp_page_bytes, exp_page_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, p_rel)
            else:
                if expected_svg_dir is None:
                    raise ValueError("Missing manifest/site_root_dir or expected_svg_dir in drill")
                exp_svg_bytes = (expected_svg_dir / f"{slug}.svg").read_bytes()
                exp_svg_sha = sha256_hex(exp_svg_bytes)
                exp_page_bytes, exp_page_sha = b"", ""

        if op_state in {"stale", "revoked"} and not is_zero_star_revocation_svg(exp_svg_bytes):
            raise ValueError(f"[{rid}] Audited expected SVG for {op_state} contains star glyphs or invalid header")
        if op_state == "revoked" and not drill:
            trig_sha = str(overlay.get("revocation_trigger_event_sha256") or "")
            rev_dt = parse_utc(str(overlay.get("drift_detected_at_utc") or rec.get("sla_clock_start_utc") or ""))
            _verify_revocation_trigger_in_log(
                de_path,
                trigger_sha256=trig_sha,
                repo=str(rec["repo"]),
                commit_sha=str(rec.get("commit_sha") or rec.get("tested_commit_sha")),
                expected_detected_at=rev_dt,
            )

        purge_targets = sorted(set(camo_urls) | set(active_camo))
        covered_camo_urls.update(purge_targets)
        _register_url_digest(pub_badge_url, exp_svg_sha, f"current:{rid}")
        for cu in purge_targets:
            _register_url_digest(cu, exp_svg_sha, f"current:{rid}")

        target_specs.append({
            "kind": "current",
            "slug": slug,
            "id": rid,
            "repo": rec["repo"],
            "commit_sha": rec.get("commit_sha") or rec.get("tested_commit_sha") or "",
            "op_state": op_state,
            "record": rec,
            "overlay": overlay,
            "pub_badge_url": pub_badge_url,
            "pub_page_url": pub_page_url,
            "exp_svg_bytes": exp_svg_bytes,
            "exp_svg_sha": exp_svg_sha,
            "exp_page_sha": exp_page_sha,
            "purge_targets": purge_targets,
            "require_zero_star_page": op_state in {"stale", "revoked"},
            "reason": str(overlay.get("reason") or ""),
            "revocation_notice_ref": str(overlay.get("revocation_notice_ref") or ""),
            "prior_rev_ok_utc": None,
        })

    for item in hist_list:
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = str(hrec.get("slug") or "")
        hid = str(hrec.get("id") or "")
        astatus = str(hmeta.get("archive_status") or "")
        if astatus == "promoted_p0_snapshot":
            hent = hist_entries.get(hid) or {}
        else:
            hent = hist_entries.get(hid)
            if not hent:
                raise ValueError(f"Missing inventory historical_entries entry for {hid!r}")
        hb_rel = str(hent.get("badge_dest_rel_path") or f"projects/{hslug}/history/{hid}/badge.svg")
        hp_rel = str(hent.get("page_dest_rel_path") or f"projects/{hslug}/history/{hid}/index.html")
        h_badge_url = f"{site_origin}/{hb_rel}"
        h_page_url = f"{site_origin}/{hp_rel[:-len('index.html')]}" if hp_rel.endswith("index.html") else f"{site_origin}/{hp_rel}"
        h_camo = list(hent.get("active_camo_urls") or [])
        if astatus != "promoted_p0_snapshot" and not h_camo:
            raise ValueError(f"[{hid}] Historical active_camo_urls must be non-empty for {astatus!r}")
        if not drill:
            for u in [h_badge_url, h_page_url, *h_camo]:
                if not is_public_https_url(u):
                    raise ValueError(f"Non-HTTPS or loopback historical URL forbidden: {u!r}")
            exp_hsvg_bytes, exp_hsvg_sha = expected_artifacts[hb_rel]
            _, exp_hpage_sha = expected_artifacts[hp_rel]
        else:
            exp_hsvg_bytes, exp_hsvg_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, hb_rel)  # type: ignore[arg-type]
            _, exp_hpage_sha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, hp_rel)  # type: ignore[arg-type]

        if not is_zero_star_revocation_svg(exp_hsvg_bytes):
            raise ValueError(f"[{hid}] Historical SVG MUST be zero-star inactive/revoked badge")

        if astatus == "promoted_p0_snapshot" and manifest and site_root_dir:
            # Verify verbatim frozen P0 snapshot files when present in manifest/promotion_manifest
            gh_files = (manifest.get("targets") or {}).get("gh_pages_site", {}).get("files", {})
            for fname, pm_key in (
                ("frozen-p0-record.json", "old_record_json_sha256"),
                ("frozen-p0-fdo-header.json", "old_fdo_header_json_sha256"),
            ):
                f_rel = f"projects/{hslug}/history/{hid}/{fname}"
                if f_rel in gh_files or promo_manifest_obj is not None:
                    _, got_fsha = resolve_expected_artifact_from_manifest(manifest, site_root_dir, f_rel)
                    if promo_manifest_obj is not None:
                        p_ent = (promo_manifest_obj.get("promotions") or {}).get(hslug) or {}
                        if p_ent.get(pm_key) != got_fsha:
                            raise ValueError(f"[{hid}] {f_rel} SHA-256 mismatch vs promotion_manifest.{pm_key}")

        if astatus == "revoked_archive":
            trig_sha = str(hmeta.get("revocation_trigger_event_sha256") or "")
            rev_dt = parse_utc(str(hmeta.get("revoked_at_utc") or ""))
            _verify_revocation_trigger_in_log(
                de_path,
                trigger_sha256=trig_sha,
                repo=str(hrec["repo"]),
                commit_sha=str(hrec.get("commit_sha") or hrec.get("tested_commit_sha")),
                expected_detected_at=rev_dt,
            )
            prior_ok = hent.get("first_revocation_readback_ok_utc")
            if prior_ok:
                _verify_prior_revocation_readback_log(
                    prior_readback_log_path or receipt_log_path,
                    expected_prior_readback_log_sha256,
                    batch_id=str(hent.get("first_revocation_batch_id") or hmeta.get("first_revocation_batch_id") or batch_id),
                    rid=hid,
                    commit_sha=str(hrec.get("commit_sha") or hrec.get("tested_commit_sha")),
                    expected_ts_utc=str(prior_ok),
                    expected_svg_sha=exp_hsvg_sha,
                    valid_urls=set(h_camo),
                )
        else:
            prior_ok = None

        covered_camo_urls.update(h_camo)
        _register_url_digest(h_badge_url, exp_hsvg_sha, f"history:{hid}")
        for cu in h_camo:
            _register_url_digest(cu, exp_hsvg_sha, f"history:{hid}")

        target_specs.append({
            "kind": "history",
            "slug": hslug,
            "id": hid,
            "repo": hrec["repo"],
            "commit_sha": hrec.get("commit_sha") or hrec.get("tested_commit_sha") or "",
            "op_state": astatus,
            "record": hrec,
            "overlay": hmeta,
            "pub_badge_url": h_badge_url,
            "pub_page_url": h_page_url,
            "exp_svg_bytes": exp_hsvg_bytes,
            "exp_svg_sha": exp_hsvg_sha,
            "exp_page_sha": exp_hpage_sha,
            "purge_targets": sorted(set(h_camo)),
            "require_zero_star_page": True,
            "reason": str(hmeta.get("reason") or ""),
            "revocation_notice_ref": str(hmeta.get("revocation_notice_ref") or ""),
            "prior_rev_ok_utc": prior_ok,
        })

    if not target_specs:
        raise ValueError("Zero valid P1/history targets resolved for read-back")

    missing_prior_urls = sorted(prior_required_camo_urls - covered_camo_urls)
    if missing_prior_urls:
        raise ValueError(f"Prior Camo URLs disappeared from current union: {missing_prior_urls}")

    # Execute network readback + PURGE + GET, buffering receipts in memory until full batch checks pass
    buffered_receipts: list[dict[str, Any]] = []
    any_failure = False

    for spec in target_specs:
        slug = spec["slug"]
        rid = spec["id"]
        op_state = spec["op_state"]
        expected_svg_sha = spec["exp_svg_sha"]
        expected_page_sha = spec["exp_page_sha"]
        commit_sha = spec["commit_sha"]
        short_sha = commit_sha[:7]

        badge_ok = False
        page_ok = False
        camo_ok = True
        old_starred_invalidated = True
        site_badge_sha = ""
        site_page_sha = ""
        badge_dt: dt.datetime | None = None
        page_dt: dt.datetime | None = None
        camo_readback_dts: list[dt.datetime] = []
        camo_results: list[dict[str, Any]] = []

        try:
            st_b, b_bytes = http_get_bytes(spec["pub_badge_url"])
            badge_dt = _utc_now(now_override)
            site_badge_sha = sha256_hex(b_bytes)
            badge_ok = (st_b == 200 and site_badge_sha == expected_svg_sha)
        except Exception:
            badge_dt = _utc_now(now_override)

        try:
            st_p, p_bytes = http_get_bytes(spec["pub_page_url"])
            page_dt = _utc_now(now_override)
            site_page_sha = sha256_hex(p_bytes)
            page_txt = p_bytes.decode("utf-8", errors="replace")
            hash_match = True if not expected_page_sha else (site_page_sha == expected_page_sha)
            identity_ok = (commit_sha in page_txt) and (spec["repo"] in page_txt)
            star_ok = (not spec["require_zero_star_page"]) or (not _html_has_official_stars(p_bytes))
            rev_text_ok = True
            if op_state in {"revoked", "revoked_archive"}:
                unescaped_page = html.unescape(page_txt)
                rev_text_ok = bool(spec["reason"] and spec["revocation_notice_ref"] and spec["reason"] in unescaped_page and spec["revocation_notice_ref"] in unescaped_page)
            page_ok = (st_p == 200 and hash_match and identity_ok and star_ok and rev_text_ok)
        except Exception:
            page_dt = _utc_now(now_override)

        for cu in spec["purge_targets"]:
            p_status = 0
            g_status = 0
            g_sha = ""
            if purge_camo:
                try:
                    p_status, _ = http_purge(cu)
                except Exception:
                    p_status = 0
                if not (200 <= p_status < 300):
                    camo_ok = False
            try:
                g_status, g_bytes = http_get_bytes(cu)
                c_dt = _utc_now(now_override)
                camo_readback_dts.append(c_dt)
                g_sha = sha256_hex(g_bytes)
                if g_status != 200 or g_sha != expected_svg_sha:
                    camo_ok = False
                if (op_state in {"stale", "revoked"} or spec["kind"] == "history") and not is_zero_star_revocation_svg(g_bytes):
                    old_starred_invalidated = False
            except Exception:
                camo_readback_dts.append(_utc_now(now_override))
                camo_ok = False
            camo_results.append({
                "camo_url": cu,
                "purge_http_status": p_status,
                "get_http_status": g_status,
                "get_svg_sha256": g_sha,
            })

        clock_end_dt = max([badge_dt, page_dt, *camo_readback_dts])
        receipt: dict[str, Any] = {
            "batch_id": batch_id,
            "kind": spec["kind"],
            "recorded_at_utc": fmt_utc(clock_end_dt),
            "slug": slug,
            "id": rid,
            "repo": spec["repo"],
            "commit_sha": commit_sha,
            "operational_state": op_state,
            "expected_svg_sha256": expected_svg_sha,
            "site_badge_sha256": site_badge_sha,
            "expected_page_sha256": expected_page_sha,
            "site_page_sha256": site_page_sha,
            "badge_readback_verified_at_utc": fmt_utc(badge_dt),
            "page_readback_verified_at_utc": fmt_utc(page_dt),
            "site_readback_verified_at_utc": fmt_utc(max(badge_dt, page_dt)),
            "camo_results": camo_results,
            "camo_readback_verified_at_utc": fmt_utc(max(camo_readback_dts) if camo_readback_dts else clock_end_dt),
            "sla_clock_end_utc": fmt_utc(clock_end_dt),
            "old_starred_svg_invalidated": old_starred_invalidated,
            "sla_breach_incident": False,
        }

        all_io_ok = badge_ok and page_ok and camo_ok and old_starred_invalidated
        if op_state == "stale":
            # Constitution v1.8.0 Iron Rule 12(4): static GitHub Actions stale budget = min(6.0, authorized_static_stale_sla_hours)
            eff_stale_budget = float(stale_sla_budget) if stale_sla_budget is not None else 0.0
            receipt["sla_budget_hours"] = eff_stale_budget
            start_str_stale = (
                spec["record"].get("sla_clock_start_utc")
                or spec["overlay"].get("drift_detected_at_utc")
            )
            elapsed_stale: float | None = None
            if start_str_stale:
                start_dt_stale = parse_utc(str(start_str_stale))
                eval_end_stale = parse_utc(str(spec["prior_rev_ok_utc"])) if spec["prior_rev_ok_utc"] else clock_end_dt
                elapsed_stale = (eval_end_stale - start_dt_stale).total_seconds() / 3600.0
                receipt["sla_clock_start_utc"] = fmt_utc(start_dt_stale)
                receipt["elapsed_hours"] = round(elapsed_stale, 4)

            if not all_io_ok:
                receipt["sla_status"] = "READBACK_OR_INVALIDATION_FAILED"
                receipt["sla_breach_incident"] = True
                any_failure = True
            elif (
                stale_sla_budget is not None
                and elapsed_stale is not None
                and 0.0 <= elapsed_stale <= eff_stale_budget
            ):
                receipt["sla_status"] = "WITHIN_SLA"
                receipt["sla_breach_incident"] = False
            else:
                receipt["sla_status"] = "SLA_BREACH_OVERDUE"
                receipt["sla_breach_incident"] = True
                any_failure = True
        elif not all_io_ok:
            receipt["sla_status"] = "READBACK_OR_INVALIDATION_FAILED"
            any_failure = True
        elif op_state in {"live_monitored", "archive_snapshot"}:
            receipt["sla_status"] = "PROMOTION_READBACK_OK"
        elif spec["kind"] == "history" and op_state in {"superseded_archive", "promoted_p0_snapshot"}:
            receipt["sla_status"] = "PROMOTION_READBACK_OK"
        else:
            # revoked or revoked_archive
            start_str = (
                spec["overlay"].get("revoked_at_utc")
                or spec["record"].get("sla_clock_start_utc")
                or spec["overlay"].get("drift_detected_at_utc")
            )
            if not start_str:
                receipt["sla_status"] = "SLA_BREACH_OVERDUE"
                receipt["sla_breach_incident"] = True
                any_failure = True
            else:
                start_dt = parse_utc(str(start_str))
                eval_end_dt = parse_utc(str(spec["prior_rev_ok_utc"])) if spec["prior_rev_ok_utc"] else clock_end_dt
                elapsed_hours = (eval_end_dt - start_dt).total_seconds() / 3600.0
                receipt["sla_clock_start_utc"] = fmt_utc(start_dt)
                receipt["elapsed_hours"] = round(elapsed_hours, 4)
                if spec["prior_rev_ok_utc"]:
                    receipt["first_revocation_readback_ok_utc"] = str(spec["prior_rev_ok_utc"])
                receipt["sla_budget_hours"] = revocation_sla_budget
                if 0.0 <= elapsed_hours <= revocation_sla_budget:
                    receipt["sla_status"] = "WITHIN_SLA"
                else:
                    receipt["sla_status"] = "SLA_BREACH_OVERDUE"
                    receipt["sla_breach_incident"] = True
                    any_failure = True

        buffered_receipts.append(receipt)

    if read_bytes_nofollow(index_path) != index_bytes_before:
        raise RuntimeError("Protocol violation: ratings/index.json mutated during read-back verification")
    if manifest_bytes_before is not None and manifest_path is not None and read_bytes_nofollow(manifest_path) != manifest_bytes_before:
        raise RuntimeError("Protocol violation: site-deploy-manifest.json mutated during read-back verification")

    # Atomic batch receipt commit: if ANY target failed, write zero PROMOTION_READBACK_OK / WITHIN_SLA lines!
    receipt_log_path.parent.mkdir(parents=True, exist_ok=True)
    if any_failure:
        fail_rows = []
        for r in buffered_receipts:
            row = dict(r)
            if row.get("sla_status") in {"PROMOTION_READBACK_OK", "WITHIN_SLA"}:
                row["sla_status"] = "BATCH_ABORTED_DUE_TO_PEER_FAILURE"
            fail_rows.append(row)
        with receipt_log_path.open("a", encoding="utf-8") as rf:
            for row in fail_rows:
                rf.write(json.dumps(row, ensure_ascii=False) + "\n")
        return 1, fail_rows

    with receipt_log_path.open("a", encoding="utf-8") as rf:
        for row in buffered_receipts:
            rf.write(json.dumps(row, ensure_ascii=False) + "\n")
    return 0, buffered_receipts


def _fetch_latest_valid_heartbeat_utc(
    github_repo: str,
    headers: dict[str, str],
) -> tuple[str, str | None]:
    """
    Query GitHub Actions API for the latest completed freshness-monitor.yml run that contains a
    valid probe-heartbeat-run-<id>-attempt-<attempt> artifact (exit_code == 0, matching run_id/run_attempt).
    Returns ("present", probe_completed_at_utc) or ("missing_or_unreadable", None).
    """
    try:
        runs_url = f"https://api.github.com/repos/{github_repo}/actions/workflows/freshness-monitor.yml/runs?branch=main&status=completed&per_page=10"
        req = urllib.request.Request(runs_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            if resp.status != 200:
                return "missing_or_unreadable", None
            runs_doc = json.loads(resp.read().decode("utf-8"))
        for run in runs_doc.get("workflow_runs") or []:
            rid = run.get("id")
            ratt = run.get("run_attempt")
            if not isinstance(rid, int) or not isinstance(ratt, int):
                continue
            exp_name = f"probe-heartbeat-run-{rid}-attempt-{ratt}"
            arts_url = f"https://api.github.com/repos/{github_repo}/actions/runs/{rid}/artifacts"
            areq = urllib.request.Request(arts_url, headers=headers, method="GET")
            with urllib.request.urlopen(areq, timeout=15.0) as aresp:
                if aresp.status != 200:
                    continue
                arts_doc = json.loads(aresp.read().decode("utf-8"))
            for art in arts_doc.get("artifacts") or []:
                if art.get("name") != exp_name or art.get("expired") is True:
                    continue
                dl_url = art.get("archive_download_url")
                if not dl_url:
                    continue
                dreq = urllib.request.Request(dl_url, headers=headers, method="GET")
                with urllib.request.urlopen(dreq, timeout=20.0) as dresp:
                    if dresp.status != 200:
                        continue
                    zbytes = dresp.read()
                with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                    json_names = [n for n in zf.namelist() if n.endswith(".json")]
                    if not json_names:
                        continue
                    hb_obj = loads_strict_json(zf.read(json_names[0]).decode("utf-8"), label=exp_name)
                if (
                    hb_obj.get("run_id") == rid
                    and hb_obj.get("run_attempt") == ratt
                    and hb_obj.get("artifact_name") == exp_name
                    and hb_obj.get("exit_code") == 0
                    and isinstance(hb_obj.get("probe_completed_at_utc"), str)
                ):
                    parse_utc(hb_obj["probe_completed_at_utc"])
                    return "present", hb_obj["probe_completed_at_utc"]
    except Exception:
        return "missing_or_unreadable", None
    return "missing_or_unreadable", None


def check_upstream_readonly(
    index_path: Path,
    *,
    inventory_path: Path | None = None,
    manifest_path: Path | None = None,
    site_root_dir: Path | None = None,
    attestation_path: Path | None = None,
    expected_attestation_sha256: str | None = None,
    require_audited_inputs: bool = False,
    probe_targets_path: Path | None = None,
    overlay_path: Path | None = None,
    baseline_index_path: Path | None = None,
    baseline_manifest_path: Path | None = None,
    baseline_homepage_path: Path | None = None,
    baseline_all_jsonl_gz_path: Path | None = None,
    repo_root: Path | None = None,
    emit_drift_report_path: Path | None = None,
    emit_heartbeat_path: Path | None = None,
    heartbeat_overdue_hours: float = 3.5,
    last_heartbeat_utc: str | None = None,
    check_actions_heartbeat: bool = False,
    github_repo: str | None = None,
    run_id: int | None = None,
    run_attempt: int | None = None,
    now_override: dt.datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """
    Read-only monitor over BOTH records and historical_records (plus M1 p1-probe-targets.json bootstrap).
    Under p1_live_monitored (or --require-audited-inputs), strictly verifies all 5 audited inputs
    (with deterministic baseline replay when downgrade-state-overlay.json is active) BEFORE any HTTP call.
    Detects 6 conditions under p1_live_monitored:
      1) HEAD_MOVED  2) NEW_RELEASE  3) SENSITIVE_PATH_CHANGED  4) CAMO_DRIFT
      5) PENDING_PUBLIC_CONFIRMATION  6) PROBE_FAILED_OR_OVERDUE (>= heartbeat_overdue_hours, default 3.5h).
    Exits 0 (+ optional probe-heartbeat JSON) ONLY when all checks pass; exits 10 (+ optional drift-report JSON)
    when any condition triggers.
    """
    idx_bytes = read_bytes_nofollow(index_path)
    idx_data = loads_strict_json(idx_bytes.decode("utf-8"), label="ratings/index.json")
    rel_phase = idx_data.get("release_phase")
    if rel_phase == "p1_live_monitored" and not require_audited_inputs:
        raise ValueError("P1 read-only monitoring requires explicit --require-audited-inputs")
    need_audited = bool(require_audited_inputs or rel_phase == "p1_live_monitored")

    inv_data: dict[str, Any] = {}
    expected_artifacts: dict[str, tuple[bytes, str]] = {}
    if need_audited:
        idx_data, idx_bytes, inv_data, _, _, _, expected_artifacts = _verify_audited_p1_inputs(
            index_path=index_path,
            inventory_path=inventory_path,
            manifest_path=manifest_path,
            site_root_dir=site_root_dir,
            attestation_path=attestation_path,
            expected_attestation_sha256=expected_attestation_sha256,
            overlay_path=overlay_path,
            baseline_index_path=baseline_index_path,
            baseline_manifest_path=baseline_manifest_path,
            baseline_homepage_path=baseline_homepage_path,
            baseline_all_jsonl_gz_path=baseline_all_jsonl_gz_path,
            repo_root=repo_root,
            drill=False,
        )
    else:
        fallback_inv = inventory_path if inventory_path is not None else (index_path.parent / "published-camo-inventory.json")
        if fallback_inv.exists():
            inv_data = loads_strict_json(read_bytes_nofollow(fallback_inv).decode("utf-8"), label="inventory")

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "redcrag-freshness-readonly/2.1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    eff_run_id = run_id if run_id is not None else (int(os.environ.get("GITHUB_RUN_ID", "0")) if os.environ.get("GITHUB_RUN_ID", "").isdigit() else 0)
    eff_run_attempt = run_attempt if run_attempt is not None else (int(os.environ.get("GITHUB_RUN_ATTEMPT", "1")) if os.environ.get("GITHUB_RUN_ATTEMPT", "").isdigit() else 1)

    # M1 bootstrap probe mode under p0_archive when --probe-targets is supplied
    if rel_phase == "p0_archive" and probe_targets_path is not None:
        pt_obj = loads_strict_json(read_bytes_nofollow(probe_targets_path).decode("utf-8"), label="p1-probe-targets.json")
        # Fail-closed BEFORE any HTTP: require all 6 candidates, bound GitHub Camo source, and genuine https://camo.githubusercontent.com/ URLs!
        validated_targets_map = validate_p1_probe_targets_doc(pt_obj, require_bound_camo=True)
        targets = [validated_targets_map[s] for s in sorted(validated_targets_map.keys())]
        boot_results: list[dict[str, Any]] = []
        boot_failed = False
        boot_camo_drift = False
        for t in targets:
            slug = str(t["slug"])
            repo = str(t["repo"])
            pinned = str(t["pinned_commit_sha"])
            badge_url = str(t.get("public_site_badge_url") or t.get("badge_url"))
            camo_urls = list(t.get("active_camo_urls") or [])
            head_sha = None
            probe_status = "UNAVAILABLE"
            upstream_ok = False
            try:
                req = urllib.request.Request(f"https://api.github.com/repos/{repo}/commits?per_page=1", headers=headers, method="GET")
                with urllib.request.urlopen(req, timeout=10.0) as resp:
                    if resp.status == 200:
                        payload = json.loads(resp.read().decode("utf-8"))
                        if isinstance(payload, list) and payload and isinstance(payload[0], dict):
                            cand_sha = payload[0].get("sha")
                            if isinstance(cand_sha, str) and re.fullmatch(r"[0-9a-f]{40}", cand_sha):
                                head_sha = cand_sha
                                probe_status = "PINNED_CURRENT" if head_sha == pinned else "HEAD_MOVED"
                                upstream_ok = True
                            else:
                                probe_status = "PROBE_ERROR:INVALID_HEAD_SHA"
                        else:
                            probe_status = "PROBE_ERROR:EMPTY_COMMITS_RESPONSE"
                    else:
                        probe_status = f"PROBE_ERROR:HTTP_{resp.status}"
            except Exception as exc:
                probe_status = f"PROBE_ERROR:{type(exc).__name__}"
            if not upstream_ok:
                boot_failed = True

            exp_svg_sha = ""
            badge_ok = False
            try:
                st_b, b_bytes = http_get_bytes(badge_url)
                exp_svg_sha = sha256_hex(b_bytes)
                badge_ok = (st_b == 200 and len(b_bytes) > 0)
            except Exception:
                badge_ok = False
            if not badge_ok:
                boot_camo_drift = True

            camo_checks: list[dict[str, Any]] = []
            if not camo_urls:
                boot_camo_drift = True
            for cu in camo_urls:
                cu_s = str(cu)
                c_ok = False
                c_sha = ""
                if not cu_s.startswith("https://camo.githubusercontent.com/"):
                    boot_camo_drift = True
                    camo_checks.append({"camo_url": cu_s, "expected_svg_sha256": exp_svg_sha, "got_svg_sha256": "", "ok": False})
                    continue
                try:
                    st_c, gbytes = http_get_bytes(cu_s)
                    c_sha = sha256_hex(gbytes)
                    c_ok = (st_c == 200 and badge_ok and c_sha == exp_svg_sha)
                except Exception:
                    c_ok = False
                if not c_ok:
                    boot_camo_drift = True
                camo_checks.append({"camo_url": cu_s, "expected_svg_sha256": exp_svg_sha, "got_svg_sha256": c_sha, "ok": c_ok})

            boot_results.append({
                "slug": slug,
                "repo": repo,
                "pinned_commit_sha": pinned,
                "upstream_head_sha": head_sha,
                "probe_status": probe_status,
                "upstream_probe_ok": upstream_ok,
                "camo_checks": camo_checks,
            })

        if read_bytes_nofollow(index_path) != idx_bytes:
            raise RuntimeError("Protocol violation: ratings/index.json mutated during bootstrap probe")
        now_utc = fmt_utc(_utc_now(now_override))
        ok_all = (not boot_failed) and (not boot_camo_drift)
        exit_code = 0 if ok_all else 10
        if ok_all and emit_heartbeat_path is not None:
            hb_payload = {
                "schema_version": "redcrag-probe-heartbeat/1.0",
                "run_id": eff_run_id,
                "run_attempt": eff_run_attempt,
                "artifact_name": f"probe-heartbeat-run-{eff_run_id}-attempt-{eff_run_attempt}",
                "probe_completed_at_utc": now_utc,
                "exit_code": 0,
                "probe_branch": "p1_bootstrap_probe",
                "per_slug_results": boot_results,
            }
            emit_heartbeat_path.parent.mkdir(parents=True, exist_ok=True)
            emit_heartbeat_path.write_bytes(canonical_json_bytes_pretty(hb_payload))
        elif (not ok_all) and emit_drift_report_path is not None:
            dr_payload = {
                "schema_version": "redcrag-drift-report/1.0",
                "run_id": eff_run_id,
                "run_attempt": eff_run_attempt,
                "artifact_name": f"drift-report-run-{eff_run_id}-attempt-{eff_run_attempt}",
                "probe_completed_at_utc": now_utc,
                "exit_code": 10,
                "probe_branch": "p1_bootstrap_probe",
                "drifted_slugs": [],
                "pending_confirmation_slugs": [],
                "stale_all_overdue": bool(boot_failed),
                "overdue_reason": "bootstrap_probe_or_camo_failed",
                "per_slug_results": boot_results,
            }
            emit_drift_report_path.parent.mkdir(parents=True, exist_ok=True)
            emit_drift_report_path.write_bytes(canonical_json_bytes_pretty(dr_payload))
        report = {
            "mode": "check_upstream_readonly",
            "probe_branch": "p1_bootstrap_probe",
            "release_phase": rel_phase,
            "checked_records": len(boot_results),
            "camo_drift_detected": boot_camo_drift,
            "probe_failed": boot_failed,
            "results": boot_results,
            "index_unchanged": True,
        }
        return exit_code, report

    # Overlay check for condition 5: PENDING_PUBLIC_CONFIRMATION
    pending_confirmation_slugs: list[str] = []
    if overlay_path is not None and overlay_path.exists():
        ov_doc = loads_strict_json(read_bytes_nofollow(overlay_path).decode("utf-8"), label="downgrade-state-overlay.json")
        latest_state_by_slug: dict[str, str] = {}
        for d_ent in ov_doc.get("downgrades") or []:
            if isinstance(d_ent, dict) and d_ent.get("slug"):
                latest_state_by_slug[str(d_ent["slug"])] = str(d_ent.get("public_confirmation_state") or "")
        pending_confirmation_slugs = sorted(s for s, st in latest_state_by_slug.items() if st == "pending_public_confirmation")

    results: list[dict[str, Any]] = []
    drifted_slugs_set: set[str] = set()
    trigger_conditions: set[str] = set()
    camo_drift = False
    probe_failed = False

    if pending_confirmation_slugs:
        trigger_conditions.add("PENDING_PUBLIC_CONFIRMATION")

    all_items: list[tuple[str, dict[str, Any]]] = [("current", r) for r in idx_data.get("records", [])]
    for h in idx_data.get("historical_records", []):
        if isinstance(h, dict) and isinstance(h.get("record"), dict):
            all_items.append(("history", h["record"]))

    for kind, rec in all_items:
        repo = rec.get("repo", "")
        slug = str(rec.get("slug") or "")
        rid = str(rec.get("id") or "")
        pinned = rec.get("commit_sha") or rec.get("tested_commit_sha") or ""
        op_state = (rec.get("lifecycle_overlay") or {}).get("operational_state")
        is_rated_live = (kind == "current" and op_state == "live_monitored" and rec.get("rating_mode") not in P0_ALLOWED_MODES)

        api_url = f"https://api.github.com/repos/{repo}/commits?per_page=1"
        head_sha = None
        upstream_event_at_utc = None
        probe_status = "UNAVAILABLE"
        sensitive_paths_changed: list[str] = []
        new_release_tag: str | None = None

        # Only query upstream API for active rated/legacy records (or all in pure p0_archive)
        if kind == "current" and (rel_phase == "p0_archive" or rec.get("rating_mode") not in P0_ALLOWED_MODES):
            try:
                req = urllib.request.Request(api_url, headers=headers, method="GET")
                with urllib.request.urlopen(req, timeout=10.0) as resp:
                    if resp.status == 200:
                        payload = json.loads(resp.read().decode("utf-8"))
                        if isinstance(payload, list) and payload and isinstance(payload[0], dict):
                            cand_sha = payload[0].get("sha")
                            if isinstance(cand_sha, str) and re.fullmatch(r"[0-9a-f]{40}", cand_sha):
                                head_sha = cand_sha
                                commit_meta = payload[0].get("commit") or {}
                                committer = commit_meta.get("committer") or commit_meta.get("author") or {}
                                if isinstance(committer.get("date"), str):
                                    upstream_event_at_utc = committer["date"]
                                probe_status = "PINNED_CURRENT" if head_sha == pinned else "HEAD_MOVED"
                            else:
                                probe_status = "PROBE_ERROR:INVALID_HEAD_SHA"
                        else:
                            probe_status = "PROBE_ERROR:EMPTY_COMMITS_RESPONSE"
                    else:
                        probe_status = f"PROBE_ERROR:HTTP_{resp.status}"
            except Exception as exc:
                probe_status = f"PROBE_ERROR:{type(exc).__name__}"
            if need_audited and is_rated_live and (not head_sha or probe_status.startswith("PROBE_ERROR:") or probe_status == "UNAVAILABLE"):
                probe_failed = True
                trigger_conditions.add("PROBE_FAILED_OR_OVERDUE")

            if need_audited and is_rated_live and probe_status == "HEAD_MOVED" and head_sha:
                drifted_slugs_set.add(slug)
                trigger_conditions.add("HEAD_MOVED")
                # Condition 3: SENSITIVE_PATH_CHANGED via compare API
                try:
                    cmp_url = f"https://api.github.com/repos/{repo}/compare/{pinned}...{head_sha}"
                    creq = urllib.request.Request(cmp_url, headers=headers, method="GET")
                    with urllib.request.urlopen(creq, timeout=10.0) as cresp:
                        if cresp.status == 200:
                            cmp_doc = json.loads(cresp.read().decode("utf-8"))
                            if isinstance(cmp_doc, dict):
                                for fobj in cmp_doc.get("files") or []:
                                    fname = str(fobj.get("filename") or "")
                                    if _is_sensitive_repo_path(fname):
                                        sensitive_paths_changed.append(fname)
                                if sensitive_paths_changed:
                                    trigger_conditions.add("SENSITIVE_PATH_CHANGED")
                except Exception:
                    pass

            # Condition 2: NEW_RELEASE check (safe against 404 or non-dict mock payloads)
            if need_audited and is_rated_live:
                try:
                    rel_url = f"https://api.github.com/repos/{repo}/releases/latest"
                    rreq = urllib.request.Request(rel_url, headers=headers, method="GET")
                    with urllib.request.urlopen(rreq, timeout=10.0) as rresp:
                        if rresp.status == 200:
                            rel_doc = json.loads(rresp.read().decode("utf-8"))
                            if isinstance(rel_doc, dict) and isinstance(rel_doc.get("published_at"), str):
                                rel_pub_dt = parse_utc(rel_doc["published_at"])
                                ref_ts = (rec.get("lifecycle_overlay") or {}).get("updated_at_utc")
                                if isinstance(ref_ts, str) and "T" in ref_ts and rel_pub_dt > parse_utc(ref_ts):
                                    new_release_tag = str(rel_doc.get("tag_name") or "latest")
                                    if upstream_event_at_utc is None:
                                        upstream_event_at_utc = rel_doc["published_at"]
                                    drifted_slugs_set.add(slug)
                                    trigger_conditions.add("NEW_RELEASE")
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        probe_failed = True
                        trigger_conditions.add("PROBE_FAILED_OR_OVERDUE")
                except Exception:
                    pass
        else:
            probe_status = "ARCHIVE_SKIPPED"

        camo_checks: list[dict[str, Any]] = []
        if need_audited:
            if kind == "current":
                ent = (inv_data.get("entries") or {}).get(slug, {})
                b_rel = str(ent.get("badge_dest_rel_path") or f"ratings/badges/{slug}.svg")
            else:
                ent = (inv_data.get("historical_entries") or {}).get(rid, {})
                b_rel = str(ent.get("badge_dest_rel_path") or f"projects/{slug}/history/{rid}/badge.svg")
            _, exp_svg_sha = expected_artifacts[b_rel]
            for cu in ent.get("active_camo_urls") or []:
                c_ok = False
                c_sha = ""
                try:
                    st, gbytes = http_get_bytes(str(cu))
                    c_sha = sha256_hex(gbytes)
                    if kind == "history":
                        c_ok = (st == 200 and c_sha == exp_svg_sha and is_zero_star_revocation_svg(gbytes))
                    else:
                        c_ok = (st == 200 and c_sha == exp_svg_sha)
                except Exception:
                    c_ok = False
                if not c_ok:
                    camo_drift = True
                    trigger_conditions.add("CAMO_DRIFT")
                    if kind == "current" and is_rated_live:
                        drifted_slugs_set.add(slug)
                camo_checks.append({"camo_url": cu, "expected_svg_sha256": exp_svg_sha, "got_svg_sha256": c_sha, "ok": c_ok})

        results.append({
            "kind": kind,
            "slug": slug,
            "id": rid,
            "repo": repo,
            "pinned_commit_sha": pinned,
            "upstream_head_sha": head_sha,
            "upstream_event_at_utc": upstream_event_at_utc,
            "operational_state": op_state,
            "probe_status": probe_status,
            "new_release_tag": new_release_tag,
            "sensitive_paths_changed": sensitive_paths_changed,
            "camo_checks": camo_checks,
        })

    # Condition 6: Heartbeat overdue >= 3.5h (210 min) check
    now_dt = _utc_now(now_override)
    now_utc = fmt_utc(now_dt)
    stale_all_overdue = False
    overdue_reason: str | None = None
    hb_status = "missing_or_unreadable"
    hb_utc: str | None = None

    if need_audited:
        if last_heartbeat_utc is not None:
            hb_status = "present"
            hb_utc = last_heartbeat_utc
        elif check_actions_heartbeat:
            gh_repo = github_repo or os.environ.get("GITHUB_REPOSITORY", "joy7758/redcrag")
            hb_status, hb_utc = _fetch_latest_valid_heartbeat_utc(gh_repo, headers)

        if hb_status == "present" and hb_utc is not None:
            age_h = (now_dt - parse_utc(hb_utc)).total_seconds() / 3600.0
            if age_h >= float(heartbeat_overdue_hours):
                stale_all_overdue = True
                overdue_reason = f"heartbeat_overdue_{age_h:.2f}h_ge_{heartbeat_overdue_hours}h"
                trigger_conditions.add("PROBE_FAILED_OR_OVERDUE")
        elif check_actions_heartbeat:
            stale_all_overdue = True
            overdue_reason = "no_valid_probe_heartbeat_artifact"
            trigger_conditions.add("PROBE_FAILED_OR_OVERDUE")

        if probe_failed:
            stale_all_overdue = True
            overdue_reason = overdue_reason or "upstream_probe_error"
            trigger_conditions.add("PROBE_FAILED_OR_OVERDUE")

    if read_bytes_nofollow(index_path) != idx_bytes:
        raise RuntimeError("Protocol violation: ratings/index.json mutated during readonly upstream probe")

    drifted_slugs = sorted(drifted_slugs_set)
    any_action = bool(drifted_slugs or pending_confirmation_slugs or stale_all_overdue or camo_drift or probe_failed)
    probe_branch = "p1_live_probe" if rel_phase == "p1_live_monitored" else "p0_readonly_probe"

    if not any_action and emit_heartbeat_path is not None:
        hb_payload = {
            "schema_version": "redcrag-probe-heartbeat/1.0",
            "run_id": eff_run_id,
            "run_attempt": eff_run_attempt,
            "artifact_name": f"probe-heartbeat-run-{eff_run_id}-attempt-{eff_run_attempt}",
            "probe_completed_at_utc": now_utc,
            "exit_code": 0,
            "probe_branch": probe_branch,
            "per_slug_results": [r for r in results if r["kind"] == "current" and r["probe_status"] != "ARCHIVE_SKIPPED"],
        }
        emit_heartbeat_path.parent.mkdir(parents=True, exist_ok=True)
        emit_heartbeat_path.write_bytes(canonical_json_bytes_pretty(hb_payload))

    if any_action and emit_drift_report_path is not None:
        dr_payload = {
            "schema_version": "redcrag-drift-report/1.0",
            "run_id": eff_run_id,
            "run_attempt": eff_run_attempt,
            "artifact_name": f"drift-report-run-{eff_run_id}-attempt-{eff_run_attempt}",
            "probe_completed_at_utc": now_utc,
            "exit_code": 10,
            "probe_branch": probe_branch,
            "drifted_slugs": drifted_slugs,
            "pending_confirmation_slugs": pending_confirmation_slugs,
            "stale_all_overdue": stale_all_overdue,
            "overdue_reason": overdue_reason,
            "heartbeat_overdue_hours": float(heartbeat_overdue_hours),
            "last_known_heartbeat_status": hb_status,
            "last_known_heartbeat_utc": hb_utc if hb_status == "present" else None,
            "trigger_conditions": sorted(trigger_conditions),
            "per_slug_results": results,
        }
        emit_drift_report_path.parent.mkdir(parents=True, exist_ok=True)
        emit_drift_report_path.write_bytes(canonical_json_bytes_pretty(dr_payload))

    report = {
        "mode": "check_upstream_readonly",
        "probe_branch": probe_branch,
        "release_phase": rel_phase,
        "checked_records": len(results),
        "camo_drift_detected": camo_drift,
        "drifted_slugs": drifted_slugs,
        "pending_confirmation_slugs": pending_confirmation_slugs,
        "stale_all_overdue": stale_all_overdue,
        "overdue_reason": overdue_reason,
        "trigger_conditions": sorted(trigger_conditions),
        "results": results,
        "index_unchanged": True,
    }
    return (10 if any_action else 0), report


def run_drill() -> int:
    """Self-contained HTTP drill testing FDO /projects/<slug>/ routing across live_monitored, WITHIN_SLA, and OVERDUE."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        site_dir = root / "site"
        svg_dir = site_dir / "ratings" / "badges"
        proj_dir = site_dir / "projects" / "fzf"
        svg_dir.mkdir(parents=True, exist_ok=True)
        proj_dir.mkdir(parents=True, exist_ok=True)

        csha = "ed173e71e44b2a5fa6264ecf232a153dee6994d0"
        starred_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="5"><text>RATED @ ed173e7 \xe2\x98\x85\xe2\x98\x85\xe2\x98\x85\xe2\x98\x85\xe2\x98\x85</text></svg>'
        stale_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="0"><text>STALE @ ed173e7</text></svg>'
        revoked_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="0"><text>REVOKED @ ed173e7 \xc2\xb7 2026-11 \xc2\xb7 cve-drill</text></svg>'

        page_live_html = f"<html><body>junegunn/fzf fzf-ed173e7 {csha} \xe2\x98\x85\xe2\x98\x85\xe2\x98\x85\xe2\x98\x85\xe2\x98\x85</body></html>".encode("utf-8")
        page_stale_html = f"<html><body>junegunn/fzf fzf-ed173e7 {csha} STALE</body></html>".encode("utf-8")
        page_revoked_html = f"<html><body>junegunn/fzf fzf-ed173e7 {csha} REVOKED cve-drill notices/cve-drill.md</body></html>".encode("utf-8")

        (proj_dir / "index.html").write_bytes(page_live_html)
        (svg_dir / "fzf.svg").write_bytes(starred_svg)
        camo_state = {"bytes": starred_svg, "purged": 0}

        class DrillHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path in {"/projects/fzf/", "/projects/fzf/index.html"}:
                    b = (proj_dir / "index.html").read_bytes()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b)
                elif self.path == "/ratings/badges/fzf.svg":
                    b = (svg_dir / "fzf.svg").read_bytes()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b)
                elif self.path == "/camo/fzf":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(camo_state["bytes"])
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_PURGE(self) -> None:
                if self.path == "/camo/fzf":
                    camo_state["bytes"] = (svg_dir / "fzf.svg").read_bytes()
                    camo_state["purged"] += 1
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"status":"ok"}')
                else:
                    self.send_response(404)
                    self.end_headers()

        def _write_manifest() -> Path:
            svg_b = (svg_dir / "fzf.svg").read_bytes()
            page_b = (proj_dir / "index.html").read_bytes()
            m_obj = {
                "schema_version": "redcrag-site-manifest/2.1",
                "targets": {
                    "gh_pages_site": {
                        "files": {
                            "ratings/badges/fzf.svg": {
                                "source_rel": "design/redcrag-brand-and-site/ratings/badges/fzf.svg",
                                "sha256": sha256_hex(svg_b),
                                "size_bytes": len(svg_b),
                            },
                            "projects/fzf/index.html": {
                                "source_rel": "design/redcrag-brand-and-site/projects/fzf/index.html",
                                "sha256": sha256_hex(page_b),
                                "size_bytes": len(page_b),
                            },
                        }
                    }
                },
            }
            mp = root / "manifest.json"
            mp.write_bytes(canonical_json_bytes_pretty(m_obj))
            return mp

        with socketserver.TCPServer(("127.0.0.1", 0), DrillHandler) as httpd:
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                origin = f"http://127.0.0.1:{port}"
                inv_p = root / "inventory.json"
                inv_p.write_text(json.dumps({
                    "schema_version": "redcrag-camo-inventory/2.0",
                    "site_origin": origin,
                    "entries": {
                        "fzf": {
                            "id": "fzf-ed173e7",
                            "badge_dest_rel_path": "ratings/badges/fzf.svg",
                            "page_dest_rel_path": "projects/fzf/index.html",
                            "active_camo_urls": [f"{origin}/camo/fzf"],
                        }
                    },
                    "historical_entries": {},
                }), encoding="utf-8")
                idx_p = root / "index.json"
                log_p = root / "camo-purge-receipts.jsonl"
                now = dt.datetime.now(dt.timezone.utc)

                # Case 1: live_monitored -> PROMOTION_READBACK_OK
                mp1 = _write_manifest()
                idx_p.write_text(json.dumps({
                    "transparency_ledger": {"batch_id": "drill-01"},
                    "historical_records": [],
                    "records": [{
                        "id": "fzf-ed173e7", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": csha,
                        "lifecycle_overlay": {
                            "operational_state": "live_monitored",
                            "public_site_badge_url": f"{origin}/ratings/badges/fzf.svg",
                            "public_site_page_url": f"{origin}/projects/fzf/",
                            "camo_purge_urls": [f"{origin}/camo/fzf"],
                        },
                    }],
                }), encoding="utf-8")
                rc1, r1 = verify_and_purge_batch(
                    index_path=idx_p, inventory_path=inv_p, manifest_path=mp1, site_root_dir=site_dir,
                    attestation_path=None, receipt_log_path=log_p, drill=True, now_override=now,
                )
                if rc1 != 0 or r1[0]["sla_status"] != "PROMOTION_READBACK_OK":
                    raise RuntimeError(f"Drill case 1 failed: rc={rc1}, r={r1}")

                # Case 2: revoked within 24h SLA -> WITHIN_SLA & INDEX_UNCHANGED
                (svg_dir / "fzf.svg").write_bytes(revoked_svg)
                (proj_dir / "index.html").write_bytes(page_revoked_html)
                mp2 = _write_manifest()
                idx_p.write_text(json.dumps({
                    "transparency_ledger": {"batch_id": "drill-02"},
                    "historical_records": [],
                    "records": [{
                        "id": "fzf-ed173e7", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": csha,
                        "sla_clock_start_utc": fmt_utc(now - dt.timedelta(hours=1)),
                        "lifecycle_overlay": {
                            "operational_state": "revoked",
                            "revoked_at_utc": fmt_utc(now - dt.timedelta(hours=1)),
                            "reason": "cve-drill",
                            "revocation_notice_ref": "notices/cve-drill.md",
                            "public_site_badge_url": f"{origin}/ratings/badges/fzf.svg",
                            "public_site_page_url": f"{origin}/projects/fzf/",
                            "camo_purge_urls": [f"{origin}/camo/fzf"],
                        },
                    }],
                }), encoding="utf-8")
                idx_bytes_before = idx_p.read_bytes()
                rc2, r2 = verify_and_purge_batch(
                    index_path=idx_p, inventory_path=inv_p, manifest_path=mp2, site_root_dir=site_dir,
                    attestation_path=None, receipt_log_path=log_p, drill=True, now_override=now,
                )
                if rc2 != 0 or r2[0]["sla_status"] != "WITHIN_SLA" or r2[0]["old_starred_svg_invalidated"] is not True:
                    raise RuntimeError(f"Drill case 2 failed: rc={rc2}, r={r2}")
                if idx_p.read_bytes() != idx_bytes_before:
                    raise RuntimeError("Drill case 2 mutated index.json!")

                # Case 3: revoked overdue (>24h) -> invalidates cache first, logs SLA_BREACH_OVERDUE, exits non-zero
                camo_state["bytes"] = starred_svg
                idx_p.write_text(json.dumps({
                    "transparency_ledger": {"batch_id": "drill-03"},
                    "historical_records": [],
                    "records": [{
                        "id": "fzf-ed173e7", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": csha,
                        "sla_clock_start_utc": fmt_utc(now - dt.timedelta(hours=30)),
                        "lifecycle_overlay": {
                            "operational_state": "revoked",
                            "revoked_at_utc": fmt_utc(now - dt.timedelta(hours=30)),
                            "reason": "cve-drill",
                            "revocation_notice_ref": "notices/cve-drill.md",
                            "public_site_badge_url": f"{origin}/ratings/badges/fzf.svg",
                            "public_site_page_url": f"{origin}/projects/fzf/",
                            "camo_purge_urls": [f"{origin}/camo/fzf"],
                        },
                    }],
                }), encoding="utf-8")
                rc3, r3 = verify_and_purge_batch(
                    index_path=idx_p, inventory_path=inv_p, manifest_path=mp2, site_root_dir=site_dir,
                    attestation_path=None, receipt_log_path=log_p, drill=True, now_override=now,
                )
                if rc3 == 0 or r3[0]["sla_status"] != "SLA_BREACH_OVERDUE" or r3[0]["sla_breach_incident"] is not True:
                    raise RuntimeError(f"Drill case 3 failed: rc={rc3}, r={r3}")
                if camo_state["bytes"] != revoked_svg:
                    raise RuntimeError("Drill case 3 failed to purge Camo before overdue failure exit")

                # Case 4a: stale within Constitution v1.8.0 6h SLA -> purges Camo & WITHIN_SLA
                (svg_dir / "fzf.svg").write_bytes(stale_svg)
                (proj_dir / "index.html").write_bytes(page_stale_html)
                mp4 = _write_manifest()
                att_v18_p = root / "drill-v18-att.json"
                att_v18_p.write_text(json.dumps({
                    "governance_authorization": {"authorized_static_stale_sla_hours": 6},
                    "revocation_sla_hours": 24,
                }), encoding="utf-8")
                camo_state["bytes"] = starred_svg
                idx_p.write_text(json.dumps({
                    "transparency_ledger": {"batch_id": "drill-04a"},
                    "historical_records": [],
                    "records": [{
                        "id": "fzf-ed173e7", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": csha,
                        "sla_clock_start_utc": fmt_utc(now - dt.timedelta(hours=1)),
                        "lifecycle_overlay": {
                            "operational_state": "stale",
                            "drift_detected_at_utc": fmt_utc(now - dt.timedelta(hours=1)),
                            "public_site_badge_url": f"{origin}/ratings/badges/fzf.svg",
                            "public_site_page_url": f"{origin}/projects/fzf/",
                            "camo_purge_urls": [f"{origin}/camo/fzf"],
                        },
                    }],
                }), encoding="utf-8")
                rc4a, r4a = verify_and_purge_batch(
                    index_path=idx_p, inventory_path=inv_p, manifest_path=mp4, site_root_dir=site_dir,
                    attestation_path=att_v18_p, receipt_log_path=log_p, drill=True, now_override=now,
                )
                if rc4a != 0 or r4a[0]["sla_status"] != "WITHIN_SLA" or r4a[0]["sla_budget_hours"] != 6.0:
                    raise RuntimeError(f"Drill case 4a failed: rc={rc4a}, r={r4a}")
                if camo_state["bytes"] != stale_svg:
                    raise RuntimeError("Drill case 4a failed to purge Camo")

                # Case 4b: stale overdue (>6h) -> purges Camo first, logs SLA_BREACH_OVERDUE, exits non-zero
                camo_state["bytes"] = starred_svg
                idx_p.write_text(json.dumps({
                    "transparency_ledger": {"batch_id": "drill-04b"},
                    "historical_records": [],
                    "records": [{
                        "id": "fzf-ed173e7", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": csha,
                        "sla_clock_start_utc": fmt_utc(now - dt.timedelta(hours=7)),
                        "lifecycle_overlay": {
                            "operational_state": "stale",
                            "drift_detected_at_utc": fmt_utc(now - dt.timedelta(hours=7)),
                            "public_site_badge_url": f"{origin}/ratings/badges/fzf.svg",
                            "public_site_page_url": f"{origin}/projects/fzf/",
                            "camo_purge_urls": [f"{origin}/camo/fzf"],
                        },
                    }],
                }), encoding="utf-8")
                rc4b, r4b = verify_and_purge_batch(
                    index_path=idx_p, inventory_path=inv_p, manifest_path=mp4, site_root_dir=site_dir,
                    attestation_path=att_v18_p, receipt_log_path=log_p, drill=True, now_override=now,
                )
                if rc4b == 0 or r4b[0]["sla_status"] != "SLA_BREACH_OVERDUE" or r4b[0]["sla_budget_hours"] != 6.0 or r4b[0]["sla_breach_incident"] is not True:
                    raise RuntimeError(f"Drill case 4b failed: rc={rc4b}, r={r4b}")
                if camo_state["bytes"] != stale_svg:
                    raise RuntimeError("Drill case 4b failed to purge Camo before overdue failure exit")

                # Case 4c: Legacy v1.5 constitutional_waiver MUST be hard-rejected before any HTTP request
                att_legacy_p = root / "drill-legacy-att.json"
                att_legacy_p.write_text(json.dumps({
                    "constitutional_waiver": {"authorized_static_stale_sla_hours": 24},
                    "revocation_sla_hours": 24,
                }), encoding="utf-8")
                legacy_rejected = False
                try:
                    verify_and_purge_batch(
                        index_path=idx_p, inventory_path=inv_p, manifest_path=mp4, site_root_dir=site_dir,
                        attestation_path=att_legacy_p, receipt_log_path=log_p, drill=True, now_override=now,
                    )
                except ValueError:
                    legacy_rejected = True
                if not legacy_rejected:
                    raise RuntimeError("Drill case 4c failed: legacy v1.5 constitutional_waiver was not rejected")
            finally:
                httpd.shutdown()

    print(json.dumps({"drill": "PASS", "checks": ["PROMOTION_READBACK_OK", "WITHIN_SLA", "SLA_BREACH_OVERDUE", "STALE_WITHIN_6H_SLA", "STALE_OVERDUE_GT_6H", "LEGACY_V15_WAIVER_REJECTED", "INDEX_UNCHANGED"]}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedCrag Freshness & Camo Cache Verifier (Protocol v2.1 / Phase 3.3)")
    parser.add_argument("--index", type=Path, default=Path("ratings/index.json"))
    parser.add_argument("--inventory", type=Path, default=None)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--site-root-dir", type=Path, default=None)
    parser.add_argument("--attestation", type=Path, default=None)
    parser.add_argument("--expected-attestation-sha256", type=str, default=None)
    parser.add_argument("--require-audited-inputs", action="store_true")
    parser.add_argument("--prior-inventory", type=Path, default=None)
    parser.add_argument("--expected-prior-inventory-sha256", type=str, default=None)
    parser.add_argument("--prior-readback-log", type=Path, default=None)
    parser.add_argument("--expected-prior-readback-log-sha256", type=str, default=None)
    parser.add_argument("--drift-events", type=Path, default=None)
    parser.add_argument("--probe-targets", type=Path, default=None)
    parser.add_argument("--overlay", type=Path, default=None)
    parser.add_argument("--baseline-index", type=Path, default=None)
    parser.add_argument("--baseline-manifest", type=Path, default=None)
    parser.add_argument("--baseline-homepage", type=Path, default=None)
    parser.add_argument("--baseline-all-jsonl-gz", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--promotion-manifest", type=Path, default=None)
    parser.add_argument("--emit-drift-report", type=Path, default=None)
    parser.add_argument("--emit-heartbeat", type=Path, default=None)
    parser.add_argument("--check-heartbeat-overdue-hours", type=float, default=3.5)
    parser.add_argument("--last-heartbeat-utc", type=str, default=None)
    parser.add_argument("--check-actions-heartbeat", action="store_true")
    parser.add_argument("--github-repo", type=str, default=None)
    parser.add_argument("--run-id", type=int, default=None)
    parser.add_argument("--run-attempt", type=int, default=None)
    parser.add_argument("--receipt-log", type=Path, default=Path("camo-purge-receipts.jsonl"))
    parser.add_argument("--purge-camo", action="store_true")
    parser.add_argument("--verify-readback", action="store_true")
    parser.add_argument("--drill", action="store_true")
    parser.add_argument("--check-upstream-readonly", action="store_true")
    args = parser.parse_args(argv)

    if args.drill:
        return run_drill()

    if args.check_upstream_readonly:
        rc, rep = check_upstream_readonly(
            args.index,
            inventory_path=args.inventory,
            manifest_path=args.manifest,
            site_root_dir=args.site_root_dir,
            attestation_path=args.attestation,
            expected_attestation_sha256=args.expected_attestation_sha256,
            require_audited_inputs=args.require_audited_inputs,
            probe_targets_path=args.probe_targets,
            overlay_path=args.overlay,
            baseline_index_path=args.baseline_index,
            baseline_manifest_path=args.baseline_manifest,
            baseline_homepage_path=args.baseline_homepage,
            baseline_all_jsonl_gz_path=args.baseline_all_jsonl_gz,
            repo_root=args.repo_root,
            emit_drift_report_path=args.emit_drift_report,
            emit_heartbeat_path=args.emit_heartbeat,
            heartbeat_overdue_hours=args.check_heartbeat_overdue_hours,
            last_heartbeat_utc=args.last_heartbeat_utc,
            check_actions_heartbeat=args.check_actions_heartbeat,
            github_repo=args.github_repo,
            run_id=args.run_id,
            run_attempt=args.run_attempt,
        )
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return rc

    rc, receipts = verify_and_purge_batch(
        index_path=args.index,
        inventory_path=args.inventory,
        manifest_path=args.manifest,
        site_root_dir=args.site_root_dir,
        attestation_path=args.attestation,
        expected_attestation_sha256=args.expected_attestation_sha256,
        prior_inventory_path=args.prior_inventory,
        expected_prior_inventory_sha256=args.expected_prior_inventory_sha256,
        prior_readback_log_path=args.prior_readback_log,
        expected_prior_readback_log_sha256=args.expected_prior_readback_log_sha256,
        drift_events_path=args.drift_events,
        overlay_path=args.overlay,
        baseline_index_path=args.baseline_index,
        repo_root=args.repo_root,
        promotion_manifest_path=args.promotion_manifest,
        receipt_log_path=args.receipt_log,
        purge_camo=args.purge_camo,
        verify_readback=args.verify_readback,
        drill=False,
    )
    print(json.dumps({"exit_code": rc, "receipts": receipts}, indent=2, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, PolicyError) as exc:
        print(f"POLICY_ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
