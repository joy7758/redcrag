#!/usr/bin/env python3
"""
RedCrag Phase 3.3 Deterministic Stale Downgrade Engine (Constitution v1.8.0 / Plan v3.7).

Enforces:
1. Monotonic downgrade-only state machine: ONLY `live_monitored -> stale` and
   `stale -> stale` (`backfill_earlier_drift`) are allowed. Any star raise, score/signature
   mutation, historical_records change, or healthy-record mutation aborts fail-closed.
2. `cursor_state` per-`run_id` monotonic attempt ledger (`processed_runs[run_id]`) with:
   - Disjoint 35-day rescan window `S(run)` and 40-day prune predicate `P(run_id)`;
   - Inductive `safe_watermark_run_id` advancement preserving out-of-order incomplete gaps;
   - Exhaustive A ∪ B ∪ C partition (`success` + empty artifacts -> Branch C fail-closed);
   - Dual-track Branch B (`probe_drift_report`) & Branch C (`missing_or_corrupt_probe_fallback`
     with nullable `last_known_heartbeat_utc`) single-attempt API snapshots aligned with
     `rating_policy_v12.compute_min_earliest_drift_utc`;
   - Pure `cursor_state` checkpoints for `"already_stale_noop"` or >= 36 Branch A no-ops
     (zero site/rating mutations, zero Pages deploy) and zero-write exit for < 36 pure Branch A.
3. Strict 4-step crash-safe sequence:
   prepare-pending (commit pending overlay + snapshots) -> rebuild/deploy -> public/Camo
   readback (including sla_clock_start_utc & drift_evidence_snapshot_sha256) -> confirm-settled.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import datetime as dt
import fcntl
import io
import json
import os
import re
import stat
import sys
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_freshness import (
    _resolve_stale_sla_hours,
    compute_expected_stale_projection,
    fmt_utc,
    http_get_bytes,
    http_purge,
    is_zero_star_revocation_svg,
    parse_utc,
    verify_deterministic_baseline_replay,
)
from rating_policy_v12 import (
    CANONICAL_DRIFT_CONDITIONS,
    HEARTBEAT_STATUS_VALUES,
    PolicyError,
    STALE_SNAPSHOT_SOURCE_KINDS,
    canonical_json_bytes_pretty,
    compute_min_earliest_drift_utc,
    loads_strict_json,
    parse_iso8601_utc,
    read_bytes_nofollow,
    sha256_hex,
    validate_stale_drift_snapshot_obj,
)

RESCAN_WINDOW_DAYS = 35
PRUNE_AGE_DAYS = 40
HEALTHY_NOOP_CHECKPOINT_THRESHOLD = 36
INCOMPLETE_RUN_STATUSES = frozenset({"queued", "in_progress", "waiting", "pending", "requested"})
OVERLAY_SCHEMA_VERSION = "redcrag-downgrade-overlay/1.0"
FRESHNESS_WORKFLOW_PATH = ".github/workflows/freshness-monitor.yml"

# Strict allowlist of keys permitted to change on a downgraded record (EVERY other field — including
# nested notary_attestation, dimensions, scores, evidence hashes, or future keys — MUST be 100% immutable!)
ALLOWED_DOWNGRADE_RECORD_KEYS = frozenset({
    "freshness_state",
    "sla_clock_start_utc",
    "lifecycle_overlay",
})
ALLOWED_DOWNGRADE_OVERLAY_KEYS = frozenset({
    "operational_state",
    "drift_detected_at_utc",
    "updated_at_utc",
    "drift_evidence_snapshot_path",
    "drift_evidence_snapshot_sha256",
})


def default_overlay(
    baseline_attestation_sha256: str,
    *,
    p1_activation_min_run_id: int = 0,
    p1_activation_utc: str | None = None,
) -> dict[str, Any]:
    ov: dict[str, Any] = {
        "schema_version": OVERLAY_SCHEMA_VERSION,
        "baseline_release_attestation_sha256": baseline_attestation_sha256,
        "p1_activation_min_run_id": int(p1_activation_min_run_id or 0),
        "p1_activation_utc": p1_activation_utc,
        "downgrades": [],
        "cursor_state": {
            "safe_watermark_run_id": int(p1_activation_min_run_id or 0),
            "processed_runs": {},
        },
    }
    return ov


def _ensure_cursor_state(overlay: dict[str, Any]) -> dict[str, Any]:
    cs = overlay.setdefault("cursor_state", {})
    cs.setdefault("safe_watermark_run_id", 0)
    cs.setdefault("processed_runs", {})
    return cs


def _parse_dt(val: str) -> dt.datetime:
    return parse_iso8601_utc(val)


def _filter_p1_scoped_runs(
    runs: list[dict[str, Any]],
    *,
    min_run_id: int = 0,
    min_created_at_utc: str | None = None,
) -> list[dict[str, Any]]:
    """Strictly exclude pre-P1 bootstrap runs (id <= min_run_id or created_at < P1 activation UTC)."""
    min_cre_dt = _parse_dt(min_created_at_utc) if min_created_at_utc else None
    out: list[dict[str, Any]] = []
    for r in runs:
        rid = int(r["id"])
        if min_run_id > 0 and rid <= min_run_id:
            continue
        if min_cre_dt is not None:
            cre_dt = _parse_dt(str(r["created_at"]))
            if cre_dt < min_cre_dt:
                continue
        out.append(r)
    return out


def select_runs_for_rescan(
    runs: list[dict[str, Any]],
    cursor_state: dict[str, Any],
    now_dt: dt.datetime,
    *,
    min_run_id: int = 0,
    min_created_at_utc: str | None = None,
) -> list[dict[str, Any]]:
    """
    Predicate S(run): select P1-scoped runs on main (strictly AFTER P1 activation boundary
    min_run_id / min_created_at_utc) where
      run.id > safe_watermark_run_id  OR  (now - run.updated_at) <= 35 days.
    Returned sorted ascending by run.id.
    """
    wm = int(cursor_state.get("safe_watermark_run_id") or 0)
    cutoff = now_dt - dt.timedelta(days=RESCAN_WINDOW_DAYS)
    scoped = _filter_p1_scoped_runs(runs, min_run_id=min_run_id, min_created_at_utc=min_created_at_utc)
    selected: list[dict[str, Any]] = []
    for r in scoped:
        rid = int(r["id"])
        upd_dt = _parse_dt(str(r["updated_at"]))
        if rid > wm or upd_dt >= cutoff:
            selected.append(r)
    selected.sort(key=lambda x: int(x["id"]))
    return selected


def _build_parent_run_meta(run: dict[str, Any]) -> dict[str, Any]:
    """Validate and preserve exact parent workflow run metadata (never sorting/fabricating timestamps)."""
    rid = run.get("id")
    if isinstance(rid, bool) or not isinstance(rid, int) or rid <= 0:
        raise PolicyError(f"Invalid parent run id: {rid!r}")
    rpath = run.get("path")
    if rpath is not None and rpath != FRESHNESS_WORKFLOW_PATH:
        raise PolicyError(f"Unexpected parent run path: {rpath!r}")
    c_str = str(run.get("created_at") or "")
    u_str = str(run.get("updated_at") or "")
    c_dt = _parse_dt(c_str)
    u_dt = _parse_dt(u_str)
    if c_dt > u_dt:
        raise PolicyError(f"Corrupt parent run timestamps (created_at > updated_at): {c_str} > {u_str}")
    return {
        "id": rid,
        "path": FRESHNESS_WORKFLOW_PATH,
        "status": str(run.get("status") or ""),
        "conclusion": run.get("conclusion"),
        "created_at": fmt_utc(c_dt),
        "updated_at": fmt_utc(u_dt),
    }


def enumerate_unconfirmed_attempts(
    run: dict[str, Any],
    cursor_state: dict[str, Any],
    fetch_attempt_fn: Callable[[int, int], dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Monotonic incremental attempt enumeration:
    ONLY inspects attempts in (confirmed_attempt_watermark + 1) .. run.run_attempt
    that are not yet in confirmed_attempts and have status == 'completed'.
    Strictly verifies single-attempt API identity (id, run_attempt, path == FRESHNESS_WORKFLOW_PATH)
    and monotonic timestamps (created_at <= updated_at); mismatches/corrupt metadata fail-closed
    into a distinct `unverifiable_attempt_api_metadata` Branch C record preserving the untouched
    raw API response and verified parent run (NEVER fabricating single-attempt API fields).
    NEVER re-reads 1 .. confirmed_attempt_watermark.
    """
    rid = int(run["id"])
    max_att = int(run.get("run_attempt") or 1)
    pr = (cursor_state.get("processed_runs") or {}).get(str(rid)) or {}
    att_wm = int(pr.get("confirmed_attempt_watermark") or 0)
    confirmed_map = pr.get("confirmed_attempts") or {}
    out: list[dict[str, Any]] = []
    for att in range(att_wm + 1, max_att + 1):
        if str(att) in confirmed_map:
            continue
        att_obj = fetch_attempt_fn(rid, att)
        if not isinstance(att_obj, dict):
            parent_meta = _build_parent_run_meta(run)
            out.append({
                "id": rid,
                "run_attempt": att,
                "path": FRESHNESS_WORKFLOW_PATH,
                "status": "completed",
                "conclusion": "failure",
                "created_at": parent_meta["created_at"],
                "updated_at": parent_meta["updated_at"],
                "_force_branch_c_reason": "attempt_api_non_object",
                "_unverifiable_api_meta": {
                    "raw_attempt_api_response": {"non_dict_type": type(att_obj).__name__, "repr": repr(att_obj)[:512]},
                    "parent_run": parent_meta,
                    "reason": "attempt_api_non_object",
                },
            })
            continue
        if att_obj.get("status") != "completed":
            continue
        # Strictly validate returned attempt identity (id, run_attempt, exact path — None forbidden!)
        ret_id = att_obj.get("id")
        ret_att = att_obj.get("run_attempt")
        ret_path = att_obj.get("path")
        identity_bad = (
            isinstance(ret_id, bool)
            or not isinstance(ret_id, int)
            or ret_id != rid
            or isinstance(ret_att, bool)
            or not isinstance(ret_att, int)
            or ret_att != att
            or ret_path != FRESHNESS_WORKFLOW_PATH
        )
        ts_bad_reason: str | None = None
        if not identity_bad:
            try:
                c_dt = _parse_dt(str(att_obj.get("created_at") or ""))
                u_dt = _parse_dt(str(att_obj.get("updated_at") or ""))
                if c_dt > u_dt:
                    ts_bad_reason = "monitor_run_created_gt_updated"
            except Exception:
                ts_bad_reason = "unparseable_attempt_timestamps"

        if identity_bad or ts_bad_reason is not None:
            reason_str = (
                f"attempt_identity_mismatch:id={ret_id!r},att={ret_att!r},path={ret_path!r}"
                if identity_bad
                else str(ts_bad_reason)
            )
            parent_meta = _build_parent_run_meta(run)
            out.append({
                "id": rid,
                "run_attempt": att,
                "path": FRESHNESS_WORKFLOW_PATH,
                "status": "completed",
                "conclusion": str(att_obj.get("conclusion") or "failure"),
                "created_at": parent_meta["created_at"],
                "updated_at": parent_meta["updated_at"],
                "_force_branch_c_reason": reason_str,
                "_unverifiable_api_meta": {
                    "raw_attempt_api_response": copy.deepcopy(att_obj),
                    "parent_run": parent_meta,
                    "reason": reason_str,
                },
            })
            continue
        att_with_parent = dict(att_obj)
        att_with_parent["_parent_run"] = run
        out.append(att_with_parent)
    return out


def _record_confirmed_attempt(
    cursor_state: dict[str, Any],
    *,
    run_id: int,
    run_attempt: int,
    classification: str,
    run_updated_at_utc: str,
) -> None:
    """Record a confirmed attempt into cursor_state.processed_runs[run_id] monotonically."""
    if classification not in {"healthy_noop", "already_stale_noop", "downgrade_confirmed"}:
        raise PolicyError(f"Invalid attempt classification: {classification!r}")
    processed = cursor_state.setdefault("processed_runs", {})
    key = str(run_id)
    entry = processed.setdefault(
        key,
        {
            "confirmed_attempt_watermark": 0,
            "confirmed_attempts": {},
            "run_latest_updated_at_utc": run_updated_at_utc,
        },
    )
    entry["confirmed_attempts"][str(run_attempt)] = classification
    # Advance confirmed_attempt_watermark monotonically across contiguous 1..k confirmed attempts
    cur_wm = int(entry.get("confirmed_attempt_watermark") or 0)
    while str(cur_wm + 1) in entry["confirmed_attempts"]:
        cur_wm += 1
    entry["confirmed_attempt_watermark"] = cur_wm
    # Refresh run_latest_updated_at_utc monotonically (never move backward)
    prev_upd = entry.get("run_latest_updated_at_utc")
    if not prev_upd or _parse_dt(run_updated_at_utc) > _parse_dt(str(prev_upd)):
        entry["run_latest_updated_at_utc"] = run_updated_at_utc


def _run_has_unconfirmed_or_incomplete(run: dict[str, Any], cursor_state: dict[str, Any]) -> bool:
    status = str(run.get("status") or "")
    if status != "completed" or status in INCOMPLETE_RUN_STATUSES:
        return True
    rid = int(run["id"])
    max_att = int(run.get("run_attempt") or 1)
    pr = (cursor_state.get("processed_runs") or {}).get(str(rid))
    if not isinstance(pr, dict):
        return True
    if int(pr.get("confirmed_attempt_watermark") or 0) < max_att:
        return True
    return False


def advance_safe_watermark(
    runs: list[dict[str, Any]],
    cursor_state: dict[str, Any],
    pending_slugs: set[str],
    now_dt: dt.datetime,
    *,
    scan_complete: bool = True,
) -> int:
    """
    Inductive safe_watermark_run_id advancement (Plan v3.7 §3.2):
    Let old_wm = safe_watermark_run_id (inductive invariant: all id <= old_wm were settled before pruning).
    Advancing to candidate > old_wm requires ALL FOUR:
      0) scan_complete is True (full paginated coverage of S(run) proven);
      1) Every run in (old_wm, candidate] is completed and has all 1..run_attempt confirmed in processed_runs;
      2) No run in the 35-day rescan window S(run) with id <= candidate is incomplete or has unconfirmed reruns;
      3) Zero pending_public_confirmation downgrades remain.
    """
    old_wm = int(cursor_state.get("safe_watermark_run_id") or 0)
    if (not scan_complete) or pending_slugs:
        return old_wm

    cutoff = now_dt - dt.timedelta(days=RESCAN_WINDOW_DAYS)
    # Condition 2 check for existing <= old_wm runs still inside 35-day S(run) window (e.g. recent reruns!)
    for r in runs:
        rid = int(r["id"])
        if rid <= old_wm and _parse_dt(str(r["updated_at"])) >= cutoff:
            if _run_has_unconfirmed_or_incomplete(r, cursor_state):
                return old_wm

    above = sorted((r for r in runs if int(r["id"]) > old_wm), key=lambda x: int(x["id"]))
    new_wm = old_wm
    for r in above:
        if _run_has_unconfirmed_or_incomplete(r, cursor_state):
            # Gap encountered (e.g. 101 still running while 102 completed) -> STOP immediately!
            break
        new_wm = int(r["id"])

    cursor_state["safe_watermark_run_id"] = new_wm
    return new_wm


def prune_processed_runs(
    cursor_state: dict[str, Any],
    now_dt: dt.datetime,
    *,
    runs: list[dict[str, Any]] | None = None,
    scan_complete: bool = True,
) -> list[str]:
    """
    Disjoint prune predicate P(run_id):
    Prune processed_runs[run_id] ONLY when:
      0) scan_complete is True (full paginated coverage proven);
      1) int(run_id) <= safe_watermark_run_id;
      2) all recorded attempts up to max(recorded, live run.run_attempt) are contiguous/confirmed
         and live run (if returned) has status == 'completed';
      3) BOTH recorded run_latest_updated_at_utc AND live run updated_at/created_at (if returned)
         are strictly older than 40 days (strictly disjoint from 35-day S(run)).
    """
    if not scan_complete:
        return []
    wm = int(cursor_state.get("safe_watermark_run_id") or 0)
    processed = cursor_state.get("processed_runs") or {}
    prune_cutoff = now_dt - dt.timedelta(days=PRUNE_AGE_DAYS)
    runs_by_id = {int(r["id"]): r for r in (runs or []) if isinstance(r, dict) and r.get("id") is not None}
    pruned: list[str] = []
    for rid_str in list(processed.keys()):
        ent = processed[rid_str]
        rid = int(rid_str)
        if rid > wm:
            continue
        confirmed = ent.get("confirmed_attempts") or {}
        max_seen = max((int(k) for k in confirmed.keys()), default=0)
        att_wm = int(ent.get("confirmed_attempt_watermark") or 0)
        if att_wm < max_seen:
            continue
        latest_upd = _parse_dt(str(ent["run_latest_updated_at_utc"]))
        if latest_upd >= prune_cutoff:
            continue
        live_run = runs_by_id.get(rid)
        if live_run is not None:
            if str(live_run.get("status") or "") != "completed":
                continue
            live_att = int(live_run.get("run_attempt") or 1)
            if att_wm < live_att:
                continue
            live_upd = _parse_dt(str(live_run["updated_at"]))
            live_cre = _parse_dt(str(live_run["created_at"]))
            if live_upd >= prune_cutoff or live_cre >= prune_cutoff:
                continue
        del processed[rid_str]
        pruned.append(rid_str)
    return sorted(pruned, key=int)


def _validate_heartbeat_payload(
    payload: Any,
    *,
    run_id: int,
    run_attempt: int,
    run_created_dt: dt.datetime,
    run_updated_dt: dt.datetime,
) -> bool:
    if not isinstance(payload, dict):
        return False
    exp_name = f"probe-heartbeat-run-{run_id}-attempt-{run_attempt}"
    if (
        payload.get("run_id") != run_id
        or payload.get("run_attempt") != run_attempt
        or payload.get("artifact_name") != exp_name
        or payload.get("exit_code") != 0
        or payload.get("probe_branch") not in {"p1_bootstrap_probe", "p1_live_probe"}
    ):
        return False
    try:
        done_dt = _parse_dt(str(payload.get("probe_completed_at_utc") or ""))
    except Exception:
        return False
    if not (run_created_dt <= done_dt <= run_updated_dt):
        return False
    per_slug = payload.get("per_slug_results")
    if not isinstance(per_slug, list) or not per_slug:
        return False
    for sr in per_slug:
        if not isinstance(sr, dict):
            return False
        cc = sr.get("camo_checks")
        if not isinstance(cc, list) or not cc or not all(isinstance(c, dict) and c.get("ok") is True for c in cc):
            return False
    return True


def _index_current_per_slug_results(psr: Any) -> dict[str, dict[str, Any]] | None:
    """
    Build the canonical slug -> current-record map from a drift report's per_slug_results.
    Shared by BOTH _validate_drift_report_payload AND prepare_downgrade_batch so historical
    rows (kind == 'history') NEVER overwrite current rows, and duplicate current rows for
    the same slug fail closed (returning None).
    """
    if not isinstance(psr, list):
        return None
    by_slug: dict[str, dict[str, Any]] = {}
    for row in psr:
        if not isinstance(row, dict):
            return None
        kind = row.get("kind")
        if kind == "history":
            h_slug = row.get("slug")
            if not isinstance(h_slug, str) or not h_slug.strip():
                return None
            continue
        if kind not in {None, "current"}:
            return None
        slug = row.get("slug")
        if not isinstance(slug, str) or not slug.strip():
            return None
        if slug in by_slug:
            # Duplicate current row for the same slug is ambiguous -> fail closed!
            return None
        by_slug[slug] = row
    return by_slug


def _validate_drift_report_payload(
    payload: Any,
    *,
    run_id: int,
    run_attempt: int,
    run_created_dt: dt.datetime,
    run_updated_dt: dt.datetime,
) -> bool:
    if not isinstance(payload, dict):
        return False
    exp_name = f"drift-report-run-{run_id}-attempt-{run_attempt}"
    if (
        payload.get("schema_version") != "redcrag-drift-report/1.0"
        or payload.get("probe_branch") != "p1_live_probe"
        or payload.get("run_id") != run_id
        or payload.get("run_attempt") != run_attempt
        or payload.get("artifact_name") != exp_name
        or payload.get("exit_code") != 10
    ):
        return False
    try:
        done_dt = _parse_dt(str(payload.get("probe_completed_at_utc") or ""))
    except Exception:
        return False
    if not (run_created_dt <= done_dt <= run_updated_dt):
        return False
    drifted = payload.get("drifted_slugs")
    pending = payload.get("pending_confirmation_slugs")
    stale_all = payload.get("stale_all_overdue")
    if (
        not isinstance(drifted, list)
        or not isinstance(pending, list)
        or not isinstance(stale_all, bool)
        or not all(isinstance(s, str) and bool(s.strip()) for s in drifted)
        or not all(isinstance(s, str) and bool(s.strip()) for s in pending)
    ):
        return False
    tconds = payload.get("trigger_conditions")
    if not isinstance(tconds, list) or not tconds or not all(isinstance(c, str) and c in CANONICAL_DRIFT_CONDITIONS for c in tconds):
        return False

    # Helper: strictly validate EVERY field's schema & enum FIRST, then verify drift signal sufficiency
    # (applies unconditionally on BOTH stale_all_overdue=True and False whenever drifted_slugs is non-empty!)
    _CANONICAL_DRIFT_STATUSES = frozenset({"HEAD_MOVED", "DRIFTED_HEAD", "UNAVAILABLE"})
    _CANONICAL_NON_DRIFT_STATUSES = frozenset({"PINNED_CURRENT", "ARCHIVE_SKIPPED"})

    def _is_valid_probe_error_status(val: Any) -> bool:
        return isinstance(val, str) and val.startswith("PROBE_ERROR:") and bool(val[len("PROBE_ERROR:"):].strip())

    def _validate_drifted_slug_evidence() -> bool:
        psr = payload.get("per_slug_results")
        if psr is not None:
            by_slug_psr = _index_current_per_slug_results(psr)
            if by_slug_psr is None:
                return False
        else:
            by_slug_psr = {}
        if not drifted:
            return True
        if not by_slug_psr:
            return False
        for s in drifted:
            ent = by_slug_psr.get(s)
            if ent is None:
                return False
            # 1) probe_status MUST be a valid canonical enum value (reject unknown statuses even if other signals exist!)
            st = ent.get("probe_status")
            status_is_drift = (st in _CANONICAL_DRIFT_STATUSES) or _is_valid_probe_error_status(st)
            status_is_non_drift = st in _CANONICAL_NON_DRIFT_STATUSES
            if not (status_is_drift or status_is_non_drift):
                return False
            # 2) new_release_tag (if present and non-null) MUST be a non-empty string
            rel_bad = False
            if "new_release_tag" in ent and ent["new_release_tag"] is not None:
                rel_tag = ent["new_release_tag"]
                if not isinstance(rel_tag, str) or not rel_tag.strip():
                    return False
                rel_bad = True
            # 3) sensitive_paths_changed (if present and non-null) MUST be a list of non-empty strings
            sens_bad = False
            if "sensitive_paths_changed" in ent and ent["sensitive_paths_changed"] is not None:
                sens = ent["sensitive_paths_changed"]
                if not isinstance(sens, list) or not all(isinstance(p, str) and bool(p.strip()) for p in sens):
                    return False
                sens_bad = len(sens) > 0
            # 4) camo_checks (if present and non-null) MUST be a list of strictly typed Camo check objects
            camo_bad = False
            if "camo_checks" in ent and ent["camo_checks"] is not None:
                cc = ent["camo_checks"]
                if not isinstance(cc, list):
                    return False
                for c in cc:
                    if (
                        not isinstance(c, dict)
                        or not isinstance(c.get("ok"), bool)
                        or not isinstance(c.get("camo_url"), str)
                        or not c["camo_url"].startswith("https://camo.githubusercontent.com/")
                    ):
                        return False
                    if c["ok"] is False:
                        camo_bad = True
            # 5) upstream_event_at_utc (if present and non-null) MUST be valid UTC <= done_dt
            if "upstream_event_at_utc" in ent and ent["upstream_event_at_utc"] is not None:
                up_raw = ent["upstream_event_at_utc"]
                if not isinstance(up_raw, str) or not up_raw.strip():
                    return False
                try:
                    if _parse_dt(up_raw) > done_dt:
                        return False
                except Exception:
                    return False
            # 6) Independently verify at least one genuine drift signal backs this slug
            if not (status_is_drift or rel_bad or sens_bad or camo_bad):
                return False
        return True

    # Validate overdue scope evidence when stale_all_overdue == True
    if stale_all:
        if "PROBE_FAILED_OR_OVERDUE" not in tconds:
            return False
        overdue_reason = str(payload.get("overdue_reason") or "").strip()
        if not overdue_reason:
            return False
        hb_st = payload.get("last_known_heartbeat_status")
        hb_val = payload.get("last_known_heartbeat_utc")
        thresh = payload.get("heartbeat_overdue_hours", 3.5)
        if isinstance(thresh, bool) or not isinstance(thresh, (int, float)) or not (3.5 <= float(thresh) <= 6.0):
            return False
        overdue_proved = False
        if hb_st == "missing_or_unreadable" and hb_val is None:
            overdue_proved = True
        elif hb_st == "present" and isinstance(hb_val, str):
            try:
                hb_dt = _parse_dt(hb_val)
                if hb_dt <= done_dt and ((done_dt - hb_dt).total_seconds() / 3600.0) >= float(thresh):
                    overdue_proved = True
            except Exception:
                return False
        if not overdue_proved and overdue_reason == "upstream_probe_error":
            cur_psr = _index_current_per_slug_results(payload.get("per_slug_results"))
            if cur_psr is not None and any(
                _is_valid_probe_error_status(r.get("probe_status")) or r.get("probe_status") == "UNAVAILABLE"
                for r in cur_psr.values()
            ):
                overdue_proved = True
        if not overdue_proved:
            return False
        if not _validate_drifted_slug_evidence():
            return False
    else:
        if not drifted and not pending:
            return False
        if not _validate_drifted_slug_evidence():
            return False
    return True


def classify_completed_attempt(
    attempt_run: dict[str, Any],
    artifacts: list[dict[str, Any]],
    download_json_fn: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> tuple[str, dict[str, Any] | None, str]:
    """
    Exhaustive disjoint partition A ∪ B ∪ C over ALL completed attempts:
      - Branch A ("branch_a_healthy"):
          valid identity/exact path/timestamps AND conclusion == "success"
          AND valid probe-heartbeat-run-<id>-attempt-<att>
          AND NO drift-report-run-<id>-attempt-<att> artifact exists.
      - Branch B ("branch_b_drift_report"):
          valid identity/exact path/timestamps AND valid drift-report-run-<id>-attempt-<att>
          AND NO valid probe-heartbeat artifact.
      - Branch C ("branch_c_fallback" = ¬(A ∪ B)):
          EVERY other completed attempt, explicitly including missing/mismatched path, identity mismatch,
          reversed timestamps, conclusion == "success" with empty artifacts, missing/corrupt/mismatched
          artifacts, or conflicting A+B artifacts.
    Returns (branch_name, parsed_payload_or_none, reason_detail).
    """
    if attempt_run.get("_force_branch_c_reason"):
        return "branch_c_fallback", None, str(attempt_run["_force_branch_c_reason"])
    if attempt_run.get("path") != FRESHNESS_WORKFLOW_PATH:
        return "branch_c_fallback", None, f"unexpected_workflow_path:{attempt_run.get('path')!r}"
    run_id = attempt_run.get("id")
    run_att = attempt_run.get("run_attempt")
    if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0 or isinstance(run_att, bool) or not isinstance(run_att, int) or run_att < 1:
        return "branch_c_fallback", None, "invalid_attempt_id_or_number"
    try:
        created_dt = _parse_dt(str(attempt_run["created_at"]))
        updated_dt = _parse_dt(str(attempt_run["updated_at"]))
    except Exception:
        return "branch_c_fallback", None, "unparseable_attempt_timestamps"
    if created_dt > updated_dt:
        return "branch_c_fallback", None, "monitor_run_created_gt_updated"

    hb_name = f"probe-heartbeat-run-{run_id}-attempt-{run_att}"
    dr_name = f"drift-report-run-{run_id}-attempt-{run_att}"
    hb_arts = [a for a in artifacts if a.get("name") == hb_name and a.get("expired") is not True]
    dr_arts = [a for a in artifacts if a.get("name") == dr_name and a.get("expired") is not True]
    any_dr_art_present = any(a.get("name") == dr_name for a in artifacts)

    hb_valid: dict[str, Any] | None = None
    dr_valid: dict[str, Any] | None = None
    if len(hb_arts) == 1:
        try:
            cand_hb = download_json_fn(hb_arts[0])
            if _validate_heartbeat_payload(cand_hb, run_id=run_id, run_attempt=run_att, run_created_dt=created_dt, run_updated_dt=updated_dt):
                hb_valid = cand_hb
        except Exception:
            hb_valid = None
    if len(dr_arts) == 1:
        try:
            cand_dr = download_json_fn(dr_arts[0])
            if _validate_drift_report_payload(cand_dr, run_id=run_id, run_attempt=run_att, run_created_dt=created_dt, run_updated_dt=updated_dt):
                dr_valid = cand_dr
        except Exception:
            dr_valid = None

    # Conflicting both valid heartbeat and valid drift report -> Branch C
    if hb_valid is not None and dr_valid is not None:
        return "branch_c_fallback", None, "conflicting_heartbeat_and_drift_report"

    # Branch A
    if attempt_run.get("conclusion") == "success" and hb_valid is not None and not any_dr_art_present:
        return "branch_a_healthy", hb_valid, "healthy_probe_heartbeat"

    # Branch B
    if dr_valid is not None and hb_valid is None:
        return "branch_b_drift_report", dr_valid, "valid_scoped_drift_report"

    # Branch C = ¬(A ∪ B)
    return "branch_c_fallback", None, "missing_or_corrupt_probe_report"


def assert_downgrade_only_invariants(
    before_index: dict[str, Any],
    after_index: dict[str, Any],
    *,
    allowed_changed_slugs: set[str],
) -> None:
    """
    Hard downgrade-only gate using an EXACT ALLOWLIST of mutable keys:
    aborts immediately on ANY mutation outside ALLOWED_DOWNGRADE_RECORD_KEYS /
    ALLOWED_DOWNGRADE_OVERLAY_KEYS (protecting notary_attestation, notary_signature_b64,
    official_stars, scores, dimensions, evidence hashes, historical_records, and all healthy repos).
    """
    before_top = {k: v for k, v in before_index.items() if k != "records"}
    after_top = {k: v for k, v in after_index.items() if k != "records"}
    if before_top != after_top:
        changed_top = sorted(k for k in set(before_top) | set(after_top) if before_top.get(k) != after_top.get(k))
        raise PolicyError(f"Downgrade-only violation: top-level index keys mutated: {changed_top}")

    before_recs = {str(r["slug"]): r for r in (before_index.get("records") or [])}
    after_recs = {str(r["slug"]): r for r in (after_index.get("records") or [])}
    if set(before_recs.keys()) != set(after_recs.keys()):
        raise PolicyError("Downgrade-only violation: active record slug set changed")

    for slug, b_rec in before_recs.items():
        a_rec = after_recs[slug]
        if slug not in allowed_changed_slugs:
            if a_rec != b_rec:
                raise PolicyError(f"Downgrade-only violation: healthy/untargeted record {slug!r} was mutated")
            continue
        if b_rec.get("rating_mode") != "rated":
            raise PolicyError(f"Downgrade-only violation: attempted to mutate non-rated record {slug!r}")
        # Exact allowlist check on EVERY record key (including nested notary_attestation, etc.)
        all_rec_keys = set(b_rec.keys()) | set(a_rec.keys())
        for fk in sorted(all_rec_keys):
            if fk in ALLOWED_DOWNGRADE_RECORD_KEYS:
                continue
            if (fk in b_rec) != (fk in a_rec) or a_rec.get(fk) != b_rec.get(fk):
                raise PolicyError(f"Downgrade-only violation: immutable record field {fk!r} mutated on {slug!r}")

        # Exact allowlist check on EVERY lifecycle_overlay key
        b_ov = b_rec.get("lifecycle_overlay") or {}
        a_ov = a_rec.get("lifecycle_overlay") or {}
        if not isinstance(b_ov, dict) or not isinstance(a_ov, dict):
            raise PolicyError(f"Downgrade-only violation: invalid lifecycle_overlay on {slug!r}")
        for ok in sorted(set(b_ov.keys()) | set(a_ov.keys())):
            if ok in ALLOWED_DOWNGRADE_OVERLAY_KEYS:
                continue
            if (ok in b_ov) != (ok in a_ov) or a_ov.get(ok) != b_ov.get(ok):
                raise PolicyError(f"Downgrade-only violation: immutable lifecycle_overlay field {ok!r} mutated on {slug!r}")

        b_op = b_ov.get("operational_state")
        a_op = a_ov.get("operational_state")
        if b_op not in {"live_monitored", "stale"}:
            raise PolicyError(f"Downgrade-only violation: cannot downgrade from state {b_op!r} on {slug!r}")
        if a_op != "stale" or a_rec.get("freshness_state") != "stale":
            raise PolicyError(f"Downgrade-only violation: target state must be 'stale', got {a_op!r} on {slug!r}")
        # Monotonic earliest SLA start: never move later!
        b_sla = b_rec.get("sla_clock_start_utc")
        a_sla = a_rec.get("sla_clock_start_utc")
        if not a_sla:
            raise PolicyError(f"Downgrade-only violation: missing sla_clock_start_utc on {slug!r}")
        if b_sla and _parse_dt(str(a_sla)) > _parse_dt(str(b_sla)):
            raise PolicyError(f"Downgrade-only violation: sla_clock_start_utc moved later on {slug!r}: {b_sla} -> {a_sla}")


def _build_monitor_run_meta(attempt_run: dict[str, Any]) -> dict[str, Any]:
    """Validate and preserve exact single-attempt API metadata verbatim (never sorting/fabricating timestamps)."""
    if attempt_run.get("path") != FRESHNESS_WORKFLOW_PATH:
        raise PolicyError(f"Single-attempt monitor_run.path mismatch: {attempt_run.get('path')!r}")
    c_dt = _parse_dt(str(attempt_run["created_at"]))
    u_dt = _parse_dt(str(attempt_run["updated_at"]))
    if c_dt > u_dt:
        raise PolicyError("Refusing to fabricate monitor_run from reversed attempt timestamps (created_at > updated_at)")
    return {
        "id": int(attempt_run["id"]),
        "run_attempt": int(attempt_run["run_attempt"]),
        "path": FRESHNESS_WORKFLOW_PATH,
        "status": str(attempt_run["status"]),
        "conclusion": attempt_run.get("conclusion"),
        "created_at": fmt_utc(c_dt),
        "updated_at": fmt_utc(u_dt),
    }


def _lookup_existing_min_earliest(
    *,
    rec: dict[str, Any],
    monitoring_git_dir: Path | None,
    drift_events_path: Path,
) -> dt.datetime | None:
    times: list[dt.datetime] = []
    if rec.get("sla_clock_start_utc"):
        times.append(_parse_dt(str(rec["sla_clock_start_utc"])))
    ov = rec.get("lifecycle_overlay") or {}
    if ov.get("drift_detected_at_utc"):
        times.append(_parse_dt(str(ov["drift_detected_at_utc"])))
    if monitoring_git_dir is not None and drift_events_path.exists():
        g_min = compute_min_earliest_drift_utc(
            repo=str(rec["repo"]),
            commit_sha=str(rec.get("commit_sha") or rec.get("tested_commit_sha")),
            monitoring_git_dir=monitoring_git_dir,
            workspace_drift_events_path=drift_events_path,
        )
        if g_min is not None:
            times.append(g_min)
    elif drift_events_path.exists():
        for ln in read_bytes_nofollow(drift_events_path).decode("utf-8").splitlines():
            s = ln.strip()
            if not s:
                continue
            row = loads_strict_json(s, label="drift-events.jsonl")
            if row.get("repo") == rec.get("repo") and row.get("pinned_commit_sha", row.get("commit_sha")) == (
                rec.get("commit_sha") or rec.get("tested_commit_sha")
            ):
                for ts_k in ("drift_detected_at_utc", "detected_at_utc"):
                    if row.get(ts_k):
                        times.append(_parse_dt(str(row[ts_k])))
    return min(times) if times else None


def _get_pending_slugs(overlay: dict[str, Any]) -> set[str]:
    latest: dict[str, str] = {}
    for d in overlay.get("downgrades") or []:
        if isinstance(d, dict) and d.get("slug"):
            latest[str(d["slug"])] = str(d.get("public_confirmation_state") or "")
    return {s for s, st in latest.items() if st == "pending_public_confirmation"}


@contextlib.contextmanager
def _exclusive_overlay_mutex(overlay_path: Path):
    """
    Acquire an exclusive flock on overlay_path's parent directory FD (O_RDONLY | O_DIRECTORY | O_NOFOLLOW).
    Because the parent directory inode NEVER changes across atomic os.replace() of overlay_path,
    all supported overlay writers (prepare_downgrade_batch and confirm_settled_batch) remain strictly
    serialized across file replacement without leaving any stray .lock files in ratings/.
    """
    if overlay_path.is_symlink():
        raise PolicyError(f"Symlink prohibited for overlay_path: {overlay_path}")
    parent = overlay_path.parent
    if parent.is_symlink():
        raise PolicyError(f"Symlink prohibited for overlay_path parent directory: {parent}")
    parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise PolicyError(f"Symlink prohibited for overlay_path parent directory: {parent}")
    dir_fd = os.open(os.fspath(parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        yield dir_fd
    finally:
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
        finally:
            os.close(dir_fd)


def _atomic_write_nofollow_bytes(
    target_path: Path,
    data: bytes,
    *,
    dir_fd: int | None = None,
    verify_before_replace: Callable[[], None] | None = None,
) -> None:
    """
    Write bytes to a sibling O_CREAT|O_EXCL|O_NOFOLLOW temp file, flush & fsync it FIRST,
    run optional verify_before_replace() immediately prior to commit (zero slow I/O between
    verification and os.replace), then atomically replace target_path and best-effort fsync dir_fd.
    """
    if target_path.is_symlink():
        raise PolicyError(f"Symlink prohibited for target_path: {target_path}")
    tmp_path = target_path.parent / f".{target_path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}"
    tmp_fd = os.open(os.fspath(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(tmp_fd, "wb") as tf:
            tf.write(data)
            tf.flush()
            os.fsync(tf.fileno())
        if verify_before_replace is not None:
            verify_before_replace()
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    if dir_fd is not None:
        try:
            os.fsync(dir_fd)
        except OSError:
            pass


def prepare_downgrade_batch(
    *,
    repo_root: Path,
    interop_root: Path,
    index_path: Path,
    overlay_path: Path,
    drift_events_path: Path,
    baseline_attestation_sha256: str,
    runs: list[dict[str, Any]],
    fetch_attempt_fn: Callable[[int, int], dict[str, Any]],
    list_artifacts_fn: Callable[[int], list[dict[str, Any]]],
    download_json_fn: Callable[[dict[str, Any]], dict[str, Any] | None],
    monitoring_git_dir: Path | None = None,
    last_known_heartbeat: tuple[str, str | None] = ("missing_or_unreadable", None),
    now_override: dt.datetime | None = None,
    scan_complete: bool = True,
    p1_activation_min_run_id: int = 0,
    p1_activation_utc: str | None = None,
) -> dict[str, Any]:
    """
    Step 1 of the 4-step workflow (serialized under the shared parent-directory overlay mutex):
    - Strictly scopes scans to P1-live runs AFTER the signed P1 activation boundary
      (p1_activation_min_run_id / p1_activation_utc), so pre-P1 bootstrap failures never
      trigger false Branch C downgrades upon launch;
    - Scans all unconfirmed completed attempts in S(run) in ascending (run_id, run_attempt) order;
    - Partitions each attempt via exhaustive A ∪ B ∪ C;
    - Produces either:
        * action == "NOOP_ZERO_WRITE" (100% pure Branch A < 36, zero pending -> writes NOTHING);
        * action == "CURSOR_CHECKPOINT_ONLY" (zero real changes/pending, but >= 36 Branch A or
          any already_stale_noop -> atomically writes ONLY cursor_state update to overlay_path);
        * action == "DEPLOY_AND_CONFIRM" (real live->stale or backfill_earlier_drift or pending
          confirmation -> atomically writes pending overlay + immutable snapshots + drift-events.jsonl +
          updated index.json, WITHOUT marking triggering attempts confirmed or advancing watermark).
    """
    with _exclusive_overlay_mutex(overlay_path) as dir_fd:
        return _prepare_downgrade_batch_locked(
            dir_fd=dir_fd,
            repo_root=repo_root,
            interop_root=interop_root,
            index_path=index_path,
            overlay_path=overlay_path,
            drift_events_path=drift_events_path,
            baseline_attestation_sha256=baseline_attestation_sha256,
            runs=runs,
            fetch_attempt_fn=fetch_attempt_fn,
            list_artifacts_fn=list_artifacts_fn,
            download_json_fn=download_json_fn,
            monitoring_git_dir=monitoring_git_dir,
            last_known_heartbeat=last_known_heartbeat,
            now_override=now_override,
            scan_complete=scan_complete,
            p1_activation_min_run_id=p1_activation_min_run_id,
            p1_activation_utc=p1_activation_utc,
        )


def _prepare_downgrade_batch_locked(
    *,
    dir_fd: int,
    repo_root: Path,
    interop_root: Path,
    index_path: Path,
    overlay_path: Path,
    drift_events_path: Path,
    baseline_attestation_sha256: str,
    runs: list[dict[str, Any]],
    fetch_attempt_fn: Callable[[int, int], dict[str, Any]],
    list_artifacts_fn: Callable[[int], list[dict[str, Any]]],
    download_json_fn: Callable[[dict[str, Any]], dict[str, Any] | None],
    monitoring_git_dir: Path | None = None,
    last_known_heartbeat: tuple[str, str | None] = ("missing_or_unreadable", None),
    now_override: dt.datetime | None = None,
    scan_complete: bool = True,
    p1_activation_min_run_id: int = 0,
    p1_activation_utc: str | None = None,
) -> dict[str, Any]:
    now_dt = (now_override or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    now_utc = fmt_utc(now_dt)

    before_index_bytes = read_bytes_nofollow(index_path)
    before_index = loads_strict_json(before_index_bytes.decode("utf-8"), label="ratings/index.json")
    after_index = copy.deepcopy(before_index)
    if after_index.get("release_phase") != "p1_live_monitored":
        return {"action": "NOOP_ZERO_WRITE", "reason": "not_p1_live_monitored", "changed_slugs": []}

    if overlay_path.exists():
        overlay = loads_strict_json(read_bytes_nofollow(overlay_path).decode("utf-8"), label="downgrade-state-overlay.json")
    else:
        overlay = default_overlay(
            baseline_attestation_sha256,
            p1_activation_min_run_id=p1_activation_min_run_id,
            p1_activation_utc=p1_activation_utc,
        )
    if overlay.get("baseline_release_attestation_sha256") != baseline_attestation_sha256:
        raise PolicyError("downgrade-state-overlay.baseline_release_attestation_sha256 mismatch")
    cs = _ensure_cursor_state(overlay)
    eff_min_run_id = max(int(p1_activation_min_run_id or 0), int(overlay.get("p1_activation_min_run_id") or 0))
    eff_min_created = p1_activation_utc or overlay.get("p1_activation_utc")
    if eff_min_run_id > 0:
        overlay["p1_activation_min_run_id"] = eff_min_run_id
        if int(cs.get("safe_watermark_run_id") or 0) < eff_min_run_id:
            cs["safe_watermark_run_id"] = eff_min_run_id
    if eff_min_created:
        overlay["p1_activation_utc"] = eff_min_created

    p1_runs = _filter_p1_scoped_runs(runs, min_run_id=eff_min_run_id, min_created_at_utc=eff_min_created)
    selected_runs = select_runs_for_rescan(
        p1_runs,
        cs,
        now_dt,
        min_run_id=eff_min_run_id,
        min_created_at_utc=eff_min_created,
    )
    unconfirmed_attempts: list[dict[str, Any]] = []
    for run in selected_runs:
        unconfirmed_attempts.extend(enumerate_unconfirmed_attempts(run, cs, fetch_attempt_fn))
    unconfirmed_attempts.sort(key=lambda a: (int(a["id"]), int(a["run_attempt"])))

    rated_by_slug = {
        str(r["slug"]): r
        for r in (after_index.get("records") or [])
        if isinstance(r, dict) and r.get("rating_mode") == "rated"
    }
    preexisting_pending = _get_pending_slugs(overlay)

    snapshots_dir = interop_root / "ratings" / "drift-snapshots"
    pending_writes_snapshots: dict[Path, bytes] = {}
    new_drift_event_lines: list[str] = []
    changed_slugs: set[str] = set()
    real_changes: list[dict[str, Any]] = []
    batch_attempt_records: list[dict[str, Any]] = []
    effective_scan_complete = bool(scan_complete)
    incomplete_artifact_runs: list[int] = []

    hb_status_global, hb_utc_global = last_known_heartbeat
    if hb_status_global not in HEARTBEAT_STATUS_VALUES:
        hb_status_global, hb_utc_global = "missing_or_unreadable", None
    if hb_status_global == "missing_or_unreadable":
        hb_utc_global = None

    for att in unconfirmed_attempts:
        rid = int(att["id"])
        ratt = int(att["run_attempt"])
        run_upd_utc = str(att["updated_at"])
        arts_res = list_artifacts_fn(rid)
        if isinstance(arts_res, tuple) and len(arts_res) == 2:
            arts, arts_complete = arts_res[0], bool(arts_res[1])
        else:
            arts, arts_complete = arts_res, True
        if not arts_complete:
            # Artifact pagination hit cap before exhaustion: do NOT misclassify as missing report
            # and do NOT confirm/advance watermark/prune!
            effective_scan_complete = False
            if rid not in incomplete_artifact_runs:
                incomplete_artifact_runs.append(rid)
            continue
        branch, payload, reason_detail = classify_completed_attempt(att, arts, download_json_fn)

        if branch == "branch_a_healthy":
            batch_attempt_records.append({
                "run_id": rid,
                "run_attempt": ratt,
                "branch": branch,
                "classification": "healthy_noop",
                "run_updated_at_utc": run_upd_utc,
            })
            continue

        # Determine target slugs and timestamps for Branch B vs Branch C
        unverifiable_api_meta: dict[str, Any] | None = None
        if branch == "branch_b_drift_report":
            if payload is None:
                raise PolicyError("Internal error: Branch B missing validated drift report payload")
            if payload.get("stale_all_overdue") is True:
                target_slugs = sorted(rated_by_slug.keys())
            else:
                raw_targets = set(payload.get("drifted_slugs") or []) | set(payload.get("pending_confirmation_slugs") or [])
                target_slugs = sorted(s for s in raw_targets if s in rated_by_slug)
            det_utc = str(payload["probe_completed_at_utc"])
            det_dt = _parse_dt(det_utc)
            snap_src_kind = "probe_drift_report"
            psr_raw = payload.get("per_slug_results")
            if psr_raw is not None:
                indexed_psr = _index_current_per_slug_results(psr_raw)
                if indexed_psr is None:
                    raise PolicyError("Internal error: validated Branch B report failed current per_slug_results indexing")
                per_slug_map = indexed_psr
            else:
                per_slug_map = {}
        else:
            # Branch C: Fail-Closed full downgrade of ALL active rated repos
            target_slugs = sorted(rated_by_slug.keys())
            snap_src_kind = "missing_or_corrupt_probe_fallback"
            per_slug_map = {}
            unverifiable_api_meta = att.get("_unverifiable_api_meta")
            if unverifiable_api_meta is not None:
                det_utc = str(unverifiable_api_meta["parent_run"]["updated_at"])
                det_dt = _parse_dt(det_utc)
            else:
                mrun_norm = _build_monitor_run_meta(att)
                det_utc = mrun_norm["updated_at"]
                det_dt = _parse_dt(det_utc)

        attempt_caused_real_change = False
        attempt_touched_pending = False

        for slug in target_slugs:
            rec = rated_by_slug[slug]
            ov = rec.get("lifecycle_overlay") or {}
            cur_op = ov.get("operational_state")
            if cur_op == "revoked":
                continue

            existing_min = _lookup_existing_min_earliest(
                rec=rec,
                monitoring_git_dir=monitoring_git_dir,
                drift_events_path=drift_events_path,
            )
            # Also consider any earlier changes queued in this same batch!
            for prev_ch in real_changes:
                if prev_ch["slug"] == slug:
                    prev_e = _parse_dt(prev_ch["earliest_utc"])
                    existing_min = prev_e if existing_min is None else min(existing_min, prev_e)

            # Earliest verifiable drift timestamp: for Branch B, include upstream_event_at_utc <= det_dt
            # so SLA clock start NEVER under-counts upstream-drift-to-probe delay!
            up_ev_utc = det_utc
            effective_drift_dt = det_dt
            if snap_src_kind == "probe_drift_report":
                sr = per_slug_map.get(slug) or {}
                up_ev_raw = sr.get("upstream_event_at_utc")
                if isinstance(up_ev_raw, str) and up_ev_raw.strip():
                    up_ev_dt = min(_parse_dt(up_ev_raw), det_dt)
                    up_ev_utc = fmt_utc(up_ev_dt)
                    effective_drift_dt = up_ev_dt

            if cur_op == "live_monitored":
                transition_kind = "live_to_stale"
                target_earliest_dt = effective_drift_dt if existing_min is None else min(existing_min, effective_drift_dt)
            elif cur_op == "stale":
                if existing_min is not None and effective_drift_dt < existing_min:
                    transition_kind = "backfill_earlier_drift"
                    target_earliest_dt = effective_drift_dt
                else:
                    # effective_drift_dt >= existing_min: already stale!
                    if slug in preexisting_pending or slug in changed_slugs:
                        # Reuse existing snapshot & timestamps verbatim; do NOT duplicate drift-events.jsonl!
                        attempt_touched_pending = True
                    continue
            else:
                continue

            target_earliest_utc = fmt_utc(target_earliest_dt)
            upd_dt = max(now_dt, det_dt)
            upd_utc = fmt_utc(upd_dt)

            snap_rel_interop = f"ratings/drift-snapshots/{slug}-run-{rid}-attempt-{ratt}.json"
            snap_abs = interop_root / snap_rel_interop
            snap_repo_rel = snap_abs.resolve().relative_to(repo_root.resolve()).as_posix()

            if snap_src_kind == "probe_drift_report":
                mrun_meta = _build_monitor_run_meta(att)
                raw_source_payload: dict[str, Any] = {
                    "monitor_run": mrun_meta,
                    "probe_completed_at_utc": det_utc,
                    "upstream_event_at_utc": up_ev_utc,
                    "probe_artifact_name": f"drift-report-run-{rid}-attempt-{ratt}",
                    "trigger_conditions": list((payload or {}).get("trigger_conditions") or []),
                }
            else:
                # Branch C: nullable heartbeat (NEVER fabricate a heartbeat timestamp after det_dt)
                hb_st = hb_status_global
                hb_v = hb_utc_global
                if hb_st == "present" and hb_v is not None and _parse_dt(hb_v) > det_dt:
                    hb_st = "missing_or_unreadable"
                    hb_v = None
                if unverifiable_api_meta is not None:
                    # Distinct evidence-missing branch preserving untouched raw API response without fabricating monitor_run
                    raw_source_payload = {
                        "fallback_reason": "unverifiable_attempt_api_metadata",
                        "fallback_detail": reason_detail,
                        "raw_attempt_api_response": unverifiable_api_meta["raw_attempt_api_response"],
                        "parent_run": unverifiable_api_meta["parent_run"],
                        "last_known_heartbeat_status": hb_st,
                        "last_known_heartbeat_utc": hb_v if hb_st == "present" else None,
                    }
                else:
                    mrun_meta = _build_monitor_run_meta(att)
                    raw_source_payload = {
                        "monitor_run": mrun_meta,
                        "fallback_reason": "missing_or_corrupt_probe_report",
                        "fallback_detail": reason_detail,
                        "last_known_heartbeat_status": hb_st,
                        "last_known_heartbeat_utc": hb_v if hb_st == "present" else None,
                    }

            snap_obj = {
                "schema_version": "redcrag-drift-snapshot/2.0",
                "snapshot_source_kind": snap_src_kind,
                "transition_kind": transition_kind,
                "slug": slug,
                "id": rec["id"],
                "repo": rec["repo"],
                "pinned_commit_sha": rec.get("commit_sha") or rec.get("tested_commit_sha"),
                "detected_event": "stale",
                "detected_at_utc": det_utc,
                "earliest_known_detected_at_utc": target_earliest_utc,
                "raw_source_payload": raw_source_payload,
            }
            # Validate snapshot against canonical policy validator BEFORE writing a single byte!
            validate_stale_drift_snapshot_obj(
                snap_obj,
                expected_repo=str(rec["repo"]),
                expected_commit_sha=str(rec.get("commit_sha") or rec.get("tested_commit_sha") or ""),
                label=f"{slug}-run-{rid}-att-{ratt}",
            )
            snap_bytes = canonical_json_bytes_pretty(snap_obj)
            snap_sha = sha256_hex(snap_bytes)

            # Append-only immutability: NEVER overwrite an existing snapshot with different bytes!
            if snap_abs.exists() and read_bytes_nofollow(snap_abs) != snap_bytes:
                raise PolicyError(f"Refusing to overwrite existing immutable snapshot: {snap_repo_rel}")
            pending_writes_snapshots[snap_abs] = snap_bytes

            ev_row = {
                "schema_version": "redcrag-drift-event/1.0",
                "slug": slug,
                "id": rec["id"],
                "repo": rec["repo"],
                "pinned_commit_sha": rec.get("commit_sha") or rec.get("tested_commit_sha"),
                "detected_event": "stale",
                "transition_kind": transition_kind,
                "snapshot_source_kind": snap_src_kind,
                "detected_at_utc": det_utc,
                "drift_detected_at_utc": target_earliest_utc,
                "monitor_run_id": rid,
                "monitor_run_attempt": ratt,
                "drift_evidence_snapshot_path": snap_repo_rel,
                "drift_evidence_snapshot_sha256": snap_sha,
            }
            new_drift_event_lines.append(json.dumps(ev_row, sort_keys=True, ensure_ascii=False))

            # Apply monotonic mutation to in-memory after_index
            rec["freshness_state"] = "stale"
            rec["sla_clock_start_utc"] = target_earliest_utc
            ov["operational_state"] = "stale"
            ov["drift_detected_at_utc"] = target_earliest_utc
            ov["updated_at_utc"] = upd_utc
            ov["drift_evidence_snapshot_path"] = snap_repo_rel
            ov["drift_evidence_snapshot_sha256"] = snap_sha
            rec["lifecycle_overlay"] = ov

            overlay.setdefault("downgrades", []).append({
                "slug": slug,
                "id": rec["id"],
                "target_state": "stale",
                "transition_kind": transition_kind,
                "snapshot_source_kind": snap_src_kind,
                "source_run_id": rid,
                "source_run_attempt": ratt,
                "drift_detected_at_utc": target_earliest_utc,
                "sla_clock_start_utc": target_earliest_utc,
                "updated_at_utc": upd_utc,
                "drift_evidence_snapshot_path": snap_repo_rel,
                "drift_evidence_snapshot_sha256": snap_sha,
                "public_confirmation_state": "pending_public_confirmation",
                "confirmed_at_utc": None,
            })
            changed_slugs.add(slug)
            real_changes.append({
                "slug": slug,
                "transition_kind": transition_kind,
                "earliest_utc": target_earliest_utc,
                "snapshot_path": snap_repo_rel,
                "snapshot_sha256": snap_sha,
            })
            attempt_caused_real_change = True

        if attempt_caused_real_change or attempt_touched_pending:
            cls = "downgrade_confirmed"
        else:
            cls = "already_stale_noop"
        batch_attempt_records.append({
            "run_id": rid,
            "run_attempt": ratt,
            "branch": branch,
            "classification": cls,
            "run_updated_at_utc": run_upd_utc,
        })

    # Hard downgrade-only assertion BEFORE writing a single byte!
    assert_downgrade_only_invariants(before_index, after_index, allowed_changed_slugs=changed_slugs)

    pending_after = _get_pending_slugs(overlay)
    has_real_or_pending = bool(real_changes or pending_after)

    if not has_real_or_pending:
        healthy_count = sum(1 for x in batch_attempt_records if x["classification"] == "healthy_noop")
        already_stale_count = sum(1 for x in batch_attempt_records if x["classification"] == "already_stale_noop")

        if already_stale_count > 0 or healthy_count >= HEALTHY_NOOP_CHECKPOINT_THRESHOLD:
            # Pure cursor_state checkpoint: ZERO changes to index.json, site, badges, or Pages deploy!
            for rec_att in batch_attempt_records:
                _record_confirmed_attempt(
                    cs,
                    run_id=rec_att["run_id"],
                    run_attempt=rec_att["run_attempt"],
                    classification=rec_att["classification"],
                    run_updated_at_utc=rec_att["run_updated_at_utc"],
                )
            new_wm = advance_safe_watermark(p1_runs, cs, set(), now_dt, scan_complete=effective_scan_complete)
            pruned = prune_processed_runs(cs, now_dt, runs=p1_runs, scan_complete=effective_scan_complete)
            _atomic_write_nofollow_bytes(overlay_path, canonical_json_bytes_pretty(overlay), dir_fd=dir_fd)
            return {
                "action": "CURSOR_CHECKPOINT_ONLY",
                "recorded_attempts": len(batch_attempt_records),
                "healthy_noop_count": healthy_count,
                "already_stale_noop_count": already_stale_count,
                "safe_watermark_run_id": new_wm,
                "pruned_runs": pruned,
                "scan_complete": effective_scan_complete,
                "incomplete_artifact_runs": sorted(incomplete_artifact_runs),
                "changed_slugs": [],
                "pending_slugs": [],
            }
        # Pure Branch A < 36 -> ZERO file writes!
        return {
            "action": "NOOP_ZERO_WRITE",
            "unconfirmed_healthy_count": healthy_count,
            "safe_watermark_run_id": int(cs.get("safe_watermark_run_id") or 0),
            "scan_complete": effective_scan_complete,
            "incomplete_artifact_runs": sorted(incomplete_artifact_runs),
            "changed_slugs": [],
            "pending_slugs": [],
        }

    # DEPLOY_AND_CONFIRM Step 1: persist pending overlay + immutable snapshots + drift-events + updated index.json.
    # Crucially: DO NOT mark triggering attempts confirmed in cursor_state and DO NOT advance safe_watermark_run_id yet!
    snapshots_dir.mkdir(parents=True, exist_ok=True)
    for sp, sb in sorted(pending_writes_snapshots.items()):
        if not sp.exists():
            sp.write_bytes(sb)
    if new_drift_event_lines:
        drift_events_path.parent.mkdir(parents=True, exist_ok=True)
        existing_de = drift_events_path.read_text(encoding="utf-8") if drift_events_path.exists() else ""
        prefix_nl = "" if (not existing_de or existing_de.endswith("\n")) else "\n"
        with drift_events_path.open("a", encoding="utf-8") as df:
            df.write(prefix_nl + "\n".join(new_drift_event_lines) + "\n")
    if real_changes:
        _atomic_write_nofollow_bytes(
            index_path,
            canonical_json_bytes_pretty(after_index),
            dir_fd=(dir_fd if index_path.parent == overlay_path.parent else None),
        )
    _atomic_write_nofollow_bytes(overlay_path, canonical_json_bytes_pretty(overlay), dir_fd=dir_fd)

    return {
        "action": "DEPLOY_AND_CONFIRM",
        "real_changes": real_changes,
        "changed_slugs": sorted(changed_slugs),
        "pending_slugs": sorted(pending_after),
        "deferred_attempts": batch_attempt_records,
        "safe_watermark_run_id": int(cs.get("safe_watermark_run_id") or 0),
        "scan_complete": effective_scan_complete,
        "incomplete_artifact_runs": sorted(incomplete_artifact_runs),
    }


def verify_public_and_camo_downgrade_readback(
    *,
    index_data: dict[str, Any],
    inventory_data: dict[str, Any],
    overlay: dict[str, Any],
    site_root_dir: Path,
    retry_attempts: int = 3,
    retry_sleep_seconds: float = 60.0,
    http_get_fn: Callable[[str], tuple[int, bytes]] = http_get_bytes,
    http_purge_fn: Callable[[str], tuple[int, bytes]] = http_purge,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[bool, list[dict[str, Any]]]:
    """
    Step 3 of the 4-step workflow:
    Independently verify ALL public surfaces against expected rebuilt bytes before confirming:
      1) Public ratings/index.json (exact SHA-256 + stale / sla_clock_start_utc / drift_evidence_snapshot_sha256)
      2) Public homepage index.html (exact SHA-256 — refreshed catalog_lite_sha256 & ledger!)
      3) Public derived exports: ratings/catalog-lite.json (exact SHA-256 + stale),
         ratings/modified.csv (exact SHA-256), ratings/all.jsonl.gz (exact SHA-256)
      4) Per pending slug: ratings/badges/<slug>.svg (zero-star + exact SHA-256),
         projects/<slug>/index.html (exact SHA-256 + zero stars + exact SLA & snapshot path/SHA fields),
         projects/<slug>/record.json (exact SHA-256 + stale / SLA / snapshot fields),
         projects/<slug>/fdo-header.json (exact SHA-256), and ALL registered Camo URLs (zero-star + exact SHA-256).
    """
    pending_slugs = sorted(_get_pending_slugs(overlay))
    if not pending_slugs:
        return True, []

    site_origin = str(inventory_data.get("site_origin") or "").rstrip("/")
    entries = inventory_data.get("entries") or {}
    rec_by_slug = {str(r["slug"]): r for r in (index_data.get("records") or []) if isinstance(r, dict)}
    last_details: list[dict[str, Any]] = []

    exp_global_files: dict[str, tuple[str, str]] = {
        "ratings/index.json": (f"{site_origin}/ratings/index.json", sha256_hex(read_bytes_nofollow(site_root_dir / "ratings" / "index.json"))),
        "index.html": (f"{site_origin}/", sha256_hex(read_bytes_nofollow(site_root_dir / "index.html"))),
        "ratings/catalog-lite.json": (f"{site_origin}/ratings/catalog-lite.json", sha256_hex(read_bytes_nofollow(site_root_dir / "ratings" / "catalog-lite.json"))),
        "ratings/modified.csv": (f"{site_origin}/ratings/modified.csv", sha256_hex(read_bytes_nofollow(site_root_dir / "ratings" / "modified.csv"))),
        "ratings/all.jsonl.gz": (f"{site_origin}/ratings/all.jsonl.gz", sha256_hex(read_bytes_nofollow(site_root_dir / "ratings" / "all.jsonl.gz"))),
    }

    for attempt_idx in range(1, max(1, int(retry_attempts)) + 1):
        all_ok = True
        details: list[dict[str, Any]] = []

        pub_idx_by_slug: dict[str, dict[str, Any]] = {}
        pub_cat_by_slug: dict[str, dict[str, Any]] = {}
        global_checks: dict[str, bool] = {}

        for rel_k, (url_k, exp_sha_k) in exp_global_files.items():
            g_ok = False
            try:
                st_g, got_g = http_get_fn(url_k)
                if st_g == 200 and sha256_hex(got_g) == exp_sha_k:
                    g_ok = True
                    if rel_k == "ratings/index.json":
                        pub_idx = loads_strict_json(got_g.decode("utf-8"), label="public ratings/index.json")
                        pub_idx_by_slug = {str(r["slug"]): r for r in (pub_idx.get("records") or []) if isinstance(r, dict)}
                    elif rel_k == "ratings/catalog-lite.json":
                        pub_cat = loads_strict_json(got_g.decode("utf-8"), label="public ratings/catalog-lite.json")
                        pub_cat_by_slug = {str(r["slug"]): r for r in (pub_cat.get("records") or []) if isinstance(r, dict)}
            except Exception:
                g_ok = False
            global_checks[rel_k] = g_ok
            if not g_ok:
                all_ok = False

        for slug in pending_slugs:
            rec = rec_by_slug[slug]
            ov = rec.get("lifecycle_overlay") or {}
            exp_sla = str(rec.get("sla_clock_start_utc") or "")
            exp_snap_sha = str(ov.get("drift_evidence_snapshot_sha256") or "")
            exp_snap_path = str(ov.get("drift_evidence_snapshot_path") or "")
            ent = entries.get(slug) or {}
            b_rel = str(ent.get("badge_dest_rel_path") or f"ratings/badges/{slug}.svg")
            p_rel = str(ent.get("page_dest_rel_path") or f"projects/{slug}/index.html")
            r_rel = f"projects/{slug}/record.json"
            h_rel = f"projects/{slug}/fdo-header.json"
            exp_svg_b = read_bytes_nofollow(site_root_dir / b_rel)
            exp_svg_sha = sha256_hex(exp_svg_b)
            exp_page_b = read_bytes_nofollow(site_root_dir / p_rel)
            exp_page_sha = sha256_hex(exp_page_b)
            exp_rec_sha = sha256_hex(read_bytes_nofollow(site_root_dir / r_rel))
            exp_hdr_sha = sha256_hex(read_bytes_nofollow(site_root_dir / h_rel))

            pub_rec = pub_idx_by_slug.get(slug) or {}
            pub_ov = pub_rec.get("lifecycle_overlay") or {}
            pub_cat_rec = pub_cat_by_slug.get(slug) or {}
            idx_match = (
                global_checks.get("ratings/index.json", False)
                and pub_rec.get("freshness_state") == "stale"
                and pub_rec.get("sla_clock_start_utc") == exp_sla
                and pub_ov.get("operational_state") == "stale"
                and pub_ov.get("drift_evidence_snapshot_sha256") == exp_snap_sha
            )
            derived_match = (
                global_checks.get("index.html", False)
                and global_checks.get("ratings/catalog-lite.json", False)
                and global_checks.get("ratings/modified.csv", False)
                and global_checks.get("ratings/all.jsonl.gz", False)
                and pub_cat_rec.get("freshness_state") == "stale"
            )

            badge_ok = False
            try:
                st_b, got_b = http_get_fn(f"{site_origin}/{b_rel}")
                badge_ok = (st_b == 200 and sha256_hex(got_b) == exp_svg_sha and is_zero_star_revocation_svg(got_b))
            except Exception:
                badge_ok = False

            page_ok = False
            try:
                st_p, got_p = http_get_fn(f"{site_origin}/projects/{slug}/")
                page_txt = got_p.decode("utf-8", errors="replace")
                page_ok = (
                    st_p == 200
                    and sha256_hex(got_p) == exp_page_sha
                    and ("★" not in page_txt and "☆" not in page_txt)
                    and bool(exp_sla) and (exp_sla in page_txt)
                    and bool(exp_snap_sha) and (exp_snap_sha in page_txt)
                    and bool(exp_snap_path) and (exp_snap_path in page_txt)
                )
            except Exception:
                page_ok = False

            rec_ok = False
            try:
                st_r, got_r = http_get_fn(f"{site_origin}/{r_rel}")
                if st_r == 200 and sha256_hex(got_r) == exp_rec_sha:
                    pub_single_rec = loads_strict_json(got_r.decode("utf-8"), label=f"public {r_rel}")
                    pub_single_ov = pub_single_rec.get("lifecycle_overlay") or {}
                    rec_ok = (
                        pub_single_rec.get("freshness_state") == "stale"
                        and pub_single_rec.get("sla_clock_start_utc") == exp_sla
                        and pub_single_ov.get("operational_state") == "stale"
                        and pub_single_ov.get("drift_evidence_snapshot_sha256") == exp_snap_sha
                    )
            except Exception:
                rec_ok = False

            hdr_ok = False
            try:
                st_h, got_h = http_get_fn(f"{site_origin}/{h_rel}")
                hdr_ok = (st_h == 200 and sha256_hex(got_h) == exp_hdr_sha)
            except Exception:
                hdr_ok = False

            camo_ok = True
            camo_urls = sorted(set(ent.get("active_camo_urls") or []) | set(ov.get("camo_purge_urls") or []))
            if not camo_urls:
                camo_ok = False
            for cu in camo_urls:
                try:
                    http_purge_fn(cu)
                except Exception:
                    pass
                try:
                    st_c, got_c = http_get_fn(cu)
                    if not (st_c == 200 and sha256_hex(got_c) == exp_svg_sha and is_zero_star_revocation_svg(got_c)):
                        camo_ok = False
                except Exception:
                    camo_ok = False

            slug_ok = idx_match and derived_match and badge_ok and page_ok and rec_ok and hdr_ok and camo_ok
            if not slug_ok:
                all_ok = False
            details.append({
                "slug": slug,
                "attempt": attempt_idx,
                "index_match": idx_match,
                "homepage_and_derived_ok": derived_match,
                "global_checks": dict(global_checks),
                "badge_ok": badge_ok,
                "page_ok": page_ok,
                "record_json_ok": rec_ok,
                "fdo_header_ok": hdr_ok,
                "camo_ok": camo_ok,
                "ok": slug_ok,
            })

        last_details = details
        if all_ok:
            done_utc = fmt_utc(dt.datetime.now(dt.timezone.utc))
            for d_row in details:
                d_row["readback_completed_at_utc"] = done_utc
            return True, details
        if attempt_idx < int(retry_attempts):
            sleep_fn(retry_sleep_seconds)
    return False, last_details


def confirm_settled_batch(
    *,
    overlay_path: Path,
    runs: list[dict[str, Any]],
    deferred_attempts: list[dict[str, Any]],
    now_override: dt.datetime | None = None,
    readback_completed_at_utc: str | None = None,
    expected_overlay_sha256: str | None = None,
    scan_complete: bool = True,
    sla_budget_hours: float = 6.0,
) -> dict[str, Any]:
    """
    Step 4 of the 4-step workflow:
    ONLY called after Pages deploy AND full public + Camo readback pass 100%.
    Verifies single-digest continuity against expected_overlay_sha256 under an exclusive
    file lock before atomically replacing overlay_path (aborting on any concurrent mutation),
    flips all pending_public_confirmation entries -> confirmed_zero_star, settles the 6h SLA
    clock from earliest verifiable drift to full readback completion, records all batch attempts
    into cursor_state.processed_runs, inductively advances safe_watermark_run_id (only if
    scan_complete), and prunes >40-day entries.
    """
    now_dt = (now_override or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    if readback_completed_at_utc:
        # Always settle SLA directly against verified full readback completion timestamp (NEVER overwrite with later wall time!)
        settle_dt = _parse_dt(readback_completed_at_utc)
    else:
        settle_dt = now_dt
    settle_utc = fmt_utc(settle_dt)
    budget_h = min(6.0, float(sla_budget_hours))

    # Acquire the SAME invariant parent-directory mutex used by prepare_downgrade_batch (valid across os.replace!),
    # open overlay_path with O_NOFOLLOW, verify inode & SHA-256 against expected_overlay_sha256,
    # write+fsync the replacement temp file FIRST, then re-verify inode & FD digest IMMEDIATELY before os.replace!
    with _exclusive_overlay_mutex(overlay_path) as dir_fd:
        ov_fd = os.open(os.fspath(overlay_path), os.O_RDONLY | os.O_NOFOLLOW)
        try:
            st_fd = os.fstat(ov_fd)
            if not stat.S_ISREG(st_fd.st_mode):
                raise PolicyError(f"overlay_path is not a regular file: {overlay_path}")
            st_path = os.lstat(overlay_path)
            if st_fd.st_dev != st_path.st_dev or st_fd.st_ino != st_path.st_ino:
                raise PolicyError("FAIL-CLOSED: concurrent replacement detected while locking downgrade-state-overlay.json")
            chunks: list[bytes] = []
            while True:
                part = os.read(ov_fd, 65536)
                if not part:
                    break
                chunks.append(part)
            ov_bytes = b"".join(chunks)
            ov_sha = sha256_hex(ov_bytes)
            if expected_overlay_sha256 is not None and ov_sha != expected_overlay_sha256:
                raise PolicyError(
                    f"FAIL-CLOSED: downgrade-state-overlay.json changed concurrently between receipt verification and settlement "
                    f"(expected={expected_overlay_sha256[:12]} got={ov_sha[:12]})"
                )
            overlay = loads_strict_json(ov_bytes.decode("utf-8"), label="downgrade-state-overlay.json")
            cs = _ensure_cursor_state(overlay)
            eff_min_run_id = int(overlay.get("p1_activation_min_run_id") or 0)
            eff_min_created = overlay.get("p1_activation_utc")
            p1_runs = _filter_p1_scoped_runs(runs, min_run_id=eff_min_run_id, min_created_at_utc=eff_min_created)

            confirmed_slugs: set[str] = set()
            sla_breaches_new: list[dict[str, Any]] = []
            for d in overlay.get("downgrades") or []:
                if isinstance(d, dict) and d.get("public_confirmation_state") == "pending_public_confirmation":
                    sla_start_raw = d.get("sla_clock_start_utc") or d.get("drift_detected_at_utc")
                    if not isinstance(sla_start_raw, str) or not sla_start_raw.strip():
                        raise PolicyError(f"Pending downgrade {d.get('slug')!r} missing sla_clock_start_utc/drift_detected_at_utc")
                    sla_start_dt = _parse_dt(sla_start_raw)
                    if settle_dt < sla_start_dt:
                        raise PolicyError(
                            f"FAIL-CLOSED: settlement/readback timestamp {settle_utc} precedes pending drift SLA start {fmt_utc(sla_start_dt)} for {d.get('slug')!r}"
                        )
                    upd_raw = d.get("updated_at_utc")
                    if isinstance(upd_raw, str) and upd_raw.strip():
                        upd_dt = _parse_dt(upd_raw)
                        if settle_dt < upd_dt:
                            raise PolicyError(
                                f"FAIL-CLOSED: settlement/readback timestamp {settle_utc} precedes pending downgrade updated_at_utc {fmt_utc(upd_dt)} for {d.get('slug')!r}"
                            )
                    d["public_confirmation_state"] = "confirmed_zero_star"
                    d["confirmed_at_utc"] = settle_utc
                    if readback_completed_at_utc:
                        d["readback_completed_at_utc"] = fmt_utc(settle_dt)
                    elapsed_h = round((settle_dt - sla_start_dt).total_seconds() / 3600.0, 4)
                    breached = bool(elapsed_h > budget_h)
                    d["sla_budget_hours"] = budget_h
                    d["sla_elapsed_hours"] = elapsed_h
                    d["sla_breach"] = breached
                    if breached:
                        breach_row = {
                            "slug": str(d["slug"]),
                            "id": str(d.get("id") or ""),
                            "sla_clock_start_utc": fmt_utc(sla_start_dt),
                            "confirmed_at_utc": settle_utc,
                            "sla_elapsed_hours": elapsed_h,
                            "sla_budget_hours": budget_h,
                            "drift_evidence_snapshot_sha256": str(d.get("drift_evidence_snapshot_sha256") or ""),
                        }
                        overlay.setdefault("sla_breaches", []).append(breach_row)
                        sla_breaches_new.append(breach_row)
                    confirmed_slugs.add(str(d["slug"]))

            for rec_att in deferred_attempts:
                _record_confirmed_attempt(
                    cs,
                    run_id=int(rec_att["run_id"]),
                    run_attempt=int(rec_att["run_attempt"]),
                    classification=str(rec_att["classification"]),
                    run_updated_at_utc=str(rec_att["run_updated_at_utc"]),
                )

            remaining_pending = _get_pending_slugs(overlay)
            new_wm = advance_safe_watermark(p1_runs, cs, remaining_pending, now_dt, scan_complete=scan_complete)
            pruned = prune_processed_runs(cs, now_dt, runs=p1_runs, scan_complete=scan_complete)
            new_ov_bytes = canonical_json_bytes_pretty(overlay)

            def _verify_unchanged_before_replace() -> None:
                # Runs AFTER tmp_path is written & fsynced, IMMEDIATELY BEFORE os.replace!
                st_post = os.lstat(overlay_path)
                if not stat.S_ISREG(st_post.st_mode) or st_post.st_dev != st_fd.st_dev or st_post.st_ino != st_fd.st_ino:
                    raise PolicyError("FAIL-CLOSED: concurrent overlay replacement detected right before atomic settlement commit")
                os.lseek(ov_fd, 0, os.SEEK_SET)
                post_chunks: list[bytes] = []
                while True:
                    part2 = os.read(ov_fd, 65536)
                    if not part2:
                        break
                    post_chunks.append(part2)
                if sha256_hex(b"".join(post_chunks)) != ov_sha:
                    raise PolicyError("FAIL-CLOSED: concurrent overlay mutation detected right before atomic settlement commit")

            _atomic_write_nofollow_bytes(
                overlay_path,
                new_ov_bytes,
                dir_fd=dir_fd,
                verify_before_replace=_verify_unchanged_before_replace,
            )
        finally:
            os.close(ov_fd)
    return {
        "action": "CONFIRMED_SETTLED",
        "confirmed_slugs": sorted(confirmed_slugs),
        "safe_watermark_run_id": new_wm,
        "pruned_runs": pruned,
        "remaining_pending": sorted(remaining_pending),
        "scan_complete": scan_complete,
        "sla_breaches": sla_breaches_new,
    }


def _github_api_headers() -> dict[str, str]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "redcrag-apply-stale-downgrade/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _gh_api_get_json(url: str, headers: dict[str, str]) -> Any:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=20.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_paginated_github_runs(
    github_repo: str,
    *,
    headers: dict[str, str],
    now_dt: dt.datetime,
    safe_watermark_run_id: int = 0,
    get_json_fn: Callable[[str, dict[str, str]], Any] = _gh_api_get_json,
    max_pages: int = 100,
) -> tuple[list[dict[str, Any]], bool]:
    """
    Exhaustively paginate ALL workflow runs of freshness-monitor.yml on main.
    NEVER early-stops on a single page's updated_at (earlier-created runs rerun recently can
    appear on later pages); sets scan_complete=True ONLY when GitHub pagination is genuinely
    exhausted (len(page_runs) < 100). If max_pages is hit with a full 100-item page, returns
    scan_complete=False so watermark advancement and pruning are blocked fail-closed.
    """
    _ = (now_dt, safe_watermark_run_id)  # kept in signature for caller stability
    seen_by_id: dict[int, dict[str, Any]] = {}
    scan_complete = False

    for page in range(1, max_pages + 1):
        url = (
            f"https://api.github.com/repos/{github_repo}/actions/workflows/"
            f"freshness-monitor.yml/runs?branch=main&per_page=100&page={page}"
        )
        doc = get_json_fn(url, headers)
        if not isinstance(doc, dict) or not isinstance(doc.get("workflow_runs"), list):
            # Malformed/unexpected API response -> NEVER treat as exhaustive!
            scan_complete = False
            break
        page_runs = doc["workflow_runs"]
        for r in page_runs:
            if isinstance(r, dict) and isinstance(r.get("id"), int) and not isinstance(r.get("id"), bool):
                seen_by_id[int(r["id"])] = r
        if len(page_runs) < 100:
            scan_complete = True
            break

    runs_sorted = sorted(seen_by_id.values(), key=lambda x: int(x["id"]))
    return runs_sorted, scan_complete


def _fetch_paginated_run_artifacts(
    github_repo: str,
    run_id: int,
    *,
    headers: dict[str, str],
    get_json_fn: Callable[[str, dict[str, str]], Any] = _gh_api_get_json,
    max_pages: int = 20,
) -> tuple[list[dict[str, Any]], bool]:
    """
    Paginate ALL artifacts of a single workflow run.
    Strictly validates response structure (dict with 'artifacts' list) BEFORE declaring exhaustion.
    Returns (artifacts_list, artifacts_complete) where artifacts_complete=True ONLY when
    pagination truly exhausts a valid GitHub artifact list (len(batch) < 100).
    """
    out: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    artifacts_complete = False
    for page in range(1, max_pages + 1):
        url = f"https://api.github.com/repos/{github_repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}"
        doc = get_json_fn(url, headers)
        if not isinstance(doc, dict) or not isinstance(doc.get("artifacts"), list):
            # Malformed/missing 'artifacts' key -> fail closed as incomplete (NEVER treat as missing report!)
            artifacts_complete = False
            break
        batch = doc["artifacts"]
        for a in batch:
            if not isinstance(a, dict):
                continue
            aid = a.get("id")
            if isinstance(aid, int) and not isinstance(aid, bool):
                if aid in seen_ids:
                    continue
                seen_ids.add(aid)
            out.append(a)
        if len(batch) < 100:
            artifacts_complete = True
            break
    return out, artifacts_complete


def _fetch_github_runs_and_helpers(
    github_repo: str,
    *,
    now_dt: dt.datetime | None = None,
    safe_watermark_run_id: int = 0,
) -> tuple[
    list[dict[str, Any]],
    bool,
    Callable[[int, int], dict[str, Any]],
    Callable[[int], tuple[list[dict[str, Any]], bool]],
    Callable[[dict[str, Any]], dict[str, Any] | None],
]:
    headers = _github_api_headers()
    eff_now = (now_dt or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    runs, scan_complete = _fetch_paginated_github_runs(
        github_repo,
        headers=headers,
        now_dt=eff_now,
        safe_watermark_run_id=safe_watermark_run_id,
    )

    def _fetch_att(run_id: int, run_attempt: int) -> dict[str, Any]:
        return _gh_api_get_json(
            f"https://api.github.com/repos/{github_repo}/actions/runs/{run_id}/attempts/{run_attempt}",
            headers,
        )

    def _list_arts(run_id: int) -> tuple[list[dict[str, Any]], bool]:
        return _fetch_paginated_run_artifacts(github_repo, run_id, headers=headers)

    def _download_json(art: dict[str, Any]) -> dict[str, Any] | None:
        dl = art.get("archive_download_url")
        if not dl:
            return None
        req = urllib.request.Request(str(dl), headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=25.0) as resp:
            if resp.status != 200:
                return None
            zbytes = resp.read()
        with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
            jnames = [n for n in zf.namelist() if n.endswith(".json")]
            if not jnames:
                return None
            return loads_strict_json(zf.read(jnames[0]).decode("utf-8"), label=str(art.get("name") or "artifact"))

    return runs, scan_complete, _fetch_att, _list_arts, _download_json


def rebuild_stale_site_tree(
    *,
    index_path: Path,
    inventory_path: Path,
    overlay_path: Path,
    site_root_dir: Path,
    interop_root: Path | None = None,
    baseline_index_path: Path | None = None,
    baseline_manifest_path: Path | None = None,
    baseline_homepage_path: Path | None = None,
    baseline_all_jsonl_gz_path: Path | None = None,
    attestation_path: Path | None = None,
    repo_root: Path | None = None,
    drill: bool = False,
) -> dict[str, Any]:
    """
    Step 2 helper: deterministically rebuild the COMPLETE public site projection anchored
    strictly to the signed L3 baseline inputs + append-only downgrade overlay:
      - ratings/index.json
      - index.html (rebuilt from signed baseline index.html template with refreshed derived hashes!)
      - ratings/catalog-lite.json, ratings/modified.csv, ratings/all.jsonl.gz (signal flags from signed baseline all.jsonl.gz!)
      - For every downgraded slug: ratings/badges/<slug>.svg (zero-star STALE),
        projects/<slug>/{index.html (with SLA & snapshot fields), record.json, fdo-header.json}
      - site-deploy-manifest.json (anchored to signed baseline_manifest with ONLY rebuilt files updated!)
    """
    idx_bytes = read_bytes_nofollow(index_path)
    idx_data = loads_strict_json(idx_bytes.decode("utf-8"), label="ratings/index.json")
    inv_data = loads_strict_json(read_bytes_nofollow(inventory_path).decode("utf-8"), label="published-camo-inventory.json")
    ov_data = loads_strict_json(read_bytes_nofollow(overlay_path).decode("utf-8"), label="downgrade-state-overlay.json")

    att_doc: dict[str, Any] | None = None
    if attestation_path is not None and attestation_path.exists():
        att_b = read_bytes_nofollow(attestation_path)
        exp_att_sha = str(ov_data.get("baseline_release_attestation_sha256") or "")
        if exp_att_sha and sha256_hex(att_b) != exp_att_sha:
            raise PolicyError("Attestation SHA-256 mismatch vs overlay.baseline_release_attestation_sha256")
        att_doc = loads_strict_json(att_b.decode("utf-8"), label="release-attestation.json")

    base_mf_obj: dict[str, Any] | None = None
    if baseline_manifest_path is not None and baseline_manifest_path.exists():
        bmf_b = read_bytes_nofollow(baseline_manifest_path)
        if att_doc is not None and sha256_hex(bmf_b) != att_doc.get("site_deploy_manifest_sha256"):
            raise PolicyError("--baseline-manifest SHA-256 mismatch vs attestation.site_deploy_manifest_sha256")
        base_mf_obj = loads_strict_json(bmf_b.decode("utf-8"), label="baseline site-deploy-manifest.json")

    base_home_b = read_bytes_nofollow(baseline_homepage_path) if (baseline_homepage_path is not None and baseline_homepage_path.exists()) else None
    base_gz_b = read_bytes_nofollow(baseline_all_jsonl_gz_path) if (baseline_all_jsonl_gz_path is not None and baseline_all_jsonl_gz_path.exists()) else None

    if baseline_index_path is not None:
        base_bytes = read_bytes_nofollow(baseline_index_path)
        if att_doc is not None and sha256_hex(base_bytes) != att_doc.get("ratings_index_sha256"):
            raise PolicyError("--baseline-index SHA-256 mismatch vs attestation.ratings_index_sha256")
        rr = repo_root or (interop_root.parent.parent if interop_root else index_path.resolve().parent.parent)
        verify_deterministic_baseline_replay(
            baseline_index_bytes=base_bytes,
            current_index_bytes=idx_bytes,
            overlay_obj=ov_data,
            expected_attestation_sha256=str(ov_data.get("baseline_release_attestation_sha256") or ""),
            repo_root=rr,
            site_root_dir=None,
            manifest=None,
        )

    downgraded_slugs = sorted({
        str(d["slug"]) for d in (ov_data.get("downgrades") or [])
        if isinstance(d, dict) and d.get("slug")
    })

    # Fail-closed manifest availability check BEFORE writing any site artifact.
    # Always prefer signed baseline_manifest as the immutable anchor so non-downgraded entries can NEVER drift!
    manifest_p = site_root_dir / "site-deploy-manifest.json"
    if base_mf_obj is not None:
        mf_obj = copy.deepcopy(base_mf_obj)
    elif manifest_p.exists():
        mf_obj = loads_strict_json(read_bytes_nofollow(manifest_p).decode("utf-8"), label="site-deploy-manifest.json")
    else:
        raise PolicyError(
            f"Missing site-deploy-manifest.json in {site_root_dir} and no --baseline-manifest supplied (fail-closed)"
        )

    updated_site_relpaths = compute_expected_stale_projection(
        index_data=idx_data,
        downgraded_slugs=set(downgraded_slugs),
        site_root_dir=site_root_dir,
        inventory_data=inv_data,
        baseline_manifest=base_mf_obj,
        baseline_homepage_bytes=base_home_b,
        baseline_all_jsonl_gz_bytes=base_gz_b,
        drill=drill,
    )

    # Write ALL rebuilt public projection files into site_root_dir
    for rel_p, data_b in sorted(updated_site_relpaths.items()):
        out_p = site_root_dir / rel_p
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(data_b)

    # Sync derived files + downgraded badges & FDO artifacts into interop_root (main repo)
    if interop_root is not None:
        for derived_rel in ("ratings/catalog-lite.json", "ratings/modified.csv", "ratings/all.jsonl.gz"):
            out_d = interop_root / derived_rel
            out_d.parent.mkdir(parents=True, exist_ok=True)
            out_d.write_bytes(updated_site_relpaths[derived_rel])
        for slug in downgraded_slugs:
            for src_rel, dst_rel in (
                (f"ratings/badges/{slug}.svg", f"ratings/badges/{slug}.svg"),
                (f"projects/{slug}/record.json", f"ratings/projects/{slug}/record.json"),
                (f"projects/{slug}/fdo-header.json", f"ratings/projects/{slug}/fdo-header.json"),
            ):
                out_p = interop_root / dst_rel
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_bytes(updated_site_relpaths[src_rel])

    # Atomically update site-deploy-manifest.json for EVERY rebuilt file (fail-closed if target map missing)
    gh_files = (mf_obj.get("targets") or {}).get("gh_pages_site", {}).get("files")
    if not isinstance(gh_files, dict):
        raise PolicyError("site-deploy-manifest.json missing targets.gh_pages_site.files")
    for rel_p, data_b in sorted(updated_site_relpaths.items()):
        if rel_p not in gh_files:
            raise PolicyError(f"site-deploy-manifest.json missing required gh_pages_site entry: {rel_p}")
        gh_files[rel_p]["sha256"] = sha256_hex(data_b)
        gh_files[rel_p]["size_bytes"] = len(data_b)
    manifest_p.write_bytes(canonical_json_bytes_pretty(mf_obj))

    return {
        "action": "REBUILT_STALE_SITE",
        "downgraded_slugs": downgraded_slugs,
        "updated_files": len(updated_site_relpaths),
        "updated_relpaths": sorted(updated_site_relpaths.keys()),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedCrag Phase 3.3 Deterministic Stale Downgrade Engine")
    parser.add_argument("--phase", required=True, choices=["prepare-pending", "rebuild-stale-site", "verify-readback", "confirm-settled"])
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--interop-root", type=Path, default=Path("."))
    parser.add_argument("--index", type=Path, default=Path("ratings/index.json"))
    parser.add_argument("--baseline-index", type=Path, default=None)
    parser.add_argument("--baseline-manifest", type=Path, default=None)
    parser.add_argument("--baseline-homepage", type=Path, default=None)
    parser.add_argument("--baseline-all-jsonl-gz", type=Path, default=None)
    parser.add_argument("--attestation", type=Path, default=None)
    parser.add_argument("--sla-budget-hours", type=float, default=6.0)
    parser.add_argument("--inventory", type=Path, default=Path("ratings/published-camo-inventory.json"))
    parser.add_argument("--overlay", type=Path, default=Path("ratings/downgrade-state-overlay.json"))
    parser.add_argument("--drift-events", type=Path, default=Path("ratings/drift-events.jsonl"))
    parser.add_argument("--site-root-dir", type=Path, default=None)
    parser.add_argument("--baseline-attestation-sha256", type=str, default="")
    parser.add_argument("--github-repo", type=str, default=os.environ.get("GITHUB_REPOSITORY", "joy7758/redcrag"))
    parser.add_argument("--monitoring-git-dir", type=Path, default=None)
    parser.add_argument("--deferred-attempts-json", type=Path, default=None)
    parser.add_argument("--readback-receipt-json", type=Path, default=None)
    parser.add_argument("--retry-attempts", type=int, default=3)
    parser.add_argument("--retry-sleep-seconds", type=float, default=60.0)
    args = parser.parse_args(argv)

    if args.phase == "prepare-pending":
        if not re.fullmatch(r"[0-9a-f]{64}", args.baseline_attestation_sha256):
            raise PolicyError("--baseline-attestation-sha256 must be a 64-hex digest")
        p1_min_run_id = 0
        p1_act_utc: str | None = None
        if args.attestation is not None:
            if not args.attestation.exists():
                raise PolicyError(f"Missing --attestation for --phase prepare-pending: {args.attestation}")
            att_b = read_bytes_nofollow(args.attestation)
            if sha256_hex(att_b) != args.baseline_attestation_sha256:
                raise PolicyError("--attestation SHA-256 mismatch vs --baseline-attestation-sha256")
            att_doc = loads_strict_json(att_b.decode("utf-8"), label="release-attestation.json")
            live_att_inner = att_doc.get("live_monitoring_attestation") if isinstance(att_doc.get("live_monitoring_attestation"), dict) else att_doc
            fg_id = live_att_inner.get("first_green_run_id") if isinstance(live_att_inner, dict) else None
            at_utc = live_att_inner.get("attested_at_utc") if isinstance(live_att_inner, dict) else None
            if isinstance(fg_id, bool) or not isinstance(fg_id, int) or fg_id <= 0:
                raise PolicyError(f"release-attestation missing valid positive int first_green_run_id: {fg_id!r}")
            if not isinstance(at_utc, str) or not at_utc.strip():
                raise PolicyError("release-attestation missing valid attested_at_utc")
            _parse_dt(at_utc)
            p1_min_run_id = fg_id
            p1_act_utc = at_utc
        cur_wm = p1_min_run_id
        if args.overlay.exists():
            ov_pre = loads_strict_json(read_bytes_nofollow(args.overlay).decode("utf-8"), label="downgrade-state-overlay.json")
            cur_wm = max(cur_wm, int((ov_pre.get("cursor_state") or {}).get("safe_watermark_run_id") or 0))
        runs, scan_complete, fetch_att, list_arts, dl_json = _fetch_github_runs_and_helpers(
            args.github_repo,
            safe_watermark_run_id=cur_wm,
        )
        res = prepare_downgrade_batch(
            repo_root=args.repo_root.resolve(),
            interop_root=args.interop_root.resolve(),
            index_path=Path(os.path.abspath(os.fspath(args.index))),
            overlay_path=Path(os.path.abspath(os.fspath(args.overlay))),
            drift_events_path=args.drift_events.resolve(),
            baseline_attestation_sha256=args.baseline_attestation_sha256,
            runs=runs,
            fetch_attempt_fn=fetch_att,
            list_artifacts_fn=list_arts,
            download_json_fn=dl_json,
            monitoring_git_dir=args.monitoring_git_dir.resolve() if args.monitoring_git_dir else None,
            scan_complete=scan_complete,
            p1_activation_min_run_id=p1_min_run_id,
            p1_activation_utc=p1_act_utc,
        )
        if args.deferred_attempts_json is not None and "deferred_attempts" in res:
            args.deferred_attempts_json.parent.mkdir(parents=True, exist_ok=True)
            args.deferred_attempts_json.write_bytes(
                canonical_json_bytes_pretty({
                    "attempts": res["deferred_attempts"],
                    "prepare_scan_complete": bool(res.get("scan_complete", False)),
                })
            )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.phase == "rebuild-stale-site":
        if args.site_root_dir is None:
            raise PolicyError("--site-root-dir required for --phase rebuild-stale-site")
        res = rebuild_stale_site_tree(
            index_path=args.index.resolve(),
            inventory_path=args.inventory.resolve(),
            overlay_path=args.overlay.resolve(),
            site_root_dir=args.site_root_dir.resolve(),
            interop_root=args.interop_root.resolve(),
            baseline_index_path=args.baseline_index.resolve() if args.baseline_index else None,
            baseline_manifest_path=args.baseline_manifest.resolve() if args.baseline_manifest else None,
            baseline_homepage_path=args.baseline_homepage.resolve() if args.baseline_homepage else None,
            baseline_all_jsonl_gz_path=args.baseline_all_jsonl_gz.resolve() if args.baseline_all_jsonl_gz else None,
            attestation_path=args.attestation.resolve() if args.attestation else None,
            repo_root=args.repo_root.resolve(),
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.phase == "verify-readback":
        if args.site_root_dir is None:
            raise PolicyError("--site-root-dir required for --phase verify-readback")
        idx_data = loads_strict_json(read_bytes_nofollow(args.index).decode("utf-8"), label="ratings/index.json")
        inv_data = loads_strict_json(read_bytes_nofollow(args.inventory).decode("utf-8"), label="published-camo-inventory.json")
        ov_bytes = read_bytes_nofollow(args.overlay)
        ov_data = loads_strict_json(ov_bytes.decode("utf-8"), label="downgrade-state-overlay.json")
        ok, details = verify_public_and_camo_downgrade_readback(
            index_data=idx_data,
            inventory_data=inv_data,
            overlay=ov_data,
            site_root_dir=args.site_root_dir.resolve(),
            retry_attempts=args.retry_attempts,
            retry_sleep_seconds=args.retry_sleep_seconds,
        )
        rb_done = details[0].get("readback_completed_at_utc") if (ok and details) else (fmt_utc(dt.datetime.now(dt.timezone.utc)) if ok else None)
        verified_slugs = sorted(str(d["slug"]) for d in details if isinstance(d, dict) and d.get("ok") is True and d.get("slug"))
        pending_snaps: dict[str, str] = {}
        for d_ent in ov_data.get("downgrades") or []:
            if isinstance(d_ent, dict) and d_ent.get("public_confirmation_state") == "pending_public_confirmation" and d_ent.get("slug"):
                pending_snaps[str(d_ent["slug"])] = str(d_ent.get("drift_evidence_snapshot_sha256") or "")
        out_doc = {
            "schema_version": "redcrag-readback-receipt/1.0",
            "overlay_sha256": sha256_hex(ov_bytes),
            "pending_snapshot_sha256_by_slug": pending_snaps,
            "readback_ok": ok,
            "readback_completed_at_utc": rb_done,
            "verified_slugs": verified_slugs,
            "details": details,
        }
        if args.readback_receipt_json is not None and ok:
            args.readback_receipt_json.parent.mkdir(parents=True, exist_ok=True)
            args.readback_receipt_json.write_bytes(canonical_json_bytes_pretty(out_doc))
        print(json.dumps(out_doc, indent=2, ensure_ascii=False))
        return 0 if ok else 1

    # confirm-settled: FAIL-CLOSED — verified full readback receipt strictly bound to current pending batch is UNCONDITIONALLY required!
    if args.readback_receipt_json is None or not args.readback_receipt_json.exists():
        raise PolicyError(
            f"FAIL-CLOSED: --readback-receipt-json missing or non-existent for --phase confirm-settled: {args.readback_receipt_json}"
        )
    rb_doc = loads_strict_json(read_bytes_nofollow(args.readback_receipt_json).decode("utf-8"), label="readback_receipt")
    if not isinstance(rb_doc, dict) or rb_doc.get("schema_version") != "redcrag-readback-receipt/1.0" or rb_doc.get("readback_ok") is not True:
        raise PolicyError("FAIL-CLOSED: readback receipt missing schema_version=='redcrag-readback-receipt/1.0' or readback_ok==true")
    readback_done_utc = rb_doc.get("readback_completed_at_utc")
    if not isinstance(readback_done_utc, str) or not readback_done_utc.strip():
        raise PolicyError("FAIL-CLOSED: readback receipt missing valid readback_completed_at_utc")
    rb_done_dt = _parse_dt(readback_done_utc)
    raw_vs = rb_doc.get("verified_slugs")
    if not isinstance(raw_vs, list) or not all(isinstance(s, str) and bool(s.strip()) for s in raw_vs):
        raise PolicyError("FAIL-CLOSED: readback receipt verified_slugs must be a list of non-empty slug strings")
    verified_rb_slugs = set(raw_vs)
    raw_details = rb_doc.get("details")
    if not isinstance(raw_details, list) or not all(isinstance(d, dict) for d in raw_details):
        raise PolicyError("FAIL-CLOSED: readback receipt details must be a list of per-slug verification objects")
    details_by_slug = {str(d.get("slug")): d for d in raw_details if isinstance(d.get("slug"), str)}

    if not args.overlay.exists():
        raise PolicyError(f"Missing overlay for --phase confirm-settled: {args.overlay}")
    ov_pre_bytes = read_bytes_nofollow(args.overlay)
    ov_pre = loads_strict_json(ov_pre_bytes.decode("utf-8"), label="downgrade-state-overlay.json")
    ov_pre_sha = sha256_hex(ov_pre_bytes)
    if rb_doc.get("overlay_sha256") != ov_pre_sha:
        raise PolicyError("FAIL-CLOSED: readback receipt overlay_sha256 does not match current pending downgrade-state-overlay.json")
    pending_before = _get_pending_slugs(ov_pre)
    exp_pending_snaps: dict[str, str] = {}
    for d_ent in ov_pre.get("downgrades") or []:
        if isinstance(d_ent, dict) and d_ent.get("public_confirmation_state") == "pending_public_confirmation" and d_ent.get("slug"):
            exp_pending_snaps[str(d_ent["slug"])] = str(d_ent.get("drift_evidence_snapshot_sha256") or "")
            for ts_key in ("sla_clock_start_utc", "drift_detected_at_utc", "updated_at_utc"):
                ts_v = d_ent.get(ts_key)
                if isinstance(ts_v, str) and ts_v.strip() and rb_done_dt < _parse_dt(ts_v):
                    raise PolicyError(
                        f"FAIL-CLOSED: readback_completed_at_utc {readback_done_utc} precedes pending {d_ent['slug']}.{ts_key}={ts_v}"
                    )
    got_pending_snaps = rb_doc.get("pending_snapshot_sha256_by_slug")
    if not isinstance(got_pending_snaps, dict) or got_pending_snaps != exp_pending_snaps:
        raise PolicyError("FAIL-CLOSED: readback receipt pending_snapshot_sha256_by_slug does not match current pending batch")
    if pending_before and not pending_before.issubset(verified_rb_slugs):
        raise PolicyError(
            f"FAIL-CLOSED: readback receipt does not cover all pending_public_confirmation slugs: missing={sorted(pending_before - verified_rb_slugs)}"
        )
    for p_slug in sorted(pending_before):
        det_row = details_by_slug.get(p_slug)
        if not isinstance(det_row, dict) or not all(
            det_row.get(k) is True
            for k in ("ok", "index_match", "homepage_and_derived_ok", "badge_ok", "page_ok", "record_json_ok", "fdo_header_ok", "camo_ok")
        ):
            raise PolicyError(f"FAIL-CLOSED: readback receipt details missing full verified flags for pending slug {p_slug!r}")
    cur_wm = int((ov_pre.get("cursor_state") or {}).get("safe_watermark_run_id") or 0)
    runs, scan_complete, _, _, _ = _fetch_github_runs_and_helpers(
        args.github_repo,
        safe_watermark_run_id=cur_wm,
    )
    deferred: list[dict[str, Any]] = []
    prepare_scan_complete = True
    if args.deferred_attempts_json is not None and args.deferred_attempts_json.exists():
        raw_def = loads_strict_json(read_bytes_nofollow(args.deferred_attempts_json).decode("utf-8"), label="deferred_attempts")
        if isinstance(raw_def, dict):
            deferred = list(raw_def.get("attempts") or [])
            prepare_scan_complete = bool(raw_def.get("prepare_scan_complete", False))
        elif isinstance(raw_def, list):
            deferred = raw_def
    eff_sla_budget = float(args.sla_budget_hours)
    if args.attestation is not None and args.attestation.exists():
        att_doc = loads_strict_json(read_bytes_nofollow(args.attestation).decode("utf-8"), label="release-attestation.json")
        resolved_sla = _resolve_stale_sla_hours(att_doc, drill=False)
        if resolved_sla is None:
            raise PolicyError("release-attestation.json missing governance_authorization.authorized_static_stale_sla_hours")
        eff_sla_budget = resolved_sla
    res = confirm_settled_batch(
        overlay_path=Path(os.path.abspath(os.fspath(args.overlay))),
        runs=runs,
        deferred_attempts=deferred,
        readback_completed_at_utc=readback_done_utc,
        expected_overlay_sha256=ov_pre_sha,
        scan_complete=(scan_complete and prepare_scan_complete),
        sla_budget_hours=eff_sla_budget,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (PolicyError, ValueError) as exc:
        print(f"POLICY_ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
