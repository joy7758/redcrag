#!/usr/bin/env python3
"""Comprehensive unit tests for apply_stale_downgrade.py & export_signing_payloads.py (Phase 3.3 Plan v3.7 §6.1)."""
from __future__ import annotations

import base64
import copy
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import apply_stale_downgrade as asd
import check_freshness as cf
from check_freshness import fmt_utc
import export_signing_payloads as esp
import render_badge
from rating_policy_v12 import (
    PolicyError,
    canonical_json_bytes,
    canonical_json_bytes_pretty,
    compute_notary_v11_payload_bytes,
    compute_record_canonical_digests,
    loads_strict_json,
    notary_pubkey_spki_sha256,
    sha256_hex,
    validate_record_policy_and_lifecycle,
    verify_openssl_ed25519,
)


def _gen_ephemeral_ed25519(tmp: Path) -> tuple[Path, Path, bytes, str]:
    priv = tmp / "ephemeral-test-priv.pem"
    pub = tmp / "ephemeral-test-pub.der"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub)], check=True, capture_output=True)
    pub_der = pub.read_bytes()
    return priv, pub, pub_der, notary_pubkey_spki_sha256(pub_der)


def _sign_ed25519(priv_pem: Path, msg: bytes) -> str:
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(msg)
        in_p = Path(tf.name)
    out_p = Path(str(in_p) + ".sig")
    try:
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_pem), "-rawin", "-in", str(in_p), "-out", str(out_p)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(out_p.read_bytes()).decode("ascii")
    finally:
        in_p.unlink(missing_ok=True)
        out_p.unlink(missing_ok=True)


def _make_rated_record(
    *,
    slug: str,
    rid: str,
    repo: str,
    sha: str,
    priv_pem: Path,
    stars: int = 5,
    origin: str = "https://joy7758.github.io/redcrag",
) -> dict:
    rec = {
        "id": rid,
        "slug": slug,
        "repo": repo,
        "repo_url": f"https://github.com/{repo}",
        "commit_sha": sha,
        "tested_commit_sha": sha,
        "short_sha": sha[:7],
        "tested_month": "2026-12",
        "category": "C2 Terminal CLIs",
        "ecosystem": "cli",
        "profile": "Profile A",
        "profile_short": "Profile A",
        "license": "MIT",
        "stars_snapshot": 10000,
        "relationship_disclosed": False,
        "protocol_version": "redcrag-protocol/1.3",
        "dimensions": {
            "ship_truth": {"state": "GOOD", "short": "ok"},
            "claim_vs_code": {"state": "GOOD", "short": "ok"},
            "outbound_default": {"state": "GOOD", "short": "ok"},
            "secrets_and_install": {"state": "GOOD", "short": "ok"},
        },
        "effective_dimensions": {
            "ship_truth": {"state": "GOOD", "source": "container_dynamic"},
            "claim_vs_code": {"state": "GOOD", "source": "container_dynamic"},
            "outbound_default": {"state": "GOOD", "source": "container_dynamic"},
            "secrets_and_install": {"state": "GOOD", "source": "container_dynamic"},
        },
        "assessment_track": "dynamic_full",
        "preview_stars": stars,
        "computed_candidate_stars": stars,
        "official_stars": stars,
        "rating_mode": "rated",
        "notary_attestation": {"status": "verified_official_ed25519"},
        "evidence_bundle_sha256": "a" * 64,
        "initial_monitoring_policy": "p1_live_monitored",
        "freshness_state": "live_monitored",
        "lifecycle_overlay": {
            "operational_state": "live_monitored",
            "updated_at_utc": "2026-12-01T00:00:00Z",
            "drift_detected_at_utc": None,
            "drift_evidence_snapshot_path": None,
            "drift_evidence_snapshot_sha256": None,
            "reason": None,
            "pinned_archive_preserved": True,
            "revocation_notice_ref": None,
            "public_site_badge_url": f"{origin}/ratings/badges/{slug}.svg",
            "public_site_page_url": f"{origin}/projects/{slug}/",
            "camo_purge_urls": [f"https://camo.githubusercontent.com/{slug}01"],
        },
        "badge_svg": f"ratings/badges/{slug}.svg",
        "headline_zh": "容器隔离实测通过",
        "evidence_links": [{"label": "src", "url": f"https://github.com/{repo}"}],
        "fair_note": "基于隔离容器实测。",
        "mitigation_cmds": "./run --help",
        "signing_payload_version": "redcrag-rating-notary/1.1",
    }
    csha, _ = compute_record_canonical_digests(rec)
    rec["canonical_record_sha256"] = csha
    rec["notary_signature_b64"] = _sign_ed25519(priv_pem, compute_notary_v11_payload_bytes(rec))
    return rec


def _make_unpromoted_record(slug: str, rid: str, repo: str, sha: str) -> dict:
    rec = {
        "id": rid,
        "slug": slug,
        "repo": repo,
        "repo_url": f"https://github.com/{repo}",
        "commit_sha": sha,
        "tested_commit_sha": sha,
        "short_sha": sha[:7],
        "tested_month": "2026-11",
        "category": "C1 Agent Frameworks",
        "ecosystem": "python",
        "profile": "Profile A",
        "profile_short": "Profile A",
        "license": "MIT",
        "stars_snapshot": 1000,
        "relationship_disclosed": False,
        "protocol_version": "redcrag-protocol/1.3",
        "dimensions": {k: {"state": "NOT_TESTED", "short": "static"} for k in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install")},
        "effective_dimensions": {k: {"state": "GOOD", "source": "static_source"} for k in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install")},
        "assessment_track": "static_source_only",
        "preview_stars": 3,
        "computed_candidate_stars": None,
        "official_stars": None,
        "rating_mode": "scoped_unrated",
        "notary_attestation": {"status": "scoped_unrated"},
        "evidence_bundle_sha256": "b" * 64,
        "initial_monitoring_policy": "p0_archive",
        "freshness_state": "archive_snapshot",
        "lifecycle_overlay": {
            "operational_state": "archive_snapshot",
            "updated_at_utc": "2026-11-30T00:00:00Z",
            "drift_detected_at_utc": None,
            "drift_evidence_snapshot_path": None,
            "drift_evidence_snapshot_sha256": None,
            "reason": None,
            "pinned_archive_preserved": True,
            "revocation_notice_ref": None,
            "public_site_badge_url": None,
            "public_site_page_url": None,
            "camo_purge_urls": [],
        },
        "badge_svg": f"ratings/badges/{slug}.svg",
        "headline_zh": "源码静态审查归档",
        "evidence_links": [{"label": "src", "url": f"https://github.com/{repo}"}],
        "fair_note": "仅静态审查。",
        "mitigation_cmds": "",
    }
    csha, _ = compute_record_canonical_digests(rec)
    rec["canonical_record_sha256"] = csha
    return rec


def _init_p1_sandbox(td: Path) -> dict:
    repo_root = td / "ws"
    interop = repo_root / "interop" / "redcrag"
    ratings = interop / "ratings"
    site = td / "pages-site"
    ratings.mkdir(parents=True, exist_ok=True)
    (site / "ratings" / "badges").mkdir(parents=True, exist_ok=True)
    gdir = td / "monitor.git"
    subprocess.run(["git", "init", "--bare", str(gdir)], check=True, capture_output=True)

    priv, pub, pub_der, pub_sha = _gen_ephemeral_ed25519(td)
    rec_fzf = _make_rated_record(
        slug="fzf",
        rid="rc-2026-12-fzf-p1-ed173e7",
        repo="junegunn/fzf",
        sha="ed173e71e44b2a5fa6264ecf232a153dee6994d0",
        priv_pem=priv,
    )
    rec_llm = _make_rated_record(
        slug="llm",
        rid="rc-2026-12-llm-p1-46f0461",
        repo="simonw/llm",
        sha="46f0461d9b1ea9e898cac8a1d7333ab9bc6c8f7f",
        priv_pem=priv,
    )
    rec_unp = _make_unpromoted_record(
        slug="browser-use",
        rid="browser-use-456ff15",
        repo="browser-use/browser-use",
        sha="456ff151e44b2a5fa6264ecf232a153dee6994d0",
    )

    idx_obj = {
        "schema_version": "redcrag-ratings-index/2.0",
        "protocol_version": "redcrag-protocol/1.3",
        "release_phase": "p1_live_monitored",
        "updated_at": "2026-12-01",
        "transparency_ledger": {
            "batch_id": "phase33-test",
            "audited_repos_total": 3,
            "complete_4_of_4_pending_notary": 0,
            "scoped_unrated_count": 1,
            "official_rated_count": 2,
            "external_submissions_total": 0,
            "self_control_can_self_approve": False,
            "note_zh": "P1 测试夹具。",
        },
        "historical_records": [],
        "records": [rec_fzf, rec_llm, rec_unp],
    }
    inv_obj = {
        "schema_version": "redcrag-camo-inventory/2.0",
        "site_origin": "https://joy7758.github.io/redcrag",
        "entries": {
            "fzf": {
                "id": rec_fzf["id"],
                "badge_dest_rel_path": "ratings/badges/fzf.svg",
                "page_dest_rel_path": "projects/fzf/index.html",
                "active_camo_urls": ["https://camo.githubusercontent.com/fzf01"],
            },
            "llm": {
                "id": rec_llm["id"],
                "badge_dest_rel_path": "ratings/badges/llm.svg",
                "page_dest_rel_path": "projects/llm/index.html",
                "active_camo_urls": ["https://camo.githubusercontent.com/llm01"],
            },
        },
        "historical_entries": {},
    }
    idx_path = ratings / "index.json"
    base_idx_path = td / "baseline-index.json"
    inv_path = ratings / "published-camo-inventory.json"
    ov_path = ratings / "downgrade-state-overlay.json"
    de_path = ratings / "drift-events.jsonl"

    idx_bytes = canonical_json_bytes_pretty(idx_obj)
    idx_path.write_bytes(idx_bytes)
    base_idx_path.write_bytes(idx_bytes)
    inv_path.write_bytes(canonical_json_bytes_pretty(inv_obj))
    de_path.write_text("", encoding="utf-8")

    # Seed complete public site tree (index.html, ratings/index.json, derived exports, badges, detail pages, record/fdo-header, manifest)
    import render_badge as rb_mod
    import render_project_page as rpp_mod
    import validate_and_sync_ratings as vs_mod

    (site / "ratings").mkdir(parents=True, exist_ok=True)
    (site / "ratings" / "index.json").write_bytes(idx_bytes)
    site_rec_bytes: dict[str, bytes] = {}
    mf_files: dict[str, dict] = {
        "ratings/index.json": {"source_rel": "interop/redcrag/ratings/index.json", "sha256": sha256_hex(idx_bytes), "size_bytes": len(idx_bytes)},
    }
    for rec in idx_obj["records"]:
        slug = rec["slug"]
        rb_b = canonical_json_bytes_pretty(rec)
        hdr_b = canonical_json_bytes_pretty(vs_mod.build_fdo_header_dict(rec, record_bytes=rb_b, output_depth="current"))
        svg_b = b"<svg>5star</svg>" if rec["rating_mode"] == "rated" else b"<svg>archive</svg>"
        pg_b = rpp_mod.render_project_detail_html(rec, all_records=idx_obj["records"], transparency_ledger=idx_obj["transparency_ledger"], release_phase="p1_live_monitored", output_depth="current", site_origin="https://joy7758.github.io/redcrag").encode("utf-8")
        (site / "ratings" / "badges" / f"{slug}.svg").write_bytes(svg_b)
        (site / "projects" / slug).mkdir(parents=True, exist_ok=True)
        (site / "projects" / slug / "record.json").write_bytes(rb_b)
        (site / "projects" / slug / "fdo-header.json").write_bytes(hdr_b)
        (site / "projects" / slug / "index.html").write_bytes(pg_b)
        site_rec_bytes[f"projects/{slug}/record.json"] = rb_b
        for rel_k, dat_b in (
            (f"ratings/badges/{slug}.svg", svg_b),
            (f"projects/{slug}/record.json", rb_b),
            (f"projects/{slug}/fdo-header.json", hdr_b),
            (f"projects/{slug}/index.html", pg_b),
        ):
            mf_files[rel_k] = {"source_rel": rel_k, "sha256": sha256_hex(dat_b), "size_bytes": len(dat_b)}

    derived = vs_mod.build_layered_derived_files(index_data=idx_obj, evidence_by_slug={}, expected_site_files=site_rec_bytes, hist_ev_by_id={})
    for rel_k, d_key in (
        ("ratings/catalog-lite.json", "catalog_lite_bytes"),
        ("ratings/modified.csv", "modified_csv_bytes"),
        ("ratings/all.jsonl.gz", "all_jsonl_gz_bytes"),
    ):
        db = derived[d_key]
        (site / rel_k).write_bytes(db)
        mf_files[rel_k] = {"source_rel": rel_k, "sha256": sha256_hex(db), "size_bytes": len(db)}

    base_html = (
        "<!doctype html><html><body>"
        "<!-- REDCRAG_RATINGS_DATA_START --><script id=\"redcrag-ratings-data\" type=\"application/json\">{}</script><!-- REDCRAG_RATINGS_DATA_END -->"
        "</body></html>\n"
    )
    site_payload = vs_mod.build_site_payload(
        idx_obj,
        {},
        catalog_lite_sha256=derived["catalog_lite_sha256"],
        modified_csv_sha256=derived["modified_csv_sha256"],
        all_jsonl_gz_sha256=derived["all_jsonl_gz_sha256"],
    )
    home_bytes = vs_mod.inject_html_data(base_html, site_payload).encode("utf-8")
    (site / "index.html").write_bytes(home_bytes)
    mf_files["index.html"] = {"source_rel": "index.html", "sha256": sha256_hex(home_bytes), "size_bytes": len(home_bytes)}

    (site / "site-deploy-manifest.json").write_bytes(
        canonical_json_bytes_pretty({"schema_version": "redcrag-site-manifest/2.1", "targets": {"gh_pages_site": {"files": mf_files}}})
    )

    return {
        "repo_root": repo_root,
        "interop": interop,
        "site": site,
        "index_path": idx_path,
        "baseline_index_path": base_idx_path,
        "inventory_path": inv_path,
        "overlay_path": ov_path,
        "drift_events_path": de_path,
        "gdir": gdir,
        "priv_pem": priv,
        "pub_der": pub_der,
        "pub_sha": pub_sha,
        "att_sha": "c" * 64,
        "inv_obj": inv_obj,
    }


def _make_run(rid: int, *, att: int = 1, status: str = "completed", conclusion: str = "success", created: str = "2026-12-01T10:00:00Z", updated: str = "2026-12-01T10:05:00Z") -> dict:
    return {
        "id": rid,
        "run_attempt": att,
        "path": ".github/workflows/freshness-monitor.yml",
        "status": status,
        "conclusion": conclusion,
        "created_at": created,
        "updated_at": updated,
    }


def _make_hb(rid: int, att: int, done_utc: str) -> dict:
    return {
        "schema_version": "redcrag-probe-heartbeat/1.0",
        "run_id": rid,
        "run_attempt": att,
        "artifact_name": f"probe-heartbeat-run-{rid}-attempt-{att}",
        "probe_completed_at_utc": done_utc,
        "exit_code": 0,
        "probe_branch": "p1_live_probe",
        "per_slug_results": [
            {"slug": "fzf", "camo_checks": [{"camo_url": "https://camo.githubusercontent.com/fzf01", "ok": True}]}
        ],
    }


def _make_drift(
    rid: int,
    att: int,
    done_utc: str,
    *,
    drifted: list[str],
    pending: list[str] | None = None,
    stale_all: bool = False,
) -> dict:
    doc: dict = {
        "schema_version": "redcrag-drift-report/1.0",
        "run_id": rid,
        "run_attempt": att,
        "artifact_name": f"drift-report-run-{rid}-attempt-{att}",
        "probe_completed_at_utc": done_utc,
        "exit_code": 10,
        "probe_branch": "p1_live_probe",
        "drifted_slugs": drifted,
        "pending_confirmation_slugs": pending or [],
        "stale_all_overdue": stale_all,
        "trigger_conditions": ["HEAD_MOVED"] if drifted else ["PROBE_FAILED_OR_OVERDUE"],
        "per_slug_results": [
            {"slug": s, "probe_status": "HEAD_MOVED", "upstream_event_at_utc": done_utc} for s in drifted
        ],
    }
    if stale_all:
        doc["overdue_reason"] = "no_valid_probe_heartbeat_artifact"
        doc["heartbeat_overdue_hours"] = 3.5
        doc["last_known_heartbeat_status"] = "missing_or_unreadable"
        doc["last_known_heartbeat_utc"] = None
    return doc


class TestApplyStaleDowngradeAndSigningBundle(unittest.TestCase):
    def test_out_of_order_gap_101_running_102_done_preserves_gap_and_backfills_earlier_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_p1_sandbox(Path(td))
            now1 = dt.datetime(2026, 12, 1, 12, 10, 0, tzinfo=dt.timezone.utc)
            run101_running = _make_run(101, status="in_progress", conclusion="", created="2026-12-01T10:00:00Z", updated="2026-12-01T10:02:00Z")
            run102_done = _make_run(102, status="completed", conclusion="failure", created="2026-12-01T12:00:00Z", updated="2026-12-01T12:05:00Z")

            dr102 = _make_drift(102, 1, "2026-12-01T12:03:00Z", drifted=["fzf"])
            arts_map = {102: [{"name": "drift-report-run-102-attempt-1", "expired": False, "_payload": dr102}]}

            res1 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=[run101_running, run102_done],
                fetch_attempt_fn=lambda rid, att: run102_done if rid == 102 else run101_running,
                list_artifacts_fn=lambda rid: arts_map.get(rid, []),
                download_json_fn=lambda a: a.get("_payload"),
                monitoring_git_dir=fx["gdir"],
                now_override=now1,
            )
            self.assertEqual(res1["action"], "DEPLOY_AND_CONFIRM")
            self.assertEqual(res1["changed_slugs"], ["fzf"])
            # Healthy llm & unpromoted browser-use MUST be untouched!
            idx_mid = loads_strict_json(fx["index_path"].read_text(encoding="utf-8"))
            by_slug = {r["slug"]: r for r in idx_mid["records"]}
            self.assertEqual(by_slug["fzf"]["freshness_state"], "stale")
            self.assertEqual(by_slug["fzf"]["sla_clock_start_utc"], "2026-12-01T12:03:00Z")
            self.assertEqual(by_slug["llm"]["freshness_state"], "live_monitored")
            self.assertEqual(by_slug["browser-use"]["freshness_state"], "archive_snapshot")

            # Step 1 persisted pending_public_confirmation WITHOUT confirming cursor or advancing watermark
            ov_pending = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            self.assertEqual(ov_pending["cursor_state"]["safe_watermark_run_id"], 0)
            self.assertEqual(ov_pending["cursor_state"]["processed_runs"], {})
            self.assertEqual(ov_pending["downgrades"][0]["public_confirmation_state"], "pending_public_confirmation")

            # Failure resume before confirm: re-running prepare_downgrade_batch MUST reuse existing snapshot & NOT duplicate drift-events.jsonl!
            de_lines_before = fx["drift_events_path"].read_text(encoding="utf-8").splitlines()
            res1_retry = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=[run101_running, run102_done],
                fetch_attempt_fn=lambda rid, att: run102_done if rid == 102 else run101_running,
                list_artifacts_fn=lambda rid: arts_map.get(rid, []),
                download_json_fn=lambda a: a.get("_payload"),
                monitoring_git_dir=fx["gdir"],
                now_override=now1 + dt.timedelta(minutes=5),
            )
            self.assertEqual(res1_retry["action"], "DEPLOY_AND_CONFIRM")
            self.assertEqual(res1_retry["changed_slugs"], [])
            self.assertEqual(res1_retry["pending_slugs"], ["fzf"])
            self.assertEqual(fx["drift_events_path"].read_text(encoding="utf-8").splitlines(), de_lines_before)

            # Rebuild FULL site projection + verify homepage, derived exports, detail page SLA/snapshot, fdo-header, and Camo readback!
            old_home_bytes = (fx["site"] / "index.html").read_bytes()
            old_cat_bytes = (fx["site"] / "ratings/catalog-lite.json").read_bytes()
            asd.rebuild_stale_site_tree(
                index_path=fx["index_path"],
                inventory_path=fx["inventory_path"],
                overlay_path=fx["overlay_path"],
                site_root_dir=fx["site"],
                interop_root=fx["interop"],
            )
            # Homepage & derived exports MUST have updated deterministically!
            self.assertNotEqual((fx["site"] / "index.html").read_bytes(), old_home_bytes)
            self.assertNotEqual((fx["site"] / "ratings/catalog-lite.json").read_bytes(), old_cat_bytes)
            page_txt = (fx["site"] / "projects/fzf/index.html").read_text(encoding="utf-8")
            self.assertIn("2026-12-01T12:03:00Z", page_txt)
            self.assertIn(by_slug["fzf"]["lifecycle_overlay"]["drift_evidence_snapshot_sha256"], page_txt)
            self.assertNotIn("★", page_txt)
            self.assertNotIn("☆", page_txt)

            origin = "https://joy7758.github.io/redcrag"
            old_fzf_rec_bytes = (fx["site"] / "projects/fzf/record.json").read_bytes()
            # Keep original live_monitored record bytes from before rebuild to test stale record.json readback rejection
            old_live_rec_bytes = canonical_json_bytes_pretty(
                next(r for r in loads_strict_json(fx["baseline_index_path"].read_text(encoding="utf-8"))["records"] if r["slug"] == "fzf")
            )
            pub_map = {
                f"{origin}/ratings/index.json": fx["index_path"].read_bytes(),
                f"{origin}/": (fx["site"] / "index.html").read_bytes(),
                f"{origin}/ratings/catalog-lite.json": (fx["site"] / "ratings/catalog-lite.json").read_bytes(),
                f"{origin}/ratings/modified.csv": (fx["site"] / "ratings/modified.csv").read_bytes(),
                f"{origin}/ratings/all.jsonl.gz": (fx["site"] / "ratings/all.jsonl.gz").read_bytes(),
                f"{origin}/ratings/badges/fzf.svg": (fx["site"] / "ratings/badges/fzf.svg").read_bytes(),
                f"{origin}/projects/fzf/": (fx["site"] / "projects/fzf/index.html").read_bytes(),
                f"{origin}/projects/fzf/record.json": old_fzf_rec_bytes,
                f"{origin}/projects/fzf/fdo-header.json": (fx["site"] / "projects/fzf/fdo-header.json").read_bytes(),
                "https://camo.githubusercontent.com/fzf01": (fx["site"] / "ratings/badges/fzf.svg").read_bytes(),
            }
            # Negative P0-2: stale homepage OR stale catalog-lite OR stale projects/<slug>/record.json MUST fail public readback!
            for stale_url, stale_b in (
                (f"{origin}/", old_home_bytes),
                (f"{origin}/ratings/catalog-lite.json", old_cat_bytes),
                (f"{origin}/projects/fzf/record.json", old_live_rec_bytes),
            ):
                bad_map = dict(pub_map)
                bad_map[stale_url] = stale_b
                ok_bad, _ = asd.verify_public_and_camo_downgrade_readback(
                    index_data=idx_mid,
                    inventory_data=fx["inv_obj"],
                    overlay=ov_pending,
                    site_root_dir=fx["site"],
                    retry_attempts=1,
                    http_get_fn=lambda u, m=bad_map: (200, m[u]),
                    http_purge_fn=lambda u: (200, b"ok"),
                )
                self.assertFalse(ok_bad, msg=f"Stale {stale_url} MUST fail readback")

            ok_rb, rb_details = asd.verify_public_and_camo_downgrade_readback(
                index_data=idx_mid,
                inventory_data=fx["inv_obj"],
                overlay=ov_pending,
                site_root_dir=fx["site"],
                retry_attempts=1,
                http_get_fn=lambda u: (200, pub_map[u]),
                http_purge_fn=lambda u: (200, b"ok"),
            )
            self.assertTrue(ok_rb)
            self.assertTrue(rb_details[0]["record_json_ok"])
            self.assertTrue(rb_details[0].get("readback_completed_at_utc"))

            # Confirm settled while 101 is STILL running -> 102 recorded in processed_runs, watermark stays 0 (< 101)!
            conf1 = asd.confirm_settled_batch(
                overlay_path=fx["overlay_path"],
                runs=[run101_running, run102_done],
                deferred_attempts=res1["deferred_attempts"],
                now_override=now1 + dt.timedelta(minutes=2),
            )
            self.assertEqual(conf1["safe_watermark_run_id"], 0)
            ov_after1 = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            self.assertIn("102", ov_after1["cursor_state"]["processed_runs"])
            self.assertNotIn("101", ov_after1["cursor_state"]["processed_runs"])

            # Verify Branch B snapshot passes rating_policy_v12 AND deterministic replay!
            validate_record_policy_and_lifecycle(
                by_slug["fzf"],
                release_phase="p1_live_monitored",
                expected_pubkey_sha256=fx["pub_sha"],
                monitoring_git_dir=str(fx["gdir"]),
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                pub_der=fx["pub_der"],
                inventory=fx["inv_obj"],
            )
            rep1 = cf.verify_deterministic_baseline_replay(
                baseline_index_bytes=fx["baseline_index_path"].read_bytes(),
                current_index_bytes=fx["index_path"].read_bytes(),
                overlay_obj=ov_after1,
                expected_attestation_sha256=fx["att_sha"],
                repo_root=fx["repo_root"],
                site_root_dir=fx["site"],
                manifest=loads_strict_json((fx["site"] / "site-deploy-manifest.json").read_text(encoding="utf-8")),
            )
            self.assertEqual(rep1["replayed_downgrades"], 1)

            # Now delayed run 101 finishes with EARLIER drift (10:03Z < 12:03Z) -> backfill_earlier_drift!
            snap102_path = fx["interop"] / "ratings/drift-snapshots/fzf-run-102-attempt-1.json"
            snap102_bytes_before = snap102_path.read_bytes()
            run101_done = _make_run(101, status="completed", conclusion="failure", created="2026-12-01T10:00:00Z", updated="2026-12-01T10:05:00Z")
            dr101 = _make_drift(101, 1, "2026-12-01T10:03:00Z", drifted=["fzf"])
            arts_map[101] = [{"name": "drift-report-run-101-attempt-1", "expired": False, "_payload": dr101}]

            res2 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=[run101_done, run102_done],
                fetch_attempt_fn=lambda rid, att: run101_done if rid == 101 else run102_done,
                list_artifacts_fn=lambda rid: arts_map.get(rid, []),
                download_json_fn=lambda a: a.get("_payload"),
                monitoring_git_dir=fx["gdir"],
                now_override=now1 + dt.timedelta(minutes=20),
            )
            self.assertEqual(res2["action"], "DEPLOY_AND_CONFIRM")
            self.assertEqual(res2["real_changes"][0]["transition_kind"], "backfill_earlier_drift")
            # Old 102 snapshot MUST be preserved untouched; new 101 snapshot appended!
            self.assertEqual(snap102_path.read_bytes(), snap102_bytes_before)
            snap101_path = fx["interop"] / "ratings/drift-snapshots/fzf-run-101-attempt-1.json"
            self.assertTrue(snap101_path.is_file())
            idx_bf = loads_strict_json(fx["index_path"].read_text(encoding="utf-8"))
            fzf_bf = next(r for r in idx_bf["records"] if r["slug"] == "fzf")
            self.assertEqual(fzf_bf["sla_clock_start_utc"], "2026-12-01T10:03:00Z")
            self.assertEqual(fzf_bf["lifecycle_overlay"]["drift_detected_at_utc"], "2026-12-01T10:03:00Z")
            self.assertEqual(fzf_bf["lifecycle_overlay"]["drift_evidence_snapshot_sha256"], sha256_hex(snap101_path.read_bytes()))

            # Backfilled record passes rating_policy_v12 (:1283-1295 monotonic check!) & deterministic replay!
            validate_record_policy_and_lifecycle(
                fzf_bf,
                release_phase="p1_live_monitored",
                expected_pubkey_sha256=fx["pub_sha"],
                monitoring_git_dir=str(fx["gdir"]),
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                pub_der=fx["pub_der"],
                inventory=fx["inv_obj"],
            )
            asd.rebuild_stale_site_tree(
                index_path=fx["index_path"],
                inventory_path=fx["inventory_path"],
                overlay_path=fx["overlay_path"],
                site_root_dir=fx["site"],
                interop_root=fx["interop"],
            )
            ov_bf = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            rep2 = cf.verify_deterministic_baseline_replay(
                baseline_index_bytes=fx["baseline_index_path"].read_bytes(),
                current_index_bytes=fx["index_path"].read_bytes(),
                overlay_obj=ov_bf,
                expected_attestation_sha256=fx["att_sha"],
                repo_root=fx["repo_root"],
                site_root_dir=fx["site"],
                manifest=loads_strict_json((fx["site"] / "site-deploy-manifest.json").read_text(encoding="utf-8")),
            )
            self.assertEqual(rep2["replayed_downgrades"], 2)

            # Confirming 101 closes the gap -> watermark jumps cleanly to 102!
            conf2 = asd.confirm_settled_batch(
                overlay_path=fx["overlay_path"],
                runs=[run101_done, run102_done],
                deferred_attempts=res2["deferred_attempts"],
                now_override=now1 + dt.timedelta(minutes=25),
            )
            self.assertEqual(conf2["safe_watermark_run_id"], 102)

    def test_day0_day29_rerun_day46_expired_artifact_no_false_branch_c_and_day70_prune(self) -> None:
        day0 = dt.datetime(2026, 12, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
        day29 = day0 + dt.timedelta(days=29)
        day46 = day0 + dt.timedelta(days=46)
        day70 = day0 + dt.timedelta(days=70)

        cs = {"safe_watermark_run_id": 10, "processed_runs": {}}
        # Day 0: run 10 attempt 1 healthy recorded
        asd._record_confirmed_attempt(cs, run_id=10, run_attempt=1, classification="healthy_noop", run_updated_at_utc=fmt_utc(day0))
        self.assertEqual(cs["processed_runs"]["10"]["confirmed_attempt_watermark"], 1)

        # Day 29: same run_id=10 rerun as attempt=2
        run10_att2 = _make_run(10, att=2, created=fmt_utc(day0), updated=fmt_utc(day29))
        selected_29 = asd.select_runs_for_rescan([run10_att2], cs, day29)
        self.assertEqual([r["id"] for r in selected_29], [10])
        fetched_calls: list[tuple[int, int]] = []

        def _fetch(rid: int, att: int) -> dict:
            fetched_calls.append((rid, att))
            return _make_run(rid, att=att, created=fmt_utc(day0), updated=fmt_utc(day29))

        unconf = asd.enumerate_unconfirmed_attempts(run10_att2, cs, _fetch)
        # MUST enumerate ONLY attempt=2, NEVER attempt=1!
        self.assertEqual(fetched_calls, [(10, 2)])
        self.assertEqual(len(unconf), 1)
        asd._record_confirmed_attempt(cs, run_id=10, run_attempt=2, classification="downgrade_confirmed", run_updated_at_utc=fmt_utc(day29))
        self.assertEqual(cs["processed_runs"]["10"]["confirmed_attempt_watermark"], 2)
        self.assertEqual(cs["processed_runs"]["10"]["run_latest_updated_at_utc"], fmt_utc(day29))

        # Day 46 (attempt=1 >45d expired, but 46-29 = 17 <= 40): ledger NOT pruned, zero calls to attempt=1, ZERO Branch C!
        self.assertEqual(asd.prune_processed_runs(cs, day46), [])
        self.assertIn("10", cs["processed_runs"])
        fetched_calls.clear()
        self.assertEqual(asd.enumerate_unconfirmed_attempts(run10_att2, cs, _fetch), [])
        self.assertEqual(fetched_calls, [])

        # Day 70 (70-29 = 41 > 40): S(run) no longer selects run 10, AND P(run_id) safely prunes run 10!
        self.assertEqual(asd.select_runs_for_rescan([run10_att2], cs, day70), [])
        self.assertEqual(asd.prune_processed_runs(cs, day70), ["10"])
        self.assertNotIn("10", cs["processed_runs"])

    def test_inductive_watermark_advances_after_pruning_100_at_200_and_blocks_in_window_rerun(self) -> None:
        now = dt.datetime(2027, 2, 15, 0, 0, 0, tzinfo=dt.timezone.utc)
        old_run100 = _make_run(100, att=1, created=fmt_utc(now - dt.timedelta(days=50)), updated=fmt_utc(now - dt.timedelta(days=50)))
        run200 = _make_run(200, att=1, created=fmt_utc(now - dt.timedelta(days=2)), updated=fmt_utc(now - dt.timedelta(days=2)))
        run201 = _make_run(201, att=1, created=fmt_utc(now - dt.timedelta(hours=1)), updated=fmt_utc(now - dt.timedelta(minutes=55)))

        cs = {
            "safe_watermark_run_id": 200,
            "processed_runs": {
                "200": {"confirmed_attempt_watermark": 1, "confirmed_attempts": {"1": "healthy_noop"}, "run_latest_updated_at_utc": fmt_utc(now - dt.timedelta(days=2))},
                "201": {"confirmed_attempt_watermark": 1, "confirmed_attempts": {"1": "healthy_noop"}, "run_latest_updated_at_utc": fmt_utc(now - dt.timedelta(minutes=55))},
            },
        }
        # Run 100 was legally pruned (>40d old, <= 200); watermark MUST advance cleanly to 201!
        wm = asd.advance_safe_watermark([old_run100, run200, run201], cs, set(), now)
        self.assertEqual(wm, 201)

        # Now an in-window rerun arrives on run 150 (id <= 201, updated 2 days ago <= 35d, unconfirmed attempt=2!)
        run150_rerun = _make_run(150, att=2, status="in_progress", conclusion="", created=fmt_utc(now - dt.timedelta(days=20)), updated=fmt_utc(now - dt.timedelta(days=2)))
        run202 = _make_run(202, att=1, created=fmt_utc(now - dt.timedelta(minutes=10)), updated=fmt_utc(now - dt.timedelta(minutes=5)))
        asd._record_confirmed_attempt(cs, run_id=202, run_attempt=1, classification="healthy_noop", run_updated_at_utc=run202["updated_at"])
        # Condition 2 MUST block watermark at 201 until in-window rerun 150 finishes!
        wm_blocked = asd.advance_safe_watermark([old_run100, run150_rerun, run200, run201, run202], cs, set(), now)
        self.assertEqual(wm_blocked, 201)

    def test_branch_a_lt36_zero_write_ge36_checkpoint_and_already_stale_noop_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_p1_sandbox(Path(td))
            now = dt.datetime(2026, 12, 4, 12, 0, 0, tzinfo=dt.timezone.utc)
            idx_before = fx["index_path"].read_bytes()

            def _make_healthy_runs(n: int):
                runs = []
                arts = {}
                for i in range(1, n + 1):
                    t0 = now - dt.timedelta(hours=(n - i + 1) * 2)
                    r = _make_run(i, att=1, status="completed", conclusion="success", created=fmt_utc(t0), updated=fmt_utc(t0 + dt.timedelta(minutes=5)))
                    runs.append(r)
                    arts[i] = [{"name": f"probe-heartbeat-run-{i}-attempt-1", "expired": False, "_payload": _make_hb(i, 1, fmt_utc(t0 + dt.timedelta(minutes=3)))}]
                return runs, arts

            # 35 pure Branch A -> NOOP_ZERO_WRITE (overlay not even created!)
            runs35, arts35 = _make_healthy_runs(35)
            r35 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=runs35,
                fetch_attempt_fn=lambda rid, att: runs35[rid - 1],
                list_artifacts_fn=lambda rid: arts35[rid],
                download_json_fn=lambda a: a.get("_payload"),
                monitoring_git_dir=fx["gdir"],
                now_override=now,
            )
            self.assertEqual(r35["action"], "NOOP_ZERO_WRITE")
            self.assertFalse(fx["overlay_path"].exists())
            self.assertEqual(fx["index_path"].read_bytes(), idx_before)

            # 36 pure Branch A -> CURSOR_CHECKPOINT_ONLY (index untouched, watermark == 36, ZERO Pages deploy!)
            runs36, arts36 = _make_healthy_runs(36)
            r36 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=runs36,
                fetch_attempt_fn=lambda rid, att: runs36[rid - 1],
                list_artifacts_fn=lambda rid: arts36[rid],
                download_json_fn=lambda a: a.get("_payload"),
                monitoring_git_dir=fx["gdir"],
                now_override=now,
            )
            self.assertEqual(r36["action"], "CURSOR_CHECKPOINT_ONLY")
            self.assertEqual(r36["safe_watermark_run_id"], 36)
            self.assertEqual(fx["index_path"].read_bytes(), idx_before)

            # Downgrade fzf on run 37 and settle it; then run 38 arrives with later drift on already-stale fzf -> already_stale_noop checkpoint!
            r37 = _make_run(37, status="completed", conclusion="failure", created="2026-12-04T13:00:00Z", updated="2026-12-04T13:05:00Z")
            arts36[37] = [{"name": "drift-report-run-37-attempt-1", "expired": False, "_payload": _make_drift(37, 1, "2026-12-04T13:03:00Z", drifted=["fzf"])}]
            prep37 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"], interop_root=fx["interop"], index_path=fx["index_path"],
                overlay_path=fx["overlay_path"], drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"], runs=[*runs36, r37],
                fetch_attempt_fn=lambda rid, att: r37, list_artifacts_fn=lambda rid: arts36[rid],
                download_json_fn=lambda a: a.get("_payload"), monitoring_git_dir=fx["gdir"],
                now_override=dt.datetime(2026, 12, 4, 13, 10, 0, tzinfo=dt.timezone.utc),
            )
            asd.confirm_settled_batch(
                overlay_path=fx["overlay_path"], runs=[*runs36, r37], deferred_attempts=prep37["deferred_attempts"],
                now_override=dt.datetime(2026, 12, 4, 13, 12, 0, tzinfo=dt.timezone.utc),
            )
            idx_after37 = fx["index_path"].read_bytes()
            r38 = _make_run(38, status="completed", conclusion="failure", created="2026-12-04T15:00:00Z", updated="2026-12-04T15:05:00Z")
            arts36[38] = [{"name": "drift-report-run-38-attempt-1", "expired": False, "_payload": _make_drift(38, 1, "2026-12-04T15:03:00Z", drifted=["fzf"])}]
            prep38 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"], interop_root=fx["interop"], index_path=fx["index_path"],
                overlay_path=fx["overlay_path"], drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"], runs=[*runs36, r37, r38],
                fetch_attempt_fn=lambda rid, att: r38, list_artifacts_fn=lambda rid: arts36[rid],
                download_json_fn=lambda a: a.get("_payload"), monitoring_git_dir=fx["gdir"],
                now_override=dt.datetime(2026, 12, 4, 15, 10, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(prep38["action"], "CURSOR_CHECKPOINT_ONLY")
            self.assertEqual(prep38["already_stale_noop_count"], 1)
            self.assertEqual(prep38["safe_watermark_run_id"], 38)
            self.assertEqual(fx["index_path"].read_bytes(), idx_after37)
            ov38 = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            self.assertEqual(ov38["cursor_state"]["processed_runs"]["38"]["confirmed_attempts"]["1"], "already_stale_noop")

    def test_exhaustive_abc_partition_success_empty_artifacts_branch_c_nullable_heartbeat_and_downgrade_only_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_p1_sandbox(Path(td))
            now = dt.datetime(2026, 12, 1, 14, 10, 0, tzinfo=dt.timezone.utc)
            # conclusion == "success" with EMPTY artifacts -> MUST route to Branch C Fail-Closed!
            r_empty = _make_run(50, status="completed", conclusion="success", created="2026-12-01T14:00:00Z", updated="2026-12-01T14:05:00Z")
            br, pl, reason = asd.classify_completed_attempt(r_empty, [], lambda a: None)
            self.assertEqual(br, "branch_c_fallback")
            self.assertIsNone(pl)
            self.assertEqual(reason, "missing_or_corrupt_probe_report")

            # Conflicting BOTH valid heartbeat and valid drift report -> Branch C!
            br_conf, _, _ = asd.classify_completed_attempt(
                r_empty,
                [
                    {"name": "probe-heartbeat-run-50-attempt-1", "expired": False, "_payload": _make_hb(50, 1, "2026-12-01T14:03:00Z")},
                    {"name": "drift-report-run-50-attempt-1", "expired": False, "_payload": _make_drift(50, 1, "2026-12-01T14:03:00Z", drifted=["fzf"])},
                ],
                lambda a: a.get("_payload"),
            )
            self.assertEqual(br_conf, "branch_c_fallback")

            # Execute Branch C with missing_or_unreadable heartbeat (last_known_heartbeat_utc: null) -> downgrades ALL rated (fzf & llm), keeps browser-use untouched!
            res_c = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=[r_empty],
                fetch_attempt_fn=lambda rid, att: r_empty,
                list_artifacts_fn=lambda rid: [],
                download_json_fn=lambda a: None,
                monitoring_git_dir=fx["gdir"],
                last_known_heartbeat=("missing_or_unreadable", None),
                now_override=now,
            )
            self.assertEqual(res_c["action"], "DEPLOY_AND_CONFIRM")
            self.assertEqual(res_c["changed_slugs"], ["fzf", "llm"])
            idx_c = loads_strict_json(fx["index_path"].read_text(encoding="utf-8"))
            for slug in ("fzf", "llm"):
                rec = next(r for r in idx_c["records"] if r["slug"] == slug)
                snap = loads_strict_json((fx["repo_root"] / rec["lifecycle_overlay"]["drift_evidence_snapshot_path"]).read_text(encoding="utf-8"))
                self.assertEqual(snap["snapshot_source_kind"], "missing_or_corrupt_probe_fallback")
                self.assertEqual(snap["raw_source_payload"]["last_known_heartbeat_status"], "missing_or_unreadable")
                self.assertIsNone(snap["raw_source_payload"]["last_known_heartbeat_utc"])
                self.assertEqual(snap["detected_at_utc"], "2026-12-01T14:05:00Z")
                # Must pass rating_policy_v12 full validation!
                validate_record_policy_and_lifecycle(
                    rec,
                    release_phase="p1_live_monitored",
                    expected_pubkey_sha256=fx["pub_sha"],
                    monitoring_git_dir=str(fx["gdir"]),
                    repo_root=fx["repo_root"],
                    interop_root=fx["interop"],
                    pub_der=fx["pub_der"],
                    inventory=fx["inv_obj"],
                )

            # Downgrade-only hard assertions MUST reject ANY mutation outside exact allowlist (including nested notary_attestation)!
            base_idx = loads_strict_json(fx["baseline_index_path"].read_text(encoding="utf-8"))
            for tamper_name, mutate_fn in (
                ("star_raise", lambda d: d["records"][0].update({"official_stars": 4})),
                ("sig_tamper", lambda d: d["records"][0].update({"notary_signature_b64": "AAAA"})),
                ("nested_notary_att", lambda d: d["records"][0]["notary_attestation"].update({"status": "tampered"})),
                ("overlay_camo_tamper", lambda d: d["records"][0]["lifecycle_overlay"]["camo_purge_urls"].append("https://evil.example/x")),
                ("healthy_mutated", lambda d: d["records"][1].update({"headline_zh": "tampered"})),
                ("history_mutated", lambda d: d["historical_records"].append({"fake": 1})),
                ("stale_to_live", lambda d: (d["records"][0].update({"freshness_state": "live_monitored"}), d["records"][0]["lifecycle_overlay"].update({"operational_state": "live_monitored"}))),
            ):
                bad = copy.deepcopy(idx_c)
                mutate_fn(bad)
                with self.assertRaises(PolicyError, msg=tamper_name):
                    asd.assert_downgrade_only_invariants(
                        base_idx if tamper_name != "stale_to_live" else idx_c,
                        bad,
                        allowed_changed_slugs={"fzf"},
                    )

    def test_pagination_incomplete_scan_guard_sla_breach_and_branch_bc_hardening(self) -> None:
        now = dt.datetime(2026, 12, 1, 18, 0, 0, tzinfo=dt.timezone.utc)
        # 1) Multi-page pagination (>100 runs & >100 artifacts)
        page1_runs = [_make_run(200 - i, created="2026-12-01T10:00:00Z", updated="2026-12-01T10:05:00Z") for i in range(100)]
        page2_runs = [_make_run(100 - i, created="2026-11-25T10:00:00Z", updated="2026-11-25T10:05:00Z") for i in range(25)]

        def _get_runs(url: str, _hdrs: dict) -> dict:
            if "&page=1" in url:
                return {"workflow_runs": page1_runs}
            if "&page=2" in url:
                return {"workflow_runs": page2_runs}
            return {"workflow_runs": []}

        all_runs, complete = asd._fetch_paginated_github_runs("joy7758/redcrag", headers={}, now_dt=now, get_json_fn=_get_runs)
        self.assertTrue(complete)
        self.assertEqual(len(all_runs), 125)

        # Incomplete scan (hits max_pages with full 100-item page still inside 40d window) -> scan_complete=False -> watermark & prune MUST NOT advance!
        _, inc_complete = asd._fetch_paginated_github_runs("joy7758/redcrag", headers={}, now_dt=now, get_json_fn=_get_runs, max_pages=1)
        self.assertFalse(inc_complete)
        cs = {"safe_watermark_run_id": 50, "processed_runs": {"40": {"confirmed_attempt_watermark": 1, "confirmed_attempts": {"1": "healthy_noop"}, "run_latest_updated_at_utc": "2026-10-01T00:00:00Z"}}}
        self.assertEqual(asd.advance_safe_watermark(page1_runs, cs, set(), now, scan_complete=False), 50)
        self.assertEqual(asd.prune_processed_runs(cs, now, runs=[], scan_complete=False), [])

        # Live run with higher unconfirmed run_attempt=2 blocks pruning even if old timestamp > 40d
        live_r40 = _make_run(40, att=2, created="2026-10-01T00:00:00Z", updated="2026-10-01T00:05:00Z")
        self.assertEqual(asd.prune_processed_runs(cs, now, runs=[live_r40], scan_complete=True), [])

        # Multi-page artifacts (>100) returns (artifacts, artifacts_complete)
        def _get_arts(url: str, _hdrs: dict) -> dict:
            if "&page=1" in url:
                return {"artifacts": [{"id": i, "name": f"other-{i}"} for i in range(1, 101)]}
            return {"artifacts": [{"id": 101, "name": "probe-heartbeat-run-200-attempt-1"}]}

        arts, arts_complete = asd._fetch_paginated_run_artifacts("joy7758/redcrag", 200, headers={}, get_json_fn=_get_arts)
        self.assertTrue(arts_complete)
        self.assertEqual(len(arts), 101)
        self.assertEqual(arts[-1]["name"], "probe-heartbeat-run-200-attempt-1")

        # Negative P1-1: hitting max_pages on artifacts returns artifacts_complete=False, and prepare_downgrade_batch
        # propagates scan_complete=False without misclassifying as Branch C or advancing watermark!
        arts_trunc, arts_trunc_ok = asd._fetch_paginated_run_artifacts("joy7758/redcrag", 200, headers={}, get_json_fn=_get_arts, max_pages=1)
        self.assertFalse(arts_trunc_ok)
        self.assertEqual(len(arts_trunc), 100)
        with tempfile.TemporaryDirectory() as td_tr:
            fx_tr = _init_p1_sandbox(Path(td_tr))
            r_tr = _make_run(200, status="completed", conclusion="success", created="2026-12-01T12:00:00Z", updated="2026-12-01T12:05:00Z")
            res_tr = asd.prepare_downgrade_batch(
                repo_root=fx_tr["repo_root"],
                interop_root=fx_tr["interop"],
                index_path=fx_tr["index_path"],
                overlay_path=fx_tr["overlay_path"],
                drift_events_path=fx_tr["drift_events_path"],
                baseline_attestation_sha256=fx_tr["att_sha"],
                runs=[r_tr],
                fetch_attempt_fn=lambda rid, att: r_tr,
                list_artifacts_fn=lambda rid: (arts_trunc, False),
                download_json_fn=lambda a: None,
                monitoring_git_dir=fx_tr["gdir"],
                now_override=now,
            )
            self.assertEqual(res_tr["action"], "NOOP_ZERO_WRITE")
            self.assertFalse(res_tr["scan_complete"])
            self.assertEqual(res_tr["incomplete_artifact_runs"], [200])
            self.assertEqual(res_tr["safe_watermark_run_id"], 0)

        # Negative P1-1: _fetch_paginated_github_runs does NOT early-stop on a full page of old runs (earlier created run rerun on page 2!)
        old_p1 = [_make_run(500 - i, created="2026-09-01T00:00:00Z", updated="2026-09-01T00:05:00Z") for i in range(100)]
        rerun_p2 = [_make_run(50, att=2, created="2026-08-01T00:00:00Z", updated="2026-12-01T11:55:00Z")]
        def _get_old_then_rerun(url: str, _hdrs: dict) -> dict:
            if "&page=1" in url:
                return {"workflow_runs": old_p1}
            if "&page=2" in url:
                return {"workflow_runs": rerun_p2}
            return {"workflow_runs": []}
        exh_runs, exh_ok = asd._fetch_paginated_github_runs("joy7758/redcrag", headers={}, now_dt=now, safe_watermark_run_id=600, get_json_fn=_get_old_then_rerun)
        self.assertTrue(exh_ok)
        self.assertIn(50, {int(r["id"]) for r in exh_runs})
        _, cap_ok = asd._fetch_paginated_github_runs("joy7758/redcrag", headers={}, now_dt=now, safe_watermark_run_id=600, get_json_fn=_get_old_then_rerun, max_pages=1)
        self.assertFalse(cap_ok)

        # 2) Unsubstantiated stale_all_overdue=True & missing schema_version/probe_branch/per_slug_results & missing path -> Branch C
        run_b = _make_run(300, status="completed", conclusion="failure", created="2026-12-01T12:00:00Z", updated="2026-12-01T12:05:00Z")
        bogus_overdue = {
            "schema_version": "redcrag-drift-report/1.0",
            "run_id": 300,
            "run_attempt": 1,
            "artifact_name": "drift-report-run-300-attempt-1",
            "probe_completed_at_utc": "2026-12-01T12:03:00Z",
            "exit_code": 10,
            "probe_branch": "p1_live_probe",
            "drifted_slugs": [],
            "pending_confirmation_slugs": [],
            "stale_all_overdue": True,
            "trigger_conditions": ["HEAD_MOVED"],  # missing PROBE_FAILED_OR_OVERDUE & heartbeat evidence!
        }
        br_bad, _, _ = asd.classify_completed_attempt(
            run_b,
            [{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": bogus_overdue}],
            lambda a: a["_payload"],
        )
        self.assertEqual(br_bad, "branch_c_fallback")

        # Negative P1-2: missing path on attempt OR omitted schema_version/probe_branch/per_slug_results on Branch B MUST route to Branch C!
        run_no_path = dict(run_b)
        run_no_path.pop("path")
        br_np, _, _ = asd.classify_completed_attempt(run_no_path, [], lambda a: None)
        self.assertEqual(br_np, "branch_c_fallback")
        valid_dr_base = {
            "schema_version": "redcrag-drift-report/1.0",
            "run_id": 300,
            "run_attempt": 1,
            "artifact_name": "drift-report-run-300-attempt-1",
            "probe_completed_at_utc": "2026-12-01T12:03:00Z",
            "exit_code": 10,
            "probe_branch": "p1_live_probe",
            "drifted_slugs": ["fzf"],
            "pending_confirmation_slugs": [],
            "stale_all_overdue": False,
            "trigger_conditions": ["HEAD_MOVED"],
            "per_slug_results": [{"slug": "fzf", "probe_status": "DRIFTED_HEAD", "upstream_event_at_utc": "2026-12-01T11:30:00Z"}],
        }
        for drop_k in ("schema_version", "probe_branch", "per_slug_results"):
            bad_dr = copy.deepcopy(valid_dr_base)
            bad_dr.pop(drop_k)
            br_drop, _, _ = asd.classify_completed_attempt(
                run_b,
                [{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": bad_dr}],
                lambda a: a["_payload"],
            )
            self.assertEqual(br_drop, "branch_c_fallback", msg=f"Missing {drop_k} must reject Branch B")

        # 3) Branch B upstream_event_at_utc earlier than probe_completed_at_utc drives sla_clock_start_utc + baseline-anchored replay catches tampered homepage template!
        with tempfile.TemporaryDirectory() as td_up:
            fx_up = _init_p1_sandbox(Path(td_up))
            base_home_p = Path(td_up) / "baseline-index.html"
            base_gz_p = Path(td_up) / "baseline-all.jsonl.gz"
            base_mf_p = Path(td_up) / "baseline-manifest.json"
            base_home_p.write_bytes((fx_up["site"] / "index.html").read_bytes())
            base_gz_p.write_bytes((fx_up["site"] / "ratings/all.jsonl.gz").read_bytes())
            base_mf_p.write_bytes((fx_up["site"] / "site-deploy-manifest.json").read_bytes())

            res_up = asd.prepare_downgrade_batch(
                repo_root=fx_up["repo_root"],
                interop_root=fx_up["interop"],
                index_path=fx_up["index_path"],
                overlay_path=fx_up["overlay_path"],
                drift_events_path=fx_up["drift_events_path"],
                baseline_attestation_sha256=fx_up["att_sha"],
                runs=[run_b],
                fetch_attempt_fn=lambda rid, att: run_b,
                list_artifacts_fn=lambda rid: ([{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": valid_dr_base}], True),
                download_json_fn=lambda a: a["_payload"],
                monitoring_git_dir=fx_up["gdir"],
                now_override=dt.datetime(2026, 12, 1, 12, 6, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(res_up["action"], "DEPLOY_AND_CONFIRM")
            idx_up = loads_strict_json(fx_up["index_path"].read_text(encoding="utf-8"))
            fzf_up = next(r for r in idx_up["records"] if r["slug"] == "fzf")
            # SLA clock MUST start at upstream_event_at_utc (11:30Z), NOT probe_completed_at_utc (12:03Z)!
            self.assertEqual(fzf_up["sla_clock_start_utc"], "2026-12-01T11:30:00Z")
            asd.rebuild_stale_site_tree(
                index_path=fx_up["index_path"],
                inventory_path=fx_up["inventory_path"],
                overlay_path=fx_up["overlay_path"],
                site_root_dir=fx_up["site"],
                interop_root=fx_up["interop"],
                baseline_index_path=fx_up["baseline_index_path"],
                baseline_manifest_path=base_mf_p,
                baseline_homepage_path=base_home_p,
                baseline_all_jsonl_gz_path=base_gz_p,
                repo_root=fx_up["repo_root"],
            )
            cur_mf = loads_strict_json((fx_up["site"] / "site-deploy-manifest.json").read_text(encoding="utf-8"))
            base_mf = loads_strict_json(base_mf_p.read_text(encoding="utf-8"))
            # Positive baseline-anchored replay passes!
            cf.verify_deterministic_baseline_replay(
                baseline_index_bytes=fx_up["baseline_index_path"].read_bytes(),
                current_index_bytes=fx_up["index_path"].read_bytes(),
                overlay_obj=loads_strict_json(fx_up["overlay_path"].read_text(encoding="utf-8")),
                expected_attestation_sha256=fx_up["att_sha"],
                repo_root=fx_up["repo_root"],
                site_root_dir=fx_up["site"],
                manifest=cur_mf,
                inventory_data=fx_up["inv_obj"],
                baseline_manifest=base_mf,
                baseline_homepage_bytes=base_home_p.read_bytes(),
                baseline_all_jsonl_gz_bytes=base_gz_p.read_bytes(),
            )
            # Negative P0-2: mutating current site/index.html template AND updating current manifest MUST STILL FAIL against signed baseline_homepage!
            tampered_home = (fx_up["site"] / "index.html").read_bytes() + b"\n<!-- tampered -->\n"
            (fx_up["site"] / "index.html").write_bytes(tampered_home)
            cur_mf_tamp = copy.deepcopy(cur_mf)
            cur_mf_tamp["targets"]["gh_pages_site"]["files"]["index.html"]["sha256"] = sha256_hex(tampered_home)
            cur_mf_tamp["targets"]["gh_pages_site"]["files"]["index.html"]["size_bytes"] = len(tampered_home)
            with self.assertRaises(ValueError):
                cf.verify_deterministic_baseline_replay(
                    baseline_index_bytes=fx_up["baseline_index_path"].read_bytes(),
                    current_index_bytes=fx_up["index_path"].read_bytes(),
                    overlay_obj=loads_strict_json(fx_up["overlay_path"].read_text(encoding="utf-8")),
                    expected_attestation_sha256=fx_up["att_sha"],
                    repo_root=fx_up["repo_root"],
                    site_root_dir=fx_up["site"],
                    manifest=cur_mf_tamp,
                    inventory_data=fx_up["inv_obj"],
                    baseline_manifest=base_mf,
                    baseline_homepage_bytes=base_home_p.read_bytes(),
                    baseline_all_jsonl_gz_bytes=base_gz_p.read_bytes(),
                )

        # 4) Reversed attempt timestamps (created_at > updated_at) -> distinct Branch C unverifiable_attempt_api_metadata preserving raw API response + 6h SLA breach settlement!
        with tempfile.TemporaryDirectory() as td:
            fx = _init_p1_sandbox(Path(td))
            parent_run = _make_run(301, status="completed", conclusion="failure", created="2026-12-01T10:00:00Z", updated="2026-12-01T10:10:00Z")
            rev_att = _make_run(301, status="completed", conclusion="failure", created="2026-12-01T10:10:00Z", updated="2026-12-01T10:00:00Z")
            res_rev = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=[parent_run],
                fetch_attempt_fn=lambda rid, att: rev_att,
                list_artifacts_fn=lambda rid: ([], True),
                download_json_fn=lambda a: None,
                monitoring_git_dir=fx["gdir"],
                now_override=dt.datetime(2026, 12, 1, 10, 15, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(res_rev["action"], "DEPLOY_AND_CONFIRM")
            snap_301 = loads_strict_json((fx["interop"] / "ratings/drift-snapshots/fzf-run-301-attempt-1.json").read_text(encoding="utf-8"))
            self.assertEqual(snap_301["raw_source_payload"]["fallback_reason"], "unverifiable_attempt_api_metadata")
            self.assertNotIn("monitor_run", snap_301["raw_source_payload"])
            self.assertEqual(snap_301["raw_source_payload"]["raw_attempt_api_response"]["created_at"], "2026-12-01T10:10:00Z")
            self.assertEqual(snap_301["raw_source_payload"]["raw_attempt_api_response"]["updated_at"], "2026-12-01T10:00:00Z")
            # Confirm 7 hours later -> stars STILL confirmed dimmed AND sla_breach explicitly recorded!
            conf_breach = asd.confirm_settled_batch(
                overlay_path=fx["overlay_path"],
                runs=[parent_run],
                deferred_attempts=res_rev["deferred_attempts"],
                now_override=dt.datetime(2026, 12, 1, 17, 30, 0, tzinfo=dt.timezone.utc),
                sla_budget_hours=6.0,
            )
            self.assertEqual(conf_breach["confirmed_slugs"], ["fzf", "llm"])
            self.assertEqual(len(conf_breach["sla_breaches"]), 2)
            ov_b = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            self.assertTrue(all(d["sla_breach"] is True for d in ov_b["downgrades"]))

        # 5) P0-2: Pre-P1 failed run (id <= p1_activation_min_run_id OR created_at < p1_activation_utc) MUST be excluded on first P1 launch!
        with tempfile.TemporaryDirectory() as td_act:
            fx_a = _init_p1_sandbox(Path(td_act))
            pre_p1_fail = _make_run(8999, status="completed", conclusion="failure", created="2026-12-01T08:00:00Z", updated="2026-12-01T08:02:00Z")
            post_p1_fail_earlier_ts = _make_run(9005, status="completed", conclusion="failure", created="2026-12-01T09:59:00Z", updated="2026-12-01T10:02:00Z")
            res_act = asd.prepare_downgrade_batch(
                repo_root=fx_a["repo_root"],
                interop_root=fx_a["interop"],
                index_path=fx_a["index_path"],
                overlay_path=fx_a["overlay_path"],
                drift_events_path=fx_a["drift_events_path"],
                baseline_attestation_sha256=fx_a["att_sha"],
                runs=[pre_p1_fail, post_p1_fail_earlier_ts],
                fetch_attempt_fn=lambda rid, att: pre_p1_fail if rid == 8999 else post_p1_fail_earlier_ts,
                list_artifacts_fn=lambda rid: ([], True),
                download_json_fn=lambda a: None,
                monitoring_git_dir=fx_a["gdir"],
                now_override=dt.datetime(2026, 12, 1, 12, 10, 0, tzinfo=dt.timezone.utc),
                p1_activation_min_run_id=9001,
                p1_activation_utc="2026-12-01T10:00:00Z",
            )
            self.assertEqual(res_act["action"], "NOOP_ZERO_WRITE")
            self.assertEqual(res_act["changed_slugs"], [])
            self.assertEqual(res_act["safe_watermark_run_id"], 9001)

        # 6) P0-2: CLI confirm-settled MUST fail closed when --readback-receipt-json is missing; valid readback_completed_at_utc drives exact SLA without wall-time override!
        with tempfile.TemporaryDirectory() as td_cs:
            fx_cs = _init_p1_sandbox(Path(td_cs))
            r_cs = _make_run(9100, status="completed", conclusion="failure", created="2026-12-01T10:00:00Z", updated="2026-12-01T10:05:00Z")
            res_cs = asd.prepare_downgrade_batch(
                repo_root=fx_cs["repo_root"],
                interop_root=fx_cs["interop"],
                index_path=fx_cs["index_path"],
                overlay_path=fx_cs["overlay_path"],
                drift_events_path=fx_cs["drift_events_path"],
                baseline_attestation_sha256=fx_cs["att_sha"],
                runs=[r_cs],
                fetch_attempt_fn=lambda rid, att: r_cs,
                list_artifacts_fn=lambda rid: ([], True),
                download_json_fn=lambda a: None,
                monitoring_git_dir=fx_cs["gdir"],
                now_override=dt.datetime(2026, 12, 1, 10, 6, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(res_cs["action"], "DEPLOY_AND_CONFIRM")
            with self.assertRaises(PolicyError):
                asd.main([
                    "--phase", "confirm-settled",
                    "--overlay", str(fx_cs["overlay_path"]),
                    "--readback-receipt-json", str(Path(td_cs) / "missing-receipt.json"),
                ])
            # Negative P0-2: dict verified_slugs {"fzf": false} OR readback earlier than drift MUST fail closed!
            bad_dict_rb = Path(td_cs) / "bad-dict-rb.json"
            ov_cs_bytes = fx_cs["overlay_path"].read_bytes()
            ov_cs_obj = loads_strict_json(ov_cs_bytes.decode("utf-8"))
            snaps_cs = {d["slug"]: d["drift_evidence_snapshot_sha256"] for d in ov_cs_obj["downgrades"]}
            bad_dict_rb.write_bytes(canonical_json_bytes_pretty({
                "schema_version": "redcrag-readback-receipt/1.0",
                "overlay_sha256": sha256_hex(ov_cs_bytes),
                "pending_snapshot_sha256_by_slug": snaps_cs,
                "readback_ok": True,
                "readback_completed_at_utc": "2026-12-01T11:05:00Z",
                "verified_slugs": {"fzf": False, "llm": False},
                "details": [],
            }))
            with self.assertRaises(PolicyError):
                asd.main([
                    "--phase", "confirm-settled",
                    "--overlay", str(fx_cs["overlay_path"]),
                    "--readback-receipt-json", str(bad_dict_rb),
                ])
            # Earlier-than-drift readback timestamp MUST raise PolicyError (never clamp negative elapsed to 0h!)
            with self.assertRaises(PolicyError):
                asd.confirm_settled_batch(
                    overlay_path=fx_cs["overlay_path"],
                    runs=[r_cs],
                    deferred_attempts=res_cs["deferred_attempts"],
                    readback_completed_at_utc="2026-12-01T09:00:00Z",
                    sla_budget_hours=6.0,
                )
            # Concurrent overlay modification between receipt verification and settlement MUST abort fail-closed!
            with self.assertRaises(PolicyError):
                asd.confirm_settled_batch(
                    overlay_path=fx_cs["overlay_path"],
                    runs=[r_cs],
                    deferred_attempts=res_cs["deferred_attempts"],
                    readback_completed_at_utc="2026-12-01T11:05:00Z",
                    expected_overlay_sha256="0" * 64,
                    sla_budget_hours=6.0,
                )
            # CLI confirm-settled: concurrent overlay change during GitHub API fetch MUST abort settlement!
            valid_cli_rb = Path(td_cs) / "valid-cli-rb.json"
            valid_cli_rb.write_bytes(canonical_json_bytes_pretty({
                "schema_version": "redcrag-readback-receipt/1.0",
                "overlay_sha256": sha256_hex(ov_cs_bytes),
                "pending_snapshot_sha256_by_slug": snaps_cs,
                "readback_ok": True,
                "readback_completed_at_utc": "2026-12-01T11:05:00Z",
                "verified_slugs": sorted(snaps_cs.keys()),
                "details": [
                    {
                        "slug": sl,
                        "ok": True,
                        "index_match": True,
                        "homepage_and_derived_ok": True,
                        "badge_ok": True,
                        "page_ok": True,
                        "record_json_ok": True,
                        "fdo_header_ok": True,
                        "camo_ok": True,
                    }
                    for sl in sorted(snaps_cs.keys())
                ],
            }))
            orig_fetch_gh = asd._fetch_github_runs_and_helpers
            try:
                def _mutating_fetch(*_a, **_kw):
                    # Simulate a concurrent writer modifying overlay_path while GitHub API query runs
                    tampered_ov = copy.deepcopy(ov_cs_obj)
                    tampered_ov["cursor_state"]["safe_watermark_run_id"] = 99999
                    fx_cs["overlay_path"].write_bytes(canonical_json_bytes_pretty(tampered_ov))
                    return [r_cs], True, (lambda rid, att: r_cs), (lambda rid: ([], True)), (lambda a: None)

                asd._fetch_github_runs_and_helpers = _mutating_fetch
                with self.assertRaises(PolicyError):
                    asd.main([
                        "--phase", "confirm-settled",
                        "--overlay", str(fx_cs["overlay_path"]),
                        "--readback-receipt-json", str(valid_cli_rb),
                    ])
                # Restore original bytes and verify unmutated CLI confirm-settled passes end-to-end!
                fx_cs["overlay_path"].write_bytes(ov_cs_bytes)
                asd._fetch_github_runs_and_helpers = lambda *_a, **_kw: ([r_cs], True, (lambda rid, att: r_cs), (lambda rid: ([], True)), (lambda a: None))
                self.assertEqual(
                    asd.main([
                        "--phase", "confirm-settled",
                        "--overlay", str(fx_cs["overlay_path"]),
                        "--readback-receipt-json", str(valid_cli_rb),
                    ]),
                    0,
                )
            finally:
                asd._fetch_github_runs_and_helpers = orig_fetch_gh
            ov_ex = loads_strict_json(fx_cs["overlay_path"].read_text(encoding="utf-8"))
            self.assertEqual(ov_ex["downgrades"][0]["public_confirmation_state"], "confirmed_zero_star")
            self.assertEqual(ov_ex["downgrades"][0]["confirmed_at_utc"], "2026-12-01T11:05:00Z")
            self.assertEqual(ov_ex["downgrades"][0]["sla_elapsed_hours"], 1.0)

        # 7) P1-1: Malformed API pagination responses (missing 'workflow_runs' / 'artifacts') MUST return complete=False!
        _, bad_runs_ok = asd._fetch_paginated_github_runs("joy7758/redcrag", headers={}, now_dt=now, get_json_fn=lambda u, h: {"message": "error"})
        self.assertFalse(bad_runs_ok)
        _, bad_arts_ok = asd._fetch_paginated_run_artifacts("joy7758/redcrag", 200, headers={}, get_json_fn=lambda u, h: {"message": "error"})
        self.assertFalse(bad_arts_ok)

        # 8) P1-2: Strict per-field schema/enum checks (no `or` masking malformed fields) + valid PINNED_CURRENT release/camo drift preserved!
        for case_name, bad_ent in (
            ("unknown_status_only", {"slug": "fzf", "probe_status": "UNKNOWN_NON_CANONICAL_STATUS"}),
            ("unknown_status_with_valid_tag", {"slug": "fzf", "probe_status": "UNKNOWN_STATUS", "new_release_tag": "v2.0"}),
            ("valid_status_malformed_tag", {"slug": "fzf", "probe_status": "HEAD_MOVED", "new_release_tag": 123}),
            ("valid_status_malformed_paths", {"slug": "fzf", "probe_status": "HEAD_MOVED", "sensitive_paths_changed": [123]}),
            ("valid_status_malformed_camo", {"slug": "fzf", "probe_status": "HEAD_MOVED", "camo_checks": [{"camo_url": "http://bad", "ok": "no"}]}),
            ("whitespace_only_probe_error", {"slug": "fzf", "probe_status": "PROBE_ERROR:   "}),
        ):
            bad_dr = copy.deepcopy(valid_dr_base)
            bad_dr["per_slug_results"] = [bad_ent]
            br_bad_e, _, _ = asd.classify_completed_attempt(
                run_b,
                [{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": bad_dr}],
                lambda a: a["_payload"],
            )
            self.assertEqual(br_bad_e, "branch_c_fallback", msg=f"Case {case_name} must reject Branch B")

        # Positive P1-2: Valid PINNED_CURRENT + new_release_tag OR failing Camo check MUST STILL pass Branch B
        # on BOTH stale_all_overdue=False AND stale_all_overdue=True, INCLUDING when check_freshness appends
        # a same-slug kind=='history' ARCHIVE_SKIPPED row afterwards, AND prepare_downgrade_batch MUST stay
        # single-slug scoped and preserve the current row's upstream_event_at_utc!
        hist_row_fzf = {"kind": "history", "slug": "fzf", "probe_status": "ARCHIVE_SKIPPED", "upstream_event_at_utc": None}
        for ok_name, ok_rows in (
            ("pinned_with_new_release", [{"kind": "current", "slug": "fzf", "probe_status": "PINNED_CURRENT", "new_release_tag": "v0.60.0", "upstream_event_at_utc": "2026-12-01T11:30:00Z"}]),
            ("pinned_with_new_release_plus_history", [{"kind": "current", "slug": "fzf", "probe_status": "PINNED_CURRENT", "new_release_tag": "v0.60.0", "upstream_event_at_utc": "2026-12-01T11:30:00Z"}, hist_row_fzf]),
            ("pinned_with_camo_drift_plus_history", [{"kind": "current", "slug": "fzf", "probe_status": "PINNED_CURRENT", "camo_checks": [{"camo_url": "https://camo.githubusercontent.com/fzf01", "ok": False}]}, hist_row_fzf]),
        ):
            for sa_flag in (False, True):
                ok_dr = copy.deepcopy(valid_dr_base)
                ok_dr["per_slug_results"] = ok_rows
                ok_dr["stale_all_overdue"] = sa_flag
                if sa_flag:
                    ok_dr["trigger_conditions"] = ["HEAD_MOVED", "PROBE_FAILED_OR_OVERDUE"]
                    ok_dr["overdue_reason"] = "heartbeat_overdue"
                    ok_dr["last_known_heartbeat_status"] = "missing_or_unreadable"
                    ok_dr["last_known_heartbeat_utc"] = None
                br_ok_e, _, _ = asd.classify_completed_attempt(
                    run_b,
                    [{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": ok_dr}],
                    lambda a: a["_payload"],
                )
                self.assertEqual(br_ok_e, "branch_b_drift_report", msg=f"Case {ok_name} (stale_all={sa_flag}) must accept Branch B")

        # End-to-end check: stale_all_overdue=False with current+history rows MUST downgrade ONLY fzf (NOT llm!)
        # and extract SLA start 11:30Z from the current row without being overwritten by history's None!
        with tempfile.TemporaryDirectory() as td_hist:
            fx_h = _init_p1_sandbox(Path(td_hist))
            dr_cur_hist = copy.deepcopy(valid_dr_base)
            dr_cur_hist["per_slug_results"] = [
                {"kind": "current", "slug": "fzf", "probe_status": "PINNED_CURRENT", "new_release_tag": "v0.60.0", "upstream_event_at_utc": "2026-12-01T11:30:00Z"},
                hist_row_fzf,
            ]
            res_hist = asd.prepare_downgrade_batch(
                repo_root=fx_h["repo_root"],
                interop_root=fx_h["interop"],
                index_path=fx_h["index_path"],
                overlay_path=fx_h["overlay_path"],
                drift_events_path=fx_h["drift_events_path"],
                baseline_attestation_sha256=fx_h["att_sha"],
                runs=[run_b],
                fetch_attempt_fn=lambda rid, att: run_b,
                list_artifacts_fn=lambda rid: ([{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": dr_cur_hist}], True),
                download_json_fn=lambda a: a["_payload"],
                monitoring_git_dir=fx_h["gdir"],
                now_override=dt.datetime(2026, 12, 1, 12, 6, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(res_hist["action"], "DEPLOY_AND_CONFIRM")
            self.assertEqual(res_hist["changed_slugs"], ["fzf"])
            idx_h = loads_strict_json(fx_h["index_path"].read_text(encoding="utf-8"))
            by_h = {r["slug"]: r for r in idx_h["records"]}
            self.assertEqual(by_h["fzf"]["freshness_state"], "stale")
            self.assertEqual(by_h["fzf"]["sla_clock_start_utc"], "2026-12-01T11:30:00Z")
            self.assertEqual(by_h["llm"]["freshness_state"], "live_monitored")

        # Negative P1-2: Duplicate kind=='current' rows (or duplicate omitted-kind rows) for same slug MUST fail closed to Branch C!
        for dup_name, dup_rows in (
            ("dup_current", [{"kind": "current", "slug": "fzf", "probe_status": "HEAD_MOVED"}, {"kind": "current", "slug": "fzf", "probe_status": "PINNED_CURRENT"}]),
            ("dup_mixed_none_current", [{"slug": "fzf", "probe_status": "HEAD_MOVED"}, {"kind": "current", "slug": "fzf", "probe_status": "HEAD_MOVED"}]),
            ("invalid_kind", [{"kind": "unknown_kind", "slug": "fzf", "probe_status": "HEAD_MOVED"}]),
        ):
            dup_cur_dr = copy.deepcopy(valid_dr_base)
            dup_cur_dr["per_slug_results"] = dup_rows
            br_dup, _, _ = asd.classify_completed_attempt(
                run_b,
                [{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": dup_cur_dr}],
                lambda a: a["_payload"],
            )
            self.assertEqual(br_dup, "branch_c_fallback", msg=f"Case {dup_name} must fail closed to Branch C")

        bad_overdue_empty_psr = {
            "schema_version": "redcrag-drift-report/1.0",
            "run_id": 300,
            "run_attempt": 1,
            "artifact_name": "drift-report-run-300-attempt-1",
            "probe_completed_at_utc": "2026-12-01T12:03:00Z",
            "exit_code": 10,
            "probe_branch": "p1_live_probe",
            "drifted_slugs": ["fzf"],
            "pending_confirmation_slugs": [],
            "stale_all_overdue": True,
            "overdue_reason": "heartbeat_overdue",
            "last_known_heartbeat_status": "missing_or_unreadable",
            "last_known_heartbeat_utc": None,
            "trigger_conditions": ["PROBE_FAILED_OR_OVERDUE", "HEAD_MOVED"],
            "per_slug_results": [],
        }
        br_oep, _, _ = asd.classify_completed_attempt(
            run_b,
            [{"name": "drift-report-run-300-attempt-1", "expired": False, "_payload": bad_overdue_empty_psr}],
            lambda a: a["_payload"],
        )
        self.assertEqual(br_oep, "branch_c_fallback")

    def test_export_signing_payloads_pure_data_bundle_and_zero_script_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_p1_sandbox(Path(td))
            idx_data = loads_strict_json(fx["index_path"].read_text(encoding="utf-8"))
            stage1_dir = Path(td) / "pure-data-stage1"
            stage2_dir = Path(td) / "pure-data-stage2"
            gov = {"schema_version": "redcrag-governance-authorization/2.0", "approved_by": "zhangbin", "authorized_static_stale_sla_hours": 6}
            att_unsigned_inner = {"p1_staleness_enforcement_mode": "static_github_actions_6h_sla", "governance_authorization": copy.deepcopy(gov)}
            pm = {"schema_version": "redcrag-phase33-promotion-manifest/1.0", "promoted_slugs": ["fzf"]}

            # Negative: stage1-inner MUST refuse exporting outer attestation before inner governance_authorization is signed!
            with self.assertRaises(PolicyError):
                esp.export_signing_bundle(
                    stage="stage1-inner",
                    index_data=idx_data,
                    promoted_slugs=["fzf"],
                    governance_authorization_unsigned=gov,
                    promotion_manifest_unsigned=pm,
                    live_monitoring_attestation_unsigned=att_unsigned_inner,
                    out_dir=Path(td) / "refused-mixed",
                )
            self.assertFalse((Path(td) / "refused-mixed").exists())

            # Negative: stage2-outer MUST refuse unsigned governance_authorization and create ZERO files!
            with self.assertRaises(PolicyError):
                esp.export_signing_bundle(
                    stage="stage2-outer",
                    live_monitoring_attestation_unsigned=att_unsigned_inner,
                    pub_der=fx["pub_der"],
                    expected_pubkey_sha256=fx["pub_sha"],
                    out_dir=stage2_dir,
                )
            self.assertFalse(stage2_dir.exists())

            # Stage 1 positive: export ONLY inner payloads into fresh dir
            mf1 = esp.export_signing_bundle(
                stage="stage1-inner",
                index_data=idx_data,
                promoted_slugs=["fzf"],
                governance_authorization_unsigned=gov,
                promotion_manifest_unsigned=pm,
                out_dir=stage1_dir,
            )
            self.assertTrue(mf1["pure_data_only"])
            self.assertEqual(mf1["export_stage"], "stage1-inner")
            self.assertEqual(mf1["payload_count"], 3)
            self.assertTrue((stage1_dir / "SIGNING-REVIEW-SUMMARY.md").is_file())
            self.assertTrue((stage1_dir / "payload-manifest.json").is_file())

            # Reusing existing out_dir MUST fail closed!
            with self.assertRaises(PolicyError):
                esp.export_signing_bundle(
                    stage="stage1-inner",
                    index_data=idx_data,
                    promoted_slugs=["fzf"],
                    governance_authorization_unsigned=gov,
                    promotion_manifest_unsigned=pm,
                    out_dir=stage1_dir,
                )

            # Sign exported inner record & governance payloads with OpenSSL
            fzf_bin = (stage1_dir / "payloads" / "record-fzf.bin").read_bytes()
            fzf_rec = next(r for r in idx_data["records"] if r["slug"] == "fzf")
            self.assertEqual(fzf_bin, compute_notary_v11_payload_bytes(fzf_rec))
            sig = _sign_ed25519(fx["priv_pem"], fzf_bin)
            self.assertTrue(verify_openssl_ed25519(fzf_bin, sig, fx["pub_der"]))

            gov_bin = (stage1_dir / "payloads" / "governance-authorization.bin").read_bytes()
            gov_signed = copy.deepcopy(gov)
            gov_signed["founder_ed25519_signature_b64"] = _sign_ed25519(fx["priv_pem"], gov_bin)

            # Stage 2 positive: ONLY after inner governance_authorization signature verifies cryptographically!
            att_ready = {"p1_staleness_enforcement_mode": "static_github_actions_6h_sla", "governance_authorization": gov_signed}
            mf2 = esp.export_signing_bundle(
                stage="stage2-outer",
                live_monitoring_attestation_unsigned=att_ready,
                pub_der=fx["pub_der"],
                expected_pubkey_sha256=fx["pub_sha"],
                out_dir=stage2_dir,
            )
            self.assertEqual(mf2["export_stage"], "stage2-outer")
            self.assertEqual(mf2["payload_count"], 1)
            self.assertTrue((stage2_dir / "payloads" / "live-monitoring-attestation.bin").is_file())

            # Symlink root AND symlinked grandparent ancestor MUST BOTH fail closed (P1-6)!
            sym_dir = Path(td) / "sym-bundle"
            os.symlink(stage1_dir, sym_dir)
            with self.assertRaises(PolicyError):
                esp.assert_pure_data_bundle_dir(sym_dir)

            real_gp = Path(td) / "real-gp"
            (real_gp / "sub").mkdir(parents=True)
            sym_gp = Path(td) / "sym-gp"
            os.symlink(real_gp, sym_gp)
            with self.assertRaises(PolicyError):
                esp.export_signing_bundle(
                    stage="stage1-inner",
                    index_data=idx_data,
                    promoted_slugs=["fzf"],
                    governance_authorization_unsigned=gov,
                    promotion_manifest_unsigned=pm,
                    out_dir=sym_gp / "sub" / "fresh-out",
                )
            self.assertFalse((real_gp / "sub" / "fresh-out").exists())

            # Negative P1-6: trusted_base_dir whose ancestor contains a symlink MUST ALSO fail closed!
            with self.assertRaises(PolicyError):
                esp.export_signing_bundle(
                    stage="stage1-inner",
                    index_data=idx_data,
                    promoted_slugs=["fzf"],
                    governance_authorization_unsigned=gov,
                    promotion_manifest_unsigned=pm,
                    out_dir=sym_gp / "sub" / "fresh-out-trusted",
                    trusted_base_dir=sym_gp / "sub",
                )
            self.assertFalse((real_gp / "sub" / "fresh-out-trusted").exists())

            # Injecting a .sh script or chmod +x file MUST fail assert_pure_data_bundle_dir!
            evil_sh = stage1_dir / "sign.sh"
            evil_sh.write_text("#!/bin/sh\necho nope\n", encoding="utf-8")
            with self.assertRaises(PolicyError):
                esp.assert_pure_data_bundle_dir(stage1_dir)
            evil_sh.unlink()

            os.chmod(stage1_dir / "payloads" / "record-fzf.bin", 0o755)
            with self.assertRaises(PolicyError):
                esp.assert_pure_data_bundle_dir(stage1_dir)

    def test_shared_overlay_mutex_across_replace_and_commit_stage_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_p1_sandbox(Path(td))
            r9200 = _make_run(9200, status="completed", conclusion="failure", created="2026-12-01T10:00:00Z", updated="2026-12-01T10:05:00Z")
            dr9200 = _make_drift(9200, 1, "2026-12-01T10:03:00Z", drifted=["fzf"])
            prep0 = asd.prepare_downgrade_batch(
                repo_root=fx["repo_root"],
                interop_root=fx["interop"],
                index_path=fx["index_path"],
                overlay_path=fx["overlay_path"],
                drift_events_path=fx["drift_events_path"],
                baseline_attestation_sha256=fx["att_sha"],
                runs=[r9200],
                fetch_attempt_fn=lambda rid, att: r9200,
                list_artifacts_fn=lambda rid: ([{"name": "drift-report-run-9200-attempt-1", "expired": False, "_payload": dr9200}], True),
                download_json_fn=lambda a: a["_payload"],
                monitoring_git_dir=fx["gdir"],
                now_override=dt.datetime(2026, 12, 1, 10, 6, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(prep0["changed_slugs"], ["fzf"])
            ov_before_bytes = fx["overlay_path"].read_bytes()
            ov_before_sha = sha256_hex(ov_before_bytes)

            # 1) Cross-writer serialization across os.replace: prepare_downgrade_batch holds the shared parent-directory
            # mutex while adding llm; concurrent confirm_settled_batch MUST block until prepare finishes os.replace,
            # then see the updated digest != ov_before_sha and abort fail-closed WITHOUT clobbering llm!
            r9201 = _make_run(9201, status="completed", conclusion="failure", created="2026-12-01T10:10:00Z", updated="2026-12-01T10:15:00Z")
            dr9201 = _make_drift(9201, 1, "2026-12-01T10:13:00Z", drifted=["llm"])
            prep_in_lock = threading.Event()
            release_prep = threading.Event()
            timeline: list[str] = []
            confirm_exc: list[BaseException] = []

            def _blocking_fetch(rid: int, att: int) -> dict:
                if rid == 9201:
                    prep_in_lock.set()
                    release_prep.wait(timeout=5.0)
                    return r9201
                return r9200

            def _run_prep() -> None:
                asd.prepare_downgrade_batch(
                    repo_root=fx["repo_root"],
                    interop_root=fx["interop"],
                    index_path=fx["index_path"],
                    overlay_path=fx["overlay_path"],
                    drift_events_path=fx["drift_events_path"],
                    baseline_attestation_sha256=fx["att_sha"],
                    runs=[r9200, r9201],
                    fetch_attempt_fn=_blocking_fetch,
                    list_artifacts_fn=lambda rid: (
                        [{"name": f"drift-report-run-{rid}-attempt-1", "expired": False, "_payload": dr9201 if rid == 9201 else dr9200}],
                        True,
                    ),
                    download_json_fn=lambda a: a["_payload"],
                    monitoring_git_dir=fx["gdir"],
                    now_override=dt.datetime(2026, 12, 1, 10, 16, 0, tzinfo=dt.timezone.utc),
                )
                timeline.append("prep_done")

            def _run_confirm() -> None:
                try:
                    asd.confirm_settled_batch(
                        overlay_path=fx["overlay_path"],
                        runs=[r9200],
                        deferred_attempts=prep0["deferred_attempts"],
                        readback_completed_at_utc="2026-12-01T11:05:00Z",
                        expected_overlay_sha256=ov_before_sha,
                        sla_budget_hours=6.0,
                    )
                except BaseException as exc:
                    confirm_exc.append(exc)
                finally:
                    timeline.append("confirm_done")

            t_prep = threading.Thread(target=_run_prep)
            t_prep.start()
            self.assertTrue(prep_in_lock.wait(timeout=5.0))
            t_conf = threading.Thread(target=_run_confirm)
            t_conf.start()
            # confirm_settled_batch MUST stay blocked on shared parent-directory flock while prepare holds it!
            t_conf.join(timeout=0.15)
            self.assertTrue(t_conf.is_alive())
            release_prep.set()
            t_prep.join(timeout=5.0)
            t_conf.join(timeout=5.0)
            self.assertEqual(timeline, ["prep_done", "confirm_done"])
            self.assertEqual(len(confirm_exc), 1)
            self.assertIsInstance(confirm_exc[0], PolicyError)

            # Prepare's llm pending downgrade MUST remain intact (never clobbered) and ZERO stray .tmp/.lock files exist!
            ov_after_race = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(d["slug"] for d in ov_after_race["downgrades"]), ["fzf", "llm"])
            self.assertTrue(all(d["public_confirmation_state"] == "pending_public_confirmation" for d in ov_after_race["downgrades"]))
            stray_files = [p.name for p in fx["overlay_path"].parent.iterdir() if ".tmp." in p.name or p.name.endswith(".lock")]
            self.assertEqual(stray_files, [])

            # 2) Commit-stage concurrent non-cooperative mutation RIGHT DURING temp-file fsync (before os.replace!):
            # test BOTH in-place overwrite AND atomic os.replace swap -> post-fsync verification MUST abort & clean tmp!
            orig_fsync = os.fsync
            for mode in ("in_place_overwrite", "atomic_replace"):
                base_bytes = fx["overlay_path"].read_bytes()
                base_sha = sha256_hex(base_bytes)
                concurrent_doc = loads_strict_json(base_bytes.decode("utf-8"))
                concurrent_doc["cursor_state"]["safe_watermark_run_id"] = 77777 if mode == "in_place_overwrite" else 88888
                concurrent_bytes = canonical_json_bytes_pretty(concurrent_doc)
                mutated_once = False

                def _mutating_fsync(fd: int, m: str = mode, cb: bytes = concurrent_bytes) -> None:
                    nonlocal mutated_once
                    orig_fsync(fd)
                    if not mutated_once:
                        mutated_once = True
                        if m == "in_place_overwrite":
                            with open(fx["overlay_path"], "r+b") as wf:
                                wf.seek(0)
                                wf.write(cb)
                                wf.truncate()
                        else:
                            swap_p = fx["overlay_path"].parent / ".external-swap-test"
                            swap_p.write_bytes(cb)
                            os.replace(swap_p, fx["overlay_path"])

                os.fsync = _mutating_fsync  # type: ignore[assignment]
                try:
                    with self.assertRaises(PolicyError, msg=f"Commit-stage {mode} must abort before os.replace"):
                        asd.confirm_settled_batch(
                            overlay_path=fx["overlay_path"],
                            runs=[r9200, r9201],
                            deferred_attempts=prep0["deferred_attempts"],
                            readback_completed_at_utc="2026-12-01T11:05:00Z",
                            expected_overlay_sha256=base_sha,
                            sla_budget_hours=6.0,
                        )
                finally:
                    os.fsync = orig_fsync  # type: ignore[assignment]
                # Concurrent writer's bytes MUST NOT have been overwritten, and ZERO temp files leaked!
                self.assertEqual(fx["overlay_path"].read_bytes(), concurrent_bytes)
                stray_after = [p.name for p in fx["overlay_path"].parent.iterdir() if ".tmp." in p.name or p.name.endswith(".lock")]
                self.assertEqual(stray_after, [])
                # Restore base_bytes for next iteration
                fx["overlay_path"].write_bytes(base_bytes)

            # 3) Reverse direction across os.replace: confirm_settled_batch commits via os.replace (swapping inode),
            # and a concurrent prepare_downgrade_batch (CURSOR_CHECKPOINT_ONLY branch) waits on the SAME parent-dir
            # mutex and cleanly reads the newly settled inode afterwards!
            settle_base_sha = sha256_hex(fx["overlay_path"].read_bytes())
            r9202 = _make_run(9202, status="completed", conclusion="failure", created="2026-12-01T12:00:00Z", updated="2026-12-01T12:05:00Z")
            dr9202 = _make_drift(9202, 1, "2026-12-01T12:03:00Z", drifted=["fzf"])
            confirm_in_fsync = threading.Event()
            release_confirm = threading.Event()
            rev_timeline: list[str] = []
            prep_res_holder: list[dict] = []

            def _holding_fsync(fd: int) -> None:
                orig_fsync(fd)
                if not confirm_in_fsync.is_set():
                    confirm_in_fsync.set()
                    release_confirm.wait(timeout=5.0)

            def _run_confirm_first() -> None:
                os.fsync = _holding_fsync  # type: ignore[assignment]
                try:
                    asd.confirm_settled_batch(
                        overlay_path=fx["overlay_path"],
                        runs=[r9200, r9201],
                        deferred_attempts=[
                            {"run_id": 9200, "run_attempt": 1, "classification": "downgrade_confirmed", "run_updated_at_utc": r9200["updated_at"]},
                            {"run_id": 9201, "run_attempt": 1, "classification": "downgrade_confirmed", "run_updated_at_utc": r9201["updated_at"]},
                        ],
                        readback_completed_at_utc="2026-12-01T11:05:00Z",
                        expected_overlay_sha256=settle_base_sha,
                        sla_budget_hours=6.0,
                    )
                finally:
                    os.fsync = orig_fsync  # type: ignore[assignment]
                rev_timeline.append("confirm_replaced")

            def _run_prep_checkpoint_second() -> None:
                res_cp = asd.prepare_downgrade_batch(
                    repo_root=fx["repo_root"],
                    interop_root=fx["interop"],
                    index_path=fx["index_path"],
                    overlay_path=fx["overlay_path"],
                    drift_events_path=fx["drift_events_path"],
                    baseline_attestation_sha256=fx["att_sha"],
                    runs=[r9200, r9201, r9202],
                    fetch_attempt_fn=lambda rid, att: r9202,
                    list_artifacts_fn=lambda rid: ([{"name": "drift-report-run-9202-attempt-1", "expired": False, "_payload": dr9202}], True),
                    download_json_fn=lambda a: a["_payload"],
                    monitoring_git_dir=fx["gdir"],
                    now_override=dt.datetime(2026, 12, 1, 12, 10, 0, tzinfo=dt.timezone.utc),
                )
                prep_res_holder.append(res_cp)
                rev_timeline.append("prep_checkpoint_done")

            t_c1 = threading.Thread(target=_run_confirm_first)
            t_c1.start()
            self.assertTrue(confirm_in_fsync.wait(timeout=5.0))
            t_p2 = threading.Thread(target=_run_prep_checkpoint_second)
            t_p2.start()
            t_p2.join(timeout=0.15)
            self.assertTrue(t_p2.is_alive())
            release_confirm.set()
            t_c1.join(timeout=5.0)
            t_p2.join(timeout=5.0)
            self.assertEqual(rev_timeline, ["confirm_replaced", "prep_checkpoint_done"])
            self.assertEqual(prep_res_holder[0]["action"], "CURSOR_CHECKPOINT_ONLY")
            self.assertEqual(prep_res_holder[0]["safe_watermark_run_id"], 9202)
            ov_final = loads_strict_json(fx["overlay_path"].read_text(encoding="utf-8"))
            self.assertTrue(all(d["public_confirmation_state"] == "confirmed_zero_star" for d in ov_final["downgrades"]))
            self.assertEqual(ov_final["cursor_state"]["safe_watermark_run_id"], 9202)


if __name__ == "__main__":
    unittest.main()
