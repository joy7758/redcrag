#!/usr/bin/env python3
"""Comprehensive unit tests for check_freshness.py (v2.1 FDO, P0/P1 audited inputs, Camo union, SLA)."""
from __future__ import annotations

import copy
import datetime as dt
import json
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_freshness as cf
from rating_policy_v12 import canonical_json_bytes_pretty, sha256_hex


def _build_p1_fixture(
    root: Path,
    *,
    release_phase: str = "p1_live_monitored",
    origin: str = "https://redcrag.cn",
    include_history: bool = True,
    revoked_history: bool = False,
) -> dict:
    interop = root / "interop" / "redcrag"
    ratings = interop / "ratings"
    site = root / "site"
    (ratings / "badges").mkdir(parents=True, exist_ok=True)
    (site / "ratings" / "badges").mkdir(parents=True, exist_ok=True)
    (site / "projects" / "fzf").mkdir(parents=True, exist_ok=True)

    csha = "ed173e71e44b2a5fa6264ecf232a153dee6994d0"
    old_csha_1 = "11111111e44b2a5fa6264ecf232a153dee6994d0"
    old_csha_2 = "22222221e44b2a5fa6264ecf232a153dee6994d0"

    cur_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="5"><text>RATED @ ed173e7</text></svg>'
    cur_html = f"<html><body>junegunn/fzf fzf-ed173e7 {csha} \xe2\x98\x85\xe2\x98\x85\xe2\x98\x85\xe2\x98\x85\xe2\x98\x85</body></html>".encode("utf-8")
    (site / "ratings" / "badges" / "fzf.svg").write_bytes(cur_svg)
    (site / "projects" / "fzf" / "index.html").write_bytes(cur_html)

    h1_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="0"><text>SUPERSEDED \xc2\xb7 ARCHIVE @ 1111111 \xc2\xb7 2026-10</text></svg>'
    h1_html = f"<html><body>junegunn/fzf fzf-1111111 {old_csha_1} SUPERSEDED</body></html>".encode("utf-8")
    h2_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="0"><text>REVOKED \xc2\xb7 ARCHIVE @ 2222222 \xc2\xb7 2026-09 \xc2\xb7 cve-1</text></svg>'
    h2_html = f"<html><body>junegunn/fzf fzf-2222222 {old_csha_2} cve-1 notices/cve1.md</body></html>".encode("utf-8")

    manifest_files = {
        "ratings/badges/fzf.svg": {"source_rel": "site/ratings/badges/fzf.svg", "sha256": sha256_hex(cur_svg), "size_bytes": len(cur_svg)},
        "projects/fzf/index.html": {"source_rel": "site/projects/fzf/index.html", "sha256": sha256_hex(cur_html), "size_bytes": len(cur_html)},
    }

    hist_records = []
    hist_entries = {}
    drift_lines: list[str] = []

    if include_history:
        (site / "projects" / "fzf" / "history" / "fzf-1111111").mkdir(parents=True, exist_ok=True)
        (site / "projects" / "fzf" / "history" / "fzf-1111111" / "badge.svg").write_bytes(h1_svg)
        (site / "projects" / "fzf" / "history" / "fzf-1111111" / "index.html").write_bytes(h1_html)
        manifest_files["projects/fzf/history/fzf-1111111/badge.svg"] = {"source_rel": "site/projects/fzf/history/fzf-1111111/badge.svg", "sha256": sha256_hex(h1_svg), "size_bytes": len(h1_svg)}
        manifest_files["projects/fzf/history/fzf-1111111/index.html"] = {"source_rel": "site/projects/fzf/history/fzf-1111111/index.html", "sha256": sha256_hex(h1_html), "size_bytes": len(h1_html)}
        hist_records.append({
            "record": {"id": "fzf-1111111", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": old_csha_1, "lifecycle_overlay": {"operational_state": "live_monitored"}},
            "archive_meta": {"original_release_phase": "p1_live_monitored", "archived_at": "2026-11-30T00:00:00Z", "archive_status": "superseded_archive", "superseded_by_id": "fzf-ed173e7"},
        })
        hist_entries["fzf-1111111"] = {
            "slug": "fzf",
            "badge_dest_rel_path": "projects/fzf/history/fzf-1111111/badge.svg",
            "page_dest_rel_path": "projects/fzf/history/fzf-1111111/index.html",
            "active_camo_urls": [f"{origin}/camo/fzf-1111111"],
        }

        h2_status = "revoked_archive" if revoked_history else "superseded_archive"
        h2_meta = {"original_release_phase": "p1_live_monitored", "archived_at": "2026-11-30T00:00:00Z", "archive_status": h2_status, "superseded_by_id": "fzf-ed173e7"}
        if revoked_history:
            trig_line = json.dumps({"repo": "junegunn/fzf", "pinned_commit_sha": old_csha_2, "detected_event": "revoked", "detected_at_utc": "2026-11-30T10:00:00Z"})
            drift_lines.append(trig_line)
            h2_meta.update({
                "revoked_at_utc": "2026-11-30T10:00:00Z",
                "reason": "cve-1",
                "revocation_notice_ref": "notices/cve1.md",
                "revocation_trigger_event_sha256": sha256_hex(trig_line.encode("utf-8")),
            })
        (site / "projects" / "fzf" / "history" / "fzf-2222222").mkdir(parents=True, exist_ok=True)
        (site / "projects" / "fzf" / "history" / "fzf-2222222" / "badge.svg").write_bytes(h2_svg)
        (site / "projects" / "fzf" / "history" / "fzf-2222222" / "index.html").write_bytes(h2_html)
        manifest_files["projects/fzf/history/fzf-2222222/badge.svg"] = {"source_rel": "site/projects/fzf/history/fzf-2222222/badge.svg", "sha256": sha256_hex(h2_svg), "size_bytes": len(h2_svg)}
        manifest_files["projects/fzf/history/fzf-2222222/index.html"] = {"source_rel": "site/projects/fzf/history/fzf-2222222/index.html", "sha256": sha256_hex(h2_html), "size_bytes": len(h2_html)}
        hist_records.append({
            "record": {"id": "fzf-2222222", "slug": "fzf", "repo": "junegunn/fzf", "commit_sha": old_csha_2, "lifecycle_overlay": {"operational_state": "live_monitored"}},
            "archive_meta": h2_meta,
        })
        hist_entries["fzf-2222222"] = {
            "slug": "fzf",
            "badge_dest_rel_path": "projects/fzf/history/fzf-2222222/badge.svg",
            "page_dest_rel_path": "projects/fzf/history/fzf-2222222/index.html",
            "active_camo_urls": [f"{origin}/camo/fzf-2222222"],
        }

    (ratings / "drift-events.jsonl").write_text("\n".join(drift_lines) + ("\n" if drift_lines else ""), encoding="utf-8")

    idx_obj = {
        "schema_version": "redcrag-ratings-index/2.0",
        "protocol_version": "redcrag-protocol/1.3",
        "release_phase": release_phase,
        "transparency_ledger": {"batch_id": "batch-test-01"},
        "historical_records": hist_records,
        "records": [{
            "id": "fzf-ed173e7",
            "slug": "fzf",
            "repo": "junegunn/fzf",
            "commit_sha": csha,
            "freshness_state": "live_monitored" if release_phase == "p1_live_monitored" else "archive_snapshot",
            "lifecycle_overlay": {
                "operational_state": "live_monitored" if release_phase == "p1_live_monitored" else "archive_snapshot",
                "public_site_badge_url": f"{origin}/ratings/badges/fzf.svg",
                "public_site_page_url": f"{origin}/projects/fzf/",
                "camo_purge_urls": [f"{origin}/camo/fzf"],
            },
        }],
    }
    inv_obj = {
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
        "historical_entries": hist_entries,
    }
    manifest_obj = {"schema_version": "redcrag-site-manifest/2.1", "targets": {"gh_pages_site": {"files": manifest_files}}}

    idx_p = ratings / "index.json"
    inv_p = ratings / "published-camo-inventory.json"
    man_p = root / "site-deploy-manifest.json"
    att_p = root / "release-attestation.json"

    idx_p.write_bytes(canonical_json_bytes_pretty(idx_obj))
    inv_p.write_bytes(canonical_json_bytes_pretty(inv_obj))
    man_p.write_bytes(canonical_json_bytes_pretty(manifest_obj))
    att_obj = {
        "schema_version": "redcrag-release-attestation/2.1",
        "release_phase": release_phase,
        "site_deploy_manifest_sha256": sha256_hex(man_p.read_bytes()),
        "ratings_index_sha256": sha256_hex(idx_p.read_bytes()),
        "published_camo_inventory_sha256": sha256_hex(inv_p.read_bytes()),
        "live_monitoring_attestation": {
            "revocation_sla_hours": 24,
        },
    }
    att_p.write_bytes(canonical_json_bytes_pretty(att_obj))
    return {
        "interop": interop,
        "site": site,
        "index": idx_p,
        "inventory": inv_p,
        "manifest": man_p,
        "attestation": att_p,
        "attestation_sha256": sha256_hex(att_p.read_bytes()),
        "drift_events": ratings / "drift-events.jsonl",
        "bytes_map": {
            f"{origin}/ratings/badges/fzf.svg": cur_svg,
            f"{origin}/projects/fzf/": cur_html,
            f"{origin}/camo/fzf": cur_svg,
            f"{origin}/projects/fzf/history/fzf-1111111/badge.svg": h1_svg,
            f"{origin}/projects/fzf/history/fzf-1111111/": h1_html,
            f"{origin}/camo/fzf-1111111": h1_svg,
            f"{origin}/projects/fzf/history/fzf-2222222/badge.svg": h2_svg,
            f"{origin}/projects/fzf/history/fzf-2222222/": h2_html,
            f"{origin}/camo/fzf-2222222": h2_svg,
        },
    }


class TestCheckFreshness(unittest.TestCase):
    def test_drill_passes_all_cases(self) -> None:
        self.assertEqual(cf.run_drill(), 0)

    def test_stale_zero_grace_purges_camo_but_never_returns_within_sla_even_with_legacy_waiver(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fx = _build_p1_fixture(root, include_history=False)
            stale_svg = b'<svg xmlns="http://www.w3.org/2000/svg" data-star-count="0"><text>STALE @ ed173e7</text></svg>'
            csha = "ed173e71e44b2a5fa6264ecf232a153dee6994d0"
            stale_html = f"<html><body>junegunn/fzf fzf-ed173e7 {csha} STALE</body></html>".encode("utf-8")
            (fx["site"] / "ratings" / "badges" / "fzf.svg").write_bytes(stale_svg)
            (fx["site"] / "projects" / "fzf" / "index.html").write_bytes(stale_html)
            mf = json.loads(fx["manifest"].read_text(encoding="utf-8"))
            mf["targets"]["gh_pages_site"]["files"]["ratings/badges/fzf.svg"].update({"sha256": sha256_hex(stale_svg), "size_bytes": len(stale_svg)})
            mf["targets"]["gh_pages_site"]["files"]["projects/fzf/index.html"].update({"sha256": sha256_hex(stale_html), "size_bytes": len(stale_html)})
            fx["manifest"].write_bytes(canonical_json_bytes_pretty(mf))

            now = dt.datetime(2026, 11, 30, 12, 0, 0, tzinfo=dt.timezone.utc)
            idx = json.loads(fx["index"].read_text(encoding="utf-8"))
            idx["records"][0]["freshness_state"] = "stale"
            idx["records"][0]["sla_clock_start_utc"] = "2026-11-30T11:59:00Z"
            idx["records"][0]["lifecycle_overlay"]["operational_state"] = "stale"
            idx["records"][0]["lifecycle_overlay"]["drift_detected_at_utc"] = "2026-11-30T11:59:00Z"
            fx["index"].write_bytes(canonical_json_bytes_pretty(idx))

            # Even if legacy attestation carries authorized_static_stale_sla_hours=24, stale MUST reject (0h grace)
            att = json.loads(fx["attestation"].read_text(encoding="utf-8"))
            att["site_deploy_manifest_sha256"] = sha256_hex(fx["manifest"].read_bytes())
            att["ratings_index_sha256"] = sha256_hex(fx["index"].read_bytes())
            att["live_monitoring_attestation"]["constitutional_waiver"] = {"authorized_static_stale_sla_hours": 24}
            fx["attestation"].write_bytes(canonical_json_bytes_pretty(att))
            att_sha = sha256_hex(fx["attestation"].read_bytes())

            purge_calls: list[str] = []
            bytes_map = dict(fx["bytes_map"])
            bytes_map["https://redcrag.cn/ratings/badges/fzf.svg"] = stale_svg
            bytes_map["https://redcrag.cn/projects/fzf/"] = stale_html
            bytes_map["https://redcrag.cn/camo/fzf"] = stale_svg
            log_p = root / "stale-zero-grace.jsonl"
            with (
                patch.object(cf, "http_get_bytes", side_effect=lambda u: (200, bytes_map[u])),
                patch.object(cf, "http_purge", side_effect=lambda u: (purge_calls.append(u) or (200, b"ok"))),
            ):
                rc, recs = cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=att_sha,
                    receipt_log_path=log_p,
                    now_override=now,
                )
            self.assertNotEqual(rc, 0)
            self.assertEqual(purge_calls, ["https://redcrag.cn/camo/fzf"])
            self.assertEqual(recs[0]["sla_budget_hours"], 0.0)
            self.assertEqual(recs[0]["sla_status"], "SLA_BREACH_OVERDUE")
            self.assertTrue(recs[0]["sla_breach_incident"])
            self.assertTrue(recs[0]["zero_grace_enforcement_missing"])
            log_txt = log_p.read_text(encoding="utf-8")
            self.assertNotIn("WITHIN_SLA", log_txt)
            self.assertNotIn("PROMOTION_READBACK_OK", log_txt)

            # Even when Camo readback fails, stale receipt MUST preserve sla_budget_hours=0.0 & zero_grace_enforcement_missing=True
            fail_bytes_map = dict(bytes_map)
            fail_bytes_map["https://redcrag.cn/camo/fzf"] = b"<svg>WRONG_OLD</svg>"
            log_p_fail = root / "stale-zero-grace-readback-fail.jsonl"
            with (
                patch.object(cf, "http_get_bytes", side_effect=lambda u: (200, fail_bytes_map[u])),
                patch.object(cf, "http_purge", return_value=(200, b"ok")),
            ):
                rc_f, recs_f = cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=att_sha,
                    receipt_log_path=log_p_fail,
                    now_override=now,
                )
            self.assertNotEqual(rc_f, 0)
            self.assertEqual(recs_f[0]["sla_status"], "READBACK_OR_INVALIDATION_FAILED")
            self.assertEqual(recs_f[0]["sla_budget_hours"], 0.0)
            self.assertTrue(recs_f[0]["zero_grace_enforcement_missing"])
            self.assertTrue(recs_f[0]["sla_breach_incident"])

    def test_revocation_sla_hours_strictly_bounded_before_http(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fx = _build_p1_fixture(root, include_history=True, revoked_history=True)
            for bad_sla in (48, 24.5, 0, -1, True):
                att_bad = json.loads(fx["attestation"].read_text(encoding="utf-8"))
                att_bad["live_monitoring_attestation"]["revocation_sla_hours"] = bad_sla
                fx["attestation"].write_bytes(canonical_json_bytes_pretty(att_bad))
                att_sha = sha256_hex(fx["attestation"].read_bytes())
                with patch.object(cf, "http_get_bytes", side_effect=AssertionError("Zero HTTP expected")):
                    with self.assertRaises(ValueError, msg=f"bad_sla={bad_sla!r}"):
                        cf.verify_and_purge_batch(
                            index_path=fx["index"],
                            inventory_path=fx["inventory"],
                            manifest_path=fx["manifest"],
                            site_root_dir=fx["site"],
                            attestation_path=fx["attestation"],
                            expected_attestation_sha256=att_sha,
                            prior_inventory_path=fx["inventory"],
                            expected_prior_inventory_sha256=sha256_hex(fx["inventory"].read_bytes()),
                            drift_events_path=fx["drift_events"],
                            receipt_log_path=root / f"bad-sla-{bad_sla}.jsonl",
                        )
                with patch("urllib.request.urlopen", side_effect=AssertionError("Zero HTTP expected in readonly")):
                    with self.assertRaises(ValueError, msg=f"readonly bad_sla={bad_sla!r}"):
                        cf.check_upstream_readonly(
                            fx["index"],
                            inventory_path=fx["inventory"],
                            manifest_path=fx["manifest"],
                            site_root_dir=fx["site"],
                            attestation_path=fx["attestation"],
                            expected_attestation_sha256=att_sha,
                            require_audited_inputs=True,
                        )
            # Missing revocation_sla_hours also fails before HTTP in BOTH batch & readonly paths
            att_miss = json.loads(fx["attestation"].read_text(encoding="utf-8"))
            att_miss["live_monitoring_attestation"].pop("revocation_sla_hours", None)
            fx["attestation"].write_bytes(canonical_json_bytes_pretty(att_miss))
            miss_sha = sha256_hex(fx["attestation"].read_bytes())
            with patch.object(cf, "http_get_bytes", side_effect=AssertionError("Zero HTTP expected")):
                with self.assertRaises(ValueError):
                    cf.verify_and_purge_batch(
                        index_path=fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=miss_sha,
                        prior_inventory_path=fx["inventory"],
                        expected_prior_inventory_sha256=sha256_hex(fx["inventory"].read_bytes()),
                        drift_events_path=fx["drift_events"],
                        receipt_log_path=root / "miss-sla.jsonl",
                    )
            with patch("urllib.request.urlopen", side_effect=AssertionError("Zero HTTP expected in readonly")):
                with self.assertRaises(ValueError):
                    cf.check_upstream_readonly(
                        fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=miss_sha,
                        require_audited_inputs=True,
                    )

    def test_non_https_rejected_when_not_drill_with_valid_audited_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_p1_fixture(Path(td), origin="http://127.0.0.1:8080", include_history=False)
            with patch.object(cf, "http_get_bytes", side_effect=AssertionError("No HTTP expected")):
                with self.assertRaises(ValueError):
                    cf.verify_and_purge_batch(
                        index_path=fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=fx["attestation_sha256"],
                        receipt_log_path=Path(td) / "log.jsonl",
                        drill=False,
                    )

    def test_workflow_yaml_four_states_offline_and_http_requests_zero_on_missing_inputs(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        yml_text = (repo_root / "interop" / "redcrag" / ".github" / "workflows" / "freshness-monitor.yml").read_text(encoding="utf-8")
        # Extract verbatim P1 command from freshness-monitor.yml
        p1_cmd_lines = [ln.strip() for ln in yml_text.splitlines() if "scripts/check_freshness.py" in ln and "--require-audited-inputs" in ln]
        self.assertEqual(len(p1_cmd_lines), 1)
        self.assertIn("permissions:\n  contents: read", yml_text)

        # State 1: P0 readonly probe without mutating index.json
        with tempfile.TemporaryDirectory() as td:
            fx0 = _build_p1_fixture(Path(td), release_phase="p0_archive", include_history=False)
            class _FakeResp:
                status = 200
                def __enter__(self): return self
                def __exit__(self, *_a): return False
                def read(self): return json.dumps([{"sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0"}]).encode("utf-8")

            before0 = fx0["index"].read_bytes()
            with patch("urllib.request.urlopen", return_value=_FakeResp()):
                rc, rep = cf.check_upstream_readonly(fx0["index"], inventory_path=fx0["inventory"])
            self.assertEqual(rc, 0)
            self.assertEqual(fx0["index"].read_bytes(), before0)

        # State 2 & State 3 & State 4: verbatim YAML P1 command args + http_requests counter
        with tempfile.TemporaryDirectory() as td:
            fx = _build_p1_fixture(Path(td), release_phase="p1_live_monitored", include_history=True, revoked_history=True)
            http_calls = []

            def _fake_urlopen(req, timeout=10.0):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                http_calls.append(url)
                class _R:
                    def __init__(self, b):
                        self.status = 200
                        self._b = b
                    def __enter__(self): return self
                    def __exit__(self, *_a): return False
                    def read(self): return self._b
                if url.startswith("https://api.github.com/"):
                    return _R(json.dumps([{"sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0"}]).encode("utf-8"))
                return _R(fx["bytes_map"][url])

            # Parse verbatim YAML argv using shlex and bind actual paths
            raw_tokens = shlex.split(p1_cmd_lines[0].replace("$REDCRAG_EXPECTED_ATTESTATION_SHA256", fx["attestation_sha256"]))
            self.assertIn("--require-audited-inputs", raw_tokens)
            self.assertIn("--check-upstream-readonly", raw_tokens)

            # State 2: Complete audited P1 inputs -> passes across current + 2 historical records (0 PURGE)
            with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
                rc2, rep2 = cf.check_upstream_readonly(
                    fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=fx["attestation_sha256"],
                    require_audited_inputs=True,
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(rep2["checked_records"], 3)
            self.assertFalse(rep2["camo_drift_detected"])

            # State 3: Historical Camo still serving old starred badge -> non-zero exit, 0 PURGE, index unchanged
            bad_bytes = dict(fx["bytes_map"])
            bad_bytes["https://redcrag.cn/camo/fzf-1111111"] = b'<svg xmlns="http://www.w3.org/2000/svg"><text>STARS 5/5</text></svg>'
            def _fake_urlopen_stale_camo(req, timeout=10.0):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                class _R:
                    def __init__(self, b): self.status, self._b = 200, b
                    def __enter__(self): return self
                    def __exit__(self, *_a): return False
                    def read(self): return self._b
                if url.startswith("https://api.github.com/"):
                    return _R(json.dumps([{"sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0"}]).encode("utf-8"))
                return _R(bad_bytes[url])

            idx_before = fx["index"].read_bytes()
            with patch("urllib.request.urlopen", side_effect=_fake_urlopen_stale_camo):
                rc3, rep3 = cf.check_upstream_readonly(
                    fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=fx["attestation_sha256"],
                    require_audited_inputs=True,
                )
            self.assertNotEqual(rc3, 0)
            self.assertTrue(rep3["camo_drift_detected"])
            self.assertEqual(fx["index"].read_bytes(), idx_before)

            # State 4: Omitting any of the 5 inputs (including omitting --inventory when default file exists on disk!)
            # OR corrupting manifest / site file MUST fail BEFORE any HTTP request (http_requests == 0)
            http_calls.clear()
            old_cwd = Path.cwd()
            try:
                import os
                os.chdir(fx["interop"])
                with patch("urllib.request.urlopen", side_effect=lambda *a, **kw: http_calls.append("HTTP")):
                    # Omitting --inventory CLI even though ratings/published-camo-inventory.json exists in cwd!
                    with self.assertRaises(ValueError):
                        cf.main([
                            "--index", str(fx["index"]),
                            "--attestation", str(fx["attestation"]),
                            "--expected-attestation-sha256", fx["attestation_sha256"],
                            "--manifest", str(fx["manifest"]),
                            "--site-root-dir", str(fx["site"]),
                            "--require-audited-inputs",
                            "--check-upstream-readonly",
                        ])
                    for kw_missing in ("inventory_path", "manifest_path", "site_root_dir", "attestation_path", "expected_attestation_sha256"):
                        kwargs = dict(
                            inventory_path=fx["inventory"],
                            manifest_path=fx["manifest"],
                            site_root_dir=fx["site"],
                            attestation_path=fx["attestation"],
                            expected_attestation_sha256=fx["attestation_sha256"],
                            require_audited_inputs=True,
                        )
                        kwargs[kw_missing] = None
                        with self.assertRaises(ValueError, msg=kw_missing):
                            cf.check_upstream_readonly(fx["index"], **kwargs)
                    self.assertEqual(http_calls, [])
            finally:
                import os
                os.chdir(old_cwd)

    def test_p1_batch_readback_union_sla_max_atomic_commit_and_negative_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fx = _build_p1_fixture(root, include_history=True, revoked_history=True)
            log_p = root / "receipts.jsonl"
            now = dt.datetime(2026, 11, 30, 12, 0, 0, tzinfo=dt.timezone.utc)

            # 1) Same slug (1 current + 2 historical) positive readback + WITHIN_SLA
            inv_sha = sha256_hex(fx["inventory"].read_bytes())
            # Negative: omitting --prior-inventory with non-empty history MUST reject before HTTP
            with patch.object(cf, "http_get_bytes", side_effect=AssertionError("Zero HTTP expected")):
                with self.assertRaises(ValueError):
                    cf.verify_and_purge_batch(
                        index_path=fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=fx["attestation_sha256"],
                        drift_events_path=fx["drift_events"],
                        receipt_log_path=root / "missing-prior.jsonl",
                        now_override=now,
                    )
            # Negative: P1 check_upstream_readonly without require_audited_inputs=True MUST reject before HTTP
            with patch.object(cf, "http_get_bytes", side_effect=AssertionError("Zero HTTP expected")):
                with self.assertRaises(ValueError):
                    cf.check_upstream_readonly(fx["index"], inventory_path=fx["inventory"], require_audited_inputs=False)

            with (
                patch.object(cf, "http_get_bytes", side_effect=lambda u: (200, fx["bytes_map"][u])),
                patch.object(cf, "http_purge", return_value=(200, b"ok")),
            ):
                rc, recs = cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=fx["attestation_sha256"],
                    prior_inventory_path=fx["inventory"],
                    expected_prior_inventory_sha256=inv_sha,
                    drift_events_path=fx["drift_events"],
                    receipt_log_path=log_p,
                    now_override=now,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(recs), 3)
            self.assertIn("WITHIN_SLA", [r["sla_status"] for r in recs])

            # 2) Partial failure across multiple targets -> atomic batch abort (ZERO PROMOTION_READBACK_OK/WITHIN_SLA in log)
            log_fail = root / "fail-receipts.jsonl"
            def _fail_one_history(u: str):
                if u.endswith("/camo/fzf-1111111"):
                    return 200, b"<svg>STALE_OLD_WRONG</svg>"
                return 200, fx["bytes_map"][u]

            with (
                patch.object(cf, "http_get_bytes", side_effect=_fail_one_history),
                patch.object(cf, "http_purge", return_value=(200, b"ok")),
            ):
                rc_f, recs_f = cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=fx["attestation_sha256"],
                    prior_inventory_path=fx["inventory"],
                    expected_prior_inventory_sha256=inv_sha,
                    drift_events_path=fx["drift_events"],
                    receipt_log_path=log_fail,
                    now_override=now,
                )
            self.assertNotEqual(rc_f, 0)
            log_txt = log_fail.read_text(encoding="utf-8")
            self.assertNotIn("PROMOTION_READBACK_OK", log_txt)
            self.assertNotIn("WITHIN_SLA", log_txt)

            # 3) Badge + Camo within 24h, detail page GET delayed > 24h -> SLA_BREACH_OVERDUE!
            ts_seq = iter([
                dt.datetime(2026, 11, 30, 12, 0, 0, tzinfo=dt.timezone.utc),  # cur badge
                dt.datetime(2026, 11, 30, 12, 0, 1, tzinfo=dt.timezone.utc),  # cur page
                dt.datetime(2026, 11, 30, 12, 0, 2, tzinfo=dt.timezone.utc),  # cur camo
                dt.datetime(2026, 11, 30, 12, 0, 3, tzinfo=dt.timezone.utc),  # h1 badge
                dt.datetime(2026, 11, 30, 12, 0, 4, tzinfo=dt.timezone.utc),  # h1 page
                dt.datetime(2026, 11, 30, 12, 0, 5, tzinfo=dt.timezone.utc),  # h1 camo
                dt.datetime(2026, 11, 30, 12, 0, 6, tzinfo=dt.timezone.utc),  # h2 badge (within 24h)
                dt.datetime(2026, 12, 1, 15, 0, 0, tzinfo=dt.timezone.utc),   # h2 page OVERDUE!
                dt.datetime(2026, 11, 30, 12, 0, 8, tzinfo=dt.timezone.utc),  # h2 camo (within 24h)
            ])
            with (
                patch.object(cf, "http_get_bytes", side_effect=lambda u: (200, fx["bytes_map"][u])),
                patch.object(cf, "http_purge", return_value=(200, b"ok")),
                patch.object(cf, "_utc_now", side_effect=lambda *_a: next(ts_seq)),
            ):
                rc_sla, recs_sla = cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=fx["attestation_sha256"],
                    prior_inventory_path=fx["inventory"],
                    expected_prior_inventory_sha256=inv_sha,
                    drift_events_path=fx["drift_events"],
                    receipt_log_path=root / "overdue.jsonl",
                )
            self.assertNotEqual(rc_sla, 0)
            self.assertIn("SLA_BREACH_OVERDUE", [r["sla_status"] for r in recs_sla])

            # 4) Prior inventory missing URL dropped from union -> fail BEFORE network call!
            prior_inv = root / "prior-inv.json"
            prior_inv.write_bytes(canonical_json_bytes_pretty({
                "schema_version": "redcrag-camo-inventory/2.0",
                "site_origin": "https://redcrag.cn",
                "entries": {"fzf": {"active_camo_urls": ["https://camo.githubusercontent.com/dropped-url"]}},
            }))
            with patch.object(cf, "http_get_bytes", side_effect=AssertionError("Zero HTTP expected")):
                with self.assertRaises(ValueError):
                    cf.verify_and_purge_batch(
                        index_path=fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=fx["attestation_sha256"],
                        prior_inventory_path=prior_inv,
                        expected_prior_inventory_sha256=sha256_hex(prior_inv.read_bytes()),
                        drift_events_path=fx["drift_events"],
                        receipt_log_path=root / "u.jsonl",
                    )

            # 5) Partial CLI switches (missing purge_camo or verify_readback) rejected before HTTP
            for pc, vr in ((True, False), (False, True), (False, False)):
                with self.assertRaises(ValueError):
                    cf.verify_and_purge_batch(
                        index_path=fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=fx["attestation_sha256"],
                        receipt_log_path=root / "flag.jsonl",
                        purge_camo=pc,
                        verify_readback=vr,
                    )

            # 6) Carry-over first_revocation_readback_ok_utc verified strictly against pinned prior readback log
            log_prev = root / "prior-ok.jsonl"
            log_prev.write_text(json.dumps({
                "batch_id": "batch-test-01",
                "id": "fzf-2222222",
                "commit_sha": "22222221e44b2a5fa6264ecf232a153dee6994d0",
                "sla_status": "WITHIN_SLA",
                "old_starred_svg_invalidated": True,
                "sla_clock_end_utc": "2026-11-30T11:00:00Z",
                "camo_results": [{
                    "camo_url": "https://redcrag.cn/camo/fzf-2222222",
                    "get_http_status": 200,
                    "get_svg_sha256": sha256_hex(fx["bytes_map"]["https://redcrag.cn/camo/fzf-2222222"]),
                }],
            }) + "\n", encoding="utf-8")
            inv_carry = json.loads(fx["inventory"].read_text(encoding="utf-8"))
            inv_carry["historical_entries"]["fzf-2222222"]["first_revocation_readback_ok_utc"] = "2026-11-30T11:00:00Z"
            fx["inventory"].write_bytes(canonical_json_bytes_pretty(inv_carry))
            att_carry = json.loads(fx["attestation"].read_text(encoding="utf-8"))
            att_carry["published_camo_inventory_sha256"] = sha256_hex(fx["inventory"].read_bytes())
            fx["attestation"].write_bytes(canonical_json_bytes_pretty(att_carry))
            att_carry_sha = sha256_hex(fx["attestation"].read_bytes())
            inv_carry_sha = sha256_hex(fx["inventory"].read_bytes())

            with (
                patch.object(cf, "http_get_bytes", side_effect=lambda u: (200, fx["bytes_map"][u])),
                patch.object(cf, "http_purge", return_value=(200, b"ok")),
            ):
                rc_c, recs_c = cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=att_carry_sha,
                    prior_inventory_path=fx["inventory"],
                    expected_prior_inventory_sha256=inv_carry_sha,
                    prior_readback_log_path=log_prev,
                    expected_prior_readback_log_sha256=sha256_hex(log_prev.read_bytes()),
                    drift_events_path=fx["drift_events"],
                    receipt_log_path=root / "carry-ok.jsonl",
                    now_override=dt.datetime(2026, 12, 2, 12, 0, 0, tzinfo=dt.timezone.utc),
                )
            self.assertEqual(rc_c, 0)
            h2_rcpt = [r for r in recs_c if r["id"] == "fzf-2222222"][0]
            self.assertEqual(h2_rcpt["sla_status"], "WITHIN_SLA")
            self.assertEqual(h2_rcpt["first_revocation_readback_ok_utc"], "2026-11-30T11:00:00Z")

            # Tampered log hash MUST reject before network
            with self.assertRaises(ValueError):
                cf.verify_and_purge_batch(
                    index_path=fx["index"],
                    inventory_path=fx["inventory"],
                    manifest_path=fx["manifest"],
                    site_root_dir=fx["site"],
                    attestation_path=fx["attestation"],
                    expected_attestation_sha256=att_carry_sha,
                    prior_inventory_path=fx["inventory"],
                    expected_prior_inventory_sha256=inv_carry_sha,
                    prior_readback_log_path=log_prev,
                    expected_prior_readback_log_sha256="0" * 64,
                    drift_events_path=fx["drift_events"],
                    receipt_log_path=root / "carry-fail.jsonl",
                )

            # Shared Camo URL between two distinct owners even with identical SVG bytes -> rejected before HTTP
            inv_shared = copy.deepcopy(inv_carry)
            # Force fzf-1111111 and fzf-2222222 to expect identical bytes AND claim same URL
            inv_shared["historical_entries"]["fzf-1111111"]["active_camo_urls"].append("https://redcrag.cn/camo/shared-same-digest")
            inv_shared["historical_entries"]["fzf-2222222"]["active_camo_urls"].append("https://redcrag.cn/camo/shared-same-digest")
            # Align historical SVG bytes on disk/manifest only if needed; here two distinct history owners share URL with same digest:
            # Make fzf-1111111 point to fzf-2222222's badge bytes so expected digests match too
            mf_obj = json.loads(fx["manifest"].read_text(encoding="utf-8"))
            h2_b = (fx["site"] / "projects/fzf/history/fzf-2222222/badge.svg").read_bytes()
            (fx["site"] / "projects/fzf/history/fzf-1111111/badge.svg").write_bytes(h2_b)
            mf_obj["targets"]["gh_pages_site"]["files"]["projects/fzf/history/fzf-1111111/badge.svg"]["sha256"] = sha256_hex(h2_b)
            mf_obj["targets"]["gh_pages_site"]["files"]["projects/fzf/history/fzf-1111111/badge.svg"]["size_bytes"] = len(h2_b)
            fx["manifest"].write_bytes(canonical_json_bytes_pretty(mf_obj))
            fx["inventory"].write_bytes(canonical_json_bytes_pretty(inv_shared))
            att_shared = copy.deepcopy(att_carry)
            att_shared["published_camo_inventory_sha256"] = sha256_hex(fx["inventory"].read_bytes())
            att_shared["site_deploy_manifest_sha256"] = sha256_hex(fx["manifest"].read_bytes())
            fx["attestation"].write_bytes(canonical_json_bytes_pretty(att_shared))
            with patch.object(cf, "http_get_bytes", side_effect=AssertionError("Zero HTTP expected")):
                with self.assertRaises(ValueError):
                    cf.verify_and_purge_batch(
                        index_path=fx["index"],
                        inventory_path=fx["inventory"],
                        manifest_path=fx["manifest"],
                        site_root_dir=fx["site"],
                        attestation_path=fx["attestation"],
                        expected_attestation_sha256=sha256_hex(fx["attestation"].read_bytes()),
                        prior_inventory_path=fx["inventory"],
                        expected_prior_inventory_sha256=sha256_hex(fx["inventory"].read_bytes()),
                        prior_readback_log_path=log_prev,
                        expected_prior_readback_log_sha256=sha256_hex(log_prev.read_bytes()),
                        drift_events_path=fx["drift_events"],
                        receipt_log_path=root / "shared-fail.jsonl",
                    )


if __name__ == "__main__":
    unittest.main()
