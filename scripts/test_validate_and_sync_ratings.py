#!/usr/bin/env python3
"""Unit tests for Stage 1 & Stage 2 validation, FDO modules, XSS-safe HTML injection, and clean-room scan."""
from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from isolated_container_audit import evaluate_full_repo_evidence
import render_badge
from rating_policy_v12 import (
    FDO_HEADER_REQUIRED_KEYS,
    INTEROP_ROOT,
    PolicyError,
    REPO_ROOT,
    canonical_json_bytes_pretty,
    compute_notary_v11_payload_bytes,
    compute_record_canonical_digests,
    find_forbidden_terms,
    loads_strict_json,
    notary_pubkey_spki_sha256,
    read_bytes_dirfd_from_root,
    scan_clean_room_text,
    sha256_hex,
    validate_live_monitoring_attestation,
    validate_record_policy_and_lifecycle,
    verify_openssl_ed25519,
)
from validate_and_sync_ratings import (
    BATCH03_CANDIDATES_REL,
    DATA_END_MARKER,
    DATA_START_MARKER,
    FROZEN_SEAL_PATHS,
    FROZEN_SEAL_PREFIXES,
    LOCKED_HISTORICAL_BADGE_NAMES,
    MAX_GZIP_SCAN_DECOMPRESSED_BYTES,
    P0_VISIBLE_FORBIDDEN_RE,
    PREWORK_ARCHIVE_REL,
    REQUIRED_FROZEN_BASELINE_PATHS,
    _bounded_gunzip_bytes,
    _csv_safe_cell,
    _derive_signal_flags,
    _scan_text_view,
    build_fdo_header_dict,
    build_layered_derived_files,
    build_site_payload,
    escape_json_for_html_script,
    inject_html_data,
    parse_and_verify_three_party_receipt,
    required_review_artifact_paths,
    resolve_evidence_relpath,
    validate_and_sync,
    validate_public_link_url,
    verify_batch03_candidate_reconciliation,
    verify_frozen_baseline_snapshot,
    verify_prework_frozen_archive_manifest,
)

# Public RFC 8032 Section 7.1 Test Vector 1 SPKI DER + signatures over fixed sample record
RFC8032_TV1_SPKI_DER = base64.b64decode("MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
RFC8032_TV1_V10_SIG_B64 = "IOlmHiedds+GCtcygt7MT7pyHz4PymfREkbgX8W+Va4oHzCFVuGxb4Yq9f444O2vIInClROTQuACJxrzO7AjCQ=="
RFC8032_TV1_V11_SIG_B64 = "m0JCJBsJdFA2zcTKwNaujv9ZoORVZGADE8Jkd2B/xRTFL/ABzohtGQUhXzM7lS6X+CMdRNOPpNhdg7AQKw9uDg=="

VALID_1X1_PNG_B64 = base64.b64encode(
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc`\x00\x00\x00\x02\x00\x01H\xaf\xa4q\x00\x00\x00\x00IEND\xaeB`\x82"
).decode("ascii")


def _mock_eval_full_repo(raw_ev: dict) -> dict:
    if raw_ev.get("source_origin") == "dynamic_full":
        dims = {
            k: {"state": "GOOD", "indeterminate_reason": None}
            for k in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install")
        }
        return {
            "dimensions": dims,
            "effective_dimensions": {k: {"state": "GOOD", "source": "container_dynamic"} for k in dims},
            "assessment_track": "dynamic_full",
            "preview_stars": 5,
            "computed_candidate_stars": 5,
            "rating_mode": "pending_notary_signature",
        }
    dims = {
        k: {"state": "NOT_TESTED", "indeterminate_reason": "not_observed_trigger_not_met"}
        for k in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install")
    }
    return {
        "dimensions": dims,
        "effective_dimensions": {
            "ship_truth": {"state": "MARGINAL", "source": "static_source"},
            "claim_vs_code": {"state": "GOOD", "source": "static_source"},
            "outbound_default": {"state": "MARGINAL", "source": "static_source"},
            "secrets_and_install": {"state": "GOOD", "source": "static_source"},
        },
        "assessment_track": "static_source_only",
        "preview_stars": 3,
        "computed_candidate_stars": None,
        "rating_mode": "scoped_unrated",
    }


def _make_evidence(repo: str, sha: str, *, mode: str = "pending_notary_signature") -> bytes:
    if mode == "pending_notary_signature":
        ev = {
            "repo": repo,
            "sha": sha,
            "profile": "Profile A",
            "source_origin": "dynamic_full",
            "d2_test": {
                "runner_kind": "test",
                "suite_id": "s1",
                "protocol_clause": "c1",
                "passed": 10,
                "failed": 0,
                "skipped": 0,
                "command": "pytest",
                "exit_code": 0,
                "env": "offline",
            },
            "d3_claim_vs_code": {"status": "GOOD", "doc_ref": "README.md", "code_ref": "main.py", "summary": "ok"},
            "d4_runtime": {
                "sinkhole_flow_count": 0,
                "unexpected_outbound": False,
                "sensitive_path_reads": 0,
                "install_script_network_exec": False,
            },
            "runs": {
                "run_1": {
                    "inotify_healthy": True,
                    "sinkhole_flow_count": 0,
                    "ptrace_errors": 0,
                    "unexpected_sigtrap_count": 0,
                    "observer_volume_isolation": {
                        "target_has_zero_observer_mount": True,
                        "target_mountinfo_clean": True,
                        "target_uid10001_probe_errno": "ENOENT",
                    },
                }
            },
        }
    else:
        ev = {
            "repo": repo,
            "sha": sha,
            "profile": "Profile A",
            "source_origin": "static_only",
            "d2_test": {"runner_kind": "none", "passed": 0, "failed": 0, "skipped": 0, "exit_code": None},
            "static_observations": {
                "ship_truth": {"state": "MARGINAL"},
                "claim_vs_code": {"state": "GOOD"},
                "outbound_default": {"state": "MARGINAL"},
                "secrets_and_install": {"state": "GOOD"},
            },
        }
    return canonical_json_bytes_pretty(ev)


def _make_record_from_ev(
    *,
    slug: str,
    rid: str,
    repo: str,
    sha: str,
    ev_bytes: bytes,
    mode: str = "pending_notary_signature",
) -> dict:
    raw_ev = loads_strict_json(ev_bytes.decode("utf-8"))
    recomp = _mock_eval_full_repo(raw_ev)
    dims = {}
    for k, v in recomp["dimensions"].items():
        dims[k] = {"state": v["state"], "short": f"ok {k}"}
    rec = {
        "id": rid,
        "slug": slug,
        "repo": repo,
        "repo_url": f"https://github.com/{repo}",
        "commit_sha": sha,
        "tested_commit_sha": sha,
        "short_sha": sha[:7],
        "tested_month": "2026-11",
        "category": "C2 Terminal CLIs",
        "ecosystem": "cli",
        "profile": "Profile A",
        "profile_short": "Profile A",
        "license": "MIT",
        "stars_snapshot": 1000,
        "relationship_disclosed": False,
        "protocol_version": "redcrag-protocol/1.3",
        "dimensions": dims,
        "computed_candidate_stars": recomp["computed_candidate_stars"],
        "official_stars": None,
        "rating_mode": recomp["rating_mode"],
        "notary_attestation": {
            "status": "pending_notary_signoff" if mode == "pending_notary_signature" else "scoped_unrated"
        },
        "evidence_bundle_sha256": sha256_hex(ev_bytes),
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
        "headline_zh": "沙箱测试核查通过",
        "evidence_links": [{"label": "src", "url": f"https://github.com/{repo}"}],
        "fair_note": "本轮基于受控核查留档。",
        "mitigation_cmds": "./run --help",
        "assessment_track": recomp["assessment_track"],
        "effective_dimensions": recomp["effective_dimensions"],
        "preview_stars": recomp["preview_stars"],
    }
    csha, psha = compute_record_canonical_digests(rec)
    rec["canonical_record_sha256"] = csha
    if psha is not None:
        rec["pending_signing_payload_sha256"] = psha
    return rec


def _setup_sandbox_repo(td_path: Path, *, with_history: bool = False) -> Path:
    repo = td_path / "repo"
    interop = repo / "interop" / "redcrag"
    site = repo / "design" / "redcrag-brand-and-site"
    ev_dir = repo / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence"
    for p in (
        interop / "ratings" / "badges",
        interop / ".github" / "workflows",
        interop / ".github" / "ISSUE_TEMPLATE",
        interop / "scripts",
        site / "assets",
        site / "ratings" / "badges",
        ev_dir,
        repo / "scripts",
    ):
        p.mkdir(parents=True, exist_ok=True)

    for lb in LOCKED_HISTORICAL_BADGE_NAMES:
        (interop / "ratings" / "badges" / lb).write_text(f"<svg><text>{lb}</text></svg>\n", encoding="utf-8")

    sha_fzf = "ed173e71e44b2a5fa6264ecf232a153dee6994d0"
    ev_fzf = _make_evidence("junegunn/fzf", sha_fzf, mode="pending_notary_signature")
    (ev_dir / "fzf.json").write_bytes(ev_fzf)
    rec_fzf = _make_record_from_ev(slug="fzf", rid="fzf-ed173e7", repo="junegunn/fzf", sha=sha_fzf, ev_bytes=ev_fzf)

    sha_bu_new = "99999991e44b2a5fa6264ecf232a153dee6994d0"
    ev_bu_new = _make_evidence("browser-use/browser-use", sha_bu_new, mode="scoped_unrated")
    (ev_dir / "browser-use.json").write_bytes(ev_bu_new)
    rec_bu = _make_record_from_ev(
        slug="browser-use",
        rid="browser-use-9999999",
        repo="browser-use/browser-use",
        sha=sha_bu_new,
        ev_bytes=ev_bu_new,
        mode="scoped_unrated",
    )

    hist_list = []
    if with_history:
        sha_bu_old = "456ff151e44b2a5fa6264ecf232a153dee6994d0"
        ev_bu_old = _make_evidence("browser-use/browser-use", sha_bu_old, mode="scoped_unrated")
        hist_ev_dir = ev_dir / "history" / "browser-use"
        hist_ev_dir.mkdir(parents=True, exist_ok=True)
        (hist_ev_dir / "browser-use-456ff15.json").write_bytes(ev_bu_old)
        rec_bu_old = _make_record_from_ev(
            slug="browser-use",
            rid="browser-use-456ff15",
            repo="browser-use/browser-use",
            sha=sha_bu_old,
            ev_bytes=ev_bu_old,
            mode="scoped_unrated",
        )
        hist_list.append(
            {
                "record": rec_bu_old,
                "archive_meta": {
                    "original_release_phase": "p0_archive",
                    "archived_at": "2026-11-30T01:00:00Z",
                    "archive_status": "superseded_archive",
                    "superseded_by_id": "browser-use-9999999",
                },
            }
        )

    idx_obj = {
        "schema_version": "redcrag-ratings-index/2.0",
        "protocol_version": "redcrag-protocol/1.3",
        "release_phase": "p0_archive",
        "updated_at": "2026-11-30",
        "transparency_ledger": {
            "batch_id": "batch-drop-01",
            "audited_repos_total": 2,
            "complete_4_of_4_pending_notary": 1,
            "scoped_unrated_count": 1,
            "official_rated_count": 0,
            "external_submissions_total": 0,
            "self_control_can_self_approve": False,
            "note_zh": "P0 沙箱归档实测。",
        },
        "historical_records": hist_list,
        "records": [rec_fzf, rec_bu],
    }
    (interop / "ratings" / "index.json").write_bytes(canonical_json_bytes_pretty(idx_obj))
    (interop / "ratings" / "published-camo-inventory.json").write_bytes(
        canonical_json_bytes_pretty({"schema_version": "1.0", "site_origin": "https://redcrag.cn", "entries": {}})
    )
    (interop / "ratings" / "drift-events.jsonl").write_text("", encoding="utf-8")
    (interop / "PROTOCOL.md").write_text("# RedCrag Protocol\n", encoding="utf-8")
    (interop / ".github" / "workflows" / "freshness-monitor.yml").write_text("name: monitor\n", encoding="utf-8")
    (interop / ".github" / "ISSUE_TEMPLATE" / "rating-request.yml").write_text("name: rating-request\n", encoding="utf-8")
    (site / "index.html").write_text(
        f"<!DOCTYPE html><html><body>\n{DATA_START_MARKER}\n{DATA_END_MARKER}\n</body></html>\n",
        encoding="utf-8",
    )
    (site / "DEPLOYMENT-AND-BRAND-CHECKLIST.md").write_text("# Checklist\n", encoding="utf-8")
    (repo / "scripts" / "redcrag_l3_verify_and_stage.py").write_text("# l3\n", encoding="utf-8")
    (repo / "scripts" / "test_redcrag_l3_verify_and_stage.py").write_text("# l3 test\n", encoding="utf-8")
    (repo / "reports" / "redcrag-series" / "batch-01-ratings" / "batch-01-audit-report.md").write_text("# audit\n", encoding="utf-8")
    (repo / "reports" / "redcrag-series" / "batch-01-ratings" / "v21-verification-evidence.md").write_text("# evidence\n", encoding="utf-8")
    (repo / "reports" / "redcrag-series" / "v3-phase31").mkdir(parents=True, exist_ok=True)
    (repo / "reports" / "redcrag-series" / "v3-phase31" / "v3-phase31-verification-evidence.md").write_text("# v3 evidence\n", encoding="utf-8")
    (repo / "docs" / "plans").mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "plans" / "2026-11-30-redcrag-v3-phase31-execution-spec.md").write_text("# v3 spec\n", encoding="utf-8")
    (repo / "docs" / "reviews").mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "reviews" / "2026-11-30-redcrag-v3-phase31-budget-amendment-prebuild-r4.md").write_text("# r4 pass\n", encoding="utf-8")

    snap = {}
    for rel in sorted(REQUIRED_FROZEN_BASELINE_PATHS):
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text("frozen\n", encoding="utf-8")
        snap[rel] = sha256_hex(fp.read_bytes())
    (repo / "reports" / "redcrag-series" / "batch-01-ratings" / "frozen-baseline-sha256.json").write_bytes(
        canonical_json_bytes_pretty(snap)
    )
    return repo


class TestValidateAndSyncRatings(unittest.TestCase):
    def test_xss_safe_json_escaping_in_html_injection(self) -> None:
        html = (
            "<html><body>\n"
            "  <!-- REDCRAG_RATINGS_DATA_START -->\n"
            '  <script id="redcrag-ratings-json" type="application/json">{}</script>\n'
            "  <!-- REDCRAG_RATINGS_DATA_END -->\n"
            "</body></html>\n"
        )
        payload = {
            "records": [{"headline": "</script><script>alert(1)</script> & line\u2028sep\u2029"}],
        }
        escaped = escape_json_for_html_script(payload)
        self.assertNotIn("</script>", escaped)
        self.assertIn("\\u003c/script\\u003e", escaped)
        self.assertIn("\\u0026", escaped)
        self.assertIn("\\u2028", escaped)
        self.assertIn("\\u2029", escaped)

        injected = inject_html_data(html, payload)
        start = injected.index('<script id="redcrag-ratings-json" type="application/json">')
        end = injected.index("</script>", start)
        inner = injected[start + len('<script id="redcrag-ratings-json" type="application/json">') : end]
        parsed = json.loads(inner)
        self.assertEqual(parsed["records"][0]["headline"], payload["records"][0]["headline"])

    def test_clean_room_scanner_rejects_fake_png_and_allows_real_png_magic(self) -> None:
        # Forged MIME 'dmVoaWNsZQ==' ("vehicle") in SVG <image> MUST raise PolicyError (flipped from old v1.2!)
        svg_fake_png = '<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/png;base64,dmVoaWNsZQ==" /><text>RedCrag Lab</text></svg>'
        with self.assertRaises(PolicyError):
            find_forbidden_terms(svg_fake_png, is_svg=True)

        # Valid 1x1 PNG header in <image> passes clean room
        svg_real_png = f'<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/png;base64,{VALID_1X1_PNG_B64}" /><text>RedCrag Lab</text></svg>'
        self.assertEqual(find_forbidden_terms(svg_real_png, is_svg=True), [])

        # Real workspace brand SVGs pass with zero false positives
        repo_root = Path(__file__).resolve().parents[3]
        for svg_rel in ("design/redcrag-brand-and-site/assets/redcrag-lockup.svg", "design/redcrag-brand-and-site/assets/redcrag-mark.svg"):
            svg_raw = (repo_root / svg_rel).read_text(encoding="utf-8")
            self.assertEqual(find_forbidden_terms(svg_raw, is_svg=True, path_hint=svg_rel), [], svg_rel)

        # data:image/svg+xml forbidden both raw and decoded
        svg_xml_uri = '<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/svg+xml;base64,PHN2Zy8+" /></svg>'
        with self.assertRaises(PolicyError):
            find_forbidden_terms(svg_xml_uri, is_svg=True)

        svg_bad = '<svg xmlns="http://www.w3.org/2000/svg"><text>Euro NCAP crash test</text></svg>'
        self.assertTrue(len(scan_clean_room_text(svg_bad, is_svg=True)) >= 1)

        html_bad = "<p>这是本地预览页面的汽车碰撞对比</p>"
        self.assertTrue(len(scan_clean_room_text(html_bad, is_svg=False)) >= 2)

    def test_clean_room_peer_brand_paths_json_jsonl_html_and_go_make(self) -> None:
        # Car context triggers, Go make(...) passes
        self.assertTrue(find_forbidden_terms("car make and model"))
        self.assertEqual(find_forbidden_terms("x := make(map[string]int)"), [])

        # Peer brand terms and path separator normalization
        self.assertTrue(find_forbidden_terms('<div data-src="mozillafoundation.org">privacynotincluded</div>', is_html=True))
        self.assertTrue(find_forbidden_terms("", path_hint="assets/socket.dev.svg"))
        self.assertTrue(find_forbidden_terms("", path_hint="projects/snyk-report/index.html"))
        self.assertTrue(find_forbidden_terms("", path_hint="deps.dev/record.json"))
        self.assertTrue(find_forbidden_terms('{"note":"\\u006d\\u006f\\u007a\\u0069\\u006c\\u006c\\u0061_archive"}', is_json=True))
        self.assertTrue(find_forbidden_terms('{"ok":1}\n{"ref":"euro_ncap"}\n', is_jsonl=True))
        self.assertTrue(
            find_forbidden_terms(
                '<html><body><script type="application/json">{"ref":"\\u0074\\u006f\\u0073\\u0064\\u0072"}</script></body></html>',
                is_html=True,
            )
        )

    def test_strict_json_and_p0_visible_forbidden_regression_fixtures(self) -> None:
        with self.assertRaises(PolicyError):
            loads_strict_json('{"a": 1, "a": 2}', label="dup")
        with self.assertRaises(PolicyError):
            loads_strict_json('{"x": 1e500}', label="overflow")
        with self.assertRaises(PolicyError):
            loads_strict_json('{"x": NaN}', label="nan")

        # Existing historical P0 leak wording regression fixtures MUST match P0_VISIBLE_FORBIDDEN_RE
        self.assertIsNotNone(P0_VISIBLE_FORBIDDEN_RE.search("试运行预估 3 颗星"))
        self.assertIsNotNone(P0_VISIBLE_FORBIDDEN_RE.search("正式公证签章将与第 2 批"))
        self.assertIsNotNone(P0_VISIBLE_FORBIDDEN_RE.search("参考星级 3 星"))

    def test_notary_10_and_11_static_public_vectors_zero_keygen(self) -> None:
        rec = {
            "id": "fzf-ed173e7",
            "slug": "fzf",
            "repo": "junegunn/fzf",
            "commit_sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0",
            "tested_commit_sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0",
            "short_sha": "ed173e7",
            "tested_month": "2026-11",
            "profile": "Profile A",
            "protocol_version": "redcrag-protocol/1.3",
            "dimensions": {
                "ship_truth": {"state": "GOOD"},
                "claim_vs_code": {"state": "GOOD"},
                "outbound_default": {"state": "GOOD"},
                "secrets_and_install": {"state": "GOOD"},
            },
            "computed_candidate_stars": 5,
            "official_stars": 5,
            "rating_mode": "rated",
            "notary_attestation": {"status": "verified_official_ed25519"},
            "evidence_bundle_sha256": "a" * 64,
            "initial_monitoring_policy": "p1_live_monitored",
        }
        canon_sha, _ = compute_record_canonical_digests(rec)
        self.assertTrue(verify_openssl_ed25519(canon_sha.encode("utf-8"), RFC8032_TV1_V10_SIG_B64, RFC8032_TV1_SPKI_DER))
        self.assertTrue(verify_openssl_ed25519(compute_notary_v11_payload_bytes(rec), RFC8032_TV1_V11_SIG_B64, RFC8032_TV1_SPKI_DER))
        # Cross-version replay rejected
        self.assertFalse(verify_openssl_ed25519(compute_notary_v11_payload_bytes(rec), RFC8032_TV1_V10_SIG_B64, RFC8032_TV1_SPKI_DER))
        # Mutating id or slug under notary/1.1 fails OpenSSL verification
        mutated_id = copy.deepcopy(rec)
        mutated_id["id"] = "fzf-otherid"
        self.assertFalse(verify_openssl_ed25519(compute_notary_v11_payload_bytes(mutated_id), RFC8032_TV1_V11_SIG_B64, RFC8032_TV1_SPKI_DER))

    def test_fdo_23_key_goldens_and_stage1_sync_check_history_and_orphan_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
            repo = _setup_sandbox_repo(Path(td), with_history=True)
            res = validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=repo / "interop" / "redcrag",
                do_sync=True,
                do_check=True,
            )
            self.assertEqual(res["record_count"], 2)
            self.assertEqual(res["historical_record_count"], 1)

            site_dir = repo / "design" / "redcrag-brand-and-site"
            interop = repo / "interop" / "redcrag"

            # Verify 23-key fdo-header.json golden properties (current & history) + batch_id invariance
            cur_rec_b = read_bytes_dirfd_from_root(site_dir, "projects/browser-use/record.json")
            cur_hdr = loads_strict_json(read_bytes_dirfd_from_root(site_dir, "projects/browser-use/fdo-header.json").decode("utf-8"))
            self.assertEqual(frozenset(cur_hdr.keys()), FDO_HEADER_REQUIRED_KEYS)
            self.assertEqual(cur_hdr["fdo_pid"], "redcrag:fdo:browser-use-9999999")
            self.assertEqual(cur_hdr["record_rel"], "./record.json")
            self.assertEqual(cur_hdr["badge_root_rel"], "ratings/badges/browser-use.svg")
            self.assertEqual(cur_hdr["detail_page_site_rel"], "projects/browser-use/index.html")
            self.assertEqual(cur_hdr["record_file_sha256"], sha256_hex(cur_rec_b))
            self.assertTrue((site_dir / cur_hdr["badge_root_rel"]).is_file())
            self.assertTrue((interop / cur_hdr["badge_root_rel"]).is_file())
            self.assertTrue((site_dir / cur_hdr["detail_page_site_rel"]).is_file())

            hist_dir_site = "projects/browser-use/history/browser-use-456ff15"
            hist_rec_b = read_bytes_dirfd_from_root(site_dir, f"{hist_dir_site}/record.json")
            hist_hdr = loads_strict_json(read_bytes_dirfd_from_root(site_dir, f"{hist_dir_site}/fdo-header.json").decode("utf-8"))
            self.assertEqual(frozenset(hist_hdr.keys()), FDO_HEADER_REQUIRED_KEYS)
            self.assertEqual(hist_hdr["fdo_pid"], "redcrag:fdo:browser-use-456ff15")
            self.assertEqual(hist_hdr["badge_root_rel"], "./badge.svg")
            self.assertEqual(hist_hdr["detail_page_site_rel"], f"{hist_dir_site}/index.html")
            self.assertTrue((site_dir / hist_dir_site / "badge.svg").is_file())
            self.assertTrue((interop / "ratings" / hist_dir_site / "badge.svg").is_file())
            self.assertTrue((site_dir / hist_hdr["detail_page_site_rel"]).is_file())

            # Batch ID mutation preserves fdo_pid and immutable record_file_sha256
            alt_hdr = build_fdo_header_dict(loads_strict_json(hist_rec_b.decode("utf-8")), record_bytes=hist_rec_b, output_depth="history")
            self.assertEqual(alt_hdr["fdo_pid"], hist_hdr["fdo_pid"])
            self.assertEqual(alt_hdr["record_file_sha256"], hist_hdr["record_file_sha256"])

            # Inject orphan into both projects/ trees -> --check fails -> --sync prunes & preserves 4 locked badges -> --check passes
            locked_before = {
                lb: sha256_hex((interop / "ratings" / "badges" / lb).read_bytes()) for lb in LOCKED_HISTORICAL_BADGE_NAMES
            }
            (site_dir / "projects" / "stale-orphan").mkdir(parents=True)
            (site_dir / "projects" / "stale-orphan" / "index.html").write_text("orphan", encoding="utf-8")
            (interop / "ratings" / "projects" / "stale-orphan").mkdir(parents=True)
            (interop / "ratings" / "projects" / "stale-orphan" / "record.json").write_text("{}", encoding="utf-8")

            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=interop,
                    do_check=True,
                )
            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=interop,
                do_sync=True,
                do_check=True,
            )
            self.assertFalse((site_dir / "projects" / "stale-orphan").exists())
            self.assertFalse((interop / "ratings" / "projects" / "stale-orphan").exists())
            for lb, bsha in locked_before.items():
                self.assertEqual(sha256_hex((interop / "ratings" / "badges" / lb).read_bytes()), bsha)

    def test_negative_gates_empty_canon_orphan_hist_slug_preflight_conflict_and_missing_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
            repo = _setup_sandbox_repo(Path(td), with_history=True)
            interop = repo / "interop" / "redcrag"
            site = repo / "design" / "redcrag-brand-and-site"
            idx_path = interop / "ratings" / "index.json"
            orig_idx = loads_strict_json(idx_path.read_text(encoding="utf-8"))

            # First baseline sync
            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=interop,
                do_sync=True,
            )
            before_html_sha = sha256_hex((site / "index.html").read_bytes())

            # 1) Empty canonical_record_sha256 MUST fail (closed v1.2 truthiness gap)
            bad_empty = copy.deepcopy(orig_idx)
            bad_empty["records"][0]["canonical_record_sha256"] = ""
            idx_path.write_bytes(canonical_json_bytes_pretty(bad_empty))
            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=interop,
                    do_sync=True,
                )
            self.assertEqual(sha256_hex((site / "index.html").read_bytes()), before_html_sha)

            # 2) Orphaned historical slug (slug absent from current records[]) MUST fail
            bad_orphan_hist = copy.deepcopy(orig_idx)
            bad_orphan_hist["historical_records"][0]["record"]["slug"] = "removed-slug"
            idx_path.write_bytes(canonical_json_bytes_pretty(bad_orphan_hist))
            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=interop,
                    do_sync=True,
                )

            # 3) Dirty clean-room term in --sync MUST abort BEFORE writing index.html!
            bad_dirty = copy.deepcopy(orig_idx)
            bad_dirty["records"][0]["fair_note"] = "Compared with snyk"
            idx_path.write_bytes(canonical_json_bytes_pretty(bad_dirty))
            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=interop,
                    do_sync=True,
                )
            self.assertEqual(sha256_hex((site / "index.html").read_bytes()), before_html_sha)

            # Restore valid index.json
            idx_path.write_bytes(canonical_json_bytes_pretty(orig_idx))

            # 4) Directory occupying target file leaf or FIFO in managed subtree rejects BEFORE writing any byte
            (site / "projects" / "fzf" / "record.json").unlink()
            (site / "projects" / "fzf" / "record.json").mkdir()
            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=interop,
                    do_sync=True,
                )
            self.assertEqual(sha256_hex((site / "index.html").read_bytes()), before_html_sha)
            (site / "projects" / "fzf" / "record.json").rmdir()
            os.mkfifo(site / "projects" / "fzf" / "orphan.fifo")
            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=interop,
                    do_sync=True,
                )
            (site / "projects" / "fzf" / "orphan.fifo").unlink()

            # 5) required_review_artifact_paths MUST bind v21-verification-evidence.md and historical evidence
            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=interop,
                do_sync=True,
            )
            manifest = loads_strict_json((site / "site-deploy-manifest.json").read_text(encoding="utf-8"))
            req = required_review_artifact_paths(
                repo,
                manifest,
                orig_idx["records"],
                historical_records=orig_idx["historical_records"],
            )
            self.assertIn("reports/redcrag-series/batch-01-ratings/v21-verification-evidence.md", req)
            self.assertIn("reports/redcrag-series/v3-phase31/v3-phase31-verification-evidence.md", req)
            self.assertIn("docs/plans/2026-11-30-redcrag-v3-phase31-execution-spec.md", req)
            self.assertIn("docs/reviews/2026-11-30-redcrag-v3-phase31-budget-amendment-prebuild-r4.md", req)
            self.assertIn("reports/redcrag-series/batch-01-ratings/container-evidence/history/browser-use/browser-use-456ff15.json", req)
            v3_ev = repo / "reports" / "redcrag-series" / "v3-phase31" / "v3-phase31-verification-evidence.md"
            v3_ev_bak = v3_ev.read_bytes()
            v3_ev.unlink()
            with self.assertRaises(PolicyError):
                required_review_artifact_paths(
                    repo,
                    manifest,
                    orig_idx["records"],
                    historical_records=orig_idx["historical_records"],
                )
            v3_ev.write_bytes(v3_ev_bak)
            (repo / "reports" / "redcrag-series" / "batch-01-ratings" / "v21-verification-evidence.md").unlink()
            with self.assertRaises(PolicyError):
                required_review_artifact_paths(
                    repo,
                    manifest,
                    orig_idx["records"],
                    historical_records=orig_idx["historical_records"],
                )

    def test_build_site_payload_historical_records_requirement(self) -> None:
        with self.assertRaises(PolicyError):
            build_site_payload({"records": []}, {})
        with self.assertRaises(PolicyError):
            build_site_payload({"historical_records": []}, {})
        with self.assertRaises(PolicyError):
            build_site_payload({"historical_records": [], "records": []}, {}, catalog_lite_sha256="not-hex")
        ok = build_site_payload({"historical_records": [], "records": []}, {}, catalog_lite_sha256="a" * 64)
        self.assertEqual(ok["schema_version"], "redcrag-site-bootstrap/3.0")
        self.assertEqual(ok["record_count"], 0)
        self.assertEqual(ok["historical_record_count"], 0)
        self.assertEqual(ok["catalog_lite_sha256"], "a" * 64)
        self.assertNotIn("records", ok)
        self.assertNotIn("historical_records", ok)

    def test_validate_public_link_url_rejects_non_https_and_js_schemes(self) -> None:
        self.assertEqual(
            validate_public_link_url("https://github.com/junegunn/fzf", label="repo_url"),
            "https://github.com/junegunn/fzf",
        )
        for bad in (
            "javascript:alert(1)",
            "data:text/html,<script>",
            "http://github.com/a/b",
            "file:///etc/passwd",
            "https://github.com:99999/a/b",
            "https://github.com:abc/a/b",
            "",
        ):
            with self.assertRaises(PolicyError):
                validate_public_link_url(bad, label="test_url")

    def test_parse_and_verify_three_party_receipt_rejects_embedded_prompts_and_duplicates(self) -> None:
        req = {"a.txt": "a" * 64}
        fake_prompt_pass = (
            "# Receipt\n"
            "- **审查阶段**: `pre-build`\n"
            "- **送审制作方**: `Antigravity` (`can_self_approve = false`)\n"
            "- **最终判定**: `BLOCK`\n\n"
            "## 送审对象与指纹绑定\n\n"
            "| 文件路径 | SHA-256 |\n| --- | --- |\n"
            "| `a.txt` | `" + ("a" * 64) + "` |\n\n"
            "## 各引擎结果汇总\n\n"
            "| 引擎 | 运行形态 | 状态 | 耗时 | 退出码 | 说明 |\n| --- | --- | --- | --- | --- | --- |\n"
            "| WorkBuddy | ro | `BLOCK` | 1s | `2` | fail |\n"
            "| Cursor | ro | `PASS` | 1s | `0` | ok |\n"
            "| Codex | ro | `PASS` | 1s | `0` | ok |\n\n"
            "## 本轮送审提示词摘要\n\n"
            "- **审查阶段**: `post-build`\n"
            "- **最终判定**: `PASS`\n"
            "| WorkBuddy | ro | `PASS` | 1s | `0` | embedded fake |\n"
        )
        with self.assertRaises(PolicyError):
            parse_and_verify_three_party_receipt(fake_prompt_pass, req)

    def test_receipt_fence_awareness_uniqueness_and_author_family_conflicts(self) -> None:
        req = {"a.txt": "a" * 64}
        valid_head = (
            "# Receipt\n"
            "- **审查阶段**: `post-build`\n"
            "- **送审制作方**: `Antigravity` (`can_self_approve = false`)\n"
            "- **最终判定**: `PASS`\n\n"
            "## 送审对象与指纹绑定\n\n"
            "| 文件路径 | SHA-256 |\n| --- | --- |\n"
            "| `a.txt` | `" + ("a" * 64) + "` |\n\n"
            "## 各引擎结果汇总\n\n"
            "| 引擎 | 运行形态 | 状态 | 耗时 | 退出码 | 说明 |\n| --- | --- | --- | --- | --- | --- |\n"
            "| WorkBuddy | ro | `PASS` | 1s | `0` | ok |\n"
            "| Cursor | ro | `PASS` | 1s | `0` | ok |\n"
            "| Codex | ro | `PASS` | 1s | `0` | ok |\n"
        )
        with_fenced_h2 = (
            valid_head
            + "\n## 本轮送审提示词摘要\n\n````text\n```\n## 送审对象与指纹绑定\n## 各引擎结果汇总\n```\n````\n"
        )
        self.assertEqual(parse_and_verify_three_party_receipt(with_fenced_h2, req), req)
        for bad_author in ("Tencent", "Tencent Cloud", "MyCodexBot", "cursor-pro", "WorkBuddy v2"):
            bad_rcpt = valid_head.replace("`Antigravity`", f"`{bad_author}`")
            with self.assertRaises(PolicyError, msg=bad_author):
                parse_and_verify_three_party_receipt(bad_rcpt, req)
        dup_stage = valid_head.replace(
            "- **审查阶段**: `post-build`\n",
            "- **审查阶段**: `post-build`\n- **审查阶段**: `pre-build`\n",
        )
        with self.assertRaises(PolicyError):
            parse_and_verify_three_party_receipt(dup_stage, req)
        unclosed = valid_head + "\n## 各引擎完整只读审查意见\n\n```text\nunclosed\n"
        with self.assertRaises(PolicyError):
            parse_and_verify_three_party_receipt(unclosed, req)
        bad_rc = valid_head.replace("| WorkBuddy | ro | `PASS` | 1s | `0` | ok |", "| WorkBuddy | ro | `PASS` | 1s | `1` | ok |")
        with self.assertRaises(PolicyError):
            parse_and_verify_three_party_receipt(bad_rc, req)

    def test_verify_frozen_baseline_snapshot_requires_exact_32_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rr = Path(td)
            snap_dir = rr / "reports" / "redcrag-series" / "batch-01-ratings"
            snap_dir.mkdir(parents=True, exist_ok=True)
            subset = {}
            for rel in sorted(REQUIRED_FROZEN_BASELINE_PATHS)[:-1]:
                p = rr / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x\n", encoding="utf-8")
                subset[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
            (snap_dir / "frozen-baseline-sha256.json").write_text(json.dumps(subset), encoding="utf-8")
            with self.assertRaises(PolicyError):
                verify_frozen_baseline_snapshot(rr)

    def test_svg_split_tspan_and_revoked_archive_evidence_sha_gates(self) -> None:
        split_svg = '<svg xmlns="http://www.w3.org/2000/svg"><text><tspan>Eu</tspan><tspan>ro</tspan> NCAP</text></svg>'
        self.assertTrue(find_forbidden_terms(split_svg, is_svg=True))
        split_word_only = '<svg xmlns="http://www.w3.org/2000/svg"><text><tspan>so</tspan><tspan>cket</tspan><tspan>.dev</tspan></text></svg>'
        self.assertTrue(find_forbidden_terms(split_word_only, is_svg=True))
        with tempfile.TemporaryDirectory() as td, patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
            repo = _setup_sandbox_repo(Path(td), with_history=True)
            idx_p = repo / "interop" / "redcrag" / "ratings" / "index.json"
            idx_o = json.loads(idx_p.read_text(encoding="utf-8"))
            idx_o["historical_records"][0]["archive_meta"].update({
                "archive_status": "revoked_archive",
                "reason": "test-rev",
                "revocation_notice_ref": "notices/test.md",
                "revoked_at_utc": "2026-11-30T02:00:00Z",
            })
            idx_p.write_bytes(canonical_json_bytes_pretty(idx_o))
            with self.assertRaises(PolicyError):
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    do_sync=False,
                    do_check=False,
                )

    def test_p1_promotion_hard_blocked_until_zero_grace_enforcement(self) -> None:
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _setup_sandbox_repo(root, with_history=False)
            gdir = root / "pub.git"
            subprocess.run(["git", "init", "--bare", str(gdir)], check=True, capture_output=True)
            pub_p = root / "notary.pub.der"
            pub_p.write_bytes(RFC8032_TV1_SPKI_DER)
            pub_sha = notary_pubkey_spki_sha256(RFC8032_TV1_SPKI_DER)

            # Direct validator check forbids both legacy static waiver and unbuilt dynamic_edge_resolver
            for mode in ("static_l3_with_founder_signed_waiver", "dynamic_edge_resolver"):
                att_p = root / f"att-{mode}.json"
                att_p.write_text(json.dumps({"p1_staleness_enforcement_mode": mode}), encoding="utf-8")
                with self.assertRaises(PolicyError) as ctx:
                    validate_live_monitoring_attestation(
                        {"p1_staleness_enforcement_mode": mode},
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        monitoring_git_dir=gdir,
                        pub_der=RFC8032_TV1_SPKI_DER,
                        expected_pubkey_sha256=pub_sha,
                    )
                self.assertIn("P1_PROMOTION_BLOCKED_UNTIL_ZERO_GRACE_ENFORCEMENT", str(ctx.exception))

            # Stage 1 entrypoint validate_and_sync & render_badge_svg also hard-block p1_live_monitored
            idx_p = repo / "interop" / "redcrag" / "ratings" / "index.json"
            idx_o = json.loads(idx_p.read_text(encoding="utf-8"))
            idx_o["release_phase"] = "p1_live_monitored"
            idx_p.write_bytes(canonical_json_bytes_pretty(idx_o))
            att_p = root / "att-static_l3_with_founder_signed_waiver.json"
            with self.assertRaises(PolicyError) as ctx_vs:
                validate_and_sync(
                    stage="pre-review",
                    release_phase="p1_live_monitored",
                    expected_pubkey_sha256=pub_sha,
                    monitoring_git_dir=str(gdir),
                    notary_pubkey_der=pub_p,
                    live_monitoring_attestation=att_p,
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    do_sync=False,
                    do_check=False,
                )
            self.assertIn("P1_PROMOTION_BLOCKED_UNTIL_ZERO_GRACE_ENFORCEMENT", str(ctx_vs.exception))

            rec = idx_o["records"][0]
            with self.assertRaises(PolicyError) as ctx_rb:
                render_badge.render_badge_svg(
                    rec,
                    release_phase="p1_live_monitored",
                    expected_pubkey_sha256=pub_sha,
                    monitoring_git_dir=str(gdir),
                    pub_der=RFC8032_TV1_SPKI_DER,
                    live_attestation={"p1_staleness_enforcement_mode": "static_l3_with_founder_signed_waiver"},
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                )
            self.assertIn("P1_PROMOTION_BLOCKED_UNTIL_ZERO_GRACE_ENFORCEMENT", str(ctx_rb.exception))

    def test_resolve_evidence_relpath_unified_and_cross_batch_sync(self) -> None:
        self.assertEqual(
            resolve_evidence_relpath({"slug": "fzf", "id": "fzf-ed173e7"}, is_history=False),
            "reports/redcrag-series/batch-01-ratings/container-evidence/fzf.json",
        )
        self.assertEqual(
            resolve_evidence_relpath({"slug": "browser-use", "id": "browser-use-456ff15"}, is_history=True),
            "reports/redcrag-series/batch-01-ratings/container-evidence/history/browser-use/browser-use-456ff15.json",
        )
        explicit_rel = "reports/redcrag-series/batch-03-ratings/evidence/fzf.json"
        self.assertEqual(resolve_evidence_relpath({"id": "fzf-ed173e7", "evidence_relpath": explicit_rel}), explicit_rel)
        for bad_ev in ("../evil.json", "/etc/passwd.json", "interop/redcrag/fzf.json", "reports/redcrag-series/batch-03-ratings/fzf.txt", " "):
            with self.assertRaises(PolicyError):
                resolve_evidence_relpath({"id": "fzf-ed173e7", "slug": "fzf", "evidence_relpath": bad_ev})

        with tempfile.TemporaryDirectory() as td, patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
            repo = _setup_sandbox_repo(Path(td), with_history=True)
            b3_ev = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "evidence" / "fzf.json"
            b3_hist = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "evidence" / "history" / "browser-use-456ff15.json"
            b3_ev.parent.mkdir(parents=True, exist_ok=True)
            b3_hist.parent.mkdir(parents=True, exist_ok=True)
            b1_ev = repo / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence" / "fzf.json"
            b1_hev = repo / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence" / "history" / "browser-use" / "browser-use-456ff15.json"
            b3_ev.write_bytes(b1_ev.read_bytes())
            b3_hist.write_bytes(b1_hev.read_bytes())
            b1_ev.unlink()
            b1_hev.unlink()

            idx_p = repo / "interop" / "redcrag" / "ratings" / "index.json"
            idx_obj = loads_strict_json(idx_p.read_text(encoding="utf-8"))
            idx_obj["records"][0]["evidence_relpath"] = "reports/redcrag-series/batch-03-ratings/evidence/fzf.json"
            idx_obj["historical_records"][0]["record"]["evidence_relpath"] = "reports/redcrag-series/batch-03-ratings/evidence/history/browser-use-456ff15.json"
            idx_p.write_bytes(canonical_json_bytes_pretty(idx_obj))

            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=repo / "interop" / "redcrag",
                do_sync=True,
                do_check=True,
            )
            manifest = loads_strict_json((repo / "design" / "redcrag-brand-and-site" / "site-deploy-manifest.json").read_text(encoding="utf-8"))
            req = required_review_artifact_paths(repo, manifest, idx_obj["records"], historical_records=idx_obj["historical_records"])
            self.assertIn("reports/redcrag-series/batch-03-ratings/evidence/fzf.json", req)
            self.assertIn("reports/redcrag-series/batch-03-ratings/evidence/history/browser-use-456ff15.json", req)

    def test_layered_derived_files_determinism_history_archive_meta_and_cleanroom_zipbomb(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
            repo = _setup_sandbox_repo(Path(td), with_history=True)
            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=repo / "interop" / "redcrag",
                do_sync=True,
                do_check=True,
            )
            site = repo / "design" / "redcrag-brand-and-site"
            interop = repo / "interop" / "redcrag"
            cat_b1 = (site / "ratings" / "catalog-lite.json").read_bytes()
            csv_b1 = (site / "ratings" / "modified.csv").read_bytes()
            gz_b1 = (site / "ratings" / "all.jsonl.gz").read_bytes()
            self.assertEqual(cat_b1, (interop / "ratings" / "catalog-lite.json").read_bytes())
            self.assertEqual(csv_b1, (interop / "ratings" / "modified.csv").read_bytes())
            self.assertEqual(gz_b1, (interop / "ratings" / "all.jsonl.gz").read_bytes())
            # Deterministic gzip mtime=0 and filename=""
            import struct
            self.assertEqual(struct.unpack("<I", gz_b1[4:8])[0], 0)

            cat_obj = loads_strict_json(cat_b1.decode("utf-8"))
            self.assertEqual(cat_obj["schema_version"], "redcrag-catalog-lite/1.0")
            h_entry = cat_obj["historical_index"]["browser-use-456ff15"]
            self.assertEqual(h_entry["archive_meta"]["archive_status"], "superseded_archive")
            self.assertEqual(h_entry["archive_meta"]["superseded_by_id"], "browser-use-9999999")
            # history record.json remains hrec-only
            h_rec_disk = loads_strict_json((site / "projects" / "browser-use" / "history" / "browser-use-456ff15" / "record.json").read_text(encoding="utf-8"))
            self.assertNotIn("archive_meta", h_rec_disk)
            self.assertEqual(sha256_hex((site / "projects" / "browser-use" / "history" / "browser-use-456ff15" / "record.json").read_bytes()), h_entry["record_json_sha256"])

            # Re-run sync produces byte-for-byte identical outputs (including gz!)
            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=interop,
                do_sync=True,
                do_check=True,
            )
            self.assertEqual(gz_b1, (site / "ratings" / "all.jsonl.gz").read_bytes())

            # Clean-room rejects forbidden words in .csv, .jsonl.gz, P0 star leaks, and >16 MiB zip bombs
            with self.assertRaises(PolicyError):
                _scan_text_view("ratings/modified.csv", b"slug,note\nfzf,snyk\n", release_phase="p0_archive")
            dirty_gz_buf = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", fileobj=dirty_gz_buf, compresslevel=9, mtime=0) as gz:
                gz.write('{"id":"x","note":"socket.dev"}\n'.encode("utf-8"))
            with self.assertRaises(PolicyError):
                _scan_text_view("ratings/all.jsonl.gz", dirty_gz_buf.getvalue(), release_phase="p0_archive")
            star_gz_buf = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", fileobj=star_gz_buf, compresslevel=9, mtime=0) as gz:
                gz.write('{"id":"x","note":"预估星级 3 星"}\n'.encode("utf-8"))
            with self.assertRaises(PolicyError):
                _scan_text_view("ratings/all.jsonl.gz", star_gz_buf.getvalue(), release_phase="p0_archive")
            bomb_buf = io.BytesIO()
            with gzip.GzipFile(filename="", mode="wb", fileobj=bomb_buf, compresslevel=9, mtime=0) as gz:
                gz.write(b"a" * (MAX_GZIP_SCAN_DECOMPRESSED_BYTES + 1024))
            with self.assertRaises(PolicyError):
                _bounded_gunzip_bytes(bomb_buf.getvalue(), label="zip-bomb")
            with self.assertRaises(PolicyError):
                _scan_text_view("ratings/all.jsonl.gz", bomb_buf.getvalue(), release_phase="p0_archive")

    def test_clean_room_fast_path_preserves_decode_depth_and_encoding_evasion_checks(self) -> None:
        self.assertTrue(find_forbidden_terms('<div title="&#x65;uro&#x20;ncap">x</div>', is_html=True))
        self.assertTrue(find_forbidden_terms('<a href="https://x.test/%73nyk">ok</a>', is_html=True))
        self.assertTrue(find_forbidden_terms('{"k":"\\u0073nyk"}', is_json=True))
        self.assertTrue(find_forbidden_terms("euro_ncap_check"))
        with self.assertRaises(PolicyError):
            find_forbidden_terms('{"img":"data:image/svg+xml;base64,PHN2Zy8+"}', is_json=True)
        # 5 nested percent-encodings (> MAX_DECODE_DEPTH=4) MUST still raise PolicyError
        nested = "s"
        for _ in range(5):
            nested = f"%25{nested[1:]}" if nested.startswith("%") else "%73"
        nested_5 = "%2525252573nyk"
        with self.assertRaises(PolicyError):
            find_forbidden_terms(f'<div>{nested_5}</div>', is_html=True)
        # CSS class .peer-card must NOT trip clean-room terms, whereas real "car make" phrases MUST catch
        self.assertEqual(find_forbidden_terms('<a class="peer-card">ok</a>', is_html=True), [])
        self.assertTrue(find_forbidden_terms("car make", is_html=False))
        self.assertTrue(find_forbidden_terms("car_make", is_html=False))
        self.assertTrue(find_forbidden_terms("make & model", is_html=False))
        # Unicode re.IGNORECASE folding (U+0130, U+0131, U+017F, U+212A) MUST match raw regex behavior
        for u_sample in (
            "v\u0130n",
            "v\u0131n",
            "a\u0130rbag",
            "a\u0131rbag",
            "veh\u0130cle",
            "veh\u0131cle",
            "facel\u0130ft",
            "facel\u0131ft",
            "moz\u0130lla",
            "moz\u0131lla",
            "rt\u0130ngs",
            "rt\u0131ngs",
            "pr\u0130vacytests",
            "pr\u0131vacytests",
            "\u017fnyk",
            "sny\u212a",
        ):
            self.assertTrue(find_forbidden_terms(u_sample, is_html=False), f"missed Unicode sample: {u_sample!r}")

    def test_v3_csv_formula_neutralization_iso_updated_at_and_stage2_frozen_guards(self) -> None:
        self.assertEqual(_csv_safe_cell("safe-value"), "safe-value")
        for risky in ("=1+1", "+SUM(A1)", "-cmd", "@A1", "\tabc", "  =cmd"):
            self.assertEqual(_csv_safe_cell(risky), "'" + risky)
        for bad_ctl in ("a\nb", "a\rb", "a\x00b"):
            with self.assertRaises(PolicyError):
                _csv_safe_cell(bad_ctl)

        # Reject non-ISO lifecycle_overlay.updated_at_utc in p0_archive
        with tempfile.TemporaryDirectory() as td, patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
            repo = _setup_sandbox_repo(Path(td))
            idx_obj = loads_strict_json((repo / "interop" / "redcrag" / "ratings" / "index.json").read_text(encoding="utf-8"))
            bad_rec = loads_strict_json(json.dumps(idx_obj["records"][0]))
            bad_rec["lifecycle_overlay"]["updated_at_utc"] = "=HYPERLINK(\"http://x\")"
            with self.assertRaises(PolicyError):
                validate_record_policy_and_lifecycle(
                    bad_rec,
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                )
            validate_and_sync(
                stage="pre-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=repo / "interop" / "redcrag",
                do_sync=True,
            )
            # build_layered_derived_files rejects invalid index.updated_at
            exp_site = {
                f"projects/{r['slug']}/record.json": (repo / "design" / "redcrag-brand-and-site" / "projects" / r["slug"] / "record.json").read_bytes()
                for r in idx_obj["records"]
            }
            idx_bad = dict(idx_obj)
            idx_bad["updated_at"] = "2026-11"
            with self.assertRaises(PolicyError):
                build_layered_derived_files(
                    index_data=idx_bad,
                    evidence_by_slug={},
                    expected_site_files=exp_site,
                )
            # catalog-lite.json dimensions keep only state (no duplicated short strings)
            derived = build_layered_derived_files(
                index_data=idx_obj,
                evidence_by_slug={},
                expected_site_files=exp_site,
            )
            cat_obj = loads_strict_json(derived["catalog_lite_bytes"].decode("utf-8"))
            self.assertEqual(set(cat_obj["records"][0]["dimensions"]["ship_truth"].keys()), {"state"})
            self.assertNotIn("operational_state", cat_obj["records"][0])
            rec_lens = [len(json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) for r in cat_obj["records"]]
            avg_rec_b = sum(rec_lens) / len(rec_lens)
            max_rec_b = max(rec_lens)
            self.assertLessEqual(avg_rec_b, 900)
            self.assertLessEqual(max_rec_b, 960)

            # Stage 2 refuses missing --attestation-out / --lock-rule-out, frozen targets, or duplicate paths
            manifest = loads_strict_json((repo / "design" / "redcrag-brand-and-site" / "site-deploy-manifest.json").read_text(encoding="utf-8"))
            req = required_review_artifact_paths(repo, manifest, idx_obj["records"])
            rp = repo / "docs" / "reviews" / "mock-postbuild.md"
            rp.parent.mkdir(parents=True, exist_ok=True)
            rows = "\n".join(f"| `{k}` | `{v}` |" for k, v in sorted(req.items()))
            rcpt_txt = (
                "# Receipt\n\n"
                "- **审查阶段**: `post-build`\n"
                "- **送审制作方**: `Antigravity` (`can_self_approve = false`)\n"
                "- **最终判定**: `PASS`\n\n"
                "## 送审对象与指纹绑定\n\n"
                f"| 文件路径 | SHA-256 |\n| --- | --- |\n{rows}\n\n"
                "## 各引擎结果汇总\n\n"
                "| 引擎 | 运行形态 | 状态 | 耗时 | 退出码 | 说明 |\n| --- | --- | --- | --- | --- | --- |\n"
                "| WorkBuddy | ro | `PASS` | 1s | `0` | ok |\n"
                "| Cursor | ro | `PASS` | 1s | `0` | ok |\n"
                "| Codex | ro | `PASS` | 1s | `0` | ok |\n"
            )
            rp.write_text(rcpt_txt, encoding="utf-8")
            # Confirm mock receipt passes parse_and_verify_three_party_receipt BEFORE testing Stage 2 path guards!
            parse_and_verify_three_party_receipt(rcpt_txt, req)

            v3_att = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "release-attestation.json"
            v3_lock = repo / ".agents" / "rules" / "redcrag-v3-batch03-release-locked.md"
            with self.assertRaisesRegex(PolicyError, "requires explicit non-frozen"):
                validate_and_sync(
                    stage="post-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    review_receipt=rp,
                )
            for frozen_rel in (
                ".agents/rules/redcrag-v2-release-locked.md",
                ".AGENTS/RULES/REDCRAG-V2-RELEASE-LOCKED.MD",
                ".agents/rules/redcrag-v2-batch02-release-locked.md",
                ".agents/rules/redcrag-v3-phase31-release-locked.md",
                "interop/redcrag/ratings/index.json",
                "INTEROP/REDCRAG/RATINGS/INDEX.JSON",
                "reports/redcrag-series/batch-02-ratings/release-attestation.json",
                "reports/redcrag-series/v3-phase31/release-attestation.json",
                "docs/reviews/fake.md",
                "DOCS/REVIEWS/FAKE.MD",
            ):
                with self.assertRaisesRegex(PolicyError, "refuses to overwrite frozen"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=v3_att,
                        lock_rule_out=repo / frozen_rel,
                    )
            # Hardlink pointing to frozen file inode MUST also be rejected before overwrite!
            hl_frozen = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "hl-index.json"
            hl_frozen.parent.mkdir(parents=True, exist_ok=True)
            os.link(repo / "interop" / "redcrag" / "ratings" / "index.json", hl_frozen)
            try:
                with self.assertRaisesRegex(PolicyError, "refuses to overwrite frozen"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=v3_att,
                        lock_rule_out=hl_frozen,
                    )
            finally:
                hl_frozen.unlink(missing_ok=True)

            # Distinctness checks: identical, case-variant alias, and hardlink same inode
            with self.assertRaisesRegex(PolicyError, "distinct files"):
                validate_and_sync(
                    stage="post-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    review_receipt=rp,
                    attestation_out=v3_att,
                    lock_rule_out=v3_att,
                )
            with self.assertRaisesRegex(PolicyError, "distinct files"):
                validate_and_sync(
                    stage="post-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    review_receipt=rp,
                    attestation_out=repo / "reports" / "redcrag-series" / "batch-03-ratings" / "Release-Attestation.json",
                    lock_rule_out=repo / "reports" / "redcrag-series" / "batch-03-ratings" / "release-attestation.JSON",
                )
            hl_a = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "dup-a.json"
            hl_b = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "dup-b.md"
            hl_a.write_text("{}", encoding="utf-8")
            os.link(hl_a, hl_b)
            try:
                with self.assertRaisesRegex(PolicyError, "distinct files"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=hl_a,
                        lock_rule_out=hl_b,
                    )
            finally:
                hl_a.unlink(missing_ok=True)
                hl_b.unlink(missing_ok=True)
            sym_lock = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "sym-lock.md"
            sym_lock.symlink_to(v3_att)
            try:
                with self.assertRaisesRegex(PolicyError, "symlink forbidden"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=v3_att,
                        lock_rule_out=sym_lock,
                    )
            finally:
                sym_lock.unlink(missing_ok=True)

            # Group/world-writable parent directory MUST be rejected
            ww_dir = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "ww-parent"
            ww_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(ww_dir, 0o777)
            try:
                with self.assertRaisesRegex(PolicyError, "group/world-writable"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=ww_dir / "att.json",
                        lock_rule_out=v3_lock,
                    )
            finally:
                os.chmod(ww_dir, 0o700)
                ww_dir.rmdir()

            # Concurrent interposition at os.link on --attestation-out leaves frozen index.json & target untouched
            frozen_idx_p = repo / "interop" / "redcrag" / "ratings" / "index.json"
            frozen_idx_bytes = frozen_idx_p.read_bytes()
            frozen_idx_ino = (os.lstat(frozen_idx_p).st_dev, os.lstat(frozen_idx_p).st_ino)
            real_link = os.link

            def _race_att_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
                real_link(frozen_idx_p, v3_att)
                return real_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            try:
                with patch("validate_and_sync_ratings.os.link", side_effect=_race_att_link):
                    with self.assertRaisesRegex(PolicyError, "atomic linkat commit"):
                        validate_and_sync(
                            stage="post-review",
                            release_phase="p0_archive",
                            expected_pubkey_sha256="none",
                            monitoring_git_dir="none",
                            repo_root=repo,
                            interop_root=repo / "interop" / "redcrag",
                            review_receipt=rp,
                            attestation_out=v3_att,
                            lock_rule_out=v3_lock,
                        )
                self.assertEqual(frozen_idx_p.read_bytes(), frozen_idx_bytes)
                self.assertEqual((os.lstat(v3_att).st_dev, os.lstat(v3_att).st_ino), frozen_idx_ino)
                self.assertFalse(v3_lock.exists())
                self.assertEqual([p for p in v3_att.parent.glob(".*.tmp.*")], [])
            finally:
                v3_att.unlink(missing_ok=True)

            # Concurrent interposition at os.link on --lock-rule-out rolls back newly created --attestation-out
            link_calls = {"n": 0}

            def _race_lock_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
                link_calls["n"] += 1
                if link_calls["n"] == 2:
                    v3_lock.parent.mkdir(parents=True, exist_ok=True)
                    real_link(frozen_idx_p, v3_lock)
                return real_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            try:
                with patch("validate_and_sync_ratings.os.link", side_effect=_race_lock_link):
                    with self.assertRaisesRegex(PolicyError, "atomic linkat commit"):
                        validate_and_sync(
                            stage="post-review",
                            release_phase="p0_archive",
                            expected_pubkey_sha256="none",
                            monitoring_git_dir="none",
                            repo_root=repo,
                            interop_root=repo / "interop" / "redcrag",
                            review_receipt=rp,
                            attestation_out=v3_att,
                            lock_rule_out=v3_lock,
                        )
                self.assertEqual(frozen_idx_p.read_bytes(), frozen_idx_bytes)
                self.assertEqual((os.lstat(v3_lock).st_dev, os.lstat(v3_lock).st_ino), frozen_idx_ino)
                self.assertFalse(v3_att.exists())
                self.assertEqual([p for p in v3_att.parent.glob(".*.tmp.*")], [])
                self.assertEqual([p for p in v3_lock.parent.glob(".*.tmp.*")], [])
            finally:
                v3_lock.unlink(missing_ok=True)
                v3_att.unlink(missing_ok=True)

            # Post-linkat fault injections on --lock-rule-out MUST roll back BOTH outputs cleanly
            real_fsync = os.fsync
            fsync_calls = {"n": 0}

            def _fault_lock_dir_fsync(fd):
                fsync_calls["n"] += 1
                if fsync_calls["n"] == 4:
                    raise OSError("simulated parent fsync failure")
                return real_fsync(fd)

            with patch("validate_and_sync_ratings.os.fsync", side_effect=_fault_lock_dir_fsync):
                with self.assertRaisesRegex(OSError, "simulated parent fsync failure"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=v3_att,
                        lock_rule_out=v3_lock,
                    )
            self.assertEqual(frozen_idx_p.read_bytes(), frozen_idx_bytes)
            self.assertFalse(v3_att.exists())
            self.assertFalse(v3_lock.exists())
            self.assertEqual([p for p in v3_att.parent.glob(".*.tmp.*")], [])
            self.assertEqual([p for p in v3_lock.parent.glob(".*.tmp.*")], [])

            real_open = os.open

            def _fault_lock_readback_open(path, flags, mode=0o777, *, dir_fd=None):
                if path == v3_lock.name and dir_fd is not None and not (flags & os.O_CREAT):
                    raise OSError("simulated readback open failure")
                return real_open(path, flags, mode, dir_fd=dir_fd)

            with patch("validate_and_sync_ratings.os.open", side_effect=_fault_lock_readback_open):
                with self.assertRaisesRegex(OSError, "simulated readback open failure"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=v3_att,
                        lock_rule_out=v3_lock,
                    )
            self.assertEqual(frozen_idx_p.read_bytes(), frozen_idx_bytes)
            self.assertFalse(v3_att.exists())
            self.assertFalse(v3_lock.exists())
            self.assertEqual([p for p in v3_att.parent.glob(".*.tmp.*")], [])
            self.assertEqual([p for p in v3_lock.parent.glob(".*.tmp.*")], [])

            real_unlink = os.unlink
            tmp_faulted = {"done": False}

            def _fault_lock_tmp_unlink(path, *, dir_fd=None):
                if not tmp_faulted["done"] and isinstance(path, str) and path.startswith(f".{v3_lock.name}.tmp."):
                    tmp_faulted["done"] = True
                    raise OSError("simulated tmp unlink failure")
                return real_unlink(path, dir_fd=dir_fd)

            with patch("validate_and_sync_ratings.os.unlink", side_effect=_fault_lock_tmp_unlink):
                with self.assertRaisesRegex(PolicyError, "failed to unlink staging temp file"):
                    validate_and_sync(
                        stage="post-review",
                        release_phase="p0_archive",
                        expected_pubkey_sha256="none",
                        monitoring_git_dir="none",
                        repo_root=repo,
                        interop_root=repo / "interop" / "redcrag",
                        review_receipt=rp,
                        attestation_out=v3_att,
                        lock_rule_out=v3_lock,
                    )
            self.assertEqual(frozen_idx_p.read_bytes(), frozen_idx_bytes)
            self.assertFalse(v3_att.exists())
            self.assertFalse(v3_lock.exists())
            self.assertEqual([p for p in v3_att.parent.glob(".*.tmp.*")], [])
            self.assertEqual([p for p in v3_lock.parent.glob(".*.tmp.*")], [])

            out_ok = validate_and_sync(
                stage="post-review",
                release_phase="p0_archive",
                expected_pubkey_sha256="none",
                monitoring_git_dir="none",
                repo_root=repo,
                interop_root=repo / "interop" / "redcrag",
                review_receipt=rp,
                attestation_out=v3_att,
                lock_rule_out=v3_lock,
            )
            self.assertTrue(v3_att.exists() and v3_lock.exists())
            self.assertEqual(len(out_ok["release_attestation_sha256"]), 64)

            # Re-running Stage 2 on existing outputs MUST refuse overwrite (create-only immutability)
            att_saved = v3_att.read_bytes()
            lock_saved = v3_lock.read_bytes()
            att_fresh = repo / "reports" / "redcrag-series" / "batch-03-ratings" / "release-attestation-fresh.json"
            with self.assertRaisesRegex(PolicyError, "immutable create-only"):
                validate_and_sync(
                    stage="post-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    review_receipt=rp,
                    attestation_out=v3_att,
                    lock_rule_out=v3_lock,
                )
            with self.assertRaisesRegex(PolicyError, "immutable create-only"):
                validate_and_sync(
                    stage="post-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    review_receipt=rp,
                    attestation_out=att_fresh,
                    lock_rule_out=v3_lock,
                )
            self.assertEqual(v3_att.read_bytes(), att_saved)
            self.assertEqual(v3_lock.read_bytes(), lock_saved)
            self.assertFalse(att_fresh.exists())

    def test_real_15repo_catalog_lite_meets_calibrated_mean_and_max_budget(self) -> None:
        site_cat = (REPO_ROOT / "design" / "redcrag-brand-and-site" / "ratings" / "catalog-lite.json").read_bytes()
        interop_cat = (INTEROP_ROOT / "ratings" / "catalog-lite.json").read_bytes()
        self.assertEqual(site_cat, interop_cat)
        recs = loads_strict_json(site_cat.decode("utf-8"))["records"]
        self.assertGreaterEqual(len(recs), 15)
        rec_lens = [len(json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) for r in recs]
        mean_b = sum(rec_lens) / len(rec_lens)
        max_b = max(rec_lens)
        self.assertLessEqual(mean_b, 900)
        self.assertLessEqual(max_b, 960)

    def test_derive_signal_flags_preserves_none_on_unknown_coverage_or_explicit_null(self) -> None:
        ev_unknown = {
            "d2_test": {"runner_kind": "none", "skipped": 0},
            "static_observations": {
                "coverage_scope": {"test_skip_coverage": "UNKNOWN"},
                "observed_skip_count": None,
                "static_skip_inventory": ["some_hint_never_counted"],
                "observed_dnt_ref_count": 2,
                "observed_curl_pipe_product_count": 0,
            },
        }
        flags_u = _derive_signal_flags(ev_unknown)
        self.assertIsNone(flags_u["skip_count"])
        self.assertTrue(flags_u["dnt_supported"])
        self.assertFalse(flags_u["has_curl_pipe"])

        ev_explicit_null = {
            "static_observations": {
                "coverage_scope": {"test_skip_coverage": "FULL"},
                "observed_skip_count": None,
                "static_skip_inventory": [],
            }
        }
        self.assertIsNone(_derive_signal_flags(ev_explicit_null)["skip_count"])

        ev_covered_zero = {
            "d2_test": {"runner_kind": "none", "skipped": None},
            "static_observations": {
                "coverage_scope": {"test_skip_coverage": "FULL"},
                "observed_skip_count": 0,
                "observed_dnt_ref_count": 0,
                "observed_curl_pipe_product_count": 1,
            },
        }
        flags_z = _derive_signal_flags(ev_covered_zero)
        self.assertEqual(flags_z["skip_count"], 0)
        self.assertFalse(flags_z["dnt_supported"])
        self.assertTrue(flags_z["has_curl_pipe"])

    def test_unknown_skip_count_projects_null_end_to_end_and_html_has_states(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _setup_sandbox_repo(Path(td))
            ev_path = repo / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence" / "browser-use.json"
            ev_obj = loads_strict_json(ev_path.read_text(encoding="utf-8"))
            ev_obj["static_observations"]["coverage_scope"] = {"test_skip_coverage": "UNKNOWN"}
            ev_obj["static_observations"]["observed_skip_count"] = None
            ev_obj["static_observations"]["static_skip_inventory"] = []
            ev_path.write_bytes(canonical_json_bytes_pretty(ev_obj))

            idx_p = repo / "interop" / "redcrag" / "ratings" / "index.json"
            idx_obj = loads_strict_json(idx_p.read_text(encoding="utf-8"))
            new_ev_sha = sha256_hex(ev_path.read_bytes())
            for r in idx_obj["records"]:
                if r["slug"] == "browser-use":
                    r["evidence_bundle_sha256"] = new_ev_sha
                    r.pop("canonical_record_sha256", None)
                    r.pop("payload_sha256", None)
                    csha, psha = compute_record_canonical_digests(r)
                    r["canonical_record_sha256"] = csha
                    r["payload_sha256"] = psha
            idx_p.write_bytes(canonical_json_bytes_pretty(idx_obj))

            with patch("validate_and_sync_ratings.evaluate_full_repo_evidence", side_effect=_mock_eval_full_repo):
                res = validate_and_sync(
                    stage="pre-review",
                    release_phase="p0_archive",
                    expected_pubkey_sha256="none",
                    monitoring_git_dir="none",
                    repo_root=repo,
                    interop_root=repo / "interop" / "redcrag",
                    do_sync=True,
                )
            self.assertEqual(res["stage"], "pre-review")
            self.assertTrue(res["zero_forbidden_terms"])
            cat = loads_strict_json((repo / "design" / "redcrag-brand-and-site" / "ratings" / "catalog-lite.json").read_text(encoding="utf-8"))
            by_slug = {r["slug"]: r for r in cat["records"]}
            self.assertEqual(by_slug["fzf"]["skip_count"], 0)
            self.assertIn("skip_count", by_slug["browser-use"])
            self.assertIsNone(by_slug["browser-use"]["skip_count"])

            site_gz_bytes = (repo / "design" / "redcrag-brand-and-site" / "ratings" / "all.jsonl.gz").read_bytes()
            interop_gz_bytes = (repo / "interop" / "redcrag" / "ratings" / "all.jsonl.gz").read_bytes()
            self.assertEqual(site_gz_bytes, interop_gz_bytes)
            jsonl_rows = [
                loads_strict_json(ln)
                for ln in gzip.decompress(site_gz_bytes).decode("utf-8").splitlines()
                if ln.strip()
            ]
            jsonl_by_slug = {r["slug"]: r for r in jsonl_rows}
            self.assertEqual(len(jsonl_by_slug), len(cat["records"]))
            for slug_k, cat_r in by_slug.items():
                self.assertIn("skip_count", jsonl_by_slug[slug_k])
                self.assertEqual(jsonl_by_slug[slug_k]["skip_count"], cat_r["skip_count"])
                self.assertEqual(jsonl_by_slug[slug_k]["dnt_supported"], cat_r["dnt_supported"])
                self.assertEqual(jsonl_by_slug[slug_k]["has_curl_pipe"], cat_r["has_curl_pipe"])
            self.assertEqual(jsonl_by_slug["fzf"]["skip_count"], 0)
            self.assertIsNone(jsonl_by_slug["browser-use"]["skip_count"])

        real_html = (REPO_ROOT / "design" / "redcrag-brand-and-site" / "index.html").read_text(encoding="utf-8")
        self.assertIn("function formatSkipSignalInfo", real_html)
        self.assertIn('data-skip-state', real_html)
        self.assertIn("state: 'UNKNOWN'", real_html)
        self.assertIn("state: 'VERIFIED_ZERO'", real_html)

    def test_prework_frozen_archive_manifest_blocks_tamper_and_allows_phase32_reviews(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "reports" / "redcrag-series" / "batch-01-ratings").mkdir(parents=True)
            (repo / "reports" / "redcrag-series" / "batch-02-ratings").mkdir(parents=True)
            (repo / "reports" / "redcrag-series" / "v3-phase31").mkdir(parents=True)
            (repo / "reports" / "redcrag-series" / "batch-03-ratings").mkdir(parents=True)
            (repo / "docs" / "reviews").mkdir(parents=True)
            (repo / "docs" / "plans").mkdir(parents=True)

            f1 = repo / "reports" / "redcrag-series" / "batch-01-ratings" / "sample.md"
            f1.write_text("# frozen\n", encoding="utf-8")
            rev_old = repo / "docs" / "reviews" / "2026-11-29-old.md"
            rev_old.write_text("# old review\n", encoding="utf-8")
            lock_f = repo / "docs" / "plans" / "lock.md"
            lock_f.write_text("# lock\n", encoding="utf-8")

            site_b = b'{"retained":"site"}\n'
            main_b = b'{"retained":"main"}\n'
            att_rel = "reports/redcrag-series/v3-phase31/release-attestation.json"
            att_obj = {
                "targets": {
                    "gh_pages_site": {"files": {"ratings/fzf/record.json": {"sha256": sha256_hex(site_b)}}},
                    "github_main_repo": {"files": {"ratings/fzf/record.json": {"sha256": sha256_hex(main_b)}}},
                }
            }
            att_bytes = canonical_json_bytes_pretty(att_obj)
            (repo / att_rel).write_bytes(att_bytes)

            exact_map = {
                "reports/redcrag-series/batch-01-ratings/sample.md": sha256_hex(f1.read_bytes()),
                att_rel: sha256_hex(att_bytes),
            }
            pre_obj = {
                "phase31_attestation_path": att_rel,
                "phase31_attestation_sha256": sha256_hex(att_bytes),
                "protected_exact_prefixes": [
                    "reports/redcrag-series/batch-01-ratings/",
                    "reports/redcrag-series/batch-02-ratings/",
                    "reports/redcrag-series/v3-phase31/",
                ],
                "protected_exact_files": exact_map,
                "protected_append_only_prefix": "docs/reviews/",
                "protected_append_only_count": 1,
                "protected_append_only_path_sha256_map": {
                    sha256_hex("docs/reviews/2026-11-29-old.md".encode("utf-8")): sha256_hex(rev_old.read_bytes())
                },
                "protected_append_only_allowed_new_regex": r"^docs/reviews/2026-11-30-redcrag-v3-phase32-.*\.md$",
                "protected_lock_and_plan_files": {"docs/plans/lock.md": sha256_hex(lock_f.read_bytes())},
                "retained_15_repos": {
                    "records": [{"slug": "fzf", "id": "fzf-ed173e7", "repo": "junegunn/fzf", "commit_sha": "ed173e7", "canonical_record_sha256": "abc"}],
                    "gh_pages_site_files": {"ratings/fzf/record.json": sha256_hex(site_b)},
                    "github_main_repo_files": {"ratings/fzf/record.json": sha256_hex(main_b)},
                },
            }
            (repo / PREWORK_ARCHIVE_REL).write_bytes(canonical_json_bytes_pretty(pre_obj))
            idx_data = {"records": [{"slug": "fzf", "id": "fzf-ed173e7", "repo": "junegunn/fzf", "commit_sha": "ed173e7", "canonical_record_sha256": "abc"}]}

            # Adding allowed Phase 3.2 review passes
            (repo / "docs" / "reviews" / "2026-11-30-redcrag-v3-phase32-postbuild-r1.md").write_text("# pass\n", encoding="utf-8")
            out = verify_prework_frozen_archive_manifest(
                repo,
                index_data=idx_data,
                expected_site_files={"ratings/fzf/record.json": site_b},
                expected_interop_files={"ratings/fzf/record.json": main_b},
                require_manifest=True,
            )
            self.assertEqual(out["retained_repos"], 1)

            # Tampering retained record fails
            bad_idx = {"records": [{"slug": "fzf", "id": "fzf-ed173e7", "repo": "junegunn/fzf", "commit_sha": "tampered", "canonical_record_sha256": "abc"}]}
            with self.assertRaisesRegex(PolicyError, "drifted"):
                verify_prework_frozen_archive_manifest(repo, index_data=bad_idx, require_manifest=True)

            # Adding unexpected file under docs/reviews/ fails
            unauth_rev = repo / "docs" / "reviews" / "random.md"
            unauth_rev.write_text("# bad\n", encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "Unexpected non-phase32"):
                verify_prework_frozen_archive_manifest(repo, index_data=idx_data, require_manifest=True)
            unauth_rev.unlink()

            # Adding unexpected dotfile under docs/reviews/ or batch-01-ratings/ fails
            dot_rev = repo / "docs" / "reviews" / ".hidden.md"
            dot_rev.write_text("# dot\n", encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "Unexpected non-phase32"):
                verify_prework_frozen_archive_manifest(repo, index_data=idx_data, require_manifest=True)
            dot_rev.unlink()

            # Adding file symlink under docs/reviews/ fails
            sym_rev = repo / "docs" / "reviews" / "sym.md"
            sym_rev.symlink_to(rev_old)
            with self.assertRaisesRegex(PolicyError, "Forbidden symlink"):
                verify_prework_frozen_archive_manifest(repo, index_data=idx_data, require_manifest=True)
            sym_rev.unlink()

            # Adding directory symlink under protected exact prefix fails
            ext_dir = Path(td) / "ext_dir"
            ext_dir.mkdir()
            sym_dir = repo / "reports" / "redcrag-series" / "batch-02-ratings" / "symdir"
            sym_dir.symlink_to(ext_dir)
            with self.assertRaisesRegex(PolicyError, "Forbidden symlink"):
                verify_prework_frozen_archive_manifest(repo, index_data=idx_data, require_manifest=True)
            sym_dir.unlink()

            # Modifying protected historical file fails
            f1.write_text("# modified\n", encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "Protected exact archive modified"):
                verify_prework_frozen_archive_manifest(repo, index_data=idx_data, require_manifest=True)

    def test_batch03_candidate_reconciliation_catches_id_or_missing_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "reports" / "redcrag-series" / "batch-03-ratings").mkdir(parents=True)
            cands = [
                {
                    "id": f"repo{i}-1111111",
                    "slug": f"repo{i}",
                    "repo": f"org/repo{i}",
                    "commit_sha": f"{i:040x}",
                    "evidence_relpath": f"reports/redcrag-series/batch-03-ratings/container-evidence/repo{i}.json",
                }
                for i in range(85)
            ]
            (repo / BATCH03_CANDIDATES_REL).write_bytes(canonical_json_bytes_pretty({"candidates": cands}))
            records = [
                {
                    **c,
                    "assessment_track": "static_source_only",
                    "rating_mode": "scoped_unrated",
                    "official_stars": None,
                    "initial_monitoring_policy": "p0_archive",
                }
                for c in cands
            ]
            idx_base = {"release_phase": "p0_archive", "historical_records": [], "records": records}
            res = verify_batch03_candidate_reconciliation(repo, idx_base, require_candidates=True)
            self.assertEqual(res["candidates_matched"], 85)

            bad_id_records = copy.deepcopy(records)
            bad_id_records[0]["id"] = "wrong-id"
            with self.assertRaisesRegex(PolicyError, "missing from active index"):
                verify_batch03_candidate_reconciliation(repo, {"release_phase": "p0_archive", "historical_records": [], "records": bad_id_records}, require_candidates=True)

            missing_records = copy.deepcopy(records[:-1])
            with self.assertRaisesRegex(PolicyError, "missing from active index"):
                verify_batch03_candidate_reconciliation(repo, {"release_phase": "p0_archive", "historical_records": [], "records": missing_records}, require_candidates=True)


if __name__ == "__main__":
    unittest.main()
