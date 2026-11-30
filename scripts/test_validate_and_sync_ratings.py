#!/usr/bin/env python3
"""Unit tests for Stage 1 & Stage 2 validation, FDO modules, XSS-safe HTML injection, and clean-room scan."""
from __future__ import annotations

import base64
import copy
import hashlib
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
    PolicyError,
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
    DATA_END_MARKER,
    DATA_START_MARKER,
    LOCKED_HISTORICAL_BADGE_NAMES,
    P0_VISIBLE_FORBIDDEN_RE,
    REQUIRED_FROZEN_BASELINE_PATHS,
    build_fdo_header_dict,
    build_site_payload,
    escape_json_for_html_script,
    inject_html_data,
    parse_and_verify_three_party_receipt,
    required_review_artifact_paths,
    validate_and_sync,
    validate_public_link_url,
    verify_frozen_baseline_snapshot,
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
            self.assertIn("reports/redcrag-series/batch-01-ratings/container-evidence/history/browser-use/browser-use-456ff15.json", req)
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
        ok = build_site_payload({"historical_records": [], "records": []}, {})
        self.assertEqual(ok["historical_records"], [])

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


if __name__ == "__main__":
    unittest.main()
