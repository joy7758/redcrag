#!/usr/bin/env python3
"""Unit tests for RedCrag Protocol v1.2 badge rendering and zero-star policy gates."""
from __future__ import annotations

import copy
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
import xml.etree.ElementTree as ET

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rating_policy_v12 import PolicyError, compute_record_canonical_digests, notary_pubkey_spki_sha256
from render_badge import render_badge_svg


def _make_record(*, mode: str = "pending_notary_signature", op_state: str = "archive_snapshot") -> dict:
    dims = {
        "ship_truth": {"state": "GOOD"},
        "claim_vs_code": {"state": "GOOD"},
        "outbound_default": {"state": "GOOD"},
        "secrets_and_install": {"state": "GOOD"},
    }
    rec = {
        "id": "fzf-ed173e7",
        "slug": "fzf",
        "repo": "junegunn/fzf",
        "tested_commit_sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0",
        "short_sha": "ed173e7",
        "tested_month": "2026-11",
        "profile": "Profile A · Go CLI",
        "profile_short": "Profile A",
        "protocol_version": "redcrag-protocol/1.3",
        "dimensions": dims,
        "computed_candidate_stars": 5 if mode != "scoped_unrated" else None,
        "official_stars": 5 if mode == "rated" else None,
        "rating_mode": mode,
        "signing_payload_version": "redcrag-rating-notary/1.1" if mode == "rated" else None,
        "notary_attestation": {
            "status": (
                "verified_official_ed25519"
                if mode == "rated"
                else ("pending_notary_signoff" if mode == "pending_notary_signature" else "scoped_unrated")
            )
        },
        "evidence_bundle_sha256": "a" * 64,
        "initial_monitoring_policy": "p1_live_monitored" if mode == "rated" else "p0_archive",
        "freshness_state": op_state,
        "lifecycle_overlay": {
            "operational_state": op_state,
            "updated_at_utc": "2026-11-29T12:00:00Z",
            "drift_detected_at_utc": None,
            "drift_evidence_snapshot_path": None,
            "drift_evidence_snapshot_sha256": None,
            "reason": None,
            "pinned_archive_preserved": True,
            "revocation_notice_ref": None,
            "public_site_badge_url": "https://redcrag.cn/ratings/badges/fzf.svg" if mode == "rated" else None,
            "public_site_page_url": "https://redcrag.cn/projects/fzf/" if mode == "rated" else None,
            "camo_purge_urls": ["https://camo.githubusercontent.com/abc/123"] if mode == "rated" else [],
        },
    }
    canon_sha, pending_sha = compute_record_canonical_digests(rec)
    rec["canonical_record_sha256"] = canon_sha
    rec["pending_signing_payload_sha256"] = pending_sha
    return rec


class TestRenderBadgeV12(unittest.TestCase):
    def test_p0_archive_pending_notary_renders_zero_stars(self) -> None:
        rec = _make_record(mode="pending_notary_signature")
        svg = render_badge_svg(
            rec,
            release_phase="p0_archive",
            expected_pubkey_sha256="none",
            monitoring_git_dir="none",
        )
        self.assertIn("PENDING NOTARY SIGN-OFF", svg)
        self.assertNotIn("★", svg)
        self.assertNotIn("☆", svg)
        self.assertNotIn("/5", svg)
        self.assertIn("@ ed173e7 · 2026-11", svg)
        self.assertIn('href="https://joy7758.github.io/redcrag/projects/fzf/"', svg)
        ET.fromstring(svg)

    def test_p0_archive_scoped_unrated_renders_zero_stars_no_ref(self) -> None:
        rec = _make_record(mode="scoped_unrated")
        rec["dimensions"]["ship_truth"]["state"] = "NOT_TESTED"
        svg = render_badge_svg(
            rec,
            release_phase="p0_archive",
            expected_pubkey_sha256="none",
            monitoring_git_dir="none",
        )
        self.assertIn("SCOPED · UNRATED", svg)
        self.assertNotIn("★", svg)
        self.assertNotIn("REF", svg)
        self.assertNotIn("/5", svg)

        rec_hybrid = _make_record(mode="scoped_unrated")
        rec_hybrid["assessment_track"] = "hybrid_dynamic_static"
        rec_hybrid["preview_stars"] = 2
        svg_hy = render_badge_svg(
            rec_hybrid,
            release_phase="p0_archive",
            expected_pubkey_sha256="none",
            monitoring_git_dir="none",
        )
        self.assertIn("SCOPED · UNRATED", svg_hy)
        self.assertNotIn("REF", svg_hy)
        self.assertNotIn("/5", svg_hy)
        self.assertNotIn("★", svg_hy)

        rec_static = _make_record(mode="scoped_unrated")
        rec_static["assessment_track"] = "static_source_only"
        rec_static["preview_stars"] = 1
        svg_st = render_badge_svg(
            rec_static,
            release_phase="p0_archive",
            expected_pubkey_sha256="none",
            monitoring_git_dir="none",
        )
        self.assertIn("SCOPED · UNRATED", svg_st)
        self.assertNotIn("REF", svg_st)
        self.assertNotIn("/5", svg_st)
        self.assertNotIn("★", svg_st)

    def test_p0_archive_rejects_rated_or_live_or_nonzero_pubkey(self) -> None:
        rec = _make_record(mode="pending_notary_signature")
        bad_rated = copy.deepcopy(rec)
        bad_rated["rating_mode"] = "rated"
        bad_rated["official_stars"] = 5
        with self.assertRaises(PolicyError):
            render_badge_svg(bad_rated, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")

        bad_live = copy.deepcopy(rec)
        bad_live["freshness_state"] = "live_monitored"
        bad_live["lifecycle_overlay"]["operational_state"] = "live_monitored"
        with self.assertRaises(PolicyError):
            render_badge_svg(bad_live, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")

        with self.assertRaises(PolicyError):
            render_badge_svg(rec, release_phase="p0_archive", expected_pubkey_sha256="b" * 64, monitoring_git_dir="none")

    def test_clean_room_and_attribute_escaping_and_validation(self) -> None:
        rec = _make_record(mode="scoped_unrated")
        rec["repo"] = 'org/repo" onclick="alert(1)'
        svg = render_badge_svg(rec, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")
        ET.fromstring(svg)
        self.assertNotIn('" onclick="', svg)
        self.assertIn("&quot; onclick=&quot;", svg)

        bad_short = _make_record(mode="scoped_unrated")
        bad_short["short_sha"] = "wrong00"
        with self.assertRaises(PolicyError):
            render_badge_svg(bad_short, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")

        bad_month = _make_record(mode="scoped_unrated")
        bad_month["tested_month"] = "2026-13"
        with self.assertRaises(PolicyError):
            render_badge_svg(bad_month, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")

        for bad_slug in ("-leading-dash", "a" * 65):
            bad_rec = _make_record(mode="scoped_unrated")
            bad_rec["slug"] = bad_slug
            with self.assertRaises(PolicyError):
                render_badge_svg(bad_rec, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")

        dirty = _make_record(mode="scoped_unrated")
        dirty["repo"] = "bad/automotive-crash-test"
        with self.assertRaises(PolicyError):
            render_badge_svg(dirty, release_phase="p0_archive", expected_pubkey_sha256="none", monitoring_git_dir="none")

    def test_offline_p1_three_states_and_history_depth_zero_stars(self) -> None:
        fake_pub = b"mock-spki-der-zero-keygen-test"
        pub_sha = notary_pubkey_spki_sha256(fake_pub)
        inv = {
            "schema_version": "redcrag-camo-inventory/2.0",
            "site_origin": "https://redcrag.cn",
            "entries": {
                "fzf": {
                    "id": "fzf-ed173e7",
                    "badge_dest_rel_path": "ratings/badges/fzf.svg",
                    "page_dest_rel_path": "projects/fzf/index.html",
                    "active_camo_urls": ["https://camo.githubusercontent.com/abc/123"],
                }
            },
            "historical_entries": {},
        }

        rec_live = _make_record(mode="rated", op_state="live_monitored")
        rec_rev = _make_record(mode="rated", op_state="revoked")
        rec_rev["lifecycle_overlay"]["reason"] = "cve-leak"
        rec_rev["lifecycle_overlay"]["revocation_notice_ref"] = "notices/2026-12.md"

        with (
            patch("render_badge.validate_monitoring_git_dir", return_value=SCRIPT_DIR),
            patch("render_badge.validate_live_monitoring_attestation", return_value=None),
            patch("rating_policy_v12.validate_monitoring_git_dir", return_value=SCRIPT_DIR),
            patch("rating_policy_v12.verify_openssl_ed25519", return_value=True),
        ):
            svg_live = render_badge_svg(
                rec_live,
                release_phase="p1_live_monitored",
                expected_pubkey_sha256=pub_sha,
                monitoring_git_dir="mock-git",
                pub_der=fake_pub,
                live_attestation={"mock": True},
                inventory=inv,
            )
            self.assertIn("★★★★★ 5/5 @ ed173e7 · 2026-11", svg_live)
            self.assertIn('href="https://redcrag.cn/projects/fzf/"', svg_live)

            # Legacy redcrag-rating-notary/1.0 rejected on current P1, accepted on history depth
            rec_v10 = copy.deepcopy(rec_live)
            rec_v10["signing_payload_version"] = "redcrag-rating-notary/1.0"
            with self.assertRaises(PolicyError):
                render_badge_svg(
                    rec_v10,
                    release_phase="p1_live_monitored",
                    expected_pubkey_sha256=pub_sha,
                    monitoring_git_dir="mock-git",
                    pub_der=fake_pub,
                    live_attestation={"mock": True},
                    inventory=inv,
                )
            svg_hist_v10 = render_badge_svg(
                rec_v10,
                release_phase="p1_live_monitored",
                expected_pubkey_sha256=pub_sha,
                monitoring_git_dir="mock-git",
                pub_der=fake_pub,
                live_attestation={"mock": True},
                inventory=inv,
                output_depth="history",
                archive_meta={"archive_status": "superseded_archive"},
                allow_legacy_notary_v10=True,
            )
            self.assertNotIn("★", svg_hist_v10)

            # History depth on an immutable live_monitored record MUST force zero stars and link history URL
            svg_hist = render_badge_svg(
                rec_live,
                release_phase="p1_live_monitored",
                expected_pubkey_sha256=pub_sha,
                monitoring_git_dir="mock-git",
                pub_der=fake_pub,
                live_attestation={"mock": True},
                inventory=inv,
                output_depth="history",
                archive_meta={"archive_status": "superseded_archive"},
            )
            self.assertIn("SUPERSEDED · ARCHIVE @ ed173e7 · 2026-11", svg_hist)
            self.assertNotIn("★", svg_hist)
            self.assertIn('href="https://redcrag.cn/projects/fzf/history/fzf-ed173e7/"', svg_hist)

            with (
                patch("rating_policy_v12.read_bytes_dirfd_from_root", return_value=b'{"repo":"junegunn/fzf","pinned_commit_sha":"ed173e71e44b2a5fa6264ecf232a153dee6994d0","detected_event":"revoked","detected_at_utc":"2026-11-29T11:00:00Z","earliest_known_detected_at_utc":"2026-11-29T11:00:00Z","raw_source_payload":{"trigger_detected_at_utc":"2026-11-29T11:00:00Z","advisory_or_event_published_at_utc":"2026-11-29T10:00:00Z"}}'),
                patch("rating_policy_v12.compute_min_earliest_drift_utc", return_value=None),
            ):
                rec_rev["sla_clock_start_utc"] = "2026-11-29T11:00:00Z"
                rec_rev["lifecycle_overlay"]["drift_detected_at_utc"] = "2026-11-29T11:00:00Z"
                rec_rev["lifecycle_overlay"]["drift_evidence_snapshot_path"] = "mock.json"
                import hashlib
                snap_bytes = b'{"repo":"junegunn/fzf","pinned_commit_sha":"ed173e71e44b2a5fa6264ecf232a153dee6994d0","detected_event":"revoked","detected_at_utc":"2026-11-29T11:00:00Z","earliest_known_detected_at_utc":"2026-11-29T11:00:00Z","raw_source_payload":{"trigger_detected_at_utc":"2026-11-29T11:00:00Z","advisory_or_event_published_at_utc":"2026-11-29T10:00:00Z"}}'
                rec_rev["lifecycle_overlay"]["drift_evidence_snapshot_sha256"] = hashlib.sha256(snap_bytes).hexdigest()
                svg_rev = render_badge_svg(
                    rec_rev,
                    release_phase="p1_live_monitored",
                    expected_pubkey_sha256=pub_sha,
                    monitoring_git_dir="mock-git",
                    pub_der=fake_pub,
                    live_attestation={"mock": True},
                    inventory=inv,
                )
                self.assertIn("REVOKED @ ed173e7 · 2026-11 · cve-leak", svg_rev)
                self.assertNotIn("★", svg_rev)

                # Same test on stale branch (Branch B probe_drift_report + Branch C missing_or_corrupt_probe_fallback)
                rec_stale = copy.deepcopy(rec_rev)
                rec_stale["freshness_state"] = "stale"
                rec_stale["sla_clock_start_utc"] = "2026-11-29T10:00:00Z"
                rec_stale["lifecycle_overlay"]["operational_state"] = "stale"
                rec_stale["lifecycle_overlay"]["drift_detected_at_utc"] = "2026-11-29T10:00:00Z"
                stale_bytes = b'{"repo":"junegunn/fzf","pinned_commit_sha":"ed173e71e44b2a5fa6264ecf232a153dee6994d0","detected_event":"stale","snapshot_source_kind":"probe_drift_report","detected_at_utc":"2026-11-29T11:00:00Z","earliest_known_detected_at_utc":"2026-11-29T10:00:00Z","raw_source_payload":{"monitor_run":{"id":101,"run_attempt":1,"path":".github/workflows/freshness-monitor.yml","status":"completed","created_at":"2026-11-29T10:55:00Z","updated_at":"2026-11-29T11:01:00Z"},"probe_completed_at_utc":"2026-11-29T11:00:00Z","probe_artifact_name":"drift-report-run-101-attempt-1","upstream_event_at_utc":"2026-11-29T10:00:00Z"}}'
                rec_stale["lifecycle_overlay"]["drift_evidence_snapshot_sha256"] = hashlib.sha256(stale_bytes).hexdigest()
                with patch("rating_policy_v12.read_bytes_dirfd_from_root", return_value=stale_bytes):
                    svg_stale = render_badge_svg(
                        rec_stale,
                        release_phase="p1_live_monitored",
                        expected_pubkey_sha256=pub_sha,
                        monitoring_git_dir="mock-git",
                        pub_der=fake_pub,
                        live_attestation={"mock": True},
                        inventory=inv,
                    )
                self.assertIn("STALE @ ed173e7 · 2026-11 · 6h Monitor", svg_stale)
                self.assertNotIn("★", svg_stale)
                self.assertIn("6h Monitor", svg_live)
                self.assertIn("6h Monitor", svg_rev)

                # Negative P0-2: Branch B earliest_known_detected_at_utc > upstream_event_at_utc (SLA under-count) MUST fail closed!
                bad_undercount_bytes = b'{"repo":"junegunn/fzf","pinned_commit_sha":"ed173e71e44b2a5fa6264ecf232a153dee6994d0","detected_event":"stale","snapshot_source_kind":"probe_drift_report","detected_at_utc":"2026-11-29T11:00:00Z","earliest_known_detected_at_utc":"2026-11-29T11:00:00Z","raw_source_payload":{"monitor_run":{"id":101,"run_attempt":1,"path":".github/workflows/freshness-monitor.yml","status":"completed","created_at":"2026-11-29T10:55:00Z","updated_at":"2026-11-29T11:01:00Z"},"probe_completed_at_utc":"2026-11-29T11:00:00Z","probe_artifact_name":"drift-report-run-101-attempt-1","upstream_event_at_utc":"2026-11-29T10:00:00Z"}}'
                rec_bad_uc = copy.deepcopy(rec_rev)
                rec_bad_uc["freshness_state"] = "stale"
                rec_bad_uc["lifecycle_overlay"]["operational_state"] = "stale"
                rec_bad_uc["lifecycle_overlay"]["drift_evidence_snapshot_sha256"] = hashlib.sha256(bad_undercount_bytes).hexdigest()
                with (
                    patch("rating_policy_v12.read_bytes_dirfd_from_root", return_value=bad_undercount_bytes),
                    self.assertRaises(PolicyError),
                ):
                    render_badge_svg(
                        rec_bad_uc,
                        release_phase="p1_live_monitored",
                        expected_pubkey_sha256=pub_sha,
                        monitoring_git_dir="mock-git",
                        pub_der=fake_pub,
                        live_attestation={"mock": True},
                        inventory=inv,
                    )

                # Branch C missing_or_corrupt_probe_fallback with missing_or_unreadable null heartbeat
                stale_c_bytes = b'{"repo":"junegunn/fzf","pinned_commit_sha":"ed173e71e44b2a5fa6264ecf232a153dee6994d0","detected_event":"stale","snapshot_source_kind":"missing_or_corrupt_probe_fallback","detected_at_utc":"2026-11-29T11:00:00Z","earliest_known_detected_at_utc":"2026-11-29T11:00:00Z","raw_source_payload":{"monitor_run":{"id":102,"run_attempt":2,"path":".github/workflows/freshness-monitor.yml","status":"completed","created_at":"2026-11-29T10:55:00Z","updated_at":"2026-11-29T11:00:00Z"},"fallback_reason":"missing_or_corrupt_probe_report","last_known_heartbeat_status":"missing_or_unreadable","last_known_heartbeat_utc":null}}'
                rec_stale_c = copy.deepcopy(rec_rev)
                rec_stale_c["freshness_state"] = "stale"
                rec_stale_c["lifecycle_overlay"]["operational_state"] = "stale"
                rec_stale_c["lifecycle_overlay"]["drift_evidence_snapshot_sha256"] = hashlib.sha256(stale_c_bytes).hexdigest()
                with patch("rating_policy_v12.read_bytes_dirfd_from_root", return_value=stale_c_bytes):
                    svg_stale_c = render_badge_svg(
                        rec_stale_c,
                        release_phase="p1_live_monitored",
                        expected_pubkey_sha256=pub_sha,
                        monitoring_git_dir="mock-git",
                        pub_der=fake_pub,
                        live_attestation={"mock": True},
                        inventory=inv,
                    )
                self.assertIn("STALE @ ed173e7 · 2026-11 · 6h Monitor", svg_stale_c)
                self.assertNotIn("★", svg_stale_c)


if __name__ == "__main__":
    unittest.main()
