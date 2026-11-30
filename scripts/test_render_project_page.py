#!/usr/bin/env python3
"""Unit tests for RedCrag Protocol v2.1 FDO standalone 8-zone detail page renderer."""
from __future__ import annotations

import ast
import copy
import sys
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rating_policy_v12 import PolicyError
from render_project_page import MAX_PEER_CARDS, render_project_detail_html


def _sample_records() -> list[dict]:
    return [
        {
            "id": "fzf-ed173e7",
            "slug": "fzf",
            "repo": "junegunn/fzf",
            "repo_url": "https://github.com/junegunn/fzf",
            "commit_sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0",
            "tested_commit_sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0",
            "short_sha": "ed173e7",
            "tested_month": "2026-11",
            "category": "C2 Terminal CLIs",
            "profile": "Profile A",
            "stars_snapshot": 84639,
            "relationship_disclosed": False,
            "protocol_version": "redcrag-protocol/1.3",
            "assessment_track": "dynamic_full",
            "rating_mode": "pending_notary_signature",
            "official_stars": None,
            "computed_candidate_stars": 3,
            "freshness_state": "archive_snapshot",
            "notary_attestation": {"status": "pending_notary_signoff"},
            "canonical_record_sha256": "a" * 64,
            "evidence_bundle_sha256": "b" * 64,
            "headline_zh": "命令行标杆工具，参考星级 3 星（待公证）。",
            "fair_note": "正式公证签章将与第 2 批一起上线，当前参考星级 3 星。",
            "mitigation_cmds": "./fzf --version",
            "evidence_links": [
                {"label": "源码位置", "url": "https://github.com/junegunn/fzf/blob/main/src/terminal_test.go"}
            ],
            "dimensions": {
                "ship_truth": {"state": "MARGINAL", "short": "1 项老测试跳过"},
                "claim_vs_code": {"state": "GOOD", "short": "文档源码一致"},
                "outbound_default": {"state": "GOOD", "short": "无外传"},
                "secrets_and_install": {"state": "GOOD", "short": "无越界读取"},
            },
            "lifecycle_overlay": {"operational_state": "archive_snapshot"},
        },
        {
            "id": "oil-ui-82464b1",
            "slug": "oil-ui",
            "repo": "oil-oil/oil-ui",
            "repo_url": "https://github.com/oil-oil/oil-ui",
            "commit_sha": "82464b1ef8ff41808497642dba5342852ced70ae",
            "short_sha": "82464b1",
            "tested_month": "2026-11",
            "category": "C1 AI Coding Agents",
            "profile": "Profile A",
            "stars_snapshot": 100,
            "relationship_disclosed": False,
            "protocol_version": "redcrag-protocol/1.3",
            "assessment_track": "hybrid_dynamic_static",
            "rating_mode": "scoped_unrated",
            "official_stars": None,
            "computed_candidate_stars": None,
            "freshness_state": "archive_snapshot",
            "notary_attestation": {"status": "scoped_unrated"},
            "canonical_record_sha256": "c" * 64,
            "evidence_bundle_sha256": "d" * 64,
            "headline_zh": "混合实测与静态线索",
            "fair_note": "混合部分测，未定星。",
            "mitigation_cmds": "export OIL_NO_UPDATE_CHECK=1",
            "evidence_links": [],
            "dimensions": {
                "ship_truth": {"state": "POOR", "short": "部分跳过"},
                "claim_vs_code": {"state": "MARGINAL", "short": "首页未写收费端点"},
                "outbound_default": {"state": "GOOD", "short": "默认不偷传"},
                "secrets_and_install": {"state": "NOT_TESTED", "short": "静态线索待沙箱确认"},
            },
            "effective_dimensions": {
                "secrets_and_install": {"state": "ADEQUATE", "source": "static_source"},
            },
            "lifecycle_overlay": {"operational_state": "archive_snapshot"},
        },
    ]


_LEDGER = {
    "batch_id": "batch-drop-01",
    "audited_repos_total": 7,
    "complete_4_of_4_pending_notary": 2,
    "scoped_unrated_count": 5,
    "official_rated_count": 0,
}


class TestRenderProjectPage(unittest.TestCase):
    def test_leaf_module_does_not_import_validate_and_sync(self) -> None:
        src_path = SCRIPT_DIR / "render_project_page.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("validate_and_sync_ratings", imported)
        self.assertEqual(imported, {"__future__", "html", "pathlib", "rating_policy_v12", "sys", "typing"})

    def test_current_depth_8_zones_and_zero_stars_p0(self) -> None:
        recs = _sample_records()
        hist = [
            {
                "record": {
                    "id": "fzf-0000001",
                    "slug": "fzf",
                    "short_sha": "0000001",
                    "tested_month": "2026-10",
                    "rating_mode": "rated",
                    "official_stars": 5,
                    "lifecycle_overlay": {"operational_state": "live_monitored"},
                },
                "archive_meta": {
                    "original_release_phase": "p1_live_monitored",
                    "archived_at": "2026-11-30T00:00:00Z",
                    "archive_status": "superseded_archive",
                    "superseded_by_id": "fzf-ed173e7",
                },
            }
        ]
        page = render_project_detail_html(
            recs[0],
            all_records=recs,
            transparency_ledger=_LEDGER,
            release_phase="p0_archive",
            output_depth="current",
            same_slug_history=hist,
            runtime_summary={"suite_id": "s1", "passed": 143, "failed": 0, "skipped": 2},
        )
        for anchor in (
            "../../index.html#ratings-showcase",
            "../../PROTOCOL.md",
            "../../ratings/badges/fzf.svg",
            "../oil-ui/index.html",
            "./history/fzf-0000001/index.html",
            "./fdo-header.json",
            "./record.json",
            "https://github.com/joy7758/redcrag/issues/new?template=rating-request.yml",
            "../../index.html#private-demo",
            "redcrag:fdo:fzf-ed173e7",
            "UNKNOWN",
        ):
            self.assertIn(anchor, page)
        self.assertNotIn("★", page)
        self.assertNotIn("☆", page)
        self.assertNotIn("参考星级", page)
        self.assertNotIn("正式公证签章将与第 2 批", page)
        for bad_meta in ("大白话", "Zone 3", "Zone 4", "Zone 5", "Zone 6", "Zone 7", "Zone 8", "透明分母账本", "机读护照"):
            self.assertNotIn(bad_meta, page)
        self.assertNotIn("onclick=", page.lower())

    def test_formal_dimensions_keep_not_tested_and_segregate_static_source(self) -> None:
        recs = _sample_records()
        page = render_project_detail_html(
            recs[1],
            all_records=recs,
            transparency_ledger=_LEDGER,
            release_phase="p0_archive",
            output_depth="current",
        )
        self.assertIn("未在沙箱实测 · NOT_TESTED", page)
        self.assertIn("源码排查补充发现（不替代真机沙箱）", page)
        self.assertIn("源码已查 · 暂未挂星", page)

    def test_history_depth_p1_immutable_shows_zero_stars_and_revoked_banner(self) -> None:
        recs = _sample_records()
        p1_live = copy.deepcopy(recs[0])
        p1_live["rating_mode"] = "rated"
        p1_live["official_stars"] = 5
        p1_live["lifecycle_overlay"] = {"operational_state": "live_monitored"}

        sup_page = render_project_detail_html(
            p1_live,
            all_records=recs,
            transparency_ledger=_LEDGER,
            release_phase="p1_live_monitored",
            output_depth="history",
            archive_meta={
                "original_release_phase": "p1_live_monitored",
                "archived_at": "2026-11-30T00:00:00Z",
                "archive_status": "superseded_archive",
                "superseded_by_id": "fzf-9999999",
            },
        )
        for anchor in (
            "../../../../index.html#ratings-showcase",
            "../../../../PROTOCOL.md",
            "./badge.svg",
            "../../../oil-ui/index.html",
            "../../index.html",
            "../../../../index.html#private-demo",
        ):
            self.assertIn(anchor, sup_page)
        self.assertNotIn("★", sup_page)
        self.assertNotIn("☆", sup_page)

        rev_page = render_project_detail_html(
            p1_live,
            all_records=recs,
            transparency_ledger=_LEDGER,
            release_phase="p1_live_monitored",
            output_depth="history",
            archive_meta={
                "original_release_phase": "p1_live_monitored",
                "archived_at": "2026-11-30T00:00:00Z",
                "archive_status": "revoked_archive",
                "superseded_by_id": "fzf-9999999",
                "reason": "upstream-secret-leak",
                "revocation_notice_ref": "notices/rev-2026-12.md",
            },
        )
        self.assertIn("REVOKED", rev_page)
        self.assertIn("upstream-secret-leak", rev_page)
        self.assertIn("notices/rev-2026-12.md", rev_page)
        self.assertNotIn("★", rev_page)

    def test_security_rejects_xss_bad_links_bad_ids_and_cleanroom(self) -> None:
        recs = _sample_records()
        xss = copy.deepcopy(recs[0])
        xss["headline_zh"] = '<script>alert(1)</script><img onerror="x">'
        page = render_project_detail_html(
            xss,
            all_records=recs,
            transparency_ledger=_LEDGER,
            release_phase="p0_archive",
        )
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

        bad_url = copy.deepcopy(recs[0])
        bad_url["evidence_links"] = [{"label": "bad", "url": "javascript:alert(1)"}]
        with self.assertRaises(PolicyError):
            render_project_detail_html(bad_url, all_records=recs, transparency_ledger=_LEDGER, release_phase="p0_archive")

        bad_slug = copy.deepcopy(recs[0])
        bad_slug["slug"] = "-bad-slug"
        with self.assertRaises(PolicyError):
            render_project_detail_html(bad_slug, all_records=recs, transparency_ledger=_LEDGER, release_phase="p0_archive")

        dirty = copy.deepcopy(recs[0])
        dirty["headline_zh"] = "Compared with snyk report"
        with self.assertRaises(PolicyError):
            render_project_detail_html(dirty, all_records=recs, transparency_ledger=_LEDGER, release_phase="p0_archive")

    def test_peer_cards_capped_and_prefer_same_category(self) -> None:
        base_recs = _sample_records()
        target = copy.deepcopy(base_recs[0])  # C2 Terminal CLIs
        many: list[dict] = [target]
        for idx in range(1, 30):
            r = copy.deepcopy(base_recs[1] if idx % 2 else base_recs[0])
            r["slug"] = f"tool-{idx:02d}"
            r["id"] = f"tool-{idx:02d}-aaaaaaa"
            r["repo"] = f"org/tool-{idx:02d}"
            r["category"] = "C2 Terminal CLIs" if idx in (25, 27, 29) else "C4 Agent Frameworks"
            many.append(r)

        page = render_project_detail_html(
            target,
            all_records=many,
            transparency_ledger=_LEDGER,
            release_phase="p0_archive",
            output_depth="current",
        )
        self.assertEqual(page.count('class="peer-card"'), MAX_PEER_CARDS)
        # Same-category peers at tail indices (25, 27, 29) MUST beat earlier other-category peers
        for same_slug in ("tool-25", "tool-27", "tool-29"):
            self.assertIn(f"../{same_slug}/index.html", page)
        self.assertIn("查看全部分类实测目录", page)


if __name__ == "__main__":
    unittest.main()
