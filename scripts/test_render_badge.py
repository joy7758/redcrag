import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render_badge import render_badge_svg

ALL_GOOD = {
    "ship_truth": "GOOD",
    "claim_vs_code": "GOOD",
    "outbound_default": "GOOD",
    "secrets_and_install": "GOOD",
}


class RenderBadgeTests(unittest.TestCase):
    def test_rated_badge_binds_sha_month_dims_and_archive(self) -> None:
        svg = render_badge_svg(
            status="rated",
            short_sha="a1b2c3d4e5",
            tested_month="2026-11",
            stars=5,
            dims=ALL_GOOD,
            archive_url="https://redcrag.cn/ratings/demo-a1b2c3d",
        )
        self.assertIn("RedCrag Rated", svg)
        self.assertIn("★★★★★ @ a1b2c3d · 2026-11", svg)
        self.assertIn('<a href="https://redcrag.cn/ratings/demo-a1b2c3d"', svg)
        self.assertIn('xlink:href="https://redcrag.cn/ratings/demo-a1b2c3d"', svg)
        self.assertIn("#16B364", svg)
        self.assertIn("#15151B", svg)

    def test_rated_badge_rejects_incomplete_or_mismatched_dims(self) -> None:
        # Reject missing dims
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated",
                short_sha="a1b2c3d",
                tested_month="2026-11",
                stars=5,
                archive_url="https://redcrag.cn/ratings/demo",
            )
        # Reject NOT_TESTED under Option A
        partial = dict(ALL_GOOD, ship_truth="NOT_TESTED")
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated",
                short_sha="a1b2c3d",
                tested_month="2026-11",
                stars=4,
                dims=partial,
                archive_url="https://redcrag.cn/ratings/demo",
            )
        # Reject star inflation when one pillar is POOR
        one_poor = dict(ALL_GOOD, outbound_default="POOR")
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated",
                short_sha="a1b2c3d",
                tested_month="2026-11",
                stars=4,
                dims=one_poor,
                archive_url="https://redcrag.cn/ratings/demo",
            )
        # Reject missing / bare / host-only / non-HTTPS archive URLs
        for bad_url in ("", "https://", "https://redcrag.cn", "https://redcrag.cn/", "http://redcrag.cn/ratings/demo"):
            with self.assertRaises(ValueError):
                render_badge_svg(
                    status="rated",
                    short_sha="a1b2c3d",
                    tested_month="2026-11",
                    stars=5,
                    dims=ALL_GOOD,
                    archive_url=bad_url,
                )

    def test_scoped_badge_forbids_stars(self) -> None:
        svg = render_badge_svg(
            status="scoped",
            short_sha="456ff150afb8",
            tested_month="2026-11",
            archive_url="https://redcrag.cn/#rating-browser-use-456ff15&tab=evidence",
        )
        self.assertIn("RedCrag Checked", svg)
        self.assertIn("Scoped (Unrated) @ 456ff15 · 2026-11", svg)
        self.assertIn('<a href="https://redcrag.cn/#rating-browser-use-456ff15&amp;tab=evidence"', svg)
        with self.assertRaises(ValueError):
            render_badge_svg(status="scoped", short_sha="456ff15", tested_month="2026-11", stars=2)

    def test_stale_and_revoked_badges_and_xml_escaping(self) -> None:
        stale = render_badge_svg(
            status="stale",
            short_sha="456ff15",
            tested_month="2026-11",
            stale_reason="HEAD moved & <tag>",
        )
        self.assertIn("Stale (HEAD moved &amp; &lt;tag&gt;) @ 456ff15 · 2026-11", stale)
        revoked = render_badge_svg(
            status="revoked",
            short_sha="456ff15",
            tested_month="2026-11",
        )
        self.assertIn("REVOKED @ 456ff15 · 2026-11", revoked)
        self.assertIn("#B50600", revoked)

    def test_rejects_bare_stars_or_invalid_sha(self) -> None:
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated", short_sha="", tested_month="2026-11", stars=5, dims=ALL_GOOD,
                archive_url="https://redcrag.cn/r/1",
            )
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated", short_sha="not-hex!", tested_month="2026-11", stars=5, dims=ALL_GOOD,
                archive_url="https://redcrag.cn/r/1",
            )
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated", short_sha="456ff15", tested_month="2026-11", stars=0, dims=ALL_GOOD,
                archive_url="https://redcrag.cn/r/1",
            )
        with self.assertRaises(ValueError):
            render_badge_svg(
                status="rated", short_sha="456ff15", tested_month="2026-11", stars=6, dims=ALL_GOOD,
                archive_url="https://redcrag.cn/r/1",
            )


if __name__ == "__main__":
    unittest.main()
