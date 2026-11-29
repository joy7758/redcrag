#!/usr/bin/env python3
"""Deterministic SVG badge generator for RedCrag Rated (Protocol v1.1).

Strictly enforces Option A rules:
  - Never prints bare stars: every badge binds a 7-40 hex SHA and YYYY-MM.
  - `rated` badges REQUIRE all 4 dimensions with zero NOT_TESTED/N/A states,
    strictly matching the Option A worst-link star calculation, plus a concrete
    HTTPS archive URL binding.
  - `scoped` forbids stars completely.
  - `stale` and `revoked` bind SHA + YYYY-MM for honest invalidation/recall.
"""

from __future__ import annotations

import argparse
from html import escape
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlparse

SHORT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
YYYY_MM_RE = re.compile(r"^\d{4}-\d{2}$")
REQUIRED_DIMS = ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install")
VALID_RATED_DIM_STATES = {"GOOD", "ADEQUATE", "MARGINAL", "POOR"}


def _validate_archive_url(url: str) -> str:
    clean = (url or "").strip()
    if not clean or any(ch.isspace() for ch in clean):
        raise ValueError("archive_url must be a non-empty HTTPS URL without whitespace")
    parsed = urlparse(clean)
    if parsed.scheme.lower() != "https":
        raise ValueError("archive_url must use https:// scheme")
    if not parsed.netloc or "." not in parsed.netloc or parsed.netloc.startswith(".") or parsed.netloc.endswith("."):
        raise ValueError("archive_url must include a valid domain host")
    has_target = (parsed.path not in {"", "/"}) or bool(parsed.fragment)
    if not has_target:
        raise ValueError("archive_url must point to a concrete archive record path or fragment")
    return clean


def compute_option_a_stars(dims: dict[str, str], critical_redline: bool = False) -> int:
    if set(dims.keys()) != set(REQUIRED_DIMS):
        missing = [k for k in REQUIRED_DIMS if k not in dims]
        raise ValueError(f"rated badge requires all 4 dimensions; missing={missing}")
    states = [str(dims[k]).strip().upper() for k in REQUIRED_DIMS]
    if any(s not in VALID_RATED_DIM_STATES for s in states):
        raise ValueError(
            "Option A gate: NOT_TESTED / N/A dimensions forbid rated star issuance; use status='scoped'"
        )
    poor_count = sum(1 for s in states if s == "POOR")
    if poor_count >= 2 or (poor_count >= 1 and critical_redline):
        return 1
    if critical_redline:
        raise ValueError("critical_redline=True requires at least one POOR dimension")
    if poor_count == 1:
        return 2
    if "MARGINAL" in states:
        return 3
    if "ADEQUATE" in states:
        return 4
    return 5


def render_badge_svg(
    *,
    status: str,
    short_sha: str,
    tested_month: str,
    stars: int | None = None,
    dims: dict[str, str] | None = None,
    archive_url: str | None = None,
    critical_redline: bool = False,
    stale_reason: str = "HEAD moved",
) -> str:
    st = status.strip().lower()
    if st not in {"rated", "scoped", "stale", "revoked"}:
        raise ValueError(f"Unsupported badge status: {status}")

    sha = short_sha.strip().lower()
    if not SHORT_SHA_RE.match(sha):
        raise ValueError("Commit SHA is mandatory (7-40 hex chars); bare stars without SHA are forbidden")
    sha = sha[:7]

    month = tested_month.strip()
    if not YYYY_MM_RE.match(month):
        raise ValueError("tested_month must follow YYYY-MM format")

    left_label = "RedCrag Rated"
    clean_archive_url = ""
    if archive_url is not None and archive_url.strip():
        clean_archive_url = _validate_archive_url(archive_url)

    if st == "rated":
        if stars is None or stars < 1 or stars > 5:
            raise ValueError("rated badge requires integer stars in 1..5")
        if dims is None:
            raise ValueError("rated badge requires 4-dimension verification dictionary (`dims`)")
        expected_stars = compute_option_a_stars(dims, critical_redline=critical_redline)
        if stars != expected_stars:
            raise ValueError(
                f"stars={stars} contradicts Option A rubric result={expected_stars} for dims={dims}"
            )
        if not clean_archive_url:
            raise ValueError("rated badge requires exact HTTPS archive_url binding")
        star_glyphs = ("\u2605" * stars) + ("\u2606" * (5 - stars))
        right_label = f"{star_glyphs} @ {sha} · {month}"
        if stars >= 4:
            right_bg = "#16B364"
        elif stars == 3:
            right_bg = "#FF7B00"
        else:
            right_bg = "#B50600"
    elif st == "scoped":
        if stars is not None:
            raise ValueError("scoped badge must NOT display star ratings")
        left_label = "RedCrag Checked"
        right_label = f"Scoped (Unrated) @ {sha} · {month}"
        right_bg = "#232233"
    elif st == "stale":
        reason_clean = stale_reason.strip() or "HEAD moved"
        right_label = f"Stale ({reason_clean}) @ {sha} · {month}"
        right_bg = "#585A69"
    else:
        right_label = f"REVOKED @ {sha} · {month}"
        right_bg = "#B50600"

    left_width = max(110, 20 + len(left_label) * 7)
    right_width = max(168, 22 + len(right_label) * 7)
    total_width = left_width + right_width
    left_x = left_width / 2
    right_x = left_width + right_width / 2

    safe_left = escape(left_label, quote=True)
    safe_right = escape(right_label, quote=True)
    aria = escape(f"{left_label}: {right_label}", quote=True)
    safe_archive = escape(clean_archive_url, quote=True)
    archive_line = f'  <desc>Archive: {safe_archive}</desc>\n' if safe_archive else ""
    xlink_ns = ' xmlns:xlink="http://www.w3.org/1999/xlink"' if safe_archive else ""

    inner_body = (
        f'    <rect width="{left_width}" height="24" rx="4" fill="#15151B"/>\n'
        f'    <rect x="{left_width}" width="{right_width}" height="24" rx="4" fill="{right_bg}"/>\n'
        f'    <rect x="{left_width}" width="6" height="24" fill="{right_bg}"/>\n'
        f'    <g fill="#FFFFFF" text-anchor="middle" font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="11" font-weight="600">\n'
        f'      <text x="{left_x:.1f}" y="16">{safe_left}</text>\n'
        f'      <text x="{right_x:.1f}" y="16">{safe_right}</text>\n'
        f'    </g>\n'
    )
    if safe_archive:
        wrapped_body = (
            f'  <a href="{safe_archive}" xlink:href="{safe_archive}" target="_blank" rel="noopener noreferrer">\n'
            f'{inner_body}'
            f'  </a>\n'
        )
    else:
        wrapped_body = inner_body

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg"{xlink_ns} width="{total_width}" height="24" role="img" aria-label="{aria}">\n'
        f'  <title>{aria}</title>\n'
        f"{archive_line}"
        f"{wrapped_body}"
        f'</svg>\n'
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render deterministic RedCrag badge SVG")
    parser.add_argument("--status", required=True, choices=["rated", "scoped", "stale", "revoked"])
    parser.add_argument("--sha", required=True, help="7-40 hex commit SHA bound to this rating")
    parser.add_argument("--month", required=True, help="Evaluation month YYYY-MM")
    parser.add_argument("--stars", type=int, default=None, help="Integer 1..5 (for rated only)")
    parser.add_argument("--dims-json", default=None, help="JSON object of the 4 dimension states (required for rated)")
    parser.add_argument("--archive-url", default=None, help="Exact HTTPS archive record URL (required for rated)")
    parser.add_argument("--critical-redline", action="store_true", help="Single POOR is a critical 1-star redline")
    parser.add_argument("--stale-reason", default="HEAD moved", help="Short reason for stale badge")
    parser.add_argument("--out", type=Path, default=None, help="Optional output SVG file path")
    args = parser.parse_args(argv)

    dims = json.loads(args.dims_json) if args.dims_json else None
    svg = render_badge_svg(
        status=args.status,
        short_sha=args.sha,
        tested_month=args.month,
        stars=args.stars,
        dims=dims,
        archive_url=args.archive_url,
        critical_redline=args.critical_redline,
        stale_reason=args.stale_reason,
    )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(svg, encoding="utf-8")
    else:
        sys.stdout.write(svg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
