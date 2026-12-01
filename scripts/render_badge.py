#!/usr/bin/env python3
"""
RedCrag Protocol v1.2 Badge Renderer.

Strictly enforces release-phase invariants, zero-star pre-L3 & stale/revoked guards,
Ed25519 notary verification, live_monitoring_attestation, and clean-room scanning.
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rating_policy_v12 import (
    INTEROP_ROOT,
    PolicyError,
    REPO_ROOT,
    _validate_url,
    compute_public_display_state,
    find_forbidden_terms,
    read_bytes_nofollow,
    validate_live_monitoring_attestation,
    validate_monitoring_git_dir,
    validate_public_link_url,
    validate_record_policy_and_lifecycle,
)


def render_badge_svg(
    record: dict[str, Any],
    *,
    release_phase: str,
    expected_pubkey_sha256: str,
    monitoring_git_dir: str,
    pub_der: bytes | None = None,
    live_attestation: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    repo_root: Path = REPO_ROOT,
    interop_root: Path = INTEROP_ROOT,
    drill: bool = False,
    execute_publish: bool = False,
    output_depth: str = "current",
    archive_meta: dict[str, Any] | None = None,
    allow_legacy_homepage_route: bool = False,
    allow_legacy_notary_v10: bool = False,
    target_page_url: str | None = None,
) -> str:
    """Validate record against Protocol v1.2/v2.1 policy and render deterministic clean-room SVG."""
    if output_depth not in {"current", "history"}:
        raise PolicyError(f"Invalid output_depth: {output_depth!r}")
    if release_phase == "p1_live_monitored":
        if pub_der is None:
            raise PolicyError("--notary-pubkey-der is required in p1_live_monitored")
        gdir = validate_monitoring_git_dir(monitoring_git_dir)
        if live_attestation is None:
            raise PolicyError("--live-monitoring-attestation is required in p1_live_monitored")
        validate_live_monitoring_attestation(
            live_attestation,
            repo_root=repo_root,
            interop_root=interop_root,
            monitoring_git_dir=gdir,
            pub_der=pub_der,
            expected_pubkey_sha256=expected_pubkey_sha256,
        )

    validate_record_policy_and_lifecycle(
        record,
        release_phase=release_phase,
        expected_pubkey_sha256=expected_pubkey_sha256,
        monitoring_git_dir=monitoring_git_dir,
        repo_root=repo_root,
        interop_root=interop_root,
        pub_der=pub_der,
        inventory=inventory,
        drill=drill,
        execute_publish=execute_publish,
        allow_legacy_homepage_route=allow_legacy_homepage_route,
        allow_legacy_notary_v10=allow_legacy_notary_v10,
    )

    disp = compute_public_display_state(
        record,
        output_depth=output_depth,
        archive_meta=archive_meta,
        release_phase=release_phase,
    )
    slug = str(record["slug"])
    rid = str(record["id"])
    short_sha_raw = str(record["short_sha"])
    month_raw = str(record["tested_month"])
    repo_raw = str(record.get("repo") or "")

    short_sha = html.escape(short_sha_raw, quote=True)
    month = html.escape(month_raw, quote=True)
    repo_disp = html.escape(repo_raw, quote=True)

    if disp["is_history"] and disp["is_revoked"]:
        reason_raw = str(disp["revocation_reason"] or "revoked")[:36]
        right_bg = "#7f1d1d"
        right_fg = "#fef2f2"
        right_txt_raw = f"REVOKED · ARCHIVE @ {short_sha_raw} · {month_raw} · {reason_raw}"
        accent = "#ef4444"
    elif disp["is_history"]:
        right_bg = "#374151"
        right_fg = "#e5e7eb"
        right_txt_raw = f"{disp['badge_status_text']} @ {short_sha_raw} · {month_raw}"
        accent = "#9ca3af"
    elif disp["is_revoked"]:
        reason_raw = str(disp["revocation_reason"] or "revoked")[:42]
        right_bg = "#7f1d1d"
        right_fg = "#fef2f2"
        right_txt_raw = f"REVOKED @ {short_sha_raw} · {month_raw} · {reason_raw} · 6h Monitor"
        accent = "#ef4444"
    elif disp["is_stale"]:
        right_bg = "#4b5563"
        right_fg = "#f9fafb"
        right_txt_raw = f"STALE @ {short_sha_raw} · {month_raw} · 6h Monitor"
        accent = "#9ca3af"
    elif disp["show_stars"]:
        stars = int(disp["display_stars"])
        star_glyphs = ("★" * stars) + ("☆" * (5 - stars))
        right_bg = "#15151b"
        right_fg = "#ffdc00"
        right_txt_raw = f"{star_glyphs} {stars}/5 @ {short_sha_raw} · {month_raw} · 6h Monitor"
        accent = "#ffdc00"
    elif record.get("rating_mode") == "pending_notary_signature":
        right_bg = "#232233"
        right_fg = "#ffdc00"
        right_txt_raw = f"4/4 DYNAMIC · PENDING NOTARY SIGN-OFF @ {short_sha_raw} · {month_raw}"
        accent = "#ffdc00"
    else:
        right_bg = "#374151"
        right_fg = "#e5e7eb"
        right_txt_raw = f"SCOPED · UNRATED @ {short_sha_raw} · {month_raw}"
        accent = "#9ca3af"

    left_txt_raw = f"REDCRAG LAB · {repo_raw}"
    left_txt = f"REDCRAG LAB · {repo_disp}"
    right_txt = html.escape(right_txt_raw, quote=True)

    if target_page_url is not None:
        href_url = _validate_url(target_page_url, drill=drill, execute_publish=execute_publish, label="badge target_page_url")
    elif inventory and inventory.get("site_origin"):
        site_origin = _validate_url(str(inventory["site_origin"]).rstrip("/"), drill=drill, execute_publish=execute_publish, label="site_origin")
        if output_depth == "history":
            href_url = f"{site_origin}/projects/{slug}/history/{rid}/"
        else:
            href_url = f"{site_origin}/projects/{slug}/"
    else:
        base_origin = "https://joy7758.github.io/redcrag"
        if output_depth == "history":
            href_url = validate_public_link_url(f"{base_origin}/projects/{slug}/history/{rid}/", label="badge href")
        else:
            href_url = validate_public_link_url(f"{base_origin}/projects/{slug}/", label="badge href")

    left_w = max(170, 20 + len(left_txt_raw) * 7)
    right_w = max(250, 24 + len(right_txt_raw) * 7)
    total_w = left_w + right_w

    aria_esc = html.escape(f"{left_txt_raw}: {right_txt_raw}", quote=True)
    href_esc = html.escape(href_url, quote=True)
    title_txt = html.escape(f"{left_txt_raw}: {right_txt_raw} ({href_url})", quote=True)

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="28" viewBox="0 0 {total_w} 28" '
        f'role="img" aria-label="{aria_esc}">\n'
        f'  <title>{title_txt}</title>\n'
        f'  <a href="{href_esc}" target="_blank" rel="noopener noreferrer">\n'
        f'    <rect width="{left_w}" height="28" rx="4" fill="#15151b"/>\n'
        f'    <rect x="{left_w}" width="{right_w}" height="28" rx="4" fill="{right_bg}"/>\n'
        f'    <rect x="{left_w}" width="4" height="28" fill="{accent}"/>\n'
        f'    <text x="12" y="18" fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">{left_txt}</text>\n'
        f'    <text x="{left_w + 12}" y="18" fill="{right_fg}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">{right_txt}</text>\n'
        f'  </a>\n'
        f'</svg>\n'
    )
    hits = find_forbidden_terms(svg, is_svg=True)
    if hits:
        raise PolicyError(f"Clean-room forbidden terms detected in rendered SVG: {hits}")
    return svg


def render_stale_badge_svg(
    record: dict[str, Any],
    *,
    inventory: dict[str, Any] | None = None,
    target_page_url: str | None = None,
    drill: bool = False,
) -> str:
    """
    Deterministic zero-star STALE badge renderer byte-identical to render_badge_svg() for stale records.
    Enforces operational_state == 'stale' & freshness_state == 'stale' and NEVER emits stars.
    """
    ov = record.get("lifecycle_overlay") or {}
    if ov.get("operational_state") != "stale" or record.get("freshness_state") != "stale":
        raise PolicyError(f"[{record.get('id')}] render_stale_badge_svg strictly requires stale state")
    slug = str(record["slug"])
    short_sha_raw = str(record["short_sha"])
    month_raw = str(record["tested_month"])
    repo_raw = str(record.get("repo") or "")
    left_txt_raw = f"REDCRAG LAB · {repo_raw}"
    right_txt_raw = f"STALE @ {short_sha_raw} · {month_raw} · 6h Monitor"
    left_txt = html.escape(left_txt_raw, quote=True)
    right_txt = html.escape(right_txt_raw, quote=True)
    if target_page_url is not None:
        href_url = _validate_url(target_page_url, drill=drill, execute_publish=False, label="badge target_page_url")
    elif inventory and inventory.get("site_origin"):
        site_origin = _validate_url(str(inventory["site_origin"]).rstrip("/"), drill=drill, execute_publish=False, label="site_origin")
        href_url = f"{site_origin}/projects/{slug}/"
    else:
        href_url = validate_public_link_url(f"https://joy7758.github.io/redcrag/projects/{slug}/", label="badge href")

    left_w = max(170, 20 + len(left_txt_raw) * 7)
    right_w = max(250, 24 + len(right_txt_raw) * 7)
    total_w = left_w + right_w
    aria_esc = html.escape(f"{left_txt_raw}: {right_txt_raw}", quote=True)
    href_esc = html.escape(href_url, quote=True)
    title_txt = html.escape(f"{left_txt_raw}: {right_txt_raw} ({href_url})", quote=True)

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="28" viewBox="0 0 {total_w} 28" '
        f'role="img" aria-label="{aria_esc}">\n'
        f'  <title>{title_txt}</title>\n'
        f'  <a href="{href_esc}" target="_blank" rel="noopener noreferrer">\n'
        f'    <rect width="{left_w}" height="28" rx="4" fill="#15151b"/>\n'
        f'    <rect x="{left_w}" width="{right_w}" height="28" rx="4" fill="#4b5563"/>\n'
        f'    <rect x="{left_w}" width="4" height="28" fill="#9ca3af"/>\n'
        f'    <text x="12" y="18" fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">{left_txt}</text>\n'
        f'    <text x="{left_w + 12}" y="18" fill="#f9fafb" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">{right_txt}</text>\n'
        f'  </a>\n'
        f'</svg>\n'
    )
    if "★" in svg or "☆" in svg or find_forbidden_terms(svg, is_svg=True):
        raise PolicyError("render_stale_badge_svg failed zero-star or clean-room invariant")
    return svg


def _load_optional_json(path_str: str | None) -> dict[str, Any] | None:
    if not path_str:
        return None
    p = Path(path_str)
    if p.is_symlink():
        raise PolicyError(f"Symlink forbidden: {p}")
    return json.loads(read_bytes_nofollow(p).decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render & verify RedCrag Protocol v1.2 badge SVG")
    parser.add_argument("--index", type=Path, default=INTEROP_ROOT / "ratings" / "index.json")
    parser.add_argument("--record-id", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--release-phase", required=True, choices=["p0_archive", "p1_live_monitored"])
    parser.add_argument("--expected-notary-pubkey-sha256", required=True)
    parser.add_argument("--monitoring-git-dir", required=True)
    parser.add_argument("--notary-pubkey-der", type=Path, default=None)
    parser.add_argument("--live-monitoring-attestation", type=str, default=None)
    parser.add_argument("--inventory", type=Path, default=INTEROP_ROOT / "ratings" / "published-camo-inventory.json")
    parser.add_argument("--drill", action="store_true")
    args = parser.parse_args(argv)

    idx = json.loads(read_bytes_nofollow(args.index).decode("utf-8"))
    rec = next((r for r in idx.get("records", []) if r.get("id") == args.record_id), None)
    if rec is None:
        raise SystemExit(f"Record id not found: {args.record_id}")

    pub_der = read_bytes_nofollow(args.notary_pubkey_der) if args.notary_pubkey_der else None
    live_att = _load_optional_json(args.live_monitoring_attestation)
    inv = json.loads(read_bytes_nofollow(args.inventory).decode("utf-8")) if args.inventory.exists() else None

    svg = render_badge_svg(
        rec,
        release_phase=args.release_phase,
        expected_pubkey_sha256=args.expected_notary_pubkey_sha256,
        monitoring_git_dir=args.monitoring_git_dir,
        pub_der=pub_der,
        live_attestation=live_att,
        inventory=inv,
        drill=args.drill,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(svg, encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PolicyError as exc:
        print(f"POLICY_ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
