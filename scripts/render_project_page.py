#!/usr/bin/env python3
"""
RedCrag Protocol v2.1 FDO Standalone Project Detail Page Renderer (pure leaf module).

Imports ONLY stdlib and rating_policy_v12 (zero dependency on validate_and_sync_ratings.py).
Renders fixed 8-zone industrial laboratory detail pages for both:
  - output_depth="current"  -> projects/<slug>/index.html
  - output_depth="history"  -> projects/<slug>/history/<id>/index.html
"""
from __future__ import annotations

import html
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rating_policy_v12 import (
    PolicyError,
    SAFE_FDO_COMPONENT_RE,
    compute_public_display_state,
    find_forbidden_terms,
    project_p0_public_text,
    validate_public_link_url,
)

MAX_PEER_CARDS = 12

DIM_META: tuple[tuple[str, str], ...] = (
    ("ship_truth", "测真伪（仓库测试与构建真实度）"),
    ("claim_vs_code", "言行一致（文档承诺 vs 源码行为）"),
    ("outbound_default", "默认外传（安装运行静默外连与关闭开关）"),
    ("secrets_and_install", "守边界（敏感路径读取与安装脚本合规）"),
)

STATE_META: dict[str, tuple[str, str, int]] = {
    "POOR": ("高风险 · POOR", "#B50600", 0),
    "MARGINAL": ("要注意 · MARGINAL", "#FF7B00", 1),
    "ADEQUATE": ("基本达标 · ADEQUATE", "#FFC629", 2),
    "GOOD": ("通过 · GOOD", "#16B364", 3),
    "NOT_TESTED": ("未在沙箱实测 · NOT_TESTED", "#585A69", 4),
}

TRACK_LABELS: dict[str, str] = {
    "dynamic_full": "4 项真机沙箱全测",
    "hybrid_dynamic_static": "部分真机实测 + 源码排查",
    "static_source_only": "源码排查（未跑真机）",
    "incomplete": "未完成全部实测",
}


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def render_project_detail_html(
    record: dict[str, Any],
    *,
    all_records: list[dict[str, Any]],
    transparency_ledger: dict[str, Any],
    release_phase: str,
    output_depth: str = "current",
    archive_meta: dict[str, Any] | None = None,
    same_slug_history: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    runtime_summary: dict[str, Any] | None = None,
    site_origin: str = "https://joy7758.github.io/redcrag",
) -> str:
    """Render an 8-zone standalone FDO project HTML page and clean-room scan it."""
    if release_phase not in {"p0_archive", "p1_live_monitored"}:
        raise PolicyError(f"Invalid release_phase for detail page: {release_phase!r}")
    if output_depth not in {"current", "history"}:
        raise PolicyError(f"Invalid output_depth for detail page: {output_depth!r}")

    slug = str(record.get("slug") or "")
    rid = str(record.get("id") or "")
    if not SAFE_FDO_COMPONENT_RE.fullmatch(slug) or not SAFE_FDO_COMPONENT_RE.fullmatch(rid):
        raise PolicyError(f"Unsafe FDO slug/id for detail page: slug={slug!r}, id={rid!r}")

    origin_clean = validate_public_link_url(site_origin, label="detail page site_origin").rstrip("/")
    repo_url = validate_public_link_url(record.get("repo_url"), label=f"[{rid}] repo_url")
    retest_url = validate_public_link_url(
        "https://github.com/joy7758/redcrag/issues/new?template=rating-request.yml",
        label="retest issue template URL",
    )

    if output_depth == "current":
        site_root_rel = "../../"
        peer_prefix = "../"
        badge_src = f"../../ratings/badges/{slug}.svg"
        badge_abs_url = validate_public_link_url(f"{origin_clean}/ratings/badges/{slug}.svg", label="badge abs URL")
        page_abs_url = validate_public_link_url(f"{origin_clean}/projects/{slug}/", label="page abs URL")
    else:
        site_root_rel = "../../../../"
        peer_prefix = "../../../"
        badge_src = "./badge.svg"
        badge_abs_url = validate_public_link_url(f"{origin_clean}/projects/{slug}/history/{rid}/badge.svg", label="history badge abs URL")
        page_abs_url = validate_public_link_url(f"{origin_clean}/projects/{slug}/history/{rid}/", label="history page abs URL")

    disp = compute_public_display_state(
        record,
        output_depth=output_depth,
        archive_meta=archive_meta,
        release_phase=release_phase,
    )
    hide_unnotarized_text = release_phase == "p0_archive" or disp["is_history"] or disp["is_revoked"] or disp["is_stale"]

    repo_name = str(record.get("repo") or slug)
    category = str(record.get("category") or "开源仓库")
    commit_sha = str(record.get("commit_sha") or record.get("tested_commit_sha") or "")
    short_sha = str(record.get("short_sha") or commit_sha[:7])
    tested_month = str(record.get("tested_month") or "")
    license_name = str(record.get("license") or "UNKNOWN")
    stars_snap = record.get("stars_snapshot")
    stars_snap_str = f"{stars_snap:,}" if isinstance(stars_snap, int) else "UNKNOWN"
    atrack = str(record.get("assessment_track") or "incomplete")
    atrack_label = TRACK_LABELS.get(atrack, atrack)
    profile = str(record.get("profile") or "Profile A")
    rel_disclosed = "已披露关联关系" if record.get("relationship_disclosed") else "无商业关联（独立抽测）"
    readme_md = f"[![RedCrag Status]({badge_abs_url})]({page_abs_url})"

    # Zone 2 banner / star block
    banner_html = ""
    if disp["is_revoked"]:
        banner_html = (
            f'<div class="alert-banner alert-revoked" role="alert">'
            f'<strong>状态已撤销（REVOKED · 公开零星）</strong>：{_esc(disp["revocation_reason"] or "发现合规与安全撤章触发条件")} '
            f'<span>｜ 撤章公告参照：<code>{_esc(disp["revocation_notice_ref"] or "UNKNOWN")}</code></span>'
            f"</div>"
        )
    elif disp["is_history"]:
        ameta = archive_meta or {}
        sup_by = str(ameta.get("superseded_by_id") or "")
        arch_at = str(ameta.get("archived_at") or "")
        sup_note = f"（已由 <code>{_esc(sup_by)}</code> 接续）" if sup_by else ""
        banner_html = (
            f'<div class="alert-banner alert-history" role="note">'
            f'<strong>历史档案快照（零正式亮星）</strong>：{_esc(disp["status_label_zh"])} {sup_note}'
            f'<span>｜ 归档时间：<code>{_esc(arch_at or "UNKNOWN")}</code> ｜ '
            f'<a href="../../index.html">查看当前最新状态页 →</a></span>'
            f"</div>"
        )
    elif disp["is_stale"]:
        ov_stale = record.get("lifecycle_overlay") or {}
        sla_start = str(record.get("sla_clock_start_utc") or ov_stale.get("drift_detected_at_utc") or "UNKNOWN")
        snap_sha = str(ov_stale.get("drift_evidence_snapshot_sha256") or "UNKNOWN")
        snap_path = str(ov_stale.get("drift_evidence_snapshot_path") or "UNKNOWN")
        banner_html = (
            '<div class="alert-banner alert-stale" role="note">'
            "<strong>待复测（STALE · 原星暂停）</strong>：上游仓库或巡检状态发生漂移，当前公开零星等待独立复测。"
            f'<span> ｜ SLA 计时起点：<code>{_esc(sla_start)}</code>'
            f' ｜ 漂移证据快照：<code>{_esc(snap_path)}</code>'
            f' ｜ 快照摘要：<code>{_esc(snap_sha)}</code></span>'
            "</div>"
        )

    if disp["show_stars"]:
        st_n = int(disp["display_stars"])
        status_pill = (
            f'<span class="status-pill status-live">'
            f'<span aria-hidden="true">{"★" * st_n}{"☆" * (5 - st_n)}</span> {st_n}/5 · {_esc(disp["status_label_zh"])}'
            f"</span>"
        )
    else:
        pill_cls = "status-revoked" if disp["is_revoked"] else ("status-pending" if record.get("rating_mode") == "pending_notary_signature" and not disp["is_history"] else "status-scoped")
        status_pill = f'<span class="status-pill {pill_cls}">{_esc(disp["status_label_zh"])}</span>'

    # Zone 3 & Zone 5 formal dimensions (strictly record["dimensions"], NEVER overridden by effective_dimensions)
    dims = record.get("dimensions") or {}
    dim_cards_html: list[str] = []
    severity_rows: list[tuple[int, str, str, str, str, str]] = []
    for dim_key, dim_title in DIM_META:
        d_obj = dims.get(dim_key) or {}
        st = str(d_obj.get("state") or d_obj.get("status") or "NOT_TESTED")
        st_label, st_color, sev_rank = STATE_META.get(st, STATE_META["NOT_TESTED"])
        short_raw = str(d_obj.get("short") or "暂无记录")
        short_clean = project_p0_public_text(short_raw) if hide_unnotarized_text else short_raw
        dim_cards_html.append(
            f'<article class="dim-card" style="--dim-color:{st_color}">'
            f'  <div class="dim-head"><span class="dim-dot" style="background:{st_color}"></span>'
            f'  <span class="dim-state">{_esc(st_label)}</span></div>'
            f'  <h3>{_esc(dim_title)}</h3>'
            f'  <p>{_esc(short_clean)}</p>'
            f"</article>"
        )
        severity_rows.append((sev_rank, dim_key, dim_title, st_label, st_color, short_clean))

    severity_rows.sort(key=lambda item: item[0])
    evidence_links_html: list[str] = []
    for ev_item in record.get("evidence_links") or []:
        if not isinstance(ev_item, dict):
            continue
        ev_label = project_p0_public_text(str(ev_item.get("label") or "源码证据")) if hide_unnotarized_text else str(ev_item.get("label") or "源码证据")
        ev_url = validate_public_link_url(ev_item.get("url"), label=f"[{rid}] evidence_link")
        evidence_links_html.append(
            f'<li><a href="{_esc(ev_url)}" target="_blank" rel="noopener noreferrer">{_esc(ev_label)}</a></li>'
        )
    if not evidence_links_html:
        evidence_links_html.append("<li>暂无外部源码直链（以隔离证据包摘要为准）</li>")

    sev_rows_html = "\n".join(
        f'<div class="ev-row">'
        f'  <span class="ev-badge" style="background:{st_color}">{_esc(st_label)}</span>'
        f'  <div class="ev-body"><strong>{_esc(dim_title)}</strong><p>{_esc(short_clean)}</p></div>'
        f"</div>"
        for _, _, dim_title, st_label, st_color, short_clean in severity_rows
    )

    # Optional separate static source supplement section (explicitly segregated from formal 4 dimensions)
    eff_dims = record.get("effective_dimensions") or {}
    static_rows: list[str] = []
    for dim_key, dim_title in DIM_META:
        e_obj = eff_dims.get(dim_key)
        if isinstance(e_obj, dict) and e_obj.get("source") == "static_source":
            est = str(e_obj.get("state") or "NOT_TESTED")
            elabel, ecolor, _ = STATE_META.get(est, STATE_META["NOT_TESTED"])
            raw_short = str((dims.get(dim_key) or {}).get("short") or "")
            clean_short = project_p0_public_text(raw_short) if hide_unnotarized_text else raw_short
            static_rows.append(
                f'<li><span class="ev-badge" style="background:{ecolor}">{_esc(elabel)}</span> '
                f'<strong>{_esc(dim_title)}</strong>（来源：源码排查补充）· {_esc(clean_short)}</li>'
            )
    static_section_html = ""
    if static_rows:
        static_section_html = (
            '<div class="static-supplement">'
            "<h3>源码排查补充发现（不替代真机沙箱）</h3>"
            '<p class="muted-note">以下线索仅来自对应代码版本的源码排查，不替代隔离沙箱真机实测，也不会覆盖上方未跑真机的灰色项。</p>'
            f'<ul>{"".join(static_rows)}</ul>'
            "</div>"
        )

    runtime_html = ""
    if isinstance(runtime_summary, dict) and runtime_summary:
        passed = runtime_summary.get("passed", "UNKNOWN")
        failed = runtime_summary.get("failed", "UNKNOWN")
        skipped = runtime_summary.get("skipped", "UNKNOWN")
        suite_id = str(runtime_summary.get("suite_id") or "UNKNOWN")
        runtime_html = (
            f'<div class="runtime-strip">'
            f'<span>隔离证据套件：<code>{_esc(suite_id)}</code></span>'
            f'<span>通过：<strong>{_esc(passed)}</strong></span>'
            f'<span>失败：<strong>{_esc(failed)}</strong></span>'
            f'<span>跳过：<strong>{_esc(skipped)}</strong></span>'
            f"</div>"
        )

    # Zone 3 & Zone 6 prose
    headline_raw = str(record.get("headline_zh") or "")
    headline_clean = project_p0_public_text(headline_raw) if hide_unnotarized_text else headline_raw
    fair_raw = str(record.get("fair_note") or "")
    fair_clean = project_p0_public_text(fair_raw) if hide_unnotarized_text else fair_raw
    mitigation_raw = str(record.get("mitigation_cmds") or "# 暂无额外加固命令")

    # Zone 7 peer comparison band (capped at MAX_PEER_CARDS to prevent O(N^2) HTML bloat) + current page history links
    cur_category = str(record.get("category") or "")
    same_cat_peers: list[dict[str, Any]] = []
    other_cat_peers: list[dict[str, Any]] = []
    for peer in all_records:
        pslug = str(peer.get("slug") or "")
        if not SAFE_FDO_COMPONENT_RE.fullmatch(pslug) or pslug == slug:
            continue
        if str(peer.get("category") or "") == cur_category:
            same_cat_peers.append(peer)
        else:
            other_cat_peers.append(peer)
    eligible_peers = same_cat_peers + other_cat_peers
    selected_peers = eligible_peers[:MAX_PEER_CARDS]
    peer_cards: list[str] = []
    for peer in selected_peers:
        pslug = str(peer.get("slug") or "")
        pdisp = compute_public_display_state(peer, output_depth="current", release_phase=release_phase)
        pstatus = f"{pdisp['display_stars']}/5 · {pdisp['status_label_zh']}" if pdisp["show_stars"] else pdisp["status_label_zh"]
        peer_cards.append(
            f'<a class="peer-card" href="{_esc(peer_prefix + pslug + "/index.html")}">'
            f'  <span class="peer-repo">{_esc(peer.get("repo") or pslug)}</span>'
            f'  <span class="peer-cat">{_esc(peer.get("category") or "")}</span>'
            f'  <span class="peer-status">{_esc(pstatus)}</span>'
            f"</a>"
        )
    peer_more_html = ""
    if len(eligible_peers) > MAX_PEER_CARDS:
        peer_more_html = (
            f'<p class="muted-note" style="margin-top:10px;">'
            f'同类优先展示前 {MAX_PEER_CARDS} 项（其余 {len(eligible_peers) - MAX_PEER_CARDS} 项请参阅总目录） · '
            f'<a href="{_esc(site_root_rel)}index.html#ratings-showcase">查看全部分类实测目录 →</a>'
            f"</p>"
        )

    history_list_html = ""
    if output_depth == "current" and same_slug_history:
        h_items: list[str] = []
        for h_entry in same_slug_history:
            h_rec = h_entry.get("record") or {}
            h_meta = h_entry.get("archive_meta") or {}
            h_id = str(h_rec.get("id") or "")
            if not SAFE_FDO_COMPONENT_RE.fullmatch(h_id):
                continue
            h_disp = compute_public_display_state(h_rec, output_depth="history", archive_meta=h_meta, release_phase=release_phase)
            h_items.append(
                f'<li><a href="./history/{_esc(h_id)}/index.html"><code>{_esc(h_id)}</code></a> '
                f'· @<code>{_esc(h_rec.get("short_sha") or "")}</code> · {_esc(h_rec.get("tested_month") or "")} '
                f'· <span>{_esc(h_disp["status_label_zh"])}</span></li>'
            )
        if h_items:
            history_list_html = (
                '<div class="history-band">'
                "<h3>本工具历史评测记录</h3>"
                f'<ul>{"".join(h_items)}</ul>'
                "</div>"
            )

    # Zone 6 ledger metrics (fail-closed UNKNOWN for unverified denominators)
    audited_total = transparency_ledger.get("audited_repos_total", "UNKNOWN")
    pending_notary = transparency_ledger.get("complete_4_of_4_pending_notary", "UNKNOWN")
    scoped_cnt = transparency_ledger.get("scoped_unrated_count", "UNKNOWN")
    rated_cnt = transparency_ledger.get("official_rated_count", "UNKNOWN")
    ext_sub = "UNKNOWN"
    first_pass = "UNKNOWN"
    priv_rem = "UNKNOWN"
    notary_status = str((record.get("notary_attestation") or {}).get("status") or "UNKNOWN")

    latest_link_html = ""
    if output_depth == "history":
        latest_link_html = ' <span class="sep">/</span> <a class="back-btn" href="../../index.html">查看当前最新状态页 →</a>'

    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(repo_name)} · RedCrag 红岩实验室实测档案</title>
  <style>
    :root {{
      --bg: #F9F9F9;
      --paper: #FFFFFF;
      --ink: #15151B;
      --slate: #232233;
      --yellow: #FFDC00;
      --line: #E2E4EA;
      --muted: #585A69;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans SC", sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{ overflow-x: clip; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      line-height: 1.6;
      background-image: linear-gradient(to right, rgba(21,21,27,0.03) 1px, transparent 1px),
                        linear-gradient(to bottom, rgba(21,21,27,0.03) 1px, transparent 1px);
      background-size: 28px 28px;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; padding: 24px 20px 64px; min-width: 0; }}
    .topbar {{
      background: var(--ink);
      color: #FFF;
      border-bottom: 3px solid var(--yellow);
      padding: 12px 20px;
    }}
    .topbar-inner {{
      max-width: 1120px; margin: 0 auto; display: flex; flex-wrap: wrap;
      align-items: center; justify-content: space-between; gap: 12px;
    }}
    .brand {{ color: var(--yellow); font-weight: 800; letter-spacing: 0.04em; text-decoration: none; }}
    .zone1-nav {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }}
    .crumb {{ font-size: 13px; color: var(--muted); overflow-wrap: anywhere; word-break: break-word; min-width: 0; }}
    .crumb a {{ color: var(--ink); text-decoration: none; font-weight: 600; }}
    .back-btn {{
      display: inline-block; padding: 7px 14px; background: var(--ink); color: var(--yellow);
      text-decoration: none; font-weight: 700; border-radius: 4px; font-size: 13px;
    }}
    .panel {{ background: var(--paper); border: 1px solid var(--line); border-radius: 6px; padding: 22px; margin-bottom: 18px; min-width: 0; }}
    .alert-banner {{ padding: 14px 16px; border-radius: 6px; margin-bottom: 16px; border-left: 5px solid; font-size: 14px; }}
    .alert-revoked {{ background: #FEF2F2; border-color: #B50600; color: #7F1D1D; }}
    .alert-history {{ background: #F3F4F6; border-color: #232233; color: #15151B; }}
    .alert-stale {{ background: #FFFBEB; border-color: #FF7B00; color: #7C2D12; }}
    .header-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 16px; }}
    .header-top > div {{ min-width: 0; max-width: 100%; }}
    h1 {{ margin: 0 0 8px; font-size: 28px; letter-spacing: -0.02em; overflow-wrap: anywhere; word-break: break-word; }}
    h2 {{ margin: 0 0 12px; font-size: 18px; border-left: 4px solid var(--yellow); padding-left: 10px; overflow-wrap: anywhere; word-break: break-word; }}
    h3 {{ margin: 0 0 8px; font-size: 15px; overflow-wrap: anywhere; word-break: break-word; }}
    p, a, code {{ overflow-wrap: anywhere; word-break: break-word; }}
    pre, img, svg {{ max-width: 100%; }}
    .meta-grid {{ display: flex; flex-wrap: wrap; gap: 10px 18px; font-size: 13px; color: var(--slate); margin-top: 8px; overflow-wrap: anywhere; word-break: break-word; }}
    .meta-grid code {{ background: #F3F4F6; padding: 2px 6px; border-radius: 3px; font-family: var(--mono); }}
    .status-pill {{ display: inline-block; padding: 6px 12px; border-radius: 4px; font-weight: 700; font-size: 13px; }}
    .status-live {{ background: var(--ink); color: var(--yellow); border: 1px solid var(--yellow); }}
    .status-pending {{ background: #232233; color: var(--yellow); }}
    .status-scoped {{ background: #374151; color: #F9FAFB; }}
    .status-revoked {{ background: #B50600; color: #FFF; }}
    .badge-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--line); }}
    .btn {{
      cursor: pointer; border: 1px solid var(--ink); background: var(--yellow); color: var(--ink);
      font-weight: 700; padding: 7px 14px; border-radius: 4px; font-size: 13px; text-decoration: none; display: inline-block;
    }}
    .btn-dark {{ background: var(--ink); color: #FFF; }}
    .headline-box {{ background: #FFFDF0; border: 1px solid #F2D849; padding: 14px 16px; border-radius: 6px; font-size: 16px; font-weight: 600; margin-bottom: 16px; overflow-wrap: anywhere; word-break: break-word; }}
    .dim-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }}
    .dim-card {{ border: 1px solid var(--line); border-top: 4px solid var(--dim-color); border-radius: 6px; padding: 14px; background: #FFF; min-width: 0; }}
    .dim-head {{ display: flex; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 12px; font-weight: 700; }}
    .dim-dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
    pre {{ background: var(--ink); color: #F9FAFB; padding: 14px; border-radius: 6px; overflow-x: auto; font-family: var(--mono); font-size: 13px; }}
    .ev-row {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-start; padding: 10px 0; border-bottom: 1px solid var(--line); }}
    .ev-row > div {{ min-width: 0; max-width: 100%; }}
    .ev-row:last-child {{ border-bottom: none; }}
    .ev-badge {{ color: #FFF; font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 4px; white-space: nowrap; }}
    .static-supplement {{ margin-top: 16px; padding: 14px; background: #F8FAFC; border: 1px dashed #94A3B8; border-radius: 6px; }}
    .muted-note {{ color: var(--muted); font-size: 13px; }}
    .runtime-strip {{ display: flex; flex-wrap: wrap; gap: 16px; font-size: 13px; margin: 12px 0; padding: 10px 12px; background: #F3F4F6; border-radius: 4px; }}
    .ledger-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 10px; margin-top: 12px; }}
    .ledger-cell {{ border: 1px solid var(--line); border-radius: 4px; padding: 10px; background: #FAFAFA; min-width: 0; }}
    .ledger-cell .k {{ font-size: 12px; color: var(--muted); display: block; }}
    .ledger-cell .v {{ font-size: 16px; font-weight: 800; font-family: var(--mono); }}
    .peer-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }}
    .peer-card {{
      display: flex; flex-direction: column; gap: 4px; padding: 12px; border: 1px solid var(--line);
      border-radius: 6px; text-decoration: none; color: var(--ink); background: #FFF; min-width: 0;
    }}
    .peer-card:hover {{ border-color: var(--ink); background: #FFFDF5; }}
    .peer-repo {{ font-weight: 800; font-size: 14px; }}
    .peer-cat {{ font-size: 12px; color: var(--muted); }}
    .peer-status {{ font-size: 12px; font-weight: 700; color: var(--slate); }}
    .fdo-links {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }}
    .hash-table {{ font-family: var(--mono); font-size: 12px; word-break: break-all; background: #F3F4F6; padding: 12px; border-radius: 6px; }}
    .cta-row {{ display: flex; flex-wrap: wrap; gap: 12px; margin-top: 16px; }}
    .copy-feedback {{ font-size: 12px; color: #16B364; font-weight: 700; }}
    @media (max-width: 480px) {{
      .wrap {{ padding: 16px 12px 48px; }}
      .panel {{ padding: 14px; }}
      h1 {{ font-size: 22px; }}
      .dim-grid, .peer-grid {{ grid-template-columns: 1fr; }}
      .ledger-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="{_esc(site_root_rel)}index.html">REDCRAG LAB · 红岩独立实测实验室</a>
      <span style="font-size:12px;color:#D1D5DB">开源工具独立安全档案 · 绑定对应代码版本</span>
    </div>
  </header>

  <main class="wrap">
    <!-- Breadcrumb Navigation -->
    <nav class="zone1-nav" aria-label="Breadcrumb">
      <div class="crumb">
        <a href="{_esc(site_root_rel)}index.html">首页</a> &gt;
        <a href="{_esc(site_root_rel)}index.html#ratings-showcase">开源实测榜</a> &gt;
        <span>{_esc(category)}</span> &gt;
        <strong>{_esc(repo_name)}</strong>
      </div>
      <div>
        <a class="back-btn" href="{_esc(site_root_rel)}index.html#ratings-showcase">← 返回总榜对比</a>{latest_link_html}
      </div>
    </nav>

    <!-- Project Header & Badge -->
    <section class="panel" aria-label="FDO Project Header">
      {banner_html}
      <div class="header-top">
        <div>
          <h1><a href="{_esc(repo_url)}" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:none">{_esc(repo_name)}</a></h1>
          <div>{status_pill}</div>
          <div class="meta-grid">
            <span>协议：<strong>{_esc(license_name)}</strong></span>
            <span>GitHub Stars：<strong>{_esc(stars_snap_str)}</strong></span>
            <span>实测方式：<strong>{_esc(atrack_label)}</strong></span>
            <span>评测标准：<strong>{_esc(profile)}</strong></span>
            <span>利益关联：<strong>{_esc(rel_disclosed)}</strong></span>
            <span>测试月份：<code>{_esc(tested_month)}</code></span>
            <span>评测规则：<a href="{_esc(site_root_rel)}PROTOCOL.md">PROTOCOL.md ({_esc(record.get("protocol_version") or "redcrag-protocol/1.3")})</a></span>
          </div>
          <div class="meta-grid">
            <span>对应代码版本（Commit）：<code>{_esc(commit_sha)}</code>（短码 <code>@{_esc(short_sha)}</code>）</span>
          </div>
        </div>
      </div>
      <div class="badge-row">
        <img src="{_esc(badge_src)}" alt="RedCrag status badge for {_esc(repo_name)}">
        <button type="button" class="btn copy-action-btn" data-copy-source="readme-badge-code">一键复制 README 徽章</button>
        <code id="readme-badge-code" style="display:none">{_esc(readme_md)}</code>
        <span class="copy-feedback" aria-live="polite"></span>
      </div>
    </section>

    <!-- Summary and Formal Four Dimensions -->
    <section class="panel" aria-label="Summary and Formal Four Dimensions">
      <h2>一句话结论与四项安全红绿灯</h2>
      <div class="headline-box">{_esc(headline_clean)}</div>
      <div class="dim-grid">{"".join(dim_cards_html)}</div>
    </section>

    <!-- Mitigation Commands -->
    <section class="panel" aria-label="Mitigation Commands">
      <h2>使用前避坑与安全加固命令</h2>
      <pre id="mitigation-cmd-pre">{_esc(mitigation_raw)}</pre>
      <div style="display:flex;align-items:center;gap:12px;">
        <button type="button" class="btn copy-action-btn" data-copy-source="mitigation-cmd-pre">复制避坑加固命令</button>
        <span class="copy-feedback" aria-live="polite"></span>
      </div>
    </section>

    <!-- Severity Evidence and Static Supplement -->
    <section class="panel" aria-label="Severity Evidence and Static Supplement">
      <h2>问题详情与源码证据</h2>
      {runtime_html}
      <div>{sev_rows_html}</div>
      <details style="margin-top:12px;">
        <summary style="cursor:pointer;font-weight:700;">展开绑定源码证据直链</summary>
        <ul>{"".join(evidence_links_html)}</ul>
      </details>
      {static_section_html}
    </section>

    <!-- Fair Note and Public Ledger -->
    <section class="panel" aria-label="Fair Note and Transparency Ledger">
      <h2>评测说明与红岩公开数据</h2>
      <p>{_esc(fair_clean)}</p>
      <p class="muted-note">说明：本页仅对应上述 40 位代码版本号（Commit SHA），不代表后续新版表现；尚无独立统计的指标统一标为 UNKNOWN。</p>
      <div class="ledger-grid">
        <div class="ledger-cell"><span class="k">已评测工具数</span><span class="v">{_esc(audited_total)}</span></div>
        <div class="ledger-cell"><span class="k">4 项真机已测</span><span class="v">{_esc(pending_notary)}</span></div>
        <div class="ledger-cell"><span class="k">仅查源码（未挂星）</span><span class="v">{_esc(scoped_cnt)}</span></div>
        <div class="ledger-cell"><span class="k">已挂正式星级</span><span class="v">{_esc(rated_cnt)}</span></div>
        <div class="ledger-cell"><span class="k">外部申请数</span><span class="v">{_esc(ext_sub)}</span></div>
        <div class="ledger-cell"><span class="k">首次达标率</span><span class="v">{_esc(first_pass)}</span></div>
        <div class="ledger-cell"><span class="k">私下整改数</span><span class="v">{_esc(priv_rem)}</span></div>
      </div>
    </section>

    <!-- Peer Comparison and Version History -->
    <section class="panel" aria-label="Peer Comparison and Version History">
      <h2>同类工具对比与历史记录</h2>
      <div class="peer-grid">{"".join(peer_cards)}</div>
      {peer_more_html}
      {history_list_html}
    </section>

    <!-- Raw Data, Fingerprints, and Maintainer Channel -->
    <section class="panel" aria-label="FDO Passport and Maintainer Channel">
      <h2>原始数据文件、防伪指纹与作者复测通道</h2>
      <p class="muted-note">原始数据文件里的候选参考值仅供程序核对，在正式评级签发前不作为公开星级展示。</p>
      <div class="fdo-links">
        <a class="btn btn-dark" href="./fdo-header.json">查看档案头信息 (fdo-header.json)</a>
        <a class="btn btn-dark" href="./record.json">查看原始评级记录 (record.json)</a>
      </div>
      <div class="hash-table">
        <div><strong>FDO PID:</strong> redcrag:fdo:{_esc(rid)}</div>
        <div><strong>canonical_record_sha256:</strong> {_esc(record.get("canonical_record_sha256") or "")}</div>
        <div><strong>evidence_bundle_sha256:</strong> {_esc(record.get("evidence_bundle_sha256") or "")}</div>
        <div><strong>notary_attestation.status:</strong> {_esc(notary_status)}</div>
      </div>
      <div class="cta-row">
        <a class="btn" href="{_esc(retest_url)}" target="_blank" rel="noopener noreferrer">维护者发现误判或已修复？申请免费复测</a>
        <a class="btn btn-dark" href="{_esc(site_root_rel)}index.html#private-demo">开发团队需要防伪私有交付单 →</a>
      </div>
    </section>
  </main>

  <script>
    (function () {{
      var buttons = document.querySelectorAll('.copy-action-btn');
      buttons.forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          var srcId = btn.getAttribute('data-copy-source') || '';
          var targetEl = srcId ? document.getElementById(srcId) : null;
          var txt = targetEl ? (targetEl.textContent || '') : '';
          var fb = btn.parentElement ? btn.parentElement.querySelector('.copy-feedback') : null;
          if (!txt) return;
          if (navigator.clipboard && navigator.clipboard.writeText) {{
            navigator.clipboard.writeText(txt).then(function () {{
              if (fb) fb.textContent = '已复制';
            }}).catch(function () {{
              if (fb) fb.textContent = '请手动复制';
            }});
          }} else if (fb) {{
            fb.textContent = '请手动复制';
          }}
        }});
      }});
    }})();
  </script>
</body>
</html>
"""
    hits = find_forbidden_terms(html_doc, is_html=True)
    if hits:
        raise PolicyError(f"Clean-room forbidden terms detected in rendered detail page ({slug}/{rid}): {hits}")
    return html_doc
