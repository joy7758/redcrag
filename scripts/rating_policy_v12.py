#!/usr/bin/env python3
"""
Shared RedCrag Protocol v1.2 verification policy helpers.

Used uniformly by:
  - interop/redcrag/scripts/render_badge.py
  - interop/redcrag/scripts/validate_and_sync_ratings.py
  - scripts/redcrag_l3_verify_and_stage.py
"""
from __future__ import annotations

import base64
from functools import lru_cache
import hashlib
import html
from html.parser import HTMLParser
import json
import math
import os
import re
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
import xml.etree.ElementTree as ET

SCRIPT_DIR = Path(__file__).resolve().parent
INTEROP_ROOT = SCRIPT_DIR.parent
REPO_ROOT = INTEROP_ROOT.parents[1]

import sys

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from isolated_container_audit import compute_option_a_stars


SAFE_FDO_COMPONENT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ARCHIVE_STATUS_VALUES = frozenset({"superseded_archive", "revoked_archive", "promoted_p0_snapshot"})
FDO_HEADER_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "fdo_pid",
        "slug",
        "id",
        "repo",
        "repo_url",
        "commit_sha",
        "short_sha",
        "tested_month",
        "protocol_version",
        "profile",
        "category",
        "assessment_track",
        "rating_mode",
        "notary_status",
        "official_stars",
        "freshness_state",
        "canonical_record_sha256",
        "evidence_bundle_sha256",
        "record_file_sha256",
        "record_rel",
        "badge_root_rel",
        "detail_page_site_rel",
    }
)

FORBIDDEN_CLEAN_ROOM_RE = re.compile(
    r"(euro|ncap|汽车|碰撞|车圈|vehicle|automotive|crash\s*test|safety\s*pack|"
    r"crash(?:\s+test)?\s+dummy|\btest\s+dummy\b|dummy\s+(?:sensor|body|head|neck|chest|pelvis|region)|"
    r"car\s+make|make\s*(?:&|and)\s*model|airbag|\bvin\b|facelift|本地预览)",
    re.IGNORECASE,
)
FORBIDDEN_EXTERNAL_PEER_BRAND_RE = re.compile(
    r"(socket\.dev|socket\s+for\s+github|\bmozilla\b|mozillafoundation|"
    r"privacy\s+not\s+included|privacynotincluded|nothing\s+personal|nothingpersonal|"
    r"tos;\s*dr|\btosdr\b|\brtings\b|\bprivacytests\b|openssf\s+scorecard|"
    r"scorecard\.dev|deps\.dev|\bsnyk\b|\bglama\b)",
    re.IGNORECASE,
)
SVG_DATA_IMAGE_URI_RE = re.compile(
    r"data:image/([a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)",
    re.IGNORECASE,
)
SVG_XML_DATA_URI_RE = re.compile(r"data:image/svg\+xml", re.IGNORECASE)
MAX_DECODE_DEPTH = 4

REQUIRED_WAIVER_CLAUSES = {"constitution-v1.5.0#L19", "constitution-v1.5.0#L74"}
REQUIRED_V18_GOVERNANCE_CLAUSES = frozenset(
    {"constitution-v1.7.0#L19", "constitution-v1.8.0#L19", "constitution-v1.8.0#L41"}
)
PHASE33_ALLOWED_PROMOTION_SLUGS = frozenset({"fzf", "llm", "ripgrep", "jq", "fd", "uv"})
PHASE33_WORKFLOW_PATHS = (
    ".github/workflows/freshness-monitor.yml",
    ".github/workflows/apply-stale-downgrade.yml",
    ".github/workflows/deploy-l3-pages.yml",
)
PHASE33_PROMOTION_MANIFEST_REL = "reports/redcrag-series/v3-phase33-p1/phase33-promotion-manifest.json"
PHASE33_PROBE_TARGETS_REPO_REL = "reports/redcrag-series/v3-phase33-p1/p1-probe-targets.json"
PHASE33_PROBE_TARGETS_INTEROP_REL = "ratings/p1-probe-targets.json"
PHASE33_REVIEWS_REGEX = r"^docs/reviews/2026-(?:11-30|12-\d{2})-redcrag-v3-(?:phase32|phase33|phase32-to-33)-.*\.md$"
CANONICAL_DRIFT_CONDITIONS = frozenset({
    "HEAD_MOVED",
    "NEW_RELEASE",
    "SENSITIVE_PATH_CHANGED",
    "CAMO_DRIFT",
    "PENDING_PUBLIC_CONFIRMATION",
    "PROBE_FAILED_OR_OVERDUE",
})
STALE_SNAPSHOT_SOURCE_KINDS = frozenset({"probe_drift_report", "missing_or_corrupt_probe_fallback"})
HEARTBEAT_STATUS_VALUES = frozenset({"present", "missing_or_unreadable"})


def canonical_phase33_evidence_relpath(slug: str) -> str:
    """Return the sole authorized canonical container-evidence relpath for a Phase 3.3 promotion slug."""
    if slug not in PHASE33_ALLOWED_PROMOTION_SLUGS:
        raise PolicyError(f"Slug {slug!r} is not in Phase 3.3 promotion whitelist")
    if slug == "fzf":
        return "reports/redcrag-series/batch-01-ratings/container-evidence/fzf.json"
    return f"reports/redcrag-series/v3-phase33-p1/container-evidence/{slug}.json"


def validate_p1_probe_targets_doc(
    targets_obj: Any,
    *,
    require_bound_camo: bool = True,
) -> dict[str, dict[str, Any]]:
    """
    Validate audited p1-probe-targets.json covering all 6 Phase 3.3 candidate repos.
    When require_bound_camo=True, fails closed if camo_probe_source_url is unbound/PENDING
    or if any target lacks genuine https://camo.githubusercontent.com/ URLs.
    """
    if not isinstance(targets_obj, dict):
        raise PolicyError("p1-probe-targets.json must be a JSON object")
    if targets_obj.get("schema_version") != "redcrag-p1-probe-targets/1.0":
        raise PolicyError(f"Invalid p1-probe-targets schema_version: {targets_obj.get('schema_version')!r}")
    src_url = str(targets_obj.get("camo_probe_source_url") or "")
    doc_status = str(targets_obj.get("camo_probe_doc_status") or "")
    if require_bound_camo:
        if doc_status != "BOUND_GITHUB_CAMO_PROBE":
            raise PolicyError(
                f"p1-probe-targets.camo_probe_doc_status must be 'BOUND_GITHUB_CAMO_PROBE', got {doc_status!r}"
            )
        if not src_url.startswith("https://github.com/") or "PENDING" in src_url:
            raise PolicyError(
                f"p1-probe-targets.camo_probe_source_url must be a bound https://github.com/... URL, got {src_url!r}"
            )
    raw_targets = targets_obj.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise PolicyError("p1-probe-targets.targets must be a non-empty list")
    by_slug: dict[str, dict[str, Any]] = {}
    for idx, t in enumerate(raw_targets):
        if not isinstance(t, dict):
            raise PolicyError(f"p1-probe-targets.targets[{idx}] must be an object")
        slug = str(t.get("slug") or "")
        repo = str(t.get("repo") or "")
        pinned = str(t.get("pinned_commit_sha") or "")
        b_url = str(t.get("public_site_badge_url") or t.get("badge_url") or "")
        c_urls = t.get("active_camo_urls")
        if slug not in PHASE33_ALLOWED_PROMOTION_SLUGS:
            raise PolicyError(f"p1-probe-targets contains non-whitelisted slug: {slug!r}")
        if slug in by_slug:
            raise PolicyError(f"p1-probe-targets duplicate slug: {slug!r}")
        if not repo or "/" not in repo:
            raise PolicyError(f"p1-probe-targets[{slug}] invalid repo: {repo!r}")
        if not re.fullmatch(r"[0-9a-f]{40}", pinned):
            raise PolicyError(f"p1-probe-targets[{slug}] invalid 40-hex pinned_commit_sha: {pinned!r}")
        if not b_url.startswith("https://"):
            raise PolicyError(f"p1-probe-targets[{slug}] invalid public_site_badge_url: {b_url!r}")
        if not isinstance(c_urls, list):
            raise PolicyError(f"p1-probe-targets[{slug}].active_camo_urls must be a list")
        if require_bound_camo:
            if not c_urls:
                raise PolicyError(f"p1-probe-targets[{slug}].active_camo_urls must be non-empty (real Camo required)")
            for cu in c_urls:
                if not isinstance(cu, str) or not cu.startswith("https://camo.githubusercontent.com/"):
                    raise PolicyError(
                        f"p1-probe-targets[{slug}] non-Camo URL forbidden (origin fallback prohibited): {cu!r}"
                    )
        by_slug[slug] = t
    missing = PHASE33_ALLOWED_PROMOTION_SLUGS - set(by_slug.keys())
    if missing:
        raise PolicyError(f"p1-probe-targets missing required candidate targets: {sorted(missing)}")
    return by_slug
ALLOWED_STALE_STATES = {"live_monitored", "stale", "revoked"}
P0_ALLOWED_MODES = {"pending_notary_signature", "scoped_unrated"}
ALLOWED_ASSESSMENT_TRACKS = {"dynamic_full", "hybrid_dynamic_static", "static_source_only", "incomplete"}
_ISO_DATE_OR_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$"
)


class PolicyError(ValueError):
    """Explicit fail-closed Protocol v1.2 policy violation."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize to deterministic compact UTF-8 JSON with sorted keys."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def canonical_json_bytes_pretty(obj: Any) -> bytes:
    """Serialize to deterministic human-readable UTF-8 JSON ending with LF."""
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _strict_json_object_pairs_hook(pairs: list[tuple[str, Any]], *, label: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise PolicyError(f"{label}: duplicate JSON key {k!r}")
        out[k] = v
    return out


def _strict_json_parse_float(raw_val: str, *, label: str) -> float:
    val = float(raw_val)
    if not math.isfinite(val):
        raise PolicyError(f"{label}: non-finite float {raw_val!r}")
    return val


def _strict_json_parse_constant(raw_val: str, *, label: str) -> Any:
    raise PolicyError(f"{label}: non-finite JSON constant {raw_val!r}")


def loads_strict_json(raw_text: str, *, label: str = "JSON") -> Any:
    """Parse JSON while rejecting duplicate keys, NaN/Infinity, and exponential float overflow."""
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=lambda pairs: _strict_json_object_pairs_hook(pairs, label=label),
            parse_float=lambda s: _strict_json_parse_float(s, label=label),
            parse_constant=lambda s: _strict_json_parse_constant(s, label=label),
        )
    except PolicyError:
        raise
    except Exception as exc:
        raise PolicyError(f"{label}: invalid JSON ({exc})") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_regular_from_opened_fd(fd: int, label: str) -> bytes:
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError(f"Non-regular file forbidden (FIFO/device/socket/dir): {label}")
        chunks: list[bytes] = []
        with os.fdopen(fd, "rb") as f:
            fd = -1
            while True:
                b = f.read(65536)
                if not b:
                    break
                chunks.append(b)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def validate_safe_rel_path(rel_path: str) -> list[str]:
    """Lexically validate a safe repo/bundle relative path before any filesystem open."""
    if not isinstance(rel_path, str) or not rel_path:
        raise PolicyError(f"Unsafe or empty relative path: {rel_path!r}")
    if "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise PolicyError(f"Unsafe relative path syntax: {rel_path!r}")
    parts = rel_path.split("/")
    for part in parts:
        if not part or part in {".", ".."}:
            raise PolicyError(f"Path traversal or non-canonical segment forbidden: {rel_path!r}")
    return parts


def read_bytes_dirfd_from_root(root_dir: Path, rel_path: str) -> bytes:
    """
    Open and read rel_path starting from root_dir via component-wise O_NOFOLLOW|O_DIRECTORY
    dirfd anchoring and final single-fd O_NOFOLLOW|O_NONBLOCK + fstat(S_ISREG).
    """
    parts = validate_safe_rel_path(rel_path)
    if not isinstance(root_dir, Path):
        root_dir = Path(root_dir)
    if root_dir.is_symlink():
        raise PolicyError(f"Root directory symlink prohibited: {root_dir}")
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    cur_fd = -1
    try:
        try:
            cur_fd = os.open(os.fspath(root_dir), os.O_RDONLY | o_dir | os.O_NOFOLLOW)
        except OSError as exc:
            raise PolicyError(f"Cannot open anchored root {root_dir}: {exc}") from exc
        for part in parts[:-1]:
            try:
                nxt_fd = os.open(part, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                raise PolicyError(f"Cannot traverse directory component {part!r} in {rel_path!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        try:
            leaf_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | o_nonblock, dir_fd=cur_fd)
        except OSError as exc:
            raise PolicyError(f"Cannot open target file {rel_path!r}: {exc}") from exc
        os.close(cur_fd)
        cur_fd = -1
        return _read_regular_from_opened_fd(leaf_fd, rel_path)
    finally:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def read_bytes_nofollow(path: Path) -> bytes:
    """
    Component-wise dirfd O_NOFOLLOW|O_DIRECTORY traversal + single-fd O_NOFOLLOW|O_NONBLOCK + S_ISREG read.
    Normalizes only macOS top-level system root symlinks (/tmp, /var, /etc -> /private/...).
    """
    abs_str = os.path.abspath(os.fspath(path))
    if sys.platform == "darwin":
        for sys_prefix, priv_prefix in (("/tmp/", "/private/tmp/"), ("/var/", "/private/var/"), ("/etc/", "/private/etc/")):
            if abs_str.startswith(sys_prefix):
                abs_str = priv_prefix + abs_str[len(sys_prefix):]
                break
            if abs_str == sys_prefix.rstrip("/"):
                abs_str = priv_prefix.rstrip("/")
                break
    rel_from_root = abs_str.lstrip("/")
    if not rel_from_root:
        raise PolicyError(f"Cannot read root directory as regular file: {path}")
    return read_bytes_dirfd_from_root(Path("/"), rel_from_root)


def sha256_file_nofollow(path: Path) -> str:
    return sha256_hex(read_bytes_nofollow(path))


def resolve_safe_repo_path(base_root: Path, rel_path: str) -> Path:
    """Resolve rel_path strictly inside base_root with zero symlink or traversal escape."""
    parts = validate_safe_rel_path(rel_path)
    base_res = base_root.resolve()
    cur = base_res
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise PolicyError(f"Symlink prohibited along path: {cur}")
        if not cur.exists() or not cur.is_dir():
            raise PolicyError(f"Missing directory segment: {cur}")
    cur = cur / parts[-1]
    if cur.is_symlink():
        raise PolicyError(f"Symlink prohibited along path: {cur}")
    resolved = cur.resolve()
    if resolved != base_res and base_res not in resolved.parents:
        raise PolicyError(f"Path escapes base root {base_res}: {resolved}")
    if not resolved.exists() or not resolved.is_file():
        raise PolicyError(f"Missing regular file: {rel_path}")
    return resolved


def validate_public_link_url(url: Any, *, label: str = "URL") -> str:
    """Enforce strict https:// public repository/evidence link (no javascript:/data:/http:/whitespace/invalid port)."""
    if not isinstance(url, str) or not url.strip():
        raise PolicyError(f"Missing or empty public link {label}")
    raw = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise PolicyError(f"Control/whitespace forbidden in {label}: {raw!r}")
    parsed = urlparse(raw)
    try:
        port = parsed.port
    except ValueError as exc:
        raise PolicyError(f"Malformed URL port in {label}: {raw!r} ({exc})") from exc
    if port is not None and not (1 <= port <= 65535):
        raise PolicyError(f"Out-of-range URL port in {label}: {raw!r}")
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise PolicyError(f"Only clean https:// URLs allowed for {label}, got {raw!r}")
    return raw


def parse_iso8601_utc(ts: str | None) -> datetime:
    if not isinstance(ts, str) or not ts.strip():
        raise PolicyError(f"Missing ISO-8601 UTC timestamp: {ts!r}")
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise PolicyError(f"Timestamp missing timezone: {ts!r}")
    return dt.astimezone(timezone.utc)


def project_p0_public_text(text: str | None) -> str:
    """Project arbitrary prose onto P0 star-free / schedule-promise-free human-facing wording."""
    if not isinstance(text, str):
        return ""
    out = text
    out = re.sub(r"[★☆]+", "", out)
    out = re.sub(r"参考星级\s*\d+\s*颗?星", "本轮未予正式定级", out)
    out = re.sub(r"参考星级", "本轮公开状态", out)
    out = re.sub(r"试运行预估\s*\d+(?:[–-]\d+)?\s*颗?星", "本地未签章归档状态", out)
    out = re.sub(r"(?:预估|暂定)星级", "未评级归档状态", out)
    out = re.sub(r"预估定级", "分项实测", out)
    out = re.sub(r"\d+(?:[–-]\d+)?\s*颗?星(?:预估|预警)?", "未评级归档", out)
    out = re.sub(r"\b\d+\s*/\s*5(?:\s*REF)?\b", "UNRATED", out, flags=re.IGNORECASE)
    out = re.sub(r"正式(?:公证)?签章将与第\s*\d+\s*批[^\n。；;]*", "当前仅公开实测证据，暂未挂正式星级", out)
    out = re.sub(r"待独立公证核准后签发正式结果", "暂未挂正式星级", out)
    out = re.sub(r"独立见证人签章就绪后同步发布正式星级", "当前仅公开实测证据，暂未挂正式星级", out)
    out = re.sub(r"后续正式签发须[^。；;\n]*按批次公告", "正式星级签发前，仅公开原始证据与四项安全红绿灯", out)
    out = re.sub(r"正式(?:公证)?签发须人审放行后按批次公告", "暂未挂正式星级", out)
    out = re.sub(r"(?:当前|本轮)?仅公开\s*P0\s*只读归档证据(?:[，,]?\s*(?:未|暂未)展示正式星级)?", "当前仅公开实测证据，暂未挂正式星级", out)
    out = re.sub(r"\bP0\s*只读归档(?:证据)?", "实测归档", out)
    out = re.sub(r"未展示正式星级", "暂未挂正式星级", out)
    return re.sub(r"\s{2,}", " ", out).strip()


def compute_public_display_state(
    record: dict[str, Any],
    *,
    output_depth: str = "current",
    archive_meta: dict[str, Any] | None = None,
    release_phase: str | None = None,
) -> dict[str, Any]:
    """
    Shared public display state projection across index drawer, standalone detail page, and SVG badge.
    History records ALWAYS show 0 official stars regardless of immutable underlying record fields.
    """
    if output_depth not in {"current", "history"}:
        raise PolicyError(f"Invalid output_depth: {output_depth!r}")
    ov = record.get("lifecycle_overlay") or {}
    op_state = str(ov.get("operational_state") or record.get("freshness_state") or "archive_snapshot")
    mode = str(record.get("rating_mode") or "scoped_unrated")
    eff_phase = release_phase
    if eff_phase is None:
        eff_phase = "p1_live_monitored" if mode == "rated" and record.get("official_stars") is not None else "p0_archive"

    if output_depth == "history":
        ameta = archive_meta or {}
        astatus = str(ameta.get("archive_status") or "superseded_archive")
        is_revoked = astatus == "revoked_archive" or op_state == "revoked"
        rev_reason = str(ameta.get("reason") or ov.get("reason") or "").strip() if is_revoked else ""
        rev_notice = str(ameta.get("revocation_notice_ref") or ov.get("revocation_notice_ref") or "").strip() if is_revoked else ""
        if is_revoked:
            badge_status = "REVOKED · ARCHIVE"
            zh_status = "历史档案已撤销（REVOKED ARCHIVE · 零星）"
        elif astatus == "promoted_p0_snapshot" or op_state == "archive_snapshot":
            badge_status = "P0 ARCHIVE · SNAPSHOT"
            zh_status = "P0 历史快照归档（未正式评级 · 已留档）"
        else:
            badge_status = "SUPERSEDED · ARCHIVE"
            zh_status = "历史归档快照（已由新提交接续 · 非现行签发）"
        return {
            "output_depth": "history",
            "is_history": True,
            "is_p0": eff_phase == "p0_archive" or record.get("official_stars") is None,
            "is_revoked": is_revoked,
            "is_stale": False,
            "show_stars": False,
            "display_stars": None,
            "archive_status": astatus,
            "badge_status_text": badge_status,
            "status_label_zh": zh_status,
            "revocation_reason": rev_reason,
            "revocation_notice_ref": rev_notice,
        }

    # output_depth == "current"
    if eff_phase == "p0_archive" or record.get("official_stars") is None:
        if mode == "pending_notary_signature":
            return {
                "output_depth": "current",
                "is_history": False,
                "is_p0": True,
                "is_revoked": False,
                "is_stale": False,
                "show_stars": False,
                "display_stars": None,
                "archive_status": None,
                "badge_status_text": "PENDING NOTARY SIGN-OFF",
                "status_label_zh": "4 项真机已测 · 暂未挂星",
                "revocation_reason": "",
                "revocation_notice_ref": "",
            }
        return {
            "output_depth": "current",
            "is_history": False,
            "is_p0": True,
            "is_revoked": False,
            "is_stale": False,
            "show_stars": False,
            "display_stars": None,
            "archive_status": None,
            "badge_status_text": "SCOPED · UNRATED",
            "status_label_zh": "源码已查 · 暂未挂星",
            "revocation_reason": "",
            "revocation_notice_ref": "",
        }

    # current + p1_live_monitored
    if op_state == "revoked":
        return {
            "output_depth": "current",
            "is_history": False,
            "is_p0": False,
            "is_revoked": True,
            "is_stale": False,
            "show_stars": False,
            "display_stars": None,
            "archive_status": None,
            "badge_status_text": "REVOKED",
            "status_label_zh": "已撤销（REVOKED · 零星）",
            "revocation_reason": str(ov.get("reason") or "").strip(),
            "revocation_notice_ref": str(ov.get("revocation_notice_ref") or "").strip(),
        }
    if op_state == "stale":
        return {
            "output_depth": "current",
            "is_history": False,
            "is_p0": False,
            "is_revoked": False,
            "is_stale": True,
            "show_stars": False,
            "display_stars": None,
            "archive_status": None,
            "badge_status_text": "STALE · DRIFT DETECTED",
            "status_label_zh": "待复测（STALE · 原星暂停）",
            "revocation_reason": "",
            "revocation_notice_ref": "",
        }
    stars = record.get("official_stars")
    return {
        "output_depth": "current",
        "is_history": False,
        "is_p0": False,
        "is_revoked": False,
        "is_stale": False,
        "show_stars": isinstance(stars, int) and not isinstance(stars, bool) and 1 <= stars <= 5,
        "display_stars": stars if (isinstance(stars, int) and not isinstance(stars, bool) and 1 <= stars <= 5) else None,
        "archive_status": None,
        "badge_status_text": f"LIVE · {stars}/5",
        "status_label_zh": f"已公证正式评级 · {stars}/5",
        "revocation_reason": "",
        "revocation_notice_ref": "",
    }


def resolve_expected_artifact_from_manifest(
    manifest_obj: dict[str, Any],
    site_root_dir: Path,
    dest_rel: str,
) -> tuple[bytes, str]:
    """Locate dest_rel in audited gh_pages_site manifest and verify bytes on site_root_dir."""
    files = ((manifest_obj.get("targets") or {}).get("gh_pages_site") or {}).get("files")
    if isinstance(files, dict):
        if dest_rel not in files or not isinstance(files[dest_rel], dict):
            raise PolicyError(f"Manifest gh_pages_site missing entry for {dest_rel!r}")
        entry = files[dest_rel]
    elif isinstance(files, list):
        matched = [item for item in files if isinstance(item, dict) and item.get("dest_rel") == dest_rel]
        if len(matched) != 1:
            raise PolicyError(f"Manifest gh_pages_site missing unique entry for {dest_rel!r} (count={len(matched)})")
        entry = matched[0]
    else:
        raise PolicyError("Manifest missing targets.gh_pages_site.files dict/list")
    exp_sha = str(entry.get("sha256") or "")
    if len(exp_sha) != 64:
        raise PolicyError(f"Manifest entry {dest_rel!r} has invalid sha256: {exp_sha!r}")
    data = read_bytes_dirfd_from_root(site_root_dir, dest_rel)
    got_sha = sha256_hex(data)
    if got_sha != exp_sha:
        raise PolicyError(f"Site artifact SHA-256 mismatch for {dest_rel!r}: {got_sha} != {exp_sha}")
    exp_size = entry.get("size_bytes")
    if isinstance(exp_size, int) and len(data) != exp_size:
        raise PolicyError(f"Site artifact size mismatch for {dest_rel!r}: {len(data)} != {exp_size}")
    return data, got_sha


_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})")
_SEP_NORM_RE = re.compile(r"[/_\-]+")
# Note: omit "car" here because CSS class ".peer-card" hits every detail HTML;
# automotive vehicle terms still catch via "make", "vehicle", "automotive", etc.
_FAST_CLEAN_ROOM_ROOTS: tuple[str, ...] = (
    "euro", "ncap", "汽车", "碰撞", "车圈", "vehicle", "automotive",
    "crash", "safety", "dummy", "make", "airbag", "vin", "facelift", "本地预览",
    "socket", "mozilla", "privacy", "personal", "tos", "rtings", "scorecard", "deps", "snyk", "glama",
)
_FAST_CLEAN_ROOM_ROOT_RE = re.compile("|".join(re.escape(r) for r in _FAST_CLEAN_ROOM_ROOTS), re.IGNORECASE)


def _decode_unicode_escapes_safe(text: str) -> str:
    if "\\" not in text:
        return text
    def _repl(m: re.Match[str]) -> str:
        hex_str = m.group(1) or m.group(2) or m.group(3)
        try:
            cp = int(hex_str, 16)
            if 0xD800 <= cp <= 0xDFFF:
                return m.group(0)
            return chr(cp)
        except Exception:
            return m.group(0)

    return _UNICODE_ESC_RE.sub(_repl, text)


def _decode_once_safe(text: str) -> str:
    step1 = html.unescape(text) if "&" in text else text
    step2 = unquote(step1) if "%" in step1 else step1
    step3 = _decode_unicode_escapes_safe(step2) if "\\" in step2 else step2
    return step3


def _bounded_decode_variants(text: str) -> list[str]:
    variants = [text]
    cap = max(65536, 4 * len(text))
    cur = text
    for _ in range(MAX_DECODE_DEPTH):
        nxt = _decode_once_safe(cur)
        if len(nxt) > cap:
            raise PolicyError("Bounded decode expansion exceeded size cap")
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    else:
        if _decode_once_safe(cur) != cur:
            raise PolicyError("Bounded decode depth exceeded MAX_DECODE_DEPTH")
    return variants


def _verify_raster_magic(mime: str, raw_bytes: bytes) -> bool:
    m = mime.lower()
    if m == "png":
        return raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if m in {"jpeg", "jpg"}:
        return raw_bytes.startswith(b"\xff\xd8\xff")
    if m == "webp":
        return len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP"
    if m == "gif":
        return raw_bytes.startswith(b"GIF87a") or raw_bytes.startswith(b"GIF89a")
    return False


def _validate_svg_and_mask_rasters(text: str) -> str:
    if SVG_XML_DATA_URI_RE.search(text):
        raise PolicyError("Forbidden data:image/svg+xml detected in SVG")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise PolicyError(f"Malformed SVG XML: {exc}") from exc

    for elem in root.iter():
        local_tag = elem.tag.split("}")[-1].lower()
        for attr_name in list(elem.attrib.keys()):
            attr_val = elem.attrib.get(attr_name)
            if not isinstance(attr_val, str):
                continue
            for v in _bounded_decode_variants(attr_val):
                if SVG_XML_DATA_URI_RE.search(v):
                    raise PolicyError("Forbidden data:image/svg+xml detected in SVG attribute")
            if "data:image/" in attr_val.lower():
                attr_local = attr_name.split("}")[-1].lower()
                if local_tag != "image" or attr_local != "href":
                    raise PolicyError(f"data:image URI only allowed on <image href>, found on <{local_tag} {attr_local}>")
                m = re.match(r"^\s*data:image/([a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)\s*$", attr_val, re.DOTALL | re.IGNORECASE)
                if not m:
                    raise PolicyError("Malformed or non-base64 data:image URI on SVG <image>")
                mime = m.group(1).lower()
                if mime not in {"png", "jpeg", "jpg", "webp", "gif"}:
                    raise PolicyError(f"Unsupported/forbidden raster MIME in SVG <image>: data:image/{mime}")
                b64_compact = re.sub(r"\s+", "", m.group(2))
                try:
                    raw_img = base64.b64decode(b64_compact, validate=True)
                except Exception as exc:
                    raise PolicyError(f"Invalid base64 payload in SVG <image>: {exc}") from exc
                if not _verify_raster_magic(mime, raw_img):
                    raise PolicyError(f"Forged raster MIME header in SVG <image>: declared {mime}")
                elem.attrib[attr_name] = "data:image/verified-raster"

    comments = re.findall(r"<!--(.*?)-->", text, re.DOTALL)
    visible_joined = "".join(root.itertext())
    visible_spaced = " ".join(t.strip() for t in root.itertext() if t and t.strip())
    masked = "\n".join([ET.tostring(root, encoding="unicode"), "\n".join(comments), visible_joined, visible_spaced])
    if SVG_DATA_IMAGE_URI_RE.search(masked):
        raise PolicyError("Unverified data:image URI remaining outside SVG <image> attributes")
    return masked


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            _collect_json_strings(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out)
    elif isinstance(obj, str):
        out.append(obj)


class _CleanRoomHTMLScanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.text_chunks: list[str] = []
        self.attr_values: list[str] = []
        self.embedded_json_blocks: list[str] = []
        self._skip_depth = 0
        self._in_json_script = False
        self._json_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            if v is not None:
                self.attr_values.append(k)
                self.attr_values.append(v)
                attr_map[k.lower()] = v
        if t == "script":
            stype = attr_map.get("type", "").split(";")[0].strip().lower()
            if stype in {"application/json", "application/ld+json"}:
                self._in_json_script = True
                self._json_buf = []
            else:
                self._skip_depth += 1
        elif t == "style":
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script":
            if self._in_json_script:
                self.embedded_json_blocks.append("".join(self._json_buf))
                self._json_buf = []
                self._in_json_script = False
            elif self._skip_depth > 0:
                self._skip_depth -= 1
        elif t == "style" and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_json_script:
            self._json_buf.append(data)
        elif self._skip_depth == 0:
            self.text_chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        self.handle_data(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.handle_data(f"&#{name};")

    def handle_comment(self, data: str) -> None:
        self.text_chunks.append(data)


def _match_clean_room_and_peer_terms(candidate_text: str) -> list[str]:
    if _FAST_CLEAN_ROOM_ROOT_RE.search(candidate_text) is None:
        return []
    hits: set[str] = set()
    normalized = _SEP_NORM_RE.sub(" ", candidate_text)
    views = (candidate_text,) if normalized == candidate_text else (candidate_text, normalized)
    for view in views:
        for m in FORBIDDEN_CLEAN_ROOM_RE.finditer(view):
            hits.add(m.group(0))
        for m in FORBIDDEN_EXTERNAL_PEER_BRAND_RE.finditer(view):
            hits.add(m.group(0))
    return sorted(hits)


def _scan_single_sample_uncached(sample: str) -> tuple[str, ...]:
    hits: set[str] = set()
    for variant in _bounded_decode_variants(sample):
        if SVG_XML_DATA_URI_RE.search(variant):
            raise PolicyError("Forbidden data:image/svg+xml in deliverable content")
        hits.update(_match_clean_room_and_peer_terms(variant))
    return tuple(sorted(hits))


@lru_cache(maxsize=8192)
def _scan_single_sample_cached(sample: str) -> tuple[str, ...]:
    return _scan_single_sample_uncached(sample)


def find_forbidden_terms(
    text: str,
    *,
    is_svg: bool = False,
    is_html: bool = False,
    is_json: bool = False,
    is_jsonl: bool = False,
    path_hint: str | None = None,
) -> list[str]:
    """
    Unified clean-room + external-peer-brand scanner supporting raw text,
    bounded iterative decoding, separator normalization, SVG raster validation,
    HTML visible/attribute/embedded-JSON views, JSON, and JSONL.
    """
    hits: set[str] = set()
    if path_hint:
        for variant in _bounded_decode_variants(path_hint):
            if SVG_XML_DATA_URI_RE.search(variant):
                raise PolicyError("Forbidden data:image/svg+xml in path")
            hits.update(_match_clean_room_and_peer_terms(variant))

    if is_svg:
        masked = _validate_svg_and_mask_rasters(text)
        for variant in _bounded_decode_variants(masked):
            if SVG_XML_DATA_URI_RE.search(variant):
                raise PolicyError("Forbidden data:image/svg+xml after SVG decode")
            hits.update(_match_clean_room_and_peer_terms(variant))
        return sorted(hits)

    samples: list[str] = []
    if is_html:
        samples.append(text)
        parser = _CleanRoomHTMLScanner()
        parser.feed(text)
        parser.close()
        samples.append("".join(parser.text_chunks))
        samples.append(" ".join(parser.text_chunks))
        samples.extend(parser.attr_values)
        for jb in parser.embedded_json_blocks:
            parsed = loads_strict_json(jb, label="HTML embedded JSON")
            _collect_json_strings(parsed, samples)
    elif is_json:
        samples.append(text)
        parsed = loads_strict_json(text, label="JSON clean-room target")
        _collect_json_strings(parsed, samples)
    elif is_jsonl:
        samples.append(text)
        for idx, ln in enumerate(text.splitlines(), start=1):
            s = ln.strip()
            if not s:
                continue
            parsed = loads_strict_json(s, label=f"JSONL line {idx}")
            _collect_json_strings(parsed, samples)
    else:
        samples.append(text)

    seen_samples: set[str] = set()
    for sample in samples:
        if not sample or sample in seen_samples:
            continue
        seen_samples.add(sample)
        sample_hits = _scan_single_sample_cached(sample) if len(sample) <= 512 else _scan_single_sample_uncached(sample)
        hits.update(sample_hits)
    return sorted(hits)


def scan_clean_room_text(text: str, *, is_svg: bool = False) -> list[str]:
    return find_forbidden_terms(text, is_svg=is_svg)


def notary_pubkey_spki_sha256(spki_der: bytes) -> str:
    return hashlib.sha256(spki_der).hexdigest()


def verify_openssl_ed25519(message_bytes: bytes, sig_b64: str, spki_der: bytes) -> bool:
    """Verify Ed25519 signature via OpenSSL CLI using -keyform DER."""
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return False
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        return False
    if len(sig_bytes) != 64:
        return False
    with tempfile.TemporaryDirectory(prefix="redcrag-ed25519-") as td:
        p = Path(td)
        pub_p = p / "pub.der"
        msg_p = p / "msg.bin"
        sig_p = p / "sig.bin"
        pub_p.write_bytes(spki_der)
        msg_p.write_bytes(message_bytes)
        sig_p.write_bytes(sig_bytes)
        res = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(pub_p),
                "-rawin",
                "-in",
                str(msg_p),
                "-sigfile",
                str(sig_p),
            ],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0 and "Signature Verified Successfully" in res.stdout


def extract_dim_states(record: dict[str, Any]) -> dict[str, str]:
    dims = record.get("dimensions", {})
    out: dict[str, str] = {}
    for key in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install"):
        val = dims.get(key, {})
        st = val.get("state") or val.get("status")
        if st not in {"GOOD", "ADEQUATE", "MARGINAL", "POOR", "NOT_TESTED"}:
            raise PolicyError(f"[{record.get('id')}] Invalid dimension state for {key}: {st!r}")
        out[key] = st
    return out


def compute_record_canonical_digests(record: dict[str, Any]) -> tuple[str, str | None]:
    """
    Compute Protocol v1.2 canonical_record_sha256 (outside lifecycle_overlay)
    and optional pending_signing_payload_sha256 (for pending_notary_signature).
    """
    nat = record.get("notary_attestation")
    if not isinstance(nat, dict) or not isinstance(nat.get("status"), str):
        raise PolicyError(f"[{record.get('id')}] Missing nested notary_attestation.status")
    csha = record.get("commit_sha")
    tcsha = record.get("tested_commit_sha")
    if csha and tcsha and csha != tcsha:
        raise PolicyError(f"[{record.get('id')}] commit_sha != tested_commit_sha: {csha} != {tcsha}")
    commit_sha = csha or tcsha
    base_payload = {
        "signing_payload_version": "redcrag-rating-notary/1.0",
        "repo": record.get("repo"),
        "commit_sha": commit_sha,
        "profile": record.get("profile"),
        "protocol_version": record.get("protocol_version"),
        "dimensions": record.get("dimensions"),
        "computed_candidate_stars": record.get("computed_candidate_stars"),
        "official_stars": record.get("official_stars"),
        "rating_mode": record.get("rating_mode"),
        "notary_attestation": {"status": nat["status"]},
        "evidence_bundle_sha256": record.get("evidence_bundle_sha256"),
        "initial_monitoring_policy": record.get("initial_monitoring_policy"),
    }
    canon_sha = sha256_hex(canonical_json_bytes(base_payload))
    pending_sha: str | None = None
    if record.get("rating_mode") == "pending_notary_signature":
        cand_stars = record.get("computed_candidate_stars")
        if not isinstance(cand_stars, int) or cand_stars < 1 or cand_stars > 5:
            raise PolicyError(f"[{record.get('id')}] pending_notary_signature requires int computed_candidate_stars 1..5")
        p1_payload = dict(base_payload)
        p1_payload["rating_mode"] = "rated"
        p1_payload["official_stars"] = cand_stars
        p1_payload["notary_attestation"] = {"status": "verified_official_ed25519"}
        p1_payload["initial_monitoring_policy"] = "p1_live_monitored"
        pending_sha = sha256_hex(canonical_json_bytes(p1_payload))
    return canon_sha, pending_sha


def compute_notary_v11_payload_bytes(record: dict[str, Any]) -> bytes:
    """Compute canonical UTF-8 payload bytes signed under redcrag-rating-notary/1.1."""
    canon_sha, _ = compute_record_canonical_digests(record)
    slug = str(record.get("slug") or "")
    rid = str(record.get("id") or "")
    if not SAFE_FDO_COMPONENT_RE.fullmatch(slug) or not SAFE_FDO_COMPONENT_RE.fullmatch(rid):
        raise PolicyError(f"Invalid slug/id for redcrag-rating-notary/1.1: slug={slug!r}, id={rid!r}")
    return canonical_json_bytes(
        {
            "canonical_record_sha256": canon_sha,
            "id": rid,
            "signing_payload_version": "redcrag-rating-notary/1.1",
            "slug": slug,
        }
    )


def _validate_url(url: Any, *, drill: bool, execute_publish: bool, label: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise PolicyError(f"Missing {label} URL")
    if execute_publish and drill:
        raise PolicyError("--drill is strictly forbidden when --execute-publish is active")
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if execute_publish or not drill:
        if parsed.scheme != "https" or host in {"127.0.0.1", "localhost", "::1"} or host.startswith("127."):
            raise PolicyError(f"Non-HTTPS or loopback {label} forbidden outside --drill: {url!r}")
    else:
        if parsed.scheme not in {"https", "http"}:
            raise PolicyError(f"Invalid {label} scheme under --drill: {url!r}")
    return url.strip()


def validate_monitoring_git_dir(monitoring_git_dir: str) -> Path:
    if not monitoring_git_dir or monitoring_git_dir == "none":
        raise PolicyError("--monitoring-git-dir must point to a real non-shallow git dir in p1_live_monitored")
    gpath = Path(monitoring_git_dir)
    if not gpath.exists():
        raise PolicyError(f"--monitoring-git-dir not found: {monitoring_git_dir}")
    res = subprocess.run(
        ["git", "--git-dir", str(gpath), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0 or res.stdout.strip() != "false":
        raise PolicyError(
            f"--monitoring-git-dir must be a valid non-shallow git dir (got rc={res.returncode}, stdout={res.stdout.strip()!r})"
        )
    return gpath


def _parse_cron_max_interval_hours(cron_expr: str) -> float:
    """Parse a 5-field UTC cron expression and return max interval in hours (fail-closed)."""
    fields = cron_expr.strip().split()
    if len(fields) != 5:
        raise PolicyError(f"Invalid 5-field cron expression: {cron_expr!r}")
    min_f, hour_f, dom_f, mon_f, dow_f = fields
    if dom_f != "*" or mon_f != "*" or dow_f != "*":
        raise PolicyError(f"Cron expression must run every day (* * *): {cron_expr!r}")
    # Validate minute field is a valid single minute or step
    if not re.fullmatch(r"(?:\d{1,2}|\*(?:/\d{1,2})?)", min_f):
        raise PolicyError(f"Unsupported cron minute field: {min_f!r}")
    if min_f.isdigit() and not (0 <= int(min_f) <= 59):
        raise PolicyError(f"Out-of-range cron minute: {min_f!r}")

    if hour_f == "*":
        return 1.0
    m_step = re.fullmatch(r"\*/(\d{1,2})", hour_f)
    if m_step:
        step = int(m_step.group(1))
        if step <= 0 or step > 24:
            raise PolicyError(f"Invalid cron hour step: {hour_f!r}")
        hours = list(range(0, 24, step))
    elif re.fullmatch(r"\d{1,2}(?:,\d{1,2})*", hour_f):
        hours = sorted({int(x) for x in hour_f.split(",")})
        if any(h < 0 or h > 23 for h in hours):
            raise PolicyError(f"Out-of-range cron hours: {hour_f!r}")
    else:
        raise PolicyError(f"Unsupported cron hour field: {hour_f!r}")
    if not hours:
        raise PolicyError(f"Empty cron hour schedule: {cron_expr!r}")
    if len(hours) == 1:
        return 24.0
    gaps = [hours[i + 1] - hours[i] for i in range(len(hours) - 1)]
    gaps.append(24 - hours[-1] + hours[0])
    return float(max(gaps))


def _strip_yaml_comment(line: str) -> str:
    """Strip unquoted YAML comments (# ...) from a single line."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if ch == '"' and (i == 0 or line[i - 1] != "\\"):
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in (" ", "\t"):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_yaml_flow(inner: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    in_s = False
    in_d = False
    depth = 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "'" and not in_d:
            in_s = not in_s
            cur.append(ch)
        elif ch == '"' and not in_s and (i == 0 or inner[i - 1] != "\\"):
            in_d = not in_d
            cur.append(ch)
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
                cur.append(ch)
            elif ch in "]}":
                depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _find_yaml_key_colon(content: str) -> int:
    in_s = False
    in_d = False
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or content[i - 1] != "\\"):
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if i + 1 == n or content[i + 1] in (" ", "\t"):
                return i
        i += 1
    return -1


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s or s in ("null", "Null", "NULL", "~"):
        return None
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return json.loads(s)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(x) for x in _split_yaml_flow(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out_m: dict[str, Any] = {}
        for part in _split_yaml_flow(inner):
            cidx = _find_yaml_key_colon(part)
            if cidx <= 0:
                raise PolicyError(f"Malformed inline YAML mapping item: {part!r}")
            k = str(_parse_yaml_scalar(part[:cidx].strip()))
            v = _parse_yaml_scalar(part[cidx + 1 :].strip())
            out_m[k] = v
        return out_m
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def parse_yaml_document(text: str, *, label: str = "workflow.yml") -> dict[str, Any]:
    """
    Strict zero-dependency YAML parser for GitHub Actions workflows.
    Ignores comments, handles block scalars (| / >), nested mappings, sequences, and flow syntax.
    """
    raw_lines = text.splitlines()
    n_lines = len(raw_lines)

    def _next_significant(idx: int) -> tuple[int, int, str] | None:
        while idx < n_lines:
            raw = raw_lines[idx]
            if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
                raise PolicyError(f"{label}:{idx + 1}: tabs forbidden in YAML indentation")
            stripped = _strip_yaml_comment(raw)
            if stripped.strip():
                indent = len(stripped) - len(stripped.lstrip(" "))
                return idx, indent, stripped[indent:]
            idx += 1
        return None

    def _consume_block_scalar(start_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        idx = start_idx
        block_lines: list[str] = []
        block_indent: int | None = None
        while idx < n_lines:
            ln = raw_lines[idx]
            if not ln.strip():
                block_lines.append("")
                idx += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            cut = min(block_indent, ind)
            block_lines.append(ln[cut:])
            idx += 1
        while block_lines and block_lines[-1] == "":
            block_lines.pop()
        joined = "\n".join(block_lines)
        if style.startswith(">"):
            joined = " ".join(x.strip() for x in block_lines if x.strip())
        return joined, idx

    def _parse_block(idx: int, expected_indent: int) -> tuple[Any, int]:
        first = _next_significant(idx)
        if first is None:
            return None, n_lines
        f_idx, f_ind, f_content = first
        if f_ind < expected_indent:
            return None, f_idx
        if f_content == "-" or f_content.startswith("- "):
            return _parse_sequence(f_idx, f_ind)
        return _parse_mapping(f_idx, f_ind)

    def _parse_sequence(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while True:
            nxt = _next_significant(idx)
            if nxt is None:
                return items, n_lines
            l_idx, ind, content = nxt
            if ind < seq_indent:
                return items, l_idx
            if ind > seq_indent or not (content == "-" or content.startswith("- ")):
                raise PolicyError(f"{label}:{l_idx + 1}: unexpected sequence indentation/item {content!r}")
            rest = content[2:].lstrip(" ") if content.startswith("- ") else ""
            if not rest:
                sub = _next_significant(l_idx + 1)
                if sub is None or sub[1] <= seq_indent:
                    items.append(None)
                    idx = l_idx + 1
                else:
                    val, idx = _parse_block(sub[0], sub[1])
                    items.append(val)
                continue
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                val, idx = _consume_block_scalar(l_idx + 1, seq_indent, rest)
                items.append(val)
                continue
            cidx = _find_yaml_key_colon(rest)
            if cidx > 0:
                item_indent = seq_indent + (len(content) - len(rest))
                k = str(_parse_yaml_scalar(rest[:cidx].strip()))
                val_raw = rest[cidx + 1 :].strip()
                item_map: dict[str, Any] = {}
                if val_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, idx = _consume_block_scalar(l_idx + 1, item_indent, val_raw)
                    item_map[k] = val
                elif val_raw:
                    item_map[k] = _parse_yaml_scalar(val_raw)
                    idx = l_idx + 1
                else:
                    sub = _next_significant(l_idx + 1)
                    if sub is None or sub[1] <= item_indent:
                        item_map[k] = None
                        idx = l_idx + 1
                    else:
                        item_map[k], idx = _parse_block(sub[0], sub[1])
                # Parse additional sibling keys belonging to this sequence item's mapping
                while True:
                    sib = _next_significant(idx)
                    if sib is None or sib[1] < item_indent:
                        break
                    if sib[1] > item_indent:
                        raise PolicyError(f"{label}:{sib[0] + 1}: unexpected indent inside sequence mapping")
                    if sib[2] == "-" or sib[2].startswith("- "):
                        break
                    extra, idx = _parse_mapping(sib[0], item_indent)
                    item_map.update(extra)
                    break
                items.append(item_map)
            else:
                items.append(_parse_yaml_scalar(rest))
                idx = l_idx + 1

    def _parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        out: dict[str, Any] = {}
        while True:
            nxt = _next_significant(idx)
            if nxt is None:
                return out, n_lines
            l_idx, ind, content = nxt
            if ind < map_indent:
                return out, l_idx
            if ind > map_indent:
                raise PolicyError(f"{label}:{l_idx + 1}: unexpected mapping indentation: {content!r}")
            if content == "-" or content.startswith("- "):
                return out, l_idx
            cidx = _find_yaml_key_colon(content)
            if cidx <= 0:
                raise PolicyError(f"{label}:{l_idx + 1}: expected YAML mapping key: {content!r}")
            k = str(_parse_yaml_scalar(content[:cidx].strip()))
            if k in out:
                raise PolicyError(f"{label}:{l_idx + 1}: duplicate YAML key {k!r}")
            val_raw = content[cidx + 1 :].strip()
            if val_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                val, idx = _consume_block_scalar(l_idx + 1, map_indent, val_raw)
                out[k] = val
            elif val_raw:
                out[k] = _parse_yaml_scalar(val_raw)
                idx = l_idx + 1
            else:
                sub = _next_significant(l_idx + 1)
                if sub is None or sub[1] <= map_indent:
                    out[k] = None
                    idx = l_idx + 1
                else:
                    val, idx = _parse_block(sub[0], sub[1])
                    out[k] = val

    doc, _ = _parse_block(0, 0)
    if not isinstance(doc, dict):
        raise PolicyError(f"{label}: YAML root must be a mapping")
    return doc


def _iter_workflow_steps(doc: dict[str, Any], *, label: str) -> list[dict[str, Any]]:
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise PolicyError(f"{label}: missing non-empty top-level jobs mapping")
    steps_all: list[dict[str, Any]] = []
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            raise PolicyError(f"{label}: job {jname!r} must be a mapping")
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            raise PolicyError(f"{label}: job {jname!r} missing non-empty steps list")
        for st in steps:
            if isinstance(st, dict):
                steps_all.append(st)
    return steps_all


def _assert_exact_workflow_permissions(
    doc: dict[str, Any],
    *,
    expected_perms: dict[str, str],
    label: str,
) -> None:
    """Enforce exact top-level permissions AND forbid any job-level permission escalation."""
    top_perms = doc.get("permissions")
    if not isinstance(top_perms, dict) or top_perms != expected_perms:
        raise PolicyError(f"{label}: top-level permissions must equal {expected_perms!r}, got {top_perms!r}")
    for jname, job in (doc.get("jobs") or {}).items():
        if isinstance(job, dict) and "permissions" in job:
            jperms = job["permissions"]
            if not isinstance(jperms, dict):
                raise PolicyError(f"{label}: job {jname!r} permissions must be a mapping, got {jperms!r}")
            for pk, pv in jperms.items():
                if expected_perms.get(pk) != pv:
                    raise PolicyError(
                        f"{label}: job {jname!r} permission escalation/mismatch {pk!r}: {pv!r} (allowed: {expected_perms!r})"
                    )


def _validate_three_workflows_content(
    freshness_text: str,
    downgrade_text: str,
    deploy_l3_text: str,
    *,
    max_cron_hours: int,
) -> None:
    """Structurally parse YAML and validate all security/trigger/concurrency/permission invariants of the 3 Phase 3.3 workflows."""
    # 1. freshness-monitor.yml: <= max_cron_hours active schedule + 100% read-only
    fm = parse_yaml_document(freshness_text, label="freshness-monitor.yml")
    if fm.get("name") != "RedCrag Freshness Monitor":
        raise PolicyError(f"freshness-monitor.yml name must be 'RedCrag Freshness Monitor', got {fm.get('name')!r}")
    fm_on = fm.get("on")
    if not isinstance(fm_on, dict) or set(fm_on.keys()) != {"schedule", "workflow_dispatch"}:
        raise PolicyError(f"freshness-monitor.yml must declare exact triggers {{schedule, workflow_dispatch}}, got {list(fm_on.keys()) if isinstance(fm_on, dict) else fm_on!r}")
    sched = fm_on.get("schedule")
    if not isinstance(sched, list) or not sched:
        raise PolicyError("freshness-monitor.yml missing active on.schedule list")
    intervals: list[float] = []
    for idx_s, s_item in enumerate(sched):
        if not isinstance(s_item, dict) or not isinstance(s_item.get("cron"), str) or not s_item["cron"].strip():
            raise PolicyError(f"freshness-monitor.yml on.schedule[{idx_s}] missing string cron expression")
        intervals.append(_parse_cron_max_interval_hours(s_item["cron"]))
    if max(intervals) > float(max_cron_hours) or max(intervals) > 2.0:
        raise PolicyError(
            f"freshness-monitor.yml max cron interval {max(intervals)}h exceeds authorized max {max_cron_hours}h (hard cap 2h)"
        )

    _assert_exact_workflow_permissions(
        fm,
        expected_perms={"contents": "read", "actions": "read"},
        label="freshness-monitor.yml",
    )

    fm_steps = _iter_workflow_steps(fm, label="freshness-monitor.yml")
    saw_hb_upload = False
    saw_dr_upload = False
    for st in fm_steps:
        uses = str(st.get("uses") or "")
        if uses.startswith("actions/deploy-pages") or uses.startswith("actions/upload-pages-artifact"):
            raise PolicyError(f"freshness-monitor.yml MUST NOT invoke Pages deploy action: {uses!r}")
        run_txt = str(st.get("run") or "")
        for rln in run_txt.splitlines():
            clean_ln = rln.split("#", 1)[0]
            if re.search(r"\bgit\s+push\b", clean_ln):
                raise PolicyError("freshness-monitor.yml MUST NOT invoke git push")
        if uses.startswith("actions/upload-artifact"):
            w = st.get("with") or {}
            aname = str(w.get("name") or "")
            ret = w.get("retention-days")
            if aname.startswith("probe-heartbeat-run-") and ret == 45:
                saw_hb_upload = True
            if aname.startswith("drift-report-run-") and ret == 45:
                saw_dr_upload = True
    if not (saw_hb_upload and saw_dr_upload):
        raise PolicyError("freshness-monitor.yml must upload both probe-heartbeat-run-* and drift-report-run-* with retention-days: 45")

    # 2. apply-stale-downgrade.yml: exact workflow_run [completed], shared concurrency lock, exact permissions, OIDC deploy, 4-phase script
    dg = parse_yaml_document(downgrade_text, label="apply-stale-downgrade.yml")
    dg_on = dg.get("on")
    if not isinstance(dg_on, dict) or set(dg_on.keys()) != {"workflow_run"}:
        raise PolicyError(f"apply-stale-downgrade.yml must trigger ONLY on workflow_run, got {list(dg_on.keys()) if isinstance(dg_on, dict) else dg_on!r}")
    wr = dg_on.get("workflow_run")
    if not isinstance(wr, dict):
        raise PolicyError("apply-stale-downgrade.yml must trigger on on.workflow_run")
    if wr.get("workflows") != ["RedCrag Freshness Monitor"]:
        raise PolicyError(f"apply-stale-downgrade.yml workflow_run.workflows must equal ['RedCrag Freshness Monitor'], got {wr.get('workflows')!r}")
    if wr.get("types") != ["completed"]:
        raise PolicyError(f"apply-stale-downgrade.yml workflow_run.types must equal ['completed'], got {wr.get('types')!r}")
    if wr.get("branches") != ["main"]:
        raise PolicyError(f"apply-stale-downgrade.yml workflow_run.branches must equal ['main'], got {wr.get('branches')!r}")
    dg_conc = dg.get("concurrency")
    if not isinstance(dg_conc, dict) or dg_conc.get("group") != "redcrag-pages-deploy" or dg_conc.get("cancel-in-progress") is not False:
        raise PolicyError("apply-stale-downgrade.yml must declare concurrency group redcrag-pages-deploy with cancel-in-progress: false")
    _assert_exact_workflow_permissions(
        dg,
        expected_perms={"contents": "write", "pages": "write", "id-token": "write", "actions": "read"},
        label="apply-stale-downgrade.yml",
    )
    dg_steps = _iter_workflow_steps(dg, label="apply-stale-downgrade.yml")
    dg_uses = [str(st.get("uses") or "") for st in dg_steps]
    dg_runs = "\n".join(str(st.get("run") or "") for st in dg_steps)
    if not any(u.startswith("actions/upload-pages-artifact") for u in dg_uses) or not any(u.startswith("actions/deploy-pages") for u in dg_uses):
        raise PolicyError("apply-stale-downgrade.yml must deploy via official actions/upload-pages-artifact + actions/deploy-pages")
    for req_phase in ("prepare-pending", "rebuild-stale-site", "verify-readback", "confirm-settled"):
        if "apply_stale_downgrade.py" not in dg_runs or req_phase not in dg_runs:
            raise PolicyError(f"apply-stale-downgrade.yml missing apply_stale_downgrade.py phase {req_phase!r}")

    # 3. deploy-l3-pages.yml: exact workflow_dispatch + required inputs, shared concurrency lock, exact permissions, explicit refs/heads/gh-pages, env-safe inputs, OIDC deploy
    dl = parse_yaml_document(deploy_l3_text, label="deploy-l3-pages.yml")
    dl_on = dl.get("on")
    if not isinstance(dl_on, dict) or set(dl_on.keys()) != {"workflow_dispatch"}:
        raise PolicyError(f"deploy-l3-pages.yml must trigger ONLY on workflow_dispatch, got {list(dl_on.keys()) if isinstance(dl_on, dict) else dl_on!r}")
    wd = dl_on.get("workflow_dispatch")
    wd_inputs = wd.get("inputs") if isinstance(wd, dict) else None
    if not isinstance(wd_inputs, dict) or set(wd_inputs.keys()) != {"gh_pages_commit_sha", "deploy_reason", "dispatch_nonce"}:
        raise PolicyError("deploy-l3-pages.yml must declare exact workflow_dispatch inputs {gh_pages_commit_sha, deploy_reason, dispatch_nonce}")
    for inp_k in ("gh_pages_commit_sha", "deploy_reason", "dispatch_nonce"):
        inp_def = wd_inputs.get(inp_k)
        if not isinstance(inp_def, dict) or inp_def.get("required") is not True:
            raise PolicyError(f"deploy-l3-pages.yml workflow_dispatch input {inp_k!r} must be declared with required: true")
    dl_conc = dl.get("concurrency")
    if not isinstance(dl_conc, dict) or dl_conc.get("group") != "redcrag-pages-deploy" or dl_conc.get("cancel-in-progress") is not False:
        raise PolicyError("deploy-l3-pages.yml must share concurrency group redcrag-pages-deploy with cancel-in-progress: false")
    _assert_exact_workflow_permissions(
        dl,
        expected_perms={"contents": "read", "pages": "write", "id-token": "write"},
        label="deploy-l3-pages.yml",
    )
    dl_steps = _iter_workflow_steps(dl, label="deploy-l3-pages.yml")
    dl_uses = [str(st.get("uses") or "") for st in dl_steps]
    if not any(u.startswith("actions/upload-pages-artifact") for u in dl_uses) or not any(u.startswith("actions/deploy-pages") for u in dl_uses):
        raise PolicyError("deploy-l3-pages.yml must deploy via official actions/upload-pages-artifact + actions/deploy-pages")
    has_explicit_gh_pages_ref = any(
        str(st.get("uses") or "").startswith("actions/checkout")
        and isinstance(st.get("with"), dict)
        and st["with"].get("ref") == "refs/heads/gh-pages"
        for st in dl_steps
    )
    if not has_explicit_gh_pages_ref:
        raise PolicyError("deploy-l3-pages.yml must checkout explicit ref: refs/heads/gh-pages")
    for st in dl_steps:
        run_txt = str(st.get("run") or "")
        if "${{ inputs." in run_txt or "${{inputs." in run_txt:
            raise PolicyError("deploy-l3-pages.yml must pass workflow_dispatch inputs via env:, never raw interpolation in run:")


def verify_three_party_receipt_strict(
    receipt_bytes: bytes,
    *,
    expected_stage: str,
    required_artifacts: dict[str, str],
    required_present_artifacts: set[str] | frozenset[str] = frozenset(),
    label: str = "review_receipt",
) -> dict[str, str]:
    """
    Strict fail-closed parser for RedCrag three-party review receipts:
    verifies exact H2 formal section order, zero code fences inside formal tables,
    all 3 engines (WorkBuddy, Cursor, Codex) == PASS with exit code 0, and exact 64-hex
    SHA-256 bindings for every required artifact.
    """
    text = receipt_bytes.decode("utf-8", errors="strict")
    lines = text.splitlines()
    stage_val = None
    verdict_val = None
    in_fence = False
    sections: list[tuple[str, list[str], bool]] = []
    cur_h2: str | None = None
    cur_lines: list[str] = []
    cur_has_fence = False

    for ln in lines:
        s = ln.strip()
        if s.startswith("```"):
            in_fence = not in_fence
            if cur_h2 is not None:
                cur_has_fence = True
            continue
        if not in_fence and s.startswith("## "):
            if cur_h2 is not None:
                sections.append((cur_h2, cur_lines, cur_has_fence))
            cur_h2 = s[3:].strip()
            cur_lines = []
            cur_has_fence = False
            continue
        if cur_h2 is not None:
            cur_lines.append(ln)
        elif not in_fence:
            m_st = re.fullmatch(r"-\s+\*\*审查阶段\*\*:\s+`([^`]+)`", s)
            if m_st:
                stage_val = m_st.group(1)
            m_vd = re.fullmatch(r"-\s+\*\*最终判定\*\*:\s+`([^`]+)`", s)
            if m_vd:
                verdict_val = m_vd.group(1)
    if cur_h2 is not None:
        sections.append((cur_h2, cur_lines, cur_has_fence))

    if stage_val != expected_stage:
        raise PolicyError(f"[{label}] expected 审查阶段 `{expected_stage}`, got {stage_val!r}")
    if verdict_val != "PASS":
        raise PolicyError(f"[{label}] expected 最终判定 `PASS`, got {verdict_val!r}")
    headings = [h for h, _, _ in sections]
    if len(headings) < 2 or headings[0] != "送审对象与指纹绑定" or headings[1] != "各引擎结果汇总":
        raise PolicyError(f"[{label}] unexpected formal H2 section order: {headings[:4]!r}")
    _, art_lines, art_fence = sections[0]
    _, eng_lines, eng_fence = sections[1]
    if art_fence or eng_fence:
        raise PolicyError(f"[{label}] code fences prohibited inside formal receipt sections")

    def _parse_tbl(tbl_lines: list[str], expected_cols: int, sec_name: str) -> tuple[list[str], list[list[str]]]:
        non_empty = [x.strip() for x in tbl_lines if x.strip()]
        if len(non_empty) < 3:
            raise PolicyError(f"[{label}] malformed table in {sec_name}")
        rows_raw = []
        for row_s in non_empty:
            if not (row_s.startswith("|") and row_s.endswith("|")):
                raise PolicyError(f"[{label}] non-table line in {sec_name}: {row_s!r}")
            cells = [c.strip() for c in row_s.strip("|").split("|")]
            if len(cells) != expected_cols:
                raise PolicyError(f"[{label}] expected {expected_cols} cols in {sec_name}, got {len(cells)}")
            rows_raw.append(cells)
        if not all(re.fullmatch(r":?-{3,}:?", c) for c in rows_raw[1]):
            raise PolicyError(f"[{label}] invalid separator row in {sec_name}")
        return rows_raw[0], rows_raw[2:]

    eng_hdr, eng_rows = _parse_tbl(eng_lines, 6, "各引擎结果汇总")
    if eng_hdr[0] != "引擎" or eng_hdr[2] != "状态" or eng_hdr[4] != "退出码" or len(eng_rows) != 3:
        raise PolicyError(f"[{label}] invalid 3-engine summary table header/count")
    eng_states: dict[str, tuple[str, str]] = {}
    for eng, mode_col, st_col, elapsed_col, rc_col, note_col in eng_rows:
        if eng not in {"WorkBuddy", "Cursor", "Codex"} or eng in eng_states:
            raise PolicyError(f"[{label}] unknown/duplicate engine row: {eng!r}")
        if not mode_col or not elapsed_col or not note_col:
            raise PolicyError(f"[{label}] empty metadata cell for engine {eng}")
        m_s = re.fullmatch(r"`([A-Z_]+)`", st_col)
        m_r = re.fullmatch(r"`([0-9]+|-)`", rc_col)
        if not m_s or not m_r:
            raise PolicyError(f"[{label}] malformed status/exit cell for {eng}")
        eng_states[eng] = (m_s.group(1), m_r.group(1))
    for eng in ("WorkBuddy", "Cursor", "Codex"):
        if eng_states.get(eng) != ("PASS", "0"):
            raise PolicyError(f"[{label}] engine {eng} must be PASS/0, got {eng_states.get(eng)!r}")

    art_hdr, art_rows = _parse_tbl(art_lines, 2, "送审对象与指纹绑定")
    if art_hdr != ["文件路径", "SHA-256"]:
        raise PolicyError(f"[{label}] invalid artifact binding header: {art_hdr!r}")
    bound_map: dict[str, str] = {}
    for p_col, d_col in art_rows:
        m_p = re.fullmatch(r"`([^`]+)`", p_col)
        m_d = re.fullmatch(r"`([0-9a-f]{64})`", d_col)
        if not m_p or not m_d:
            raise PolicyError(f"[{label}] malformed artifact binding row: {p_col!r} | {d_col!r}")
        if m_p.group(1) in bound_map:
            raise PolicyError(f"[{label}] duplicate bound artifact {m_p.group(1)!r}")
        bound_map[m_p.group(1)] = m_d.group(1)
    for rel, exp_sha in required_artifacts.items():
        if bound_map.get(rel) != exp_sha:
            raise PolicyError(f"[{label}] missing or mismatched SHA-256 binding for {rel}: got={bound_map.get(rel)!r} exp={exp_sha!r}")
    for rel_p in sorted(required_present_artifacts):
        if rel_p not in bound_map or not re.fullmatch(r"[0-9a-f]{64}", bound_map[rel_p]):
            raise PolicyError(f"[{label}] missing required M1 receipt artifact binding for {rel_p!r}")
    return bound_map


def validate_phase33_promotion_manifest(
    manifest_obj: dict[str, Any],
    *,
    repo_root: Path,
    pub_der: bytes,
    expected_pubkey_sha256: str,
) -> dict[str, Any]:
    """Validate founder-signed Phase 3.3 promotion manifest (fail-closed on |P|==0, M1 receipt, evidence cross-binding, or any tamper)."""
    if not isinstance(manifest_obj, dict):
        raise PolicyError("Missing phase33-promotion-manifest.json object")
    if manifest_obj.get("schema_version") != "redcrag-phase33-promotion-manifest/1.0":
        raise PolicyError(f"Invalid phase33-promotion-manifest schema_version: {manifest_obj.get('schema_version')!r}")
    if manifest_obj.get("approved_by") != "zhangbin":
        raise PolicyError("phase33-promotion-manifest.approved_by must be 'zhangbin'")
    parse_iso8601_utc(manifest_obj.get("approved_at_utc"))

    # Bind frozen archive manifest + both v1.7.0 and v1.8.0 constitutions on disk
    for path_key, sha_key, expected_rel in (
        ("prework_frozen_archive_path", "prework_frozen_archive_sha256", "reports/redcrag-series/batch-03-ratings/prework-frozen-archive-sha256.json"),
        ("constitution_v17_path", "constitution_v17_sha256", "docs/红岩-项目宪法-v1.7.0.md"),
        ("constitution_v18_path", "constitution_v18_sha256", "docs/红岩-项目宪法-v1.8.0.md"),
    ):
        if manifest_obj.get(path_key) != expected_rel:
            raise PolicyError(f"phase33-promotion-manifest.{path_key} must be {expected_rel!r}")
        disk_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, expected_rel))
        if manifest_obj.get(sha_key) != disk_sha:
            raise PolicyError(f"phase33-promotion-manifest.{sha_key} mismatch vs disk {expected_rel}")

    if manifest_obj.get("extended_reviews_regex") != PHASE33_REVIEWS_REGEX:
        raise PolicyError("phase33-promotion-manifest.extended_reviews_regex mismatch")

    # Mandatory independent M1 post-build 3/3 PASS review receipt strict verification (3 engines + M1 artifact hashes!)
    m1_rcpt_path = str(manifest_obj.get("m1_postbuild_receipt_path") or "")
    m1_rcpt_sha = str(manifest_obj.get("m1_postbuild_receipt_sha256") or "")
    if not m1_rcpt_path or not re.fullmatch(PHASE33_REVIEWS_REGEX, m1_rcpt_path):
        raise PolicyError(
            f"phase33-promotion-manifest.m1_postbuild_receipt_path required and must match PHASE33_REVIEWS_REGEX, got {m1_rcpt_path!r}"
        )
    if not re.fullmatch(r"[0-9a-f]{64}", m1_rcpt_sha):
        raise PolicyError(f"phase33-promotion-manifest.m1_postbuild_receipt_sha256 must be 64-hex, got {m1_rcpt_sha!r}")
    m1_rcpt_bytes = read_bytes_dirfd_from_root(repo_root, m1_rcpt_path)
    if sha256_hex(m1_rcpt_bytes) != m1_rcpt_sha:
        raise PolicyError(f"phase33-promotion-manifest.m1_postbuild_receipt_sha256 mismatch vs disk {m1_rcpt_path}")

    promoted_slugs = manifest_obj.get("promoted_slugs")
    if not isinstance(promoted_slugs, list) or not (1 <= len(promoted_slugs) <= 6):
        raise PolicyError("phase33-promotion-manifest.promoted_slugs must be a non-empty list of 1..6 slugs (|P|==0 aborts to p0_archive)")
    if len(set(promoted_slugs)) != len(promoted_slugs):
        raise PolicyError("phase33-promotion-manifest.promoted_slugs contains duplicate slugs")
    bad_slugs = set(promoted_slugs) - PHASE33_ALLOWED_PROMOTION_SLUGS
    if bad_slugs:
        raise PolicyError(f"phase33-promotion-manifest contains non-whitelisted promotion slugs: {sorted(bad_slugs)}")

    promotions = manifest_obj.get("promotions")
    if not isinstance(promotions, dict) or set(promotions.keys()) != set(promoted_slugs):
        raise PolicyError("phase33-promotion-manifest.promotions keys must match promoted_slugs exactly")

    # Verify M1 receipt formally: 3/3 PASS (WorkBuddy/Cursor/Codex exit 0) AND binds FULL M1 deliverable set:
    # dual constitutions, v3.7 plan, passed pre-build receipt, PROTOCOL.md, all 3 workflows, all 10 M1 scripts,
    # all non-fzf promoted evidence files, PLUS required presence of M1 site-deploy-manifest & p1-probe-targets!
    prebuild_rcpt_rel = "docs/reviews/2026-12-01-redcrag-v3-phase32-to-33-p1-stars-prebuild-r10.md"
    prebuild_rcpt_bytes = read_bytes_dirfd_from_root(repo_root, prebuild_rcpt_rel)
    verify_three_party_receipt_strict(
        prebuild_rcpt_bytes,
        expected_stage="pre-build",
        required_artifacts={
            "docs/红岩-项目宪法-v1.8.0.md": str(manifest_obj["constitution_v18_sha256"]),
            "docs/plans/2026-12-01-redcrag-v3-phase33-p1-stars-plan.md": sha256_hex(
                read_bytes_dirfd_from_root(repo_root, "docs/plans/2026-12-01-redcrag-v3-phase33-p1-stars-plan.md")
            ),
        },
        label=prebuild_rcpt_rel,
    )
    m1_required_artifacts: dict[str, str] = {
        "docs/红岩-项目宪法-v1.7.0.md": str(manifest_obj["constitution_v17_sha256"]),
        "docs/红岩-项目宪法-v1.8.0.md": str(manifest_obj["constitution_v18_sha256"]),
        "docs/plans/2026-12-01-redcrag-v3-phase33-p1-stars-plan.md": sha256_hex(
            read_bytes_dirfd_from_root(repo_root, "docs/plans/2026-12-01-redcrag-v3-phase33-p1-stars-plan.md")
        ),
        prebuild_rcpt_rel: sha256_hex(prebuild_rcpt_bytes),
        "interop/redcrag/PROTOCOL.md": sha256_hex(read_bytes_dirfd_from_root(repo_root, "interop/redcrag/PROTOCOL.md")),
    }
    for wf_p in PHASE33_WORKFLOW_PATHS:
        ws_wf_p = f"interop/redcrag/{wf_p}"
        m1_required_artifacts[ws_wf_p] = sha256_hex(read_bytes_dirfd_from_root(repo_root, ws_wf_p))
    for m1_script_rel in (
        "interop/redcrag/scripts/rating_policy_v12.py",
        "interop/redcrag/scripts/validate_and_sync_ratings.py",
        "interop/redcrag/scripts/check_freshness.py",
        "interop/redcrag/scripts/apply_stale_downgrade.py",
        "interop/redcrag/scripts/render_badge.py",
        "interop/redcrag/scripts/render_project_page.py",
        "interop/redcrag/scripts/export_signing_payloads.py",
        "interop/redcrag/scripts/isolated_container_audit.py",
        "interop/redcrag/scripts/run_phase33_container_audits.py",
        "scripts/redcrag_l3_verify_and_stage.py",
    ):
        m1_required_artifacts[m1_script_rel] = sha256_hex(read_bytes_dirfd_from_root(repo_root, m1_script_rel))
    for slug in promoted_slugs:
        ev_rel_m1 = canonical_phase33_evidence_relpath(slug)
        if slug != "fzf":
            m1_required_artifacts[ev_rel_m1] = sha256_hex(read_bytes_dirfd_from_root(repo_root, ev_rel_m1))
    if isinstance(manifest_obj.get("m1_site_deploy_manifest_sha256"), str):
        m1_required_artifacts["design/redcrag-brand-and-site/site-deploy-manifest.json"] = manifest_obj["m1_site_deploy_manifest_sha256"]
    if isinstance(manifest_obj.get("m1_probe_targets_sha256"), str):
        m1_required_artifacts[PHASE33_PROBE_TARGETS_REPO_REL] = manifest_obj["m1_probe_targets_sha256"]
    verify_three_party_receipt_strict(
        m1_rcpt_bytes,
        expected_stage="post-build",
        required_artifacts=m1_required_artifacts,
        required_present_artifacts={
            "design/redcrag-brand-and-site/site-deploy-manifest.json",
            PHASE33_PROBE_TARGETS_REPO_REL,
        },
        label=m1_rcpt_path,
    )

    import isolated_container_audit as _ica

    for slug in promoted_slugs:
        entry = promotions[slug]
        if not isinstance(entry, dict):
            raise PolicyError(f"Invalid promotion entry for {slug!r}")
        for k in (
            "repo",
            "pinned_commit_sha",
            "old_p0_id",
            "old_canonical_record_sha256",
            "old_record_json_sha256",
            "old_fdo_header_json_sha256",
            "new_p1_id",
            "container_evidence_path",
            "container_evidence_sha256",
        ):
            if not isinstance(entry.get(k), str) or not entry[k].strip():
                raise PolicyError(f"Promotion entry [{slug}] missing field {k}")
        if not re.fullmatch(r"[0-9a-f]{40}", entry["pinned_commit_sha"]):
            raise PolicyError(f"Promotion entry [{slug}] invalid 40-hex pinned_commit_sha")
        if not SAFE_FDO_COMPONENT_RE.fullmatch(entry["old_p0_id"]) or not SAFE_FDO_COMPONENT_RE.fullmatch(entry["new_p1_id"]):
            raise PolicyError(f"Promotion entry [{slug}] invalid old_p0_id/new_p1_id")
        if entry["old_p0_id"] == entry["new_p1_id"]:
            raise PolicyError(f"Promotion entry [{slug}] new_p1_id must differ from old_p0_id")
        for sha_k in ("old_canonical_record_sha256", "old_record_json_sha256", "old_fdo_header_json_sha256", "container_evidence_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", entry[sha_k]):
                raise PolicyError(f"Promotion entry [{slug}] invalid 64-hex {sha_k}")

        # Enforce single canonical evidence file path per slug (fzf -> frozen batch-01; others -> v3-phase33-p1)
        exp_ev_rel = canonical_phase33_evidence_relpath(slug)
        if entry["container_evidence_path"] != exp_ev_rel:
            raise PolicyError(
                f"Promotion entry [{slug}] container_evidence_path must be canonical {exp_ev_rel!r}, got {entry['container_evidence_path']!r}"
            )
        ev_bytes = read_bytes_dirfd_from_root(repo_root, exp_ev_rel)
        ev_sha = sha256_hex(ev_bytes)
        if ev_sha != entry["container_evidence_sha256"]:
            raise PolicyError(f"Promotion entry [{slug}] container_evidence_sha256 mismatch vs disk")
        ev_obj = loads_strict_json(ev_bytes.decode("utf-8"), label=exp_ev_rel)
        if slug != "fzf" and ev_obj.get("evidence_schema_version") != "redcrag-container-evidence/2.0":
            raise PolicyError(
                f"Promotion entry [{slug}] requires evidence_schema_version=='redcrag-container-evidence/2.0', got {ev_obj.get('evidence_schema_version')!r}"
            )
        if ev_obj.get("repo") != entry["repo"] or ev_obj.get("sha") != entry["pinned_commit_sha"]:
            raise PolicyError(
                f"Promotion entry [{slug}] evidence repo/sha mismatch: "
                f"({ev_obj.get('repo')!r}, {ev_obj.get('sha')!r}) != ({entry['repo']!r}, {entry['pinned_commit_sha']!r})"
            )
        scored = _ica.score_container_evidence(ev_obj)
        if not scored.get("all_dimensions_complete") or scored.get("computed_candidate_stars") not in {1, 2, 3, 4, 5}:
            raise PolicyError(
                f"Promotion entry [{slug}] fails 4/4 recomputed eligibility on {exp_ev_rel}: "
                f"complete={scored.get('all_dimensions_complete')} stars={scored.get('computed_candidate_stars')}"
            )

    if notary_pubkey_spki_sha256(pub_der) != expected_pubkey_sha256:
        raise PolicyError("--notary-pubkey-der does not match --expected-notary-pubkey-sha256")
    unsigned = {k: v for k, v in manifest_obj.items() if k != "founder_ed25519_signature_b64"}
    digest = sha256_hex(canonical_json_bytes(unsigned)).encode("utf-8")
    if not verify_openssl_ed25519(digest, str(manifest_obj.get("founder_ed25519_signature_b64", "")), pub_der):
        raise PolicyError("Invalid founder_ed25519_signature_b64 on phase33-promotion-manifest.json")
    return manifest_obj


def validate_live_monitoring_attestation(
    attestation_obj: dict[str, Any],
    *,
    repo_root: Path,
    interop_root: Path,
    monitoring_git_dir: Path,
    pub_der: bytes,
    expected_pubkey_sha256: str,
    publish_target: str | None = None,
    archive_members: dict[str, bytes] | None = None,
    inventory: dict[str, Any] | None = None,
    promoted_slugs: set[str] | frozenset[str] | None = None,
) -> None:
    if not isinstance(attestation_obj, dict):
        raise PolicyError("Missing live_monitoring_attestation JSON object")

    # 1. Hard-reject legacy v1.5 waiver and unbuilt dynamic_edge_resolver
    mode = attestation_obj.get("p1_staleness_enforcement_mode")
    if mode in {"dynamic_edge_resolver", "static_l3_with_founder_signed_waiver"}:
        raise PolicyError(f"Deprecated/forbidden p1_staleness_enforcement_mode: {mode!r}")
    if mode != "static_github_actions_6h_sla":
        raise PolicyError(f"Invalid p1_staleness_enforcement_mode: {mode!r} (expected 'static_github_actions_6h_sla')")
    if "constitutional_waiver" in attestation_obj:
        raise PolicyError("Legacy v1.5 constitutional_waiver is forbidden under Constitution v1.8.0")
    if attestation_obj.get("signing_payload_version") != "redcrag-monitoring-attestation/2.0":
        raise PolicyError(
            f"Invalid live_monitoring_attestation.signing_payload_version: {attestation_obj.get('signing_payload_version')!r}"
        )

    ws_wf = attestation_obj.get("workspace_workflow_path")
    pub_wf = attestation_obj.get("published_workflow_path")
    if ws_wf != "interop/redcrag/.github/workflows/freshness-monitor.yml":
        raise PolicyError(f"Invalid workspace_workflow_path: {ws_wf!r}")
    if pub_wf != ".github/workflows/freshness-monitor.yml":
        raise PolicyError(f"Invalid published_workflow_path: {pub_wf!r}")
    wf_sha = str(attestation_obj.get("workflow_file_sha256", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", wf_sha):
        raise PolicyError("Invalid workflow_file_sha256")

    # 2. Validate governance_authorization (v2.0) + dual constitution SHA-256 + founder Ed25519 signature
    gov = attestation_obj.get("governance_authorization")
    if not isinstance(gov, dict):
        raise PolicyError("Missing governance_authorization object")
    if gov.get("schema_version") != "redcrag-governance-authorization/2.0":
        raise PolicyError(f"Invalid governance_authorization.schema_version: {gov.get('schema_version')!r}")
    if gov.get("approved_by") != "zhangbin":
        raise PolicyError("governance_authorization.approved_by must be 'zhangbin'")
    if gov.get("effective_status") != "APPROVED_AND_EFFECTIVE":
        raise PolicyError("governance_authorization.effective_status must be 'APPROVED_AND_EFFECTIVE'")
    if gov.get("effective_scope") != "GITHUB_ACTIONS_2H_CRON_6H_AUTO_STALE_AND_24H_REVOKE":
        raise PolicyError(f"Invalid governance_authorization.effective_scope: {gov.get('effective_scope')!r}")
    clauses = set(gov.get("governs_clauses") or [])
    if not REQUIRED_V18_GOVERNANCE_CLAUSES.issubset(clauses):
        raise PolicyError(f"governance_authorization.governs_clauses missing required clauses: {REQUIRED_V18_GOVERNANCE_CLAUSES}")
    parse_iso8601_utc(gov.get("approved_at_utc"))

    cron_max = gov.get("authorized_cron_max_interval_hours")
    if isinstance(cron_max, bool) or not isinstance(cron_max, int) or not (1 <= cron_max <= 2):
        raise PolicyError(f"authorized_cron_max_interval_hours must be int 1..2, got {cron_max!r}")
    sla_hrs = gov.get("authorized_static_stale_sla_hours")
    if isinstance(sla_hrs, bool) or not isinstance(sla_hrs, int) or not (1 <= sla_hrs <= 6):
        raise PolicyError(f"authorized_static_stale_sla_hours must be int 1..6, got {sla_hrs!r}")

    for path_k, sha_k, exp_rel in (
        ("constitution_v17_path", "constitution_v17_sha256", "docs/红岩-项目宪法-v1.7.0.md"),
        ("constitution_v18_path", "constitution_v18_sha256", "docs/红岩-项目宪法-v1.8.0.md"),
    ):
        if gov.get(path_k) != exp_rel:
            raise PolicyError(f"governance_authorization.{path_k} must be {exp_rel!r}")
        disk_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, exp_rel))
        if gov.get(sha_k) != disk_sha:
            raise PolicyError(f"governance_authorization.{sha_k} mismatch vs disk {exp_rel}")

    if notary_pubkey_spki_sha256(pub_der) != expected_pubkey_sha256:
        raise PolicyError("--notary-pubkey-der does not match --expected-notary-pubkey-sha256")
    gov_unsigned = {k: v for k, v in gov.items() if k != "founder_ed25519_signature_b64"}
    gov_digest = sha256_hex(canonical_json_bytes(gov_unsigned)).encode("utf-8")
    if not verify_openssl_ed25519(gov_digest, str(gov.get("founder_ed25519_signature_b64", "")), pub_der):
        raise PolicyError("Invalid founder_ed25519_signature_b64 on governance_authorization")

    # 3. Validate audited 6-repo probe_targets manifest (must bind real https://camo.githubusercontent.com/ URLs!)
    pt_rel = str(attestation_obj.get("probe_targets_path") or "")
    pt_sha = str(attestation_obj.get("probe_targets_sha256") or "")
    if pt_rel != PHASE33_PROBE_TARGETS_REPO_REL:
        raise PolicyError(f"live_monitoring_attestation.probe_targets_path must be {PHASE33_PROBE_TARGETS_REPO_REL!r}, got {pt_rel!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", pt_sha):
        raise PolicyError("live_monitoring_attestation.probe_targets_sha256 must be 64-hex")
    if publish_target == "github_main_repo":
        if archive_members is None or PHASE33_PROBE_TARGETS_INTEROP_REL not in archive_members:
            raise PolicyError(f"github_main_repo archive missing {PHASE33_PROBE_TARGETS_INTEROP_REL}")
        pt_bytes = archive_members[PHASE33_PROBE_TARGETS_INTEROP_REL]
    else:
        pt_bytes = read_bytes_dirfd_from_root(repo_root, pt_rel)
    if sha256_hex(pt_bytes) != pt_sha:
        raise PolicyError("live_monitoring_attestation.probe_targets_sha256 mismatch")
    pt_parsed = loads_strict_json(pt_bytes.decode("utf-8"), label=pt_rel)
    probe_targets_by_slug = validate_p1_probe_targets_doc(
        pt_parsed,
        require_bound_camo=True,
    )
    # Cross-check M1 bound probe targets origin & Camo URLs against M2 published-camo-inventory.json (ZERO conditional bypasses!)
    if inventory is not None:
        if not isinstance(inventory, dict):
            raise PolicyError("published-camo-inventory.json must be a JSON object")
        pt_origin = pt_parsed.get("site_origin")
        inv_origin = inventory.get("site_origin")
        if (
            not isinstance(pt_origin, str)
            or not isinstance(inv_origin, str)
            or not pt_origin.startswith("https://")
            or pt_origin.endswith("/")
            or pt_origin != inv_origin
        ):
            raise PolicyError(
                f"Mandatory raw origin cross-check failed: p1-probe-targets site_origin={pt_origin!r} vs published-camo-inventory site_origin={inv_origin!r}"
            )
        inv_entries = inventory.get("entries")
        if not isinstance(inv_entries, dict) or not inv_entries:
            raise PolicyError("published-camo-inventory.json must contain non-empty entries dict")
        check_slugs: set[str] = set()
        if promoted_slugs is not None:
            if not promoted_slugs:
                raise PolicyError("promoted_slugs cannot be empty under p1_live_monitored inventory cross-check")
            check_slugs.update(str(s) for s in promoted_slugs)
        for slug_i in inv_entries.keys():
            if str(slug_i) in probe_targets_by_slug:
                check_slugs.add(str(slug_i))
        if not check_slugs:
            raise PolicyError("published-camo-inventory.entries shares zero targets with M1 p1-probe-targets.json")
        for slug_c in sorted(check_slugs):
            if slug_c not in probe_targets_by_slug:
                raise PolicyError(f"Promoted slug {slug_c!r} missing from M1 p1-probe-targets.json")
            ent_i = inv_entries.get(slug_c)
            if not isinstance(ent_i, dict):
                raise PolicyError(f"Promoted slug {slug_c!r} missing from M2 published-camo-inventory.entries")
            raw_inv_c = ent_i.get("active_camo_urls")
            raw_pt_c = probe_targets_by_slug[slug_c].get("active_camo_urls")
            if (
                not isinstance(raw_inv_c, list)
                or not raw_inv_c
                or not all(isinstance(u, str) and u.startswith("https://camo.githubusercontent.com/") for u in raw_inv_c)
            ):
                raise PolicyError(
                    f"M2 published-camo-inventory[{slug_c}].active_camo_urls must be a non-empty list of https://camo.githubusercontent.com/ URLs"
                )
            if (
                not isinstance(raw_pt_c, list)
                or not raw_pt_c
                or not all(isinstance(u, str) and u.startswith("https://camo.githubusercontent.com/") for u in raw_pt_c)
            ):
                raise PolicyError(
                    f"M1 p1-probe-targets[{slug_c}].active_camo_urls must be a non-empty list of https://camo.githubusercontent.com/ URLs"
                )
            inv_c = set(raw_inv_c)
            pt_c = set(raw_pt_c)
            if not pt_c.issubset(inv_c):
                raise PolicyError(
                    f"M2 published-camo-inventory[{slug_c}].active_camo_urls does not cover M1 bound probe_targets Camo URLs: missing={sorted(pt_c - inv_c)}"
                )

    # 4. Validate schedule green run snapshot (<= 12h) + single-attempt p1_bootstrap_probe heartbeat artifact binding
    snap_rel = str(attestation_obj.get("github_run_snapshot_path", ""))
    snap_bytes = read_bytes_dirfd_from_root(repo_root, snap_rel)
    if sha256_hex(snap_bytes) != attestation_obj.get("github_run_snapshot_sha256"):
        raise PolicyError("github_run_snapshot_sha256 mismatch")
    run_obj = loads_strict_json(snap_bytes.decode("utf-8"), label="github_run_snapshot")
    run_id = attestation_obj.get("first_green_run_id")
    run_attempt = attestation_obj.get("first_green_run_attempt")
    if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
        raise PolicyError(f"Invalid first_green_run_id: {run_id!r}")
    if isinstance(run_attempt, bool) or not isinstance(run_attempt, int) or run_attempt < 1:
        raise PolicyError(f"Invalid first_green_run_attempt: {run_attempt!r}")
    if int(run_obj.get("id", -1)) != run_id:
        raise PolicyError("first_green_run_id mismatch vs snapshot run.id")
    if int(run_obj.get("run_attempt", -1)) != run_attempt:
        raise PolicyError("first_green_run_attempt mismatch vs snapshot run.run_attempt")
    if run_obj.get("html_url") != attestation_obj.get("first_green_run_url"):
        raise PolicyError("first_green_run_url mismatch vs snapshot run.html_url")
    commit_sha = str(attestation_obj.get("first_green_run_commit_sha", ""))
    if run_obj.get("head_sha") != commit_sha or not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        raise PolicyError("first_green_run_commit_sha mismatch vs snapshot run.head_sha")
    if run_obj.get("path") != pub_wf:
        raise PolicyError(f"Snapshot run.path must equal {pub_wf!r}, got {run_obj.get('path')!r}")
    if run_obj.get("event") != "schedule":
        raise PolicyError(f"Snapshot run.event MUST be 'schedule' (workflow_dispatch forbidden), got {run_obj.get('event')!r}")
    if run_obj.get("head_branch") != "main":
        raise PolicyError(f"Snapshot run.head_branch must be 'main', got {run_obj.get('head_branch')!r}")
    repo_obj = run_obj.get("repository") or {}
    if repo_obj.get("full_name") != "joy7758/redcrag":
        raise PolicyError(f"Snapshot run.repository.full_name must be 'joy7758/redcrag', got {repo_obj.get('full_name')!r}")
    if run_obj.get("status") != "completed" or run_obj.get("conclusion") != "success":
        raise PolicyError("Snapshot run must have status=='completed' and conclusion=='success'")
    run_created_dt = parse_iso8601_utc(run_obj.get("created_at"))
    run_updated_dt = parse_iso8601_utc(run_obj.get("updated_at"))
    attested_dt = parse_iso8601_utc(attestation_obj.get("attested_at_utc"))
    age_hours = (attested_dt - run_updated_dt).total_seconds() / 3600.0
    if age_hours < 0.0 or age_hours > 12.0:
        raise PolicyError(f"Schedule run snapshot age {age_hours:.3f}h outside [0, 12]h window")

    # Verify probe-targets blob in monitoring_git_dir at first_green_run_commit_sha matches pt_sha
    pt_blob_res = subprocess.run(
        ["git", "--git-dir", str(monitoring_git_dir), "cat-file", "-p", f"{commit_sha}:{PHASE33_PROBE_TARGETS_INTEROP_REL}"],
        capture_output=True,
    )
    if pt_blob_res.returncode != 0:
        raise PolicyError(f"Missing commit blob {commit_sha}:{PHASE33_PROBE_TARGETS_INTEROP_REL} in --monitoring-git-dir")
    if sha256_hex(pt_blob_res.stdout) != pt_sha:
        raise PolicyError(f"Git blob SHA-256 mismatch for {PHASE33_PROBE_TARGETS_INTEROP_REL} at {commit_sha}")

    # Heartbeat artifact bound to exact (run_id, run_attempt) & strictly p1_bootstrap_probe
    hb_meta = attestation_obj.get("probe_heartbeat_artifact")
    if not isinstance(hb_meta, dict):
        raise PolicyError("Missing probe_heartbeat_artifact object")
    exp_hb_name = f"probe-heartbeat-run-{run_id}-attempt-{run_attempt}"
    if hb_meta.get("artifact_name") != exp_hb_name:
        raise PolicyError(f"probe_heartbeat_artifact.artifact_name must be {exp_hb_name!r}")
    art_id = hb_meta.get("artifact_id")
    if isinstance(art_id, bool) or not isinstance(art_id, int) or art_id <= 0:
        raise PolicyError(f"Invalid probe_heartbeat_artifact.artifact_id: {art_id!r}")
    hb_bytes = read_bytes_dirfd_from_root(repo_root, str(hb_meta.get("snapshot_path", "")))
    if sha256_hex(hb_bytes) != hb_meta.get("artifact_sha256"):
        raise PolicyError("probe_heartbeat_artifact.artifact_sha256 mismatch")
    hb_obj = loads_strict_json(hb_bytes.decode("utf-8"), label="probe_heartbeat_artifact")
    if (
        hb_obj.get("run_id") != run_id
        or hb_obj.get("run_attempt") != run_attempt
        or hb_obj.get("artifact_name") != exp_hb_name
        or hb_obj.get("exit_code") != 0
        or hb_obj.get("probe_branch") != "p1_bootstrap_probe"
    ):
        raise PolicyError("probe_heartbeat_artifact payload mismatch, non-zero exit_code, or probe_branch != 'p1_bootstrap_probe'")
    hb_done_dt = parse_iso8601_utc(hb_obj.get("probe_completed_at_utc"))
    if not (run_created_dt <= hb_done_dt <= run_updated_dt):
        raise PolicyError("probe_heartbeat_artifact.probe_completed_at_utc outside [run.created_at, run.updated_at]")
    per_slug = hb_obj.get("per_slug_results")
    if not isinstance(per_slug, list) or not per_slug:
        raise PolicyError("probe_heartbeat_artifact.per_slug_results must be non-empty")
    seen_hb_slugs: dict[str, dict[str, Any]] = {}
    for sr in per_slug:
        if not isinstance(sr, dict) or not isinstance(sr.get("slug"), str):
            raise PolicyError("probe_heartbeat_artifact.per_slug_results entry must be dict with slug")
        slug = sr["slug"]
        if slug in seen_hb_slugs:
            raise PolicyError(f"probe_heartbeat_artifact duplicate slug {slug!r}")
        seen_hb_slugs[slug] = sr
    if set(seen_hb_slugs.keys()) != set(probe_targets_by_slug.keys()):
        raise PolicyError(
            f"probe_heartbeat_artifact per_slug_results {sorted(seen_hb_slugs.keys())} != audited 6-repo targets {sorted(probe_targets_by_slug.keys())}"
        )
    for slug, t_cfg in probe_targets_by_slug.items():
        sr = seen_hb_slugs[slug]
        if sr.get("repo") != t_cfg["repo"] or sr.get("pinned_commit_sha") != t_cfg["pinned_commit_sha"]:
            raise PolicyError(f"probe_heartbeat_artifact[{slug}] repo/pinned_commit_sha mismatch vs p1-probe-targets.json")
        if sr.get("upstream_probe_ok") is not True:
            raise PolicyError(f"probe_heartbeat_artifact[{slug}] upstream_probe_ok is not True")
        c_checks = sr.get("camo_checks")
        if not isinstance(c_checks, list) or not c_checks:
            raise PolicyError(f"probe_heartbeat_artifact[{slug}] camo_checks empty")
        checked_urls: set[str] = set()
        for c in c_checks:
            if not isinstance(c, dict):
                raise PolicyError(f"probe_heartbeat_artifact[{slug}] invalid camo_check entry")
            cu = str(c.get("camo_url") or "")
            exp_h = str(c.get("expected_svg_sha256") or "")
            got_h = str(c.get("got_svg_sha256") or "")
            if not cu.startswith("https://camo.githubusercontent.com/"):
                raise PolicyError(f"probe_heartbeat_artifact[{slug}] non-Camo URL forbidden: {cu!r}")
            if not re.fullmatch(r"[0-9a-f]{64}", exp_h) or got_h != exp_h or c.get("ok") is not True:
                raise PolicyError(f"probe_heartbeat_artifact[{slug}] camo_check hash/ok failure for {cu!r}")
            checked_urls.add(cu)
        missing_camo = set(t_cfg["active_camo_urls"]) - checked_urls
        if missing_camo:
            raise PolicyError(f"probe_heartbeat_artifact[{slug}] missing required Camo URLs: {sorted(missing_camo)}")

    # 5. Verify all three workflows in monitoring_git_dir at first_green_run_commit_sha + target archive/workspace
    wf_map = attestation_obj.get("workflows")
    if not isinstance(wf_map, dict) or set(wf_map.keys()) != set(PHASE33_WORKFLOW_PATHS):
        raise PolicyError(f"live_monitoring_attestation.workflows must declare exact keys {PHASE33_WORKFLOW_PATHS}")
    wf_texts: dict[str, str] = {}
    for pub_p in PHASE33_WORKFLOW_PATHS:
        wentry = wf_map[pub_p]
        if not isinstance(wentry, dict):
            raise PolicyError(f"Invalid workflows entry for {pub_p}")
        exp_ws_p = f"interop/redcrag/{pub_p}"
        if wentry.get("workspace_path") != exp_ws_p or wentry.get("published_path") != pub_p:
            raise PolicyError(f"Workflow path mismatch for {pub_p}")
        w_sha = str(wentry.get("workflow_file_sha256", ""))
        b_sha = str(wentry.get("workflow_blob_at_run_commit_sha256", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", w_sha) or w_sha != b_sha:
            raise PolicyError(f"Workflow SHA mismatch in attestation for {pub_p}")
        if pub_p == pub_wf and (w_sha != wf_sha or b_sha != attestation_obj.get("workflow_blob_at_run_commit_sha256")):
            raise PolicyError("Top-level freshness-monitor.yml SHA fields diverge from workflows map")

        if publish_target == "github_main_repo":
            if archive_members is None or pub_p not in archive_members:
                raise PolicyError(f"github_main_repo archive missing {pub_p}")
            if sha256_hex(archive_members[pub_p]) != w_sha:
                raise PolicyError(f"github_main_repo workflow member SHA-256 mismatch: {pub_p}")
        elif publish_target == "gh_pages_site":
            pass
        else:
            local_bytes = read_bytes_dirfd_from_root(repo_root, exp_ws_p)
            if sha256_hex(local_bytes) != w_sha:
                raise PolicyError(f"Workspace workflow SHA-256 mismatch: {exp_ws_p}")

        blob_res = subprocess.run(
            ["git", "--git-dir", str(monitoring_git_dir), "cat-file", "-p", f"{commit_sha}:{pub_p}"],
            capture_output=True,
        )
        if blob_res.returncode != 0:
            raise PolicyError(f"Missing commit blob {commit_sha}:{pub_p} in --monitoring-git-dir")
        if sha256_hex(blob_res.stdout) != b_sha:
            raise PolicyError(f"Git blob SHA-256 mismatch for {pub_p} at {commit_sha}")
        wf_texts[pub_p] = blob_res.stdout.decode("utf-8", errors="strict")

    _validate_three_workflows_content(
        wf_texts[".github/workflows/freshness-monitor.yml"],
        wf_texts[".github/workflows/apply-stale-downgrade.yml"],
        wf_texts[".github/workflows/deploy-l3-pages.yml"],
        max_cron_hours=cron_max,
    )

    # 5. Revocation SLA & structured camo_readback_capability
    rev_sla = attestation_obj.get("revocation_sla_hours")
    if isinstance(rev_sla, bool) or not isinstance(rev_sla, (int, float)) or not math.isfinite(float(rev_sla)) or rev_sla <= 0 or rev_sla > 24:
        raise PolicyError(f"revocation_sla_hours must be finite in (0, 24], got {rev_sla!r}")
    camo_cap = attestation_obj.get("camo_readback_capability")
    if not isinstance(camo_cap, dict):
        raise PolicyError("Missing structured camo_readback_capability object (standalone camo_purge_runbook_bound deprecated)")
    if camo_cap.get("readback_enabled") is not True or camo_cap.get("verify_svg_sha256") is not True:
        raise PolicyError("camo_readback_capability requires readback_enabled=true and verify_svg_sha256=true")
    retry_att = camo_cap.get("retry_budget_attempts")
    if isinstance(retry_att, bool) or not isinstance(retry_att, int) or retry_att < 1:
        raise PolicyError("camo_readback_capability.retry_budget_attempts must be int >= 1")
    if not isinstance(camo_cap.get("runbook_path"), str) or not camo_cap["runbook_path"].strip():
        raise PolicyError("camo_readback_capability.runbook_path must be non-empty")

    # 6. Outer notary signature covering whole live_monitoring_attestation
    att_unsigned = {k: v for k, v in attestation_obj.items() if k != "notary_signature_b64"}
    att_digest = sha256_hex(canonical_json_bytes(att_unsigned)).encode("utf-8")
    if not verify_openssl_ed25519(att_digest, str(attestation_obj.get("notary_signature_b64", "")), pub_der):
        raise PolicyError("Invalid notary_signature_b64 on live_monitoring_attestation")


def validate_stale_drift_snapshot_obj(
    snap: dict[str, Any],
    *,
    expected_repo: str,
    expected_commit_sha: str,
    label: str = "stale_snapshot",
) -> tuple[datetime, datetime]:
    """
    Reusable fail-closed validator for Branch B (probe_drift_report) & Branch C
    (missing_or_corrupt_probe_fallback) drift evidence snapshots.
    Returns (det_dt, earliest_snap_dt).
    """
    if not isinstance(snap, dict):
        raise PolicyError(f"[{label}] stale snapshot must be a JSON object")
    if snap.get("repo") != expected_repo or snap.get("pinned_commit_sha") != expected_commit_sha:
        raise PolicyError(f"[{label}] drift_evidence_snapshot repo/commit_sha mismatch")
    if snap.get("detected_event") != "stale":
        raise PolicyError(f"[{label}] drift_evidence_snapshot.detected_event != 'stale'")

    det_dt = parse_iso8601_utc(snap.get("detected_at_utc"))
    earliest_snap_dt = parse_iso8601_utc(snap.get("earliest_known_detected_at_utc"))
    if earliest_snap_dt > det_dt:
        raise PolicyError(f"[{label}] earliest_known_detected_at_utc > detected_at_utc")

    raw_payload = snap.get("raw_source_payload") or {}
    if not isinstance(raw_payload, dict):
        raise PolicyError(f"[{label}] raw_source_payload must be a dict")
    src_kind = snap.get("snapshot_source_kind")
    if src_kind not in STALE_SNAPSHOT_SOURCE_KINDS:
        raise PolicyError(
            f"[{label}] stale snapshot_source_kind must be in {sorted(STALE_SNAPSHOT_SOURCE_KINDS)}, got {src_kind!r}"
        )

    fallback_reason = raw_payload.get("fallback_reason")
    if src_kind == "missing_or_corrupt_probe_fallback" and fallback_reason == "unverifiable_attempt_api_metadata":
        # Distinct evidence-missing branch preserving untouched raw API response without fabricating single-attempt fields
        if not isinstance(raw_payload.get("raw_attempt_api_response"), dict):
            raise PolicyError(f"[{label}] Branch C unverifiable_attempt_api_metadata requires untouched raw_attempt_api_response dict")
        prun = raw_payload.get("parent_run") or {}
        if not isinstance(prun, dict):
            raise PolicyError(f"[{label}] Branch C unverifiable_attempt_api_metadata requires parent_run dict")
        prun_id = prun.get("id")
        if (
            prun.get("path") != ".github/workflows/freshness-monitor.yml"
            or isinstance(prun_id, bool)
            or not isinstance(prun_id, int)
            or prun_id <= 0
        ):
            raise PolicyError(f"[{label}] Branch C parent_run invalid")
        prun_created = parse_iso8601_utc(prun.get("created_at"))
        prun_updated = parse_iso8601_utc(prun.get("updated_at"))
        if prun_created > prun_updated or prun_updated != det_dt:
            raise PolicyError(f"[{label}] Branch C parent_run timestamps inconsistent with detected_at_utc")
        hb_status = raw_payload.get("last_known_heartbeat_status")
        if hb_status not in HEARTBEAT_STATUS_VALUES:
            raise PolicyError(f"[{label}] Branch C invalid last_known_heartbeat_status: {hb_status!r}")
        hb_val = raw_payload.get("last_known_heartbeat_utc")
        if hb_status == "present":
            if parse_iso8601_utc(hb_val) > det_dt:
                raise PolicyError(f"[{label}] Branch C last_known_heartbeat_utc > det_dt")
        elif hb_val is not None:
            raise PolicyError(f"[{label}] Branch C missing_or_unreadable requires last_known_heartbeat_utc == null")
        return det_dt, earliest_snap_dt

    mrun = raw_payload.get("monitor_run") or {}
    if not isinstance(mrun, dict):
        raise PolicyError(f"[{label}] raw_source_payload.monitor_run must be a dict")
    mrun_id = mrun.get("id")
    mrun_att = mrun.get("run_attempt")
    if (
        mrun.get("path") != ".github/workflows/freshness-monitor.yml"
        or mrun.get("status") != "completed"
        or isinstance(mrun_id, bool)
        or not isinstance(mrun_id, int)
        or mrun_id <= 0
        or isinstance(mrun_att, bool)
        or not isinstance(mrun_att, int)
        or mrun_att < 1
    ):
        raise PolicyError(f"[{label}] stale raw_source_payload.monitor_run invalid (single-attempt API fields required)")
    mrun_created = parse_iso8601_utc(mrun.get("created_at"))
    mrun_updated = parse_iso8601_utc(mrun.get("updated_at"))
    if mrun_created > mrun_updated:
        raise PolicyError(f"[{label}] monitor_run.created_at > monitor_run.updated_at")

    if src_kind == "probe_drift_report":
        probe_dt = parse_iso8601_utc(raw_payload.get("probe_completed_at_utc"))
        if probe_dt != det_dt:
            raise PolicyError(f"[{label}] Branch B probe_completed_at_utc != snapshot.detected_at_utc")
        if not (mrun_created <= det_dt <= mrun_updated):
            raise PolicyError(f"[{label}] Branch B det_dt outside [monitor_run.created_at, monitor_run.updated_at]")
        up_ev_dt = parse_iso8601_utc(raw_payload.get("upstream_event_at_utc"))
        if up_ev_dt > det_dt:
            raise PolicyError(f"[{label}] Branch B upstream_event_at_utc > snapshot.detected_at_utc")
        if earliest_snap_dt > up_ev_dt:
            raise PolicyError(
                f"[{label}] Branch B earliest_known_detected_at_utc ({earliest_snap_dt}) > upstream_event_at_utc ({up_ev_dt}) (SLA under-count forbidden)"
            )
        exp_art = f"drift-report-run-{mrun_id}-attempt-{mrun_att}"
        if raw_payload.get("probe_artifact_name") != exp_art:
            raise PolicyError(f"[{label}] Branch B probe_artifact_name != {exp_art!r}")
    else:
        if mrun_updated != det_dt:
            raise PolicyError(f"[{label}] Branch C monitor_run.updated_at != snapshot.detected_at_utc")
        if fallback_reason != "missing_or_corrupt_probe_report":
            raise PolicyError(f"[{label}] Branch C invalid fallback_reason: {fallback_reason!r}")
        hb_status = raw_payload.get("last_known_heartbeat_status")
        if hb_status not in HEARTBEAT_STATUS_VALUES:
            raise PolicyError(f"[{label}] Branch C invalid last_known_heartbeat_status: {hb_status!r}")
        hb_val = raw_payload.get("last_known_heartbeat_utc")
        if hb_status == "present":
            if parse_iso8601_utc(hb_val) > det_dt:
                raise PolicyError(f"[{label}] Branch C last_known_heartbeat_utc > det_dt")
        else:
            if hb_val is not None:
                raise PolicyError(f"[{label}] Branch C missing_or_unreadable requires last_known_heartbeat_utc == null")
    return det_dt, earliest_snap_dt


def _extract_drift_times_from_json_text(text: str, repo: str, commit_sha: str, out_times: list[datetime]) -> None:
    obj = json.loads(text)
    for rec in obj.get("records", []):
        if rec.get("repo") == repo and (rec.get("commit_sha") or rec.get("tested_commit_sha")) == commit_sha:
            ov = rec.get("lifecycle_overlay", {})
            if ov.get("drift_detected_at_utc"):
                out_times.append(parse_iso8601_utc(ov["drift_detected_at_utc"]))
            if rec.get("sla_clock_start_utc"):
                out_times.append(parse_iso8601_utc(rec["sla_clock_start_utc"]))


def _extract_drift_times_from_jsonl_text(text: str, repo: str, commit_sha: str, out_times: list[datetime]) -> None:
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        row = json.loads(s)
        if row.get("repo") == repo and row.get("pinned_commit_sha", row.get("commit_sha")) == commit_sha:
            if row.get("drift_detected_at_utc"):
                out_times.append(parse_iso8601_utc(row["drift_detected_at_utc"]))
            if row.get("detected_at_utc"):
                out_times.append(parse_iso8601_utc(row["detected_at_utc"]))


def compute_min_earliest_drift_utc(
    *,
    repo: str,
    commit_sha: str,
    monitoring_git_dir: Path,
    workspace_drift_events_path: Path,
) -> datetime | None:
    """
    Scan workspace drift-events.jsonl AND unfiltered `git --git-dir <dir> rev-list --all`
    (zero pathspec history simplification so TREESAME merge commits never prune side branches).
    """
    if not workspace_drift_events_path.exists() or workspace_drift_events_path.is_symlink():
        raise PolicyError(f"Missing or invalid drift-events.jsonl: {workspace_drift_events_path}")
    times: list[datetime] = []
    ws_text = read_bytes_nofollow(workspace_drift_events_path).decode("utf-8")
    _extract_drift_times_from_jsonl_text(ws_text, repo, commit_sha, times)

    rev_res = subprocess.run(
        ["git", "--git-dir", str(monitoring_git_dir), "rev-list", "--all"],
        capture_output=True,
        text=True,
    )
    if rev_res.returncode != 0:
        raise PolicyError(f"git rev-list --all failed on {monitoring_git_dir}: {rev_res.stderr}")

    for csha in rev_res.stdout.splitlines():
        csha = csha.strip()
        if not csha:
            continue
        for member_path, parser_fn in (
            ("ratings/index.json", _extract_drift_times_from_json_text),
            ("ratings/drift-events.jsonl", _extract_drift_times_from_jsonl_text),
        ):
            cat = subprocess.run(
                ["git", "--git-dir", str(monitoring_git_dir), "cat-file", "-p", f"{csha}:{member_path}"],
                capture_output=True,
            )
            if cat.returncode == 0:
                parser_fn(cat.stdout.decode("utf-8"), repo, commit_sha, times)
    return min(times) if times else None


def validate_record_policy_and_lifecycle(
    record: dict[str, Any],
    *,
    release_phase: str,
    expected_pubkey_sha256: str,
    monitoring_git_dir: str,
    repo_root: Path = REPO_ROOT,
    interop_root: Path = INTEROP_ROOT,
    pub_der: bytes | None = None,
    inventory: dict[str, Any] | None = None,
    drill: bool = False,
    execute_publish: bool = False,
    allow_legacy_homepage_route: bool = False,
    allow_legacy_notary_v10: bool = False,
    expected_page_url: str | None = None,
) -> tuple[str, str | None]:
    """Validate a single ratings/index.json record under RedCrag Protocol v1.2/v2.1."""
    if release_phase not in {"p0_archive", "p1_live_monitored"}:
        raise PolicyError(f"Invalid release_phase: {release_phase!r}")
    if execute_publish and drill:
        raise PolicyError("--drill is forbidden with --execute-publish")

    rid = record.get("id", "<unknown>")
    slug = record.get("slug", "<unknown>")
    if not isinstance(slug, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(slug):
        raise PolicyError(f"[{rid}] Invalid FDO slug (must match {SAFE_FDO_COMPONENT_RE.pattern}): {slug!r}")
    if not isinstance(rid, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(rid):
        raise PolicyError(f"[{rid}] Invalid FDO id (must match {SAFE_FDO_COMPONENT_RE.pattern}): {rid!r}")
    csha_raw = str(record.get("commit_sha") or record.get("tested_commit_sha") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", csha_raw):
        raise PolicyError(f"[{rid}] Invalid 40-hex commit_sha: {csha_raw!r}")
    if record.get("short_sha") != csha_raw[:7]:
        raise PolicyError(f"[{rid}] short_sha {record.get('short_sha')!r} != commit_sha[:7] {csha_raw[:7]!r}")
    tmonth = record.get("tested_month")
    tm_m = re.fullmatch(r"(\d{4})-(\d{2})", str(tmonth or ""))
    if not tm_m or not (1 <= int(tm_m.group(2)) <= 12):
        raise PolicyError(f"[{rid}] Invalid calendar YYYY-MM tested_month: {tmonth!r}")

    mode = record.get("rating_mode")
    stars = record.get("official_stars")
    cand = record.get("computed_candidate_stars")
    ov = record.get("lifecycle_overlay")
    if not isinstance(ov, dict):
        raise PolicyError(f"[{rid}] Missing lifecycle_overlay")
    op_state = ov.get("operational_state")
    updated_at_utc = ov.get("updated_at_utc")
    if updated_at_utc is not None:
        if not isinstance(updated_at_utc, str) or not _ISO_DATE_OR_TS_RE.fullmatch(updated_at_utc):
            raise PolicyError(
                f"[{rid}] Invalid lifecycle_overlay.updated_at_utc ISO date/timestamp: {updated_at_utc!r}"
            )
    if record.get("freshness_state") != op_state:
        raise PolicyError(f"[{rid}] freshness_state must mirror lifecycle_overlay.operational_state")

    init_pol = record.get("initial_monitoring_policy")
    dims = extract_dim_states(record)
    has_not_tested = any(v == "NOT_TESTED" for v in dims.values())

    if release_phase == "p0_archive":
        if expected_pubkey_sha256 != "none" or monitoring_git_dir != "none":
            raise PolicyError("p0_archive requires --expected-notary-pubkey-sha256 none --monitoring-git-dir none")
        if mode not in P0_ALLOWED_MODES:
            raise PolicyError(f"[{rid}] p0_archive forbids rating_mode={mode!r}")
        if stars is not None:
            raise PolicyError(f"[{rid}] p0_archive forbids non-null official_stars")
        if op_state != "archive_snapshot" or init_pol != "p0_archive":
            raise PolicyError(f"[{rid}] p0_archive requires operational_state=='archive_snapshot' and initial_monitoring_policy=='p0_archive'")
    else:
        if expected_pubkey_sha256 == "none" or len(expected_pubkey_sha256) != 64:
            raise PolicyError("p1_live_monitored requires 64-hex --expected-notary-pubkey-sha256")
        gdir = validate_monitoring_git_dir(monitoring_git_dir)
        if mode == "rated":
            if has_not_tested or record.get("profile_short") != "Profile A":
                raise PolicyError(f"[{rid}] rated requires Profile A and zero NOT_TESTED dimensions")
            if op_state not in ALLOWED_STALE_STATES or init_pol != "p1_live_monitored":
                raise PolicyError(f"[{rid}] rated requires p1_live_monitored and operational_state in {ALLOWED_STALE_STATES}")
            crit = bool(record.get("critical_redline", False))
            recomputed = compute_option_a_stars(dims, critical_redline=crit)
            if cand != recomputed or stars != recomputed:
                raise PolicyError(f"[{rid}] Star mismatch: official={stars}, candidate={cand}, recomputed={recomputed}")
            if (record.get("notary_attestation") or {}).get("status") != "verified_official_ed25519":
                raise PolicyError(f"[{rid}] rated requires verified_official_ed25519")
            if inventory is None:
                raise PolicyError("published-camo-inventory.json required in p1_live_monitored")
            inv_ver = str(inventory.get("schema_version") or "")
            if inv_ver not in {"1.0", "redcrag-camo-inventory/2.0"}:
                raise PolicyError(f"Unsupported published-camo-inventory schema_version: {inv_ver!r}")
            if inv_ver == "1.0" and inventory.get("historical_entries"):
                raise PolicyError("published-camo-inventory schema_version '1.0' forbids non-empty historical_entries")
            entries = inventory.get("entries", {})
            if slug not in entries:
                raise PolicyError(f"[{rid}] Slug {slug!r} missing from published-camo-inventory.json")
            inv_entry = entries[slug]
            site_origin = str(inventory.get("site_origin", "")).rstrip("/")
            _validate_url(site_origin, drill=drill, execute_publish=execute_publish, label="site_origin")
            exp_badge_url = f"{site_origin}/{inv_entry['badge_dest_rel_path']}"
            allowed_page_urls = (
                {expected_page_url}
                if expected_page_url is not None
                else (
                    {f"{site_origin}/", f"{site_origin}/projects/{slug}/"}
                    if allow_legacy_homepage_route
                    else {f"{site_origin}/projects/{slug}/"}
                )
            )
            got_badge_url = _validate_url(ov.get("public_site_badge_url"), drill=drill, execute_publish=execute_publish, label="public_site_badge_url")
            got_page_url = _validate_url(ov.get("public_site_page_url"), drill=drill, execute_publish=execute_publish, label="public_site_page_url")
            if got_badge_url != exp_badge_url:
                raise PolicyError(f"[{rid}] public_site_badge_url {got_badge_url!r} != expected {exp_badge_url!r}")
            if got_page_url not in allowed_page_urls:
                raise PolicyError(f"[{rid}] public_site_page_url {got_page_url!r} not in allowed {sorted(allowed_page_urls)!r}")
            active_camo = inv_entry.get("active_camo_urls", [])
            if not active_camo:
                raise PolicyError(f"[{rid}] active_camo_urls in inventory must be non-empty")
            for u in active_camo:
                _validate_url(u, drill=drill, execute_publish=execute_publish, label="active_camo_url")
            purge_urls = ov.get("camo_purge_urls", [])
            for u in purge_urls:
                _validate_url(u, drill=drill, execute_publish=execute_publish, label="camo_purge_url")
            if not set(purge_urls).issuperset(set(active_camo)):
                raise PolicyError(f"[{rid}] camo_purge_urls does not cover all active_camo_urls")

            if op_state == "live_monitored":
                for k in ("drift_detected_at_utc", "drift_evidence_snapshot_path", "drift_evidence_snapshot_sha256"):
                    if ov.get(k) is not None:
                        raise PolicyError(f"[{rid}] live_monitored requires {k} == null")
            else:
                # stale or revoked
                snap_rel = ov.get("drift_evidence_snapshot_path")
                snap_bytes = read_bytes_dirfd_from_root(repo_root, str(snap_rel or ""))
                if sha256_hex(snap_bytes) != ov.get("drift_evidence_snapshot_sha256"):
                    raise PolicyError(f"[{rid}] drift_evidence_snapshot_sha256 mismatch")
                snap = loads_strict_json(snap_bytes.decode("utf-8"), label=f"[{rid}] drift_evidence_snapshot")
                if op_state == "stale":
                    det_dt, earliest_snap_dt = validate_stale_drift_snapshot_obj(
                        snap,
                        expected_repo=str(record.get("repo") or ""),
                        expected_commit_sha=str(record.get("commit_sha") or record.get("tested_commit_sha") or ""),
                        label=str(rid),
                    )
                else:
                    if snap.get("repo") != record.get("repo") or snap.get("pinned_commit_sha") != (record.get("commit_sha") or record.get("tested_commit_sha")):
                        raise PolicyError(f"[{rid}] drift_evidence_snapshot repo/commit_sha mismatch")
                    if snap.get("detected_event") != op_state:
                        raise PolicyError(f"[{rid}] drift_evidence_snapshot.detected_event != {op_state!r}")
                    det_dt = parse_iso8601_utc(snap.get("detected_at_utc"))
                    earliest_snap_dt = parse_iso8601_utc(snap.get("earliest_known_detected_at_utc"))
                    raw_payload = snap.get("raw_source_payload") or {}
                    if parse_iso8601_utc(raw_payload.get("trigger_detected_at_utc")) != det_dt:
                        raise PolicyError(f"[{rid}] trigger_detected_at_utc != snapshot.detected_at_utc")
                    if parse_iso8601_utc(raw_payload.get("advisory_or_event_published_at_utc")) > det_dt:
                        raise PolicyError(f"[{rid}] advisory_or_event_published_at_utc > snapshot.detected_at_utc")
                    if not ov.get("reason") or not ov.get("revocation_notice_ref") or ov.get("pinned_archive_preserved") is not True:
                        raise PolicyError(f"[{rid}] revoked requires non-empty reason, revocation_notice_ref, and pinned_archive_preserved=true")
                drift_dt = parse_iso8601_utc(ov.get("drift_detected_at_utc"))
                sla_start_dt = parse_iso8601_utc(record.get("sla_clock_start_utc"))
                upd_dt = parse_iso8601_utc(ov.get("updated_at_utc"))

                min_earliest = compute_min_earliest_drift_utc(
                    repo=str(record.get("repo")),
                    commit_sha=str(record.get("commit_sha") or record.get("tested_commit_sha")),
                    monitoring_git_dir=gdir,
                    workspace_drift_events_path=interop_root / "ratings" / "drift-events.jsonl",
                )
                if min_earliest is None:
                    min_earliest = earliest_snap_dt
                if not (sla_start_dt == drift_dt == earliest_snap_dt == min_earliest <= det_dt <= upd_dt):
                    raise PolicyError(
                        f"[{rid}] Monotonic drift start violation: sla={sla_start_dt} drift={drift_dt} "
                        f"snap_earliest={earliest_snap_dt} git_min={min_earliest} det={det_dt} upd={upd_dt}"
                    )
        elif mode in P0_ALLOWED_MODES:
            # Mixed p1_live_monitored index: unpromoted zero-star archive records remain archive_snapshot/p0_archive
            if stars is not None:
                raise PolicyError(f"[{rid}] Unpromoted record in p1_live_monitored forbids non-null official_stars")
            if op_state != "archive_snapshot" or init_pol != "p0_archive":
                raise PolicyError(
                    f"[{rid}] Unpromoted record in p1_live_monitored must stay operational_state=='archive_snapshot' and initial_monitoring_policy=='p0_archive'"
                )
        else:
            raise PolicyError(f"[{rid}] Unsupported rating_mode in p1_live_monitored: {mode!r}")

    canon_sha, pending_sha = compute_record_canonical_digests(record)
    pstars = record.get("preview_stars")
    if pstars is not None and (isinstance(pstars, bool) or not isinstance(pstars, int) or pstars < 1 or pstars > 5):
        raise PolicyError(f"[{rid}] preview_stars must be null or int 1..5, got {pstars!r}")
    atrack = record.get("assessment_track")
    if atrack is not None and atrack not in ALLOWED_ASSESSMENT_TRACKS:
        raise PolicyError(f"[{rid}] Invalid assessment_track: {atrack!r}")
    if mode == "pending_notary_signature":
        if record.get("pending_signing_payload_sha256") != pending_sha:
            raise PolicyError(f"[{rid}] pending_signing_payload_sha256 mismatch")
    elif mode == "rated":
        if pub_der is None or notary_pubkey_spki_sha256(pub_der) != expected_pubkey_sha256:
            raise PolicyError(f"[{rid}] Missing/mismatched --notary-pubkey-der")
        sig_ver = str(record.get("signing_payload_version") or "redcrag-rating-notary/1.0")
        if sig_ver == "redcrag-rating-notary/1.0":
            if not allow_legacy_notary_v10:
                raise PolicyError(f"[{rid}] Current rated records require redcrag-rating-notary/1.1; legacy 1.0 only permitted for archived records")
            sig_msg = canon_sha.encode("utf-8")
        elif sig_ver == "redcrag-rating-notary/1.1":
            sig_msg = compute_notary_v11_payload_bytes(record)
        else:
            raise PolicyError(f"[{rid}] Unsupported signing_payload_version: {sig_ver!r}")
        if not verify_openssl_ed25519(sig_msg, str(record.get("notary_signature_b64", "")), pub_der):
            raise PolicyError(f"[{rid}] Invalid Ed25519 notary_signature_b64 under {sig_ver}")
    elif mode == "scoped_unrated":
        if stars is not None or cand is not None:
            raise PolicyError(f"[{rid}] scoped_unrated must have null candidate and official stars")

    return canon_sha, pending_sha
