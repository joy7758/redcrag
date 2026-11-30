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
) -> None:
    raise PolicyError(
        "P1_PROMOTION_BLOCKED_UNTIL_ZERO_GRACE_ENFORCEMENT: "
        "Constitution v1.7.0 Iron Rule 12(4) mandates immediate zero-grace active-star shutoff upon drift "
        "(24h SLA applies only to Revoked). Pure static v2.1 gh-pages has no verified zero-grace shutoff "
        "mechanism and forbids both unbuilt dynamic_edge_resolver and legacy v1.5 static_l3_with_founder_signed_waiver "
        "(1..24h stale grace). P1 (p1_live_monitored) promotion is hard-blocked across Stage 1/2/3a/3b until a "
        "verified zero-grace active-star shutoff mechanism and acceptance suite are approved via pre-build three-party review."
    )
    if not isinstance(attestation_obj, dict):
        raise PolicyError("Missing live_monitoring_attestation JSON object")
    if attestation_obj.get("signing_payload_version") != "redcrag-monitoring-attestation/1.0":
        raise PolicyError("Invalid live_monitoring_attestation.signing_payload_version")
    ws_wf = attestation_obj.get("workspace_workflow_path")
    pub_wf = attestation_obj.get("published_workflow_path")
    if ws_wf != "interop/redcrag/.github/workflows/freshness-monitor.yml":
        raise PolicyError(f"Invalid workspace_workflow_path: {ws_wf!r}")
    if pub_wf != ".github/workflows/freshness-monitor.yml":
        raise PolicyError(f"Invalid published_workflow_path: {pub_wf!r}")

    wf_sha = str(attestation_obj.get("workflow_file_sha256", ""))
    if len(wf_sha) != 64:
        raise PolicyError("Invalid workflow_file_sha256")

    # 2. Target-aware workflow bytes verification
    if publish_target == "github_main_repo":
        if archive_members is None or pub_wf not in archive_members:
            raise PolicyError(f"github_main_repo archive missing {pub_wf}")
        if sha256_hex(archive_members[pub_wf]) != wf_sha:
            raise PolicyError("github_main_repo workflow member SHA-256 mismatch")
    elif publish_target == "gh_pages_site":
        # gh_pages_site archive explicitly excludes .github/workflows/; verified below via monitoring_git_dir
        pass
    else:
        local_bytes = read_bytes_dirfd_from_root(repo_root, ws_wf)
        if sha256_hex(local_bytes) != wf_sha:
            raise PolicyError("Workspace freshness-monitor.yml SHA-256 mismatch")

    # 3. Run snapshot verification
    snap_rel = str(attestation_obj.get("github_run_snapshot_path", ""))
    snap_bytes = read_bytes_dirfd_from_root(repo_root, snap_rel)
    if sha256_hex(snap_bytes) != attestation_obj.get("github_run_snapshot_sha256"):
        raise PolicyError("github_run_snapshot_sha256 mismatch")
    run_obj = loads_strict_json(snap_bytes.decode("utf-8"), label="github_run_snapshot")
    if str(run_obj.get("id")) != str(attestation_obj.get("first_green_run_id")):
        raise PolicyError("first_green_run_id mismatch vs snapshot run.id")
    if run_obj.get("html_url") != attestation_obj.get("first_green_run_url"):
        raise PolicyError("first_green_run_url mismatch vs snapshot run.html_url")
    commit_sha = str(attestation_obj.get("first_green_run_commit_sha", ""))
    if run_obj.get("head_sha") != commit_sha or not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        raise PolicyError("first_green_run_commit_sha mismatch vs snapshot run.head_sha")
    if run_obj.get("path") != pub_wf:
        raise PolicyError(f"Snapshot run.path must equal {pub_wf!r}, got {run_obj.get('path')!r}")
    if run_obj.get("status") != "completed" or run_obj.get("conclusion") != "success":
        raise PolicyError("Snapshot run must have status=='completed' and conclusion=='success'")

    # 4. monitoring_git_dir commit blob verification (ALWAYS enforced on all stages & both targets)
    blob_res = subprocess.run(
        ["git", "--git-dir", str(monitoring_git_dir), "cat-file", "-p", f"{commit_sha}:{pub_wf}"],
        capture_output=True,
    )
    if blob_res.returncode != 0:
        raise PolicyError(f"Missing commit blob {commit_sha}:{pub_wf} in --monitoring-git-dir")
    blob_sha = sha256_hex(blob_res.stdout)
    if blob_sha != attestation_obj.get("workflow_blob_at_run_commit_sha256") or blob_sha != wf_sha:
        raise PolicyError("Git blob SHA-256 mismatch for freshness-monitor.yml at first_green_run_commit_sha")

    # 5. Revocation SLA & Camo runbook binding
    rev_sla = attestation_obj.get("revocation_sla_hours")
    if not isinstance(rev_sla, (int, float)) or rev_sla <= 0 or rev_sla > 24:
        raise PolicyError(f"revocation_sla_hours must be in (0, 24], got {rev_sla!r}")
    if attestation_obj.get("camo_purge_runbook_bound") is not True:
        raise PolicyError("camo_purge_runbook_bound must be true")

    # 6. Enforcement mode & founder-signed constitutional_waiver (FORBID dynamic_edge_resolver)
    mode = attestation_obj.get("p1_staleness_enforcement_mode")
    if mode == "dynamic_edge_resolver":
        raise PolicyError("dynamic_edge_resolver is explicitly forbidden in v2.0")
    if mode != "static_l3_with_founder_signed_waiver":
        raise PolicyError(f"Invalid p1_staleness_enforcement_mode: {mode!r}")

    waiver = attestation_obj.get("constitutional_waiver")
    if not isinstance(waiver, dict):
        raise PolicyError("Missing constitutional_waiver object")
    if waiver.get("signing_payload_version") != "redcrag-constitutional-waiver/1.0":
        raise PolicyError("Invalid constitutional_waiver.signing_payload_version")
    if waiver.get("approved_by") != "zhangbin":
        raise PolicyError("constitutional_waiver.approved_by must be 'zhangbin'")
    if waiver.get("effective_status") != "APPROVED_AND_EFFECTIVE":
        raise PolicyError("constitutional_waiver.effective_status must be 'APPROVED_AND_EFFECTIVE'")
    if waiver.get("effective_scope") != "STATIC_GHPAGES_P1_STALE_AND_REVOKE_L3_GATE":
        raise PolicyError("constitutional_waiver.effective_scope mismatch")
    clauses = set(waiver.get("governs_clauses") or [])
    if not REQUIRED_WAIVER_CLAUSES.issubset(clauses):
        raise PolicyError(f"constitutional_waiver.governs_clauses missing required clauses: {REQUIRED_WAIVER_CLAUSES}")
    parse_iso8601_utc(waiver.get("approved_at_utc"))
    sla_hrs = waiver.get("authorized_static_stale_sla_hours")
    if not isinstance(sla_hrs, int) or sla_hrs <= 0 or sla_hrs > 24:
        raise PolicyError("authorized_static_stale_sla_hours must be int in 1..24")

    wdoc_rel = str(waiver.get("waiver_doc_path", ""))
    wdoc_bytes = read_bytes_dirfd_from_root(repo_root, wdoc_rel)
    if sha256_hex(wdoc_bytes) != waiver.get("waiver_doc_sha256"):
        raise PolicyError("waiver_doc_sha256 mismatch")
    wdoc_text = wdoc_bytes.decode("utf-8", errors="strict")
    required_headers = [
        "Approved-By: zhangbin",
        "Status: APPROVED_AND_EFFECTIVE",
        "Scope: STATIC_GHPAGES_P1_STALE_AND_REVOKE_L3_GATE",
        f"Authorized-Static-Stale-SLA-Hours: {sla_hrs}",
    ]
    for hdr in required_headers:
        if hdr not in wdoc_text:
            raise PolicyError(f"Waiver doc missing required effective header: {hdr!r}")

    if notary_pubkey_spki_sha256(pub_der) != expected_pubkey_sha256:
        raise PolicyError("--notary-pubkey-der does not match --expected-notary-pubkey-sha256")

    waiver_unsigned = {k: v for k, v in waiver.items() if k != "founder_ed25519_signature_b64"}
    waiver_digest = sha256_hex(canonical_json_bytes(waiver_unsigned)).encode("utf-8")
    if not verify_openssl_ed25519(waiver_digest, str(waiver.get("founder_ed25519_signature_b64", "")), pub_der):
        raise PolicyError("Invalid founder_ed25519_signature_b64 on constitutional_waiver")

    # 7. Outer notary signature covering whole live_monitoring_attestation (including constitutional_waiver)
    att_unsigned = {k: v for k, v in attestation_obj.items() if k != "notary_signature_b64"}
    att_digest = sha256_hex(canonical_json_bytes(att_unsigned)).encode("utf-8")
    if not verify_openssl_ed25519(att_digest, str(attestation_obj.get("notary_signature_b64", "")), pub_der):
        raise PolicyError("Invalid notary_signature_b64 on live_monitoring_attestation")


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
                if snap.get("repo") != record.get("repo") or snap.get("pinned_commit_sha") != (record.get("commit_sha") or record.get("tested_commit_sha")):
                    raise PolicyError(f"[{rid}] drift_evidence_snapshot repo/commit_sha mismatch")
                if snap.get("detected_event") != op_state:
                    raise PolicyError(f"[{rid}] drift_evidence_snapshot.detected_event != {op_state!r}")

                det_dt = parse_iso8601_utc(snap.get("detected_at_utc"))
                earliest_snap_dt = parse_iso8601_utc(snap.get("earliest_known_detected_at_utc"))
                drift_dt = parse_iso8601_utc(ov.get("drift_detected_at_utc"))
                sla_start_dt = parse_iso8601_utc(record.get("sla_clock_start_utc"))
                upd_dt = parse_iso8601_utc(ov.get("updated_at_utc"))

                raw_payload = snap.get("raw_source_payload") or {}
                if op_state == "stale":
                    mrun = raw_payload.get("monitor_run") or {}
                    if mrun.get("path") != ".github/workflows/freshness-monitor.yml" or mrun.get("status") != "completed":
                        raise PolicyError(f"[{rid}] stale raw_source_payload.monitor_run invalid")
                    if parse_iso8601_utc(mrun.get("created_at")) != det_dt:
                        raise PolicyError(f"[{rid}] monitor_run.created_at != snapshot.detected_at_utc")
                    if parse_iso8601_utc(raw_payload.get("upstream_event_at_utc")) > det_dt:
                        raise PolicyError(f"[{rid}] upstream_event_at_utc > snapshot.detected_at_utc")
                else:
                    if parse_iso8601_utc(raw_payload.get("trigger_detected_at_utc")) != det_dt:
                        raise PolicyError(f"[{rid}] trigger_detected_at_utc != snapshot.detected_at_utc")
                    if parse_iso8601_utc(raw_payload.get("advisory_or_event_published_at_utc")) > det_dt:
                        raise PolicyError(f"[{rid}] advisory_or_event_published_at_utc > snapshot.detected_at_utc")
                    if not ov.get("reason") or not ov.get("revocation_notice_ref") or ov.get("pinned_archive_preserved") is not True:
                        raise PolicyError(f"[{rid}] revoked requires non-empty reason, revocation_notice_ref, and pinned_archive_preserved=true")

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
