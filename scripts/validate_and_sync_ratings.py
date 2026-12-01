#!/usr/bin/env python3
"""
RedCrag Protocol v1.2 / v2.1 FDO Ratings Validator, Dual-Target Site Sync, and Stage 1/2 Gate.

Stage 1 (--stage pre-review):
  - Does NOT require --review-receipt, redcrag-v2-release-locked.md, or release-attestation.json.
  - Enforces Step A (strict JSON, SAFE_FDO_COMPONENT_RE, USTAR lengths, unique ids/slugs,
    short_sha, calendar YYYY-MM, non-empty 64-hex canonical digest, ledger recompute) ->
    Step B (anchored dirfd container evidence reads + mixed-phase policy validation) ->
    Step C (pre-write full-path conflict/case-alias check + pre-write dual clean-room gate ->
    atomic dirfd writes -> managed projects/ orphan convergence preserving 4 locked badges).

Stage 2 (--stage post-review):
  - Verifies ALL Stage 1 checks without mutating audited files, verifies ALL-PASS three-party
    --review-receipt hashes (including v21-verification-evidence.md and all evidence bundles),
    and creates/rebuilds release-attestation.json and .agents/rules/redcrag-v2-release-locked.md
    (never touching redcrag-v1-release-locked.md).
"""
from __future__ import annotations

import argparse
import csv
import fcntl
import gzip
import io
import json
import os
import re
import secrets
import stat
import sys
import tarfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from isolated_container_audit import evaluate_full_repo_evidence
from rating_policy_v12 import (
    ARCHIVE_STATUS_VALUES,
    FDO_HEADER_REQUIRED_KEYS,
    INTEROP_ROOT,
    PHASE33_ALLOWED_PROMOTION_SLUGS,
    PHASE33_PROBE_TARGETS_INTEROP_REL,
    PHASE33_PROBE_TARGETS_REPO_REL,
    PHASE33_PROMOTION_MANIFEST_REL,
    PHASE33_REVIEWS_REGEX,
    PHASE33_WORKFLOW_PATHS,
    PolicyError,
    REPO_ROOT,
    SAFE_FDO_COMPONENT_RE,
    _ISO_DATE_OR_TS_RE,
    canonical_json_bytes,
    canonical_json_bytes_pretty,
    canonical_phase33_evidence_relpath,
    compute_record_canonical_digests,
    find_forbidden_terms,
    loads_strict_json,
    parse_iso8601_utc,
    read_bytes_dirfd_from_root,
    read_bytes_nofollow,
    resolve_safe_repo_path,
    sha256_file_nofollow,
    sha256_hex,
    validate_live_monitoring_attestation,
    validate_monitoring_git_dir,
    validate_phase33_promotion_manifest,
    validate_public_link_url,
    validate_record_policy_and_lifecycle,
    validate_safe_rel_path,
)
from render_badge import render_badge_svg
from render_project_page import render_project_detail_html

DATA_START_MARKER = "<!-- REDCRAG_RATINGS_DATA_START -->"
DATA_END_MARKER = "<!-- REDCRAG_RATINGS_DATA_END -->"

LOCKED_HISTORICAL_BADGE_NAMES: frozenset[str] = frozenset({
    "browser-use-456ff15.svg",
    "example-5star-demo.svg",
    "example-stale.svg",
    "example-revoked.svg",
})

P0_VISIBLE_FORBIDDEN_RE = re.compile(
    r"([★☆]|\b\d+\s*/\s*5(?:\s*REF)?\b|\d+[–-]\d+\s*颗?星|(?:预估|参考|暂定)[^。；;\n]{0,16}\d+\s*颗?星|"
    r"\d+\s*颗?星(?:预估|预警)|参考星级|预估星级|预估定级|试运行预估|正式(?:公证)?签章将与第\s*\d+\s*批)",
    re.IGNORECASE,
)

CLEAN_ROOM_SCAN_TEXT_EXTS: frozenset[str] = frozenset({
    ".html", ".md", ".json", ".svg", ".yml", ".yaml", ".jsonl", ".csv", ".js", ".css", ".txt", ".xml", ".toml"
})

DEFAULT_EVIDENCE_DIR_REL = "reports/redcrag-series/batch-01-ratings/container-evidence"
ARCHIVE_META_PUBLIC_KEYS: tuple[str, ...] = (
    "archive_status",
    "archived_at",
    "reason",
    "revocation_notice_ref",
    "revoked_at_utc",
    "superseded_by_id",
    "superseded_by_record_id",
    "original_release_phase",
)
CATALOG_LITE_DIM_SHORT_MAX_CHARS = 48
CATALOG_LITE_HEADLINE_MAX_CHARS = 48
MAX_GZIP_SCAN_DECOMPRESSED_BYTES = 16 * 1024 * 1024

REQUIRED_FROZEN_BASELINE_PATHS: frozenset[str] = frozenset({
    ".agents/rules/offloop-web-style-locked.md",
    ".agents/rules/redcrag-v1-release-locked.md",
    "design/工作台v2.0/v2.0.0-天将盾极简治理台与大减法重构开发方案.md",
    "design/工作台v2.0/v2.1.0-天将盾隐形监理与两周市场试水方案.md",
    "docs/项目宪法与开发计划.md",
    "interop/redcrag/adversarial_test.go",
    "interop/redcrag/checks.go",
    "interop/redcrag/go.mod",
    "interop/redcrag/guard/redcrag_skill_guard.py",
    "interop/redcrag/install.ps1",
    "interop/redcrag/install.sh",
    "interop/redcrag/main.go",
    "interop/redcrag/main_test.go",
    "interop/redcrag/preflight.go",
    "interop/redcrag/preflight_other.go",
    "interop/redcrag/preflight_test.go",
    "interop/redcrag/preflight_unix.go",
    "interop/redcrag/receipt.go",
    "interop/redcrag/repro_lab/run_4_sabotage_cases.py",
    "interop/tianjiang-skill-guard/LICENSE",
    "interop/tianjiang-skill-guard/NOTICE",
    "interop/tianjiang-skill-guard/README.md",
    "interop/tianjiang-skill-guard/__pycache__/tianjiang_skill_guard.cpython-314.pyc",
    "interop/tianjiang-skill-guard/scan_public_market.py",
    "interop/tianjiang-skill-guard/tianjiang_skill_guard.py",
    "interop/tjs/README.md",
    "interop/tjs/checks.go",
    "interop/tjs/go.mod",
    "interop/tjs/main.go",
    "interop/tjs/main_test.go",
    "interop/tjs/receipt.go",
    "project-status.json",
})

FROZEN_SEAL_PATHS: frozenset[str] = REQUIRED_FROZEN_BASELINE_PATHS | frozenset({
    "reports/redcrag-series/batch-01-ratings/release-attestation.json",
    "reports/redcrag-series/batch-01-ratings/frozen-baseline-sha256.json",
    "reports/redcrag-series/batch-01-ratings/v21-verification-evidence.md",
    "reports/redcrag-series/batch-01-ratings/batch-01-audit-report.md",
    "reports/redcrag-series/batch-02-ratings/release-attestation.json",
    "reports/redcrag-series/v3-phase31/release-attestation.json",
    "reports/redcrag-series/v3-phase31/v3-phase31-live-seal-acceptance.md",
    ".agents/rules/redcrag-v1-release-locked.md",
    ".agents/rules/redcrag-v2-release-locked.md",
    ".agents/rules/redcrag-v2-batch02-release-locked.md",
    ".agents/rules/redcrag-v3-phase31-release-locked.md",
    "interop/redcrag/ratings/index.json",
    "interop/redcrag/ratings/published-camo-inventory.json",
    "interop/redcrag/ratings/drift-events.jsonl",
})
FROZEN_SEAL_PREFIXES: tuple[str, ...] = (
    "reports/redcrag-series/batch-01-ratings/",
    "reports/redcrag-series/batch-02-ratings/",
    "reports/redcrag-series/v3-phase31/",
    "docs/reviews/",
)
FROZEN_SEAL_PATHS_LOWER: frozenset[str] = frozenset(p.lower() for p in FROZEN_SEAL_PATHS)
FROZEN_SEAL_PREFIXES_LOWER: tuple[str, ...] = tuple(p.lower() for p in FROZEN_SEAL_PREFIXES)


def _resolve_stage2_candidate(repo_root: Path, repo_res: Path, raw_path: Path, label: str) -> Path:
    repo_raw_abs = Path(os.path.abspath(str(repo_root)))
    cand_abs = Path(os.path.abspath(str(raw_path if raw_path.is_absolute() else (repo_res / raw_path))))
    rel: Path | None = None
    for base in (repo_res, repo_raw_abs):
        try:
            rel = cand_abs.relative_to(base)
            break
        except ValueError:
            continue
    if rel is None or not rel.parts:
        raise PolicyError(f"{label} must stay inside repo_root: {cand_abs}")
    cur = repo_res
    for part in rel.parts:
        if part in ("", ".", ".."):
            raise PolicyError(f"{label} invalid path component: {part!r}")
        cur = cur / part
        if os.path.lexists(cur) and cur.is_symlink():
            raise PolicyError(f"{label} symlink forbidden at: {cur}")
    return cur


def _collect_frozen_inodes(repo_res: Path) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    frozen_file_ids: set[tuple[int, int]] = set()
    frozen_dir_ids: set[tuple[int, int]] = set()
    for rel in FROZEN_SEAL_PATHS:
        p = repo_res / rel
        if os.path.lexists(p):
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode):
                frozen_dir_ids.add((st.st_dev, st.st_ino))
            else:
                frozen_file_ids.add((st.st_dev, st.st_ino))
    for pref in FROZEN_SEAL_PREFIXES:
        d = repo_res / pref.rstrip("/")
        if os.path.lexists(d):
            st_d = os.lstat(d)
            if stat.S_ISDIR(st_d.st_mode):
                frozen_dir_ids.add((st_d.st_dev, st_d.st_ino))
                for root_dir, dirnames, filenames in os.walk(d, followlinks=False):
                    rp = Path(root_dir)
                    for dn in dirnames:
                        st_sub = os.lstat(rp / dn)
                        if stat.S_ISDIR(st_sub.st_mode):
                            frozen_dir_ids.add((st_sub.st_dev, st_sub.st_ino))
                    for fn in filenames:
                        st_fn = os.lstat(rp / fn)
                        frozen_file_ids.add((st_fn.st_dev, st_fn.st_ino))
            else:
                frozen_file_ids.add((st_d.st_dev, st_d.st_ino))
    return frozen_file_ids, frozen_dir_ids


def _ancestor_identity_key(repo_res: Path, cand: Path) -> tuple[int, int, tuple[str, ...]]:
    cur = cand
    tail: list[str] = []
    while True:
        if os.path.lexists(cur):
            st = os.lstat(cur)
            return (st.st_dev, st.st_ino, tuple(p.lower() for p in reversed(tail)))
        if cur == repo_res or cur.parent == cur:
            st = os.lstat(repo_res)
            return (st.st_dev, st.st_ino, tuple(p.lower() for p in cand.relative_to(repo_res).parts))
        tail.append(cur.name)
        cur = cur.parent


def _resolve_and_guard_stage2_outputs(
    repo_root: Path,
    repo_res: Path,
    attestation_out: Path | None,
    lock_rule_out: Path | None,
) -> tuple[Path, Path, set[tuple[int, int]], set[tuple[int, int]]]:
    if attestation_out is None or lock_rule_out is None:
        raise PolicyError(
            "--stage post-review requires explicit non-frozen --attestation-out and --lock-rule-out"
        )
    att_path = _resolve_stage2_candidate(repo_root, repo_res, attestation_out, "--attestation-out")
    lock_path = _resolve_stage2_candidate(repo_root, repo_res, lock_rule_out, "--lock-rule-out")
    frozen_file_ids, frozen_dir_ids = _collect_frozen_inodes(repo_res)

    for label_out, cand_p in (("--attestation-out", att_path), ("--lock-rule-out", lock_path)):
        cand_rel = cand_p.relative_to(repo_res).as_posix()
        cand_lower = cand_rel.lower()
        if cand_lower in FROZEN_SEAL_PATHS_LOWER or cand_lower.startswith(FROZEN_SEAL_PREFIXES_LOWER):
            raise PolicyError(f"{label_out} refuses to overwrite frozen seal/baseline path: {cand_rel}")
        anc = cand_p.parent
        while True:
            if os.path.lexists(anc):
                st_anc = os.lstat(anc)
                if (st_anc.st_dev, st_anc.st_ino) in frozen_dir_ids:
                    raise PolicyError(f"{label_out} refuses to overwrite frozen seal/baseline directory: {cand_rel}")
            if anc == repo_res or anc.parent == anc:
                break
            anc = anc.parent
        if os.path.lexists(cand_p):
            st_c = os.lstat(cand_p)
            if not stat.S_ISREG(st_c.st_mode):
                raise PolicyError(f"{label_out} refuses to overwrite non-regular file: {cand_rel}")
            if (st_c.st_dev, st_c.st_ino) in frozen_file_ids:
                raise PolicyError(f"{label_out} refuses to overwrite frozen file inode: {cand_rel}")

    att_rel = att_path.relative_to(repo_res).as_posix()
    lock_rel = lock_path.relative_to(repo_res).as_posix()
    if (
        att_rel.lower() == lock_rel.lower()
        or os.path.normcase(str(att_path)) == os.path.normcase(str(lock_path))
        or _ancestor_identity_key(repo_res, att_path) == _ancestor_identity_key(repo_res, lock_path)
    ):
        raise PolicyError("--attestation-out and --lock-rule-out must point to distinct files")
    if os.path.lexists(att_path) and os.path.lexists(lock_path):
        st_a = os.lstat(att_path)
        st_l = os.lstat(lock_path)
        if (st_a.st_dev, st_a.st_ino) == (st_l.st_dev, st_l.st_ino):
            raise PolicyError("--attestation-out and --lock-rule-out must point to distinct files (same inode)")

    for label_out, cand_p in (("--attestation-out", att_path), ("--lock-rule-out", lock_path)):
        if os.path.lexists(cand_p):
            cand_rel = cand_p.relative_to(repo_res).as_posix()
            raise PolicyError(
                f"{label_out} refuses to overwrite existing file (Stage 2 outputs are immutable create-only): {cand_rel}"
            )

    return att_path, lock_path, frozen_file_ids, frozen_dir_ids


def _assert_safe_stage2_parent_dirfd(fd: int, *, frozen_dir_ids: set[tuple[int, int]], label: str, seg: str) -> tuple[int, int]:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise PolicyError(f"{label} parent is not a directory: {seg!r}")
    if (st.st_dev, st.st_ino) in frozen_dir_ids:
        raise PolicyError(f"{label} refuses to overwrite frozen seal/baseline directory")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise PolicyError(f"{label} parent directory must be owned by current operator UID ({st.st_uid} != {os.geteuid()})")
    if st.st_mode & 0o022:
        raise PolicyError(
            f"{label} parent directory must not be group/world-writable (mode={oct(stat.S_IMODE(st.st_mode))})"
        )
    return st.st_dev, st.st_ino


def _open_dirfd_nofollow_ensure(
    repo_res: Path,
    dir_parts: tuple[str, ...],
    *,
    frozen_dir_ids: set[tuple[int, int]],
    label: str,
) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    cur_fd = os.open(str(repo_res), flags)
    try:
        _assert_safe_stage2_parent_dirfd(cur_fd, frozen_dir_ids=frozen_dir_ids, label=label, seg=".")
        for seg in dir_parts:
            try:
                next_fd = os.open(seg, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(seg, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(seg, flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            _assert_safe_stage2_parent_dirfd(cur_fd, frozen_dir_ids=frozen_dir_ids, label=label, seg=seg)
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _rollback_owned_leaf_in_dirfd(parent_fd: int, leaf: str, expected_inode: tuple[int, int]) -> None:
    try:
        st = os.lstat(leaf, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == expected_inode:
        os.unlink(leaf, dir_fd=parent_fd)
        try:
            os.fsync(parent_fd)
        except OSError:
            pass


def _write_stage2_file_create_only_in_dirfd(
    parent_fd: int,
    leaf: str,
    target_rel: str,
    data: bytes,
    *,
    frozen_file_ids: set[tuple[int, int]],
    forbid_inodes: set[tuple[int, int]] | frozenset[tuple[int, int]] = frozenset(),
    created_leaves: list[tuple[int, str, tuple[int, int]]] | None = None,
    label: str,
) -> tuple[str, tuple[int, int], bytes]:
    try:
        st_dst = os.lstat(leaf, dir_fd=parent_fd)
    except FileNotFoundError:
        st_dst = None
    if st_dst is not None:
        if stat.S_ISLNK(st_dst.st_mode):
            raise PolicyError(f"{label} symlink forbidden at: {target_rel}")
        if not stat.S_ISREG(st_dst.st_mode):
            raise PolicyError(f"{label} refuses to overwrite non-regular file: {target_rel}")
        dst_id = (st_dst.st_dev, st_dst.st_ino)
        if dst_id in frozen_file_ids:
            raise PolicyError(f"{label} refuses to overwrite frozen file inode: {target_rel}")
        if dst_id in forbid_inodes:
            raise PolicyError(f"{label} and peer output must point to distinct files (same inode)")
        raise PolicyError(f"{label} refuses to overwrite existing file (Stage 2 outputs are immutable create-only): {target_rel}")

    tmp_name = f".{leaf}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    linked = False
    tmp_unlinked = False
    tmp_id: tuple[int, int] | None = None
    tmp_entry: tuple[int, str, tuple[int, int]] | None = None
    try:
        try:
            tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=parent_fd)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(tmp_fd, view[written:])
                    if n <= 0:
                        raise PolicyError(f"{label} short write")
                    written += n
                os.fsync(tmp_fd)
                st_tmp = os.fstat(tmp_fd)
                tmp_id = (st_tmp.st_dev, st_tmp.st_ino)
            finally:
                os.close(tmp_fd)

            if tmp_id is None:
                raise PolicyError(f"{label} internal missing staging inode")
            tmp_entry = (parent_fd, tmp_name, tmp_id)
            if created_leaves is not None:
                created_leaves.append(tmp_entry)

            try:
                os.link(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            except FileExistsError as exc:
                raise PolicyError(
                    f"{label} concurrent or pre-existing target detected at atomic linkat commit (existing file untouched): {target_rel}"
                ) from exc
            linked = True
            if created_leaves is not None:
                created_leaves.append((parent_fd, leaf, tmp_id))
        finally:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
                tmp_unlinked = True
                if created_leaves is not None and tmp_entry is not None and tmp_entry in created_leaves:
                    created_leaves.remove(tmp_entry)
            except FileNotFoundError:
                tmp_unlinked = True
                if created_leaves is not None and tmp_entry is not None and tmp_entry in created_leaves:
                    created_leaves.remove(tmp_entry)
            except OSError as exc:
                if linked:
                    raise PolicyError(f"{label} failed to unlink staging temp file after linkat commit: {exc}") from exc

        os.fsync(parent_fd)

        rb_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=parent_fd)
        try:
            st_rb = os.fstat(rb_fd)
            if not stat.S_ISREG(st_rb.st_mode) or (st_rb.st_dev, st_rb.st_ino) != tmp_id or st_rb.st_nlink != 1:
                raise PolicyError(f"{label} post-linkat inode/nlink verification failed: {target_rel}")
            chunks: list[bytes] = []
            while True:
                buf = os.read(rb_fd, 65536)
                if not buf:
                    break
                chunks.append(buf)
            rb = b"".join(chunks)
            if rb != data:
                raise PolicyError(f"{label} post-linkat readback mismatch: {target_rel}")
            return sha256_hex(rb), tmp_id, rb
        finally:
            os.close(rb_fd)
    except Exception:
        if created_leaves is None and tmp_id is not None:
            if not tmp_unlinked:
                _rollback_owned_leaf_in_dirfd(parent_fd, tmp_name, tmp_id)
            if linked:
                _rollback_owned_leaf_in_dirfd(parent_fd, leaf, tmp_id)
        raise


AUTHOR_CONFLICT_ALIASES: tuple[str, ...] = (
    "workbuddy",
    "codebuddy",
    "tencent",
    "cursor",
    "cursor-agent",
    "codex",
    "openai",
)


def _check_ustar_path(rel_path: str) -> None:
    try:
        ti = tarfile.TarInfo(name=rel_path)
        ti.tobuf(tarfile.USTAR_FORMAT)
    except Exception as exc:
        raise PolicyError(f"Derived target path incompatible with USTAR_FORMAT: {rel_path!r} ({exc})") from exc


def escape_json_for_html_script(obj: Any) -> str:
    """Serialize JSON and escape HTML/JS-breaking characters per OWASP XSS guidance."""
    raw = json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _extract_runtime_summary(ev: dict[str, Any]) -> dict[str, Any] | None:
    if not ev:
        return None
    d2 = ev.get("d2_test", {})
    runs = ev.get("runs", {})
    return {
        "runner_kind": d2.get("runner_kind"),
        "suite_id": d2.get("suite_id"),
        "protocol_clause": d2.get("protocol_clause"),
        "external_per_case_exec_proof_status": d2.get("external_per_case_exec_proof_status"),
        "passed": d2.get("passed"),
        "failed": d2.get("failed"),
        "skipped": d2.get("skipped"),
        "confirmed_runtime_observations": d2.get("confirmed_runtime_observations"),
        "runs_summary": {
            k: {
                "inotify_healthy": v.get("inotify_healthy"),
                "sinkhole_flow_count": v.get("sinkhole_flow_count"),
                "ptrace_errors": v.get("ptrace_errors"),
                "unexpected_sigtrap_count": v.get("unexpected_sigtrap_count"),
                "isolation_ok": bool(
                    v.get("observer_volume_isolation", {}).get("target_has_zero_observer_mount")
                    and v.get("observer_volume_isolation", {}).get("target_mountinfo_clean")
                    and v.get("observer_volume_isolation", {}).get("target_uid10001_probe_errno") == "ENOENT"
                ),
            }
            for k, v in runs.items()
        },
    }


def resolve_evidence_relpath(
    record: dict[str, Any],
    *,
    is_history: bool = False,
    archive_status: str | None = None,
    default_evidence_dir_rel: str = DEFAULT_EVIDENCE_DIR_REL,
) -> str:
    """Single deterministic repo-root-relative evidence path resolver shared by Stage 1, receipt binding, and L3."""
    explicit = record.get("evidence_relpath")
    if explicit is not None:
        if not isinstance(explicit, str) or not explicit or explicit != explicit.strip():
            raise PolicyError(f"[{record.get('id')}] Invalid explicit evidence_relpath: {explicit!r}")
        parts = validate_safe_rel_path(explicit)
        norm = "/".join(parts)
        if not norm.startswith("reports/redcrag-series/") or not norm.endswith(".json"):
            raise PolicyError(f"[{record.get('id')}] evidence_relpath must stay under reports/redcrag-series/*.json: {norm!r}")
        return norm

    base_parts = validate_safe_rel_path(default_evidence_dir_rel)
    base_rel = "/".join(base_parts)
    slug = str(record.get("slug") or "")
    if not SAFE_FDO_COMPONENT_RE.fullmatch(slug):
        raise PolicyError(f"Invalid slug while resolving default evidence path: {slug!r}")
    if is_history and archive_status != "promoted_p0_snapshot":
        rid = str(record.get("id") or "")
        if not SAFE_FDO_COMPONENT_RE.fullmatch(rid):
            raise PolicyError(f"Invalid id while resolving default historical evidence path: {rid!r}")
        return f"{base_rel}/history/{slug}/{rid}.json"
    return f"{base_rel}/{slug}.json"


def _trim_summary(text: Any, max_chars: int) -> str:
    if not isinstance(text, str):
        return ""
    s = re.sub(r"\s+", " ", text).strip()
    if len(s) <= max_chars:
        return s
    return s[: max(1, max_chars - 1)].rstrip() + "…"


def _derive_signal_flags(ev: dict[str, Any] | None) -> dict[str, bool | int | None]:
    if not isinstance(ev, dict):
        return {"dnt_supported": None, "has_curl_pipe": None, "skip_count": None}
    so = ev.get("static_observations") if isinstance(ev.get("static_observations"), dict) else {}
    si = ev.get("secrets_and_install") if isinstance(ev.get("secrets_and_install"), dict) else {}
    d2 = ev.get("d2_test") if isinstance(ev.get("d2_test"), dict) else {}

    dnt_supported: bool | None = None
    if isinstance(so.get("observed_dnt_ref_count"), int) and not isinstance(so.get("observed_dnt_ref_count"), bool):
        dnt_supported = so["observed_dnt_ref_count"] > 0
    elif isinstance(so.get("dnt_env_refs"), int) and not isinstance(so.get("dnt_env_refs"), bool):
        dnt_supported = so["dnt_env_refs"] > 0
    elif isinstance(so.get("observed_dnt_file_count"), int) and not isinstance(so.get("observed_dnt_file_count"), bool):
        dnt_supported = so["observed_dnt_file_count"] > 0

    has_curl_pipe: bool | None = None
    unv_pipe = si.get("unverified_pipe_to_shell_scripts")
    obs_pipe = so.get("observed_curl_pipe_count")
    obs_pipe_prod = so.get("observed_curl_pipe_product_count")
    if isinstance(unv_pipe, int) and not isinstance(unv_pipe, bool):
        has_curl_pipe = unv_pipe > 0
    elif isinstance(obs_pipe_prod, int) and not isinstance(obs_pipe_prod, bool):
        has_curl_pipe = obs_pipe_prod > 0
    elif isinstance(obs_pipe, int) and not isinstance(obs_pipe, bool):
        has_curl_pipe = obs_pipe > 0

    cov = so.get("coverage_scope") if isinstance(so.get("coverage_scope"), dict) else {}
    force_skip_unknown = (cov.get("test_skip_coverage") == "UNKNOWN") or (
        "observed_skip_count" in so and so.get("observed_skip_count") is None
    )
    skip_count: int | None = None
    if not force_skip_unknown:
        for cand in (
            d2.get("skipped"),
            so.get("observed_skip_count"),
            so.get("observed_ts_skip_count"),
        ):
            if isinstance(cand, int) and not isinstance(cand, bool):
                skip_count = cand
                break
        if skip_count is None and isinstance(so.get("static_skip_inventory"), list):
            skip_count = len(so["static_skip_inventory"])

    return {
        "dnt_supported": dnt_supported,
        "has_curl_pipe": has_curl_pipe,
        "skip_count": skip_count,
    }


def _project_public_archive_meta(archive_meta: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(archive_meta, dict):
        return {}
    return {
        key: archive_meta[key]
        for key in ARCHIVE_META_PUBLIC_KEYS
        if key in archive_meta and archive_meta[key] is not None
    }


def _csv_safe_cell(val: str) -> str:
    if "\r" in val or "\n" in val or "\x00" in val:
        raise PolicyError(f"CSV cell contains illegal control character: {val!r}")
    stripped = val.lstrip(" \t")
    if val.startswith("\t") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        return "'" + val
    return val


def _validate_iso_ts(val: Any, *, label: str) -> str:
    if not isinstance(val, str) or not _ISO_DATE_OR_TS_RE.fullmatch(val):
        raise PolicyError(f"Invalid ISO date/timestamp for {label}: {val!r}")
    return val


def build_layered_derived_files(
    *,
    index_data: dict[str, Any],
    evidence_by_slug: dict[str, dict[str, Any]],
    expected_site_files: dict[str, bytes],
    hist_ev_by_id: dict[str, dict[str, Any]] | None = None,
    signal_flags_by_slug: dict[str, dict[str, bool | int | None]] | None = None,
    hist_signal_flags_by_id: dict[str, dict[str, bool | int | None]] | None = None,
) -> dict[str, Any]:
    """Deterministically derive catalog-lite.json, modified.csv, and all.jsonl.gz from verified inputs."""
    records = index_data.get("records")
    hist_list = index_data.get("historical_records")
    if not isinstance(records, list) or not isinstance(hist_list, list):
        raise PolicyError("index_data must include records[] and historical_records[]")

    catalog_records: list[dict[str, Any]] = []
    csv_rows: list[tuple[str, str, str, str, str, str, str, str]] = []
    jsonl_entries: list[tuple[int, str, str, dict[str, Any]]] = []
    default_updated_at = _validate_iso_ts(index_data.get("updated_at"), label="index.updated_at")

    for rec in records:
        slug = str(rec["slug"])
        rid = str(rec["id"])
        rec_rel = f"projects/{slug}/record.json"
        if rec_rel not in expected_site_files:
            raise PolicyError(f"Missing verified FDO record.json bytes for {slug!r}")
        rec_file_sha = sha256_hex(expected_site_files[rec_rel])
        ov = rec.get("lifecycle_overlay") if isinstance(rec.get("lifecycle_overlay"), dict) else {}
        if signal_flags_by_slug is not None and slug in signal_flags_by_slug:
            sig = signal_flags_by_slug[slug]
        else:
            sig = _derive_signal_flags(evidence_by_slug.get(slug))
        dims_lite: dict[str, dict[str, Any]] = {}
        for dk in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install"):
            dv = (rec.get("dimensions") or {}).get(dk) or {}
            dims_lite[dk] = {
                "state": dv.get("state") or dv.get("status") or "NOT_TESTED",
            }

        catalog_records.append({
            "id": rid,
            "slug": slug,
            "repo": rec.get("repo"),
            "short_sha": rec.get("short_sha"),
            "tested_month": rec.get("tested_month"),
            "category": rec.get("category"),
            "ecosystem": rec.get("ecosystem"),
            "license": rec.get("license"),
            "stars_snapshot": rec.get("stars_snapshot"),
            "assessment_track": rec.get("assessment_track"),
            "rating_mode": rec.get("rating_mode"),
            "official_stars": rec.get("official_stars"),
            "freshness_state": rec.get("freshness_state"),
            "dimensions": dims_lite,
            "dnt_supported": sig["dnt_supported"],
            "has_curl_pipe": sig["has_curl_pipe"],
            "skip_count": sig["skip_count"],
            "headline_zh": _trim_summary(rec.get("headline_zh") or "", CATALOG_LITE_HEADLINE_MAX_CHARS),
            "record_json_sha256": rec_file_sha,
            "canonical_record_sha256": rec.get("canonical_record_sha256"),
        })

        csha = str(rec.get("commit_sha") or rec.get("tested_commit_sha") or "")
        updated_at = _validate_iso_ts(
            ov.get("updated_at_utc") if ov.get("updated_at_utc") is not None else default_updated_at,
            label=f"[{rid}].updated_at",
        )
        csv_rows.append((
            slug,
            rid,
            csha,
            updated_at,
            str(rec.get("assessment_track") or ""),
            str(rec.get("rating_mode") or ""),
            str(rec.get("canonical_record_sha256") or ""),
            rec_file_sha,
        ))

        line_obj = dict(rec)
        line_obj["record_depth"] = "current"
        line_obj["record_json_sha256"] = rec_file_sha
        line_obj["dnt_supported"] = sig["dnt_supported"]
        line_obj["has_curl_pipe"] = sig["has_curl_pipe"]
        line_obj["skip_count"] = sig["skip_count"]
        jsonl_entries.append((0, slug, rid, line_obj))

    historical_index: dict[str, dict[str, Any]] = {}
    for item in hist_list:
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = str(hrec["slug"])
        hid = str(hrec["id"])
        h_rel = f"projects/{hslug}/history/{hid}/record.json"
        if h_rel not in expected_site_files:
            raise PolicyError(f"Missing verified historical FDO record.json bytes for {hid!r}")
        h_file_sha = sha256_hex(expected_site_files[h_rel])
        proj_meta = _project_public_archive_meta(hmeta)
        historical_index[hid] = {
            "id": hid,
            "slug": hslug,
            "path": h_rel,
            "record_json_sha256": h_file_sha,
            "canonical_record_sha256": hrec.get("canonical_record_sha256"),
            "archive_meta": proj_meta,
        }

        h_ov = hrec.get("lifecycle_overlay") if isinstance(hrec.get("lifecycle_overlay"), dict) else {}
        h_csha = str(hrec.get("commit_sha") or hrec.get("tested_commit_sha") or "")
        raw_h_updated = (
            proj_meta.get("archived_at")
            if proj_meta.get("archived_at") is not None
            else (h_ov.get("updated_at_utc") if h_ov.get("updated_at_utc") is not None else default_updated_at)
        )
        h_updated = _validate_iso_ts(raw_h_updated, label=f"[{hid}].updated_at")
        csv_rows.append((
            hslug,
            hid,
            h_csha,
            h_updated,
            str(hrec.get("assessment_track") or ""),
            str(hrec.get("rating_mode") or ""),
            str(hrec.get("canonical_record_sha256") or ""),
            h_file_sha,
        ))

        if hist_signal_flags_by_id is not None and hid in hist_signal_flags_by_id:
            h_sig = hist_signal_flags_by_id[hid]
        else:
            h_sig = _derive_signal_flags((hist_ev_by_id or {}).get(hid))
        h_line_obj = dict(hrec)
        h_line_obj["record_depth"] = "history"
        h_line_obj["record_json_sha256"] = h_file_sha
        h_line_obj["archive_meta"] = proj_meta
        h_line_obj["dnt_supported"] = h_sig["dnt_supported"]
        h_line_obj["has_curl_pipe"] = h_sig["has_curl_pipe"]
        h_line_obj["skip_count"] = h_sig["skip_count"]
        jsonl_entries.append((1, hslug, hid, h_line_obj))

    catalog_obj = {
        "schema_version": "redcrag-catalog-lite/1.0",
        "protocol_version": index_data.get("protocol_version"),
        "release_phase": index_data.get("release_phase"),
        "updated_at": index_data.get("updated_at"),
        "transparency_ledger": index_data.get("transparency_ledger", {}),
        "records": catalog_records,
        "historical_index": historical_index,
    }
    catalog_lite_bytes = canonical_json_bytes(catalog_obj) + b"\n"

    csv_buf = io.StringIO(newline="")
    writer = csv.writer(csv_buf, lineterminator="\n")
    writer.writerow([
        "slug",
        "id",
        "commit_sha",
        "updated_at",
        "assessment_track",
        "rating_mode",
        "canonical_record_sha256",
        "record_json_sha256",
    ])
    for row in sorted(csv_rows, key=lambda r: (r[0], r[1])):
        writer.writerow([_csv_safe_cell(str(cell)) for cell in row])
    modified_csv_bytes = csv_buf.getvalue().encode("utf-8")

    jsonl_lines = [
        canonical_json_bytes(obj)
        for _depth_ord, _s, _i, obj in sorted(jsonl_entries, key=lambda item: (item[0], item[1], item[2]))
    ]
    jsonl_raw = b"\n".join(jsonl_lines) + (b"\n" if jsonl_lines else b"")
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(jsonl_raw)
    all_jsonl_gz_bytes = gz_buf.getvalue()

    return {
        "catalog_lite_bytes": catalog_lite_bytes,
        "catalog_lite_sha256": sha256_hex(catalog_lite_bytes),
        "modified_csv_bytes": modified_csv_bytes,
        "modified_csv_sha256": sha256_hex(modified_csv_bytes),
        "all_jsonl_gz_bytes": all_jsonl_gz_bytes,
        "all_jsonl_gz_sha256": sha256_hex(all_jsonl_gz_bytes),
    }


def attach_derived_files(
    expected_site_files: dict[str, bytes],
    expected_interop_files: dict[str, bytes],
    derived: dict[str, Any],
) -> None:
    """Attach identically computed derived files to both site and interop expected byte maps."""
    for rel, key in (
        ("ratings/catalog-lite.json", "catalog_lite_bytes"),
        ("ratings/modified.csv", "modified_csv_bytes"),
        ("ratings/all.jsonl.gz", "all_jsonl_gz_bytes"),
    ):
        raw = derived[key]
        expected_site_files[rel] = raw
        expected_interop_files[rel] = raw


def build_site_payload(
    index_data: dict[str, Any],
    evidence_by_slug: dict[str, dict[str, Any]],
    historical_evidence_by_id: dict[str, dict[str, Any]] | None = None,
    *,
    catalog_lite_sha256: str | None = None,
    catalog_lite_rel: str = "ratings/catalog-lite.json",
    modified_csv_sha256: str | None = None,
    all_jsonl_gz_sha256: str | None = None,
) -> dict[str, Any]:
    """Build lightweight site bootstrap payload (zero full records[] injection; locks catalog-lite digest)."""
    hist_raw = index_data.get("historical_records")
    recs_raw = index_data.get("records")
    if not isinstance(hist_raw, list):
        raise PolicyError("ratings/index.json must explicitly declare top-level list 'historical_records'")
    if not isinstance(recs_raw, list):
        raise PolicyError("ratings/index.json must explicitly declare top-level list 'records'")
    _ = evidence_by_slug, historical_evidence_by_id
    for label, digest in (
        ("catalog_lite_sha256", catalog_lite_sha256),
        ("modified_csv_sha256", modified_csv_sha256),
        ("all_jsonl_gz_sha256", all_jsonl_gz_sha256),
    ):
        if digest is not None and (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise PolicyError(f"Invalid 64-hex {label}: {digest!r}")
    return {
        "schema_version": "redcrag-site-bootstrap/3.0",
        "index_schema_version": index_data.get("schema_version"),
        "protocol_version": index_data.get("protocol_version"),
        "release_phase": index_data.get("release_phase"),
        "updated_at": index_data.get("updated_at"),
        "transparency_ledger": index_data.get("transparency_ledger", {}),
        "record_count": len(recs_raw),
        "historical_record_count": len(hist_raw),
        "catalog_lite_rel": catalog_lite_rel,
        "catalog_lite_sha256": catalog_lite_sha256,
        "modified_csv_sha256": modified_csv_sha256,
        "all_jsonl_gz_sha256": all_jsonl_gz_sha256,
    }


def inject_html_data(html_text: str, payload: dict[str, Any]) -> str:
    s_idx = html_text.find(DATA_START_MARKER)
    e_idx = html_text.find(DATA_END_MARKER)
    if s_idx < 0 or e_idx < 0 or e_idx <= s_idx:
        raise PolicyError("index.html missing REDCRAG_RATINGS_DATA_START/END markers")
    escaped = escape_json_for_html_script(payload)
    block = (
        f"{DATA_START_MARKER}\n"
        f'<script id="redcrag-ratings-json" type="application/json">\n'
        f"{escaped}\n"
        f"</script>\n"
        f"  {DATA_END_MARKER}"
    )
    return html_text[:s_idx] + block + html_text[e_idx + len(DATA_END_MARKER) :]


def build_fdo_header_dict(
    record: dict[str, Any],
    *,
    record_bytes: bytes,
    output_depth: str,
) -> dict[str, Any]:
    """Construct the exact 23-key redcrag-fdo-header/1.0 object."""
    slug = str(record["slug"])
    rid = str(record["id"])
    csha = str(record.get("commit_sha") or record.get("tested_commit_sha"))
    is_hist = output_depth == "history"
    header = {
        "schema_version": "redcrag-fdo-header/1.0",
        "fdo_pid": f"redcrag:fdo:{rid}",
        "slug": slug,
        "id": rid,
        "repo": record["repo"],
        "repo_url": record["repo_url"],
        "commit_sha": csha,
        "short_sha": record["short_sha"],
        "tested_month": record["tested_month"],
        "protocol_version": record["protocol_version"],
        "profile": record["profile"],
        "category": record["category"],
        "assessment_track": record["assessment_track"],
        "rating_mode": record["rating_mode"],
        "notary_status": (record.get("notary_attestation") or {}).get("status"),
        "official_stars": record.get("official_stars"),
        "freshness_state": record.get("freshness_state"),
        "canonical_record_sha256": record["canonical_record_sha256"],
        "evidence_bundle_sha256": record["evidence_bundle_sha256"],
        "record_file_sha256": sha256_hex(record_bytes),
        "record_rel": "./record.json",
        "badge_root_rel": "./badge.svg" if is_hist else f"ratings/badges/{slug}.svg",
        "detail_page_site_rel": f"projects/{slug}/history/{rid}/index.html" if is_hist else f"projects/{slug}/index.html",
    }
    if frozenset(header.keys()) != FDO_HEADER_REQUIRED_KEYS:
        raise PolicyError(f"Internal FDO header key mismatch: {sorted(header.keys())}")
    return header


def compute_site_deploy_manifest(
    *,
    repo_root: Path,
    interop_root: Path,
    site_dir: Path,
    records: list[dict[str, Any]],
    historical_records: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    site_memory_overrides: dict[str, bytes] | None = None,
    interop_memory_overrides: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Build exact 2-target manifest covering current & historical FDO modules and badges."""
    gh_pages_files: dict[str, dict[str, Any]] = {}
    main_repo_files: dict[str, dict[str, Any]] = {}
    repo_res = repo_root.resolve()
    site_res = site_dir.resolve()
    interop_res = interop_root.resolve()
    site_ov = site_memory_overrides or {}
    interop_ov = interop_memory_overrides or {}

    def _add_site(dest_rel: str, site_rel: str) -> None:
        _check_ustar_path(dest_rel)
        src_rel = (site_res / site_rel).relative_to(repo_res).as_posix()
        data = site_ov[site_rel] if site_rel in site_ov else read_bytes_dirfd_from_root(site_res, site_rel)
        gh_pages_files[dest_rel] = {
            "source_rel": src_rel,
            "sha256": sha256_hex(data),
            "size_bytes": len(data),
        }

    def _add_interop_to_target(target_map: dict[str, dict[str, Any]], dest_rel: str, interop_rel: str) -> None:
        _check_ustar_path(dest_rel)
        src_rel = (interop_res / interop_rel).relative_to(repo_res).as_posix()
        data = interop_ov[interop_rel] if interop_rel in interop_ov else read_bytes_dirfd_from_root(interop_res, interop_rel)
        target_map[dest_rel] = {
            "source_rel": src_rel,
            "sha256": sha256_hex(data),
            "size_bytes": len(data),
        }

    # gh_pages_site mappings
    _add_site("index.html", "index.html")
    _add_interop_to_target(gh_pages_files, "ratings/index.json", "ratings/index.json")
    for derived_rel in ("ratings/catalog-lite.json", "ratings/modified.csv", "ratings/all.jsonl.gz"):
        _add_site(derived_rel, derived_rel)
    _add_interop_to_target(gh_pages_files, "PROTOCOL.md", "PROTOCOL.md")
    for inst_name in ("install.sh", "install.ps1"):
        inst_p = interop_res / inst_name
        if inst_p.exists():
            _add_interop_to_target(gh_pages_files, inst_name, inst_name)
    for rec in records:
        slug = rec["slug"]
        _add_site(f"ratings/badges/{slug}.svg", f"ratings/badges/{slug}.svg")
        for fname in ("index.html", "fdo-header.json", "record.json"):
            _add_site(f"projects/{slug}/{fname}", f"projects/{slug}/{fname}")
    for h_entry in historical_records:
        h_rec = h_entry["record"]
        h_meta = h_entry.get("archive_meta") or {}
        slug = str(h_rec["slug"])
        hid = str(h_rec["id"])
        for fname in ("index.html", "fdo-header.json", "record.json", "badge.svg"):
            _add_site(f"projects/{slug}/history/{hid}/{fname}", f"projects/{slug}/history/{hid}/{fname}")
        if h_meta.get("archive_status") == "promoted_p0_snapshot":
            for fname in ("frozen-p0-record.json", "frozen-p0-fdo-header.json"):
                _add_site(f"projects/{slug}/history/{hid}/{fname}", f"projects/{slug}/history/{hid}/{fname}")

    assets_dir = site_res / "assets"
    if assets_dir.exists():
        for ap in sorted(assets_dir.iterdir()):
            if not ap.name.startswith("."):
                if ap.is_symlink() or not ap.is_file():
                    raise PolicyError(f"Non-regular or symlink file forbidden in site assets: {ap}")
                _add_site(f"assets/{ap.name}", f"assets/{ap.name}")

    # github_main_repo mappings
    _add_interop_to_target(main_repo_files, "PROTOCOL.md", "PROTOCOL.md")
    _add_interop_to_target(main_repo_files, "ratings/index.json", "ratings/index.json")
    for derived_rel in ("ratings/catalog-lite.json", "ratings/modified.csv", "ratings/all.jsonl.gz"):
        _add_interop_to_target(main_repo_files, derived_rel, derived_rel)
    _add_interop_to_target(main_repo_files, "ratings/published-camo-inventory.json", "ratings/published-camo-inventory.json")
    _add_interop_to_target(main_repo_files, "ratings/drift-events.jsonl", "ratings/drift-events.jsonl")
    if (repo_res / PHASE33_PROBE_TARGETS_REPO_REL).exists():
        pt_data = read_bytes_dirfd_from_root(repo_res, PHASE33_PROBE_TARGETS_REPO_REL)
        _check_ustar_path(PHASE33_PROBE_TARGETS_INTEROP_REL)
        main_repo_files[PHASE33_PROBE_TARGETS_INTEROP_REL] = {
            "source_rel": PHASE33_PROBE_TARGETS_REPO_REL,
            "sha256": sha256_hex(pt_data),
            "size_bytes": len(pt_data),
        }
    _add_interop_to_target(main_repo_files, ".github/workflows/freshness-monitor.yml", ".github/workflows/freshness-monitor.yml")
    for opt_wf in (".github/workflows/apply-stale-downgrade.yml", ".github/workflows/deploy-l3-pages.yml"):
        if opt_wf in interop_ov or (interop_res / opt_wf).exists():
            _add_interop_to_target(main_repo_files, opt_wf, opt_wf)
    _add_interop_to_target(main_repo_files, ".github/ISSUE_TEMPLATE/rating-request.yml", ".github/ISSUE_TEMPLATE/rating-request.yml")
    for rec in records:
        slug = rec["slug"]
        _add_interop_to_target(main_repo_files, f"ratings/badges/{slug}.svg", f"ratings/badges/{slug}.svg")
        for fname in ("fdo-header.json", "record.json"):
            _add_interop_to_target(main_repo_files, f"ratings/projects/{slug}/{fname}", f"ratings/projects/{slug}/{fname}")
    for h_entry in historical_records:
        h_rec = h_entry["record"]
        h_meta = h_entry.get("archive_meta") or {}
        slug = str(h_rec["slug"])
        hid = str(h_rec["id"])
        for fname in ("fdo-header.json", "record.json", "badge.svg"):
            _add_interop_to_target(
                main_repo_files,
                f"ratings/projects/{slug}/history/{hid}/{fname}",
                f"ratings/projects/{slug}/history/{hid}/{fname}",
            )
        if h_meta.get("archive_status") == "promoted_p0_snapshot":
            for fname in ("frozen-p0-record.json", "frozen-p0-fdo-header.json"):
                _add_interop_to_target(
                    main_repo_files,
                    f"ratings/projects/{slug}/history/{hid}/{fname}",
                    f"ratings/projects/{slug}/history/{hid}/{fname}",
                )

    for sname in (
        "rating_policy_v12.py",
        "render_badge.py",
        "render_project_page.py",
        "validate_and_sync_ratings.py",
        "check_freshness.py",
        "apply_stale_downgrade.py",
        "export_signing_payloads.py",
        "isolated_container_audit.py",
        "batch_static_scanner.py",
        "go_test_ast_scan.go",
        "pid_observer.c",
        "run_batch01_container_audits.py",
        "run_phase33_container_audits.py",
        "test_isolated_container_audit.py",
        "test_batch_static_scanner.py",
        "test_render_badge.py",
        "test_render_project_page.py",
        "test_validate_and_sync_ratings.py",
        "test_check_freshness.py",
        "test_apply_stale_downgrade.py",
    ):
        sp = interop_res / "scripts" / sname
        if sp.exists():
            _add_interop_to_target(main_repo_files, f"scripts/{sname}", f"scripts/{sname}")

    return {
        "schema_version": "redcrag-site-manifest/2.1",
        "protocol_version": "redcrag-protocol/1.3",
        "targets": {
            "gh_pages_site": {
                "dest_root_hint": "gh-pages",
                "files": gh_pages_files,
            },
            "github_main_repo": {
                "dest_root_hint": "main",
                "files": main_repo_files,
            },
        },
    }


def required_review_artifact_paths(
    repo_root: Path,
    manifest: dict[str, Any],
    records: list[dict[str, Any]],
    *,
    historical_records: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    precomputed_hashes: dict[str, str] | None = None,
    default_evidence_dir_rel: str = DEFAULT_EVIDENCE_DIR_REL,
    release_phase: str = "p0_archive",
    promotion_manifest: dict[str, Any] | None = None,
    promotion_manifest_rel: str | None = None,
    live_att: dict[str, Any] | None = None,
    exclude_relpaths: set[str] | frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Return every release-critical file whose SHA-256 MUST be bound inside Stage 2/3 review receipts (strictly non-self-referential)."""
    req: dict[str, str] = {}
    for t in manifest.get("targets", {}).values():
        for e in t.get("files", {}).values():
            srel = e["source_rel"]
            if srel not in exclude_relpaths:
                req[srel] = e["sha256"]

    extra_rels = [
        "design/redcrag-brand-and-site/site-deploy-manifest.json",
        "design/redcrag-brand-and-site/DEPLOYMENT-AND-BRAND-CHECKLIST.md",
        "scripts/redcrag_l3_verify_and_stage.py",
        "scripts/test_redcrag_l3_verify_and_stage.py",
        "reports/redcrag-series/batch-01-ratings/batch-01-audit-report.md",
        "reports/redcrag-series/batch-01-ratings/frozen-baseline-sha256.json",
        "reports/redcrag-series/batch-01-ratings/v21-verification-evidence.md",
        "reports/redcrag-series/v3-phase31/v3-phase31-verification-evidence.md",
        "docs/plans/2026-11-30-redcrag-v3-phase31-execution-spec.md",
        "docs/reviews/2026-11-30-redcrag-v3-phase31-budget-amendment-prebuild-r4.md",
    ]
    repo_res = repo_root.resolve()
    for p32_rel in (
        "docs/plans/2026-11-30-redcrag-v3-phase32-scanner-and-batch03-plan.md",
        "docs/reviews/2026-11-30-redcrag-v3-phase32-prebuild-r7.md",
        "reports/redcrag-series/batch-03-ratings/batch-03-candidates.json",
        "reports/redcrag-series/batch-03-ratings/prework-frozen-archive-sha256.json",
        "reports/redcrag-series/batch-03-ratings/batch-03-audit-report.md",
    ):
        if _is_batch03_workspace(repo_root) or (repo_res / p32_rel).exists():
            extra_rels.append(p32_rel)

    if release_phase == "p1_live_monitored":
        for p33_rel in (
            "docs/红岩-项目宪法-v1.7.0.md",
            "docs/红岩-项目宪法-v1.8.0.md",
            "docs/plans/2026-12-01-redcrag-v3-phase33-p1-stars-plan.md",
            "docs/reviews/2026-12-01-redcrag-v3-phase32-to-33-p1-stars-prebuild-r10.md",
            PHASE33_PROBE_TARGETS_REPO_REL,
        ):
            if _is_batch03_workspace(repo_root) or (repo_res / p33_rel).exists():
                extra_rels.append(p33_rel)
        pm_rel = promotion_manifest_rel or (
            PHASE33_PROMOTION_MANIFEST_REL if (repo_res / PHASE33_PROMOTION_MANIFEST_REL).exists() else None
        )
        if pm_rel:
            extra_rels.append(pm_rel)
        if isinstance(promotion_manifest, dict):
            m1_rcpt = str(promotion_manifest.get("m1_postbuild_receipt_path") or "").strip()
            if not m1_rcpt or not re.fullmatch(PHASE33_REVIEWS_REGEX, m1_rcpt):
                raise PolicyError(
                    f"p1_live_monitored requires distinct signed M1 post-build review receipt binding, got {m1_rcpt!r}"
                )
            if m1_rcpt in exclude_relpaths:
                raise PolicyError(
                    f"M1 post-build review receipt {m1_rcpt!r} MUST be distinct from the M2 post-build receipt under verification"
                )
            extra_rels.append(m1_rcpt)
        if isinstance(live_att, dict):
            for snap_rel in (
                live_att.get("github_run_snapshot_path"),
                (live_att.get("probe_heartbeat_artifact") or {}).get("snapshot_path"),
            ):
                if isinstance(snap_rel, str) and snap_rel.strip():
                    extra_rels.append(snap_rel.strip())

    for rec in records:
        if rec.get("slug"):
            extra_rels.append(
                resolve_evidence_relpath(rec, is_history=False, default_evidence_dir_rel=default_evidence_dir_rel)
            )
    for h_entry in historical_records:
        h_rec = h_entry.get("record") or {}
        h_meta = h_entry.get("archive_meta") or {}
        if h_rec.get("slug") and h_rec.get("id"):
            extra_rels.append(
                resolve_evidence_relpath(
                    h_rec,
                    is_history=True,
                    archive_status=h_meta.get("archive_status"),
                    default_evidence_dir_rel=default_evidence_dir_rel,
                )
            )

    for rel in extra_rels:
        if rel in exclude_relpaths:
            continue
        if precomputed_hashes and rel in precomputed_hashes:
            req[rel] = precomputed_hashes[rel]
        else:
            req[rel] = sha256_hex(read_bytes_dirfd_from_root(repo_root, rel))
    return req


def verify_frozen_baseline_snapshot(repo_root: Path) -> int:
    """Verify exact 32-path coverage and SHA-256 integrity of frozen-baseline-sha256.json."""
    snap_bytes = read_bytes_dirfd_from_root(repo_root, "reports/redcrag-series/batch-01-ratings/frozen-baseline-sha256.json")
    snap_obj = loads_strict_json(snap_bytes.decode("utf-8"), label="frozen-baseline-sha256.json")
    if not isinstance(snap_obj, dict) or not snap_obj:
        raise PolicyError("frozen-baseline-sha256.json must be a non-empty JSON object")
    snap_keys = set(snap_obj.keys())
    if snap_keys != REQUIRED_FROZEN_BASELINE_PATHS:
        missing = sorted(REQUIRED_FROZEN_BASELINE_PATHS - snap_keys)
        extra = sorted(snap_keys - REQUIRED_FROZEN_BASELINE_PATHS)
        raise PolicyError(f"Frozen baseline key set mismatch (missing={missing}, extra={extra})")
    for rel, exp_sha in snap_obj.items():
        if not isinstance(exp_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
            raise PolicyError(f"Invalid SHA-256 entry in frozen baseline for {rel!r}")
        got_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, rel))
        if got_sha != exp_sha:
            raise PolicyError(f"Frozen baseline mismatch for {rel}: {got_sha} != {exp_sha}")
    return len(snap_obj)


PREWORK_ARCHIVE_REL = "reports/redcrag-series/batch-03-ratings/prework-frozen-archive-sha256.json"
BATCH03_CANDIDATES_REL = "reports/redcrag-series/batch-03-ratings/batch-03-candidates.json"


def _is_batch03_workspace(repo_root: Path) -> bool:
    repo_res = repo_root.resolve()
    return (
        (repo_res / PREWORK_ARCHIVE_REL).exists()
        or (repo_res / BATCH03_CANDIDATES_REL).exists()
        or (repo_res / "docs/plans/2026-11-30-redcrag-v3-phase32-scanner-and-batch03-plan.md").exists()
        or (repo_res / "reports/redcrag-series/v3-phase31/release-attestation.json").exists()
    )


def _walk_regular_files_rel(base_root: Path, rel_prefix: str) -> dict[str, bytes]:
    target_dir = base_root / rel_prefix.rstrip("/")
    out: dict[str, bytes] = {}
    if not target_dir.exists() and not target_dir.is_symlink():
        return out
    st_root = os.lstat(target_dir)
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise PolicyError(f"Forbidden symlink or non-directory at protected archive prefix: {rel_prefix}")
    for cur_dir, dirnames, filenames in os.walk(target_dir, followlinks=False):
        dirnames.sort()
        cur_p = Path(cur_dir)
        for dn in dirnames:
            dp = cur_p / dn
            rel_d = dp.relative_to(base_root).as_posix()
            st_d = os.lstat(dp)
            if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                raise PolicyError(f"Forbidden symlink or non-directory under protected archive prefix: {rel_d}")
            if not any(dp.iterdir()):
                raise PolicyError(f"Unexpected empty directory under protected archive prefix: {rel_d}")
        for fn in sorted(filenames):
            fp = cur_p / fn
            rel = fp.relative_to(base_root).as_posix()
            st_f = os.lstat(fp)
            if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                raise PolicyError(f"Forbidden symlink or non-regular entry under protected archive prefix: {rel}")
            out[rel] = read_bytes_dirfd_from_root(base_root, rel)
    return out


def _resolve_and_verify_promotion_manifest(
    repo_root: Path,
    *,
    release_phase: str,
    pub_der: bytes | None,
    expected_pubkey_sha256: str,
    promotion_manifest_path: Path | None = None,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Load and Ed25519-verify phase33-promotion-manifest.json under p1_live_monitored."""
    if release_phase != "p1_live_monitored":
        if promotion_manifest_path is not None:
            raise PolicyError("--promotion-manifest is only allowed under p1_live_monitored")
        return None, None, None
    repo_res = repo_root.resolve()
    pm_rel: str | None = None
    if promotion_manifest_path is not None:
        pm_res = (
            promotion_manifest_path.resolve()
            if promotion_manifest_path.is_absolute()
            else resolve_safe_repo_path(repo_root, promotion_manifest_path.as_posix())
        )
        if repo_res not in pm_res.parents:
            raise PolicyError(f"--promotion-manifest must reside inside repo_root: {pm_res}")
        pm_rel = pm_res.relative_to(repo_res).as_posix()
    elif (repo_res / PREWORK_ARCHIVE_REL).exists():
        pm_rel = PHASE33_PROMOTION_MANIFEST_REL
        if not (repo_res / pm_rel).exists():
            raise PolicyError(
                f"p1_live_monitored with Batch 03 frozen archive requires signed {PHASE33_PROMOTION_MANIFEST_REL}"
            )
    elif (repo_res / PHASE33_PROMOTION_MANIFEST_REL).exists():
        pm_rel = PHASE33_PROMOTION_MANIFEST_REL
    else:
        return None, None, None

    if pub_der is None:
        raise PolicyError("--notary-pubkey-der required to verify phase33-promotion-manifest.json")
    pm_bytes = read_bytes_dirfd_from_root(repo_root, pm_rel)
    pm_obj = loads_strict_json(pm_bytes.decode("utf-8"), label=pm_rel)
    validate_phase33_promotion_manifest(
        pm_obj,
        repo_root=repo_root,
        pub_der=pub_der,
        expected_pubkey_sha256=expected_pubkey_sha256,
    )
    return pm_obj, pm_rel, sha256_hex(pm_bytes)


def verify_prework_frozen_archive_manifest(
    repo_root: Path,
    *,
    index_data: dict[str, Any] | None = None,
    expected_site_files: dict[str, bytes] | None = None,
    expected_interop_files: dict[str, bytes] | None = None,
    require_manifest: bool = False,
    promotion_manifest: dict[str, Any] | None = None,
) -> dict[str, int]:
    """
    Byte-level verification against prework-frozen-archive-sha256.json:
    - 47 exact files under batch-01-ratings/, batch-02-ratings/, v3-phase31/ (0 add/del/mod)
    - 213 pre-existing docs/reviews/* entries via path_sha256 -> file_sha256 (0 del/mod, append-only regex for new)
    - 6 protected lock/plan files exact SHA-256
    - Under p0_archive: all 15 retained repos unchanged in active records + 30+30 dual-target bytes.
    - Under p1_live_monitored: requires verified promotion_manifest; 15-|P| unpromoted repos unchanged byte-for-byte;
      |P| promoted repos preserve original frozen P0 bytes verbatim at history/<old_p0_id>/frozen-p0-{record,fdo-header}.json
      in BOTH targets, matching prework-frozen-archive-sha256.json and promotion_manifest hashes.
    """
    repo_res = repo_root.resolve()
    manifest_p = repo_res / PREWORK_ARCHIVE_REL
    if not manifest_p.exists():
        if require_manifest or _is_batch03_workspace(repo_root):
            raise PolicyError(f"Missing required pre-work frozen archive manifest: {PREWORK_ARCHIVE_REL}")
        return {"skipped": 1}

    pre_bytes = read_bytes_dirfd_from_root(repo_root, PREWORK_ARCHIVE_REL)
    pre_sha = sha256_hex(pre_bytes)
    pre = loads_strict_json(pre_bytes.decode("utf-8"), label=PREWORK_ARCHIVE_REL)
    att_rel = str(pre.get("phase31_attestation_path") or "")
    att_bytes = read_bytes_dirfd_from_root(repo_root, att_rel)
    if sha256_hex(att_bytes) != pre.get("phase31_attestation_sha256"):
        raise PolicyError(f"Prework phase31 attestation SHA mismatch for {att_rel}")
    att_obj = loads_strict_json(att_bytes.decode("utf-8"), label=att_rel)

    rel_phase = str((index_data or {}).get("release_phase") or "p0_archive")
    promoted_map: dict[str, dict[str, Any]] = {}
    if rel_phase == "p1_live_monitored":
        if not isinstance(promotion_manifest, dict):
            raise PolicyError("p1_live_monitored prework archive verification requires verified phase33-promotion-manifest.json")
        if promotion_manifest.get("prework_frozen_archive_sha256") != pre_sha:
            raise PolicyError("phase33-promotion-manifest.prework_frozen_archive_sha256 mismatch vs prework-frozen-archive-sha256.json")
        promoted_map = dict(promotion_manifest.get("promotions") or {})
        if not (1 <= len(promoted_map) <= 6) or not set(promoted_map.keys()).issubset(PHASE33_ALLOWED_PROMOTION_SLUGS):
            raise PolicyError("phase33-promotion-manifest.promotions must be a 1..6 subset of Phase 3.3 allowed slugs")

    # 1) Exact prefixes (47 files: 0 add / 0 del / 0 mod)
    exp_exact: dict[str, str] = dict(pre.get("protected_exact_files") or {})
    seen_exact: dict[str, str] = {}
    for pref in pre.get("protected_exact_prefixes") or []:
        for rel, b in _walk_regular_files_rel(repo_res, pref).items():
            seen_exact[rel] = sha256_hex(b)
    if set(seen_exact.keys()) != set(exp_exact.keys()):
        missing = sorted(set(exp_exact.keys()) - set(seen_exact.keys()))
        extra = sorted(set(seen_exact.keys()) - set(exp_exact.keys()))
        raise PolicyError(f"Protected exact archive set drift (missing={missing}, extra={extra})")
    for rel, exp_sha in exp_exact.items():
        if seen_exact[rel] != exp_sha:
            raise PolicyError(f"Protected exact archive modified: {rel} ({seen_exact[rel]} != {exp_sha})")

    # 2) Append-only docs/reviews/ (all 213 pre-existing entries intact + new receipts match regex)
    rev_pref = str(pre.get("protected_append_only_prefix") or "docs/reviews/")
    allowed_re = re.compile(
        PHASE33_REVIEWS_REGEX
        if rel_phase == "p1_live_monitored"
        else str(pre.get("protected_append_only_allowed_new_regex") or r"^$")
    )
    exp_rev_map: dict[str, str] = dict(pre.get("protected_append_only_path_sha256_map") or {})
    exp_rev_count = int(pre.get("protected_append_only_count") or 0)
    if len(exp_rev_map) != exp_rev_count:
        raise PolicyError(f"Prework review count mismatch: {len(exp_rev_map)} != {exp_rev_count}")
    seen_existing_rev: set[str] = set()
    for rel, b in _walk_regular_files_rel(repo_res, rev_pref).items():
        rel_sha = sha256_hex(rel.encode("utf-8"))
        file_sha = sha256_hex(b)
        if rel_sha in exp_rev_map:
            if file_sha != exp_rev_map[rel_sha]:
                raise PolicyError(f"Protected historical review modified: {rel}")
            seen_existing_rev.add(rel_sha)
        elif not allowed_re.fullmatch(rel):
            tag = "non-phase33" if rel_phase == "p1_live_monitored" else "non-phase32"
            raise PolicyError(f"Unexpected {tag} file added under {rev_pref}: {rel}")
    if seen_existing_rev != set(exp_rev_map.keys()):
        raise PolicyError(f"Protected historical review(s) deleted: {len(exp_rev_map) - len(seen_existing_rev)} missing")

    # 3) Lock and master plan files (6 files)
    exp_locks: dict[str, str] = dict(pre.get("protected_lock_and_plan_files") or {})
    for rel, exp_sha in exp_locks.items():
        got_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, rel))
        if got_sha != exp_sha:
            raise PolicyError(f"Protected lock/plan modified: {rel} ({got_sha} != {exp_sha})")

    # 4) 15 retained repos in index_data + Phase 3.1 dual-target 30+30 bytes
    ret = pre.get("retained_15_repos") or {}
    ret_recs = {r["slug"]: r for r in (ret.get("records") or [])}
    unknown_promos = set(promoted_map.keys()) - set(ret_recs.keys())
    if unknown_promos:
        raise PolicyError(f"Promoted slugs not in retained_15_repos: {sorted(unknown_promos)}")

    att_site_files = (att_obj.get("targets") or {}).get("gh_pages_site", {}).get("files", {})
    att_main_files = (att_obj.get("targets") or {}).get("github_main_repo", {}).get("files", {})
    ret_site_files: dict[str, str] = dict(ret.get("gh_pages_site_files") or {})
    ret_main_files: dict[str, str] = dict(ret.get("github_main_repo_files") or {})

    if index_data is not None:
        cur_by_slug = {r.get("slug"): r for r in (index_data.get("records") or []) if isinstance(r, dict)}
        hist_by_id = {
            str(h["record"]["id"]): h
            for h in (index_data.get("historical_records") or [])
            if isinstance(h, dict) and isinstance(h.get("record"), dict)
        }
        for slug, exp_r in ret_recs.items():
            cur = cur_by_slug.get(slug)
            if cur is None:
                raise PolicyError(f"Retained repo {slug!r} missing from active index.json['records']")
            if slug in promoted_map:
                p_ent = promoted_map[slug]
                old_id = str(exp_r["id"])
                if p_ent["old_p0_id"] != old_id or p_ent["old_canonical_record_sha256"] != exp_r["canonical_record_sha256"]:
                    raise PolicyError(f"Promoted repo {slug!r} manifest old_p0_id/canonical_record_sha256 mismatch vs prework")
                if cur.get("id") != p_ent["new_p1_id"] or cur.get("supersedes_record_id") != old_id:
                    raise PolicyError(f"Promoted repo {slug!r} active id/supersedes_record_id mismatch")
                if cur.get("repo") != exp_r.get("repo") or cur.get("commit_sha") != exp_r.get("commit_sha"):
                    raise PolicyError(f"Promoted repo {slug!r} repo/commit_sha drifted")
                if cur.get("rating_mode") != "rated" or cur.get("official_stars") is None:
                    raise PolicyError(f"Promoted repo {slug!r} must be rated with non-null official_stars")
                h_item = hist_by_id.get(old_id)
                if not h_item:
                    raise PolicyError(f"Promoted repo {slug!r} missing historical promoted_p0_snapshot entry for {old_id!r}")
                h_rec = h_item["record"]
                h_meta = h_item.get("archive_meta") or {}
                if (
                    h_rec.get("slug") != slug
                    or h_rec.get("canonical_record_sha256") != exp_r["canonical_record_sha256"]
                    or h_meta.get("original_release_phase") != "p0_archive"
                    or h_meta.get("archive_status") != "promoted_p0_snapshot"
                    or h_meta.get("superseded_by_record_id") != p_ent["new_p1_id"]
                ):
                    raise PolicyError(f"Promoted repo {slug!r} historical_records entry {old_id!r} failed promoted_p0_snapshot check")
            else:
                for k in ("id", "repo", "commit_sha", "canonical_record_sha256"):
                    if cur.get(k) != exp_r.get(k):
                        raise PolicyError(f"Retained repo {slug!r} field {k} drifted: {cur.get(k)!r} != {exp_r.get(k)!r}")
                if rel_phase == "p1_live_monitored":
                    if cur.get("rating_mode") not in {"scoped_unrated", "pending_notary_signature"} or cur.get("official_stars") is not None:
                        raise PolicyError(f"Unpromoted retained repo {slug!r} must remain zero-star in p1_live_monitored")

    for tpath, exp_sha in ret_site_files.items():
        if att_site_files.get(tpath, {}).get("sha256") != exp_sha:
            raise PolicyError(f"Retained attestation mismatch for gh_pages_site:{tpath}")
        parts = tpath.split("/")
        slug_t = parts[1] if len(parts) == 3 and parts[0] == "projects" else ""
        fname_t = parts[2] if len(parts) == 3 and parts[0] == "projects" else ""
        if slug_t in promoted_map and fname_t in {"record.json", "fdo-header.json"}:
            p_ent = promoted_map[slug_t]
            exp_key = "old_record_json_sha256" if fname_t == "record.json" else "old_fdo_header_json_sha256"
            if p_ent[exp_key] != exp_sha:
                raise PolicyError(f"Promotion manifest {slug_t}.{exp_key} != prework gh_pages_site:{tpath}")
            if expected_site_files is not None:
                frozen_path = f"projects/{slug_t}/history/{p_ent['old_p0_id']}/frozen-p0-{fname_t}"
                if frozen_path not in expected_site_files or sha256_hex(expected_site_files[frozen_path]) != exp_sha:
                    raise PolicyError(f"Promoted gh_pages_site frozen P0 snapshot mismatch: {frozen_path}")
        elif expected_site_files is not None:
            if tpath not in expected_site_files or sha256_hex(expected_site_files[tpath]) != exp_sha:
                raise PolicyError(f"Retained gh_pages_site byte drift in {tpath}")

    for tpath, exp_sha in ret_main_files.items():
        if att_main_files.get(tpath, {}).get("sha256") != exp_sha:
            raise PolicyError(f"Retained attestation mismatch for github_main_repo:{tpath}")
        parts = tpath.split("/")
        slug_t = parts[2] if len(parts) == 4 and parts[0] == "ratings" and parts[1] == "projects" else ""
        fname_t = parts[3] if len(parts) == 4 and parts[0] == "ratings" and parts[1] == "projects" else ""
        if slug_t in promoted_map and fname_t in {"record.json", "fdo-header.json"}:
            p_ent = promoted_map[slug_t]
            exp_key = "old_record_json_sha256" if fname_t == "record.json" else "old_fdo_header_json_sha256"
            if p_ent[exp_key] != exp_sha:
                raise PolicyError(f"Promotion manifest {slug_t}.{exp_key} != prework github_main_repo:{tpath}")
            if expected_interop_files is not None:
                frozen_path = f"ratings/projects/{slug_t}/history/{p_ent['old_p0_id']}/frozen-p0-{fname_t}"
                if frozen_path not in expected_interop_files or sha256_hex(expected_interop_files[frozen_path]) != exp_sha:
                    raise PolicyError(f"Promoted github_main_repo frozen P0 snapshot mismatch: {frozen_path}")
        elif expected_interop_files is not None:
            if tpath not in expected_interop_files or sha256_hex(expected_interop_files[tpath]) != exp_sha:
                raise PolicyError(f"Retained github_main_repo byte drift in {tpath}")

    return {
        "exact_files": len(exp_exact),
        "review_files": exp_rev_count,
        "lock_files": len(exp_locks),
        "retained_repos": len(ret_recs),
        "promoted_repos": len(promoted_map),
    }


def verify_batch03_candidate_reconciliation(
    repo_root: Path,
    index_data: dict[str, Any],
    *,
    require_candidates: bool = False,
    promotion_manifest: dict[str, Any] | None = None,
) -> dict[str, int]:
    """
    Enforce exact 1-to-1 candidate reconciliation including `id` and exact
    15 retained + 85 Batch 03 = 100 disjoint union in active index.json['records'].
    Under p1_live_monitored, replaces ONLY the |P| signed whitelist pairs (slug, old_p0_id)
    with (slug, new_p1_id) and allows ONLY the matching |P| promoted_p0_snapshot historical entries.
    """
    repo_res = repo_root.resolve()
    cand_p = repo_res / BATCH03_CANDIDATES_REL
    pre_p = repo_res / PREWORK_ARCHIVE_REL
    if not cand_p.exists():
        if require_candidates or _is_batch03_workspace(repo_root):
            raise PolicyError(f"Missing Batch 03 candidates manifest: {BATCH03_CANDIDATES_REL}")
        return {"skipped": 1}

    cand_doc = loads_strict_json(read_bytes_dirfd_from_root(repo_root, BATCH03_CANDIDATES_REL).decode("utf-8"), label=BATCH03_CANDIDATES_REL)
    rel_phase = str(index_data.get("release_phase") or "")
    if rel_phase not in {"p0_archive", "p1_live_monitored"}:
        raise PolicyError(f"Batch 03 index.json release_phase must be 'p0_archive' or 'p1_live_monitored', got {rel_phase!r}")
    cands = cand_doc.get("candidates")
    if not isinstance(cands, list) or len(cands) != 85:
        raise PolicyError(f"batch-03-candidates.json must contain 85 candidates, got {len(cands) if isinstance(cands, list) else type(cands)}")

    records = index_data.get("records") or []
    cur_pairs = {(r.get("slug"), r.get("id")): r for r in records if isinstance(r, dict)}
    if len(cur_pairs) != len(records):
        raise PolicyError("Duplicate (slug, id) pair in active index.json['records']")

    cand_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    for c in cands:
        pair = (str(c.get("slug") or ""), str(c.get("id") or ""))
        if pair in cand_by_pair:
            raise PolicyError(f"Duplicate candidate (slug, id): {pair}")
        cand_by_pair[pair] = c
        rec = cur_pairs.get(pair)
        if rec is None:
            raise PolicyError(f"Batch 03 candidate {pair} missing from active index.json['records']")
        for fk in ("id", "slug", "repo", "commit_sha", "evidence_relpath"):
            if rec.get(fk) != c.get(fk):
                raise PolicyError(f"[{pair[0]}] Batch 03 field {fk} mismatch: {rec.get(fk)!r} != {c.get(fk)!r}")
        if rec.get("assessment_track") != "static_source_only":
            raise PolicyError(f"[{pair[0]}] Batch 03 assessment_track must be 'static_source_only', got {rec.get('assessment_track')!r}")
        if rec.get("rating_mode") != "scoped_unrated":
            raise PolicyError(f"[{pair[0]}] Batch 03 rating_mode must be 'scoped_unrated', got {rec.get('rating_mode')!r}")
        if rec.get("official_stars") is not None:
            raise PolicyError(f"[{pair[0]}] Batch 03 official_stars must be None")
        if rec.get("initial_monitoring_policy") != "p0_archive":
            raise PolicyError(f"[{pair[0]}] Batch 03 initial_monitoring_policy must be 'p0_archive'")

    if pre_p.exists():
        pre = loads_strict_json(read_bytes_dirfd_from_root(repo_root, PREWORK_ARCHIVE_REL).decode("utf-8"), label=PREWORK_ARCHIVE_REL)
        retained_raw = [(str(r["slug"]), str(r["id"])) for r in (pre.get("retained_15_repos", {}).get("records") or [])]
        if rel_phase == "p0_archive":
            if index_data.get("historical_records"):
                raise PolicyError("Batch 03 p0_archive must not rewrite or append historical_records")
            retained_pairs = set(retained_raw)
        else:
            if not isinstance(promotion_manifest, dict):
                raise PolicyError("p1_live_monitored Batch 03 reconciliation requires verified phase33-promotion-manifest.json")
            promos = dict(promotion_manifest.get("promotions") or {})
            retained_pairs = set()
            expected_promoted_hist: set[tuple[str, str]] = set()
            for r_slug, r_old_id in retained_raw:
                if r_slug in promos:
                    if promos[r_slug]["old_p0_id"] != r_old_id:
                        raise PolicyError(f"Promotion manifest old_p0_id mismatch for {r_slug!r}: {promos[r_slug]['old_p0_id']!r} != {r_old_id!r}")
                    retained_pairs.add((r_slug, str(promos[r_slug]["new_p1_id"])))
                    expected_promoted_hist.add((r_slug, r_old_id))
                else:
                    retained_pairs.add((r_slug, r_old_id))
            hist_promoted_pairs: set[tuple[str, str]] = set()
            for h_item in index_data.get("historical_records") or []:
                h_meta = h_item.get("archive_meta") or {}
                h_rec = h_item.get("record") or {}
                if h_meta.get("archive_status") == "promoted_p0_snapshot":
                    hist_promoted_pairs.add((str(h_rec.get("slug") or ""), str(h_rec.get("id") or "")))
            if hist_promoted_pairs != expected_promoted_hist:
                raise PolicyError(
                    f"promoted_p0_snapshot historical set mismatch: got={sorted(hist_promoted_pairs)} expected={sorted(expected_promoted_hist)}"
                )
        if not retained_pairs.isdisjoint(cand_by_pair.keys()):
            raise PolicyError(f"Retained 15 repos overlap with Batch 03 candidates: {retained_pairs & set(cand_by_pair.keys())}")
        expected_union = retained_pairs | set(cand_by_pair.keys())
        if set(cur_pairs.keys()) != expected_union:
            missing = sorted(expected_union - set(cur_pairs.keys()))
            extra = sorted(set(cur_pairs.keys()) - expected_union)
            raise PolicyError(f"Active records must be exact 15+85 union (missing={missing}, extra={extra})")

    return {"candidates_matched": len(cand_by_pair), "total_active": len(cur_pairs)}


def author_conflicts_with_review_engine(author: str) -> bool:
    """Match scripts/three_party_review.py author_conflicts_with_engine identity/family check."""
    norm = re.sub(r"[^a-z0-9]+", " ", author.lower()).strip()
    tokens = set(norm.split())
    for alias in AUTHOR_CONFLICT_ALIASES:
        alias_norm = re.sub(r"[^a-z0-9]+", " ", alias.lower()).strip()
        if alias_norm == norm or alias_norm in tokens or alias in author.lower():
            return True
    return False


def _parse_strict_md_table(lines: list[str], *, expected_cols: int, section_name: str) -> tuple[list[str], list[list[str]]]:
    non_empty = [ln.strip() for ln in lines if ln.strip()]
    if len(non_empty) < 3:
        raise PolicyError(f"Section `{section_name}` must contain header, separator, and >=1 data row")
    parsed_rows: list[list[str]] = []
    for s in non_empty:
        if not s.startswith("|") or not s.endswith("|"):
            raise PolicyError(f"Non-table line prohibited inside formal section `{section_name}`: {s!r}")
        cells = [c.strip() for c in s[1:-1].split("|")]
        if len(cells) != expected_cols:
            raise PolicyError(f"Expected {expected_cols} columns in `{section_name}`, got {len(cells)}: {s!r}")
        parsed_rows.append(cells)
    header = parsed_rows[0]
    sep = parsed_rows[1]
    if not all(re.fullmatch(r":?-{3,}:?", c) for c in sep):
        raise PolicyError(f"Malformed {expected_cols}-column Markdown separator row in `{section_name}`: {sep!r}")
    data_rows = parsed_rows[2:]
    if not data_rows:
        raise PolicyError(f"Table in `{section_name}` contains zero data rows")
    for dr in data_rows:
        if all(re.fullmatch(r":?-{3,}:?", c) for c in dr):
            raise PolicyError(f"Duplicate separator row in `{section_name}`: {dr!r}")
    return header, data_rows


def _parse_atx_h2(ln: str) -> str | None:
    m = re.match(r"^ {0,3}##(?:[ \t]+(.*?))?[ \t]*$", ln)
    if not m:
        return None
    inner = (m.group(1) or "").strip()
    return re.sub(r"(?:^|[ \t]+)#+$", "", inner).strip()


def _split_receipt_markdown_sections(rcpt_txt: str) -> tuple[list[str], list[tuple[str, list[str], bool]], list[str]]:
    preamble: list[str] = []
    sections: list[list[Any]] = []
    non_fenced_lines: list[str] = []
    preamble_had_fence = False
    in_fence = False
    fence_char = ""
    fence_len = 0

    for ln in rcpt_txt.splitlines():
        if not in_fence:
            fm = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", ln)
            if fm and not (fm.group(1)[0] == "`" and "`" in fm.group(2)):
                in_fence = True
                fence_char = fm.group(1)[0]
                fence_len = len(fm.group(1))
                if sections:
                    sections[-1][2] = True
                    sections[-1][1].append(ln)
                else:
                    preamble_had_fence = True
                    preamble.append(ln)
                continue
            non_fenced_lines.append(ln)
            h2 = _parse_atx_h2(ln)
            if h2 is not None:
                sections.append([h2, [], False])
                continue
        else:
            cm = re.match(rf"^ {{0,3}}({re.escape(fence_char)}{{{fence_len},}})\s*$", ln)
            if cm:
                in_fence = False
        if sections:
            sections[-1][1].append(ln)
        else:
            preamble.append(ln)

    if in_fence:
        raise PolicyError("Unclosed Markdown code fence in review receipt")
    if preamble_had_fence:
        raise PolicyError("Code fence prohibited in review receipt preamble")
    return preamble, [(h, sl, hf) for h, sl, hf in sections], non_fenced_lines


def parse_and_verify_three_party_receipt(rcpt_txt: str, required_artifacts: dict[str, str]) -> dict[str, str]:
    """Fence-aware strict parser enforcing unique metadata/sections, exit-code 0, and author independence."""
    preamble, sections, non_fenced_lines = _split_receipt_markdown_sections(rcpt_txt)
    non_empty_pre = [ln.strip() for ln in preamble if ln.strip()]
    if not non_empty_pre or not non_empty_pre[0].startswith("# "):
        raise PolicyError("Receipt preamble must start with top-level '# ' title")

    all_non_fenced_stripped = [ln.strip() for ln in non_fenced_lines if ln.strip()]
    stage_all = [s for s in all_non_fenced_stripped if re.match(r"^[-*+]\s*\*\*审查阶段\*\*:", s)]
    verdict_all = [s for s in all_non_fenced_stripped if re.match(r"^[-*+]\s*\*\*最终判定\*\*:", s)]
    author_all = [s for s in all_non_fenced_stripped if re.match(r"^[-*+]\s*\*\*送审制作方\*\*:", s)]

    stage_lines = [s for s in non_empty_pre if re.match(r"^[-*+]\s*\*\*审查阶段\*\*:", s)]
    if stage_all != ["- **审查阶段**: `post-build`"] or stage_lines != stage_all:
        raise PolicyError(f"Receipt must contain unique non-fenced preamble `- **审查阶段**: `post-build``, got {stage_all!r}")

    verdict_lines = [s for s in non_empty_pre if re.match(r"^[-*+]\s*\*\*最终判定\*\*:", s)]
    if verdict_all != ["- **最终判定**: `PASS`"] or verdict_lines != verdict_all:
        raise PolicyError(f"Receipt must contain unique non-fenced preamble `- **最终判定**: `PASS``, got {verdict_all!r}")

    author_lines = [s for s in non_empty_pre if re.match(r"^[-*+]\s*\*\*送审制作方\*\*:", s)]
    if len(author_all) != 1 or author_lines != author_all:
        raise PolicyError(f"Receipt must contain unique non-fenced preamble `- **送审制作方**:`, got {len(author_all)}")
    am = re.fullmatch(r"- \*\*送审制作方\*\*:\s*`([^`]+)`(?:\s*\(`can_self_approve = false`\))?", author_lines[0])
    if not am or not am.group(1).strip():
        raise PolicyError(f"Malformed author line in receipt preamble: {author_lines[0]!r}")
    author = am.group(1).strip()
    if author_conflicts_with_review_engine(author):
        raise PolicyError(f"Author cannot self-approve (engine/family conflict): {author!r}")

    headings = [h for h, _, _ in sections]
    if headings.count("送审对象与指纹绑定") != 1 or headings.count("各引擎结果汇总") != 1:
        raise PolicyError("Formal receipt sections `送审对象与指纹绑定` and `各引擎结果汇总` must each appear exactly once")
    if len(headings) < 2 or headings[0] != "送审对象与指纹绑定" or headings[1] != "各引擎结果汇总":
        raise PolicyError(f"Unexpected formal H2 section order: {headings[:4]!r}")
    _, art_lines, art_fence = sections[0]
    _, eng_lines, eng_fence = sections[1]
    if art_fence or eng_fence:
        raise PolicyError("Code fences prohibited inside formal receipt sections")

    eng_hdr, eng_rows = _parse_strict_md_table(eng_lines, expected_cols=6, section_name="各引擎结果汇总")
    if (
        eng_hdr[0] != "引擎"
        or eng_hdr[1] not in {"运行形态（只读）", "运行形态"}
        or eng_hdr[2] != "状态"
        or eng_hdr[3] not in {"耗时 (s)", "耗时"}
        or eng_hdr[4] != "退出码"
        or eng_hdr[5] != "说明"
    ):
        raise PolicyError(f"Invalid 6-column header in `各引擎结果汇总`: {eng_hdr!r}")
    if len(eng_rows) != 3:
        raise PolicyError(f"Expected exactly 3 engine rows in `各引擎结果汇总`, got {len(eng_rows)}")

    eng_states: dict[str, tuple[str, str]] = {}
    for eng, mode_col, st_col, elapsed_col, rc_col, note_col in eng_rows:
        if eng not in {"WorkBuddy", "Cursor", "Codex"}:
            raise PolicyError(f"Unknown engine in receipt summary: {eng!r}")
        if eng in eng_states:
            raise PolicyError(f"Duplicate engine row in receipt summary: {eng}")
        if not mode_col or not elapsed_col or not note_col:
            raise PolicyError(f"Empty metadata column in engine summary row for {eng}")
        m_st = re.fullmatch(r"`([A-Z_]+)`", st_col)
        m_rc = re.fullmatch(r"`([0-9]+|-)`", rc_col)
        if not m_st or not m_rc:
            raise PolicyError(f"Malformed status/exit_code cell in engine summary row for {eng}: {st_col!r}, {rc_col!r}")
        eng_states[eng] = (m_st.group(1), m_rc.group(1))
    for eng in ("WorkBuddy", "Cursor", "Codex"):
        pair = eng_states.get(eng)
        if pair != ("PASS", "0"):
            raise PolicyError(f"Three-party summary row for {eng} must have PASS and exit code `0`, got {pair!r}")

    art_hdr, art_rows = _parse_strict_md_table(art_lines, expected_cols=2, section_name="送审对象与指纹绑定")
    if art_hdr != ["文件路径", "SHA-256"]:
        raise PolicyError(f"Invalid 2-column header in `送审对象与指纹绑定`: {art_hdr!r}")
    bound_map: dict[str, str] = {}
    for path_col, digest_col in art_rows:
        m_p = re.fullmatch(r"`([^`]+)`", path_col)
        m_d = re.fullmatch(r"`([0-9a-f]{64})`", digest_col)
        if not m_p or not m_d:
            raise PolicyError(f"Malformed artifact binding row: {path_col!r} | {digest_col!r}")
        rel, digest = m_p.group(1), m_d.group(1)
        if rel in bound_map:
            raise PolicyError(f"Duplicate artifact row in receipt binding table: {rel}")
        bound_map[rel] = digest

    for src_rel, exp_sha in required_artifacts.items():
        if src_rel not in bound_map:
            raise PolicyError(f"Receipt missing SHA-256 binding for required release artifact: {src_rel}")
        if bound_map[src_rel] != exp_sha:
            raise PolicyError(f"Receipt SHA mismatch for {src_rel}: {bound_map[src_rel]} != {exp_sha}")
    return bound_map


def _bounded_gunzip_bytes(
    raw_gz: bytes,
    *,
    max_bytes: int = MAX_GZIP_SCAN_DECOMPRESSED_BYTES,
    label: str = "gzip",
) -> bytes:
    """Safely decompress gzip bytes with a strict byte ceiling to block zip bombs."""
    chunks: list[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw_gz), mode="rb") as gz:
            while True:
                part = gz.read(65536)
                if not part:
                    break
                total += len(part)
                if total > max_bytes:
                    raise PolicyError(f"Gzip decompressed payload exceeds cap ({max_bytes} B) for {label}")
                chunks.append(part)
    except PolicyError:
        raise
    except Exception as exc:
        raise PolicyError(f"Malformed gzip payload in {label}: {exc}") from exc
    return b"".join(chunks)


def _scan_text_view(path_hint: str, raw_bytes: bytes, *, release_phase: str | None = None) -> None:
    lower_hint = path_hint.lower()
    if lower_hint.endswith(".jsonl.gz"):
        decompressed = _bounded_gunzip_bytes(raw_bytes, label=path_hint)
        txt = decompressed.decode("utf-8", errors="strict")
        hits = find_forbidden_terms(txt, is_jsonl=True, path_hint=path_hint)
        if hits:
            raise PolicyError(f"Clean-room forbidden terms found in {path_hint}: {hits}")
        if release_phase == "p0_archive":
            m_p0 = P0_VISIBLE_FORBIDDEN_RE.search(txt)
            if m_p0:
                raise PolicyError(f"Forbidden P0 visible wording in {path_hint}: {m_p0.group(0)!r}")
        return

    ext = Path(path_hint).suffix.lower()
    if ext not in CLEAN_ROOM_SCAN_TEXT_EXTS:
        return
    txt = raw_bytes.decode("utf-8", errors="strict")
    hits = find_forbidden_terms(
        txt,
        is_svg=(ext == ".svg"),
        is_html=(ext == ".html"),
        is_json=(ext == ".json"),
        is_jsonl=(ext == ".jsonl"),
        path_hint=path_hint,
    )
    if hits:
        raise PolicyError(f"Clean-room forbidden terms found in {path_hint}: {hits}")
    if release_phase == "p0_archive" and (ext == ".csv" or lower_hint.endswith("ratings/catalog-lite.json")):
        m_p0 = P0_VISIBLE_FORBIDDEN_RE.search(txt)
        if m_p0:
            raise PolicyError(f"Forbidden P0 visible wording in {path_hint}: {m_p0.group(0)!r}")


def _scan_deliverables_clean_room(
    repo_root: Path,
    manifest: dict[str, Any],
    *,
    repo_res_overrides: dict[str, bytes] | None = None,
    release_phase: str | None = None,
) -> None:
    """Pre-write / post-check dual clean-room scanner over ALL manifest deliverables across both targets."""
    ov = repo_res_overrides or {}
    seen: set[str] = set()
    for target_obj in manifest.get("targets", {}).values():
        for dest_rel, entry in target_obj.get("files", {}).items():
            src_rel = str(entry["source_rel"])
            if src_rel in ov:
                data = ov[src_rel]
            elif src_rel not in seen:
                data = read_bytes_dirfd_from_root(repo_root, src_rel)
            else:
                data = None
            if data is not None and src_rel not in seen:
                seen.add(src_rel)
                _scan_text_view(src_rel, data, release_phase=release_phase)
            # Also check destination route path itself for forbidden peer-brand/clean-room terms
            hits = find_forbidden_terms("", path_hint=str(dest_rel))
            if hits:
                raise PolicyError(f"Clean-room forbidden terms found in destination path {dest_rel}: {hits}")

    rep_rel = "reports/redcrag-series/batch-01-ratings/batch-01-audit-report.md"
    if (repo_root / rep_rel).exists():
        rep_bytes = ov[rep_rel] if rep_rel in ov else read_bytes_dirfd_from_root(repo_root, rep_rel)
        _scan_text_view(rep_rel, rep_bytes, release_phase=release_phase)


def _walk_managed_subtree_nofollow(
    root_dir: Path,
    rel_prefix: str,
    out_files: set[str],
    out_dirs: set[str],
) -> None:
    """Enumerate existing nodes under rel_prefix without following symlinks; reject ALL special/non-regular types."""
    parts = validate_safe_rel_path(rel_prefix)
    cur = root_dir
    for part in parts:
        # Check exact case-sensitive child existence in cur
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except FileNotFoundError:
            return
        matched = [e for e in entries if e.name == part]
        if not matched:
            aliases = [e.name for e in entries if e.name.casefold() == part.casefold()]
            if aliases:
                raise PolicyError(f"Case-alias conflict for directory segment {part!r}: existing {aliases!r}")
            return
        ent = matched[0]
        if ent.is_symlink():
            raise PolicyError(f"Symlink prohibited inside managed subtree: {ent.path}")
        if not ent.is_dir(follow_symlinks=False):
            raise PolicyError(f"Directory slot occupied by non-directory {ent.path}")
        cur = Path(ent.path)

    out_dirs.add(rel_prefix)

    def _recurse(cur_path: Path, cur_rel: str) -> None:
        with os.scandir(cur_path) as it:
            entries = list(it)
        for ent in entries:
            child_rel = f"{cur_rel}/{ent.name}"
            if ent.is_symlink():
                raise PolicyError(f"Symlink prohibited inside managed namespace: {child_rel}")
            st = ent.stat(follow_symlinks=False)
            import stat
            if stat.S_ISDIR(st.st_mode):
                out_dirs.add(child_rel)
                _recurse(Path(ent.path), child_rel)
            elif stat.S_ISREG(st.st_mode):
                out_files.add(child_rel)
            else:
                raise PolicyError(f"Special/non-regular file (FIFO/socket/device) prohibited: {child_rel}")

    _recurse(cur, rel_prefix)


def _preflight_target_tree(
    root_dir: Path,
    expected_files: dict[str, bytes],
    managed_prefixes: tuple[str, ...],
) -> None:
    """
    Pre-write whole-path conflict & case-alias detector across expected writes and managed subtrees.
    MUST run before ANY write byte lands on disk.
    """
    if root_dir.is_symlink() or not root_dir.is_dir():
        raise PolicyError(f"Target root must be an existing real directory: {root_dir}")

    expected_dirs: set[str] = set()
    folded_files: dict[str, str] = {}
    for rel in expected_files:
        parts = validate_safe_rel_path(rel)
        f_key = rel.casefold()
        if f_key in folded_files and folded_files[f_key] != rel:
            raise PolicyError(f"Case-alias collision in expected files: {rel!r} vs {folded_files[f_key]!r}")
        folded_files[f_key] = rel
        for i in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:i]))

    folded_dirs: dict[str, str] = {}
    for drel in expected_dirs:
        dk = drel.casefold()
        if dk in folded_dirs and folded_dirs[dk] != drel:
            raise PolicyError(f"Case-alias collision in expected dirs: {drel!r} vs {folded_dirs[dk]!r}")
        folded_dirs[dk] = drel
        if dk in folded_files:
            raise PolicyError(f"Path slot used as both dir and file: {drel!r}")

    # Check every expected file/dir path slot on disk for symlinks, special files, type conflicts, or case aliases
    import stat
    checked_paths: set[str] = set()
    for drel in sorted(expected_dirs):
        parts = drel.split("/")
        cur = root_dir
        for depth, part in enumerate(parts, start=1):
            sub_rel = "/".join(parts[:depth])
            if sub_rel in checked_paths:
                cur = cur / part
                continue
            checked_paths.add(sub_rel)
            entries = list(os.scandir(cur)) if cur.exists() and cur.is_dir() else []
            exact = [e for e in entries if e.name == part]
            if not exact:
                aliases = [e.name for e in entries if e.name.casefold() == part.casefold()]
                if aliases:
                    raise PolicyError(f"Disk case-alias conflict for directory {sub_rel!r}: found {aliases!r}")
                break
            ent = exact[0]
            if ent.is_symlink():
                raise PolicyError(f"Symlink along target path {sub_rel!r}")
            st = ent.stat(follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                raise PolicyError(f"Expected directory slot {sub_rel!r} occupied by non-directory")
            cur = Path(ent.path)

    for rel in sorted(expected_files):
        parts = rel.split("/")
        cur = root_dir
        parent_exists = True
        for part in parts[:-1]:
            entries = list(os.scandir(cur)) if cur.exists() and cur.is_dir() else []
            exact = [e for e in entries if e.name == part]
            if not exact:
                parent_exists = False
                break
            cur = Path(exact[0].path)
        if parent_exists:
            entries = list(os.scandir(cur))
            leaf = parts[-1]
            exact = [e for e in entries if e.name == leaf]
            if not exact:
                aliases = [e.name for e in entries if e.name.casefold() == leaf.casefold()]
                if aliases:
                    raise PolicyError(f"Disk case-alias conflict for file {rel!r}: found {aliases!r}")
            else:
                ent = exact[0]
                if ent.is_symlink():
                    raise PolicyError(f"Symlink at target file {rel!r}")
                st = ent.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    raise PolicyError(f"Target file slot {rel!r} occupied by non-regular node (dir/FIFO/socket)")

    # Scan managed prefixes recursively for orphan symlinks/FIFOs/case-aliases
    for prefix in managed_prefixes:
        disk_files: set[str] = set()
        disk_dirs: set[str] = set()
        _walk_managed_subtree_nofollow(root_dir, prefix, disk_files, disk_dirs)
        for df in disk_files:
            fk = df.casefold()
            if fk in folded_files and folded_files[fk] != df:
                raise PolicyError(f"Orphan file case-alias conflict under {prefix}: {df!r} vs {folded_files[fk]!r}")
            if fk in folded_dirs:
                raise PolicyError(f"Orphan file collides case-insensitively with expected dir: {df!r}")
        for dd in disk_dirs:
            dk = dd.casefold()
            if dk in folded_dirs and folded_dirs[dk] != dd:
                raise PolicyError(f"Orphan dir case-alias conflict under {prefix}: {dd!r} vs {folded_dirs[dk]!r}")
            if dk in folded_files:
                raise PolicyError(f"Orphan dir collides case-insensitively with expected file: {dd!r}")


def _atomic_write_bytes_dirfd(root_dir: Path, rel_path: str, data: bytes) -> None:
    """Atomically create/replace rel_path inside root_dir via component-wise O_NOFOLLOW dirfd."""
    parts = validate_safe_rel_path(rel_path)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    cur_fd = os.open(os.fspath(root_dir), os.O_RDONLY | o_dir | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            try:
                nxt = os.open(part, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                nxt = os.open(part, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt

        leaf = parts[-1]
        tmp_name = f".redcrag-tmp-{os.getpid()}-{sha256_hex(leaf.encode('utf-8'))[:10]}"
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=cur_fd)
        try:
            with os.fdopen(tmp_fd, "wb") as f:
                tmp_fd = -1
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, leaf, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
        except Exception:
            if tmp_fd >= 0:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            raise
    finally:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def _prune_managed_projects_orphans(root_dir: Path, prefix: str, expected_rel_files: set[str]) -> None:
    """Remove undeclared regular files and stale empty dirs ONLY inside managed projects/ prefix."""
    disk_files: set[str] = set()
    disk_dirs: set[str] = set()
    _walk_managed_subtree_nofollow(root_dir, prefix, disk_files, disk_dirs)
    exp_folded = {p.casefold() for p in expected_rel_files}
    exp_dirs: set[str] = {prefix}
    for rel in expected_rel_files:
        if rel == prefix or rel.startswith(prefix + "/"):
            parts = rel.split("/")
            for i in range(1, len(parts)):
                exp_dirs.add("/".join(parts[:i]))
    exp_dir_folded = {d.casefold() for d in exp_dirs}

    o_dir = getattr(os, "O_DIRECTORY", 0)

    def _open_dir(rel_dir: str) -> int:
        fd = os.open(os.fspath(root_dir), os.O_RDONLY | o_dir | os.O_NOFOLLOW)
        try:
            for p in rel_dir.split("/"):
                nfd = os.open(p, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nfd
            return fd
        except Exception:
            os.close(fd)
            raise

    for df in sorted(disk_files):
        if df not in expected_rel_files and df.casefold() not in exp_folded:
            parent_rel, leaf = df.rsplit("/", 1)
            dfd = _open_dir(parent_rel)
            try:
                os.unlink(leaf, dir_fd=dfd)
            finally:
                os.close(dfd)

    for dd in sorted(disk_dirs, key=lambda s: s.count("/"), reverse=True):
        if dd == prefix:
            continue
        if dd not in exp_dirs and dd.casefold() not in exp_dir_folded:
            parent_rel, leaf = dd.rsplit("/", 1)
            dfd = _open_dir(parent_rel)
            try:
                os.rmdir(leaf, dir_fd=dfd)
            finally:
                os.close(dfd)


def verify_fdo_trees_against_index(
    *,
    index_data: dict[str, Any],
    expected_site_files: dict[str, bytes],
    expected_interop_files: dict[str, bytes],
    site_dir: Path,
    interop_root: Path,
) -> None:
    """Shared FDO tree verifier used across Stage 1, Stage 2, and L3 Stage 3a/3b."""
    # Check all expected files match disk byte-for-byte via anchored dirfd
    for rel, exp_bytes in sorted(expected_site_files.items()):
        got = read_bytes_dirfd_from_root(site_dir, rel)
        if got != exp_bytes:
            raise PolicyError(f"Site deliverable out of sync: {site_dir / rel}")

    for rel, exp_bytes in sorted(expected_interop_files.items()):
        got = read_bytes_dirfd_from_root(interop_root, rel)
        if got != exp_bytes:
            raise PolicyError(f"Interop deliverable out of sync: {interop_root / rel}")

    # Ensure zero orphan files inside site_dir/projects and interop_root/ratings/projects
    site_disk_files: set[str] = set()
    site_disk_dirs: set[str] = set()
    _walk_managed_subtree_nofollow(site_dir, "projects", site_disk_files, site_disk_dirs)
    exp_site_proj = {p for p in expected_site_files if p.startswith("projects/")}
    if site_disk_files != exp_site_proj:
        extra = sorted(site_disk_files - exp_site_proj)
        missing = sorted(exp_site_proj - site_disk_files)
        raise PolicyError(f"Site projects/ FDO tree mismatch (missing={missing}, extra={extra})")

    interop_disk_files: set[str] = set()
    interop_disk_dirs: set[str] = set()
    _walk_managed_subtree_nofollow(interop_root, "ratings/projects", interop_disk_files, interop_disk_dirs)
    exp_interop_proj = {p for p in expected_interop_files if p.startswith("ratings/projects/")}
    if interop_disk_files != exp_interop_proj:
        extra = sorted(interop_disk_files - exp_interop_proj)
        missing = sorted(exp_interop_proj - interop_disk_files)
        raise PolicyError(f"Interop ratings/projects/ FDO tree mismatch (missing={missing}, extra={extra})")


def _resolve_frozen_p0_bytes(
    *,
    site_dir: Path | None,
    interop_root: Path,
    hslug: str,
    hid: str,
    hrec: dict[str, Any],
    h_rec_bytes: bytes,
    promotion_manifest: dict[str, Any] | None,
) -> tuple[bytes, bytes]:
    """Return verbatim (frozen-p0-record.json, frozen-p0-fdo-header.json) bytes for promoted_p0_snapshot."""
    site_res = site_dir.resolve() if site_dir is not None else None
    interop_res = interop_root.resolve()
    promo = (promotion_manifest or {}).get("promotions", {}).get(hslug) if isinstance(promotion_manifest, dict) else None

    def _pick(fname: str, exp_sha: str | None) -> bytes | None:
        cands: list[tuple[Path, str]] = []
        if site_res is not None:
            cands.append((site_res, f"projects/{hslug}/history/{hid}/frozen-p0-{fname}"))
        cands.append((interop_res, f"ratings/projects/{hslug}/history/{hid}/frozen-p0-{fname}"))
        if exp_sha is not None:
            if site_res is not None:
                cands.append((site_res, f"projects/{hslug}/{fname}"))
            cands.append((interop_res, f"ratings/projects/{hslug}/{fname}"))
        for root_d, rel_p in cands:
            if (root_d / rel_p).exists():
                raw = read_bytes_dirfd_from_root(root_d, rel_p)
                if exp_sha is None or sha256_hex(raw) == exp_sha:
                    return raw
        return None

    if isinstance(promo, dict):
        exp_rec_sha = str(promo["old_record_json_sha256"])
        exp_hdr_sha = str(promo["old_fdo_header_json_sha256"])
        rec_b = _pick("record.json", exp_rec_sha)
        hdr_b = _pick("fdo-header.json", exp_hdr_sha)
        if rec_b is None:
            raise PolicyError(f"[{hid}] Missing or tampered verbatim frozen-p0-record.json matching {exp_rec_sha}")
        if hdr_b is None:
            raise PolicyError(f"[{hid}] Missing or tampered verbatim frozen-p0-fdo-header.json matching {exp_hdr_sha}")
        return rec_b, hdr_b

    rec_b = _pick("record.json", None) or h_rec_bytes
    hdr_b = _pick("fdo-header.json", None) or canonical_json_bytes_pretty(
        build_fdo_header_dict(hrec, record_bytes=rec_b, output_depth="current")
    )
    return rec_b, hdr_b


def _validate_archive_record_group(
    *,
    index_data: dict[str, Any],
    release_phase: str,
    expected_pubkey_sha256: str,
    monitoring_git_dir: str,
    repo_root: Path,
    interop_root: Path,
    evidence_dir: Path,
    pub_der: bytes | None,
    live_att: dict[str, Any] | None,
    inv: dict[str, Any] | None,
    drill: bool,
    verify_source_clones_dir: Path | None = None,
    promotion_manifest: dict[str, Any] | None = None,
    site_dir: Path | None = None,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, bytes]],
    dict[str, dict[str, bytes]],
    dict[str, str],
]:
    records = index_data.get("records")
    if not isinstance(records, list) or not records:
        raise PolicyError("ratings/index.json contains zero records")
    hist_list = index_data.get("historical_records")
    if not isinstance(hist_list, list):
        raise PolicyError("ratings/index.json missing top-level 'historical_records' list")

    ledger = index_data.get("transparency_ledger")
    if not isinstance(ledger, dict):
        raise PolicyError("ratings/index.json missing transparency_ledger")
    if release_phase == "p0_archive":
        note_zh = str(ledger.get("note_zh") or "")
        if P0_VISIBLE_FORBIDDEN_RE.search(note_zh):
            raise PolicyError(f"transparency_ledger.note_zh contains forbidden P0 star/schedule wording: {note_zh!r}")

    # Step A: Structural / SAFE_FDO_COMPONENT_RE / USTAR / uniqueness / canonical / ledger BEFORE any evidence file open
    seen_slugs: set[str] = set()
    seen_ids: set[str] = set()
    current_by_slug: dict[str, dict[str, Any]] = {}
    history_by_slug: dict[str, list[dict[str, Any]]] = {}

    for rec in records:
        if not isinstance(rec, dict):
            raise PolicyError("Record entry must be JSON object")
        slug = rec.get("slug")
        rid = rec.get("id")
        if not isinstance(slug, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(slug):
            raise PolicyError(f"Invalid current record slug: {slug!r}")
        if not isinstance(rid, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(rid):
            raise PolicyError(f"Invalid current record id: {rid!r}")
        if slug in seen_slugs:
            raise PolicyError(f"Duplicate current record slug: {slug!r}")
        if rid in seen_ids:
            raise PolicyError(f"Duplicate record id across index: {rid!r}")
        seen_slugs.add(slug)
        seen_ids.add(rid)
        current_by_slug[slug] = rec

        for p in (
            f"projects/{slug}/index.html",
            f"projects/{slug}/fdo-header.json",
            f"projects/{slug}/record.json",
            f"ratings/badges/{slug}.svg",
            f"ratings/projects/{slug}/fdo-header.json",
            f"ratings/projects/{slug}/record.json",
        ):
            _check_ustar_path(p)

        canon_sha, _ = compute_record_canonical_digests(rec)
        rec_canon = rec.get("canonical_record_sha256")
        if not isinstance(rec_canon, str) or not re.fullmatch(r"[0-9a-f]{64}", rec_canon):
            raise PolicyError(f"[{slug}] canonical_record_sha256 must be non-empty 64-hex string, got {rec_canon!r}")
        if rec_canon != canon_sha:
            raise PolicyError(f"[{slug}] canonical_record_sha256 mismatch: {rec_canon} != {canon_sha}")
        if release_phase == "p0_archive":
            for fld in ("fair_note", "headline_zh"):
                txt = str(rec.get(fld) or "")
                if P0_VISIBLE_FORBIDDEN_RE.search(txt):
                    raise PolicyError(f"[{slug}] {fld} contains forbidden P0 star/schedule wording: {txt!r}")

    for item in hist_list:
        if not isinstance(item, dict) or not isinstance(item.get("record"), dict) or not isinstance(item.get("archive_meta"), dict):
            raise PolicyError("historical_records entries must be {'record': {...}, 'archive_meta': {...}}")
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = hrec.get("slug")
        hid = hrec.get("id")
        if not isinstance(hslug, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(hslug):
            raise PolicyError(f"Invalid historical record slug: {hslug!r}")
        if not isinstance(hid, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(hid):
            raise PolicyError(f"Invalid historical record id: {hid!r}")
        if hid in seen_ids:
            raise PolicyError(f"Duplicate id between current and historical records: {hid!r}")
        if hslug not in seen_slugs:
            raise PolicyError(f"Orphaned historical record slug {hslug!r} missing from current records[]")
        seen_ids.add(hid)
        history_by_slug.setdefault(hslug, []).append(item)

        orig_phase = hmeta.get("original_release_phase")
        if orig_phase not in {"p0_archive", "p1_live_monitored"}:
            raise PolicyError(f"[{hid}] Invalid archive_meta.original_release_phase: {orig_phase!r}")
        astatus = hmeta.get("archive_status")
        if astatus not in ARCHIVE_STATUS_VALUES:
            raise PolicyError(f"[{hid}] Invalid archive_meta.archive_status: {astatus!r}")
        parse_iso8601_utc(hmeta.get("archived_at"))

        for p in (
            f"projects/{hslug}/history/{hid}/index.html",
            f"projects/{hslug}/history/{hid}/fdo-header.json",
            f"projects/{hslug}/history/{hid}/record.json",
            f"projects/{hslug}/history/{hid}/badge.svg",
            f"ratings/projects/{hslug}/history/{hid}/fdo-header.json",
            f"ratings/projects/{hslug}/history/{hid}/record.json",
            f"ratings/projects/{hslug}/history/{hid}/badge.svg",
        ):
            _check_ustar_path(p)
        if astatus == "promoted_p0_snapshot":
            if orig_phase != "p0_archive":
                raise PolicyError(f"[{hid}] promoted_p0_snapshot requires original_release_phase=='p0_archive'")
            sup_by = hmeta.get("superseded_by_record_id")
            if not isinstance(sup_by, str) or not SAFE_FDO_COMPONENT_RE.fullmatch(sup_by):
                raise PolicyError(f"[{hid}] promoted_p0_snapshot requires valid archive_meta.superseded_by_record_id")
            cur_for_slug = current_by_slug.get(hslug) or {}
            if cur_for_slug.get("id") != sup_by or cur_for_slug.get("supersedes_record_id") != hid:
                raise PolicyError(
                    f"[{hid}] promoted_p0_snapshot superseded_by_record_id={sup_by!r} does not match active record "
                    f"id={cur_for_slug.get('id')!r} / supersedes_record_id={cur_for_slug.get('supersedes_record_id')!r}"
                )
            for p in (
                f"projects/{hslug}/history/{hid}/frozen-p0-record.json",
                f"projects/{hslug}/history/{hid}/frozen-p0-fdo-header.json",
                f"ratings/projects/{hslug}/history/{hid}/frozen-p0-record.json",
                f"ratings/projects/{hslug}/history/{hid}/frozen-p0-fdo-header.json",
            ):
                _check_ustar_path(p)

        h_canon_sha, _ = compute_record_canonical_digests(hrec)
        h_rec_canon = hrec.get("canonical_record_sha256")
        if not isinstance(h_rec_canon, str) or not re.fullmatch(r"[0-9a-f]{64}", h_rec_canon) or h_rec_canon != h_canon_sha:
            raise PolicyError(f"[{hid}] Historical canonical_record_sha256 missing/mismatch")
        if astatus == "revoked_archive":
            if not hmeta.get("reason") or not hmeta.get("revocation_notice_ref"):
                raise PolicyError(f"[{hid}] revoked_archive requires non-empty reason and revocation_notice_ref")
            parse_iso8601_utc(hmeta.get("revoked_at_utc"))
            rev_ev_sha = hmeta.get("revocation_evidence_sha256")
            if not isinstance(rev_ev_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", rev_ev_sha):
                raise PolicyError(f"[{hid}] revoked_archive requires non-empty 64-hex archive_meta.revocation_evidence_sha256")
            rev_ev_path = hmeta.get("revocation_evidence_path")
            if rev_ev_path is not None:
                if not isinstance(rev_ev_path, str) or not rev_ev_path:
                    raise PolicyError(f"[{hid}] Invalid archive_meta.revocation_evidence_path for {hid}")
                if sha256_hex(read_bytes_dirfd_from_root(repo_root, rev_ev_path)) != rev_ev_sha:
                    raise PolicyError(f"[{hid}] revocation_evidence_path SHA-256 mismatch vs revocation_evidence_sha256")

    # Ledger counts recomputation
    exp_total = len(records)
    exp_pending = sum(1 for r in records if r.get("rating_mode") == "pending_notary_signature")
    exp_scoped = sum(1 for r in records if r.get("rating_mode") == "scoped_unrated")
    exp_rated = sum(1 for r in records if r.get("rating_mode") == "rated")
    for k, exp_v in (
        ("audited_repos_total", exp_total),
        ("complete_4_of_4_pending_notary", exp_pending),
        ("scoped_unrated_count", exp_scoped),
        ("official_rated_count", exp_rated),
    ):
        if ledger.get(k) != exp_v:
            raise PolicyError(f"transparency_ledger.{k} mismatch: {ledger.get(k)!r} != {exp_v!r}")

    # Step B: Evidence reading via anchored dirfd + lifecycle & cryptographic verification
    evidence_by_slug: dict[str, dict[str, Any]] = {}
    historical_evidence_by_id: dict[str, dict[str, Any]] = {}
    evidence_hashes: dict[str, str] = {}
    rendered_current_svgs: dict[str, bytes] = {}
    rendered_history_svgs: dict[str, bytes] = {}

    try:
        default_ev_dir_rel = evidence_dir.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        default_ev_dir_rel = DEFAULT_EVIDENCE_DIR_REL

    anchored_scanner_sha: str | None = None
    anchored_go_ast_sha: str | None = None
    if (repo_root.resolve() / "interop/redcrag/scripts/batch_static_scanner.py").exists():
        anchored_scanner_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, "interop/redcrag/scripts/batch_static_scanner.py"))
    if (repo_root.resolve() / "interop/redcrag/scripts/go_test_ast_scan.go").exists():
        anchored_go_ast_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, "interop/redcrag/scripts/go_test_ast_scan.go"))
    cand_by_slug: dict[str, dict[str, Any]] = {}
    if (repo_root.resolve() / BATCH03_CANDIDATES_REL).exists():
        cand_doc_lvlb = loads_strict_json(
            read_bytes_dirfd_from_root(repo_root, BATCH03_CANDIDATES_REL).decode("utf-8"),
            label=BATCH03_CANDIDATES_REL,
        )
        cand_by_slug = {
            str(c["slug"]): c
            for c in (cand_doc_lvlb.get("candidates") or [])
            if isinstance(c, dict) and c.get("slug")
        }

    def _verify_ev(rec: dict[str, Any], *, is_history: bool, archive_status: str | None = None) -> dict[str, Any]:
        if rec.get("evidence_relpath") is not None:
            ev_rel_root = resolve_evidence_relpath(
                rec,
                is_history=is_history,
                archive_status=archive_status,
                default_evidence_dir_rel=default_ev_dir_rel,
            )
            ev_bytes = read_bytes_dirfd_from_root(repo_root, ev_rel_root)
            ev_label = ev_rel_root
        else:
            ev_rel_root = resolve_evidence_relpath(
                rec,
                is_history=is_history,
                archive_status=archive_status,
                default_evidence_dir_rel=default_ev_dir_rel,
            )
            if (repo_root.resolve() / ev_rel_root).exists():
                ev_bytes = read_bytes_dirfd_from_root(repo_root, ev_rel_root)
                ev_label = ev_rel_root
            else:
                slug_f = str(rec["slug"])
                rid_f = str(rec["id"])
                local_rel = f"history/{slug_f}/{rid_f}.json" if (is_history and archive_status != "promoted_p0_snapshot") else f"{slug_f}.json"
                ev_bytes = read_bytes_dirfd_from_root(evidence_dir, local_rel)
                ev_label = local_rel
        ev_sha = sha256_hex(ev_bytes)
        if rec.get("evidence_bundle_sha256") != ev_sha:
            raise PolicyError(f"[{rec['id']}] evidence_bundle_sha256 mismatch vs {ev_label}")
        raw_ev = loads_strict_json(ev_bytes.decode("utf-8"), label=ev_label)
        if raw_ev.get("repo") != rec.get("repo"):
            raise PolicyError(f"[{rec['id']}] Evidence repo {raw_ev.get('repo')!r} != {rec.get('repo')!r}")
        rec_sha = rec.get("commit_sha") or rec.get("tested_commit_sha")
        if raw_ev.get("sha") != rec_sha:
            raise PolicyError(f"[{rec['id']}] Evidence sha {raw_ev.get('sha')!r} != {rec_sha!r}")
        if raw_ev.get("profile") != rec.get("profile") or rec.get("profile_short") != rec.get("profile"):
            raise PolicyError(f"[{rec['id']}] Profile mismatch vs container evidence")
        validate_public_link_url(rec.get("repo_url"), label=f"{rec['id']}.repo_url")
        for idx_l, evl in enumerate(rec.get("evidence_links") or []):
            validate_public_link_url(evl.get("url") if isinstance(evl, dict) else None, label=f"{rec['id']}.evidence_links[{idx_l}]")
        is_batch03 = ev_rel_root.startswith("reports/redcrag-series/batch-03-ratings/") and (
            _is_batch03_workspace(repo_root)
            or (repo_root.resolve() / BATCH03_CANDIDATES_REL).exists()
            or isinstance(raw_ev.get("scanner_provenance"), dict)
            or verify_source_clones_dir is not None
            or (anchored_scanner_sha is not None and anchored_go_ast_sha is not None)
        )
        if is_batch03:
            if anchored_scanner_sha is None or anchored_go_ast_sha is None:
                raise PolicyError("Batch 03 provenance verification requires batch_static_scanner.py and go_test_ast_scan.go under repo_root")
            recomputed = evaluate_full_repo_evidence(
                raw_ev,
                require_scanner_provenance=True,
                expected_scanner_script_sha256=anchored_scanner_sha,
                expected_go_ast_sha256=anchored_go_ast_sha,
            )
            if not recomputed.get("provenance_verified"):
                raise PolicyError(f"[{rec['id']}] Level A provenance gate failed: {recomputed.get('provenance_errors')}")
        else:
            recomputed = evaluate_full_repo_evidence(raw_ev)
        if is_batch03 and verify_source_clones_dir is not None and not is_history:
            import batch_static_scanner as _bss
            bare_dir = verify_source_clones_dir / f"{rec['slug']}.git"
            cand_entry = cand_by_slug.get(rec["slug"])
            cand_lic = str(cand_entry.get("github_spdx_license") or "UNKNOWN") if cand_entry else None
            cand_lang = str(cand_entry.get("primary_language") or cand_entry.get("language") or "") if cand_entry else None
            ok_b, errs_b = _bss.verify_provenance_against_git_commit(
                raw_ev,
                git_repo_dir=bare_dir,
                expected_scanner_script_sha256=anchored_scanner_sha,
                expected_go_ast_sha256=anchored_go_ast_sha,
                github_spdx_license=cand_lic,
                primary_language_hint=cand_lang,
                evidence_relpath=ev_rel_root,
            )
            if not ok_b:
                raise PolicyError(f"[{rec['id']}] Level B Git commit verification failed: {errs_b}")
        if not is_history and release_phase == "p0_archive" and rec.get("rating_mode") != recomputed["rating_mode"]:
            raise PolicyError(f"[{rec['slug']}] p0_archive rating_mode mismatch")
        rec_dims = rec.get("dimensions", {})
        for dkey in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install"):
            r_state = rec_dims.get(dkey, {}).get("state") or rec_dims.get(dkey, {}).get("status")
            e_state = recomputed["dimensions"][dkey]["state"]
            if r_state != e_state:
                raise PolicyError(f"[{rec['id']}] Dimension {dkey} mismatch: {r_state!r} != {e_state!r}")
        if rec.get("assessment_track") != recomputed["assessment_track"]:
            raise PolicyError(f"[{rec['id']}] assessment_track mismatch")
        if rec.get("preview_stars") != recomputed["preview_stars"]:
            raise PolicyError(f"[{rec['id']}] preview_stars mismatch")
        rec_eff = rec.get("effective_dimensions", {})
        for dkey in ("ship_truth", "claim_vs_code", "outbound_default", "secrets_and_install"):
            r_ed = rec_eff.get(dkey, {})
            e_ed = recomputed["effective_dimensions"][dkey]
            if r_ed.get("state") != e_ed["state"] or r_ed.get("source") != e_ed["source"]:
                raise PolicyError(f"[{rec['id']}] effective_dimensions.{dkey} mismatch")
        if rec.get("computed_candidate_stars") != recomputed["computed_candidate_stars"]:
            raise PolicyError(f"[{rec['id']}] computed_candidate_stars mismatch")

        # Cross-bind promoted active record against signed promotion_manifest (same single evidence file, hash, repo, commit, id, and 4/4 eligibility)
        if not is_history and isinstance(promotion_manifest, dict):
            promos_map = promotion_manifest.get("promotions") or {}
            slug_cur = str(rec.get("slug") or "")
            if slug_cur in promos_map:
                p_ent = promos_map[slug_cur]
                exp_canon_ev = canonical_phase33_evidence_relpath(slug_cur)
                if ev_rel_root != exp_canon_ev or ev_rel_root != p_ent.get("container_evidence_path"):
                    raise PolicyError(
                        f"[{rec['id']}] Active evidence path {ev_rel_root!r} diverges from signed promotion_manifest canonical path {exp_canon_ev!r}"
                    )
                if ev_sha != p_ent.get("container_evidence_sha256"):
                    raise PolicyError(
                        f"[{rec['id']}] Active evidence SHA-256 {ev_sha} != signed promotion_manifest {p_ent.get('container_evidence_sha256')}"
                    )
                if slug_cur != "fzf" and raw_ev.get("evidence_schema_version") != "redcrag-container-evidence/2.0":
                    raise PolicyError(
                        f"[{rec['id']}] Promoted non-fzf active evidence requires evidence_schema_version=='redcrag-container-evidence/2.0'"
                    )
                if rec.get("repo") != p_ent.get("repo") or rec_sha != p_ent.get("pinned_commit_sha"):
                    raise PolicyError(
                        f"[{rec['id']}] Active record repo/commit_sha diverges from signed promotion_manifest entry"
                    )
                if rec.get("id") != p_ent.get("new_p1_id"):
                    raise PolicyError(
                        f"[{rec['id']}] Active record id != signed promotion_manifest new_p1_id {p_ent.get('new_p1_id')!r}"
                    )
                if not recomputed.get("all_dimensions_complete") or rec.get("official_stars") != recomputed.get("computed_candidate_stars"):
                    raise PolicyError(
                        f"[{rec['id']}] Promoted record fails 4/4 recomputed eligibility on canonical evidence {exp_canon_ev}"
                    )
        evidence_hashes[ev_rel_root] = ev_sha
        return raw_ev

    for rec in records:
        slug = rec["slug"]
        raw_ev = _verify_ev(rec, is_history=False)
        evidence_by_slug[slug] = raw_ev

        validate_record_policy_and_lifecycle(
            rec,
            release_phase=release_phase,
            expected_pubkey_sha256=expected_pubkey_sha256,
            monitoring_git_dir=monitoring_git_dir,
            repo_root=repo_root,
            interop_root=interop_root,
            pub_der=pub_der,
            inventory=inv,
            drill=drill,
            allow_legacy_homepage_route=False,
            allow_legacy_notary_v10=False,
        )
        svg = render_badge_svg(
            rec,
            release_phase=release_phase,
            expected_pubkey_sha256=expected_pubkey_sha256,
            monitoring_git_dir=monitoring_git_dir,
            pub_der=pub_der,
            live_attestation=live_att,
            inventory=inv,
            repo_root=repo_root,
            interop_root=interop_root,
            drill=drill,
            output_depth="current",
            allow_legacy_homepage_route=False,
            allow_legacy_notary_v10=False,
        )
        rendered_current_svgs[slug] = svg.encode("utf-8")

    for item in hist_list:
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = str(hrec["slug"])
        hid = str(hrec["id"])
        raw_hev = _verify_ev(hrec, is_history=True, archive_status=hmeta.get("archive_status"))
        historical_evidence_by_id[hid] = raw_hev

        orig_phase = str(hmeta["original_release_phase"])
        if orig_phase == "p0_archive":
            h_pub_sha = "none"
            h_gdir = "none"
            h_pub = None
            h_att = None
            h_inv = None
            h_allow_legacy = False
        else:
            if not drill:
                req_pinned = (
                    "pinned_notary_pubkey_sha256",
                    "pinned_notary_pubkey_der_path",
                    "pinned_monitoring_git_dir",
                    "pinned_inventory_path",
                    "pinned_live_monitoring_attestation_path",
                )
                for pkey in req_pinned:
                    if not hmeta.get(pkey):
                        raise PolicyError(f"[{hid}] Historical p1_live_monitored requires explicit archive_meta.{pkey}; current batch fallback forbidden")
            h_pub_sha = str(hmeta.get("pinned_notary_pubkey_sha256") or expected_pubkey_sha256)
            h_gdir = str(hmeta.get("pinned_monitoring_git_dir") or monitoring_git_dir)
            if not drill and (h_pub_sha == "none" or h_gdir == "none"):
                raise PolicyError(f"[{hid}] Historical p1_live_monitored pinned_notary_pubkey_sha256 and pinned_monitoring_git_dir cannot be 'none'")
            h_pub = (
                read_bytes_dirfd_from_root(repo_root, str(hmeta["pinned_notary_pubkey_der_path"]))
                if hmeta.get("pinned_notary_pubkey_der_path")
                else pub_der
            )
            h_att = (
                loads_strict_json(
                    read_bytes_dirfd_from_root(repo_root, str(hmeta["pinned_live_monitoring_attestation_path"])).decode("utf-8"),
                    label=f"[{hid}] pinned_live_monitoring_attestation",
                )
                if hmeta.get("pinned_live_monitoring_attestation_path")
                else live_att
            )
            h_inv = (
                loads_strict_json(
                    read_bytes_dirfd_from_root(repo_root, str(hmeta["pinned_inventory_path"])).decode("utf-8"),
                    label=f"[{hid}] pinned_inventory",
                )
                if hmeta.get("pinned_inventory_path")
                else inv
            )
            h_allow_legacy = True

        validate_record_policy_and_lifecycle(
            hrec,
            release_phase=orig_phase,
            expected_pubkey_sha256=h_pub_sha,
            monitoring_git_dir=h_gdir,
            repo_root=repo_root,
            interop_root=interop_root,
            pub_der=h_pub,
            inventory=h_inv,
            drill=drill,
            allow_legacy_homepage_route=h_allow_legacy,
            allow_legacy_notary_v10=True,
        )
        hist_origin = str((h_inv or {}).get("site_origin") or "https://joy7758.github.io/redcrag").rstrip("/")
        h_svg = render_badge_svg(
            hrec,
            release_phase=orig_phase,
            expected_pubkey_sha256=h_pub_sha,
            monitoring_git_dir=h_gdir,
            pub_der=h_pub,
            live_attestation=h_att,
            inventory=h_inv,
            repo_root=repo_root,
            interop_root=interop_root,
            drill=drill,
            output_depth="history",
            archive_meta=hmeta,
            allow_legacy_homepage_route=h_allow_legacy,
            allow_legacy_notary_v10=True,
            target_page_url=f"{hist_origin}/projects/{hslug}/history/{hid}/",
        )
        rendered_history_svgs[hid] = h_svg.encode("utf-8")

    # Render current & historical FDO modules in memory
    site_origin_str = str((inv or {}).get("site_origin") or "https://joy7758.github.io/redcrag").rstrip("/")
    site_files: dict[str, bytes] = {}
    interop_files: dict[str, bytes] = {}

    for rec in records:
        slug = rec["slug"]
        svg_b = rendered_current_svgs[slug]
        site_files[f"ratings/badges/{slug}.svg"] = svg_b
        interop_files[f"ratings/badges/{slug}.svg"] = svg_b

        rec_bytes = canonical_json_bytes_pretty(rec)
        hdr_bytes = canonical_json_bytes_pretty(build_fdo_header_dict(rec, record_bytes=rec_bytes, output_depth="current"))
        page_bytes = render_project_detail_html(
            rec,
            all_records=records,
            transparency_ledger=ledger,
            release_phase=release_phase,
            output_depth="current",
            same_slug_history=history_by_slug.get(slug, ()),
            runtime_summary=_extract_runtime_summary(evidence_by_slug.get(slug, {})),
            site_origin=site_origin_str,
        ).encode("utf-8")

        for target_dict, prefix in ((site_files, f"projects/{slug}"), (interop_files, f"ratings/projects/{slug}")):
            target_dict[f"{prefix}/record.json"] = rec_bytes
            target_dict[f"{prefix}/fdo-header.json"] = hdr_bytes
        site_files[f"projects/{slug}/index.html"] = page_bytes

    for item in hist_list:
        hrec = item["record"]
        hmeta = item["archive_meta"]
        hslug = str(hrec["slug"])
        hid = str(hrec["id"])
        h_svg_b = rendered_history_svgs[hid]
        h_rec_bytes = canonical_json_bytes_pretty(hrec)
        h_hdr_bytes = canonical_json_bytes_pretty(build_fdo_header_dict(hrec, record_bytes=h_rec_bytes, output_depth="history"))
        h_origin = str((hmeta.get("site_origin") or site_origin_str)).rstrip("/")
        h_page_bytes = render_project_detail_html(
            hrec,
            all_records=records,
            transparency_ledger=ledger,
            release_phase=release_phase,
            output_depth="history",
            archive_meta=hmeta,
            runtime_summary=_extract_runtime_summary(historical_evidence_by_id.get(hid, {})),
            site_origin=h_origin,
        ).encode("utf-8")

        for target_dict, prefix in (
            (site_files, f"projects/{hslug}/history/{hid}"),
            (interop_files, f"ratings/projects/{hslug}/history/{hid}"),
        ):
            target_dict[f"{prefix}/record.json"] = h_rec_bytes
            target_dict[f"{prefix}/fdo-header.json"] = h_hdr_bytes
            target_dict[f"{prefix}/badge.svg"] = h_svg_b
        if hmeta.get("archive_status") == "promoted_p0_snapshot":
            frozen_rec_b, frozen_hdr_b = _resolve_frozen_p0_bytes(
                site_dir=site_dir or (repo_root / "design" / "redcrag-brand-and-site"),
                interop_root=interop_root,
                hslug=hslug,
                hid=hid,
                hrec=hrec,
                h_rec_bytes=h_rec_bytes,
                promotion_manifest=promotion_manifest,
            )
            for target_dict, prefix in (
                (site_files, f"projects/{hslug}/history/{hid}"),
                (interop_files, f"ratings/projects/{hslug}/history/{hid}"),
            ):
                target_dict[f"{prefix}/frozen-p0-record.json"] = frozen_rec_b
                target_dict[f"{prefix}/frozen-p0-fdo-header.json"] = frozen_hdr_b
        site_files[f"projects/{hslug}/history/{hid}/index.html"] = h_page_bytes

    return evidence_by_slug, historical_evidence_by_id, site_files, interop_files, evidence_hashes


def validate_and_sync(
    *,
    stage: str,
    release_phase: str,
    expected_pubkey_sha256: str,
    monitoring_git_dir: str,
    repo_root: Path = REPO_ROOT,
    interop_root: Path = INTEROP_ROOT,
    site_dir: Path | None = None,
    evidence_dir: Path | None = None,
    notary_pubkey_der: Path | None = None,
    live_monitoring_attestation: Path | None = None,
    promotion_manifest: Path | None = None,
    review_receipt: Path | None = None,
    drill: bool = False,
    do_sync: bool = False,
    do_check: bool = False,
    attestation_out: Path | None = None,
    lock_rule_out: Path | None = None,
    verify_source_clones_dir: Path | None = None,
) -> dict[str, Any]:
    """Run Stage 1 (pre-review) or Stage 2 (post-review) validation and dual-target atomic sync."""
    if stage not in {"pre-review", "post-review"}:
        raise PolicyError(f"Invalid --stage: {stage!r}")
    if stage == "post-review" and do_sync:
        raise PolicyError("--stage post-review must NOT mutate audited files via --sync; verify unchanged Stage 1 outputs only")

    site_dir = site_dir or (repo_root / "design" / "redcrag-brand-and-site")
    evidence_dir = evidence_dir or (repo_root / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence")
    raw_index_bytes = read_bytes_dirfd_from_root(interop_root, "ratings/index.json")
    index_data = loads_strict_json(raw_index_bytes.decode("utf-8"), label="ratings/index.json")
    if index_data.get("protocol_version") != "redcrag-protocol/1.3":
        raise PolicyError(f"ratings/index.json must declare protocol_version 'redcrag-protocol/1.3', got {index_data.get('protocol_version')!r}")
    if index_data.get("release_phase") != release_phase:
        raise PolicyError(f"ratings/index.json release_phase {index_data.get('release_phase')!r} != CLI {release_phase!r}")

    pub_der = read_bytes_nofollow(notary_pubkey_der) if notary_pubkey_der else None
    live_att = loads_strict_json(read_bytes_nofollow(live_monitoring_attestation).decode("utf-8"), label="live_attestation") if live_monitoring_attestation else None
    inv_path = interop_root / "ratings" / "published-camo-inventory.json"
    inv = loads_strict_json(read_bytes_dirfd_from_root(interop_root, "ratings/published-camo-inventory.json").decode("utf-8"), label="published-camo-inventory.json") if inv_path.exists() else None

    if release_phase == "p1_live_monitored":
        if pub_der is None:
            raise PolicyError("--notary-pubkey-der required under p1_live_monitored")
        gdir = validate_monitoring_git_dir(monitoring_git_dir)
        if live_att is None:
            raise PolicyError("--live-monitoring-attestation required under p1_live_monitored")
        rated_slugs_set = {
            str(r["slug"]) for r in (index_data.get("records") or [])
            if isinstance(r, dict) and r.get("rating_mode") == "rated" and r.get("slug")
        }
        validate_live_monitoring_attestation(
            live_att,
            repo_root=repo_root,
            interop_root=interop_root,
            monitoring_git_dir=gdir,
            pub_der=pub_der,
            expected_pubkey_sha256=expected_pubkey_sha256,
            inventory=inv,
            promoted_slugs=rated_slugs_set if rated_slugs_set else None,
        )
    else:
        if expected_pubkey_sha256 != "none" or monitoring_git_dir != "none":
            raise PolicyError("p0_archive requires --expected-notary-pubkey-sha256 none --monitoring-git-dir none")

    promo_manifest_obj, promo_manifest_rel, promo_manifest_sha = _resolve_and_verify_promotion_manifest(
        repo_root,
        release_phase=release_phase,
        pub_der=pub_der,
        expected_pubkey_sha256=expected_pubkey_sha256,
        promotion_manifest_path=promotion_manifest,
    )

    evidence_by_slug, hist_ev_by_id, expected_site_files, expected_interop_files, evidence_hashes = _validate_archive_record_group(
        index_data=index_data,
        release_phase=release_phase,
        expected_pubkey_sha256=expected_pubkey_sha256,
        monitoring_git_dir=monitoring_git_dir,
        repo_root=repo_root,
        interop_root=interop_root,
        evidence_dir=evidence_dir,
        pub_der=pub_der,
        live_att=live_att,
        inv=inv,
        drill=drill,
        verify_source_clones_dir=verify_source_clones_dir,
        promotion_manifest=promo_manifest_obj,
        site_dir=site_dir,
    )
    verify_batch03_candidate_reconciliation(
        repo_root,
        index_data,
        promotion_manifest=promo_manifest_obj,
    )
    verify_prework_frozen_archive_manifest(
        repo_root,
        index_data=index_data,
        expected_site_files=expected_site_files,
        expected_interop_files=expected_interop_files,
        promotion_manifest=promo_manifest_obj,
    )
    records = index_data["records"]
    hist_list = index_data["historical_records"]

    # Derive layered files in memory and prepare lightweight bootstrap index.html
    derived = build_layered_derived_files(
        index_data=index_data,
        evidence_by_slug=evidence_by_slug,
        expected_site_files=expected_site_files,
        hist_ev_by_id=hist_ev_by_id,
    )
    attach_derived_files(expected_site_files, expected_interop_files, derived)

    html_orig_bytes = read_bytes_dirfd_from_root(site_dir, "index.html")
    site_payload = build_site_payload(
        index_data,
        evidence_by_slug,
        hist_ev_by_id,
        catalog_lite_sha256=derived["catalog_lite_sha256"],
        modified_csv_sha256=derived["modified_csv_sha256"],
        all_jsonl_gz_sha256=derived["all_jsonl_gz_sha256"],
    )
    candidate_html_bytes = inject_html_data(html_orig_bytes.decode("utf-8"), site_payload).encode("utf-8")
    expected_site_files["index.html"] = candidate_html_bytes

    # Compute candidate manifest from in-memory bytes (for pre-write clean-room scan!)
    cand_manifest = compute_site_deploy_manifest(
        repo_root=repo_root,
        interop_root=interop_root,
        site_dir=site_dir,
        records=records,
        historical_records=hist_list,
        site_memory_overrides=expected_site_files,
        interop_memory_overrides=expected_interop_files,
    )
    cand_manifest_bytes = canonical_json_bytes_pretty(cand_manifest)

    repo_res = repo_root.resolve()
    site_res = site_dir.resolve()
    interop_res = interop_root.resolve()
    repo_overrides: dict[str, bytes] = {}
    for rel, b in expected_site_files.items():
        repo_overrides[(site_res / rel).relative_to(repo_res).as_posix()] = b
    for rel, b in expected_interop_files.items():
        repo_overrides[(interop_res / rel).relative_to(repo_res).as_posix()] = b
    repo_overrides[(site_res / "site-deploy-manifest.json").relative_to(repo_res).as_posix()] = cand_manifest_bytes

    # Step C gate 1 & 2 BEFORE writing ANY byte on disk:
    _scan_deliverables_clean_room(repo_root, cand_manifest, repo_res_overrides=repo_overrides, release_phase=release_phase)

    if do_sync:
        _preflight_target_tree(site_res, expected_site_files | {"site-deploy-manifest.json": cand_manifest_bytes}, ("projects", "ratings/badges"))
        _preflight_target_tree(interop_res, expected_interop_files, ("ratings/projects", "ratings/badges"))

        for rel, b in sorted(expected_site_files.items()):
            _atomic_write_bytes_dirfd(site_res, rel, b)
        _atomic_write_bytes_dirfd(site_res, "site-deploy-manifest.json", cand_manifest_bytes)
        for rel, b in sorted(expected_interop_files.items()):
            _atomic_write_bytes_dirfd(interop_res, rel, b)

        _prune_managed_projects_orphans(site_res, "projects", {p for p in expected_site_files if p.startswith("projects/")})
        _prune_managed_projects_orphans(interop_res, "ratings/projects", {p for p in expected_interop_files if p.startswith("ratings/projects/")})

    if do_check or stage == "post-review":
        verify_fdo_trees_against_index(
            index_data=index_data,
            expected_site_files=expected_site_files,
            expected_interop_files=expected_interop_files,
            site_dir=site_res,
            interop_root=interop_res,
        )
        on_disk_manifest_bytes = read_bytes_dirfd_from_root(site_res, "site-deploy-manifest.json")
        on_disk_manifest = loads_strict_json(on_disk_manifest_bytes.decode("utf-8"), label="site-deploy-manifest.json")
        if on_disk_manifest != cand_manifest or on_disk_manifest_bytes != cand_manifest_bytes:
            raise PolicyError("site-deploy-manifest.json is stale or drifts from canonical serialization")
        _scan_deliverables_clean_room(repo_root, on_disk_manifest, release_phase=release_phase)
    else:
        on_disk_manifest = cand_manifest

    manifest_sha = sha256_hex(read_bytes_dirfd_from_root(site_res, "site-deploy-manifest.json")) if (site_res / "site-deploy-manifest.json").exists() else None
    result: dict[str, Any] = {
        "stage": stage,
        "release_phase": release_phase,
        "record_count": len(records),
        "historical_record_count": len(hist_list),
        "zero_forbidden_terms": True,
        "manifest_sha256": manifest_sha,
        "catalog_lite_sha256": derived["catalog_lite_sha256"],
        "modified_csv_sha256": derived["modified_csv_sha256"],
        "all_jsonl_gz_sha256": derived["all_jsonl_gz_sha256"],
    }

    if stage == "post-review":
        if review_receipt is None:
            raise PolicyError("--review-receipt is required in --stage post-review")
        rcpt_resolved = (
            review_receipt.resolve()
            if review_receipt.is_absolute()
            else resolve_safe_repo_path(repo_root, review_receipt.as_posix())
        )
        if repo_res not in rcpt_resolved.parents:
            raise PolicyError(f"--review-receipt must live inside repo_root: {rcpt_resolved}")
        rcpt_rel = rcpt_resolved.relative_to(repo_res).as_posix()
        rcpt_bytes = read_bytes_dirfd_from_root(repo_root, rcpt_rel)
        rcpt_sha = sha256_hex(rcpt_bytes)
        rcpt_txt = rcpt_bytes.decode("utf-8", errors="strict")

        verify_frozen_baseline_snapshot(repo_root)
        req_files = required_review_artifact_paths(
            repo_root,
            on_disk_manifest,
            records,
            historical_records=hist_list,
            release_phase=release_phase,
            promotion_manifest=promo_manifest_obj,
            promotion_manifest_rel=promo_manifest_rel,
            live_att=live_att,
            exclude_relpaths={rcpt_rel},
        )
        parse_and_verify_three_party_receipt(rcpt_txt, req_files)

        att_path, lock_path, frozen_file_ids, frozen_dir_ids = _resolve_and_guard_stage2_outputs(
            repo_root,
            repo_res,
            attestation_out,
            lock_rule_out,
        )
        att_rel = att_path.relative_to(repo_res).as_posix()
        lock_rel = lock_path.relative_to(repo_res).as_posix()
        if not isinstance(manifest_sha, str) or len(manifest_sha) != 64:
            raise PolicyError("Missing or invalid site-deploy-manifest.json SHA-256")
        l3_entry_sha = sha256_hex(read_bytes_dirfd_from_root(repo_root, "scripts/redcrag_l3_verify_and_stage.py"))

        att_parts = Path(att_rel).parts
        lock_parts = Path(lock_rel).parts
        if not att_parts or not lock_parts:
            raise PolicyError("Stage 2 output path must not be empty")
        att_dir_parts, att_leaf = att_parts[:-1], att_parts[-1]
        lock_dir_parts, lock_leaf = lock_parts[:-1], lock_parts[-1]

        att_obj: dict[str, Any] = {
            "schema_version": "redcrag-release-attestation/2.1",
            "protocol_version": "redcrag-protocol/1.3",
            "release_phase": release_phase,
            "expected_notary_pubkey_sha256": expected_pubkey_sha256,
            "review_receipt_path": rcpt_rel,
            "review_receipt_sha256": rcpt_sha,
            "site_deploy_manifest_sha256": manifest_sha,
            "l3_entry_script_sha256": l3_entry_sha,
            "ratings_index_sha256": sha256_hex(raw_index_bytes),
            "published_camo_inventory_sha256": sha256_hex(read_bytes_dirfd_from_root(interop_res, "ratings/published-camo-inventory.json")),
            "evidence_bundles": evidence_hashes,
            "targets": on_disk_manifest["targets"],
            "live_monitoring_attestation": live_att,
            **({"promotion_manifest_path": promo_manifest_rel, "promotion_manifest_sha256": promo_manifest_sha} if promo_manifest_rel and promo_manifest_sha else {}),
        }

        att_parent_fd = _open_dirfd_nofollow_ensure(
            repo_res,
            att_dir_parts,
            frozen_dir_ids=frozen_dir_ids,
            label="--attestation-out",
        )
        lock_parent_fd = -1
        locked_fds: list[int] = []
        try:
            lock_parent_fd = _open_dirfd_nofollow_ensure(
                repo_res,
                lock_dir_parts,
                frozen_dir_ids=frozen_dir_ids,
                label="--lock-rule-out",
            )
            st_att_dir = os.fstat(att_parent_fd)
            st_lock_dir = os.fstat(lock_parent_fd)
            dir_lock_candidates: dict[tuple[int, int], int] = {
                (st_att_dir.st_dev, st_att_dir.st_ino): att_parent_fd,
            }
            lock_dir_id = (st_lock_dir.st_dev, st_lock_dir.st_ino)
            if lock_dir_id not in dir_lock_candidates:
                dir_lock_candidates[lock_dir_id] = lock_parent_fd
            for _dir_id in sorted(dir_lock_candidates):
                dfd = dir_lock_candidates[_dir_id]
                fcntl.flock(dfd, fcntl.LOCK_EX)
                locked_fds.append(dfd)

            created_leaves: list[tuple[int, str, tuple[int, int]]] = []
            try:
                att_sha, att_inode_id, re_att_bytes = _write_stage2_file_create_only_in_dirfd(
                    att_parent_fd,
                    att_leaf,
                    att_rel,
                    canonical_json_bytes_pretty(att_obj),
                    frozen_file_ids=frozen_file_ids,
                    created_leaves=created_leaves,
                    label="--attestation-out",
                )

                lock_text = (
                    "# RedCrag v2.1 Batch-01 Release Lock Rule\n\n"
                    f"- **Protocol**: `redcrag-protocol/1.3`\n"
                    f"- **Release Phase**: `{release_phase}`\n"
                    f"- **Review Receipt**: `{rcpt_rel}`\n"
                    f"- **Review Receipt SHA-256**: `{rcpt_sha}`\n"
                    f"- **Release Attestation**: `{att_rel}`\n"
                    f"- **Release Attestation SHA-256**: `{att_sha}`\n"
                    f"- **Manifest SHA-256**: `{manifest_sha}`\n"
                    f"- **Locked L3 Entry SHA-256 (`scripts/redcrag_l3_verify_and_stage.py`)**: `{l3_entry_sha}`\n"
                    f"- **Expected Notary Pubkey SHA-256**: `{expected_pubkey_sha256}`\n"
                    f"- **v1 Baseline Lock (`redcrag-v1-release-locked.md`)**: `UNCHANGED`\n"
                )
                lock_sha, _lock_inode_id, re_lock_bytes = _write_stage2_file_create_only_in_dirfd(
                    lock_parent_fd,
                    lock_leaf,
                    lock_rel,
                    lock_text.encode("utf-8"),
                    frozen_file_ids=frozen_file_ids,
                    forbid_inodes={att_inode_id},
                    created_leaves=created_leaves,
                    label="--lock-rule-out",
                )

                re_att = loads_strict_json(re_att_bytes.decode("utf-8"), label="release-attestation.json")
                re_lock = re_lock_bytes.decode("utf-8")
                if re_att.get("review_receipt_sha256") != rcpt_sha or att_sha not in re_lock or rcpt_sha not in re_lock or l3_entry_sha not in re_lock:
                    raise PolicyError("Stage 2 mutual digest self-check failed")
            except Exception as exc:
                rb_errors: list[str] = []
                for rb_fd, rb_leaf, rb_inode in reversed(created_leaves):
                    try:
                        _rollback_owned_leaf_in_dirfd(rb_fd, rb_leaf, rb_inode)
                    except OSError as rb_exc:
                        rb_errors.append(f"{rb_leaf}: {rb_exc}")
                if rb_errors:
                    raise PolicyError(f"Stage 2 rollback failed ({'; '.join(rb_errors)}) after {exc}") from exc
                raise
        finally:
            for dfd in reversed(locked_fds):
                try:
                    fcntl.flock(dfd, fcntl.LOCK_UN)
                except OSError:
                    pass
            if lock_parent_fd >= 0:
                try:
                    os.close(lock_parent_fd)
                except OSError:
                    pass
            try:
                os.close(att_parent_fd)
            except OSError:
                pass

        result.update({
            "release_attestation_sha256": att_sha,
            "lock_rule_sha256": lock_sha,
            "review_receipt_sha256": rcpt_sha,
        })

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedCrag Protocol v2.1 FDO Ratings Validator & Stage 1/2 Release Gate")
    parser.add_argument("--stage", required=True, choices=["pre-review", "post-review"])
    parser.add_argument("--release-phase", required=True, choices=["p0_archive", "p1_live_monitored"])
    parser.add_argument("--expected-notary-pubkey-sha256", required=True)
    parser.add_argument("--monitoring-git-dir", required=True)
    parser.add_argument("--notary-pubkey-der", type=Path, default=None)
    parser.add_argument("--live-monitoring-attestation", type=Path, default=None)
    parser.add_argument("--promotion-manifest", type=Path, default=None)
    parser.add_argument("--review-receipt", type=Path, default=None)
    parser.add_argument("--drill", action="store_true")
    parser.add_argument("--sync", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--attestation-out", type=Path, default=None)
    parser.add_argument("--lock-rule-out", type=Path, default=None)
    parser.add_argument("--verify-source-clones-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    res = validate_and_sync(
        stage=args.stage,
        release_phase=args.release_phase,
        expected_pubkey_sha256=args.expected_notary_pubkey_sha256,
        monitoring_git_dir=args.monitoring_git_dir,
        notary_pubkey_der=args.notary_pubkey_der,
        live_monitoring_attestation=args.live_monitoring_attestation,
        promotion_manifest=args.promotion_manifest,
        review_receipt=args.review_receipt,
        drill=args.drill,
        do_sync=args.sync,
        do_check=args.check,
        attestation_out=args.attestation_out,
        lock_rule_out=args.lock_rule_out,
        verify_source_clones_dir=args.verify_source_clones_dir,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PolicyError as exc:
        print(f"POLICY_ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
