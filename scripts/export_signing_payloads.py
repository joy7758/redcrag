#!/usr/bin/env python3
"""
RedCrag Phase 3.3 Pure-Data Offline Signing Bundle Exporter (Constitution v1.8.0 Iron Rule 5).

Strict Fail-Closed Guarantees:
1. Ancestor-safe directory descriptor traversal: refuses symlinks at EVERY path segment
   (allowing only Darwin OS root aliases /var, /tmp, /etc when traversing from /), creates
   a brand-new 0o700 directory via os.mkdir(..., dir_fd=parent_fd), and holds ONE single
   pinned root_fd across all writes AND final exact-manifest verification (zero TOCTOU).
2. No-follow creation: every file is opened via O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW
   with non-executable mode 0o600 from birth.
3. Exact manifest allowlist check: zero scripts (.sh/.py), zero symlinks, zero executable bits,
   and zero unexpected files.
4. Enforced two-stage inner-before-outer export:
   - stage1-inner: exports per-record notary/1.1, governance_authorization, and
     phase33-promotion-manifest payloads (NEVER exports outer attestation before inner signing).
   - stage2-outer: cryptographically verifies the filled-in inner governance_authorization
     Ed25519 signature against --notary-pubkey-der / --expected-notary-pubkey-sha256 BEFORE
     creating the output directory or exporting the outer live-monitoring-attestation digest.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rating_policy_v12 import (
    PHASE33_ALLOWED_PROMOTION_SLUGS,
    PolicyError,
    SAFE_FDO_COMPONENT_RE,
    canonical_json_bytes,
    canonical_json_bytes_pretty,
    compute_notary_v11_payload_bytes,
    loads_strict_json,
    notary_pubkey_spki_sha256,
    read_bytes_nofollow,
    sha256_hex,
    verify_openssl_ed25519,
)

FORBIDDEN_SCRIPT_EXTS = frozenset({
    ".sh", ".bash", ".zsh", ".fish", ".csh", ".ksh",
    ".py", ".pyw", ".rb", ".pl", ".php", ".js", ".mjs", ".cjs", ".ts",
    ".ps1", ".bat", ".cmd", ".vbs", ".command", ".exe", ".dmg", ".pkg",
})
ALLOWED_DATA_EXTS = frozenset({".bin", ".json", ".md"})
_DARWIN_SYSTEM_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})


def _open_dir_chain_nofollow(
    target_path: Path,
    *,
    trusted_base_dir: Path | None = None,
) -> int:
    """
    Open target_path as a directory descriptor by walking EVERY ancestor and leaf segment
    from '/' with O_RDONLY | O_DIRECTORY | O_NOFOLLOW (including trusted_base_dir itself!).
    Allows ONLY macOS OS-owned root aliases (/var -> /private/var, /tmp -> /private/tmp,
    /etc -> /private/etc) at depth 0; ANY symlink at ANY other ancestor or leaf fails closed.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    cwd = Path(os.getcwd())

    def _walk_from_root(path_obj: Path) -> int:
        abs_p = path_obj if path_obj.is_absolute() else (cwd / path_obj)
        if any(p == ".." for p in abs_p.parts):
            raise PolicyError(f"Parent traversal ('..') forbidden in signing bundle path: {path_obj}")
        segs = tuple(p for p in abs_p.parts[1:] if p and p != ".")
        fd = os.open("/", os.O_RDONLY | o_dir)
        allow_darwin_first = (sys.platform == "darwin")
        try:
            for idx, seg in enumerate(segs):
                if allow_darwin_first and idx == 0 and seg in _DARWIN_SYSTEM_ROOT_SYMLINKS:
                    nxt_fd = os.open(f"/private/{seg}", os.O_RDONLY | o_dir | os.O_NOFOLLOW)
                else:
                    try:
                        nxt_fd = os.open(seg, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=fd)
                    except OSError as exc:
                        raise PolicyError(
                            f"Symlink or inaccessible ancestor segment {seg!r} in signing bundle path {path_obj}: {exc}"
                        ) from exc
                os.close(fd)
                fd = nxt_fd
            return fd
        except Exception:
            os.close(fd)
            raise

    if trusted_base_dir is not None:
        # Walk trusted_base_dir itself component-by-component from '/' with O_NOFOLLOW!
        base_abs = trusted_base_dir if trusted_base_dir.is_absolute() else (cwd / trusted_base_dir)
        target_abs = target_path if target_path.is_absolute() else (cwd / target_path)
        try:
            rel_parts = target_abs.relative_to(base_abs).parts
        except ValueError as exc:
            raise PolicyError(f"Path {target_path} escapes trusted_base_dir {trusted_base_dir}") from exc
        if any(p in ("", ".", "..") for p in rel_parts):
            raise PolicyError(f"Unsafe relative path segments under trusted_base_dir: {rel_parts!r}")
        cur_fd = _walk_from_root(base_abs)
        try:
            for seg in rel_parts:
                try:
                    nxt_fd = os.open(seg, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
                except OSError as exc:
                    raise PolicyError(
                        f"Symlink or inaccessible segment {seg!r} under trusted_base_dir {trusted_base_dir}: {exc}"
                    ) from exc
                os.close(cur_fd)
                cur_fd = nxt_fd
            return cur_fd
        except Exception:
            os.close(cur_fd)
            raise

    return _walk_from_root(target_path)


def _verify_pure_data_bundle_root_fd(
    root_fd: int,
    *,
    expected_relpaths: set[str] | frozenset[str] | None = None,
    label: str = "signing_bundle",
) -> None:
    """Recursively verify an open bundle root_fd without following ANY symlink or re-resolving paths."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    st_root = os.fstat(root_fd)
    if not stat.S_ISDIR(st_root.st_mode):
        raise PolicyError(f"Signing bundle root_fd is not a directory: {label}")
    observed_files: set[str] = set()

    def _walk_fd(dir_fd: int, prefix: str) -> None:
        for name in sorted(os.listdir(dir_fd)):
            rel = f"{prefix}/{name}" if prefix else name
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise PolicyError(f"Symlink forbidden inside pure-data signing bundle: {rel}")
            if stat.S_ISDIR(st.st_mode):
                child_fd = os.open(name, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=dir_fd)
                try:
                    _walk_fd(child_fd, rel)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(st.st_mode):
                ext = Path(name).suffix.lower()
                if ext in FORBIDDEN_SCRIPT_EXTS or ext not in ALLOWED_DATA_EXTS:
                    raise PolicyError(f"Forbidden extension inside pure-data signing bundle: {rel}")
                if st.st_mode & 0o111:
                    raise PolicyError(f"Executable permission bit forbidden inside pure-data signing bundle: {rel}")
                observed_files.add(rel)
            else:
                raise PolicyError(f"Non-regular file forbidden inside pure-data signing bundle: {rel}")

    _walk_fd(root_fd, "")
    if expected_relpaths is not None and observed_files != set(expected_relpaths):
        raise PolicyError(
            f"Signing bundle exact file manifest mismatch: observed={sorted(observed_files)} != expected={sorted(expected_relpaths)}"
        )


def assert_pure_data_bundle_dir(
    out_dir: Path,
    *,
    expected_relpaths: set[str] | frozenset[str] | None = None,
    trusted_base_dir: Path | None = None,
) -> None:
    """Fail-closed check traversing EVERY ancestor with O_NOFOLLOW and auditing via pinned root_fd."""
    root_fd = _open_dir_chain_nofollow(out_dir, trusted_base_dir=trusted_base_dir)
    try:
        _verify_pure_data_bundle_root_fd(root_fd, expected_relpaths=expected_relpaths, label=str(out_dir))
    finally:
        os.close(root_fd)


def _create_fresh_bundle_root_fd(
    out_dir: Path,
    *,
    trusted_base_dir: Path | None = None,
) -> int:
    """
    Open parent via ancestor-safe O_NOFOLLOW dirfd chain, atomically mkdir a brand-new 0o700
    bundle root via dir_fd (fails closed if already exists or symlink), and return pinned root_fd.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    leaf = out_dir.name
    if not leaf or leaf in (".", ".."):
        raise PolicyError(f"Invalid signing bundle directory name: {out_dir}")
    parent_fd = _open_dir_chain_nofollow(out_dir.parent, trusted_base_dir=trusted_base_dir)
    try:
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent_fd)
        except FileExistsError as exc:
            raise PolicyError(f"Signing bundle out_dir MUST be a brand-new non-existing directory: {out_dir}") from exc
        except OSError as exc:
            raise PolicyError(f"Failed to atomically create signing bundle dir {out_dir}: {exc}") from exc
        return os.open(leaf, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _create_pure_data_file_from_root_fd(root_fd: int, relpath: str, data: bytes) -> None:
    """Create a new regular 0o600 pure-data file relative to pinned root_fd via O_CREAT | O_EXCL | O_NOFOLLOW."""
    parts = [p for p in relpath.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise PolicyError(f"Unsafe relative path for pure-data file: {relpath!r}")
    leaf = parts[-1]
    ext = Path(leaf).suffix.lower()
    if ext in FORBIDDEN_SCRIPT_EXTS or ext not in ALLOWED_DATA_EXTS:
        raise PolicyError(f"Refusing to write non-pure-data extension: {relpath!r}")

    o_dir = getattr(os, "O_DIRECTORY", 0)
    cur_fd = os.dup(root_fd)
    try:
        for seg in parts[:-1]:
            try:
                nxt = os.open(seg, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
                nxt = os.open(seg, os.O_RDONLY | o_dir | os.O_NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=cur_fd)
        try:
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(cur_fd)


def _verify_inner_governance_signature(
    live_monitoring_attestation_unsigned: dict[str, Any],
    *,
    pub_der: bytes,
    expected_pubkey_sha256: str,
) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", str(expected_pubkey_sha256 or "")):
        raise PolicyError("stage2-outer requires 64-hex expected_pubkey_sha256")
    if notary_pubkey_spki_sha256(pub_der) != expected_pubkey_sha256:
        raise PolicyError("notary_pubkey_der SPKI SHA-256 mismatch vs expected_pubkey_sha256")
    gov = live_monitoring_attestation_unsigned.get("governance_authorization")
    if not isinstance(gov, dict):
        raise PolicyError("stage2-outer requires nested governance_authorization object")
    sig_b64 = str(gov.get("founder_ed25519_signature_b64") or "").strip()
    if not sig_b64:
        raise PolicyError(
            "stage2-outer refused: inner governance_authorization.founder_ed25519_signature_b64 must be signed and filled BEFORE exporting outer attestation digest"
        )
    gov_unsigned = {k: v for k, v in gov.items() if k != "founder_ed25519_signature_b64"}
    gov_digest = sha256_hex(canonical_json_bytes(gov_unsigned)).encode("utf-8")
    if not verify_openssl_ed25519(gov_digest, sig_b64, pub_der):
        raise PolicyError(
            "stage2-outer refused: inner governance_authorization.founder_ed25519_signature_b64 failed Ed25519 verification"
        )


def export_signing_bundle(
    *,
    stage: str = "stage1-inner",
    index_data: dict[str, Any] | None = None,
    promoted_slugs: list[str] | None = None,
    governance_authorization_unsigned: dict[str, Any] | None = None,
    promotion_manifest_unsigned: dict[str, Any] | None = None,
    live_monitoring_attestation_unsigned: dict[str, Any] | None = None,
    pub_der: bytes | None = None,
    expected_pubkey_sha256: str | None = None,
    out_dir: Path,
    trusted_base_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Two-stage pure-data offline signing bundle exporter using a single pinned root_fd:
      - stage="stage1-inner":
          Exports ONLY inner payloads into brand-new out_dir:
            1) Per-record notary/1.1 payloads (`payloads/record-<slug>.bin`)
            2) `governance_authorization` unsigned digest (`payloads/governance-authorization.bin`)
            3) `phase33-promotion-manifest` unsigned digest (`payloads/phase33-promotion-manifest.bin`)
          NEVER emits outer live_monitoring_attestation payload before inner governance_authorization is signed.
      - stage="stage2-outer":
          Verifies nested `governance_authorization.founder_ed25519_signature_b64` cryptographically against
          `pub_der` & `expected_pubkey_sha256` FIRST, then creates brand-new out_dir and exports:
            4) `live_monitoring_attestation` unsigned digest (`payloads/live-monitoring-attestation.bin`).
    """
    if stage not in {"stage1-inner", "stage2-outer"}:
        raise PolicyError(f"Invalid export stage: {stage!r} (expected 'stage1-inner' or 'stage2-outer')")

    planned_files: dict[str, bytes] = {}
    items: list[dict[str, Any]] = []

    if stage == "stage1-inner":
        if live_monitoring_attestation_unsigned is not None:
            raise PolicyError(
                "stage1-inner forbids exporting outer live_monitoring_attestation before inner governance_authorization is signed; use stage2-outer after filling and verifying inner signature"
            )
        if index_data is None or governance_authorization_unsigned is None or promotion_manifest_unsigned is None:
            raise PolicyError("stage1-inner requires index_data, governance_authorization_unsigned, and promotion_manifest_unsigned")
        if not promoted_slugs or len(promoted_slugs) > 6:
            raise PolicyError("promoted_slugs must contain 1..6 slugs (|P| == 0 aborts Phase 3.3)")
        if len(set(promoted_slugs)) != len(promoted_slugs):
            raise PolicyError("Duplicate slug in promoted_slugs")
        bad = set(promoted_slugs) - PHASE33_ALLOWED_PROMOTION_SLUGS
        if bad:
            raise PolicyError(f"Non-whitelisted promotion slug(s): {sorted(bad)}")

        rec_by_slug = {str(r["slug"]): r for r in (index_data.get("records") or []) if isinstance(r, dict)}
        for slug in sorted(promoted_slugs):
            if not SAFE_FDO_COMPONENT_RE.fullmatch(slug):
                raise PolicyError(f"Invalid slug: {slug!r}")
            rec = rec_by_slug.get(slug)
            if rec is None:
                raise PolicyError(f"Promoted slug {slug!r} not found in index_data['records']")
            raw_payload = compute_notary_v11_payload_bytes(rec)
            rel_bin = f"payloads/record-{slug}.bin"
            planned_files[rel_bin] = raw_payload
            items.append({
                "kind": "record_notary_v11",
                "slug": slug,
                "record_id": rec["id"],
                "repo": rec["repo"],
                "commit_sha": rec.get("commit_sha") or rec.get("tested_commit_sha"),
                "official_stars": rec.get("official_stars"),
                "target_field": f"records[slug={slug}].notary_signature_b64",
                "payload_relpath": rel_bin,
                "payload_sha256": sha256_hex(raw_payload),
                "size_bytes": len(raw_payload),
            })

        for kind, fname, target_field, obj, strip_key in (
            (
                "governance_authorization",
                "payloads/governance-authorization.bin",
                "live_monitoring_attestation.governance_authorization.founder_ed25519_signature_b64",
                governance_authorization_unsigned,
                "founder_ed25519_signature_b64",
            ),
            (
                "phase33_promotion_manifest",
                "payloads/phase33-promotion-manifest.bin",
                "phase33-promotion-manifest.founder_ed25519_signature_b64",
                promotion_manifest_unsigned,
                "founder_ed25519_signature_b64",
            ),
        ):
            unsigned_obj = {k: v for k, v in obj.items() if k != strip_key}
            digest_bytes = sha256_hex(canonical_json_bytes(unsigned_obj)).encode("utf-8")
            planned_files[fname] = digest_bytes
            items.append({
                "kind": kind,
                "target_field": target_field,
                "payload_relpath": fname,
                "payload_sha256": sha256_hex(digest_bytes),
                "size_bytes": len(digest_bytes),
            })
        slugs_out = sorted(promoted_slugs)
    else:
        if live_monitoring_attestation_unsigned is None:
            raise PolicyError("stage2-outer requires live_monitoring_attestation_unsigned")
        if pub_der is None or not expected_pubkey_sha256:
            raise PolicyError("stage2-outer requires pub_der and expected_pubkey_sha256 to verify nested inner signature")
        _verify_inner_governance_signature(
            live_monitoring_attestation_unsigned,
            pub_der=pub_der,
            expected_pubkey_sha256=expected_pubkey_sha256,
        )
        unsigned_obj = {k: v for k, v in live_monitoring_attestation_unsigned.items() if k != "notary_signature_b64"}
        digest_bytes = sha256_hex(canonical_json_bytes(unsigned_obj)).encode("utf-8")
        fname = "payloads/live-monitoring-attestation.bin"
        planned_files[fname] = digest_bytes
        items.append({
            "kind": "live_monitoring_attestation",
            "target_field": "live_monitoring_attestation.notary_signature_b64",
            "payload_relpath": fname,
            "payload_sha256": sha256_hex(digest_bytes),
            "size_bytes": len(digest_bytes),
        })
        slugs_out = sorted(promoted_slugs) if promoted_slugs else []

    manifest_obj = {
        "schema_version": "redcrag-offline-signing-bundle/2.0",
        "export_stage": stage,
        "pure_data_only": True,
        "promoted_slugs": slugs_out,
        "payload_count": len(items),
        "items": items,
    }
    planned_files["payload-manifest.json"] = canonical_json_bytes_pretty(manifest_obj)

    lines = [
        f"# RedCrag Phase 3.3 Pure-Data Offline Signing Review Summary ({stage})",
        "",
        "- 本目录为**纯数据待签包**，严禁包含任何可执行脚本（`.sh` / `.py`）。",
        "- 签章顺序铁律：先完成 `stage1-inner`（含 `governance_authorization` 内层签章并回填验签），再导出 `stage2-outer`（外层 `live_monitoring_attestation` 摘要）。",
        "- 请在独立非施工签名设备上核对下表每项的 `payload_relpath` 与 `payload_sha256`，随后使用系统标准 `openssl` 命令逐项签名：",
        "",
        "```text",
        "openssl pkeyutl -sign -inkey <notary-priv.pem> -rawin -in <payload.bin> | base64",
        "```",
        "",
        "## 待签载荷清单",
        "",
        "| 类别 | 对象 / 目标字段 | 载荷文件 | 字节数 | SHA-256 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for it in items:
        label = f"{it.get('slug', '-')} ({it.get('official_stars', '-')}\u2605) -> `{it['target_field']}`" if it["kind"] == "record_notary_v11" else f"`{it['target_field']}`"
        lines.append(f"| `{it['kind']}` | {label} | `{it['payload_relpath']}` | {it['size_bytes']} | `{it['payload_sha256']}` |")
    lines.append("")
    planned_files["SIGNING-REVIEW-SUMMARY.md"] = ("\n".join(lines)).encode("utf-8")

    # Single pinned root_fd across creation, writes, AND exact-manifest verification (zero TOCTOU!)
    root_fd = _create_fresh_bundle_root_fd(out_dir, trusted_base_dir=trusted_base_dir)
    try:
        for rel_p in sorted(planned_files.keys()):
            _create_pure_data_file_from_root_fd(root_fd, rel_p, planned_files[rel_p])
        _verify_pure_data_bundle_root_fd(root_fd, expected_relpaths=set(planned_files.keys()), label=str(out_dir))
    finally:
        os.close(root_fd)
    return manifest_obj


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export pure-data Ed25519 signing payloads for RedCrag Phase 3.3")
    parser.add_argument("--stage", required=True, choices=["stage1-inner", "stage2-outer"])
    parser.add_argument("--index", type=Path, default=None)
    parser.add_argument("--promoted-slugs", type=str, default="", help="Comma-separated 1..6 slugs (stage1-inner)")
    parser.add_argument("--governance-authorization", type=Path, default=None)
    parser.add_argument("--promotion-manifest", type=Path, default=None)
    parser.add_argument("--live-monitoring-attestation", type=Path, default=None)
    parser.add_argument("--notary-pubkey-der", type=Path, default=None)
    parser.add_argument("--expected-notary-pubkey-sha256", type=str, default=None)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--trusted-base-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    idx_data = loads_strict_json(read_bytes_nofollow(args.index).decode("utf-8"), label="index.json") if args.index else None
    gov_obj = loads_strict_json(read_bytes_nofollow(args.governance_authorization).decode("utf-8"), label="governance_authorization") if args.governance_authorization else None
    pm_obj = loads_strict_json(read_bytes_nofollow(args.promotion_manifest).decode("utf-8"), label="promotion_manifest") if args.promotion_manifest else None
    att_obj = loads_strict_json(read_bytes_nofollow(args.live_monitoring_attestation).decode("utf-8"), label="live_monitoring_attestation") if args.live_monitoring_attestation else None
    pub_der = read_bytes_nofollow(args.notary_pubkey_der) if args.notary_pubkey_der else None
    slugs = [s.strip() for s in args.promoted_slugs.split(",") if s.strip()]

    res = export_signing_bundle(
        stage=args.stage,
        index_data=idx_data,
        promoted_slugs=slugs or None,
        governance_authorization_unsigned=gov_obj,
        promotion_manifest_unsigned=pm_obj,
        live_monitoring_attestation_unsigned=att_obj,
        pub_der=pub_der,
        expected_pubkey_sha256=args.expected_notary_pubkey_sha256,
        out_dir=args.out_dir,
        trusted_base_dir=args.trusted_base_dir,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PolicyError as exc:
        print(f"POLICY_ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
