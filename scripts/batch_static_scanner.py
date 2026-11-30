#!/usr/bin/env python3
"""
RedCrag V3 Phase 3.2 Deterministic Multi-Language Static Scanner & Level B Git Verifier.

Read-only analysis pipeline over pinned Git commits (bare shallow clones) or local dirs:
- Strictly isolated MINIMAL_GIT_ENV + `-c` Git invocations (zero inherited host Git hooks/config).
- Shared Git-mode object classifier (`100644`/`100755`, `120000` symlink skip, `160000` submodule skip).
- Zero-temp-file in-memory 1-to-1 AST input (`go_test_ast_scan.go --stdin-bundle`, `scan_python_test_ast(..., source_map=...)`).
- Deterministic Level A + Level B provenance verification back to exact physical Git blob line slices.
"""
from __future__ import annotations

import argparse
import ast
import atexit
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import isolated_container_audit as ica
import rating_policy_v12 as rp

SCANNER_NAME = ica.BATCH_SCANNER_NAME
SCANNER_RULE_VERSION = ica.BATCH_SCANNER_RULE_VERSION
MAX_FILE_BYTES = 2 * 1024 * 1024

IGNORED_DIR_NAMES = frozenset({
    ".git",
    "vendor",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
})

DEFAULT_CLONE_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

GIT_ISOLATION_ARGS: tuple[str, ...] = (
    "-c", "init.templateDir=",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "core.autocrlf=false",
    "-c", "protocol.file.allow=never",
    "-c", "protocol.ext.allow=never",
    "-c", "filter.lfs.smudge=",
    "-c", "filter.lfs.process=",
    "-c", "filter.lfs.clean=",
    "-c", "submodule.recurse=false",
    "-c", "credential.helper=",
)


def build_minimal_git_env(*, allow_local_file_protocol: bool = False) -> dict[str, str]:
    """Construct a from-scratch minimal environment breaking all host GIT_* inheritance."""
    env = {
        "PATH": os.environ.get("PATH") or DEFAULT_CLONE_PATH,
        "HOME": "/nonexistent",
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_TEMPLATE_DIR": "",
        "GIT_ASKPASS": "/usr/bin/false",
        "SSH_ASKPASS": "/usr/bin/false",
        "GIT_ALLOW_PROTOCOL": "https:file" if allow_local_file_protocol else "https",
    }
    return env


def git_cli_args(*, allow_local_file_protocol: bool = False) -> list[str]:
    args = list(GIT_ISOLATION_ARGS)
    if allow_local_file_protocol:
        args.extend(["-c", "protocol.file.allow=always"])
    return args


def get_host_script_digests() -> tuple[str, str]:
    """Compute SHA-256 digests of anchored scanner scripts directly from disk."""
    scanner_sha = hashlib.sha256((SCRIPT_DIR / "batch_static_scanner.py").read_bytes()).hexdigest()
    go_ast_sha = hashlib.sha256((SCRIPT_DIR / "go_test_ast_scan.go").read_bytes()).hexdigest()
    return scanner_sha, go_ast_sha


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_physical_line_slice(text: str, start_line: int, end_line: int) -> str:
    """Slice exact 1-based physical `\\n`-delimited lines cleanly."""
    lines = text.split("\n")
    sl = max(1, start_line)
    el = min(len(lines), end_line)
    if sl > el:
        return ""
    return "\n".join(lines[sl - 1 : el])


def is_ignored_relpath(relpath: str) -> bool:
    norm = re.sub(r"^(?:\./)+", "", relpath.replace("\\", "/"))
    parts = [p for p in norm.split("/") if p]
    return any(p in IGNORED_DIR_NAMES for p in parts[:-1])


def clone_bare_commit(
    repo_url: str,
    commit_sha: str,
    dest_bare_dir: Path,
    *,
    allow_local_file_protocol: bool = False,
) -> Path:
    """Safely bare-shallow-fetch `commit_sha` using MINIMAL_GIT_ENV and verify FETCH_HEAD^{commit}."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        raise ValueError(f"commit_sha must be 40-char lowercase hex, got {commit_sha!r}")
    env = build_minimal_git_env(allow_local_file_protocol=allow_local_file_protocol)
    c_args = git_cli_args(allow_local_file_protocol=allow_local_file_protocol)

    dest_bare_dir.mkdir(parents=True, exist_ok=True)
    if (dest_bare_dir / "HEAD").exists():
        chk = subprocess.run(
            ["git", *c_args, "--git-dir", str(dest_bare_dir), "rev-parse", "--verify", f"{commit_sha}^{{commit}}"],
            env=env,
            capture_output=True,
            text=True,
        )
        if chk.returncode == 0 and chk.stdout.strip() == commit_sha:
            return dest_bare_dir

    subprocess.run(
        ["git", *c_args, "init", "--bare", "--template=", str(dest_bare_dir)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            "git",
            *c_args,
            "--git-dir",
            str(dest_bare_dir),
            "fetch",
            "--depth",
            "1",
            "--no-tags",
            "--no-recurse-submodules",
            repo_url,
            commit_sha,
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    rev = subprocess.run(
        ["git", *c_args, "--git-dir", str(dest_bare_dir), "rev-parse", "--verify", "FETCH_HEAD^{commit}"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    got_sha = rev.stdout.strip()
    if got_sha != commit_sha:
        raise RuntimeError(f"Fetched commit mismatch: {got_sha} != {commit_sha}")
    subprocess.run(
        ["git", *c_args, "--git-dir", str(dest_bare_dir), "update-ref", "refs/redcrag/pinned", got_sha],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return dest_bare_dir


def _resolve_git_dir(git_repo_dir: Path, *, allow_local_file_protocol: bool = False) -> Path:
    if (git_repo_dir / "objects").is_dir() and (git_repo_dir / "HEAD").exists():
        return git_repo_dir
    if (git_repo_dir / ".git").exists():
        return git_repo_dir / ".git"
    return git_repo_dir


def _guess_languages_from_paths(paths: list[str]) -> set[str]:
    langs: set[str] = set()
    for p in paths:
        low = p.lower()
        if low.endswith(".go") or posixpath.basename(p) == "go.mod":
            langs.add("Go")
        elif low.endswith(".py"):
            langs.add("Python")
        elif low.endswith(".rs") or posixpath.basename(p) == "cargo.toml":
            langs.add("Rust")
        elif low.endswith((".ts", ".tsx")):
            langs.add("TypeScript")
        elif low.endswith((".js", ".jsx", ".mjs", ".cjs")):
            langs.add("JavaScript")
        elif low.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp")):
            langs.add("C/C++")
        elif low.endswith((".hs", ".lhs")) or low.endswith(".cabal"):
            langs.add("Haskell")
        elif low.endswith(".rb") or posixpath.basename(p) == "gemfile":
            langs.add("Ruby")
        elif low.endswith(".java") or posixpath.basename(p) in {"pom.xml", "build.gradle", "build.gradle.kts"}:
            langs.add("Java")
        elif posixpath.basename(low) in {"build.bazel", "workspace.bazel"} or low.endswith(".bzl"):
            langs.add("Bazel")
        elif low.endswith(".ipynb"):
            langs.add("Jupyter Notebook")
        elif low.endswith((".sh", ".bash", ".zsh")):
            langs.add("Shell")
    return langs


def compute_repo_tree_sha256(file_raw_bytes: dict[str, bytes]) -> str:
    h = hashlib.sha256()
    for relpath in sorted(file_raw_bytes.keys()):
        bsha = _sha256_bytes(file_raw_bytes[relpath])
        h.update(f"{relpath}\0{bsha}\n".encode("utf-8"))
    return h.hexdigest()


def load_git_commit_inputs(
    git_repo_dir: Path,
    commit_sha: str,
    *,
    allow_local_file_protocol: bool = False,
) -> dict[str, Any]:
    """
    Shared Git-mode input loader used identically by `scan_git_commit()` and Level B
    `verify_provenance_against_git_commit()`. Never relies on working-tree checkout.
    """
    if not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        raise ValueError(f"commit_sha must be 40-char lowercase hex, got {commit_sha!r}")
    git_dir = _resolve_git_dir(git_repo_dir)
    env = build_minimal_git_env(allow_local_file_protocol=allow_local_file_protocol)
    c_args = git_cli_args(allow_local_file_protocol=allow_local_file_protocol)

    rev = subprocess.run(
        ["git", *c_args, "--git-dir", str(git_dir), "rev-parse", "--verify", f"{commit_sha}^{{commit}}"],
        env=env,
        capture_output=True,
        text=True,
    )
    if rev.returncode != 0 or rev.stdout.strip() != commit_sha:
        raise RuntimeError(f"Commit {commit_sha} not present in {git_dir}: {rev.stderr.strip()}")

    lst = subprocess.run(
        ["git", *c_args, "--git-dir", str(git_dir), "ls-tree", "-r", "-z", "--full-tree", commit_sha],
        env=env,
        check=True,
        capture_output=True,
    )
    entries: list[tuple[str, str, str, str]] = []
    raw_records = [rec for rec in lst.stdout.split(b"\x00") if rec]
    for rec in raw_records:
        tab_idx = rec.find(b"\t")
        if tab_idx < 0:
            continue
        meta = rec[:tab_idx].decode("ascii", errors="strict")
        relpath = rec[tab_idx + 1 :].decode("utf-8", errors="surrogateescape")
        parts = meta.split(" ")
        if len(parts) != 3:
            continue
        mode, obj_type, oid = parts
        if is_ignored_relpath(relpath):
            continue
        entries.append((mode, obj_type, oid, relpath))

    repo_langs = _guess_languages_from_paths([e[3] for e in entries])
    regular_candidates: list[tuple[str, str]] = []
    skipped_files: list[dict[str, Any]] = []

    for mode, obj_type, oid, relpath in sorted(entries, key=lambda x: x[3]):
        if mode == "120000":
            skipped_files.append({
                "relpath": relpath,
                "reason": "symlink_in_git_tree",
                "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
            })
        elif mode == "160000" or obj_type == "commit":
            skipped_files.append({
                "relpath": relpath,
                "reason": "gitlink_submodule",
                "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
            })
        elif mode in {"100644", "100755"} and obj_type == "blob":
            regular_candidates.append((oid, relpath))
        else:
            skipped_files.append({
                "relpath": relpath,
                "reason": f"unsupported_git_mode_{mode}",
                "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
            })

    files_text: dict[str, str] = {}
    files_raw: dict[str, bytes] = {}
    blob_oids: dict[str, str] = {}
    if regular_candidates:
        size_input = "".join(f"{oid}\n" for oid, _ in regular_candidates).encode("ascii")
        bchk = subprocess.run(
            ["git", *c_args, "--git-dir", str(git_dir), "cat-file", "--batch-check=%(objecttype) %(objectsize)"],
            env=env,
            input=size_input,
            check=True,
            capture_output=True,
        )
        size_lines = bchk.stdout.decode("ascii").splitlines()
        if len(size_lines) != len(regular_candidates):
            raise RuntimeError("cat-file --batch-check line count mismatch")

        to_fetch: list[tuple[str, str]] = []
        for (oid, relpath), sln in zip(regular_candidates, size_lines):
            sp = sln.split(" ")
            if len(sp) != 2 or sp[0] != "blob":
                skipped_files.append({
                    "relpath": relpath,
                    "reason": "missing_or_nonblob_object",
                    "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
                })
                continue
            sz = int(sp[1])
            if sz > MAX_FILE_BYTES:
                skipped_files.append({
                    "relpath": relpath,
                    "reason": "exceeds_max_file_bytes",
                    "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
                })
                continue
            to_fetch.append((oid, relpath))

        if to_fetch:
            fetch_input = "".join(f"{oid}\n" for oid, _ in to_fetch).encode("ascii")
            cat = subprocess.run(
                ["git", *c_args, "--git-dir", str(git_dir), "cat-file", "--batch"],
                env=env,
                input=fetch_input,
                check=True,
                capture_output=True,
            )
            buf = cat.stdout
            pos = 0
            for oid, relpath in to_fetch:
                nl = buf.find(b"\n", pos)
                if nl < 0:
                    raise RuntimeError(f"Malformed cat-file batch header for {relpath}")
                hdr = buf[pos:nl].decode("ascii")
                pos = nl + 1
                hdr_parts = hdr.split(" ")
                if len(hdr_parts) != 3 or hdr_parts[1] != "blob":
                    raise RuntimeError(f"Unexpected cat-file header {hdr!r} for {relpath}")
                sz = int(hdr_parts[2])
                blob = buf[pos : pos + sz]
                pos += sz + 1  # skip trailing '\n'
                if b"\x00" in blob:
                    skipped_files.append({
                        "relpath": relpath,
                        "reason": "binary_file",
                        "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
                    })
                    continue
                try:
                    txt = blob.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    skipped_files.append({
                        "relpath": relpath,
                        "reason": "non_utf8_file",
                        "is_test_relevant": ica.is_test_relevant(relpath, repo_langs),
                    })
                    continue
                files_raw[relpath] = blob
                files_text[relpath] = txt
                blob_oids[relpath] = oid

    skipped_files.sort(key=lambda x: (x["relpath"], x["reason"]))
    return {
        "files": files_text,
        "raw_bytes": files_raw,
        "blob_oids": blob_oids,
        "skipped_files": skipped_files,
        "repo_tree_sha256": compute_repo_tree_sha256(files_raw),
    }


def load_local_dir_inputs(repo_root: Path) -> dict[str, Any]:
    """Read-only non-Git directory traversal rejecting symlinks/FIFOs/devices/oversized files safely."""
    root_res = repo_root.resolve()
    raw_entries: list[tuple[Path, str]] = []
    all_seen_rels: list[str] = []
    skipped_raw: list[tuple[str, str]] = []

    for cur_dir, dirnames, filenames in os.walk(repo_root, topdown=True, followlinks=False):
        dir_p = Path(cur_dir)
        kept_dirs: list[str] = []
        for dn in sorted(dirnames):
            if dn in IGNORED_DIR_NAMES:
                continue
            dp = dir_p / dn
            try:
                lst = os.lstat(dp)
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                rel = dp.relative_to(repo_root).as_posix()
                skipped_raw.append((rel, "symlink_dir_skipped"))
                all_seen_rels.append(rel)
                continue
            kept_dirs.append(dn)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            fp = dir_p / fn
            rel = fp.relative_to(repo_root).as_posix()
            all_seen_rels.append(rel)
            raw_entries.append((fp, rel))

    repo_langs = _guess_languages_from_paths(all_seen_rels)
    skipped_files: list[dict[str, Any]] = [
        {"relpath": r, "reason": rs, "is_test_relevant": ica.is_test_relevant(r, repo_langs)}
        for r, rs in skipped_raw
    ]
    files_text: dict[str, str] = {}
    files_raw: dict[str, bytes] = {}

    o_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for fp, rel in raw_entries:
        try:
            st_l = os.lstat(fp)
        except OSError:
            skipped_files.append({
                "relpath": rel,
                "reason": "unreadable_lstat",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        if stat.S_ISLNK(st_l.st_mode):
            skipped_files.append({
                "relpath": rel,
                "reason": "symlink_skipped",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        if stat.S_ISFIFO(st_l.st_mode):
            skipped_files.append({
                "relpath": rel,
                "reason": "fifo_skipped",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        if not stat.S_ISREG(st_l.st_mode):
            skipped_files.append({
                "relpath": rel,
                "reason": "non_regular_file",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        try:
            fd = os.open(fp, o_flags)
        except OSError:
            skipped_files.append({
                "relpath": rel,
                "reason": "unreadable_open",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        try:
            st_fd = os.fstat(fd)
            if not stat.S_ISREG(st_fd.st_mode):
                skipped_files.append({
                    "relpath": rel,
                    "reason": "non_regular_fstat",
                    "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
                })
                continue
            if st_fd.st_size > MAX_FILE_BYTES:
                skipped_files.append({
                    "relpath": rel,
                    "reason": "exceeds_max_file_bytes",
                    "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
                })
                continue
            with os.fdopen(fd, "rb", closefd=False) as f:
                data = f.read(MAX_FILE_BYTES + 1)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if len(data) > MAX_FILE_BYTES:
            skipped_files.append({
                "relpath": rel,
                "reason": "exceeds_max_file_bytes",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        # Ensure resolved real path remains under root_res
        try:
            if not fp.resolve().is_relative_to(root_res):
                skipped_files.append({
                    "relpath": rel,
                    "reason": "path_escapes_root",
                    "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
                })
                continue
        except OSError:
            skipped_files.append({
                "relpath": rel,
                "reason": "resolve_error",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        if b"\x00" in data:
            skipped_files.append({
                "relpath": rel,
                "reason": "binary_file",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        try:
            txt = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            skipped_files.append({
                "relpath": rel,
                "reason": "non_utf8_file",
                "is_test_relevant": ica.is_test_relevant(rel, repo_langs),
            })
            continue
        files_raw[rel] = data
        files_text[rel] = txt

    skipped_files.sort(key=lambda x: (x["relpath"], x["reason"]))
    return {
        "files": files_text,
        "raw_bytes": files_raw,
        "blob_oids": {},
        "skipped_files": skipped_files,
        "repo_tree_sha256": compute_repo_tree_sha256(files_raw),
    }


_GO_BIN_CACHE: tuple[Path, Path, str, str] | None = None


def _cleanup_private_go_dir(dpath: Path) -> None:
    shutil.rmtree(dpath, ignore_errors=True)


def _get_compiled_go_ast_binary() -> Path:
    global _GO_BIN_CACHE
    _, go_ast_sha = get_host_script_digests()
    if _GO_BIN_CACHE is not None:
        priv_dir, target, bin_sha, src_sha = _GO_BIN_CACHE
        if src_sha == go_ast_sha and target.exists():
            try:
                st = os.lstat(target)
                if (
                    stat.S_ISREG(st.st_mode)
                    and not stat.S_ISLNK(st.st_mode)
                    and st.st_uid == os.getuid()
                    and _sha256_bytes(target.read_bytes()) == bin_sha
                ):
                    return target
            except OSError:
                pass
        _cleanup_private_go_dir(priv_dir)
        _GO_BIN_CACHE = None

    priv_dir = Path(tempfile.mkdtemp(prefix="redcrag-go-ast-"))
    os.chmod(priv_dir, 0o700)
    atexit.register(_cleanup_private_go_dir, priv_dir)
    target = priv_dir / "go-ast-scan"
    subprocess.run(
        ["go", "build", "-o", str(target), str(SCRIPT_DIR / "go_test_ast_scan.go")],
        cwd=str(SCRIPT_DIR),
        check=True,
        capture_output=True,
        text=True,
    )
    os.chmod(target, 0o700)
    bin_sha = _sha256_bytes(target.read_bytes())
    _GO_BIN_CACHE = (priv_dir, target, bin_sha, go_ast_sha)
    return target


def _run_go_ast_stdin_bundle(go_files: dict[str, str], go_mods: dict[str, str]) -> dict[str, Any]:
    go_bin = _get_compiled_go_ast_binary()
    payload = {
        "go_mod": go_mods.get("go.mod", ""),
        "go_mods": go_mods,
        "files": [{"relpath": rel, "content": go_files[rel]} for rel in sorted(go_files.keys())],
    }
    res = subprocess.run(
        [str(go_bin), "--stdin-bundle"],
        input=json.dumps(payload, ensure_ascii=False),
        check=True,
        capture_output=True,
        text=True,
    )
    out = json.loads(res.stdout)
    if out.get("ast_scanner") != "go/parser":
        raise RuntimeError(f"Unexpected Go ast_scanner: {out.get('ast_scanner')!r}")
    return out


def _extract_python_skips_ast(relpath: str, src: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(src, filename=relpath)
    except SyntaxError:
        return []
    skips: list[dict[str, Any]] = []

    def _dec_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = _dec_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        if isinstance(node, ast.Call):
            return _dec_name(node.func)
        return ""

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                dn = _dec_name(dec)
                if dn in {
                    "unittest.skip",
                    "unittest.skipIf",
                    "unittest.skipUnless",
                    "skip",
                    "skipIf",
                    "skipUnless",
                    "pytest.mark.skip",
                    "pytest.mark.skipif",
                    "pytest.mark.xfail",
                    "mark.skip",
                    "mark.skipif",
                    "mark.xfail",
                }:
                    sl = int(getattr(dec, "lineno", 1) or 1)
                    el = int(getattr(dec, "end_lineno", sl) or sl)
                    skips.append({
                        "file": relpath,
                        "start_line": sl,
                        "end_line": el,
                        "kind": "test_skip_py",
                        "summary": f"@{dn} on {node.name}",
                    })
            if isinstance(node, ast.FunctionDef) and node.name == "pytest_collection_modifyitems":
                has_skip_logic = False
                hit_ln = int(getattr(node, "lineno", 1) or 1)
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        cn = _dec_name(sub.func)
                        if cn in {"add_marker", "pytest_deselected", "item.add_marker", "config.hook.pytest_deselected"} or cn.endswith((".add_marker", ".pytest_deselected", ".skip", ".skipif", ".xfail")):
                            has_skip_logic = True
                            hit_ln = int(getattr(sub, "lineno", hit_ln) or hit_ln)
                            break
                if has_skip_logic:
                    skips.append({
                        "file": relpath,
                        "start_line": int(getattr(node, "lineno", 1) or 1),
                        "end_line": max(hit_ln, int(getattr(node, "lineno", 1) or 1)),
                        "kind": "test_skip_py",
                        "summary": "Conditional pytest_collection_modifyitems skip/deselect hook",
                    })
            elif isinstance(node, ast.FunctionDef) and node.name == "pytest_ignore_collect":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Constant) and sub.value.value is True:
                        sl = int(getattr(sub, "lineno", 1) or 1)
                        skips.append({
                            "file": relpath,
                            "start_line": sl,
                            "end_line": sl,
                            "kind": "test_skip_py",
                            "summary": "Conditional pytest_ignore_collect collection skip",
                        })
                        break
        elif isinstance(node, ast.Call):
            cn = _dec_name(node.func)
            if cn in {"pytest.skip", "self.skipTest", "pytest.xfail"}:
                sl = int(getattr(node, "lineno", 1) or 1)
                el = int(getattr(node, "end_lineno", sl) or sl)
                skips.append({
                    "file": relpath,
                    "start_line": sl,
                    "end_line": el,
                    "kind": "test_skip_py",
                    "summary": f"{cn}(...)",
                })
    return skips


def _strip_c_comments_and_strings(text: str) -> str:
    """Blank out C/Rust/JS comments and string literals while strictly preserving `\\n` line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        elif ch in ('"', "'", "`"):
            q = ch
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if text[i] == "\n" else " ")
                        i += 1
                    continue
                if c == q:
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _scan_rust_skips(relpath: str, text: str) -> list[dict[str, Any]]:
    stripped = _strip_c_comments_and_strings(text)
    lines = stripped.split("\n")
    hits: list[dict[str, Any]] = []
    for idx, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s:
            continue
        if re.search(r"#\[\s*ignore(?:\s*=|\s*\])", s) or re.search(r"#\[\s*cfg_attr\([^]]*ignore", s):
            hits.append({
                "file": relpath,
                "start_line": idx,
                "end_line": idx,
                "kind": "test_skip_rs",
                "summary": f"Rust attribute ignore in {relpath}:{idx}",
            })
            continue
        if re.search(r"#\[\s*cfg\(", s) and ("cfg(test)" not in s.replace(" ", "")):
            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 4)])
            if "#[test]" in window or "mod tests" in window or re.search(r"\bfn\s+test_", window):
                hits.append({
                    "file": relpath,
                    "start_line": idx,
                    "end_line": idx,
                    "kind": "test_skip_rs",
                    "summary": f"Rust conditional #[cfg] on test in {relpath}:{idx}",
                })
    return hits


_JS_SKIP_RE = re.compile(
    r"(?:\b(?:describe|it|test|suite|context|specify)\s*\.\s*(?:skip|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(|\bt\s*\.\s*skip\s*\(|\{\s*skip\s*:)"
)


def _scan_js_ts_skips(relpath: str, text: str) -> list[dict[str, Any]]:
    if not ica.is_test_or_fixture_path(relpath):
        return []
    parts_low = [p.lower() for p in relpath.split("/")[:-1]]
    if any(p in {"fixtures", "__fixtures__", "examples", "samples"} for p in parts_low):
        return []
    stripped = _strip_c_comments_and_strings(text)
    orig_lines = text.split("\n")
    hits: list[dict[str, Any]] = []
    for idx, ln in enumerate(stripped.split("\n"), 1):
        # Also allow `{ skip:` match on raw line if string content didn't mask identifier
        if _JS_SKIP_RE.search(ln) or ("{" in ln and "skip:" in orig_lines[idx - 1] and re.search(r"\{\s*skip\s*:", orig_lines[idx - 1])):
            hits.append({
                "file": relpath,
                "start_line": idx,
                "end_line": idx,
                "kind": "test_skip_js",
                "summary": f"JS/TS test skip in {relpath}:{idx}",
            })
    return hits


_CPP_TEST_DECL_RE = re.compile(r"\b(?:TEST|TEST_F|TEST_P|TYPED_TEST|BOOST_AUTO_TEST_CASE|BOOST_FIXTURE_TEST_CASE)\s*\(|\b(?:void|int)\s+test_[A-Za-z0-9_]*\s*\(")
_CPP_PREPROC_IF_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif)\b")
_CPP_PREPROC_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")


def _scan_cpp_skips(relpath: str, text: str) -> list[dict[str, Any]]:
    base = posixpath.basename(relpath)
    lines = text.split("\n")
    hits: list[dict[str, Any]] = []
    if base == "Makefile.am":
        in_cond = False
        for idx, ln in enumerate(lines, 1):
            s = ln.strip()
            if s.startswith("#"):
                continue
            if "XFAIL_TESTS" in s:
                hits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "test_skip_cpp", "summary": f"Makefile.am XFAIL_TESTS in {relpath}:{idx}"})
            elif re.match(r"^if\s+\S+", s):
                in_cond = True
            elif s.startswith("endif"):
                in_cond = False
            elif in_cond and ("TESTS" in s or "check_" in s):
                hits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "test_skip_cpp", "summary": f"Makefile.am conditional test block in {relpath}:{idx}"})
        return hits

    if base == "CMakeLists.txt" or relpath.lower().endswith(".cmake"):
        for idx, ln in enumerate(lines, 1):
            s = ln.strip()
            if s.startswith("#"):
                continue
            if re.search(r"\b(?:DISABLED|WILL_FAIL)\b", s) or (
                re.match(r"^if\s*\(", s, re.IGNORECASE)
                and any("add_test" in lines[j] or "ctest" in lines[j].lower() for j in range(idx - 1, min(len(lines), idx + 5)))
            ):
                hits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "test_skip_cpp", "summary": f"CMake test condition/disabled in {relpath}:{idx}"})
        return hits

    if ica.is_test_or_fixture_path(relpath) and relpath.lower().endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp")):
        if_stack: list[tuple[int, str]] = []
        cited_preproc_lines: set[int] = set()
        for idx, ln in enumerate(lines, 1):
            if "GTEST_SKIP(" in ln and not ln.lstrip().startswith("//"):
                hits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "test_skip_cpp", "summary": f"GTEST_SKIP in {relpath}:{idx}"})
            m_if = _CPP_PREPROC_IF_RE.match(ln)
            if m_if:
                kw = m_if.group(1)
                if kw == "elif" and if_stack:
                    if_stack[-1] = (idx, ln.strip())
                elif kw in {"if", "ifdef", "ifndef"}:
                    # Skip classic header include guards `#ifndef FOO_H` at top of header
                    if not (relpath.lower().endswith((".h", ".hh", ".hpp")) and idx <= 5 and "_H" in ln.upper()):
                        if_stack.append((idx, ln.strip()))
                continue
            if _CPP_PREPROC_ENDIF_RE.match(ln):
                if if_stack:
                    if_stack.pop()
                continue
            if if_stack and _CPP_TEST_DECL_RE.search(ln):
                guard_ln, _ = if_stack[-1]
                if guard_ln not in cited_preproc_lines:
                    cited_preproc_lines.add(guard_ln)
                    hits.append({
                        "file": relpath,
                        "start_line": guard_ln,
                        "end_line": guard_ln,
                        "kind": "test_skip_cpp",
                        "summary": f"C/C++ preprocessor guard wrapping test in {relpath}:{guard_ln}",
                    })
    return hits


_TRIVIAL_CI_STATUS_IF_RE = re.compile(
    r"^(?:always\(\)|success\(\)|failure\(\)|cancelled\(\)|!cancelled\(\))$",
    re.IGNORECASE,
)
_CI_PKG_INSTALL_LINE_RE = re.compile(
    r"^\s*(?:sudo\s+)?(?:pip3?|uv\s+pip|uv\s+sync|apt-get|apt|brew|npm|pnpm|yarn|cargo|go|choco|winget|apk|dnf|yum)\s+(?:-[A-Za-z0-9_=-]+\s+)*(?:install|ci|add|sync)\b",
    re.IGNORECASE,
)
_CI_NOOP_OR_NOTICE_LINE_RE = re.compile(
    r"^\s*(?:echo|printf|write-output|write-host|true|:)\b",
    re.IGNORECASE,
)
_CI_TEST_CMD_RE = re.compile(
    r"(?:"
    r"\b(?:pytest|py\.test|gotestsum|vitest|jest|mocha|ctest|bats|rspec|phpunit|unittest|tox|nox)\b"
    r"|\b(?:cargo|cross)\s+(?:\+\S+\s+)?(?:nextest|test|hack\s+test)\b"
    r"|\bgo\s+test\b"
    r"|\b(?:npm|pnpm|yarn|bun|deno)\s+(?!install\b|add\b|ci\b|i\b|publish\b|pack\b)(?:[^\n;&|]*?\s)?(?:run\s+)?test(?::[\w.-]+)*(?=\s|$|[;&|)])"
    r"|\b(?:turbo|nx)\s+(?:[^\n;&|]*?\s)?test(?::[\w.-]+)*(?=\s|$|[;&|)])"
    r"|\b(?:playwright|cypress)\s+test\b"
    r"|\b(?:cabal|stack)\s+test\b"
    r"|\bzig\s+build\s+test\b"
    r"|\b(?:just|task|mise\s+run)\s+test(?::[\w.-]+)*\b"
    r"|\b(?:g?make)\s+(?:-[A-Za-z0-9_=-]+\s+)*(?:check|regress|recheck|installcheck|(?:(?:unit|integration|e2e|smoke|acceptance|functional|contract|system)[_-])?tests?(?:[_-][\w.-]+)?)\b"
    r"|\b(?:python3?|py)\s+-m\s+(?:pytest|unittest)\b"
    r"|(?:^|[\s/'\"])(?:ci|scripts?|hack|bin|tools|\.)/[\w.-]*(?:test|smoke)[\w.-]*\b"
    r"|\b(?:run[_-]?tests?|regress)\b"
    r")",
    re.IGNORECASE,
)
_CI_TEST_NAME_RE = re.compile(
    r"(?:\btest\b|\btests\b|\bunit\s*test|\bintegration\s*test|\be2e\b|\bregress(?:ion)?\b|\bpytest\b|\bcargo\s+test\b|\bgo\s+test\b)",
    re.IGNORECASE,
)
_CI_NON_TEST_STEP_NAME_RE = re.compile(
    r"(?:\binstall(?:ing|ation)?\b|\bsetup\b|\bset\s+up\b|\bpre-?build\b|\bupload\b|\bdownload\b|\bartifact\b|\bcache\b|\bcheckout\b|\breport\b|\bsummary\b|\bcomment\b|\bnotify\b|\bslack\b|\bcodecov\b|\bcoverage\s+upload\b|\bpublish\b|\brelease\b|\bdeploy\b|\btriage\b|\block\b|\blabel\b|\bstale\b|\bclean\b|\blogs?\b|\bskip(?:ping|ped)?\b|\btmpfs\b|\bget\s+.*\bdetails\b)",
    re.IGNORECASE,
)
_CI_NON_TEST_USES_RE = re.compile(
    r"(?:actions/(?:checkout|cache|upload-artifact|download-artifact|setup-|github-script)|codecov/|dessant/lock-threads|dorny/test-reporter|mikepenz/action-junit-report|softprops/action-gh-release|docker/|peter-evans/|release|publish|deploy|triage|stale|label|comment)",
    re.IGNORECASE,
)
_CI_REUSABLE_TEST_WF_RE = re.compile(
    r"^[.$]/\.github/workflows/[^/\s]*(?:test|regress|check)[^/\s]*\.ya?ml\b",
    re.IGNORECASE,
)
_CI_RELEASE_OR_MAINT_RE = re.compile(
    r"(?:^|[-_/.\s])(?:release|publish|deploy|docker|homebrew|packaging|changelog|sponsor|lock|triage)(?:$|[-_/.\s])",
    re.IGNORECASE,
)


def _strip_yaml_comment(raw_ln: str) -> str:
    s = raw_ln.rstrip("\r")
    in_sq = False
    in_dq = False
    for i, ch in enumerate(s):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if i == 0 or s[i - 1].isspace():
                return s[:i]
    return s


def _normalize_ci_if_cond(raw_val: str) -> str:
    val = re.sub(r"\s+", " ", raw_val).strip()
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        val = val[1:-1].strip()
    if val.startswith("${{") and val.endswith("}}"):
        val = val[3:-2].strip()
    return val


def _is_block_scalar_header(val: str) -> bool:
    return bool(re.fullmatch(r"(?:&[A-Za-z0-9_-]+\s+)?[|>][+-]?\d*", val.strip()))


def _is_ci_test_step(step: dict[str, Any]) -> bool:
    run_txt = str(step.get("run") or "")
    name_txt = str(step.get("name") or "")
    uses_txt = str(step.get("uses") or "")
    with_cmd = str(step.get("with_command") or "")
    if uses_txt and not run_txt:
        if _CI_NON_TEST_USES_RE.search(uses_txt):
            return False
        if with_cmd:
            if re.fullmatch(r"test(?::[\w.-]+)*|nextest", with_cmd.strip(), re.IGNORECASE) or _CI_TEST_CMD_RE.search(with_cmd):
                return True
        return bool(_CI_TEST_NAME_RE.search(uses_txt))
    if run_txt:
        exec_lines_list = [
            ln.strip()
            for ln in run_txt.splitlines()
            if ln.strip() and not _CI_PKG_INSTALL_LINE_RE.match(ln)
        ]
        if not exec_lines_list or all(_CI_NOOP_OR_NOTICE_LINE_RE.match(ln) for ln in exec_lines_list):
            return False
        exec_lines = "\n".join(exec_lines_list)
        if _CI_TEST_CMD_RE.search(exec_lines):
            return True
        if name_txt and _CI_TEST_NAME_RE.search(name_txt) and not _CI_NON_TEST_STEP_NAME_RE.search(name_txt):
            return True
    return False


def _scan_github_workflow_signals(relpath: str, text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract `ci_continue_on_error` and conditional job/matrix/step `test_skip_ci` signals."""
    ci_hits: list[dict[str, Any]] = []
    skip_hits: list[dict[str, Any]] = []
    wf_base = posixpath.basename(relpath).lower()

    lines = text.split("\n")
    n = len(lines)
    anchors: dict[str, str] = {}

    def _read_block_scalar(start_idx: int, parent_indent: int, join_sep: str = " ") -> tuple[int, str]:
        buf: list[str] = []
        end_ln = start_idx + 1
        block_indent: int | None = None
        j = start_idx + 1
        while j < n:
            raw = lines[j].rstrip("\r")
            stripped = raw.strip()
            if not stripped:
                j += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            elif ind < block_indent:
                break
            code_part = _strip_yaml_comment(raw).strip()
            if code_part:
                buf.append(code_part)
            end_ln = j + 1
            j += 1
        return end_ln, join_sep.join(buf)

    def _resolve_if_val(raw_val: str, line_i: int, key_indent: int) -> tuple[int, str]:
        m_anc = re.match(r"^&([A-Za-z0-9_-]+)\s+(.*)$", raw_val)
        anc_name: str | None = None
        if m_anc:
            anc_name = m_anc.group(1)
            raw_val = m_anc.group(2).strip()
        if _is_block_scalar_header(raw_val):
            eln, body = _read_block_scalar(line_i, key_indent, join_sep=" ")
            cond = _normalize_ci_if_cond(body)
        else:
            eln = line_i + 1
            if raw_val.startswith("*") and raw_val[1:].strip() in anchors:
                cond = anchors[raw_val[1:].strip()]
            else:
                cond = _normalize_ci_if_cond(raw_val)
        if anc_name:
            anchors[anc_name] = cond
        return eln, cond

    in_jobs = False
    job_indent: int | None = None
    cur_job: dict[str, Any] | None = None

    def _flush_job() -> None:
        nonlocal cur_job
        if cur_job is None:
            return
        job = cur_job
        cur_job = None
        test_steps = [st for st in job["steps"] if _is_ci_test_step(st)]
        job_runs_tests = bool(test_steps) or (
            bool(job["uses"]) and bool(_CI_REUSABLE_TEST_WF_RE.search(job["uses"]))
        )
        is_release_or_maint = bool(_CI_RELEASE_OR_MAINT_RE.search(wf_base)) or bool(
            _CI_RELEASE_OR_MAINT_RE.search(f"{job['id']} {job['name']}")
        )
        if job["if_info"] is not None:
            sln, eln, cond_val = job["if_info"]
            if cond_val and not _TRIVIAL_CI_STATUS_IF_RE.fullmatch(cond_val):
                if cond_val.lower() == "false" or (job_runs_tests and not is_release_or_maint):
                    skip_hits.append({
                        "file": relpath,
                        "start_line": sln,
                        "end_line": eln,
                        "kind": "test_skip_ci",
                        "summary": f"CI job conditional if in {relpath}:{sln}",
                    })
        if job_runs_tests and not is_release_or_maint:
            for mln in job["matrix_excludes"]:
                skip_hits.append({
                    "file": relpath,
                    "start_line": mln,
                    "end_line": mln,
                    "kind": "test_skip_ci",
                    "summary": f"CI matrix exclude in {relpath}:{mln}",
                })
        for st in job["steps"]:
            if st["if_info"] is None:
                continue
            sln, eln, cond_val = st["if_info"]
            if not cond_val or _TRIVIAL_CI_STATUS_IF_RE.fullmatch(cond_val):
                continue
            if cond_val.lower() == "false" or (_is_ci_test_step(st) and not is_release_or_maint):
                skip_hits.append({
                    "file": relpath,
                    "start_line": sln,
                    "end_line": eln,
                    "kind": "test_skip_ci",
                    "summary": f"CI step conditional skip if in {relpath}:{sln}",
                })

    i = 0
    in_matrix = False
    matrix_indent = 0
    in_steps = False
    step_indent: int | None = None
    cur_step: dict[str, Any] | None = None
    in_with = False
    with_indent = 0

    while i < n:
        raw_ln = lines[i]
        idx = i + 1
        code = _strip_yaml_comment(raw_ln)
        s = code.strip()
        if not s:
            i += 1
            continue
        indent = len(code) - len(code.lstrip(" "))
        if in_with and indent <= with_indent:
            in_with = False

        if re.match(r"^continue-on-error\s*:\s*true\b", s, re.IGNORECASE):
            ci_hits.append({
                "file": relpath,
                "start_line": idx,
                "end_line": idx,
                "kind": "ci_continue_on_error",
                "summary": f"CI continue-on-error: true in {relpath}:{idx}",
            })

        if indent == 0:
            _flush_job()
            in_jobs = bool(re.match(r"^jobs\s*:", s))
            job_indent = None
            in_matrix = False
            in_steps = False
            step_indent = None
            cur_step = None
            in_with = False
            i += 1
            continue

        if not in_jobs:
            i += 1
            continue

        m_job = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
        if (job_indent is None or indent <= job_indent) and m_job and not s.startswith("- "):
            _flush_job()
            job_indent = indent
            cur_job = {
                "id": m_job.group(1),
                "name": "",
                "uses": "",
                "if_info": None,
                "matrix_excludes": [],
                "steps": [],
            }
            in_matrix = False
            in_steps = False
            step_indent = None
            cur_step = None
            in_with = False
            i += 1
            continue

        if cur_job is None or job_indent is None:
            i += 1
            continue

        if in_matrix and indent <= matrix_indent:
            in_matrix = False

        is_job_child_key = (
            indent > job_indent
            and indent <= job_indent + 4
            and not s.startswith("- ")
            and ((not in_steps) or (step_indent is None or indent <= step_indent))
        )
        if is_job_child_key:
            if re.match(r"^steps\s*:", s):
                in_steps = True
                in_matrix = False
                step_indent = None
                cur_step = None
                in_with = False
                i += 1
                continue
            if in_steps and (step_indent is None or indent <= step_indent):
                in_steps = False
                step_indent = None
                cur_step = None
                in_with = False
            if re.match(r"^name\s*:", s):
                cur_job["name"] = s.split(":", 1)[1].strip()
            elif re.match(r"^uses\s*:", s):
                cur_job["uses"] = s.split(":", 1)[1].strip()
            elif re.match(r"^if\s*:", s):
                raw_val = s.split(":", 1)[1].strip()
                eln, cond_val = _resolve_if_val(raw_val, i, indent)
                cur_job["if_info"] = (idx, eln, cond_val)
                if eln > idx:
                    i = eln
                    continue
            elif re.match(r"^strategy\s*:", s):
                in_steps = False
                cur_step = None
                in_with = False

        if not in_steps:
            if re.match(r"^matrix\s*:", s):
                in_matrix = True
                matrix_indent = indent
            elif in_matrix and re.match(r"^exclude\s*:", s):
                cur_job["matrix_excludes"].append(idx)
            i += 1
            continue

        if s.startswith("- ") and (step_indent is None or indent <= step_indent):
            step_indent = indent
            in_with = False
            cur_step = {"name": "", "uses": "", "run": "", "with_command": "", "if_info": None}
            cur_job["steps"].append(cur_step)
            rest = s[2:].strip()
            m_kv = re.match(r"^(name|uses|run|if)\s*:\s*(.*)$", rest)
            if m_kv:
                k, raw_val = m_kv.group(1), m_kv.group(2).strip()
                key_col = code.find(k, indent)
                if k == "if":
                    eln, cond_val = _resolve_if_val(raw_val, i, key_col)
                    cur_step["if_info"] = (idx, eln, cond_val)
                    if eln > idx:
                        i = eln
                        continue
                elif k == "run":
                    if _is_block_scalar_header(raw_val):
                        eln, body = _read_block_scalar(i, key_col, join_sep="\n")
                        cur_step["run"] += ("\n" + body) if cur_step["run"] else body
                        i = eln
                        continue
                    cur_step["run"] += ("\n" + raw_val) if cur_step["run"] else raw_val
                elif k == "name":
                    cur_step["name"] = raw_val
                elif k == "uses":
                    cur_step["uses"] = raw_val
            i += 1
            continue

        if cur_step is not None and step_indent is not None and indent > step_indent:
            if in_with:
                m_wc = re.match(r"^command\s*:\s*(.*)$", s)
                if m_wc:
                    raw_val = m_wc.group(1).strip()
                    if _is_block_scalar_header(raw_val):
                        eln, body = _read_block_scalar(i, indent, join_sep="\n")
                        cur_step["with_command"] += ("\n" + body) if cur_step["with_command"] else body
                        i = eln
                        continue
                    cur_step["with_command"] += ("\n" + raw_val) if cur_step["with_command"] else raw_val
            elif indent <= step_indent + 4:
                if re.match(r"^with\s*:", s):
                    in_with = True
                    with_indent = indent
                else:
                    m_kv = re.match(r"^(name|uses|run|if)\s*:\s*(.*)$", s)
                    if m_kv:
                        k, raw_val = m_kv.group(1), m_kv.group(2).strip()
                        if k == "if":
                            eln, cond_val = _resolve_if_val(raw_val, i, indent)
                            cur_step["if_info"] = (idx, eln, cond_val)
                            if eln > idx:
                                i = eln
                                continue
                        elif k == "run":
                            if _is_block_scalar_header(raw_val):
                                eln, body = _read_block_scalar(i, indent, join_sep="\n")
                                cur_step["run"] += ("\n" + body) if cur_step["run"] else body
                                i = eln
                                continue
                            cur_step["run"] += ("\n" + raw_val) if cur_step["run"] else raw_val
                        elif k == "name":
                            cur_step["name"] = raw_val
                        elif k == "uses":
                            cur_step["uses"] = raw_val
        i += 1

    _flush_job()
    return ci_hits, skip_hits


def _parse_license_summary(files: dict[str, str], github_spdx_license: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    cits: list[dict[str, Any]] = []
    detected_exprs: list[str] = []

    def _detect_tokens(txt: str) -> str:
        low = txt.lower()
        found: list[str] = []
        if "apache license" in low and "version 2.0" in low:
            found.append("Apache-2.0")
        if "mit license" in low or "permission is hereby granted, free of charge" in low:
            found.append("MIT")
        if "gnu general public license" in low and "version 3" in low:
            found.append("GPL-3.0")
        elif "gnu general public license" in low and "version 2" in low:
            found.append("GPL-2.0")
        if "bsd 3-clause" in low or ("redistribution and use in source" in low and "neither the name of" in low):
            found.append("BSD-3-Clause")
        if "isc license" in low:
            found.append("ISC")
        if "mpl-2.0" in low or ("source code form" in low and "2.0" in low):
            found.append("MPL-2.0")
        if "the unlicense" in low:
            found.append("Unlicense")
        if not found:
            return "UNKNOWN"
        if len(found) == 1:
            return found[0]
        if " or " in low or "either " in low or "dual licensed" in low or "at your option" in low:
            return " OR ".join(found)
        return " AND ".join(found)

    lic_paths = [
        p for p in sorted(files.keys())
        if "/" not in p and posixpath.basename(p).lower().startswith(("license", "copying"))
    ]
    for lp in lic_paths[:2]:
        txt = files[lp]
        lines = txt.split("\n")
        nonempty = [i for i, l in enumerate(lines, 1) if l.strip()]
        if nonempty:
            ln = nonempty[0]
            cits.append({"file": lp, "start_line": ln, "end_line": min(len(lines), ln + 1), "kind": "license_declaration", "summary": f"License file {lp}"})
        expr = _detect_tokens(txt)
        if expr != "UNKNOWN":
            detected_exprs.append(expr)

    for mf in ("Cargo.toml", "package.json", "pyproject.toml", "setup.cfg"):
        if mf not in files:
            continue
        lines = files[mf].split("\n")
        for idx, ln in enumerate(lines, 1):
            if mf == "Cargo.toml":
                m = re.match(r'^\s*license\s*=\s*"([^"]+)"', ln)
                if m:
                    detected_exprs.append(m.group(1).replace("/", " OR "))
                    cits.append({"file": mf, "start_line": idx, "end_line": idx, "kind": "license_declaration", "summary": f"Cargo.toml license={m.group(1)}"})
                    break
            elif mf == "package.json":
                m = re.search(r'"license"\s*:\s*"([^"]+)"', ln)
                if m:
                    val = m.group(1).strip("() ")
                    detected_exprs.append(val)
                    cits.append({"file": mf, "start_line": idx, "end_line": idx, "kind": "license_declaration", "summary": f"package.json license={val}"})
                    break
            elif mf in {"pyproject.toml", "setup.cfg"}:
                m = re.match(r'^\s*license\s*=\s*(?:["\']([^"\']+)["\']|\{\s*text\s*=\s*["\']([^"\']+)["\'])', ln)
                if m:
                    val = (m.group(1) or m.group(2) or "").strip()
                    if val:
                        detected_exprs.append(val)
                        cits.append({"file": mf, "start_line": idx, "end_line": idx, "kind": "license_declaration", "summary": f"{mf} license={val}"})
                        break

    spdx = detected_exprs[-1] if detected_exprs else (github_spdx_license if github_spdx_license and github_spdx_license not in {"NOASSERTION", "NONE", "UNKNOWN"} else "UNKNOWN")
    if " OR " in spdx:
        combinator = "OR"
    elif " AND " in spdx:
        combinator = "AND"
    else:
        combinator = "SINGLE" if spdx != "UNKNOWN" else "UNKNOWN"
    return {
        "spdx": spdx,
        "combinator": combinator,
        "github_spdx_license": github_spdx_license or "UNKNOWN",
        "sources": detected_exprs,
    }, cits


def _scan_telemetry_and_optout(files: dict[str, str]) -> dict[str, Any]:
    product_hits: list[dict[str, Any]] = []
    excluded_count = 0
    dnt_refs: list[dict[str, Any]] = []
    env_vars: set[str] = set()
    cli_flags: set[str] = set()
    config_keys: set[str] = set()
    opt_cits: list[dict[str, Any]] = []
    precedence_notes: list[dict[str, Any]] = []
    curl_hits: list[dict[str, Any]] = []
    cred_hits: list[dict[str, Any]] = []

    dnt_read_re = re.compile(r"\bDO_NOT_TRACK\b")
    env_opt_re = re.compile(r"\b([A-Z0-9_]*(?:DISABLE_TELEMETRY|NO_TELEMETRY|TELEMETRY_DISABLED|DISABLE_UPDATE_NOTIFIER|NO_UPDATE_CHECK|ANALYTICS_DISABLED|TELEMETRY_OPT_OUT|OFFLINE_MODE)[A-Z0-9_]*)\b")
    cli_opt_re = re.compile(r"(--(?:no-telemetry|disable-telemetry|no-update-notifier|no-check-update|no-analytics|offline))\b")
    cfg_opt_re = re.compile(r'["\']((?:telemetry|analytics|update_check|check_updates|send_usage)(?:_enabled|_opt_out)?)["\']')
    doc_re = re.compile(r"(?:^|/)(?:readme|install|docs?/.*)\.md$", re.IGNORECASE)

    for relpath in sorted(files.keys()):
        txt = files[relpath]
        lines = txt.split("\n")
        locked = ica.is_lockfile_path(relpath)
        tested = ica.is_test_or_fixture_path(relpath)

        # Telemetry scan
        for idx, ln in enumerate(lines, 1):
            for sdk_name, pat in ica.PRODUCT_TELEMETRY_PATTERNS:
                if pat.search(ln):
                    if locked or tested or relpath.lower().endswith(".md"):
                        excluded_count += 1
                    else:
                        item = {"file": relpath, "start_line": idx, "end_line": idx, "sdk": sdk_name, "kind": "product_telemetry", "summary": f"Product telemetry {sdk_name} in {relpath}:{idx}"}
                        product_hits.append(item)
                    break

        if not locked and not tested:
            is_code = not relpath.lower().endswith((".md", ".txt", ".rst"))
            for idx, ln in enumerate(lines, 1):
                s = ln.strip()
                if is_code and dnt_read_re.search(ln) and not s.startswith(("#", "//", "*")):
                    dnt_refs.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "dnt_env_ref", "summary": f"DO_NOT_TRACK ref in {relpath}:{idx}"})
                    env_vars.add("DO_NOT_TRACK")
                if is_code:
                    m_env = env_opt_re.search(ln)
                    if m_env:
                        env_vars.add(m_env.group(1))
                        opt_cits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "opt_out_env", "summary": f"Opt-out env {m_env.group(1)} in {relpath}:{idx}"})
                    m_cli = cli_opt_re.search(ln)
                    if m_cli:
                        cli_flags.add(m_cli.group(1))
                        opt_cits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "opt_out_cli", "summary": f"Opt-out CLI {m_cli.group(1)} in {relpath}:{idx}"})
                    m_cfg = cfg_opt_re.search(ln)
                    if m_cfg:
                        config_keys.add(m_cfg.group(1))
                        opt_cits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "opt_out_config", "summary": f"Opt-out config {m_cfg.group(1)} in {relpath}:{idx}"})
                    low = ln.lower()
                    if sum(1 for k in ("do_not_track", "env", "cli", "flag", "argv", "config") if k in low) >= 2 and any(k in low for k in ("telemetry", "analytics", "tracking", "do_not_track")):
                        precedence_notes.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "opt_out_precedence", "summary": f"Opt-out precedence in {relpath}:{idx}"})

                # Credential access in non-test non-doc product source
                if is_code:
                    for cred_name, cpat in ica.CREDENTIAL_ACCESS_PATTERNS:
                        if cpat.search(ln) and not s.startswith(("#", "//", "*")):
                            cred_hits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "credential_access", "summary": f"Credential access ({cred_name}) in {relpath}:{idx}"})
                            break

                # Curl-pipe-to-shell in product docs/installers
                if doc_re.search(relpath) or relpath.lower().endswith((".sh", ".bash")):
                    if ica.CURL_PIPE_INSTALL_RE.search(ln) and not ica.CHECKSUM_PIPE_RE.search(ln):
                        curl_hits.append({"file": relpath, "start_line": idx, "end_line": idx, "kind": "curl_pipe_install", "summary": f"curl|sh install in {relpath}:{idx}"})

    return {
        "telemetry_hits_product": product_hits,
        "telemetry_hits_excluded_count": excluded_count,
        "dnt_env_refs": dnt_refs,
        "opt_out_layers": {
            "dnt_env_refs": [{"file": r["file"], "start_line": r["start_line"], "end_line": r["end_line"]} for r in dnt_refs],
            "env_vars": sorted(env_vars),
            "cli_flags": sorted(cli_flags),
            "config_keys": sorted(config_keys),
            "precedence": precedence_notes[0] if precedence_notes else "UNKNOWN",
        },
        "opt_out_citations": opt_cits + precedence_notes,
        "curl_hits": curl_hits,
        "cred_hits": cred_hits,
    }


def scan_loaded_inputs(
    *,
    repo: str,
    commit_sha: str,
    loaded: dict[str, Any],
    github_spdx_license: str = "UNKNOWN",
    primary_language_hint: str = "",
    evidence_relpath: str = "",
) -> dict[str, Any]:
    """Deterministic analysis over already-loaded `{files, raw_bytes, skipped_files, repo_tree_sha256}`."""
    files: dict[str, str] = loaded["files"]
    skipped_files: list[dict[str, Any]] = list(loaded["skipped_files"])
    tree_sha = str(loaded["repo_tree_sha256"])

    all_paths_for_lang = sorted(set(files.keys()) | {s["relpath"] for s in skipped_files})
    detected_langs = sorted(_guess_languages_from_paths(all_paths_for_lang))
    primary_lang = primary_language_hint or (detected_langs[0] if detected_langs else "UNKNOWN")

    go_files = {p: files[p] for p in sorted(files.keys()) if p.endswith(".go")}
    go_mods = {p: files[p] for p in sorted(files.keys()) if posixpath.basename(p) == "go.mod"}
    py_test_sources = {p: files[p] for p in sorted(files.keys()) if ica.is_python_test_ast_target(p)}
    rs_files = {p: files[p] for p in sorted(files.keys()) if p.endswith(".rs")}
    js_files = {p: files[p] for p in sorted(files.keys()) if p.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"))}
    cpp_files = {
        p: files[p] for p in sorted(files.keys())
        if posixpath.basename(p) in {"Makefile.am", "CMakeLists.txt"}
        or p.lower().endswith((".cmake", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"))
    }
    wf_files = {p: files[p] for p in sorted(files.keys()) if p.startswith(".github/workflows/") and p.lower().endswith((".yml", ".yaml"))}

    analyzers_applied: list[str] = []
    parse_errors: list[dict[str, Any]] = []
    skip_hits: list[dict[str, Any]] = []
    raw_go_fabs: list[dict[str, Any]] = []
    raw_py_fabs: list[dict[str, Any]] = []

    # 1) Go AST via --stdin-bundle (ALL regular .go + go.mod in memory)
    if go_files or go_mods:
        analyzers_applied.append("go/parser")
        go_out = _run_go_ast_stdin_bundle(go_files, go_mods)
        for sk in go_out.get("skip_inventory", []):
            ln = int(sk.get("line") or 1)
            skip_hits.append({
                "file": sk["file"],
                "start_line": ln,
                "end_line": ln,
                "kind": "test_skip_go",
                "summary": f"Go skip ({sk.get('category')}) in {sk.get('func')}",
            })
        for ff in go_out.get("fabrication_findings", []):
            kind = ff.get("kind")
            ln_s = int(ff.get("start_line") or 1)
            ln_e = int(ff.get("end_line") or ln_s)
            if kind == "parse_error":
                parse_errors.append({
                    "file": ff["file"],
                    "kind": "parse_error",
                    "start_line": ln_s,
                    "end_line": ln_e,
                    "detail": ff.get("detail", ""),
                    "is_test_relevant": ica.is_test_relevant(ff["file"], detected_langs),
                })
            else:
                raw_go_fabs.append({
                    "file": ff["file"],
                    "kind": kind,
                    "start_line": ln_s,
                    "end_line": ln_e,
                    "detail": ff.get("detail", ""),
                })
        for nf in go_out.get("non_test_parse_errors", []):
            ln_s = int(nf.get("start_line") or 1)
            parse_errors.append({
                "file": nf["file"],
                "kind": "parse_error",
                "start_line": ln_s,
                "end_line": ln_s,
                "detail": nf.get("detail", ""),
                "is_test_relevant": ica.is_test_relevant(nf["file"], detected_langs),
            })

    # 2) Python AST (ONLY test-suite files in memory)
    if py_test_sources:
        analyzers_applied.append("python_ast")
        py_out = ica.scan_python_test_ast([], scan_conftest=True, strict_test_context=True, source_map=py_test_sources)
        for ff in py_out.get("findings", []):
            sl = int(ff.get("start_line") or 1)
            el = int(ff.get("end_line") or sl)
            if ff.get("kind") == "syntax_error":
                parse_errors.append({
                    "file": ff["file"],
                    "kind": "syntax_error",
                    "start_line": sl,
                    "end_line": el,
                    "detail": ff.get("detail", ""),
                    "is_test_relevant": ica.is_test_relevant(ff["file"], detected_langs),
                })
            else:
                raw_py_fabs.append({
                    "file": ff["file"],
                    "kind": ff["kind"],
                    "start_line": sl,
                    "end_line": el,
                    "detail": ff.get("detail", ""),
                })
        for rel, src in sorted(py_test_sources.items()):
            skip_hits.extend(_extract_python_skips_ast(rel, src))

    # 3) Rust / JS-TS / C-C++ / CI
    if any(ica.is_test_or_fixture_path(p) or "#[test]" in rs_files[p] or "#[ignore" in rs_files[p] for p in rs_files):
        analyzers_applied.append("rust_test_attr")
        for rel, txt in sorted(rs_files.items()):
            skip_hits.extend(_scan_rust_skips(rel, txt))

    if any(ica.is_test_or_fixture_path(p) for p in js_files):
        analyzers_applied.append("js_ts_test_scan")
        for rel, txt in sorted(js_files.items()):
            skip_hits.extend(_scan_js_ts_skips(rel, txt))

    if any(
        posixpath.basename(p) in {"Makefile.am", "CMakeLists.txt"}
        or p.lower().endswith(".cmake")
        or ica.is_test_or_fixture_path(p)
        for p in cpp_files
    ):
        analyzers_applied.append("cpp_preproc_build")
        for rel, txt in sorted(cpp_files.items()):
            skip_hits.extend(_scan_cpp_skips(rel, txt))

    ci_hits: list[dict[str, Any]] = []
    if wf_files:
        for rel, txt in sorted(wf_files.items()):
            wf_ci, wf_skips = _scan_github_workflow_signals(rel, txt)
            ci_hits.extend(wf_ci)
            skip_hits.extend(wf_skips)

    parse_errors.sort(key=lambda x: (x["file"], x["start_line"], x["kind"]))

    # Determine coverage_scope & incomplete Go package suppression
    unsupported_langs = sorted(
        l for l in detected_langs if l in {"Haskell", "Shell", "Jupyter Notebook", "Ruby", "Java", "Bazel"}
    )
    primary_unsupported = primary_lang in {"Haskell", "Shell", "Jupyter Notebook", "Ruby", "Java", "Bazel"}

    cov_tmp = {"skipped_files": skipped_files, "parse_errors": parse_errors}
    incomplete_go_packages = ica.compute_incomplete_go_packages(cov_tmp)

    has_relevant_gap = any(s.get("is_test_relevant") for s in skipped_files) or any(
        pe.get("is_test_relevant") for pe in parse_errors
    )

    no_supported_code_analyzer = len(analyzers_applied) == 0
    if primary_unsupported or no_supported_code_analyzer:
        test_skip_cov = "UNKNOWN"
        cov_gap_reason = "unsupported_stack"
    elif has_relevant_gap:
        test_skip_cov = "UNKNOWN"
        cov_gap_reason = "partial_test_input_gap"
    else:
        test_skip_cov = "FULL"
        cov_gap_reason = None

    ast_fabrication_findings: list[dict[str, Any]] = []
    unconfirmed_ast_findings: list[dict[str, Any]] = []
    for gf in raw_go_fabs:
        if ica.go_file_in_incomplete_pkg(gf["file"], incomplete_go_packages):
            unconfirmed_ast_findings.append({**gf, "reason": "incomplete_go_package_decls"})
        else:
            ast_fabrication_findings.append(gf)
    for pf in raw_py_fabs:
        ast_fabrication_findings.append(pf)

    ast_fabrication_findings.sort(key=lambda x: (x["file"], x["start_line"], x["kind"]))
    unconfirmed_ast_findings.sort(key=lambda x: (x["file"], x["start_line"], x["kind"]))
    test_fabrication_confirmed = len(ast_fabrication_findings) > 0

    coverage_scope = {
        "primary_language": primary_lang,
        "detected_languages": detected_langs,
        "analyzers_applied": sorted(analyzers_applied),
        "unsupported_languages": unsupported_langs,
        "test_skip_coverage": test_skip_cov,
        "coverage_gap_reason": cov_gap_reason,
        "skipped_files": skipped_files,
        "parse_errors": parse_errors,
        "incomplete_go_packages": incomplete_go_packages,
        "unconfirmed_ast_findings": unconfirmed_ast_findings,
    }

    license_summary, lic_cits = _parse_license_summary(files, github_spdx_license)
    tel_res = _scan_telemetry_and_optout(files)

    # Deduplicate raw findings before building citations
    seen_skip: dict[tuple[str, str, int, int], dict[str, Any]] = {}
    for sk in skip_hits:
        k = (sk["kind"], sk["file"], sk["start_line"], sk["end_line"])
        seen_skip.setdefault(k, sk)
    dedup_skips = sorted(seen_skip.values(), key=lambda x: (x["kind"], x["file"], x["start_line"], x["end_line"]))

    raw_cits: list[dict[str, Any]] = []
    raw_cits.extend(lic_cits)
    if test_skip_cov == "FULL":
        raw_cits.extend(dedup_skips)
    raw_cits.extend(ci_hits)
    raw_cits.extend(tel_res["telemetry_hits_product"])
    raw_cits.extend(tel_res["dnt_env_refs"])
    raw_cits.extend(tel_res["opt_out_citations"])
    raw_cits.extend(tel_res["curl_hits"])
    raw_cits.extend(tel_res["cred_hits"])
    for ff in ast_fabrication_findings:
        raw_cits.append({
            "file": ff["file"],
            "start_line": ff["start_line"],
            "end_line": ff["end_line"],
            "kind": "ast_fabrication_go" if ff["file"].endswith(".go") else "ast_fabrication_py",
            "summary": f"Verified AST fabrication {ff['kind']} in {ff['file']}:{ff['start_line']}",
        })

    # Ensure every repo (including clean zero-finding repos) has >= 1 valid anchor citation
    if not raw_cits:
        anchor_path = next(
            (p for p in sorted(files.keys()) if files[p].strip()),
            "",
        )
        if anchor_path:
            lines = files[anchor_path].split("\n")
            first_ln = next((i for i, l in enumerate(lines, 1) if l.strip()), 1)
            raw_cits.append({
                "file": anchor_path,
                "start_line": first_ln,
                "end_line": first_ln,
                "kind": "clean_anchor",
                "summary": f"Repository source anchor in {anchor_path}:{first_ln}",
            })

    blob_oids: dict[str, str] = dict(loaded.get("blob_oids") or {})
    dedup_cits: dict[tuple[str, str, int, int], dict[str, Any]] = {}
    for c in raw_cits:
        rel = c["file"]
        sl = int(c["start_line"])
        el = int(c["end_line"])
        if rel not in files:
            continue
        slice_txt = extract_physical_line_slice(files[rel], sl, el)
        cit_obj: dict[str, Any] = {
            "path": rel,
            "start_line": sl,
            "end_line": el,
            "line_slice_text": slice_txt,
            "line_slice_sha256": _sha256_bytes(slice_txt.encode("utf-8")),
            "kind": c["kind"],
            "summary": c["summary"],
        }
        if rel in blob_oids:
            cit_obj["blob_oid"] = blob_oids[rel]
        kind_ok, _ = ica.verify_citation_kind_matches_slice(cit_obj)
        if not kind_ok:
            continue
        dedup_cits.setdefault((cit_obj["kind"], cit_obj["path"], cit_obj["start_line"], cit_obj["end_line"]), cit_obj)

    citations = [dedup_cits[k] for k in sorted(dedup_cits.keys())]
    if not citations and files:
        for p in sorted(files.keys()):
            lines = files[p].split("\n")
            first_ln = next((i for i, l in enumerate(lines, 1) if l.strip()), None)
            if first_ln is not None:
                slice_txt = extract_physical_line_slice(files[p], first_ln, first_ln)
                anchor_cit: dict[str, Any] = {
                    "path": p,
                    "start_line": first_ln,
                    "end_line": first_ln,
                    "line_slice_text": slice_txt,
                    "line_slice_sha256": _sha256_bytes(slice_txt.encode("utf-8")),
                    "kind": "clean_anchor",
                    "summary": f"Repository source anchor in {p}:{first_ln}",
                }
                if p in blob_oids:
                    anchor_cit["blob_oid"] = blob_oids[p]
                citations.append(anchor_cit)
                break

    # Count directly from final verified citations for 100% Level A/B alignment
    skip_cit_count = sum(1 for c in citations if c["kind"].startswith("test_skip_"))
    obs_skip_count: int | None = None if test_skip_cov == "UNKNOWN" else skip_cit_count
    obs_ci = sum(1 for c in citations if c["kind"] == "ci_continue_on_error")
    obs_tel = sum(1 for c in citations if c["kind"] == "product_telemetry")
    obs_dnt = sum(1 for c in citations if c["kind"] == "dnt_env_ref")
    obs_curl = sum(1 for c in citations if c["kind"] == "curl_pipe_install")
    obs_cred = sum(1 for c in citations if c["kind"] == "credential_access")

    opt_layers = tel_res["opt_out_layers"]
    has_any_opt_out = bool(
        obs_dnt > 0
        or (opt_layers.get("env_vars") or [])
        or (opt_layers.get("cli_flags") or [])
        or (opt_layers.get("config_keys") or [])
    )

    if test_fabrication_confirmed:
        v01 = "POOR"
    elif test_skip_cov == "UNKNOWN":
        v01 = "MARGINAL"
    elif obs_ci >= 1 or (obs_skip_count is not None and obs_skip_count >= 20):
        v01 = "MARGINAL"
    elif obs_skip_count is not None and obs_skip_count >= 1:
        v01 = "ADEQUATE"
    else:
        v01 = "GOOD"

    lic_spdx = str(license_summary.get("spdx") or "UNKNOWN")
    v02 = "GOOD" if lic_spdx and lic_spdx != "UNKNOWN" else "ADEQUATE"
    if obs_tel >= 1 and obs_dnt == 0 and not has_any_opt_out:
        v03 = "POOR"
    elif obs_tel >= 1:
        v03 = "MARGINAL"
    else:
        v03 = "GOOD"

    if obs_cred >= 1 and obs_curl >= 1:
        v04 = "POOR"
    elif obs_curl >= 1 or obs_cred >= 1:
        v04 = "MARGINAL"
    else:
        v04 = "GOOD"

    scanner_sha, go_ast_sha = get_host_script_digests()
    out_hint = evidence_relpath or f"reports/redcrag-series/batch-03-ratings/evidence/{repo.split('/')[-1].lower()}.json"
    replay_cmd = f"python3 interop/redcrag/scripts/batch_static_scanner.py --repo {repo} --commit {commit_sha} --out {out_hint}"

    skip_inventory_summary = [
        {"file": c["path"], "start_line": c["start_line"], "end_line": c["end_line"], "kind": c["kind"], "summary": c["summary"]}
        for c in citations if c["kind"].startswith("test_skip_")
    ]

    evidence = {
        "schema_version": "redcrag-static-evidence/1.0",
        "repo": repo,
        "sha": commit_sha,
        "profile": "Profile B",
        "runs": {},
        "claim_vs_code": {"trigger_condition_met": False, "trigger_note": "static_source_only"},
        "outbound_default": {"trigger_condition_met": False, "trigger_note": "static_source_only"},
        "secrets_and_install": {"trigger_condition_met": False, "trigger_note": "static_source_only"},
        "scanner_provenance": {
            "scanner_name": SCANNER_NAME,
            "scanner_rule_version": SCANNER_RULE_VERSION,
            "scanner_script_sha256": scanner_sha,
            "go_ast_scanner_sha256": go_ast_sha,
            "replay_command_summary": replay_cmd,
            "scanned_commit_sha": commit_sha,
            "repo_tree_sha256": tree_sha,
            "citations": citations,
        },
        "static_observations": {
            "static_citations_verified": True,
            "coverage_scope": coverage_scope,
            "ast_fabrication_findings": ast_fabrication_findings,
            "test_fabrication_confirmed": test_fabrication_confirmed,
            "observed_skip_count": obs_skip_count,
            "observed_ci_continue_on_error_count": obs_ci,
            "observed_product_telemetry_count": obs_tel,
            "observed_dnt_ref_count": obs_dnt,
            "observed_curl_pipe_product_count": obs_curl,
            "observed_credential_access_count": obs_cred,
            "static_skip_inventory": skip_inventory_summary,
            "license_summary": license_summary,
            "telemetry_hits_excluded_count": tel_res["telemetry_hits_excluded_count"],
            "opt_out_layers": opt_layers,
            "credential_hygiene": {
                "hits_count": obs_cred,
                "hits": [c for c in citations if c["kind"] == "credential_access"],
            },
            "static_dim_verdicts": {
                "01": v01,
                "02": v02,
                "03": v03,
                "04": v04,
            },
        },
    }
    return evidence


def scan_git_commit(
    *,
    repo: str,
    commit_sha: str,
    git_repo_dir: Path,
    github_spdx_license: str = "UNKNOWN",
    primary_language_hint: str = "",
    evidence_relpath: str = "",
    allow_local_file_protocol: bool = False,
) -> dict[str, Any]:
    loaded = load_git_commit_inputs(
        git_repo_dir,
        commit_sha,
        allow_local_file_protocol=allow_local_file_protocol,
    )
    return scan_loaded_inputs(
        repo=repo,
        commit_sha=commit_sha,
        loaded=loaded,
        github_spdx_license=github_spdx_license,
        primary_language_hint=primary_language_hint,
        evidence_relpath=evidence_relpath,
    )


def scan_local_dir(
    *,
    repo: str,
    commit_sha: str,
    local_dir: Path,
    github_spdx_license: str = "UNKNOWN",
    primary_language_hint: str = "",
    evidence_relpath: str = "",
) -> dict[str, Any]:
    loaded = load_local_dir_inputs(local_dir)
    return scan_loaded_inputs(
        repo=repo,
        commit_sha=commit_sha,
        loaded=loaded,
        github_spdx_license=github_spdx_license,
        primary_language_hint=primary_language_hint,
        evidence_relpath=evidence_relpath,
    )


def verify_provenance_against_git_commit(
    evidence: dict[str, Any],
    *,
    git_repo_dir: Path,
    expected_scanner_script_sha256: str | None = None,
    expected_go_ast_sha256: str | None = None,
    github_spdx_license: str | None = None,
    primary_language_hint: str | None = None,
    evidence_relpath: str = "",
    allow_local_file_protocol: bool = False,
) -> tuple[bool, list[str]]:
    """
    Level B provenance verification directly against isolated locked Git commit objects.
    Defeats simultaneous line_slice_text + line_slice_sha256 forgery and guarantees exact
    1-to-1 recomputation across coverage_scope, incomplete_go_packages, ast_fabrication_findings,
    test_fabrication_confirmed, observed_* counts, and static_dim_verdicts.
    """
    if expected_scanner_script_sha256 is None or expected_go_ast_sha256 is None:
        exp_sc, exp_go = get_host_script_digests()
        expected_scanner_script_sha256 = expected_scanner_script_sha256 or exp_sc
        expected_go_ast_sha256 = expected_go_ast_sha256 or exp_go

    ok_a, _, err_a = ica.compute_static_dim_verdicts_from_provenance(
        evidence,
        expected_scanner_script_sha256=expected_scanner_script_sha256,
        expected_go_ast_sha256=expected_go_ast_sha256,
    )
    if not ok_a:
        return False, [f"Level A failed: {e}" for e in err_a]

    repo = str(evidence.get("repo") or "")
    sha = str(evidence.get("sha") or "")
    prov = evidence["scanner_provenance"]
    so = evidence["static_observations"]

    try:
        loaded = load_git_commit_inputs(
            git_repo_dir,
            sha,
            allow_local_file_protocol=allow_local_file_protocol,
        )
    except Exception as exc:
        return False, [f"Level B Git commit load failed: {exc}"]

    errors: list[str] = []
    if loaded["repo_tree_sha256"] != prov.get("repo_tree_sha256"):
        errors.append(f"Level B repo_tree_sha256 mismatch: {loaded['repo_tree_sha256']} != {prov.get('repo_tree_sha256')}")

    files = loaded["files"]
    blob_oids = loaded.get("blob_oids") or {}
    for idx, cit in enumerate(prov.get("citations") or []):
        cpath = cit["path"]
        if cpath not in files:
            errors.append(f"Level B citations[{idx}] missing in committed regular blobs: {cpath!r}")
            continue
        if cit.get("blob_oid") != blob_oids.get(cpath):
            errors.append(f"Level B citations[{idx}] blob_oid mismatch vs Git blob {sha[:8]}:{cpath}")
        real_slice = extract_physical_line_slice(files[cpath], cit["start_line"], cit["end_line"])
        if real_slice != cit["line_slice_text"]:
            errors.append(f"Level B citations[{idx}] text mismatch vs Git blob {sha[:8]}:{cpath}:{cit['start_line']}-{cit['end_line']}")
        elif _sha256_bytes(real_slice.encode("utf-8")) != cit["line_slice_sha256"]:
            errors.append(f"Level B citations[{idx}] sha256 mismatch vs Git blob slice")

    so_cov = so.get("coverage_scope") or {}
    ev_lic_hint = str((so.get("license_summary") or {}).get("github_spdx_license") or "UNKNOWN")
    if github_spdx_license is not None:
        lic_hint = github_spdx_license
        if ev_lic_hint != lic_hint:
            errors.append(f"Level B github_spdx_license hint mismatch vs caller: {ev_lic_hint!r} != {lic_hint!r}")
    else:
        lic_hint = ev_lic_hint

    ev_lang_hint = str(so_cov.get("primary_language") or "")
    if primary_language_hint is not None:
        lang_hint = primary_language_hint
        if primary_language_hint and ev_lang_hint != primary_language_hint:
            errors.append(f"Level B primary_language hint mismatch vs caller: {ev_lang_hint!r} != {primary_language_hint!r}")
    else:
        lang_hint = ev_lang_hint

    rebuilt = scan_loaded_inputs(
        repo=repo,
        commit_sha=sha,
        loaded=loaded,
        github_spdx_license=lic_hint,
        primary_language_hint=lang_hint,
        evidence_relpath=evidence_relpath,
    )
    rso = rebuilt["static_observations"]

    compare_fields = (
        "coverage_scope",
        "ast_fabrication_findings",
        "test_fabrication_confirmed",
        "observed_skip_count",
        "observed_ci_continue_on_error_count",
        "observed_product_telemetry_count",
        "observed_dnt_ref_count",
        "observed_curl_pipe_product_count",
        "observed_credential_access_count",
        "license_summary",
        "telemetry_hits_excluded_count",
        "opt_out_layers",
        "static_dim_verdicts",
    )
    for fk in compare_fields:
        if rso.get(fk) != so.get(fk):
            errors.append(f"Level B recomputed static_observations.{fk} mismatch")

    return (len(errors) == 0), errors


def build_batch03_record_from_evidence(
    *,
    candidate: dict[str, Any],
    evidence: dict[str, Any],
    evidence_bytes: bytes,
    tested_month: str = "2026-11",
) -> dict[str, Any]:
    """Deterministically materialize a compact, clean-room verified `index.json.records[]` entry."""
    eval_res = ica.evaluate_full_repo_evidence(evidence, require_scanner_provenance=False)
    so = evidence["static_observations"]
    cov = so["coverage_scope"]
    lic = so["license_summary"]["spdx"]
    skip_cov = cov["test_skip_coverage"]
    skip_cnt = so["observed_skip_count"]
    ci_cnt = so["observed_ci_continue_on_error_count"]
    tel_cnt = so["observed_product_telemetry_count"]
    dnt_cnt = so["observed_dnt_ref_count"]
    curl_cnt = so["observed_curl_pipe_product_count"]
    cred_cnt = so["observed_credential_access_count"]
    fab = bool(so["test_fabrication_confirmed"])
    stars_snap = int(candidate["stars_snapshot"])
    repo_url = str(candidate["repo_url"])
    commit_sha = str(candidate["commit_sha"])

    if fab:
        s01_short = f"静态 AST 在可校验源码中检出测试异常模式；仅静态源码边界，未进真机沙箱。"
        headline = f"{candidate['slug']} 静态扫描检出测试风险信号，待沙箱复核。"
    elif skip_cov == "UNKNOWN":
        gap_rsn = cov.get("coverage_gap_reason") or "unsupported_stack"
        s01_short = f"覆盖边界为 UNKNOWN（{gap_rsn}）；仅静态只读扫描，未运行真机沙箱。"
        headline = f"{candidate['slug']} 完成静态源码档案核查（部分栈为 UNKNOWN，未跑沙箱）。"
    else:
        s01_short = f"静态扫描覆盖 {cov.get('primary_language', '源码')}（跳测 {skip_cnt} / CI 放行 {ci_cnt}），未运行沙箱。"
        headline = f"{candidate['slug']} 静态扫描：跳测 {skip_cnt} 处，产品遥测 {tel_cnt} 处（未跑沙箱）。"

    s02_short = f"静态提取许可为 {lic}；主声明与源码实证一致边界保持只读归档。"
    s03_short = f"产品源码外联信号 {tel_cnt} 处（DNT 读取 {dnt_cnt} 处，未在沙箱抓包验证）。"
    s04_short = f"文档 curl|sh 线索 {curl_cnt} 处，敏感凭证读取线索 {cred_cnt} 处（未测安装钩子）。"

    cits = evidence["scanner_provenance"]["citations"]
    ev_links: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for c in cits[:2]:
        u = f"{repo_url}/blob/{commit_sha}/{c['path']}#L{c['start_line']}-L{c['end_line']}"
        if u not in seen_urls:
            seen_urls.add(u)
            ev_links.append({
                "label": f"{c['path']} (第 {c['start_line']} 到 {c['end_line']} 行)",
                "url": u,
            })

    opt = so.get("opt_out_layers") or {}
    if opt.get("cli_flags"):
        mitigation_cmd = f"# 支持通过 CLI 参数关闭默认外联\n{candidate['slug']} {opt['cli_flags'][0]}"
    elif opt.get("env_vars"):
        mitigation_cmd = f"# 支持通过环境变量关闭默认外联\nexport {opt['env_vars'][0]}=1"
    else:
        mitigation_cmd = f"# 仅保留只读锁定版本源码核查\ngit clone --depth 1 {repo_url}"

    ev_sha = _sha256_bytes(evidence_bytes)
    fair_note = (
        f"基于提交 {commit_sha[:12]} 执行只读源码静态扫描（未启动容器实跑）；"
        f"许可：{lic}；覆盖状态：{skip_cov}。当前仅公开 P0 只读归档证据，未展示正式星级。"
    )

    rec: dict[str, Any] = {
        "id": str(candidate["id"]),
        "slug": str(candidate["slug"]),
        "repo": str(candidate["repo"]),
        "repo_url": repo_url,
        "commit_sha": commit_sha,
        "tested_commit_sha": commit_sha,
        "short_sha": str(candidate["short_sha"]),
        "tested_month": tested_month,
        "category": str(candidate["category"]),
        "ecosystem": str(candidate["ecosystem"]),
        "profile": "Profile B",
        "profile_short": "Profile B",
        "license": lic,
        "stars_snapshot": stars_snap,
        "relationship_disclosed": False,
        "protocol_version": ica.PROTOCOL_VERSION,
        "dimensions": {
            "ship_truth": {
                "state": eval_res["dimensions"]["ship_truth"]["state"],
                "short": s01_short,
            },
            "claim_vs_code": {"state": "NOT_TESTED", "short": s02_short},
            "outbound_default": {"state": "NOT_TESTED", "short": s03_short},
            "secrets_and_install": {"state": "NOT_TESTED", "short": s04_short},
        },
        "computed_candidate_stars": None,
        "official_stars": None,
        "rating_mode": "scoped_unrated",
        "notary_attestation": {"status": "scoped_unrated"},
        "evidence_relpath": str(candidate["evidence_relpath"]),
        "evidence_bundle_sha256": ev_sha,
        "initial_monitoring_policy": "p0_archive",
        "freshness_state": "archive_snapshot",
        "lifecycle_overlay": {
            "operational_state": "archive_snapshot",
            "updated_at_utc": "2026-11-30T16:50:00Z",
            "drift_detected_at_utc": None,
            "drift_evidence_snapshot_path": None,
            "drift_evidence_snapshot_sha256": None,
            "reason": None,
            "pinned_archive_preserved": True,
            "revocation_notice_ref": None,
            "public_site_badge_url": None,
            "public_site_page_url": None,
            "camo_purge_urls": [],
        },
        "badge_svg": f"ratings/badges/{candidate['slug']}.svg",
        "headline_zh": headline[:48],
        "evidence_links": ev_links,
        "fair_note": fair_note,
        "mitigation_cmds": mitigation_cmd,
        "assessment_track": eval_res["assessment_track"],
        "effective_dimensions": eval_res["effective_dimensions"],
        "preview_stars": eval_res["preview_stars"],
    }
    canon_sha, _ = rp.compute_record_canonical_digests(rec)
    rec["canonical_record_sha256"] = canon_sha
    raw_rec = rp.canonical_json_bytes_pretty(rec)
    bad = rp.find_forbidden_terms(raw_rec.decode("utf-8"), is_json=True, path_hint=f"record:{candidate['slug']}")
    if bad:
        raise RuntimeError(f"Clean-room forbidden terms in generated record {candidate['slug']}: {bad}")
    return rec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedCrag Deterministic Batch Static Scanner")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--git-dir", type=Path, default=None)
    parser.add_argument("--local-dir", type=Path, default=None)
    parser.add_argument("--spdx", default="UNKNOWN")
    parser.add_argument("--lang", default="")
    parser.add_argument("--evidence-relpath", default="")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--allow-local-file-protocol", action="store_true")
    args = parser.parse_args(argv)

    if args.verify_only:
        if args.out is None or args.git_dir is None:
            print("--verify-only requires --out <evidence.json> and --git-dir <dir>", file=sys.stderr)
            return 2
        ev = json.loads(args.out.read_text(encoding="utf-8"))
        ok, errs = verify_provenance_against_git_commit(
            ev,
            git_repo_dir=args.git_dir,
            github_spdx_license=args.spdx,
            primary_language_hint=args.lang,
            evidence_relpath=args.evidence_relpath,
            allow_local_file_protocol=args.allow_local_file_protocol,
        )
        print(json.dumps({"verified": ok, "errors": errs}, indent=2, ensure_ascii=False))
        return 0 if ok else 2

    if args.git_dir is not None:
        ev = scan_git_commit(
            repo=args.repo,
            commit_sha=args.commit,
            git_repo_dir=args.git_dir,
            github_spdx_license=args.spdx,
            primary_language_hint=args.lang,
            evidence_relpath=args.evidence_relpath,
            allow_local_file_protocol=args.allow_local_file_protocol,
        )
    elif args.local_dir is not None:
        ev = scan_local_dir(
            repo=args.repo,
            commit_sha=args.commit,
            local_dir=args.local_dir,
            github_spdx_license=args.spdx,
            primary_language_hint=args.lang,
            evidence_relpath=args.evidence_relpath,
        )
    else:
        print("Must provide either --git-dir or --local-dir", file=sys.stderr)
        return 2

    raw = rp.canonical_json_bytes_pretty(ev)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(raw)
    else:
        sys.stdout.write(raw.decode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
