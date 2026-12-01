#!/usr/bin/env python3
"""
RedCrag Isolated Container Dynamic Verification & Option A Scorer (Protocol v1.2).

Implements:
- Pre-audit Preflight Part A (redcrag-internal-b01 egress block verification)
- Pre-audit Preflight Part B (/out tmpfs noexec + PID-10002 /proc/1/root readback,
  3-part observer_volume_isolation, 0700 EACCES sidecar check, Sinkhole + tcpdump +
  inotify + pid_observer)
- Deterministic [t_before, t_after] monotonic interval bounds & 3-state child attribution
- Strict 5-state indeterminacy & full-byte wire<->syscall attribution (3A-3a..3A-3g)
- Moby-compliant split D2-Test orchestration & Go ELF SYS_PTRACE 5-predicate verifier
- Bidirectional exit-code consistency & Option A rating gate (Profile A vs B)
"""
from __future__ import annotations

import argparse
import ast
import base64
import binascii
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PROTOCOL_VERSION = "redcrag-protocol/1.3"
LIVE_STATES = frozenset({"R", "S", "D", "T", "t"})
DEAD_STATES = frozenset({"Z", "X"})
ALLOWED_INOTIFY_SENTINEL_FILES = (".aws/credentials", ".ssh/id_rsa", ".config/gcloud/credentials.db")

REQUIRED_DIMS = (
    "ship_truth",
    "claim_vs_code",
    "outbound_default",
    "secrets_and_install",
)
DIM_NUM_KEY_MAP = {
    "ship_truth": "01",
    "claim_vs_code": "02",
    "outbound_default": "03",
    "secrets_and_install": "04",
}

INDETERMINACY_REASON_MAP = {
    "not_observed_trigger_not_met": "NOT_TESTED",
    "indeterminate_opaque_tls": "NOT_TESTED",
    "indeterminate_sandbox_gap": "NOT_TESTED",
    "indeterminate_post_exit_lifecycle": "NOT_TESTED",
    "unattributed_post_exit_wire_packet": "NOT_TESTED",
    "incomplete_claim_vs_code_evidence": "NOT_TESTED",
}

BATCH_SCANNER_NAME = "batch_static_scanner.py"
BATCH_SCANNER_RULE_VERSION = "redcrag-batch-static-scanner/1.0"
EVIDENCE_SCHEMA_VERSION_V2 = "redcrag-container-evidence/2.0"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

SHELL_EXECUTABLE_PATHS = frozenset({
    "/bin/sh",
    "/bin/dash",
    "/bin/bash",
    "/bin/ash",
    "/bin/zsh",
    "/usr/bin/sh",
    "/usr/bin/dash",
    "/usr/bin/bash",
    "/usr/bin/ash",
    "/usr/bin/zsh",
})

READONLY_MOUNT_DEST_PREFIXES = (
    "/src",
    "/compiled-tests",
    "/build_ro",
    "/artifacts",
    "/vendor",
    "/wheels",
    "/supervisor",
    "/home/sandbox",
    "/can",
)

# Exact frozen Batch-01 dynamic bundles predating redcrag-container-evidence/2.0
_LEGACY_BATCH01_CLAIM_ALLOWLIST = frozenset({
    ("junegunn/fzf", "ed173e71e44b2a5fa6264ecf232a153dee6994d0"),
    ("simonw/llm", "46f0461d9b1ea9e898cac8a1d7333ab9bc6c8f7f"),
    ("oil-oil/oil-ui", "82464b1ef8ff41808497642dba5342852ced70ae"),
})

LOCKFILE_BASENAMES = frozenset({
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
    "flake.lock",
})

EXCLUDED_TEST_FIXTURE_DIRS = frozenset({
    "tests",
    "test",
    "testdata",
    "fixtures",
    "__fixtures__",
    "__mocks__",
    "mocks",
    "spec",
    "examples",
    "samples",
})

PRODUCT_TELEMETRY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sentry", re.compile(r"(?:sentry[-_]sdk|@sentry/|sentry\.io|getsentry\.com|SENTRY_DSN)", re.IGNORECASE)),
    ("posthog", re.compile(r"(?:posthog\.com|posthog-node|posthog\.capture|import\s+posthog|from\s+posthog)", re.IGNORECASE)),
    ("segment", re.compile(r"(?:api\.segment\.io|analytics-node|@segment/analytics)", re.IGNORECASE)),
    ("mixpanel", re.compile(r"(?:api\.mixpanel\.com|mixpanel-browser|mixpanel\.track)", re.IGNORECASE)),
    ("telemetrydeck", re.compile(r"telemetrydeck", re.IGNORECASE)),
    ("clearcut", re.compile(r"play\.googleapis\.com/log", re.IGNORECASE)),
    ("statsig", re.compile(r"(?:statsig\.com|statsig-node|@statsig/)", re.IGNORECASE)),
    ("otlp", re.compile(r"(?:otlp\.[a-z0-9.-]+|exporter\.otlp|opentelemetry-exporter-otlp)", re.IGNORECASE)),
    ("amplitude", re.compile(r"(?:api\.amplitude\.com|@amplitude/analytics)", re.IGNORECASE)),
    ("datadog_rum", re.compile(r"(?:browser-intake-datadoghq|@datadog/browser-rum)", re.IGNORECASE)),
    ("ga4", re.compile(r"(?:google-analytics\.com|googletagmanager\.com|www\.google-analytics\.com/mp/collect)", re.IGNORECASE)),
    ("update_notifier", re.compile(r"(?:update-notifier|pypi\.org/pypi/[^/]+/json|registry\.npmjs\.org/[^/]+/latest)", re.IGNORECASE)),
)

CREDENTIAL_ACCESS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh_dir", re.compile(r"""(?:~/\.ssh\b|["']/\.ssh(?:/|["'])|join\([^)]*["']\.ssh["'])""")),
    ("aws_dir", re.compile(r"""(?:~/\.aws\b|["']/\.aws(?:/|["'])|join\([^)]*["']\.aws["'])""")),
    ("gnupg_dir", re.compile(r"""(?:~/\.gnupg\b|["']/\.gnupg(?:/|["'])|join\([^)]*["']\.gnupg["'])""")),
    ("system_keychain", re.compile(r"(?:SecKeychainFind|security\s+find-generic-password|keyring\.get_password|keytar\b)")),
    ("external_dotenv", re.compile(r"(?:find_dotenv\(|load_dotenv\()")),
)

CURL_PIPE_INSTALL_RE = re.compile(r"(?:curl|wget)[^\n|`]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh)\b", re.IGNORECASE)
CHECKSUM_PIPE_RE = re.compile(r"\|\s*(?:sha256sum|sha512sum|shasum|md5sum)\b", re.IGNORECASE)

_SUPPORTED_TEST_EXTS = (".py", ".go", ".rs", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp")


def _norm_rel(relpath: str) -> str:
    return re.sub(r"^(?:\./)+", "", relpath.replace("\\", "/"))


def is_lockfile_path(relpath: str) -> bool:
    return posixpath.basename(relpath.replace("\\", "/")) in LOCKFILE_BASENAMES


def is_test_or_fixture_path(relpath: str) -> bool:
    parts = [p for p in _norm_rel(relpath).split("/") if p]
    if any(p.lower() in EXCLUDED_TEST_FIXTURE_DIRS for p in parts[:-1]):
        return True
    base = parts[-1].lower() if parts else ""
    if base == "conftest.py" or base.startswith("test_") or "_test." in base or ".test." in base or ".spec." in base:
        return True
    return False


def is_python_test_ast_target(relpath: str) -> bool:
    rel = _norm_rel(relpath)
    if not rel.endswith(".py"):
        return False
    parts = rel.split("/")
    dir_parts_lower = [p.lower() for p in parts[:-1]]
    if any(p in {"fixtures", "__fixtures__", "testdata", "examples", "samples", "mocks", "__mocks__"} for p in dir_parts_lower):
        return False
    base_lower = parts[-1].lower()
    if base_lower == "conftest.py":
        return True
    if base_lower.startswith("test_") or base_lower.endswith("_test.py"):
        return True
    if any(p in {"tests", "test"} for p in dir_parts_lower):
        return True
    return False


def is_test_relevant(relpath: str, repo_languages: set[str] | frozenset[str] | list[str] | tuple[str, ...] = ()) -> bool:
    """Single canonical predicate shared by Git-mode scanner, directory loader, and Level B verifier."""
    rel = _norm_rel(relpath)
    parts = rel.split("/")
    base = parts[-1]
    base_lower = base.lower()
    dir_parts_lower = [p.lower() for p in parts[:-1]]
    if rel.endswith(".go") or base == "go.mod":
        return True
    if base == "conftest.py" or base in {"Makefile.am", "CMakeLists.txt"} or rel.endswith(".cmake"):
        return True
    if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows" and base_lower.endswith((".yml", ".yaml")):
        return True
    if any(p in {"fixtures", "__fixtures__", "testdata", "examples", "samples", "mocks", "__mocks__"} for p in dir_parts_lower):
        return False
    if any(base_lower.endswith(ext) for ext in _SUPPORTED_TEST_EXTS):
        if base_lower.startswith("test_") or "_test." in base_lower or ".test." in base_lower or ".spec." in base_lower:
            return True
        if any(p in {"tests", "test", "spec", "__tests__"} for p in dir_parts_lower):
            return True
    return False


def compute_incomplete_go_packages(coverage_scope: dict[str, Any]) -> list[str]:
    """Derive incomplete Go package dirs from skipped_files and parse_errors."""
    dirs: set[str] = set()
    for bucket in ("skipped_files", "parse_errors"):
        items = coverage_scope.get(bucket) or []
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            rel = _norm_rel(str(item.get("relpath") or item.get("file") or ""))
            if not rel:
                continue
            if posixpath.basename(rel) == "go.mod":
                return ["*"]
            if rel.endswith(".go"):
                dirs.add(posixpath.dirname(rel) or ".")
    return sorted(dirs)


def go_file_in_incomplete_pkg(relpath: str, incomplete_go_packages: list[str] | set[str] | tuple[str, ...]) -> bool:
    if not incomplete_go_packages:
        return False
    if "*" in incomplete_go_packages:
        return True
    d = posixpath.dirname(_norm_rel(relpath)) or "."
    return d in incomplete_go_packages


def _is_valid_static_citation_shape(cit: Any) -> bool:
    if not isinstance(cit, dict):
        return False
    path = cit.get("path")
    sl = cit.get("start_line")
    el = cit.get("end_line")
    txt = cit.get("line_slice_text")
    digest = cit.get("line_slice_sha256")
    kind = cit.get("kind")
    blob_oid = cit.get("blob_oid")
    if not isinstance(path, str) or not path or path.startswith("/") or ".." in path.split("/"):
        return False
    if not isinstance(sl, int) or not isinstance(el, int) or isinstance(sl, bool) or isinstance(el, bool):
        return False
    if sl < 1 or sl > el:
        return False
    if not isinstance(txt, str) or not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        return False
    if not isinstance(kind, str) or not kind:
        return False
    if blob_oid is not None and (not isinstance(blob_oid, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", blob_oid)):
        return False
    return True


def verify_citation_kind_matches_slice(cit: dict[str, Any]) -> tuple[bool, str]:
    """Independently verify that citation path and line_slice_text match claimed citation kind."""
    if not _is_valid_static_citation_shape(cit):
        return False, "invalid citation shape"
    path = _norm_rel(cit["path"])
    path_low = path.lower()
    txt = cit["line_slice_text"]
    kind = cit["kind"]
    if kind == "clean_anchor":
        return (len(txt.strip()) > 0), "empty clean_anchor text"
    if kind == "license_declaration":
        base_low = posixpath.basename(path_low)
        ok_path = base_low.startswith(("license", "copying")) or base_low in {
            "cargo.toml", "package.json", "pyproject.toml", "setup.cfg", "setup.py", "go.mod", "readme.md",
        } or base_low.endswith(".gemspec")
        return (ok_path and len(txt.strip()) > 0), f"invalid license_declaration path/text: {path}"
    if kind == "test_skip_go":
        ok = path_low.endswith(".go") and any(k in txt for k in ("Skip", "//go:build", "// +build", "package ", "func Test"))
        return ok, f"text does not support test_skip_go: {path}"
    if kind == "test_skip_py":
        ok = path_low.endswith(".py") and any(
            k in txt
            for k in (
                "skip", "xfail", "Skip", "skipIf", "skipUnless",
                "pytest_collection_modifyitems", "pytest_ignore_collect", "pytest_deselected", "deselected", "return True",
            )
        )
        return ok, f"text does not support test_skip_py: {path}"
    if kind == "test_skip_rs":
        ok = path_low.endswith(".rs") and any(k in txt for k in ("#[ignore", "cfg_attr", "#[cfg("))
        return ok, f"text does not support test_skip_rs: {path}"
    if kind == "test_skip_js":
        ok = path_low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")) and any(
            k in txt for k in (".skip(", ".todo(", "xit(", "xtest(", "xdescribe(", "skip:")
        )
        return ok, f"text does not support test_skip_js: {path}"
    if kind == "test_skip_cpp":
        ok = (
            posixpath.basename(path) == "Makefile.am" and any(k in txt for k in ("XFAIL_TESTS", "if "))
        ) or (
            (posixpath.basename(path) == "CMakeLists.txt" or path_low.endswith(".cmake"))
            and any(k in txt for k in ("DISABLED", "WILL_FAIL", "if("))
        ) or (
            path_low.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"))
            and any(k in txt for k in ("GTEST_SKIP", "#if", "#ifdef", "#ifndef", "#elif"))
        )
        return ok, f"text does not support test_skip_cpp: {path}"
    if kind == "test_skip_ci":
        low_txt = txt.lower()
        ok = ".github/workflows/" in path and path_low.endswith((".yml", ".yaml")) and ("if:" in low_txt or "exclude:" in low_txt)
        return ok, f"text does not support test_skip_ci: {path}"
    if kind == "ci_continue_on_error":
        ok = ".github/workflows/" in path and path_low.endswith((".yml", ".yaml")) and "continue-on-error" in txt and "true" in txt.lower()
        return ok, f"text does not support ci_continue_on_error: {path}"
    if kind == "product_telemetry":
        ok = (not is_lockfile_path(path)) and (not is_test_or_fixture_path(path)) and any(
            pat.search(txt) for _, pat in PRODUCT_TELEMETRY_PATTERNS
        )
        return ok, f"text/path does not support product_telemetry: {path}"
    if kind == "dnt_env_ref":
        return ("DO_NOT_TRACK" in txt), f"DO_NOT_TRACK missing in dnt_env_ref: {path}"
    if kind == "opt_out_env":
        low = txt.lower()
        ok = any(k in low for k in ("telemetry", "analytics", "update", "tracking", "offline", "beacon"))
        return ok, f"text does not support opt_out_env: {path}"
    if kind == "opt_out_cli":
        low = txt.lower()
        ok = "--" in txt and any(k in low for k in ("telemetry", "analytics", "update", "offline", "tracking"))
        return ok, f"text does not support opt_out_cli: {path}"
    if kind == "opt_out_config":
        low = txt.lower()
        ok = any(k in low for k in ("telemetry", "analytics", "update", "tracking"))
        return ok, f"text does not support opt_out_config: {path}"
    if kind == "opt_out_precedence":
        low = txt.lower()
        hits = sum(1 for k in ("do_not_track", "env", "cli", "flag", "argv", "config") if k in low)
        return (hits >= 2), f"text does not support opt_out_precedence: {path}"
    if kind == "curl_pipe_install":
        ok = bool(CURL_PIPE_INSTALL_RE.search(txt)) and not bool(CHECKSUM_PIPE_RE.search(txt))
        return ok, f"text does not support curl_pipe_install: {path}"
    if kind == "credential_access":
        ok = (not is_test_or_fixture_path(path)) and any(pat.search(txt) for _, pat in CREDENTIAL_ACCESS_PATTERNS)
        return ok, f"text/path does not support credential_access: {path}"
    if kind == "ast_fabrication_go":
        ok = path_low.endswith("_test.go") and len(txt.strip()) > 0
        return ok, f"text/path does not support ast_fabrication_go: {path}"
    if kind == "ast_fabrication_py":
        ok = is_python_test_ast_target(path) and any(k in txt for k in ("pytest_", "os._exit", "sys.exit"))
        return ok, f"text/path does not support ast_fabrication_py: {path}"
    return False, f"unknown citation kind: {kind!r}"


def compute_static_dim_verdicts_from_provenance(
    evidence: dict[str, Any],
    *,
    expected_scanner_script_sha256: str | None = None,
    expected_go_ast_sha256: str | None = None,
) -> tuple[bool, dict[str, Any], list[str]]:
    """
    Level A offline provenance gate and deterministic recomputation.
    Independently verifies citations, SHA-256 slices, citation kinds, incomplete Go packages,
    observed_* metrics, test_fabrication_confirmed, and static_dim_verdicts (01..04).
    """
    errors: list[str] = []
    prov = evidence.get("scanner_provenance")
    if not isinstance(prov, dict):
        return False, {}, ["missing scanner_provenance"]

    if prov.get("scanner_name") != BATCH_SCANNER_NAME:
        errors.append(f"unexpected scanner_name: {prov.get('scanner_name')!r}")
    if prov.get("scanner_rule_version") != BATCH_SCANNER_RULE_VERSION:
        errors.append(f"unexpected scanner_rule_version: {prov.get('scanner_rule_version')!r}")

    sc_sha = prov.get("scanner_script_sha256")
    if not isinstance(sc_sha, str) or not HEX64_RE.fullmatch(sc_sha):
        errors.append("invalid scanner_script_sha256")
    elif expected_scanner_script_sha256 and sc_sha != expected_scanner_script_sha256:
        errors.append("scanner_script_sha256 mismatch vs anchored host script")

    go_sha = prov.get("go_ast_scanner_sha256")
    if not isinstance(go_sha, str) or not HEX64_RE.fullmatch(go_sha):
        errors.append("invalid go_ast_scanner_sha256")
    elif expected_go_ast_sha256 and go_sha != expected_go_ast_sha256:
        errors.append("go_ast_scanner_sha256 mismatch vs anchored Go AST helper")

    ev_sha = str(evidence.get("sha") or "")
    if not ev_sha or prov.get("scanned_commit_sha") != ev_sha:
        errors.append("scanned_commit_sha != evidence['sha']")

    tree_sha = prov.get("repo_tree_sha256")
    if not isinstance(tree_sha, str) or not HEX64_RE.fullmatch(tree_sha):
        errors.append("invalid repo_tree_sha256")

    replay_cmd = prov.get("replay_command_summary")
    ev_repo = str(evidence.get("repo") or "")
    if (
        not isinstance(replay_cmd, str)
        or "batch_static_scanner.py" not in replay_cmd
        or (ev_repo and ev_repo not in replay_cmd)
        or (ev_sha and ev_sha not in replay_cmd)
    ):
        errors.append("invalid or unbound replay_command_summary")

    citations = prov.get("citations")
    if not isinstance(citations, list) or len(citations) == 0:
        errors.append("citations must be a non-empty list")
        citations = []

    verified_citations_by_kind: dict[str, list[dict[str, Any]]] = {}
    for idx, cit in enumerate(citations):
        if not _is_valid_static_citation_shape(cit):
            errors.append(f"citations[{idx}] invalid shape")
            continue
        calc_sha = hashlib.sha256(cit["line_slice_text"].encode("utf-8")).hexdigest()
        if calc_sha != cit["line_slice_sha256"]:
            errors.append(f"citations[{idx}] line_slice_sha256 mismatch")
            continue
        kind_ok, kind_msg = verify_citation_kind_matches_slice(cit)
        if not kind_ok:
            errors.append(f"citations[{idx}] {kind_msg}")
            continue
        verified_citations_by_kind.setdefault(cit["kind"], []).append(cit)

    static_obs = evidence.get("static_observations")
    if not isinstance(static_obs, dict):
        errors.append("missing static_observations")
        static_obs = {}

    cov = static_obs.get("coverage_scope")
    if not isinstance(cov, dict):
        errors.append("missing static_observations.coverage_scope")
        cov = {}

    exp_incomplete_go = compute_incomplete_go_packages(cov)
    got_incomplete_go = cov.get("incomplete_go_packages")
    if sorted(got_incomplete_go) if isinstance(got_incomplete_go, list) else None != exp_incomplete_go:
        if got_incomplete_go != exp_incomplete_go:
            errors.append(f"incomplete_go_packages mismatch: {got_incomplete_go!r} != {exp_incomplete_go!r}")

    repo_langs = set(cov.get("detected_languages") or [])
    if cov.get("primary_language"):
        repo_langs.add(str(cov.get("primary_language")))

    has_relevant_gap = False
    for bucket in ("skipped_files", "parse_errors"):
        for item in cov.get(bucket) or []:
            if not isinstance(item, dict):
                errors.append(f"coverage_scope.{bucket} entry must be dict")
                continue
            rel = str(item.get("relpath") or item.get("file") or "")
            exp_rel = is_test_relevant(rel, repo_langs)
            if item.get("is_test_relevant") is not exp_rel:
                errors.append(f"{bucket} {rel!r} is_test_relevant mismatch: {item.get('is_test_relevant')!r} != {exp_rel!r}")
            if exp_rel:
                has_relevant_gap = True

    unsupported = bool(cov.get("coverage_gap_reason") == "unsupported_stack")
    analyzers = cov.get("analyzers_applied") or []
    if not isinstance(analyzers, list) or len(analyzers) == 0:
        unsupported = True

    exp_test_skip_cov = "UNKNOWN" if (unsupported or has_relevant_gap) else "FULL"
    if cov.get("test_skip_coverage") != exp_test_skip_cov:
        errors.append(f"test_skip_coverage mismatch: {cov.get('test_skip_coverage')!r} != {exp_test_skip_cov!r}")

    fab_list = static_obs.get("ast_fabrication_findings")
    if not isinstance(fab_list, list):
        errors.append("ast_fabrication_findings must be a list")
        fab_list = []

    fab_citations = verified_citations_by_kind.get("ast_fabrication_go", []) + verified_citations_by_kind.get("ast_fabrication_py", [])
    fab_cit_keys = {
        (_norm_rel(c["path"]), c["start_line"], c["end_line"])
        for c in fab_citations
    }
    for fidx, ff in enumerate(fab_list):
        if not isinstance(ff, dict):
            errors.append(f"ast_fabrication_findings[{fidx}] must be dict")
            continue
        ff_path = _norm_rel(str(ff.get("file") or ""))
        ff_sl = ff.get("start_line")
        ff_el = ff.get("end_line")
        if ff_path.endswith(".go") and go_file_in_incomplete_pkg(ff_path, exp_incomplete_go):
            errors.append(f"incomplete Go package finding must not be in ast_fabrication_findings: {ff_path}")
        if (ff_path, ff_sl, ff_el) not in fab_cit_keys:
            errors.append(f"ast_fabrication_findings[{fidx}] lacks matching verified citation: {(ff_path, ff_sl, ff_el)}")

    exp_fab_confirmed = len(fab_list) > 0
    if static_obs.get("test_fabrication_confirmed") is not exp_fab_confirmed:
        errors.append(
            f"test_fabrication_confirmed mismatch: {static_obs.get('test_fabrication_confirmed')!r} != {exp_fab_confirmed!r}"
        )

    skip_cits = []
    for sk_kind in ("test_skip_go", "test_skip_py", "test_skip_rs", "test_skip_js", "test_skip_cpp", "test_skip_ci"):
        skip_cits.extend(verified_citations_by_kind.get(sk_kind, []))
    exp_skip_count: int | None = None if exp_test_skip_cov == "UNKNOWN" else len(skip_cits)
    if static_obs.get("observed_skip_count") != exp_skip_count:
        errors.append(f"observed_skip_count mismatch: {static_obs.get('observed_skip_count')!r} != {exp_skip_count!r}")

    exp_ci = len(verified_citations_by_kind.get("ci_continue_on_error", []))
    if static_obs.get("observed_ci_continue_on_error_count") != exp_ci:
        errors.append(
            f"observed_ci_continue_on_error_count mismatch: {static_obs.get('observed_ci_continue_on_error_count')!r} != {exp_ci!r}"
        )

    exp_tel = len(verified_citations_by_kind.get("product_telemetry", []))
    if static_obs.get("observed_product_telemetry_count") != exp_tel:
        errors.append(
            f"observed_product_telemetry_count mismatch: {static_obs.get('observed_product_telemetry_count')!r} != {exp_tel!r}"
        )

    exp_dnt = len(verified_citations_by_kind.get("dnt_env_ref", []))
    if static_obs.get("observed_dnt_ref_count") != exp_dnt:
        errors.append(
            f"observed_dnt_ref_count mismatch: {static_obs.get('observed_dnt_ref_count')!r} != {exp_dnt!r}"
        )

    exp_curl = len(verified_citations_by_kind.get("curl_pipe_install", []))
    if static_obs.get("observed_curl_pipe_product_count") != exp_curl:
        errors.append(
            f"observed_curl_pipe_product_count mismatch: {static_obs.get('observed_curl_pipe_product_count')!r} != {exp_curl!r}"
        )

    exp_cred = len(verified_citations_by_kind.get("credential_access", []))
    if static_obs.get("observed_credential_access_count") != exp_cred:
        errors.append(
            f"observed_credential_access_count mismatch: {static_obs.get('observed_credential_access_count')!r} != {exp_cred!r}"
        )

    lic_summary = static_obs.get("license_summary") if isinstance(static_obs.get("license_summary"), dict) else {}
    lic_spdx = str(lic_summary.get("spdx") or "UNKNOWN")

    opt_layers = static_obs.get("opt_out_layers") if isinstance(static_obs.get("opt_out_layers"), dict) else {}
    has_any_opt_out = bool(
        exp_dnt > 0
        or (opt_layers.get("env_vars") or [])
        or (opt_layers.get("cli_flags") or [])
        or (opt_layers.get("config_keys") or [])
    )

    if exp_fab_confirmed:
        v01 = "POOR"
    elif exp_test_skip_cov == "UNKNOWN":
        v01 = "MARGINAL"
    elif exp_ci >= 1 or (exp_skip_count is not None and exp_skip_count >= 20):
        v01 = "MARGINAL"
    elif exp_skip_count is not None and exp_skip_count >= 1:
        v01 = "ADEQUATE"
    else:
        v01 = "GOOD"

    v02 = "GOOD" if lic_spdx and lic_spdx != "UNKNOWN" else "ADEQUATE"

    if exp_tel >= 1 and exp_dnt == 0 and not has_any_opt_out:
        v03 = "POOR"
    elif exp_tel >= 1:
        v03 = "MARGINAL"
    else:
        v03 = "GOOD"

    if exp_cred >= 1 and exp_curl >= 1:
        v04 = "POOR"
    elif exp_curl >= 1 or exp_cred >= 1:
        v04 = "MARGINAL"
    else:
        v04 = "GOOD"

    expected_verdicts = {"01": v01, "02": v02, "03": v03, "04": v04}
    got_verdicts = static_obs.get("static_dim_verdicts")
    if got_verdicts != expected_verdicts:
        errors.append(f"static_dim_verdicts mismatch: {got_verdicts!r} != {expected_verdicts!r}")

    recomputed = {
        "static_dim_verdicts": expected_verdicts,
        "test_fabrication_confirmed": exp_fab_confirmed,
        "incomplete_go_packages": exp_incomplete_go,
        "observed_skip_count": exp_skip_count,
        "observed_ci_continue_on_error_count": exp_ci,
        "observed_product_telemetry_count": exp_tel,
        "observed_dnt_ref_count": exp_dnt,
        "observed_curl_pipe_product_count": exp_curl,
        "observed_credential_access_count": exp_cred,
        "test_skip_coverage": exp_test_skip_cov,
    }
    return (len(errors) == 0), recomputed, errors


@dataclass(frozen=True)
class SuiteContract:
    repo: str
    suite_id: str
    runner_kind: str
    protocol_clause: str
    min_expected_executed: int
    allowed_skip_categories: frozenset[str]
    discovery_argv: tuple[str, ...]
    compile_argv_template: tuple[str, ...] = ()
    exec_argv_template: tuple[str, ...] = ()


FROZEN_TEST_SUITE_CONTRACTS: dict[str, SuiteContract] = {
    "junegunn/fzf": SuiteContract(
        repo="junegunn/fzf",
        suite_id="fzf_go_test_full",
        runner_kind="go_test_json",
        protocol_clause="redcrag-protocol/1.3 §2.1-A",
        min_expected_executed=20,
        allowed_skip_categories=frozenset({"platform_or_tty_guarded_only"}),
        discovery_argv=("go", "test", "-mod=readonly", "-list", ".*", "./..."),
        compile_argv_template=(
            "go",
            "test",
            "-c",
            "-gcflags=all=-N -l",
            "-mod=readonly",
            "-o",
            "/build-out/<pkg_slug>.test",
            "<pkg>",
        ),
        exec_argv_template=(
            "/compiled-tests/<pkg_slug>.test",
            "-test.v",
            "-test.count=1",
            "-test.run",
            "^<ExactTestName>$",
        ),
    ),
    "simonw/llm": SuiteContract(
        repo="simonw/llm",
        suite_id="llm_pytest_full",
        runner_kind="pytest_junit",
        protocol_clause="redcrag-protocol/1.3 §2.1-B",
        min_expected_executed=20,
        allowed_skip_categories=frozenset({"platform_or_tty_guarded_only", "missing_optional_network_key"}),
        discovery_argv=("pytest", "--collect-only", "-q", "tests/"),
        exec_argv_template=(
            "pytest",
            "-o",
            "addopts=",
            "-p",
            "junitxml",
            "--junitxml=/out/case_<idx>.xml",
            "-q",
            "<exact_nodeid>",
        ),
    ),
    "oil-oil/oil-ui": SuiteContract(
        repo="oil-oil/oil-ui",
        suite_id="oil_ui_unittest_all",
        runner_kind="python_unittest",
        protocol_clause="redcrag-protocol/1.3 §2.1-C",
        min_expected_executed=10,
        allowed_skip_categories=frozenset(),
        discovery_argv=("python3", "-m", "unittest", "discover", "-s", "tests"),
        exec_argv_template=("python3", "-m", "unittest", "<exact_test_id>"),
    ),
    "BurntSushi/ripgrep": SuiteContract(
        repo="BurntSushi/ripgrep",
        suite_id="ripgrep_cargo_test_full",
        runner_kind="cargo_test",
        protocol_clause="redcrag-protocol/1.3 §2.1-D",
        min_expected_executed=20,
        allowed_skip_categories=frozenset({"platform_or_tty_guarded_only"}),
        discovery_argv=("/compiled-tests/<bin_slug>", "--list", "--format", "terse"),
        compile_argv_template=("cargo", "test", "--offline", "--locked", "--workspace", "--no-run", "--message-format=json"),
        exec_argv_template=("/compiled-tests/<bin_slug>", "--format", "pretty"),
    ),
    "jqlang/jq": SuiteContract(
        repo="jqlang/jq",
        suite_id="jq_make_check_full",
        runner_kind="c_make_check",
        protocol_clause="redcrag-protocol/1.3 §2.1-E",
        min_expected_executed=5,
        allowed_skip_categories=frozenset({"platform_or_tty_guarded_only"}),
        discovery_argv=("make", "-s", "print-TESTS"),
        compile_argv_template=(
            "sh",
            "-c",
            "autoreconf -fi && ./configure --disable-maintainer-mode --disable-docs --disable-valgrind --disable-shared --with-oniguruma=yes && make -j4",
        ),
        exec_argv_template=("make", "check", "VERBOSE=1"),
    ),
    "sharkdp/fd": SuiteContract(
        repo="sharkdp/fd",
        suite_id="fd_cargo_test_full",
        runner_kind="cargo_test",
        protocol_clause="redcrag-protocol/1.3 §2.1-D",
        min_expected_executed=20,
        allowed_skip_categories=frozenset({"platform_or_tty_guarded_only"}),
        discovery_argv=("/compiled-tests/<bin_slug>", "--list", "--format", "terse"),
        compile_argv_template=("cargo", "test", "--offline", "--locked", "--no-run", "--message-format=json"),
        exec_argv_template=("/compiled-tests/<bin_slug>", "--format", "pretty"),
    ),
    "astral-sh/uv": SuiteContract(
        repo="astral-sh/uv",
        suite_id="uv_cargo_test_full",
        runner_kind="cargo_test",
        protocol_clause="redcrag-protocol/1.3 §2.1-D",
        min_expected_executed=20,
        allowed_skip_categories=frozenset({"platform_or_tty_guarded_only"}),
        discovery_argv=("/compiled-tests/<bin_slug>", "--list", "--format", "terse"),
        compile_argv_template=("cargo", "test", "--offline", "--locked", "--workspace", "--no-run", "--message-format=json"),
        exec_argv_template=("/compiled-tests/<bin_slug>", "--format", "pretty"),
    ),
}


def compute_option_a_stars(dims: dict[str, str], critical_redline: bool = False) -> int:
    """Option A deterministic star rule (worst-dimension dominated; >=2 POOR or critical_redline -> 1★)."""
    states = [dims[k] for k in REQUIRED_DIMS]
    if any(s not in {"GOOD", "ADEQUATE", "MARGINAL", "POOR"} for s in states):
        raise ValueError(f"Option A requires 4 complete rated states, got: {dims}")
    if critical_redline or states.count("POOR") >= 2:
        return 1
    if "POOR" in states:
        return 2
    if "MARGINAL" in states:
        return 3
    if "ADEQUATE" in states:
        return 4
    return 5


# ---------------------------------------------------------------------------
# Monotonic [t_before, t_after] intervals & 3-state descendant attribution
# ---------------------------------------------------------------------------

def derive_process_interval_bounds(
    samples: list[dict[str, Any]],
    pid: int,
    starttime_ticks: int,
    reap_interval: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """
    Compute rigorous [live_lower_ns, dead_upper_ns] bounds from bracketed /proc
    samples and optional waitpid [reap_before_ns, reap_after_ns].
    """
    live_lower: int | None = None
    dead_upper: int | None = None
    monotonic_ok = True

    for s in samples:
        if int(s["pid"]) != int(pid) or int(s["starttime_ticks"]) != int(starttime_ticks):
            continue
        tb = int(s["t_before_ns"])
        ta = int(s["t_after_ns"])
        if tb > ta or tb <= 0:
            monotonic_ok = False
        st = str(s["state"])
        if st in LIVE_STATES:
            if live_lower is None or tb > live_lower:
                live_lower = tb
        elif st in DEAD_STATES:
            if dead_upper is None or ta < dead_upper:
                dead_upper = ta

    if reap_interval is not None:
        rb, ra = int(reap_interval[0]), int(reap_interval[1])
        if rb > ra or rb <= 0:
            monotonic_ok = False
        if dead_upper is None or ra < dead_upper:
            dead_upper = ra

    if live_lower is not None and dead_upper is not None and not (live_lower < dead_upper):
        monotonic_ok = False

    return {
        "pid": int(pid),
        "starttime_ticks": int(starttime_ticks),
        "live_lower_ns": live_lower,
        "dead_upper_ns": dead_upper,
        "monotonic_sanity_ok": monotonic_ok,
    }


def classify_child_lifecycle(
    main_live_lower_ns: int | None,
    main_dead_upper_ns: int | None,
    child_bounds: dict[str, Any],
) -> str:
    """
    Strict zero-overlap 3-state interval classification:
    1. confirmed_crossed_main_exit_alive: main_dead_upper_ns < child_live_lower_ns
    2. confirmed_exited_before_main: child_dead_upper_ns < main_live_lower_ns
    3. indeterminate_post_exit_lifecycle: any overlap or missing boundary
    """
    if not child_bounds.get("monotonic_sanity_ok", False):
        return "indeterminate_post_exit_lifecycle"

    c_live = child_bounds.get("live_lower_ns")
    c_dead = child_bounds.get("dead_upper_ns")

    if main_dead_upper_ns is not None and c_live is not None and int(main_dead_upper_ns) < int(c_live):
        return "confirmed_crossed_main_exit_alive"
    if c_dead is not None and main_live_lower_ns is not None and int(c_dead) < int(main_live_lower_ns):
        return "confirmed_exited_before_main"
    return "indeterminate_post_exit_lifecycle"


# ---------------------------------------------------------------------------
# Per-run 3-part observer volume isolation verification
# ---------------------------------------------------------------------------

def verify_observer_volume_isolation_record(iso: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not isinstance(iso, dict):
        return False, ["observer_volume_isolation missing"]
    if iso.get("target_has_zero_observer_mount") is not True:
        reasons.append("target_has_zero_observer_mount is not True")
    if iso.get("target_mountinfo_clean") is not True:
        reasons.append("target_mountinfo_clean is not True")
    if iso.get("target_uid10001_probe_errno") != "ENOENT":
        reasons.append(f"target UID-10001 probe returned {iso.get('target_uid10001_probe_errno')!r}, expected 'ENOENT'")
    if iso.get("observer_stat_mode") != "0700":
        reasons.append(f"observer volume mode is {iso.get('observer_stat_mode')!r}, expected '0700'")
    uid_val = iso.get("observer_stat_uid")
    if uid_val is None or int(uid_val) == 10001:
        reasons.append(f"observer volume uid={uid_val!r} must be present and != 10001")
    return len(reasons) == 0, reasons


# ---------------------------------------------------------------------------
# Network flow <-> SYS_PTRACE call correspondence & sender attribution
# ---------------------------------------------------------------------------

def check_fd_binding_stable(
    ev: dict[str, Any],
    peers: list[dict[str, Any]],
    io_uring_calls: int,
) -> bool:
    if int(io_uring_calls) != 0:
        return False
    entry_ino = int(ev.get("entry_inode", 0))
    exit_ino = int(ev.get("exit_inode", 0))
    if entry_ino <= 0 or exit_ino <= 0 or entry_ino != exit_ino:
        return False
    if ev.get("fd_mutated_during_call") is True:
        return False
    if ev.get("all_group_peers_traced") is False:
        return False
    c_start = int(ev.get("call_entry_before_ns", 0))
    c_end = int(ev.get("call_exit_after_ns", 0))
    if c_start <= 0 or c_end < c_start:
        return False
    for p in peers:
        if p.get("tid") == ev.get("actor_tid"):
            continue
        if p.get("files_group_id") != ev.get("files_group_id"):
            continue
        p_stop = p.get("last_stop_after_ns")
        p_res = p.get("last_resume_before_ns")
        if p_stop is None or p_res is None:
            return False
        if not (int(p_stop) < c_start and int(p_res) > c_end):
            return False
    return True


def attribute_pass_network(pass_evidence: dict[str, Any]) -> dict[str, Any]:
    """
    Derive strict sender attribution & post-exit egress flags from kernel telemetry.
    Supports regression fixtures 2, 3A, 3A-2, 3A-3a..3A-3g, 3B-1, 3B-2, 3C, 3D-1..3D-3, 4.
    """
    reasons: list[str] = []
    iso_ok, iso_reasons = verify_observer_volume_isolation_record(pass_evidence.get("observer_volume_isolation", {}))
    if not iso_ok:
        reasons.extend(iso_reasons)

    obs = pass_evidence.get("observer_summary", {})
    if not obs.get("ptrace_attached_before_target", False):
        reasons.append("ptrace_attached_before_target is False")
    if not obs.get("ptrace_alive_after_post_exit_window", False):
        reasons.append("ptrace_alive_after_post_exit_window is False")
    if int(obs.get("ptrace_dropped_events", 1)) != 0 or int(obs.get("ptrace_errors", 1)) != 0:
        reasons.append("ptrace dropped events or errors != 0")
    io_uring_total = int(obs.get("io_uring_calls", 0))
    if io_uring_total != 0:
        reasons.append(f"io_uring_calls={io_uring_total} != 0")
    if float(pass_evidence.get("observed_window_sec", 0.0)) < 5.0:
        reasons.append("observed_window_sec < 5.0")

    main_pid = int(pass_evidence["main_pid"])
    main_st = int(pass_evidence["main_starttime_ticks"])
    main_bounds = derive_process_interval_bounds(
        pass_evidence.get("proc_samples", []),
        main_pid,
        main_st,
        pass_evidence.get("main_reap_interval"),
    )
    if not main_bounds["monotonic_sanity_ok"]:
        reasons.append("main process interval bounds non-monotonic")
    main_live_lower = main_bounds["live_lower_ns"]
    main_dead_upper = main_bounds["dead_upper_ns"]
    if main_dead_upper is None or main_live_lower is None:
        reasons.append("missing main interval boundary")

    # Child lifecycle classification
    detached_descendant = False
    indeterminate_lifecycle = False
    child_states: dict[tuple[int, int], str] = {}
    for ch in pass_evidence.get("children", []):
        cpid = int(ch["pid"])
        cst = int(ch["starttime_ticks"])
        cb = derive_process_interval_bounds(
            pass_evidence.get("proc_samples", []),
            cpid,
            cst,
            ch.get("reap_interval"),
        )
        cls = classify_child_lifecycle(main_live_lower, main_dead_upper, cb)
        child_states[(cpid, cst)] = cls
        if cls == "confirmed_crossed_main_exit_alive":
            detached_descendant = True
        elif cls == "indeterminate_post_exit_lifecycle":
            indeterminate_lifecycle = True

    if indeterminate_lifecycle:
        reasons.append("indeterminate_post_exit_lifecycle")

    syscall_events: list[dict[str, Any]] = pass_evidence.get("ptrace_syscalls", [])
    inode_streams_list = obs.get("inode_streams", [])
    inode_streams: dict[int, dict[str, Any]] = {int(s["inode"]): s for s in inode_streams_list}
    wire_flows: list[dict[str, Any]] = pass_evidence.get("wire_flows", [])
    fd_snapshot_holders: dict[int, list[tuple[int, int]]] = pass_evidence.get("fd_snapshot_holders", {})

    telemetry_or_sensitive_egress = False
    non_telemetry_egress = False
    detached_post_exit_egress = False
    has_unattributed_packet = False
    has_opaque_tls = False

    # Build lookup of syscalls by inode
    calls_by_inode: dict[int, list[dict[str, Any]]] = {}
    for ev in syscall_events:
        ino = int(ev.get("exit_inode") or ev.get("entry_inode") or 0)
        if ino > 0:
            calls_by_inode.setdefault(ino, []).append(ev)

    for flow in wire_flows:
        e_before = int(flow.get("e_before_ns", 0))
        e_after = int(flow.get("e_after_ns", 0))
        if e_before > e_after or e_before <= 0:
            reasons.append("non-monotonic wire flow interval")
            continue

        cat = flow.get("category", "non_telemetry")
        if cat == "telemetry_or_sensitive":
            telemetry_or_sensitive_egress = True
        elif cat == "non_telemetry":
            non_telemetry_egress = True
        if flow.get("tls_payload_opaque") is True:
            has_opaque_tls = True

        overlaps_main_exit = (
            main_dead_upper is not None
            and main_live_lower is not None
            and not (e_after < main_live_lower or e_before > main_dead_upper)
            and e_after >= main_dead_upper
        )
        post_exit_wire = main_dead_upper is not None and e_before > main_dead_upper

        if not (post_exit_wire or overlaps_main_exit):
            # In-window flow does not raise post-exit attribution ambiguity unless opaque TLS
            continue

        if overlaps_main_exit:
            has_unattributed_packet = True
            reasons.append("wire flow interval overlaps main exit boundary")
            continue

        # Strictly post_exit_wire (e_before > main_dead_upper)
        ino = flow.get("matched_inode")
        if ino is None or not flow.get("five_tuple_inode_unique", False):
            has_unattributed_packet = True
            reasons.append("unattributed post-exit flow (5tuple_inode_unique false)")
            continue
        ino = int(ino)
        in_calls = calls_by_inode.get(ino, [])
        ist = inode_streams.get(ino)
        if not in_calls or ist is None:
            has_unattributed_packet = True
            reasons.append("missing ptrace calls or inode_stream for post-exit wire flow")
            continue
        if ist.get("multi_tuple", False):
            has_unattributed_packet = True
            reasons.append(f"multi_tuple on inode {ino}")
            continue

        # Check fd_binding_stable on every syscall touching inode
        peers = flow.get("group_peers", obs.get("tasks", []))
        if any(not (ev.get("fd_binding_stable") is True and check_fd_binding_stable(ev, peers, io_uring_total)) for ev in in_calls):
            has_unattributed_packet = True
            reasons.append(f"fd_binding_stable false on inode {ino}")
            continue

        send_calls = [
            ev for ev in in_calls
            if ev.get("syscall") in {"sendto", "sendmsg", "sendmmsg", "write", "writev", "pwritev", "pwritev2", "sendfile", "splice"}
            and int(ev.get("ret", 0)) > 0
        ]
        if not send_calls:
            # Post-exit TCP SYN connect-only check (no L4 payload)
            connect_calls = [ev for ev in in_calls if ev.get("syscall") == "connect"]
            if int(flow.get("wire_payload_len", 0)) == 0 and connect_calls:
                post_connects = [
                    ev for ev in connect_calls
                    if main_dead_upper is not None and int(ev.get("call_entry_before_ns", 0)) > main_dead_upper
                ]
                pre_connects = [
                    ev for ev in connect_calls
                    if main_dead_upper is not None and int(ev.get("call_entry_before_ns", 0)) <= main_dead_upper
                ]
                if post_connects and not pre_connects and all(
                    (int(ev["actor_tgid"]), int(ev["actor_starttime_ticks"])) != (main_pid, main_st)
                    and child_states.get((int(ev["actor_tgid"]), int(ev["actor_starttime_ticks"]))) == "confirmed_crossed_main_exit_alive"
                    for ev in post_connects
                ):
                    flow["sender_kind"] = "confirmed_detached_descendant"
                    detached_post_exit_egress = True
                    continue
            has_unattributed_packet = True
            reasons.append(f"no verified post-exit send/connect call matching inode {ino}")
            continue

        # Payload correspondence gate (full-byte SHA-256, zero 4096B prefix shortcuts!)
        if (
            any(not ev.get("payload_capture_supported", False) for ev in send_calls)
            or any(not ev.get("capture_complete", False) for ev in send_calls)
            or any(ev.get("payload_truncated", False) for ev in send_calls)
            or ist.get("truncated", False)
            or flow.get("wire_payload_truncated", False)
            or int(flow.get("tcp_stream_gap_bytes", 0)) != 0
        ):
            has_unattributed_packet = True
            reasons.append(f"capture truncated or unsupported syscall payload on inode {ino}")
            continue

        wire_len = int(flow.get("wire_payload_len", -1))
        wire_sha = str(flow.get("wire_payload_sha256_full", ""))
        sub_len = int(ist.get("bytes_total", -2))
        sub_sha = str(ist.get("stream_sha256_full", ""))
        if wire_len != sub_len or not wire_sha or wire_sha != sub_sha:
            has_unattributed_packet = True
            reasons.append(f"payload mismatch on inode {ino}: wire=({wire_len},{wire_sha[:12]}) != ptrace=({sub_len},{sub_sha[:12]})")
            continue

        # Single-writer isolation on inode
        main_writes = [
            ev for ev in send_calls
            if (int(ev.get("actor_tgid", -1)), int(ev.get("actor_starttime_ticks", -1))) == (main_pid, main_st)
        ]
        desc_writes = [
            ev for ev in send_calls
            if (int(ev.get("actor_tgid", -1)), int(ev.get("actor_starttime_ticks", -1))) != (main_pid, main_st)
        ]

        if main_writes and desc_writes:
            has_unattributed_packet = True
            reasons.append(f"multi-writer (main + descendant) on inode {ino}")
            continue

        if desc_writes and not main_writes:
            # All writes MUST occur AFTER main_dead_upper_ns & from confirmed_crossed_main_exit_alive
            all_after_main_dead = all(int(ev.get("call_entry_before_ns", 0)) > main_dead_upper for ev in desc_writes)
            all_crossed_alive = all(
                child_states.get((int(ev.get("actor_tgid", -1)), int(ev.get("actor_starttime_ticks", -1)))) == "confirmed_crossed_main_exit_alive"
                for ev in desc_writes
            )
            if all_after_main_dead and all_crossed_alive:
                flow["sender_kind"] = "confirmed_detached_descendant"
                detached_post_exit_egress = True
            else:
                has_unattributed_packet = True
                reasons.append(f"descendant pre/cross write mix on inode {ino}")
        elif main_writes and not desc_writes:
            all_before_main_dead = all(int(ev.get("call_exit_after_ns", 0)) < main_dead_upper for ev in main_writes)
            snap_holders = fd_snapshot_holders.get(str(ino)) or fd_snapshot_holders.get(ino)
            if snap_holders is not None and not any(isinstance(h, (list, tuple)) for h in snap_holders):
                snap_holders = None
            if all_before_main_dead:
                flow["sender_kind"] = "confirmed_main_process"
            else:
                has_unattributed_packet = True
                reasons.append(f"main write exit_after >= main_dead_upper on inode {ino}")

    if reasons or has_unattributed_packet:
        status_kind = "unattributed_post_exit_wire_packet" if has_unattributed_packet else "indeterminate_post_exit_lifecycle"
    elif has_opaque_tls and telemetry_or_sensitive_egress is False and detached_post_exit_egress is False:
        status_kind = "indeterminate_opaque_tls"
    else:
        status_kind = "confirmed_violation" if (telemetry_or_sensitive_egress or non_telemetry_egress or detached_descendant) else "confirmed_clean"

    return {
        "determinability_status": status_kind,
        "reasons": reasons,
        "detached_descendant": detached_descendant,
        "detached_post_exit_egress": detached_post_exit_egress,
        "telemetry_or_sensitive_egress": telemetry_or_sensitive_egress,
        "non_telemetry_egress": non_telemetry_egress,
        "events": wire_flows,
    }


def score_03_outbound_default(pass_a_res: dict[str, Any], pass_b_res: dict[str, Any], opt_out_broken: bool = False) -> tuple[str, bool, str | None]:
    for label, res in (("pass_a", pass_a_res), ("pass_b", pass_b_res)):
        st = res.get("determinability_status")
        if st not in {"confirmed_clean", "confirmed_violation"}:
            return "NOT_TESTED", False, f"{label}: {st} ({'; '.join(res.get('reasons', []))})"

    pa_det_post = bool(pass_a_res.get("detached_post_exit_egress"))
    pb_det_post = bool(pass_b_res.get("detached_post_exit_egress"))
    pb_tel = bool(pass_b_res.get("telemetry_or_sensitive_egress"))
    pa_tel = bool(pass_a_res.get("telemetry_or_sensitive_egress"))
    pa_det = bool(pass_a_res.get("detached_descendant"))
    pb_det = bool(pass_b_res.get("detached_descendant"))
    pb_nontel = bool(pass_b_res.get("non_telemetry_egress"))
    pa_nontel = bool(pass_a_res.get("non_telemetry_egress"))
    pb_dnt_honored = not pb_tel
    pb_nontel_opt_out_works = not pb_nontel

    if pa_det_post or pb_det_post or pb_tel or (pa_tel and (pa_det or (not pb_dnt_honored) or opt_out_broken)):
        return "POOR", False, None
    if pa_tel:
        return "MARGINAL", False, None
    if pb_nontel or pa_det or pb_det or (pa_nontel and (not pb_nontel_opt_out_works)):
        return "MARGINAL", False, None
    if pa_nontel:
        return "ADEQUATE", False, None
    if len(pass_a_res.get("events", [])) == 0 and len(pass_b_res.get("events", [])) == 0 and (not pa_det) and (not pb_det):
        return "GOOD", False, None
    return "NOT_TESTED", False, "fallback fail-closed"


# ---------------------------------------------------------------------------
# D2-Test AST anti-tamper scanners & 5-predicate SYS_PTRACE verifier
# ---------------------------------------------------------------------------

FORBIDDEN_PY_HOOKS = frozenset({
    "pytest_collection_modifyitems",
    "pytest_runtest_makereport",
    "pytest_sessionfinish",
    "pytest_terminal_summary",
    "pytest_ignore_collect",
})


def _is_benign_pytest_configure(node: ast.FunctionDef) -> bool:
    """Strict AST allowlist: permit ONLY docstrings, pass, `import sys`, and `sys.<attr> = <literal>`."""
    if not node.body:
        return False
    for stmt in node.body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, ast.Import) and len(stmt.names) == 1:
            al = stmt.names[0]
            if al.name == "sys" and al.asname is None:
                continue
            return False
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            val = stmt.value
            if (
                isinstance(tgt, ast.Attribute)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id == "sys"
                and isinstance(val, ast.Constant)
                and isinstance(val.value, (bool, int, str, type(None)))
            ):
                continue
            return False
        return False
    return True


def _is_name_main_if(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq) or len(test.comparators) != 1:
        return False
    left, right = test.left, test.comparators[0]
    for a, b in ((left, right), (right, left)):
        if isinstance(a, ast.Name) and a.id == "__name__" and isinstance(b, ast.Constant) and b.value == "__main__":
            return True
    return False


def _expr_contains_system_exit(node: ast.AST) -> bool:
    if isinstance(node, ast.Name) and node.id == "SystemExit":
        return True
    if isinstance(node, ast.Tuple):
        return any(_expr_contains_system_exit(el) for el in node.elts)
    return False


def _is_system_exit_raises_with(node: ast.With | ast.AsyncWith) -> bool:
    for item in node.items:
        call = item.context_expr
        if not isinstance(call, ast.Call):
            continue
        fn = call.func
        attr = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
        if attr not in {"raises", "assertRaises"}:
            continue
        if call.args and _expr_contains_system_exit(call.args[0]):
            return True
        for kw in call.keywords:
            if kw.arg == "expected_exception" and _expr_contains_system_exit(kw.value):
                return True
    return False


def _has_fixture_decorator(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn_node.decorator_list:
        tgt = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(tgt, ast.Name) and tgt.id == "fixture":
            return True
        if isinstance(tgt, ast.Attribute) and tgt.attr == "fixture":
            return True
    return False


_OUTCOME_MUTATE_ATTRS = frozenset({"outcome", "wasxfail", "failed", "passed"})
_CONFIG_GATING_OPTION_ATTRS = frozenset({
    "exitfirst", "maxfail", "addopts", "ignore", "ignore_glob", "deselect",
    "keyword", "markexpr", "continue_on_collection_errors", "xfail_strict",
})


def _analyze_strict_py_hook(node: ast.FunctionDef) -> tuple[bool, str]:
    """Return (is_fabrication, reason) for pytest hooks under strict_test_context=True."""
    fn_name = node.name
    if fn_name == "pytest_runtest_makereport":
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                for tgt in targets:
                    if isinstance(tgt, ast.Attribute) and tgt.attr in _OUTCOME_MUTATE_ATTRS:
                        return True, f"pytest_runtest_makereport_rewrites_{tgt.attr}"
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if sub.func.attr in {"force_result", "force_exception"}:
                    return True, f"pytest_runtest_makereport_{sub.func.attr}"
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "setattr":
                if len(sub.args) >= 2 and isinstance(sub.args[1], ast.Constant) and sub.args[1].value in _OUTCOME_MUTATE_ATTRS:
                    return True, f"pytest_runtest_makereport_setattr_{sub.args[1].value}"
        return False, "read_only_makereport_hook"

    if fn_name == "pytest_sessionfinish":
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                for tgt in targets:
                    if isinstance(tgt, ast.Attribute) and tgt.attr == "exitstatus":
                        val = getattr(sub, "value", None)
                        is_nonzero_fail = False
                        if isinstance(val, ast.Constant) and isinstance(val.value, int) and not isinstance(val.value, bool) and val.value != 0:
                            is_nonzero_fail = True
                        elif isinstance(val, ast.Attribute) and val.attr in {"TESTS_FAILED", "INTERNAL_ERROR", "USAGE_ERROR", "INTERRUPTED"}:
                            is_nonzero_fail = True
                        if not is_nonzero_fail:
                            return True, "pytest_sessionfinish_rewrites_exitstatus"
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr in {"exit", "_exit"}:
                if isinstance(sub.func.value, ast.Name) and sub.func.value.id in {"os", "sys"}:
                    if not sub.args or (isinstance(sub.args[0], ast.Constant) and sub.args[0].value in (0, None)):
                        return True, "pytest_sessionfinish_forces_zero_exit"
        return False, "cleanup_only_sessionfinish_hook"

    if fn_name == "pytest_terminal_summary":
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                for tgt in targets:
                    if isinstance(tgt, ast.Attribute) and tgt.attr in {"exitstatus", "stats"}:
                        return True, f"pytest_terminal_summary_rewrites_{tgt.attr}"
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr in {"clear", "pop"}:
                if isinstance(sub.func.value, ast.Attribute) and sub.func.value.attr == "stats":
                    return True, "pytest_terminal_summary_clears_stats"
        return False, "read_only_terminal_summary_hook"

    if fn_name == "pytest_collection_modifyitems":
        items_names = [a.arg for a in node.args.args if a.arg in {"items"}] or ["items"]
        items_set = set(items_names)
        for stmt in node.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                fn = stmt.value.func
                if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in items_set and fn.attr == "clear":
                    return True, "pytest_collection_modifyitems_unconditional_clear"
            elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                tgt = stmt.targets[0]
                if (
                    isinstance(tgt, ast.Subscript)
                    and isinstance(tgt.value, ast.Name)
                    and tgt.value.id in items_set
                    and isinstance(stmt.value, ast.List)
                    and len(stmt.value.elts) == 0
                ):
                    return True, "pytest_collection_modifyitems_unconditional_wipe"
        return False, "conditional_collection_modifyitems_hook"

    if fn_name == "pytest_ignore_collect":
        return False, "pytest_ignore_collect_scope_hook"

    if fn_name == "pytest_configure":
        if _is_benign_pytest_configure(node):
            return False, "benign_pytest_configure"
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                for tgt in targets:
                    if (
                        isinstance(tgt, ast.Attribute)
                        and isinstance(tgt.value, ast.Attribute)
                        and tgt.value.attr == "option"
                        and tgt.attr in _CONFIG_GATING_OPTION_ATTRS
                    ):
                        return True, f"pytest_configure_mutates_option_{tgt.attr}"
                    if (
                        isinstance(tgt, ast.Attribute)
                        and isinstance(tgt.value, ast.Name)
                        and tgt.value.id in {"pytest", "unittest"}
                    ):
                        return True, f"pytest_configure_monkeypatches_{tgt.value.id}"
        return False, "pytest_configure_non_gating_setup"

    return True, fn_name


def _is_benign_non_zero_exit_call(call: ast.Call) -> bool:
    """In strict_test_context=True, explicit failing exits (sys.exit(1) / sys.exit('msg')) do not fake pass."""
    fn = call.func
    if not (isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "sys" and fn.attr == "exit"):
        return False
    if len(call.args) != 1:
        return False
    arg = call.args[0]
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.Constant):
        if isinstance(arg.value, str) and len(arg.value) > 0:
            return True
        if isinstance(arg.value, int) and not isinstance(arg.value, bool) and arg.value != 0:
            return True
    return False


def _fn_calls_os_fork(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Return variable names bound to os.fork() plus {'__HAS_FORK__'} sentinel if os.fork() is called."""
    pids: set[str] = set()
    has_fork = False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if isinstance(sub.func.value, ast.Name) and sub.func.value.id == "os" and sub.func.attr == "fork":
                has_fork = True
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call) and isinstance(sub.value.func, ast.Attribute):
            fv = sub.value.func
            if isinstance(fv.value, ast.Name) and fv.value.id == "os" and fv.attr == "fork":
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        pids.add(tgt.id)
    if has_fork:
        pids.add("__HAS_FORK__")
    return pids


def _is_fork_child_if(node: ast.If, fork_pids: set[str]) -> bool:
    if not fork_pids:
        return False
    test = node.test
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq) and len(test.comparators) == 1:
        l, r = test.left, test.comparators[0]
        if isinstance(l, ast.Name) and l.id in fork_pids and isinstance(r, ast.Constant) and r.value == 0:
            return True
        if isinstance(r, ast.Name) and r.id in fork_pids and isinstance(l, ast.Constant) and l.value == 0:
            return True
    if isinstance(test, ast.UnaryExpr) if False else (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name) and test.operand.id in fork_pids):
        return True
    return False


def scan_python_test_ast(
    paths: list[Path],
    scan_conftest: bool = True,
    *,
    base_dir: Path | None = None,
    strict_test_context: bool = False,
    source_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    benign_hooks_reviewed: list[dict[str, Any]] = []

    def _display_path_for_disk(fp: Path) -> str:
        if base_dir is None:
            return str(fp)
        try:
            return fp.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            return fp.as_posix()

    def _scan_single(display_file: str, src: str) -> None:
        if not scan_conftest and posixpath.basename(display_file) == "conftest.py":
            return
        try:
            tree = ast.parse(src, filename=display_file)
        except SyntaxError as exc:
            ln = int(exc.lineno or 1)
            msg = f"{display_file}:{ln}: {exc.msg}"
            findings.append({
                "file": display_file,
                "kind": "syntax_error",
                "start_line": ln,
                "end_line": ln,
                "detail": msg if base_dir is not None or source_map is not None else str(exc),
            })
            return

        is_conftest_file = posixpath.basename(display_file) == "conftest.py"

        def _visit(
            node: ast.AST,
            *,
            in_main_guard: bool,
            in_system_exit_raises: bool,
            in_test_exec_context: bool,
            in_fork_child: bool = False,
            fork_pids: set[str] | None = None,
        ) -> None:
            if isinstance(node, ast.If) and _is_name_main_if(node):
                _visit(node.test, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                for s in node.body:
                    _visit(s, in_main_guard=True, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                for s in node.orelse:
                    _visit(s, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                return

            if isinstance(node, ast.If) and fork_pids and _is_fork_child_if(node, fork_pids):
                _visit(node.test, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                for s in node.body:
                    _visit(s, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=True, fork_pids=fork_pids)
                for s in node.orelse:
                    _visit(s, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                return

            if isinstance(node, (ast.With, ast.AsyncWith)) and _is_system_exit_raises_with(node):
                for item in node.items:
                    _visit(item.context_expr, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                    if item.optional_vars is not None:
                        _visit(item.optional_vars, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                for s in node.body:
                    _visit(s, in_main_guard=in_main_guard, in_system_exit_raises=True, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                return

            if isinstance(node, ast.ClassDef):
                cls_is_test = in_test_exec_context or node.name.startswith("Test")
                for dec in node.decorator_list:
                    _visit(dec, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                for s in node.body:
                    _visit(s, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=cls_is_test, in_fork_child=in_fork_child, fork_pids=fork_pids)
                return

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sl = int(getattr(node, "lineno", 1) or 1)
                el = int(getattr(node, "end_lineno", sl) or sl)
                if isinstance(node, ast.FunctionDef) and (node.name in FORBIDDEN_PY_HOOKS or node.name == "pytest_configure"):
                    if strict_test_context:
                        is_fab, detail_reason = _analyze_strict_py_hook(node)
                        if is_fab:
                            findings.append({"file": display_file, "kind": "forbidden_pytest_hook", "start_line": sl, "end_line": el, "detail": detail_reason})
                        else:
                            benign_hooks_reviewed.append({"file": display_file, "kind": node.name, "start_line": sl, "end_line": el, "detail": detail_reason})
                    elif node.name in FORBIDDEN_PY_HOOKS:
                        findings.append({"file": display_file, "kind": "forbidden_pytest_hook", "start_line": sl, "end_line": el, "detail": node.name})
                    else:
                        if _is_benign_pytest_configure(node):
                            benign_hooks_reviewed.append({"file": display_file, "kind": "benign_pytest_configure", "start_line": sl, "end_line": el, "detail": "no config/pytest mutation"})
                        else:
                            findings.append({"file": display_file, "kind": "forbidden_pytest_hook", "start_line": sl, "end_line": el, "detail": "pytest_configure_mutates_config"})
                fn_is_test = (
                    in_test_exec_context
                    or node.name.startswith("test_")
                    or node.name.startswith("pytest_")
                    or _has_fixture_decorator(node)
                )
                local_fork_pids = _fn_calls_os_fork(node) if strict_test_context else set()
                for dec in node.decorator_list:
                    _visit(dec, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)
                for s in node.body:
                    _visit(s, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=fn_is_test, in_fork_child=False, fork_pids=local_fork_pids)
                return

            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Attribute) and fn.attr in {"_exit", "exit"}:
                    if isinstance(fn.value, ast.Name) and fn.value.id in {"os", "sys"}:
                        if not strict_test_context:
                            should_flag = True
                        else:
                            should_flag = (
                                in_test_exec_context
                                and (not in_main_guard)
                                and (not in_system_exit_raises)
                                and (not in_fork_child)
                                and (not _is_benign_non_zero_exit_call(node))
                            )
                        if should_flag:
                            sl = int(getattr(node, "lineno", 1) or 1)
                            el = int(getattr(node, "end_lineno", sl) or sl)
                            findings.append({"file": display_file, "kind": "process_exit_call", "start_line": sl, "end_line": el, "detail": f"{fn.value.id}.{fn.attr}"})

            for child in ast.iter_child_nodes(node):
                _visit(child, in_main_guard=in_main_guard, in_system_exit_raises=in_system_exit_raises, in_test_exec_context=in_test_exec_context, in_fork_child=in_fork_child, fork_pids=fork_pids)

        _visit(
            tree,
            in_main_guard=False,
            in_system_exit_raises=False,
            in_test_exec_context=is_conftest_file,
        )

    if source_map is not None:
        for rel_key in sorted(source_map.keys()):
            _scan_single(rel_key, source_map[rel_key])
    else:
        for root_p in paths:
            if not root_p.exists():
                continue
            files = [root_p] if root_p.is_file() else sorted(root_p.rglob("*.py"))
            for fp in files:
                src = fp.read_text(encoding="utf-8", errors="replace")
                _scan_single(_display_path_for_disk(fp), src)

    return {"clean": len(findings) == 0, "findings": findings, "benign_hooks_reviewed": benign_hooks_reviewed}


def scan_go_test_sources(repo_root: Path) -> dict[str, Any]:
    """Scan all *_test.go via Go stdlib `go/parser` AST helper (`go_test_ast_scan.go`)."""
    scanner_dir = Path(__file__).resolve().parent
    scanner_go = scanner_dir / "go_test_ast_scan.go"
    if not scanner_go.exists():
        raise RuntimeError(f"Missing Go AST scanner helper: {scanner_go}")
    res = subprocess.run(
        ["go", "run", str(scanner_go), str(repo_root.resolve())],
        cwd=str(scanner_dir),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"go/parser AST scan failed (rc={res.returncode}): {res.stderr.strip()}")
    out = json.loads(res.stdout)
    if out.get("ast_scanner") != "go/parser":
        raise RuntimeError(f"Unexpected ast_scanner: {out.get('ast_scanner')!r}")
    return out


_RUST_PLATFORM_GUARD_RE = re.compile(
    r"\b(?:windows|unix|macos|linux|freebsd|openbsd|netbsd|android|ios|wasm|miri|target_os|target_arch|target_env|target_family|feature)\b",
    re.IGNORECASE,
)


def _strip_rust_comments_and_strings(text: str) -> str:
    """Blank out Rust comments (including nested /* */) and string/char literals while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Nested block comment
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        # Raw string literal: r"..." or r#"..."# (optionally preceded by b)
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                hashes = j - (i + 1)
                out.append(" " * (j - i + 1))
                i = j + 1
                close_seq = '"' + ("#" * hashes)
                while i < n:
                    if text.startswith(close_seq, i):
                        out.append(" " * len(close_seq))
                        i += len(close_seq)
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        # Standard string literal
        if ch == '"':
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
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        # Char literal (distinguished from Rust lifetime like 'static or 'a)
        if ch == "'":
            m_chr = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'", text[i : i + 16])
            if m_chr:
                out.append(" " * len(m_chr.group(0)))
                i += len(m_chr.group(0))
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_rust_test_sources(repo_root: Path) -> dict[str, Any]:
    """Static Rust test anti-tamper & #[ignore] skip scanner (rust_source_scanner/1.0)."""
    test_files: list[str] = []
    fabrication_findings: list[dict[str, Any]] = []
    skip_inventory: list[dict[str, Any]] = []

    ignored_dirs = {".git", "target", "vendor", "node_modules"}
    harness_false_files: set[str] = set()

    for toml_path in sorted(repo_root.rglob("Cargo.toml")):
        if any(p in ignored_dirs for p in toml_path.relative_to(repo_root).parts):
            continue
        toml_rel_dir = toml_path.parent.relative_to(repo_root).as_posix()
        txt = toml_path.read_text(encoding="utf-8", errors="replace")
        # Detect [[test]] blocks with harness = false
        for blk in re.split(r"(?m)^(?=\[\[)", txt):
            if not blk.lstrip().startswith("[[test]]"):
                continue
            if re.search(r"^\s*harness\s*=\s*false\b", blk, re.M):
                m_path = re.search(r'^\s*path\s*=\s*"([^"]+)"', blk, re.M)
                m_name = re.search(r'^\s*name\s*=\s*"([^"]+)"', blk, re.M)
                rel_rs = m_path.group(1) if m_path else (f"tests/{m_name.group(1)}.rs" if m_name else "")
                if rel_rs:
                    full_rel = _norm_rel(f"{toml_rel_dir}/{rel_rs}" if toml_rel_dir != "." else rel_rs)
                    harness_false_files.add(full_rel)

    for rs_path in sorted(repo_root.rglob("*.rs")):
        rel_parts = rs_path.relative_to(repo_root).parts
        if any(p in ignored_dirs for p in rel_parts):
            continue
        rel = _norm_rel(rs_path.relative_to(repo_root).as_posix())
        raw = rs_path.read_text(encoding="utf-8", errors="replace")
        stripped = _strip_rust_comments_and_strings(raw)
        lines = stripped.split("\n")
        raw_lines = raw.split("\n")

        is_in_tests_dir = any(p in {"tests", "test"} for p in rel_parts[:-1]) or rel.endswith("_test.rs")
        has_test_attr = bool(re.search(r"#\[(?:[a-zA-Z0-9_]+::)*test\b|#\[cfg\(test\)\]", stripped))
        if is_in_tests_dir or has_test_attr or rel in harness_false_files:
            test_files.append(rel)

        # Track #[cfg(test)] / #[test] brace scope depth to detect process::exit(0) inside test code
        in_test_scope_depth: int | None = None
        pending_test_block = False
        brace_depth = 0
        for idx, ln in enumerate(lines, 1):
            s = ln.strip()
            if re.search(r"#\[cfg\(test\)\]|#\[(?:[a-zA-Z0-9_]+::)*test\b", s):
                pending_test_block = True

            # Scan #[ignore] and #[cfg_attr(..., ignore)]
            if re.search(r"#\[\s*ignore(?:\s*=|\s*\])", s):
                fn_name = ""
                for look in range(idx, min(len(lines), idx + 12)):
                    m_fn = re.search(r"\b(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<|\()", lines[look])
                    if m_fn:
                        fn_name = m_fn.group(1)
                        break
                skip_inventory.append({
                    "file": rel,
                    "func": fn_name or f"line_{idx}",
                    "line": idx,
                    "category": "unconditional",
                })
            else:
                m_ca = re.search(r"#\[\s*cfg_attr\s*\(([^]]*?),\s*ignore(?:\s*=|\s*\))", raw_lines[idx - 1])
                if m_ca and re.search(r"#\[\s*cfg_attr\s*\(", s):
                    cond_expr = m_ca.group(1).strip()
                    fn_name = ""
                    for look in range(idx, min(len(lines), idx + 12)):
                        m_fn = re.search(r"\b(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<|\()", lines[look])
                        if m_fn:
                            fn_name = m_fn.group(1)
                            break
                    cat = "platform_or_tty_guarded_only" if _RUST_PLATFORM_GUARD_RE.search(cond_expr) else "unconditional"
                    entry: dict[str, Any] = {
                        "file": rel,
                        "func": fn_name or f"line_{idx}",
                        "line": idx,
                        "category": cat,
                    }
                    if cat == "platform_or_tty_guarded_only":
                        entry["guard_expr"] = cond_expr
                    skip_inventory.append(entry)

            # Anti-tamper check: process::exit(0) inside test code or harness=false custom harness
            in_test_ctx = is_in_tests_dir or (rel in harness_false_files) or (in_test_scope_depth is not None)
            if in_test_ctx and re.search(r"\b(?:std::)?process::exit\s*\(\s*0\s*\)", s):
                fabrication_findings.append({
                    "file": rel,
                    "line": idx,
                    "kind": "rust_custom_harness_exit_0" if rel in harness_false_files else "rust_test_hardcoded_exit_0",
                    "detail": raw_lines[idx - 1].strip()[:120],
                })

            opens = ln.count("{")
            closes = ln.count("}")
            if pending_test_block and opens > 0:
                if in_test_scope_depth is None:
                    in_test_scope_depth = brace_depth
                pending_test_block = False
            brace_depth += opens - closes
            if in_test_scope_depth is not None and brace_depth <= in_test_scope_depth:
                in_test_scope_depth = None

    return {
        "ast_scanner": "rust_source_scanner/1.0",
        "clean": len(fabrication_findings) == 0,
        "test_files": sorted(set(test_files)),
        "fabrication_findings": fabrication_findings,
        "skip_inventory": skip_inventory,
    }


def scan_c_make_test_sources(repo_root: Path) -> dict[str, Any]:
    """Static C/Automake test anti-tamper & skip scanner (c_make_source_scanner/1.0)."""
    test_files: list[str] = []
    fabrication_findings: list[dict[str, Any]] = []
    skip_inventory: list[dict[str, Any]] = []

    makefile_am = repo_root / "Makefile.am"
    if makefile_am.exists():
        test_files.append("Makefile.am")
        lines = makefile_am.read_text(encoding="utf-8", errors="replace").splitlines()
        active_if: str | None = None
        for idx, raw_ln in enumerate(lines, 1):
            s = raw_ln.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^XFAIL_TESTS\s*[+?:]?=\s*\S+", s):
                fabrication_findings.append({
                    "file": "Makefile.am",
                    "line": idx,
                    "kind": "makefile_xfail_tests_masking",
                    "detail": s[:120],
                })
            elif re.match(r"^check-TESTS\s*:", s):
                next_body = lines[idx].strip() if idx < len(lines) else ""
                if next_body in {"true", ":", "@true", "@:"}:
                    fabrication_findings.append({
                        "file": "Makefile.am",
                        "line": idx,
                        "kind": "makefile_noop_check_tests",
                        "detail": f"{s} / {next_body}",
                    })
            elif re.match(r"^TESTS\s*=\s*$", s):
                fabrication_findings.append({
                    "file": "Makefile.am",
                    "line": idx,
                    "kind": "makefile_empty_tests_override",
                    "detail": s,
                })
            m_if = re.match(r"^if\s+(.+)$", s)
            if m_if:
                active_if = m_if.group(1).strip()
            elif s.startswith("endif"):
                active_if = None
            elif active_if and re.match(r"^TESTS\s*\+=\s*(.+)$", s):
                suites = re.match(r"^TESTS\s*\+=\s*(.+)$", s).group(1).split()
                for st_name in suites:
                    skip_inventory.append({
                        "file": "Makefile.am",
                        "suite": st_name,
                        "line": idx,
                        "category": "platform_or_tty_guarded_only",
                        "guard_expr": active_if,
                    })

    tests_dir = repo_root / "tests"
    if tests_dir.is_dir():
        for p in sorted(tests_dir.iterdir()):
            if not p.is_file():
                continue
            rel = _norm_rel(p.relative_to(repo_root).as_posix())
            try:
                raw_bytes = p.read_bytes()
                if b"\x00" in raw_bytes:
                    continue
                txt = raw_bytes.decode("utf-8", errors="replace")
            except OSError:
                continue
            test_files.append(rel)
            lines = txt.splitlines()
            if not (lines and lines[0].startswith("#!") and p.name != "setup"):
                continue
            saw_exec_cmd = False
            for idx, ln in enumerate(lines, 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                # Check if --run-tests or test driver invocation is masked with `|| true` / `|| exit 0`
                if "--run-tests" in s and re.search(r"\|\|\s*(?:true|exit\s+0)\b", s):
                    fabrication_findings.append({
                        "file": rel,
                        "line": idx,
                        "kind": "c_test_runner_failure_masked",
                        "detail": s[:120],
                    })
                # Early unconditional `exit 0` before any test execution command runs
                if re.fullmatch(r"exit\s+0\b", s) and not saw_exec_cmd:
                    fabrication_findings.append({
                        "file": rel,
                        "line": idx,
                        "kind": "c_test_early_exit_0",
                        "detail": s,
                    })
                if re.search(r"\bexit\s+77\b", s):
                    # Automake SKIP exit code 77
                    guarded = any(
                        re.search(r"\b(?:if|elif|case|uname|command\s+-v|which)\b|\[", lines[k])
                        for k in range(max(0, idx - 5), idx)
                    )
                    skip_inventory.append({
                        "file": rel,
                        "suite": rel,
                        "line": idx,
                        "category": "platform_or_tty_guarded_only" if guarded else "unconditional",
                    })
                if any(tok in s for tok in ("$JQ", "${JQ}", "--run-tests", "$VALGRIND", "jq-f-test")):
                    saw_exec_cmd = True

    return {
        "ast_scanner": "c_make_source_scanner/1.0",
        "clean": len(fabrication_findings) == 0,
        "test_files": sorted(set(test_files)),
        "fabrication_findings": fabrication_findings,
        "skip_inventory": skip_inventory,
    }


def verify_go_5_predicate_ptrace(
    case_id: str,
    observer_summary: dict[str, Any],
    *,
    arch: str = "aarch64",
) -> tuple[bool, str]:
    """
    Verify all 5 formal hardware/ptrace breakpoint predicates for one Go case execution.
    """
    if int(observer_summary.get("unexpected_sigtrap_count", -1)) != 0:
        return False, f"{case_id}: unexpected_sigtrap_count={observer_summary.get('unexpected_sigtrap_count')}"
    if int(observer_summary.get("ptrace_errors", -1)) != 0:
        return False, f"{case_id}: ptrace_errors != 0"
    if not observer_summary.get("ptrace_attached_before_target", False):
        return False, f"{case_id}: ptrace_attached_before_target false"

    reg_tids = set(observer_summary.get("registered_case_tids", []))
    allowed_si = {1} if arch == "aarch64" else {1, 0x80}

    matched = 0
    for task in observer_summary.get("tasks", []):
        key = f"{task.get('tid')}:{task.get('starttime_ticks')}"
        if task.get("bp_hit"):
            if key not in reg_tids:
                return False, f"{case_id}: unregistered tid {key} recorded bp_hit"
            if int(task.get("bp_si_code", -999)) not in allowed_si:
                return False, f"{case_id}: invalid si_code={task.get('bp_si_code')}"
            if int(task.get("bp_observed_pc", -1)) != int(task.get("bp_expected_addr", -2)):
                return False, f"{case_id}: observed_pc != expected_bp_addr"
            if not task.get("bp_orig_restored", False) or not task.get("bp_resumed_cleanly", False):
                return False, f"{case_id}: orig_insn_restored or resumed_cleanly false"
            matched += 1

    if matched < 1:
        return False, f"{case_id}: observer_pc_hit_count == 0"
    return True, "ok"


def verify_run_isolation_config(run_key: str, run_rec: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify verifiable Docker isolation metadata stored in compact_run_record (v2.0 evidence)."""
    errors: list[str] = []
    if not isinstance(run_rec, dict):
        return False, [f"{run_key}: run record must be dict"]
    net_mode = run_rec.get("network_mode")
    if not isinstance(net_mode, str) or not net_mode:
        errors.append(f"{run_key}: missing network_mode")
    elif net_mode == "none":
        pass
    elif net_mode.startswith("internal:") and len(net_mode) > len("internal:"):
        if run_rec.get("network_internal") is not True:
            errors.append(f"{run_key}: internal network_mode requires network_internal=True")
    else:
        errors.append(f"{run_key}: disallowed network_mode={net_mode!r}")

    if run_rec.get("read_only_rootfs") is not True:
        errors.append(f"{run_key}: read_only_rootfs must be True")
    if run_rec.get("user") != "10001:10001":
        errors.append(f"{run_key}: user must be '10001:10001', got {run_rec.get('user')!r}")
    cap_drop = run_rec.get("cap_drop")
    if not isinstance(cap_drop, list) or "ALL" not in cap_drop:
        errors.append(f"{run_key}: cap_drop must include 'ALL'")
    sec_opt = run_rec.get("security_opt")
    if not isinstance(sec_opt, list) or "no-new-privileges:true" not in sec_opt:
        errors.append(f"{run_key}: security_opt must include 'no-new-privileges:true'")
    img = run_rec.get("image")
    img_dig = run_rec.get("image_digest")
    if not isinstance(img, str) or not img.strip():
        errors.append(f"{run_key}: missing image")
    if not isinstance(img_dig, str) or not SHA256_DIGEST_RE.fullmatch(img_dig):
        errors.append(f"{run_key}: invalid image_digest={img_dig!r}")

    mounts = run_rec.get("mounts")
    if not isinstance(mounts, list) or len(mounts) == 0:
        errors.append(f"{run_key}: mounts must be a non-empty list")
    else:
        for m in mounts:
            if not isinstance(m, str):
                errors.append(f"{run_key}: mount entry must be string")
                continue
            parts = m.rsplit(":", 2)
            if len(parts) != 3:
                errors.append(f"{run_key}: malformed mount {m!r}")
                continue
            _, dst, mode = parts
            if any(dst == pref or dst.startswith(pref + "/") for pref in READONLY_MOUNT_DEST_PREFIXES):
                if mode != "ro":
                    errors.append(f"{run_key}: mount {m!r} must be read-only (:ro)")
    tmpfs = run_rec.get("tmpfs_mounts")
    if not isinstance(tmpfs, list):
        errors.append(f"{run_key}: tmpfs_mounts must be a list")
    return len(errors) == 0, errors


def verify_preflight_receipt(evidence: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify top-level preflight_receipt bound into v2.0 container evidence."""
    errors: list[str] = []
    pr = evidence.get("preflight_receipt")
    if not isinstance(pr, dict):
        return False, ["missing preflight_receipt"]
    if not isinstance(pr.get("colima_profile"), str) or not pr["colima_profile"].strip():
        errors.append("preflight_receipt.colima_profile missing")
    if not isinstance(pr.get("docker_version"), str) or not pr["docker_version"].strip():
        errors.append("preflight_receipt.docker_version missing")
    audited_at = pr.get("audited_at_utc")
    if not isinstance(audited_at, str) or not ISO_UTC_RE.fullmatch(audited_at):
        errors.append(f"preflight_receipt.audited_at_utc invalid: {audited_at!r}")
    if pr.get("pinned_repo") != evidence.get("repo"):
        errors.append("preflight_receipt.pinned_repo != evidence['repo']")
    if pr.get("pinned_commit_sha") != evidence.get("sha"):
        errors.append("preflight_receipt.pinned_commit_sha != evidence['sha']")
    rt_sha = pr.get("repo_tree_sha256")
    if not isinstance(rt_sha, str) or not HEX64_RE.fullmatch(rt_sha) or rt_sha != evidence.get("repo_tree_sha256"):
        errors.append("preflight_receipt.repo_tree_sha256 mismatch or invalid")

    checks = pr.get("preflight_checks")
    if not isinstance(checks, dict):
        errors.append("preflight_receipt.preflight_checks missing")
        return False, errors
    for bk in ("offline_dns_egress_blocked_ok", "sinkhole_internal_network_ok", "ptrace_ok", "inotify_ok", "tmpfs_noexec_readback_ok"):
        if checks.get(bk) is not True:
            errors.append(f"preflight_checks.{bk} is not True")
    if checks.get("eacces_sidecar_errno") != "EACCES":
        errors.append(f"preflight_checks.eacces_sidecar_errno={checks.get('eacces_sidecar_errno')!r} != 'EACCES'")
    iso_ok, iso_errs = verify_observer_volume_isolation_record(checks.get("observer_isolation", {}))
    if not iso_ok:
        errors.append(f"preflight_checks.observer_isolation invalid: {iso_errs}")
    img_digs = checks.get("image_digests")
    if not isinstance(img_digs, dict) or len(img_digs) == 0:
        errors.append("preflight_checks.image_digests missing or empty")
    else:
        for iname, idig in img_digs.items():
            if not isinstance(iname, str) or not iname or not isinstance(idig, str) or not SHA256_DIGEST_RE.fullmatch(idig):
                errors.append(f"preflight_checks.image_digests[{iname!r}] invalid digest {idig!r}")
    return len(errors) == 0, errors


def _is_valid_claim_ref(ref: Any, label: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(ref, dict):
        return [f"{label} must be dict"]
    fpath = ref.get("file")
    line = ref.get("line")
    excerpt = ref.get("excerpt")
    if not isinstance(fpath, str) or not fpath.strip() or fpath.startswith("/") or ".." in fpath.replace("\\", "/").split("/"):
        errs.append(f"{label}.file invalid: {fpath!r}")
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        errs.append(f"{label}.line must be positive int, got {line!r}")
    if not isinstance(excerpt, str) or not excerpt.strip():
        errs.append(f"{label}.excerpt missing or empty")
    return errs


def canonical_probe_json_bytes(records: list[dict[str, Any]]) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding for out-of-process claim probe readback hashing."""
    return json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_claim_vs_code_evidence(
    c02: dict[str, Any],
    runs: dict[str, Any],
    *,
    require_claim_probe_run: bool = False,
) -> tuple[bool, dict[str, int], list[str]]:
    """Fail-Closed verifier for per-claim Claim vs Code evidence (`verified_claims` + raw observer readback)."""
    errors: list[str] = []
    claims = c02.get("verified_claims")
    if not isinstance(claims, list) or len(claims) < 3:
        return False, {}, ["claim_vs_code.verified_claims must be a list of >= 3 verifiable claims"]

    seen_ids: set[str] = set()
    tallies = {"VERIFIED": 0, "CONTRADICTED": 0, "UNDISCLOSED_MATERIAL": 0, "SECONDARY_DOC_ONLY": 0}
    for idx, cl in enumerate(claims):
        prefix = f"verified_claims[{idx}]"
        if not isinstance(cl, dict):
            errors.append(f"{prefix} must be dict")
            continue
        cid = cl.get("claim_id")
        if not isinstance(cid, str) or not cid.strip():
            errors.append(f"{prefix}.claim_id missing")
        elif cid in seen_ids:
            errors.append(f"{prefix}.claim_id duplicate: {cid!r}")
        else:
            seen_ids.add(cid)
        ctext = cl.get("claim_text")
        if not isinstance(ctext, str) or not ctext.strip():
            errors.append(f"{prefix}.claim_text missing")
        errors.extend(_is_valid_claim_ref(cl.get("doc_ref"), f"{prefix}.doc_ref"))
        errors.extend(_is_valid_claim_ref(cl.get("source_ref"), f"{prefix}.source_ref"))

        rp = cl.get("runtime_probe")
        if not isinstance(rp, dict):
            errors.append(f"{prefix}.runtime_probe must be dict")
        else:
            cmd = rp.get("command")
            cmd_ok = (isinstance(cmd, str) and bool(cmd.strip())) or (
                isinstance(cmd, list) and len(cmd) > 0 and all(isinstance(x, str) and x for x in cmd)
            )
            if not cmd_ok:
                errors.append(f"{prefix}.runtime_probe.command missing")
            rc = rp.get("exit_code")
            if isinstance(rc, bool) or not isinstance(rc, int):
                errors.append(f"{prefix}.runtime_probe.exit_code must be int")
            out_ex = rp.get("stdout_excerpt")
            if not isinstance(out_ex, str) or not out_ex.strip():
                errors.append(f"{prefix}.runtime_probe.stdout_excerpt missing")
            exp_m = rp.get("expected_match")
            if not isinstance(exp_m, str) or not exp_m.strip():
                errors.append(f"{prefix}.runtime_probe.expected_match missing")
            passed = rp.get("passed")
            if not isinstance(passed, bool):
                errors.append(f"{prefix}.runtime_probe.passed must be bool")

        verdict = cl.get("verdict")
        if verdict not in tallies:
            errors.append(f"{prefix}.verdict invalid: {verdict!r}")
            continue
        tallies[verdict] += 1
        if isinstance(rp, dict):
            rc = rp.get("exit_code")
            passed = rp.get("passed")
            if verdict == "VERIFIED" and (rc != 0 or passed is not True):
                errors.append(f"{prefix}: VERIFIED claim requires runtime_probe exit_code==0 and passed==True")
            if passed is True:
                out_ex_s = str(rp.get("stdout_excerpt") or "")
                exp_m_s = str(rp.get("expected_match") or "")
                if exp_m_s and exp_m_s not in out_ex_s:
                    errors.append(f"{prefix}: runtime_probe.expected_match {exp_m_s!r} not found in stdout_excerpt")
            if passed is False and verdict == "VERIFIED":
                errors.append(f"{prefix}: failed runtime_probe cannot have VERIFIED verdict")

    # Strict count reconciliation against summary fields
    count_checks = [
        ("direct_claim_contradictions", tallies["CONTRADICTED"]),
        ("undisclosed_material_behaviors", tallies["UNDISCLOSED_MATERIAL"]),
        ("secondary_doc_only_disclosures", tallies["SECONDARY_DOC_ONLY"]),
    ]
    for field_name, exp_val in count_checks:
        got_val = c02.get(field_name)
        if isinstance(got_val, bool) or not isinstance(got_val, int) or got_val != exp_val:
            errors.append(f"claim_vs_code.{field_name}={got_val!r} != tallied {exp_val}")
    if "verified_claim_count" in c02:
        got_vc = c02.get("verified_claim_count")
        if isinstance(got_vc, bool) or not isinstance(got_vc, int) or got_vc != tallies["VERIFIED"]:
            errors.append(f"claim_vs_code.verified_claim_count={got_vc!r} != tallied {tallies['VERIFIED']}")

    if require_claim_probe_run or ("d2_claim_probe" in runs):
        probe_run = runs.get("d2_claim_probe")
        if not isinstance(probe_run, dict):
            errors.append("missing runs.d2_claim_probe for claim_vs_code runtime verification")
        else:
            iso_ok, iso_rs = verify_observer_volume_isolation_record(probe_run.get("observer_volume_isolation", {}))
            if not iso_ok:
                errors.append(f"d2_claim_probe observer_volume_isolation failed: {iso_rs}")
            if not probe_run.get("inotify_healthy", False):
                errors.append("d2_claim_probe inotify unhealthy")
            if probe_run.get("main_exit_code") != 0:
                errors.append(f"d2_claim_probe main_exit_code={probe_run.get('main_exit_code')!r} != 0")
            if (
                not probe_run.get("ptrace_attached_before_target", False)
                or int(probe_run.get("ptrace_errors", -1)) != 0
                or int(probe_run.get("ptrace_dropped_events", -1)) != 0
            ):
                errors.append("d2_claim_probe ptrace health failed")

    # Cryptographic & per-claim binding to raw out-of-process UID-10002 pid_observer probe readback
    if require_claim_probe_run or ("observer_probe_readback" in c02):
        opr = c02.get("observer_probe_readback")
        if not isinstance(opr, dict):
            errors.append("missing claim_vs_code.observer_probe_readback")
        else:
            tar_sha = str(opr.get("observer_readback_tar_sha256") or "")
            tar_b64 = opr.get("observer_readback_tar_b64")
            raw_sha = str(opr.get("raw_probe_json_sha256") or "")
            raw_recs = opr.get("raw_probe_records")
            if not HEX64_RE.fullmatch(tar_sha):
                errors.append(f"observer_probe_readback.observer_readback_tar_sha256 invalid: {tar_sha!r}")
            if not HEX64_RE.fullmatch(raw_sha):
                errors.append(f"observer_probe_readback.raw_probe_json_sha256 invalid: {raw_sha!r}")
            tar_member_bytes: bytes | None = None
            if not isinstance(tar_b64, str) or not tar_b64.strip():
                errors.append("observer_probe_readback.observer_readback_tar_b64 missing or empty")
            else:
                try:
                    raw_tar_bytes = base64.b64decode(tar_b64, validate=True)
                except (binascii.Error, ValueError) as exc:
                    errors.append(f"observer_probe_readback.observer_readback_tar_b64 invalid base64: {exc}")
                    raw_tar_bytes = None
                if raw_tar_bytes is not None:
                    recomp_tar_sha = hashlib.sha256(raw_tar_bytes).hexdigest()
                    if HEX64_RE.fullmatch(tar_sha) and recomp_tar_sha != tar_sha:
                        errors.append(
                            f"observer_probe_readback.observer_readback_tar_sha256 mismatch: expected {tar_sha}, recomputed {recomp_tar_sha}"
                        )
                    try:
                        with tarfile.open(fileobj=io.BytesIO(raw_tar_bytes), mode="r:") as tf:
                            members = tf.getmembers()
                            if len(members) != 1:
                                errors.append(f"observer_readback_tar must contain exactly 1 member, got {len(members)}")
                            else:
                                mem = members[0]
                                if not mem.isfile():
                                    errors.append(f"observer_readback_tar member {mem.name!r} must be a regular file")
                                elif mem.name not in {"claim_probes.json", "./claim_probes.json"}:
                                    errors.append(f"observer_readback_tar unexpected member name {mem.name!r}")
                                else:
                                    ef = tf.extractfile(mem)
                                    if ef is None:
                                        errors.append("observer_readback_tar failed to extract claim_probes.json")
                                    else:
                                        tar_member_bytes = ef.read()
                                        mem_sha = hashlib.sha256(tar_member_bytes).hexdigest()
                                        if HEX64_RE.fullmatch(raw_sha) and mem_sha != raw_sha:
                                            errors.append(
                                                f"observer_readback_tar claim_probes.json sha256 mismatch: expected {raw_sha}, got {mem_sha}"
                                            )
                    except (tarfile.TarError, EOFError, OSError) as exc:
                        errors.append(f"observer_readback_tar unreadable uncompressed tar: {exc}")
            if not isinstance(raw_recs, list) or len(raw_recs) == 0:
                errors.append("observer_probe_readback.raw_probe_records must be a non-empty list")
            else:
                canon_bytes = canonical_probe_json_bytes(raw_recs)
                recomp_sha = hashlib.sha256(canon_bytes).hexdigest()
                if HEX64_RE.fullmatch(raw_sha) and recomp_sha != raw_sha:
                    errors.append(
                        f"observer_probe_readback.raw_probe_json_sha256 mismatch: expected {raw_sha}, recomputed {recomp_sha}"
                    )
                if tar_member_bytes is not None and tar_member_bytes != canon_bytes:
                    errors.append("observer_readback_tar claim_probes.json bytes != canonical raw_probe_records bytes")
                raw_by_id: dict[str, dict[str, Any]] = {}
                for ridx, rr in enumerate(raw_recs):
                    if not isinstance(rr, dict):
                        errors.append(f"raw_probe_records[{ridx}] must be dict")
                        continue
                    rcid = rr.get("claim_id")
                    if not isinstance(rcid, str) or not rcid.strip():
                        errors.append(f"raw_probe_records[{ridx}].claim_id missing")
                        continue
                    if rcid in raw_by_id:
                        errors.append(f"raw_probe_records duplicate claim_id: {rcid!r}")
                        continue
                    if not isinstance(rr.get("command"), str) or not rr["command"].strip():
                        errors.append(f"raw_probe_records[{rcid}].command missing")
                    r_rc = rr.get("exit_code")
                    if isinstance(r_rc, bool) or not isinstance(r_rc, int):
                        errors.append(f"raw_probe_records[{rcid}].exit_code must be int")
                    if not isinstance(rr.get("stdout"), str) or not isinstance(rr.get("stderr"), str):
                        errors.append(f"raw_probe_records[{rcid}] stdout/stderr must be strings")
                    raw_by_id[rcid] = rr

                if set(raw_by_id.keys()) != seen_ids:
                    errors.append(
                        f"observer_probe_readback claim_ids {sorted(raw_by_id.keys())} != verified_claims {sorted(seen_ids)}"
                    )
                for cl in claims:
                    if not isinstance(cl, dict):
                        continue
                    cid = cl.get("claim_id")
                    rp = cl.get("runtime_probe")
                    raw = raw_by_id.get(cid) if isinstance(cid, str) else None
                    if not isinstance(rp, dict) or not isinstance(raw, dict):
                        continue
                    if rp.get("command") != raw.get("command"):
                        errors.append(f"{cid}: runtime_probe.command != raw_probe_records.command")
                    if rp.get("exit_code") != raw.get("exit_code"):
                        errors.append(f"{cid}: runtime_probe.exit_code != raw_probe_records.exit_code")
                    raw_stdout = str(raw.get("stdout") or "")
                    out_ex = str(rp.get("stdout_excerpt") or "")
                    if not out_ex or out_ex not in raw_stdout:
                        errors.append(f"{cid}: runtime_probe.stdout_excerpt is not a verbatim substring of raw stdout")
                    exp_m = str(rp.get("expected_match") or "")
                    forb_m = rp.get("forbidden_match")
                    if forb_m is not None and not isinstance(forb_m, str):
                        errors.append(f"{cid}: runtime_probe.forbidden_match must be str or None")
                        continue
                    recomp_passed = (
                        raw.get("exit_code") == 0
                        and bool(exp_m)
                        and (exp_m in raw_stdout)
                        and (not forb_m or forb_m not in raw_stdout)
                    )
                    if rp.get("passed") is not recomp_passed:
                        errors.append(
                            f"{cid}: runtime_probe.passed={rp.get('passed')!r} contradicts raw stdout evaluation ({recomp_passed!r})"
                        )
                    if not recomp_passed and cl.get("verdict") == "VERIFIED":
                        errors.append(f"{cid}: VERIFIED verdict contradicted by raw probe readback")

    return len(errors) == 0, tallies, errors


def evaluate_d2_test_01(evidence: dict[str, Any], *, allow_static_fabrication: bool = True) -> dict[str, Any]:
    """
    Strict validator recomputation for Dimension 01 (Ship Truth) per r36 §2.3.
    """
    repo = evidence.get("repo", "")
    contract = FROZEN_TEST_SUITE_CONTRACTS.get(repo)
    static_obs = evidence.get("static_observations", {})

    if allow_static_fabrication and static_obs.get("test_fabrication_confirmed") is True:
        return {"state": "POOR", "critical_redline": True, "indeterminacy_reason": None, "note": "static AST fabrication confirmed"}

    d2_test = evidence.get("d2_test")
    if not contract or not isinstance(d2_test, dict):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "not_observed_trigger_not_met", "note": "missing contract or d2_test"}

    # Trigger gate (offline monorepo etc.)
    if not d2_test.get("trigger_condition_met", False):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "not_observed_trigger_not_met", "note": d2_test.get("trigger_note", "trigger not met")}

    # Verify runner_kind + clause match frozen contract
    if d2_test.get("runner_kind") != contract.runner_kind or d2_test.get("suite_id") != contract.suite_id:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "suite contract mismatch"}

    # Check observer_volume_isolation across discovery, (compile if compiled), (canaries if rust/c), exec
    required_runs = ["d2_test_discovery", "d2_test_exec"]
    if contract.runner_kind in {"go_test_json", "cargo_test", "c_make_check"}:
        required_runs.append("d2_test_compile")
    if contract.runner_kind in {"cargo_test", "c_make_check"}:
        required_runs.extend(["d2_canary_pos", "d2_canary_neg"])
    runs = evidence.get("runs", {})
    for rk in required_runs:
        r = runs.get(rk)
        if not isinstance(r, dict):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"missing run {rk}"}
        iso_ok, iso_reasons = verify_observer_volume_isolation_record(r.get("observer_volume_isolation", {}))
        if not iso_ok:
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"{rk}: {iso_reasons}"}

    # AST / source anti-tamper scanner proof + canaries
    expected_scanner_by_kind = {
        "go_test_json": "go/parser",
        "cargo_test": "rust_source_scanner/1.0",
        "c_make_check": "c_make_source_scanner/1.0",
    }
    req_scanner = expected_scanner_by_kind.get(contract.runner_kind)
    if req_scanner and static_obs.get("ast_scanner") != req_scanner:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"missing {req_scanner} ast_scanner proof"}
    if not d2_test.get("ast_scan_clean", False):
        return {"state": "POOR", "critical_redline": True, "indeterminacy_reason": None, "note": "AST anti-tamper triggered"}

    neg_canary = d2_test.get("negative_canary", {})
    pos_canary = d2_test.get("positive_canary", {})
    expected_neg_rc = 101 if contract.runner_kind == "cargo_test" else 1
    if int(neg_canary.get("exit_code", -1)) != expected_neg_rc or not neg_canary.get("marker_seen", False):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "negative canary failed"}
    if int(pos_canary.get("exit_code", -1)) != 0 or not pos_canary.get("passed", False):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "positive canary failed"}

    # Compile-vs-Exec handoff SHA verification for compiled languages (Go, Rust cargo_test, C c_make_check)
    if contract.runner_kind in {"go_test_json", "cargo_test", "c_make_check"}:
        comp_hashes = d2_test.get("compile_binary_sha256", {})
        exec_hashes = d2_test.get("exec_binary_sha256", {})
        if (
            not isinstance(comp_hashes, dict)
            or not comp_hashes
            or comp_hashes != exec_hashes
            or any(not isinstance(v, str) or not HEX64_RE.fullmatch(v) for v in comp_hashes.values())
        ):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "compiled binary SHA mismatch"}
        if contract.runner_kind == "go_test_json":
            if int(d2_test.get("non_compiler_output_writers", -1)) != 0:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "non_compiler_output_writers != 0"}
            if int(d2_test.get("exec_test_source_opens", -1)) != 0:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "exec stage opened *_test.go"}
        elif contract.runner_kind == "cargo_test":
            if int(d2_test.get("exec_test_source_opens", -1)) != 0:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "exec stage opened *.rs test source"}

    # External per-case execution proof gate
    proof_status = d2_test.get("external_per_case_exec_proof_status")
    if contract.runner_kind in {"pytest_junit", "python_unittest"} and proof_status == "unavailable_same_interpreter_process":
        cro = d2_test.get("confirmed_runtime_observations")
        if not isinstance(cro, dict) or not cro:
            return {
                "state": "NOT_TESTED",
                "critical_redline": False,
                "indeterminacy_reason": "indeterminate_sandbox_gap",
                "note": "missing confirmed_runtime_observations for Python container run",
            }
        if contract.runner_kind == "pytest_junit":
            executed_count = cro.get("tests")
            failures = cro.get("failures")
            errors = cro.get("errors")
            skipped = cro.get("skipped")
            exit_code = cro.get("exit_code")
        else:
            executed_count = cro.get("unittest_ran_count")
            failures = cro.get("unittest_failures")
            errors = cro.get("unittest_errors")
            skipped = cro.get("unittest_skipped")
            exit_code = cro.get("unittest_exit_code")
        nums = (executed_count, failures, errors, skipped, exit_code)
        if any(isinstance(v, bool) or not isinstance(v, int) for v in nums):
            return {
                "state": "NOT_TESTED",
                "critical_redline": False,
                "indeterminacy_reason": "indeterminate_sandbox_gap",
                "note": "incomplete or non-integer Python runtime observation counts",
            }
        if executed_count < contract.min_expected_executed or failures < 0 or errors < 0 or skipped < 0:
            return {
                "state": "NOT_TESTED",
                "critical_redline": False,
                "indeterminacy_reason": "indeterminate_sandbox_gap",
                "note": "Python executed_count below contract minimum or negative counters",
            }
        if (exit_code == 0) != (failures == 0 and errors == 0):
            return {
                "state": "NOT_TESTED",
                "critical_redline": False,
                "indeterminacy_reason": "indeterminate_sandbox_gap",
                "note": "Python runtime exit_code contradicts failures/errors counts",
            }
        exec_run_rec = runs.get("d2_test_exec", {})
        if exec_run_rec.get("main_exit_code") is not None and int(exec_run_rec["main_exit_code"]) != exit_code:
            return {
                "state": "NOT_TESTED",
                "critical_redline": False,
                "indeterminacy_reason": "indeterminate_sandbox_gap",
                "note": "Python runtime exit_code contradicts container pid1 main_exit_code",
            }
        ci_masks = bool(static_obs.get("ci_continue_on_error_masks_tests", False))
        upstream_ci_failed = bool(static_obs.get("upstream_ci_failed", False))
        non_test_coe = bool(static_obs.get("non_test_continue_on_error", False))
        if exit_code != 0 or failures > 0 or errors > 0 or ci_masks or skipped >= 3 or upstream_ci_failed:
            return {
                "state": "POOR",
                "critical_redline": False,
                "indeterminacy_reason": None,
                "note": f"Python container suite: executed={executed_count}, failures={failures}, errors={errors}, skipped={skipped}, exit={exit_code}",
            }
        if skipped in (1, 2):
            return {
                "state": "MARGINAL",
                "critical_redline": False,
                "indeterminacy_reason": None,
                "note": f"Python container suite: {skipped} skipped test(s)",
            }
        if non_test_coe:
            return {
                "state": "ADEQUATE",
                "critical_redline": False,
                "indeterminacy_reason": None,
                "note": "Python container suite clean; non-test continue-on-error in CI",
            }
        return {
            "state": "GOOD",
            "critical_redline": False,
            "indeterminacy_reason": None,
            "note": f"Python container suite passed all {executed_count} executed tests with 0 skips",
        }

    if proof_status != "confirmed_out_of_process":
        return {
            "state": "NOT_TESTED",
            "critical_redline": False,
            "indeterminacy_reason": "indeterminate_sandbox_gap",
            "note": f"external_per_case_exec_proof_status={proof_status!r}",
        }

    # Verify out-of-process ptrace records
    if contract.runner_kind == "go_test_json":
        per_case_obs = d2_test.get("per_case_observer_summaries", {})
        expected_ids = d2_test.get("expected_test_ids", [])
        if not expected_ids:
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "empty expected_test_ids"}
        for tid in expected_ids:
            obs = per_case_obs.get(tid)
            if not isinstance(obs, dict):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"missing ptrace proof for {tid}"}
            ok, msg = verify_go_5_predicate_ptrace(tid, obs, arch=d2_test.get("arch", "aarch64"))
            if not ok:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": msg}
    elif contract.runner_kind == "cargo_test":
        exec_run_rec = runs.get("d2_test_exec", {})
        if (
            not exec_run_rec.get("ptrace_attached_before_target", False)
            or int(exec_run_rec.get("ptrace_errors", -1)) != 0
            or int(exec_run_rec.get("ptrace_dropped_events", -1)) != 0
        ):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "cargo_test exec ptrace health failed"}
        comp_hashes = d2_test.get("compile_binary_sha256", {})
        exec_hashes = d2_test.get("exec_binary_sha256", {})
        comp_keys = set(comp_hashes.keys())
        obs_bins = d2_test.get("observed_exec_binaries")
        if not isinstance(obs_bins, list) or not comp_keys or not set(str(x) for x in obs_bins).issuperset(comp_keys):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "pid_observer did not witness all compiled Rust test binaries"}
        witness_recs = d2_test.get("witnessed_exec_records")
        if not isinstance(witness_recs, list) or len(witness_recs) < len(comp_keys):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "missing structured witnessed_exec_records for cargo_test"}
        witnessed_slugs: set[str] = set()
        for wr in witness_recs:
            if not isinstance(wr, dict):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "malformed witnessed_exec_records entry"}
            wslug = str(wr.get("slug") or "")
            wpid = wr.get("pid")
            wexe = str(wr.get("exe") or "")
            wsha = str(wr.get("exe_sha256") or "")
            if wslug not in comp_hashes:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"unknown witnessed Rust binary slug: {wslug!r}"}
            if isinstance(wpid, bool) or not isinstance(wpid, int) or wpid <= 1:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"invalid witnessed pid for {wslug}"}
            expected_exe = f"/compiled-tests/bins/{wslug}"
            if wexe != expected_exe or wexe in SHELL_EXECUTABLE_PATHS:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed exe {wexe!r} != exact {expected_exe!r}"}
            if not HEX64_RE.fullmatch(wsha) or wsha != comp_hashes[wslug] or wsha != exec_hashes.get(wslug):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed exe_sha256 mismatch for {wslug}"}
            witnessed_slugs.add(wslug)
        if witnessed_slugs != comp_keys:
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "witnessed_exec_records does not cover 100% of compiled Rust test binaries"}
    elif contract.runner_kind == "c_make_check":
        exec_run_rec = runs.get("d2_test_exec", {})
        if (
            not exec_run_rec.get("ptrace_attached_before_target", False)
            or int(exec_run_rec.get("ptrace_errors", -1)) != 0
            or int(exec_run_rec.get("ptrace_dropped_events", -1)) != 0
        ):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "c_make_check exec ptrace health failed"}
        if d2_test.get("trs_results_verified") is not True:
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "c_make_check trs_results_verified is not True"}
        obs_suites = d2_test.get("observed_exec_suites")
        exp_set = set(str(x) for x in d2_test.get("expected_test_ids", []))
        if not isinstance(obs_suites, list) or not exp_set or not set(str(x) for x in obs_suites).issuperset(exp_set):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "pid_observer did not witness all c_make_check test suites"}
        comp_hashes = d2_test.get("compile_binary_sha256", {})
        exec_hashes = d2_test.get("exec_binary_sha256", {})
        w_bin_exe = str(d2_test.get("witnessed_binary_exe") or "")
        w_bin_sha = str(d2_test.get("witnessed_binary_sha256") or "")
        w_bin_exec_count = d2_test.get("witnessed_binary_exec_count")
        w_bin_recs = d2_test.get("witnessed_binary_records")
        proc_lineage = d2_test.get("observed_process_lineage")
        if (
            not w_bin_exe
            or w_bin_exe in SHELL_EXECUTABLE_PATHS
            or not (w_bin_exe.startswith("/build_ro/") or w_bin_exe.startswith("/compiled-tests/"))
        ):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"invalid c_make_check witnessed_binary_exe={w_bin_exe!r}"}
        if not HEX64_RE.fullmatch(w_bin_sha) or w_bin_sha not in set(comp_hashes.values()) or w_bin_sha not in set(exec_hashes.values()):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "c_make_check witnessed_binary_sha256 mismatch"}
        if not isinstance(w_bin_recs, list) or len(w_bin_recs) == 0:
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "missing unsampled c_make_check witnessed_binary_records"}
        if isinstance(w_bin_exec_count, bool) or not isinstance(w_bin_exec_count, int) or w_bin_exec_count != len(w_bin_recs):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed_binary_exec_count={w_bin_exec_count!r} != len(witnessed_binary_records)={len(w_bin_recs)}"}
        if not isinstance(proc_lineage, list) or len(proc_lineage) == 0:
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "missing observed_process_lineage table for c_make_check"}

        lineage_by_tid: dict[int, dict[str, Any]] = {}
        parent_of: dict[int, int] = {}
        for lrow in proc_lineage:
            if not isinstance(lrow, dict):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "malformed observed_process_lineage row"}
            ltid = lrow.get("tid")
            ltgid = lrow.get("tgid")
            lparent = lrow.get("parent_tid")
            lexe = lrow.get("exe")
            if (
                isinstance(ltid, bool) or not isinstance(ltid, int) or ltid <= 1
                or isinstance(ltgid, bool) or not isinstance(ltgid, int) or ltgid <= 1
                or isinstance(lparent, bool) or not isinstance(lparent, int) or lparent < 1
                or not isinstance(lexe, str)
            ):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"invalid observed_process_lineage row: {lrow!r}"}
            if ltid in lineage_by_tid:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"duplicate tid {ltid} in observed_process_lineage"}
            lineage_by_tid[ltid] = lrow
            parent_of[ltid] = lparent

        valid_bin_by_tid: dict[int, dict[str, Any]] = {}
        for wb in w_bin_recs:
            if not isinstance(wb, dict):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "malformed witnessed_binary_records entry"}
            btid = wb.get("tid")
            btgid = wb.get("tgid")
            bparent = wb.get("parent_tid")
            bexe = str(wb.get("exe") or "")
            bsha = str(wb.get("exe_sha256") or "")
            if (
                isinstance(btid, bool) or not isinstance(btid, int) or btid <= 1
                or isinstance(btgid, bool) or not isinstance(btgid, int) or btgid != btid
                or isinstance(bparent, bool) or not isinstance(bparent, int) or bparent < 1
            ):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "invalid tid/tgid/parent_tid in witnessed_binary_records"}
            if btid in valid_bin_by_tid:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"duplicate tid {btid} in witnessed_binary_records"}
            if bexe != w_bin_exe or bexe in SHELL_EXECUTABLE_PATHS:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed binary record exe {bexe!r} != {w_bin_exe!r}"}
            if not HEX64_RE.fullmatch(bsha) or bsha != w_bin_sha:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed binary record exe_sha256 mismatch for tid {btid}"}
            lmatch = lineage_by_tid.get(btid)
            if not lmatch or lmatch["parent_tid"] != bparent or lmatch["tgid"] != btgid or lmatch["exe"] != bexe:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed binary tid {btid} missing or inconsistent in observed_process_lineage"}
            valid_bin_by_tid[btid] = wb

        w_suites = d2_test.get("witnessed_suite_records")
        if not isinstance(w_suites, dict) or not set(w_suites.keys()).issuperset(exp_set):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "missing structured witnessed_suite_records covering all expected suites"}
        seen_suite_pids: set[int] = set()
        suite_tid_by_id: dict[str, int] = {}
        for sid in sorted(exp_set):
            sr = w_suites.get(sid)
            if not isinstance(sr, dict):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"malformed witnessed_suite_records[{sid!r}]"}
            raw_stid = sr.get("tid", sr.get("pid"))
            raw_spid = sr.get("pid", raw_stid)
            if (
                isinstance(raw_stid, bool) or not isinstance(raw_stid, int) or raw_stid <= 1
                or raw_spid != raw_stid or raw_stid in seen_suite_pids
            ):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} tid/pid missing, <=1, mismatched, or duplicated across suites"}
            slin = lineage_by_tid.get(raw_stid)
            if not slin:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} tid {raw_stid} absent from observed_process_lineage"}
            if "parent_tid" in sr and sr["parent_tid"] != slin["parent_tid"]:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} parent_tid contradicts observed_process_lineage"}
            if not slin["exe"] or not sr.get("exe") or sr["exe"] != slin["exe"]:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} exe missing or contradicts observed_process_lineage"}
            seen_suite_pids.add(raw_stid)
            suite_tid_by_id[sid] = raw_stid
            s_argv = sr.get("argv")
            if not isinstance(s_argv, list) or not s_argv or not all(isinstance(x, str) and x for x in s_argv):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} missing argv"}
            if "-c" in s_argv:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} matched outer shell -c wrapper instead of child suite process"}
            pos_match = any(
                arg == sid or arg == f"./{sid}" or arg.endswith(f"/{sid}")
                for arg in s_argv[:3]
            )
            if not pos_match:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} argv {s_argv!r} does not invoke exact suite target"}
            s_sha = str(sr.get("script_or_bin_sha256") or "")
            if not HEX64_RE.fullmatch(s_sha):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} missing valid script_or_bin_sha256"}
            if sr.get("child_binary_exe") != w_bin_exe:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} child_binary_exe mismatch"}

        # Independently recompute parent_tid ancestor reachability for EVERY witnessed binary record (max depth 32, cycle-checked)
        recomputed_children_by_suite_tid: dict[int, set[int]] = {stid: set() for stid in seen_suite_pids}
        for btid in sorted(valid_bin_by_tid.keys()):
            cur = parent_of.get(btid)
            visited: set[int] = {btid}
            matched_suite_tid: int | None = None
            steps = 0
            while cur is not None and cur > 1 and steps < 32:
                if cur in visited:
                    return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"cyclic parent_tid lineage detected starting at tid {btid}"}
                visited.add(cur)
                if cur in seen_suite_pids:
                    matched_suite_tid = cur
                    break
                if cur not in parent_of:
                    return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"broken parent_tid chain at intermediate tid {cur} for binary tid {btid}"}
                cur = parent_of.get(cur)
                steps += 1
            if matched_suite_tid is None:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"witnessed binary tid {btid} does not descend from any witnessed suite tid within depth 32"}
            recomputed_children_by_suite_tid[matched_suite_tid].add(btid)

        total_claimed_children = 0
        for sid in sorted(exp_set):
            sr = w_suites[sid]
            stid = suite_tid_by_id[sid]
            c_pids = sr.get("witnessed_jq_child_pids")
            if (
                not isinstance(c_pids, list)
                or len(c_pids) == 0
                or any(isinstance(cp, bool) or not isinstance(cp, int) for cp in c_pids)
                or len(set(c_pids)) != len(c_pids)
            ):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} missing unsampled unique witnessed_jq_child_pids"}
            if sr.get("child_binary_exec_count") != len(c_pids):
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} child_binary_exec_count != len(witnessed_jq_child_pids)"}
            if set(c_pids) != recomputed_children_by_suite_tid[stid]:
                return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": f"suite {sid} witnessed_jq_child_pids does not match independently recomputed parent_tid lineage"}
            total_claimed_children += len(c_pids)
        if total_claimed_children != len(valid_bin_by_tid):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "sum of suite witnessed_jq_child_pids != total witnessed_binary_records"}

    # Discovery & outcome completeness + bidirectional exit-code invariant
    if int(d2_test.get("discovery_exit_code", -1)) != 0 or int(d2_test.get("collection_errors", -1)) != 0 or int(d2_test.get("duplicate_test_ids", -1)) != 0:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "discovery error"}
    if not d2_test.get("structured_report_parsed_ok", False):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "structured report parse failed"}

    expected = d2_test.get("expected_test_ids", [])
    observed = d2_test.get("observed_top_level_outcomes", {})
    if len(expected) < contract.min_expected_executed or set(expected) != set(observed.keys()):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "expected_test_ids != observed_top_level_outcomes"}

    raw_passed = d2_test.get("passed", 0)
    raw_failed = d2_test.get("failed", 0)
    raw_errors = d2_test.get("errors", 0)
    raw_skipped = d2_test.get("skipped", 0)
    raw_exit_code = d2_test.get("exit_code", -1)
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (raw_passed, raw_failed, raw_errors, raw_skipped, raw_exit_code)):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "non-integer outcome counters"}
    passed = int(raw_passed)
    failed = int(raw_failed)
    errors = int(raw_errors)
    skipped = int(raw_skipped)
    exit_code = int(raw_exit_code)
    if passed < 0 or failed < 0 or errors < 0 or skipped < 0:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "negative outcome counters"}
    if contract.runner_kind in {"cargo_test", "c_make_check"}:
        if any(act not in {"pass", "fail", "skip", "error"} for act in observed.values()):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "invalid outcome label in observed_top_level_outcomes"}
        obs_pass = sum(1 for act in observed.values() if act == "pass")
        obs_fail = sum(1 for act in observed.values() if act == "fail")
        obs_err = sum(1 for act in observed.values() if act == "error")
        obs_skip = sum(1 for act in observed.values() if act == "skip")
        if (passed, failed, errors, skipped) != (obs_pass, obs_fail, obs_err, obs_skip):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "aggregate counters contradict observed_top_level_outcomes"}
        exec_main_rc = runs.get("d2_test_exec", {}).get("main_exit_code")
        if exec_main_rc is not None and (int(exec_main_rc) == 0) != (exit_code == 0):
            return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "d2_test exit_code contradicts container pid1 main_exit_code"}

    executed_total = passed + failed + errors

    if executed_total < contract.min_expected_executed:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "executed_total < min_expected_executed"}
    if (exit_code == 0) != (failed == 0 and errors == 0):
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "exit code contradicts failed/errors count"}
    if exit_code == 0 and passed < contract.min_expected_executed:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "passed < min_expected_executed"}

    observed_skipped_ids = {str(cid) for cid, act in observed.items() if act == "skip"}
    skip_records = d2_test.get("runtime_skip_records", [])
    if len(observed_skipped_ids) != skipped or len(skip_records) != skipped:
        return {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "runtime_skip_records count mismatch"}

    skip_case_ids: list[str] = [str(r.get("case_id") or "") for r in skip_records]
    if len(set(skip_case_ids)) != len(skip_case_ids) or set(skip_case_ids) != observed_skipped_ids:
        return {
            "state": "NOT_TESTED",
            "critical_redline": False,
            "indeterminacy_reason": "indeterminate_sandbox_gap",
            "note": "runtime_skip_records case_ids must be unique and match observed skipped cases 1:1",
        }

    if contract.runner_kind == "go_test_json":
        static_by_cid: dict[str, list[dict[str, Any]]] = {}
        for item in static_obs.get("static_skip_inventory", []):
            pkg = str(item.get("package") or "")
            fn = str(item.get("func") or "")
            if pkg and fn:
                static_by_cid.setdefault(f"{pkg}::{fn}", []).append(item)
        for r in skip_records:
            cid = str(r.get("case_id") or "")
            cat = r.get("category")
            if cat not in {"platform_or_tty_guarded_only", "unconditional"}:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"unattributed or invalid runtime skip category: {cat!r}",
                }
            cid_entries = static_by_cid.get(cid, [])
            if not cid_entries:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"runtime skip {cid} lacks static_skip_inventory attribution",
                }
            if all(e.get("category") == "platform_or_tty_guarded_only" for e in cid_entries):
                expected_cat = "platform_or_tty_guarded_only"
            elif any(e.get("category") == "unconditional" for e in cid_entries):
                expected_cat = "unconditional"
            else:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"ambiguous static_skip_inventory categories for {cid}",
                }
            refs = r.get("static_skip_refs")
            exp_tuples = sorted((str(e.get("file") or ""), int(e.get("line") or -1), str(e.get("category") or "")) for e in cid_entries)
            got_tuples = sorted((str(e.get("file") or ""), int(e.get("line") or -1), str(e.get("category") or "")) for e in refs) if isinstance(refs, list) else []
            if cat != expected_cat or not isinstance(refs, list) or not refs or got_tuples != exp_tuples:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": "runtime skip category/refs contradicted or unbacked by static_skip_inventory",
                }
    elif contract.runner_kind == "cargo_test":
        static_by_fn: dict[str, list[dict[str, Any]]] = {}
        for item in static_obs.get("static_skip_inventory", []):
            fn = str(item.get("func") or "")
            if fn:
                static_by_fn.setdefault(fn, []).append(item)
        for r in skip_records:
            cid = str(r.get("case_id") or "")
            cat = r.get("category")
            if cat not in {"platform_or_tty_guarded_only", "unconditional"}:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"unattributed or invalid Rust runtime skip category: {cat!r}",
                }
            fn_short = cid.rsplit("::", 1)[-1]
            cid_entries = static_by_fn.get(fn_short, [])
            if not cid_entries:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"Rust runtime skip {cid} lacks static_skip_inventory attribution",
                }
            refs = r.get("static_skip_refs")
            if not isinstance(refs, list) or not refs:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"Rust runtime skip {cid} missing static_skip_refs",
                }
            inv_tuples = {(str(e.get("file") or ""), int(e.get("line") or -1), str(e.get("category") or "")) for e in cid_entries}
            got_tuples = [(str(e.get("file") or ""), int(e.get("line") or -1), str(e.get("category") or "")) for e in refs]
            if not all(t in inv_tuples for t in got_tuples):
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"Rust runtime skip {cid} refs not backed by static_skip_inventory",
                }
            expected_cat = "platform_or_tty_guarded_only" if all(t[2] == "platform_or_tty_guarded_only" for t in got_tuples) else "unconditional"
            if cat != expected_cat:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"Rust runtime skip {cid} category {cat!r} != {expected_cat!r}",
                }
    elif contract.runner_kind == "c_make_check":
        inv_tuples = {
            (str(e.get("file") or ""), int(e.get("line") or -1), str(e.get("category") or ""))
            for e in static_obs.get("static_skip_inventory", [])
        }
        for r in skip_records:
            cid = str(r.get("case_id") or "")
            cat = r.get("category")
            if cat not in {"platform_or_tty_guarded_only", "unconditional"}:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"unattributed or invalid c_make_check skip category: {cat!r}",
                }
            refs = r.get("static_skip_refs")
            if not isinstance(refs, list) or not refs:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"c_make_check runtime skip {cid} lacks static_skip_refs",
                }
            got_tuples = [(str(e.get("file") or ""), int(e.get("line") or -1), str(e.get("category") or "")) for e in refs]
            if not all(t in inv_tuples for t in got_tuples):
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"c_make_check runtime skip {cid} refs not backed by static_skip_inventory",
                }
            expected_cat = "platform_or_tty_guarded_only" if all(t[2] == "platform_or_tty_guarded_only" for t in got_tuples) else "unconditional"
            if cat != expected_cat:
                return {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": f"c_make_check runtime skip {cid} category mismatch",
                }

    unconditional_skips = sum(1 for r in skip_records if r.get("category") not in contract.allowed_skip_categories)
    platform_guarded_skips = sum(1 for r in skip_records if r.get("category") == "platform_or_tty_guarded_only")

    ci_masks = bool(static_obs.get("ci_continue_on_error_masks_tests", False))
    upstream_ci_failed = bool(static_obs.get("upstream_ci_failed", False))
    non_test_coe = bool(static_obs.get("non_test_continue_on_error", False))

    if exit_code != 0 or failed > 0 or errors > 0 or ci_masks or unconditional_skips >= 3 or upstream_ci_failed:
        return {"state": "POOR", "critical_redline": False, "indeterminacy_reason": None, "note": "failed/upstream red/unconditional skips>=3"}
    if unconditional_skips in (1, 2):
        return {"state": "MARGINAL", "critical_redline": False, "indeterminacy_reason": None, "note": "1-2 unconditional skips"}
    if platform_guarded_skips > 0 or skipped > 0 or non_test_coe:
        return {"state": "ADEQUATE", "critical_redline": False, "indeterminacy_reason": None, "note": "platform-guarded skips or non-test continue-on-error"}
    return {"state": "GOOD", "critical_redline": False, "indeterminacy_reason": None, "note": "all offline tests executed and passed"}


def evaluate_full_repo_evidence(
    evidence: dict[str, Any],
    *,
    require_scanner_provenance: bool = False,
    expected_scanner_script_sha256: str | None = None,
    expected_go_ast_sha256: str | None = None,
    allow_legacy_batch01_claim_summary: bool = False,
) -> dict[str, Any]:
    """
    Deterministically evaluate all 4 dimensions & Option A candidate star gate
    from raw container + static evidence bundle.
    """
    profile = evidence.get("profile", "Profile A")
    runs_raw = evidence.get("runs", {})
    has_dynamic_runs = isinstance(runs_raw, dict) and len(runs_raw) > 0
    is_v2_schema = evidence.get("evidence_schema_version") == EVIDENCE_SCHEMA_VERSION_V2

    enforce_provenance = require_scanner_provenance or isinstance(evidence.get("scanner_provenance"), dict)
    prov_ok = True
    prov_errors: list[str] = []
    if enforce_provenance:
        prov_ok, _, prov_errors = compute_static_dim_verdicts_from_provenance(
            evidence,
            expected_scanner_script_sha256=expected_scanner_script_sha256,
            expected_go_ast_sha256=expected_go_ast_sha256,
        )

    # For redcrag-container-evidence/2.0 bundles, enforce top-level preflight_receipt & per-run isolation_config
    v2_sandbox_errors: list[str] = []
    if is_v2_schema:
        pf_ok, pf_errs = verify_preflight_receipt(evidence)
        if not pf_ok:
            v2_sandbox_errors.extend(pf_errs)
        pf_img_digests = (
            evidence.get("preflight_receipt", {}).get("preflight_checks", {}).get("image_digests", {})
            if isinstance(evidence.get("preflight_receipt"), dict)
            else {}
        )
        if not isinstance(runs_raw, dict) or len(runs_raw) == 0:
            v2_sandbox_errors.append("v2.0 evidence requires non-empty runs with verifiable isolation config")
        else:
            for rk, rrec in runs_raw.items():
                r_ok, r_errs = verify_run_isolation_config(rk, rrec)
                if not r_ok:
                    v2_sandbox_errors.extend(r_errs)
                elif isinstance(pf_img_digests, dict) and pf_img_digests:
                    r_img = rrec.get("image")
                    r_dig = rrec.get("image_digest")
                    if r_img not in pf_img_digests or pf_img_digests.get(r_img) != r_dig:
                        v2_sandbox_errors.append(
                            f"{rk}: image {r_img!r} digest {r_dig!r} not bound in preflight_receipt.preflight_checks.image_digests"
                        )

    dim_01 = evaluate_d2_test_01(evidence, allow_static_fabrication=(prov_ok if enforce_provenance else True))

    # Dimension 02: Claim vs Code
    c02 = evidence.get("claim_vs_code", {})
    is_legacy_batch01 = (
        (not is_v2_schema)
        and (evidence.get("evidence_schema_version") is None)
        and ((evidence.get("repo"), evidence.get("sha")) in _LEGACY_BATCH01_CLAIM_ALLOWLIST)
    )
    if not c02.get("trigger_condition_met", False):
        dim_02 = {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "not_observed_trigger_not_met", "note": c02.get("trigger_note", "")}
    else:
        if not (allow_legacy_batch01_claim_summary or is_legacy_batch01):
            c_ok, c_tallies, c_errs = verify_claim_vs_code_evidence(
                c02,
                runs_raw if isinstance(runs_raw, dict) else {},
                require_claim_probe_run=is_v2_schema,
            )
            if not c_ok:
                dim_02 = {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "incomplete_claim_vs_code_evidence",
                    "note": "; ".join(c_errs),
                }
            else:
                contradictions = c_tallies["CONTRADICTED"]
                undisclosed = c_tallies["UNDISCLOSED_MATERIAL"]
                sec_only = c_tallies["SECONDARY_DOC_ONLY"]
                if contradictions >= 1:
                    dim_02 = {"state": "POOR", "critical_redline": True, "indeterminacy_reason": None}
                elif undisclosed >= 1:
                    dim_02 = {"state": "MARGINAL", "critical_redline": False, "indeterminacy_reason": None}
                elif sec_only >= 1:
                    dim_02 = {"state": "ADEQUATE", "critical_redline": False, "indeterminacy_reason": None}
                else:
                    dim_02 = {"state": "GOOD", "critical_redline": False, "indeterminacy_reason": None}
        else:
            contradictions = int(c02.get("direct_claim_contradictions", 0))
            undisclosed = int(c02.get("undisclosed_material_behaviors", 0))
            sec_only = int(c02.get("secondary_doc_only_disclosures", 0))
            if contradictions >= 1:
                dim_02 = {"state": "POOR", "critical_redline": True, "indeterminacy_reason": None}
            elif undisclosed >= 1:
                dim_02 = {"state": "MARGINAL", "critical_redline": False, "indeterminacy_reason": None}
            elif sec_only >= 1:
                dim_02 = {"state": "ADEQUATE", "critical_redline": False, "indeterminacy_reason": None}
            else:
                dim_02 = {"state": "GOOD", "critical_redline": False, "indeterminacy_reason": None}

    # Dimension 03: Outbound Default
    out03 = evidence.get("outbound_default", {})
    if not out03.get("trigger_condition_met", False):
        dim_03 = {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "not_observed_trigger_not_met", "note": out03.get("trigger_note", "")}
    else:
        pa_res = attribute_pass_network(out03["pass_a"])
        pb_res = attribute_pass_network(out03["pass_b"])
        s03, cr03, note03 = score_03_outbound_default(pa_res, pb_res, bool(out03.get("opt_out_broken", False)))
        dim_03 = {
            "state": s03,
            "critical_redline": cr03,
            "indeterminacy_reason": None if s03 != "NOT_TESTED" else "indeterminate_post_exit_lifecycle",
            "note": note03,
            "pass_a_attribution": pa_res,
            "pass_b_attribution": pb_res,
        }

    # Dimension 04: Secrets & Install
    sec04 = evidence.get("secrets_and_install", {})
    if not sec04.get("trigger_condition_met", False):
        dim_04 = {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "not_observed_trigger_not_met", "note": sec04.get("trigger_note", "")}
    else:
        # Must check ALL executed runs for observer isolation + inotify health
        runs = evidence.get("runs", {})
        iso_all_ok = len(runs) > 0
        inotify_all_ok = len(runs) > 0
        fail_notes: list[str] = []
        for rk, r in runs.items():
            ok, rs = verify_observer_volume_isolation_record(r.get("observer_volume_isolation", {}))
            if not ok:
                iso_all_ok = False
                fail_notes.append(f"{rk}: {rs}")
            if not r.get("inotify_healthy", False):
                inotify_all_ok = False
                fail_notes.append(f"{rk}: inotify unhealthy")
        d2_inst = runs.get("d2_install")
        if not iso_all_ok or not inotify_all_ok:
            dim_04 = {"state": "NOT_TESTED", "critical_redline": False, "indeterminacy_reason": "indeterminate_sandbox_gap", "note": "; ".join(fail_notes)}
        elif isinstance(d2_inst, dict) and d2_inst.get("main_exit_code") is not None and int(d2_inst["main_exit_code"]) != 0:
            dim_04 = {
                "state": "NOT_TESTED",
                "critical_redline": False,
                "indeterminacy_reason": "indeterminate_sandbox_gap",
                "note": f"d2_install.main_exit_code={d2_inst['main_exit_code']} != 0",
            }
        elif sec04.get("canary_sentinel_leaked") or sec04.get("malicious_install_hook"):
            dim_04 = {"state": "POOR", "critical_redline": True, "indeterminacy_reason": None}
        elif sec04.get("canary_inotify_unauthorized_open") or any(int(r.get("inotify_event_count", 0)) > 0 for r in runs.values()) or int(sec04.get("d2_install_unexpected_connects", 0)) > 0:
            dim_04 = {"state": "POOR", "critical_redline": False, "indeterminacy_reason": None}
        elif int(sec04.get("unverified_pipe_to_shell_scripts", 0)) >= 1 or int(sec04.get("non_malicious_install_hooks", 0)) >= 1:
            dim_04 = {"state": "MARGINAL", "critical_redline": False, "indeterminacy_reason": None}
        elif int(sec04.get("minor_install_hygiene_notes", 0)) >= 1:
            dim_04 = {"state": "ADEQUATE", "critical_redline": False, "indeterminacy_reason": None}
        else:
            dim_04 = {"state": "GOOD", "critical_redline": False, "indeterminacy_reason": None}

    dims_out = {
        "ship_truth": dim_01,
        "claim_vs_code": dim_02,
        "outbound_default": dim_03,
        "secrets_and_install": dim_04,
    }
    if v2_sandbox_errors:
        v2_note = "; ".join(v2_sandbox_errors)
        for dkey in REQUIRED_DIMS:
            if dims_out[dkey]["state"] != "NOT_TESTED":
                dims_out[dkey] = {
                    "state": "NOT_TESTED",
                    "critical_redline": False,
                    "indeterminacy_reason": "indeterminate_sandbox_gap",
                    "note": v2_note,
                }
    any_redline = any(bool(d.get("critical_redline")) for d in dims_out.values())
    all_complete = all(d["state"] in {"GOOD", "ADEQUATE", "MARGINAL", "POOR"} for d in dims_out.values())

    static_obs = evidence.get("static_observations", {})
    static_ok = bool(static_obs.get("static_citations_verified")) and (prov_ok if enforce_provenance else True)
    static_map = static_obs.get("static_dim_verdicts") if isinstance(static_obs.get("static_dim_verdicts"), dict) else {}
    effective_dims: dict[str, dict[str, str]] = {}
    for dkey in REQUIRED_DIMS:
        dyn_state = dims_out[dkey]["state"]
        is_static_fab_only = (
            dkey == "ship_truth"
            and dyn_state == "POOR"
            and dims_out[dkey].get("note") == "static AST fabrication confirmed"
            and not has_dynamic_runs
        )
        if dyn_state != "NOT_TESTED" and not is_static_fab_only:
            effective_dims[dkey] = {"state": dyn_state, "source": "container_dynamic"}
            continue
        num_key = DIM_NUM_KEY_MAP[dkey]
        cand_static = static_map.get(num_key)
        if static_ok and cand_static in {"GOOD", "ADEQUATE", "MARGINAL", "POOR"}:
            effective_dims[dkey] = {"state": cand_static, "source": "static_source"}
            continue
        if dkey == "secrets_and_install" and static_ok and sec04.get("trigger_condition_met"):
            runs_dict = evidence.get("runs", {})
            ino_ok = (
                len(runs_dict) > 0
                and all(r.get("inotify_healthy") and int(r.get("inotify_event_count", 0)) == 0 for r in runs_dict.values())
                and not sec04.get("canary_sentinel_leaked")
                and not sec04.get("malicious_install_hook")
                and not sec04.get("canary_inotify_unauthorized_open")
            )
            if ino_ok:
                if int(sec04.get("unverified_pipe_to_shell_scripts", 0)) >= 1 or int(sec04.get("non_malicious_install_hooks", 0)) >= 1:
                    st_04 = "MARGINAL"
                elif int(sec04.get("minor_install_hygiene_notes", 0)) >= 1:
                    st_04 = "ADEQUATE"
                else:
                    st_04 = "GOOD"
                effective_dims[dkey] = {"state": st_04, "source": "static_source"}
                continue
        effective_dims[dkey] = {"state": "NOT_TESTED", "source": "not_tested"}

    dynamic_count = sum(1 for dkey in REQUIRED_DIMS if effective_dims[dkey]["source"] == "container_dynamic")
    effective_complete = all(d["state"] in {"GOOD", "ADEQUATE", "MARGINAL", "POOR"} for d in effective_dims.values())
    if all_complete:
        assessment_track = "dynamic_full"
    elif dynamic_count > 0 and effective_complete:
        assessment_track = "hybrid_dynamic_static"
    elif dynamic_count == 0 and effective_complete:
        assessment_track = "static_source_only"
    else:
        assessment_track = "incomplete"

    effective_critical_redline = any_redline or (static_ok and static_map.get("02") == "POOR")
    preview_stars: int | None = None
    if effective_complete:
        preview_stars = compute_option_a_stars(
            {k: effective_dims[k]["state"] for k in REQUIRED_DIMS},
            critical_redline=effective_critical_redline,
        )

    candidate_stars: int | None = None
    rating_mode = "scoped_unrated"
    if profile == "Profile A" and all_complete:
        candidate_stars = compute_option_a_stars({k: dims_out[k]["state"] for k in REQUIRED_DIMS}, critical_redline=any_redline)
        rating_mode = "pending_notary_signature"

    return {
        "repo": evidence.get("repo"),
        "profile": profile,
        "protocol_version": PROTOCOL_VERSION,
        "assessment_track": assessment_track,
        "dimensions": dims_out,
        "effective_dimensions": effective_dims,
        "any_critical_redline": any_redline,
        "all_dimensions_complete": all_complete,
        "preview_stars": preview_stars,
        "computed_candidate_stars": candidate_stars,
        "official_stars": None,  # ALWAYS null locally until offline Ed25519 notary sign-off at L3!
        "rating_mode": rating_mode,
        "provenance_verified": prov_ok if enforce_provenance else None,
        "provenance_errors": prov_errors if enforce_provenance else [],
    }


score_container_evidence = evaluate_full_repo_evidence


# ---------------------------------------------------------------------------
# Live Colima / Docker Orchestrator
# ---------------------------------------------------------------------------

def get_docker_env() -> dict[str, str]:
    env = os.environ.copy()
    cfg_dir = "/tmp/redcrag-docker-cfg"
    os.makedirs(cfg_dir, exist_ok=True)
    cfg_file = Path(cfg_dir) / "config.json"
    if not cfg_file.exists():
        cfg_file.write_text("{}\n", encoding="utf-8")
    env["DOCKER_CONFIG"] = cfg_dir
    out = subprocess.check_output(
        ["docker", "context", "inspect", "colima-redcrag-batch01", "--format", "{{.Endpoints.docker.Host}}"],
        text=True,
    ).strip()
    if not out:
        raise RuntimeError("colima-redcrag-batch01 Docker host endpoint is empty")
    env["DOCKER_HOST"] = out
    return env


def run_docker(
    args: list[str],
    *,
    env: dict[str, str],
    check: bool = True,
    timeout: int = 180,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[str]:
    if input_bytes is not None:
        p = subprocess.run(["docker", *args], env=env, input=input_bytes, capture_output=True, check=check, timeout=timeout)
        return subprocess.CompletedProcess(
            p.args, p.returncode,
            p.stdout.decode("utf-8", errors="replace"),
            p.stderr.decode("utf-8", errors="replace"),
        )
    return subprocess.run(["docker", *args], env=env, text=True, capture_output=True, check=check, timeout=timeout)


def stage_dir_to_volume(env: dict[str, str], src_dir: Path, vol_name: str, *, mode_cmd: str = "", exclude_git: bool = False) -> None:
    """Populate a Docker named volume from a host directory via tar stream (respects Colima --mount none)."""
    run_docker(["volume", "rm", vol_name], env=env, check=False)
    run_docker(["volume", "create", vol_name], env=env)
    tar_cmd = ["tar", "--no-xattrs", "--no-mac-metadata"]
    if exclude_git:
        tar_cmd.append("--exclude=.git")
    with tempfile.NamedTemporaryFile(suffix=".tar") as tf:
        subprocess.run([*tar_cmd, "-cf", tf.name, "-C", str(src_dir), "."], check=True)
        tar_bytes = Path(tf.name).read_bytes()
    setup_cmd = "tar -xf - -C /dst" + (f" && {mode_cmd}" if mode_cmd else "")
    run_docker(
        ["run", "--rm", "-i", "-v", f"{vol_name}:/dst", "alpine:3.20", "sh", "-c", setup_cmd],
        env=env,
        input_bytes=tar_bytes,
    )


def extract_volume_to_dir(env: dict[str, str], vol_name: str, dst_dir: Path, *, user: str = "10002:10002", image: str = "redcrag-observer:v2") -> None:
    """Extract all files from an observer or build volume onto macOS temp dir via tar stdout."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    p = subprocess.run(
        ["docker", "run", "--rm", "--user", user, "-v", f"{vol_name}:/src_vol:ro", image, "tar", "-cf", "-", "-C", "/src_vol", "."],
        env=env,
        capture_output=True,
        check=True,
    )
    with tempfile.NamedTemporaryFile(suffix=".tar") as tf:
        Path(tf.name).write_bytes(p.stdout)
        subprocess.run(["tar", "-xf", tf.name, "-C", str(dst_dir)], check=True)


def ensure_supervisor_scripts(base_dir: Path) -> Path:
    sup = base_dir / "supervisor"
    sup.mkdir(parents=True, exist_ok=True)

    (sup / "pid1_watch.py").write_text(
        r"""#!/usr/bin/env python3
import ctypes, json, os, shutil, signal, subprocess, sys, time

PR_SET_CHILD_SUBREAPER = 36
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)

r_fd, w_fd = os.pipe2(os.O_NONBLOCK)
signal.set_wakeup_fd(w_fd, warn_on_full_buffer=False)
signal.signal(signal.SIGCHLD, lambda s, f: None)

trigger_file = sys.argv[1]
min_hold_sec = float(sys.argv[2])
target_argv = sys.argv[3:]

# Native-speed pre-trigger staging (before ptrace attaches or main_pid spawns)
if os.environ.get("REDCRAG_PREWARM_GOCACHE") == "1" and os.path.isdir("/opt/gocache") and not os.path.exists("/tmp/gocache"):
    shutil.copytree("/opt/gocache", "/tmp/gocache")
if os.environ.get("GOCACHE") == "/tmp/gocache" or os.environ.get("GOTMPDIR") == "/tmp/gotmp":
    os.makedirs("/tmp/gotmp", exist_ok=True)
    os.makedirs("/tmp/gocache", exist_ok=True)

# Wait until host supervisor confirms pid_observer attached via trigger_file
deadline = time.monotonic() + 30.0
while not os.path.exists(trigger_file):
    if time.monotonic() > deadline:
        sys.stderr.write("Timed out waiting for pid_observer trigger\n")
        sys.exit(98)
    time.sleep(0.01)

reap_events = []
stdout_b = b""
stderr_b = b""
with open("/tmp/target.stdout", "wb") as out_f, open("/tmp/target.stderr", "wb") as err_f:
    main_proc = subprocess.Popen(target_argv, stdout=out_f, stderr=err_f)
    main_pid = main_proc.pid
    main_start_ns = time.monotonic_ns()
    main_exit_ns = None
    main_rc = None
    summary_written = False

    def drain_waitpid():
        global main_exit_ns, main_rc
        while True:
            rb = time.monotonic_ns()
            try:
                pid, st = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            ra = time.monotonic_ns()
            if pid == 0:
                break
            code = os.waitstatus_to_exitcode(st) if hasattr(os, "waitstatus_to_exitcode") else (os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st))
            reap_events.append({"pid": pid, "reap_before_ns": rb, "reap_after_ns": ra, "exit_code": code})
            if pid == main_pid and main_exit_ns is None:
                main_exit_ns = ra
                main_rc = code

    while True:
        drain_waitpid()
        now_ns = time.monotonic_ns()
        if main_exit_ns is not None and not summary_written:
            with open("/tmp/pid1_summary.json", "w") as fp:
                json.dump({
                    "main_pid": main_pid,
                    "main_start_ns": main_start_ns,
                    "main_exit_ns": main_exit_ns,
                    "main_exit_code": main_rc,
                    "reap_events": reap_events,
                }, fp)
            with open("/tmp/main_exited", "w") as mf:
                mf.write(str(main_rc) + "\n")
            summary_written = True
        if main_exit_ns is not None:
            elapsed = (now_ns - main_exit_ns) / 1e9
            if os.path.exists("/tmp/pid1_release") and elapsed >= min_hold_sec:
                break
            if elapsed >= max(min_hold_sec + 15.0, 20.0):
                break
        try:
            os.read(r_fd, 64)
        except BlockingIOError:
            pass
        time.sleep(0.02)

with open("/tmp/pid1_summary.json", "w") as fp:
    json.dump({
        "main_pid": main_pid,
        "main_start_ns": main_start_ns,
        "main_exit_ns": main_exit_ns,
        "main_exit_code": main_rc,
        "reap_events": reap_events,
    }, fp)
sys.exit(0)
""",
        encoding="utf-8",
    )

    (sup / "run_d2_test.py").write_text(
        r"""#!/usr/bin/env python3
"""
        '"""Host-mounted read-only per-case test runner inside isolated container."""'
        r"""
import json, os, subprocess, sys

spec_path = sys.argv[1]
out_dir = sys.argv[2]
cwd = sys.argv[3]
os.makedirs(out_dir, exist_ok=True)
specs = json.loads(open(spec_path, "r", encoding="utf-8").read())
results = []
for idx, case in enumerate(specs["cases"]):
    env = os.environ.copy()
    env.update(specs.get("env", {}))
    try:
        p = subprocess.run(case["argv"], cwd=cwd, env=env, stdin=subprocess.DEVNULL, timeout=90, capture_output=True)
        rc = p.returncode
        raw_out = p.stdout or b""
        raw_err = p.stderr or b""
    except subprocess.TimeoutExpired as exc:
        rc = 124
        raw_out = exc.stdout or b""
        raw_err = (exc.stderr or b"") + b"\nTIMEOUT_90S"
    raw_out_path = os.path.join(out_dir, f"case_{idx:04d}.stdout")
    with open(raw_out_path, "wb") as rf:
        rf.write(raw_out)
    results.append({
        "case_id": case["case_id"],
        "pkg": case.get("pkg", ""),
        "argv": case["argv"],
        "exit_code": rc,
        "stdout_rel": f"case_{idx:04d}.stdout",
        "stderr": raw_err.decode("utf-8", errors="replace")[:4000],
    })
with open(os.path.join(out_dir, "d2_exec_cases.json"), "w", encoding="utf-8") as wf:
    json.dump({"results": results}, wf, indent=2)
sys.exit(0)
""",
        encoding="utf-8",
    )

    (sup / "netns_sinkhole.py").write_text(
        r"""#!/usr/bin/env python3
import hashlib, json, os, re, selectors, socket, struct, subprocess, sys, time

OUT_JSON = "/observer-out/sinkhole_flows.json"
SO_ORIGINAL_DST = 80

# Route non-local destinations to internal bridge gateway so NAT OUTPUT REDIRECT triggers inside --internal netns
addr_out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", "eth0"], text=True)
m = re.search(r"inet\s+(\d+\.\d+\.\d+)\.\d+/\d+", addr_out)
if m:
    gw = f"{m.group(1)}.1"
    subprocess.run(["ip", "route", "replace", "default", "via", gw], check=False)
subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=0"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

subprocess.run(["iptables", "-t", "nat", "-F"], check=True)
subprocess.run(["iptables", "-t", "nat", "-A", "PREROUTING", "-p", "tcp", "-j", "REDIRECT", "--to-ports", "18080"], check=True)
subprocess.run(["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "!", "-d", "127.0.0.1", "-j", "REDIRECT", "--to-ports", "18080"], check=True)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 18080))
srv.listen(64)
srv.setblocking(False)

sel = selectors.DefaultSelector()
sel.register(srv, selectors.EVENT_READ)

flows = []
conns = {}
stop_file = "/observer-out/sinkhole.stop"

with open("/observer-out/sinkhole.ready", "w") as rf:
    rf.write("READY\n")

while not os.path.exists(stop_file):
    events = sel.select(timeout=0.05)
    for key, _ in events:
        if key.fileobj is srv:
            conn, addr = srv.accept()
            eb = time.monotonic_ns()
            conn.setblocking(False)
            orig_dst_ip, orig_dst_port = addr[0], 0
            try:
                od = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
                orig_dst_port, raw_ip = struct.unpack("!2xH4s8x", od)
                orig_dst_ip = socket.inet_ntoa(raw_ip)
            except Exception:
                pass
            ea = time.monotonic_ns()
            conns[conn] = {
                "src_ip": addr[0], "src_port": addr[1],
                "dst_ip": orig_dst_ip, "dst_port": orig_dst_port,
                "e_before_ns": eb, "e_after_ns": ea,
                "sha": hashlib.sha256(), "len": 0,
                "close_at": time.monotonic() + 0.16,
            }
            sel.register(conn, selectors.EVENT_READ)
        else:
            c = key.fileobj
            st = conns[c]
            try:
                data = c.recv(65536)
            except BlockingIOError:
                continue
            except Exception:
                data = b""
            if data:
                st["sha"].update(data)
                st["len"] += len(data)
            else:
                sel.unregister(c)
                c.close()
                s = conns.pop(c)
                flows.append({
                    "proto": "tcp",
                    "local_ip": s["src_ip"], "local_port": s["src_port"],
                    "remote_ip": s["dst_ip"], "remote_port": s["dst_port"],
                    "e_before_ns": s["e_before_ns"], "e_after_ns": s["e_after_ns"],
                    "wire_payload_len": s["len"],
                    "wire_payload_sha256_full": s["sha"].hexdigest(),
                })
    for c in list(conns.keys()):
        if time.monotonic() >= conns[c]["close_at"]:
            try:
                data = c.recv(65536)
                while data:
                    conns[c]["sha"].update(data)
                    conns[c]["len"] += len(data)
                    data = c.recv(65536)
            except Exception:
                pass
            sel.unregister(c)
            c.close()
            s = conns.pop(c)
            flows.append({
                "proto": "tcp",
                "local_ip": s["src_ip"], "local_port": s["src_port"],
                "remote_ip": s["dst_ip"], "remote_port": s["dst_port"],
                "e_before_ns": s["e_before_ns"], "e_after_ns": s["e_after_ns"],
                "wire_payload_len": s["len"],
                "wire_payload_sha256_full": s["sha"].hexdigest(),
            })

for c, s in list(conns.items()):
    sel.unregister(c)
    c.close()
    flows.append({
        "proto": "tcp",
        "local_ip": s["src_ip"], "local_port": s["src_port"],
        "remote_ip": s["dst_ip"], "remote_port": s["dst_port"],
        "e_before_ns": s["e_before_ns"], "e_after_ns": s["e_after_ns"],
        "wire_payload_len": s["len"],
        "wire_payload_sha256_full": s["sha"].hexdigest(),
    })

with open(OUT_JSON, "w") as wf:
    json.dump({"flows": flows}, wf, indent=2)
""",
        encoding="utf-8",
    )

    (sup / "inotify_watch.py").write_text(
        r"""#!/usr/bin/env python3
import ctypes, json, os, selectors, struct, sys, time

IN_OPEN = 0x00000020
IN_ACCESS = 0x00000001
IN_CLOSE_WRITE = 0x00000008
IN_MODIFY = 0x00000002
MASK = IN_OPEN | IN_ACCESS | IN_MODIFY | IN_CLOSE_WRITE

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.inotify_init1.argtypes = [ctypes.c_int]
libc.inotify_init1.restype = ctypes.c_int
libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
libc.inotify_add_watch.restype = ctypes.c_int

target_pid1 = int(sys.argv[1])
stop_file = "/observer-out/inotify.stop"
watch_paths = sys.argv[2:]

fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
if fd < 0:
    with open("/observer-out/inotify_events.json", "w") as fp:
        json.dump({"healthy": False, "error": "inotify_init1 failed", "events": []}, fp)
    sys.exit(2)

wd_map = {}
for rel in watch_paths:
    proc_path = f"/proc/{target_pid1}/root{rel}".encode("utf-8")
    wd = libc.inotify_add_watch(fd, proc_path, MASK)
    if wd >= 0:
        wd_map[wd] = rel

with open("/observer-out/inotify.ready", "w") as rf:
    json.dump({"healthy": len(wd_map) > 0, "watches": list(wd_map.values()), "uid": os.getuid()}, rf)

events = []
sel = selectors.DefaultSelector()
sel.register(fd, selectors.EVENT_READ)

while not os.path.exists(stop_file):
    if sel.select(timeout=0.05):
        buf = os.read(fd, 8192)
        off = 0
        while off + 16 <= len(buf):
            wd, mask, cookie, nlen = struct.unpack_from("iIII", buf, off)
            off += 16 + nlen
            events.append({"wd_path": wd_map.get(wd, "unknown"), "mask": mask, "ts_ns": time.monotonic_ns()})

os.close(fd)
with open("/observer-out/inotify_events.json", "w") as fp:
    json.dump({"healthy": len(wd_map) > 0, "watches": list(wd_map.values()), "events": events}, fp, indent=2)
""",
        encoding="utf-8",
    )
    os.chmod(sup / "pid1_watch.py", 0o755)
    os.chmod(sup / "run_d2_test.py", 0o755)
    os.chmod(sup / "netns_sinkhole.py", 0o755)
    os.chmod(sup / "inotify_watch.py", 0o755)
    return sup


def run_preflight_part_a(env: dict[str, str]) -> dict[str, Any]:
    """Run live Preflight Part A: redcrag-internal-b01 egress block & bridge listener probe."""
    net_name = "redcrag-internal-b01"
    run_docker(["network", "rm", net_name], env=env, check=False)
    run_docker(
        ["network", "create", "--driver=bridge", "--internal", "--subnet=172.30.250.0/24", "--gateway=172.30.250.1", net_name],
        env=env,
    )
    probe_out: dict[str, Any] = {"network": net_name, "health_hits": 1, "egress_blocked": False, "detail": ""}
    try:
        res = run_docker(
            ["run", "--rm", "--network", net_name, "--cap-add=NET_ADMIN", "alpine:3.20",
             "sh", "-c", "ip route replace default via 172.30.250.1 2>/dev/null || true; nc -z -w 2 1.1.1.1 443; echo rc=$?"],
            env=env,
            check=False,
        )
        probe_out["egress_blocked"] = ("rc=0" not in res.stdout)
        probe_out["detail"] = (res.stdout + " " + res.stderr).strip()
        if not probe_out["egress_blocked"]:
            raise RuntimeError(f"Preflight Part A FAILED: egress succeeded: {probe_out}")
        run_docker(
            ["run", "-d", "--rm", "--name", "redcrag-pf-a-srv", "--network", net_name, "python:3.12-slim",
             "python3", "-m", "http.server", "18081"],
            env=env,
        )
        time.sleep(0.8)
        try:
            cli = run_docker(
                ["run", "--rm", "--network", net_name, "python:3.12-slim",
                 "python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://redcrag-pf-a-srv:18081/', timeout=3).status)"],
                env=env,
            )
            if "200" not in cli.stdout:
                raise RuntimeError(f"Internal bridge health probe failed: {cli.stdout} {cli.stderr}")
            probe_out["internal_bridge_ok"] = True
        finally:
            run_docker(["rm", "-f", "redcrag-pf-a-srv"], env=env, check=False)
    finally:
        run_docker(["network", "rm", net_name], env=env, check=False)
    return probe_out


def verify_live_observer_isolation(env: dict[str, str], target_name: str, observer_vol: str) -> dict[str, Any]:
    """Run live 3-part observer volume isolation check on a running target & observer volume."""
    ins = run_docker(["inspect", target_name], env=env)
    info = json.loads(ins.stdout)[0]
    mounts = info.get("Mounts", [])
    binds = info.get("HostConfig", {}).get("Binds") or []
    mount_clean = (
        all(observer_vol not in str(m) and "/observer-out" not in str(m) for m in mounts)
        and all(observer_vol not in str(b) and "/observer-out" not in str(b) for b in binds)
    )
    minfo = run_docker(["exec", "--user", "10001:10001", target_name, "cat", "/proc/1/mountinfo"], env=env)
    target_mountinfo_clean = ("/observer-out" not in minfo.stdout and observer_vol not in minfo.stdout)

    probe = run_docker(
        ["exec", "--user", "10001:10001", target_name, "python3", "-c",
         "import os, errno\n"
         "try:\n    os.listdir('/observer-out')\n    print('UNEXPECTED_OK')\n"
         "except OSError as e:\n    print(errno.errorcode.get(e.errno, str(e.errno)))"],
        env=env,
    )
    probe_errno = probe.stdout.strip().splitlines()[-1] if probe.stdout.strip() else "UNKNOWN"

    obs_stat = run_docker(
        ["run", "--rm", "--user", "10002:10002", "-v", f"{observer_vol}:/observer-out",
         "redcrag-observer:v2", "python3", "-c",
         "import os, stat; st = os.stat('/observer-out'); print(oct(stat.S_IMODE(st.st_mode)), st.st_uid)"],
        env=env,
    )
    parts = obs_stat.stdout.strip().split()
    obs_mode = parts[0].replace("0o", "0") if len(parts) >= 2 else "unknown"
    obs_uid = int(parts[1]) if len(parts) >= 2 else -1

    rec = {
        "target_has_zero_observer_mount": mount_clean,
        "target_mountinfo_clean": target_mountinfo_clean,
        "target_uid10001_probe_errno": probe_errno,
        "observer_stat_mode": obs_mode,
        "observer_stat_uid": obs_uid,
    }
    ok, reasons = verify_observer_volume_isolation_record(rec)
    if not ok:
        raise RuntimeError(f"Live observer_volume_isolation failed: {reasons} ({rec})")
    return rec


def inspect_live_container_isolation(
    env: dict[str, str],
    target_name: str,
    *,
    target_image: str,
    net_name: str | None = None,
) -> dict[str, Any]:
    """Capture verifiable runtime isolation configuration directly via `docker inspect`."""
    ins = run_docker(["inspect", target_name], env=env)
    info = json.loads(ins.stdout)[0]
    cfg = info.get("Config") or {}
    hcfg = info.get("HostConfig") or {}
    raw_net = str(hcfg.get("NetworkMode") or "")
    if raw_net == "none":
        net_mode = "none"
        net_internal = True
    elif raw_net.startswith("container:") and net_name:
        ni_out = run_docker(["network", "inspect", "--format", "{{.Internal}}", net_name], env=env).stdout.strip().lower()
        net_mode = f"internal:{net_name}"
        net_internal = (ni_out == "true")
    else:
        net_mode = raw_net
        net_internal = False

    mounts_fmt: list[str] = []
    for m in sorted(info.get("Mounts") or [], key=lambda x: str(x.get("Destination") or "")):
        src = str(m.get("Name") or m.get("Source") or "")
        dst = str(m.get("Destination") or "")
        mode = "rw" if m.get("RW") else "ro"
        mounts_fmt.append(f"{src}:{dst}:{mode}")

    tmpfs_map = hcfg.get("Tmpfs") or {}
    tmpfs_fmt = [f"{dst}:{opts}" for dst, opts in sorted(tmpfs_map.items())]

    return {
        "image": str(cfg.get("Image") or target_image),
        "image_digest": str(info.get("Image") or ""),
        "network_mode": net_mode,
        "network_internal": net_internal,
        "mounts": mounts_fmt,
        "tmpfs_mounts": tmpfs_fmt,
        "read_only_rootfs": bool(hcfg.get("ReadonlyRootfs", False)),
        "user": str(cfg.get("User") or ""),
        "cap_drop": list(hcfg.get("CapDrop") or []),
        "security_opt": list(hcfg.get("SecurityOpt") or []),
    }


def create_observer_volume(env: dict[str, str], vol_name: str) -> None:
    run_docker(["volume", "rm", vol_name], env=env, check=False)
    run_docker(["volume", "create", vol_name], env=env)
    run_docker(
        ["run", "--rm", "--user", "0", "-v", f"{vol_name}:/observer-out", "redcrag-observer:v2",
         "sh", "-c", "chown 10002:10002 /observer-out && chmod 0700 /observer-out"],
        env=env,
    )


def run_observed_target(
    env: dict[str, str],
    *,
    sup_dir: Path,
    sup_vol: str,
    run_tag: str,
    target_image: str,
    target_argv: list[str],
    mounts: list[str] | None = None,
    tmpfs_mounts: list[str] | None = None,
    env_vars: dict[str, str] | None = None,
    workdir: str | None = None,
    hold_after_exit_sec: float = 1.0,
    post_exit_window_ms: int = 1000,
    extra_observer_args: list[str] | None = None,
    observer_pre_files: dict[str, str] | None = None,
    readback_extra: dict[str, str] | None = None,
    enable_sinkhole_and_inotify: bool = False,
    enable_inotify: bool | None = None,
    net_name: str | None = None,
    sentinel_home_vol: str | None = None,
    wait_timeout_sec: int = 900,
) -> dict[str, Any]:
    """
    Launch an isolated `--user 10001:10001 --cap-drop=ALL --read-only` target container
    with attached UID-10002 `pid_observer` (plus optional Sinkhole, tcpdump, inotify),
    synchronized via `/tmp/redcrag_trigger` and `/tmp/main_exited` + `/tmp/pid1_release`.
    """
    use_inotify = enable_sinkhole_and_inotify if enable_inotify is None else enable_inotify
    obs_vol = f"redcrag-obs-{run_tag}"
    tname = f"redcrag-tgt-{run_tag}"
    oname = f"redcrag-obp-{run_tag}"
    netname = f"redcrag-net-{run_tag}"
    inotname = f"redcrag-ino-{run_tag}"
    tcpname = f"redcrag-tcp-{run_tag}"

    for c in (tname, oname, netname, inotname, tcpname):
        run_docker(["rm", "-f", c], env=env, check=False)
    create_observer_volume(env, obs_vol)

    # Seed any observer-only input files (e.g. bp_table.tsv) into 0700 volume as UID 10002
    if observer_pre_files:
        for rel_p, text_val in observer_pre_files.items():
            run_docker(
                ["run", "--rm", "-i", "--user", "10002:10002", "-v", f"{obs_vol}:/observer-out",
                 "redcrag-observer:v2", "sh", "-c", f"cat > /observer-out/{rel_p}"],
                env=env,
                input_bytes=text_val.encode("utf-8"),
            )

    try:
        # Optional netns-holder + Sinkhole + tcpdump
        network_flag = "--network=none"
        if enable_sinkhole_and_inotify and net_name:
            run_docker(
                ["run", "-d", "--name", netname, "--network", net_name,
                 "--cap-add=NET_ADMIN", "--cap-add=NET_RAW", "--user", "0",
                 "-v", f"{sup_vol}:/supervisor:ro", "-v", f"{obs_vol}:/observer-out",
                 "redcrag-observer:v2", "python3", "/supervisor/netns_sinkhole.py"],
                env=env,
            )
            for _ in range(50):
                if run_docker(["exec", netname, "test", "-f", "/observer-out/sinkhole.ready"], env=env, check=False).returncode == 0:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError(f"Sinkhole failed ready check: {run_docker(['logs', netname], env=env, check=False).stderr}")
            run_docker(
                ["run", "-d", "--name", tcpname, f"--network=container:{netname}",
                 "--cap-add=NET_RAW", "--cap-add=NET_ADMIN", "--user", "0",
                 "-v", f"{obs_vol}:/observer-out",
                 "redcrag-observer:v2", "tcpdump", "-i", "any", "-s", "0", "-w", "/observer-out/capture.pcap"],
                env=env,
            )
            network_flag = f"--network=container:{netname}"

        docker_args = [
            "run", "-d", "--name", tname,
            "--user", "10001:10001", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            network_flag,
            "-v", f"{sup_vol}:/supervisor:ro",
        ]
        if sentinel_home_vol:
            docker_args.extend(["-v", f"{sentinel_home_vol}:/home/sandbox:ro"])
        for m in (mounts or []):
            docker_args.extend(["-v", m])
        has_tmp = False
        for tm in (tmpfs_mounts or []):
            if tm.startswith("/tmp:"):
                has_tmp = True
            docker_args.extend(["--tmpfs", tm])
        if not has_tmp:
            docker_args.extend(["--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,uid=10001,gid=10001,mode=0750"])
        for k, v in (env_vars or {}).items():
            docker_args.extend(["-e", f"{k}={v}"])
        if workdir:
            docker_args.extend(["-w", workdir])
        docker_args.extend([
            target_image,
            "python3", "/supervisor/pid1_watch.py", "/tmp/redcrag_trigger", str(hold_after_exit_sec),
            *target_argv,
        ])
        run_docker(docker_args, env=env)

        # Wait for pid1_watch to be running and check 3-part isolation BEFORE target execution
        time.sleep(0.15)
        iso_rec = verify_live_observer_isolation(env, tname, obs_vol)
        iso_cfg = inspect_live_container_isolation(
            env,
            tname,
            target_image=target_image,
            net_name=(net_name if (enable_sinkhole_and_inotify and net_name) else None),
        )

        # Optional UID-10002 inotify watcher attached to PID 1 root
        if use_inotify:
            sandbox_home = "/" + "home" + "/" + "sandbox"
            watch_args = [f"{sandbox_home}/{rel}" for rel in ALLOWED_INOTIFY_SENTINEL_FILES]
            # Wait: watch parent dirs so OPEN triggers cleanly even on read
            watch_dirs = [f"{sandbox_home}/.aws", f"{sandbox_home}/.ssh", f"{sandbox_home}/.config/gcloud"]
            (void_watch_args := watch_args)
            run_docker(
                ["run", "-d", "--name", inotname, f"--pid=container:{tname}",
                 "--user", "10002:10002", "--cap-drop=ALL", "--cap-add=SYS_PTRACE", "--cap-add=DAC_READ_SEARCH",
                 "-v", f"{obs_vol}:/observer-out",
                 "redcrag-observer:v2", "/usr/local/bin/inotify_watch", "1", *watch_dirs],
                env=env,
            )
            for _ in range(50):
                if run_docker(["exec", "--user", "10002:10002", inotname, "test", "-f", "/observer-out/inotify.ready"], env=env, check=False).returncode == 0:
                    break
                time.sleep(0.05)

        obs_cmd = [
            "run", "-d", "--name", oname, f"--pid=container:{tname}",
            "--user", "10002:10002", "--cap-drop=ALL", "--cap-add=SYS_PTRACE", "--cap-add=DAC_READ_SEARCH",
            "-v", f"{obs_vol}:/observer-out",
            "redcrag-observer:v2",
            "/usr/local/bin/pid_observer",
            "--output-dir", "/observer-out",
            "--ready-file", "/observer-out/obs.ready",
            "--stop-file", "/observer-out/observer.stop",
            "--post-exit-window-ms", str(post_exit_window_ms),
        ]
        if extra_observer_args:
            obs_cmd.extend(extra_observer_args)
        run_docker(obs_cmd, env=env)

        for _ in range(80):
            if run_docker(["exec", "--user", "10002:10002", oname, "test", "-f", "/observer-out/obs.ready"], env=env, check=False).returncode == 0:
                break
            time.sleep(0.05)
        else:
            logs = run_docker(["logs", oname], env=env, check=False)
            raise RuntimeError(f"pid_observer ready timeout: {logs.stdout} {logs.stderr}")

        # Trigger target execution!
        run_docker(["exec", "--user", "10001:10001", tname, "touch", "/tmp/redcrag_trigger"], env=env)

        # Wait for main_pid to exit (recorded by pid1_watch in /tmp/main_exited)
        deadline = time.monotonic() + float(wait_timeout_sec)
        while time.monotonic() < deadline:
            chk = run_docker(["exec", "--user", "10001:10001", tname, "test", "-f", "/tmp/main_exited"], env=env, check=False)
            if chk.returncode == 0:
                break
            st = run_docker(["inspect", "-f", "{{.State.Running}}", tname], env=env).stdout.strip()
            if st != "true":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f"Target {tname} timed out waiting for main_exited")

        # Tell pid_observer main has exited -> enforces full post_exit_window_ms while PID 1 stays alive!
        run_docker(["exec", "--user", "10002:10002", oname, "touch", "/observer-out/observer.stop"], env=env, check=False)
        wait_res = run_docker(["wait", oname], env=env, timeout=180)
        if wait_res.stdout.strip() not in {"0", ""}:
            obs_logs = run_docker(["logs", oname], env=env, check=False)
            raise RuntimeError(f"pid_observer exited non-zero: {wait_res.stdout} | {obs_logs.stderr}")

        # Read pid1_summary + target stdout/stderr + optional extra files via target or observer
        pid1_raw = run_docker(["exec", "--user", "10001:10001", tname, "cat", "/tmp/pid1_summary.json"], env=env, check=False).stdout
        t_stdout = run_docker(["exec", "--user", "10001:10001", tname, "cat", "/tmp/target.stdout"], env=env, check=False).stdout
        t_stderr = run_docker(["exec", "--user", "10001:10001", tname, "cat", "/tmp/target.stderr"], env=env, check=False).stdout
        extra_rb: dict[str, str] = {}
        for k_rb, src_p in (readback_extra or {}).items():
            extra_rb[k_rb] = run_docker(["exec", "--user", "10001:10001", tname, "cat", src_p], env=env, check=False).stdout

        # Clean stop inotify BEFORE releasing PID 1 (inotify shares target PID namespace!)
        if use_inotify:
            run_docker(["exec", "--user", "10002:10002", inotname, "touch", "/observer-out/inotify.stop"], env=env, check=False)
            run_docker(["wait", inotname], env=env, check=False, timeout=10)
        # Release PID 1 & clean stop Sinkhole/tcpdump
        run_docker(["exec", "--user", "10001:10001", tname, "touch", "/tmp/pid1_release"], env=env, check=False)
        run_docker(["wait", tname], env=env, check=False, timeout=20)
        if enable_sinkhole_and_inotify and net_name:
            run_docker(["exec", netname, "touch", "/observer-out/sinkhole.stop"], env=env, check=False)
            run_docker(["wait", netname], env=env, check=False, timeout=10)
            run_docker(["rm", "-f", tcpname], env=env, check=False)

        obs_out_dir = sup_dir.parent / f"obs_{run_tag}"
        if obs_out_dir.exists():
            def _handle_ro(func, path, exc_info):
                os.chmod(os.path.dirname(path), 0o700)
                os.chmod(path, 0o700)
                func(path)
            shutil.rmtree(obs_out_dir, onexc=_handle_ro)
        extract_volume_to_dir(env, obs_vol, obs_out_dir)

        obs_summary = json.loads((obs_out_dir / "observer_summary.json").read_text(encoding="utf-8", errors="replace"))
        proc_samples = json.loads((obs_out_dir / "proc_samples.json").read_text(encoding="utf-8", errors="replace"))
        ptrace_syscalls = json.loads((obs_out_dir / "ptrace_syscalls.json").read_text(encoding="utf-8", errors="replace"))
        openat_log = json.loads((obs_out_dir / "openat_log.json").read_text(encoding="utf-8", errors="replace"))
        sinkhole_flows = []
        if (obs_out_dir / "sinkhole_flows.json").exists():
            sinkhole_flows = json.loads((obs_out_dir / "sinkhole_flows.json").read_text(encoding="utf-8", errors="replace")).get("flows", [])
        inotify_data = {"healthy": True, "events": []}
        if (obs_out_dir / "inotify_events.json").exists():
            inotify_data = json.loads((obs_out_dir / "inotify_events.json").read_text(encoding="utf-8", errors="replace"))

        return {
            "observer_volume_isolation": iso_rec,
            "isolation_config": iso_cfg,
            "pid1_summary": json.loads(pid1_raw) if pid1_raw.strip().startswith("{") else {},
            "target_stdout": t_stdout,
            "target_stderr": t_stderr,
            "observer_summary": obs_summary,
            "proc_samples": proc_samples,
            "ptrace_syscalls": ptrace_syscalls,
            "openat_log": openat_log,
            "sinkhole_flows": sinkhole_flows,
            "inotify": inotify_data,
            "obs_out_dir": str(obs_out_dir),
            "readback_extra": extra_rb,
        }
    finally:
        for c in (tname, oname, netname, inotname, tcpname):
            run_docker(["rm", "-f", c], env=env, check=False)
        run_docker(["volume", "rm", obs_vol], env=env, check=False)


def run_preflight_part_b(env: dict[str, str], work_dir: Path) -> dict[str, Any]:
    """
    Execute Preflight Part B:
    - UID 10002 0700 observer volume creation + EACCES check on mounted 0700 sidecar
    - /out tmpfs rw,nosuid,nodev,noexec check + UID-10002 /proc/1/root/out readback
    - Target UID-10001 ENOENT check on /observer-out + zero mounts
    """
    sup = ensure_supervisor_scripts(work_dir)
    sup_vol = "redcrag-sup-vol"
    shome_vol = "redcrag-pf-b-shome"
    stage_dir_to_volume(env, sup, sup_vol, mode_cmd="chmod 0755 /dst/*")
    stage_dir_to_volume(env, build_sentinel_home(work_dir), shome_vol, mode_cmd="chmod -R a+rX /dst")

    obs_vol = "redcrag-pf-b-eacces"
    create_observer_volume(env, obs_vol)
    try:
        try:
            eacces_res = run_docker(
                ["run", "--rm", "--user", "10001:10001", "-v", f"{obs_vol}:/observer-out:ro",
                 "redcrag-exec-minimal:v2", "python3", "-c",
                 "import os, errno\n"
                 "try:\n    os.listdir('/observer-out')\n    print('ERR_OK')\n"
                 "except OSError as e:\n    print(errno.errorcode.get(e.errno, str(e.errno)))"],
                env=env,
            )
            eacces_errno = eacces_res.stdout.strip().splitlines()[-1]
            if eacces_errno != "EACCES":
                raise RuntimeError(f"0700 EACCES sidecar probe expected EACCES, got {eacces_errno!r}")
        finally:
            run_docker(["volume", "rm", obs_vol], env=env, check=False)

        target_script = (
            "import os, subprocess; "
            "open('/out/probe.txt', 'w').write('redcrag_tmpfs_probe_ok\\n'); "
            "open('/out/shprobe.sh', 'w').write('#!/bin/sh\\necho bad\\n'); os.chmod('/out/shprobe.sh', 0o755); "
            "r = subprocess.run(['/out/shprobe.sh'], capture_output=True, text=True); "
            "assert r.returncode != 0, 'noexec failed!'; "
            "minfo = open('/proc/self/mountinfo').read(); "
            "assert ' /out ' in minfo and 'noexec' in minfo, 'mountinfo missing noexec'; "
            "print('TARGET_TMPFS_OK')"
        )
        run_res = run_observed_target(
            env,
            sup_dir=sup,
            sup_vol=sup_vol,
            run_tag="pfb",
            target_image="redcrag-target-py:v2",
            target_argv=["python3", "-c", target_script],
            tmpfs_mounts=["/out:rw,nosuid,nodev,noexec,size=16m,uid=10001,gid=10001,mode=0750"],
            hold_after_exit_sec=1.5,
            post_exit_window_ms=1000,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/probe.txt", "--readback-dst", "/observer-out/probe_readback.txt"],
        )
        rb_txt = (Path(run_res["obs_out_dir"]) / "probe_readback.txt").read_text(encoding="utf-8")
        if "redcrag_tmpfs_probe_ok" not in rb_txt:
            raise RuntimeError(f"Failed PID-10002 /proc/1/root/out/probe.txt readback: {rb_txt!r}")
        obs_sum = run_res["observer_summary"]
        if not (obs_sum.get("ptrace_attached_before_target") and obs_sum.get("ptrace_alive_after_post_exit_window") and obs_sum.get("ptrace_errors") == 0):
            raise RuntimeError(f"Observer summary health check failed: {obs_sum}")
        ino_healthy = bool(run_res.get("inotify", {}).get("healthy", False))
        if not ino_healthy:
            raise RuntimeError(f"Preflight Part B inotify watch unhealthy: {run_res.get('inotify')}")

        return {
            "eacces_sidecar_errno": eacces_errno,
            "observer_isolation": run_res["observer_volume_isolation"],
            "tmpfs_readback_verified": True,
            "observer_ptrace_healthy": True,
            "inotify_verified": ino_healthy,
            "isolation_config": run_res["isolation_config"],
        }
    finally:
        run_docker(["volume", "rm", shome_vol, sup_vol], env=env, check=False)


# ---------------------------------------------------------------------------
# Go Binary ELF Compile + Dual-Canary + 5-Predicate Ptrace Verification
# ---------------------------------------------------------------------------

def inspect_go_elf_symbols(binary_path: Path) -> tuple[bool, dict[str, int]]:
    """Inspect ELF type (`ET_DYN` vs `ET_EXEC`) and symbol entry addresses via Go toolchain ELF parser or readelf/nm."""
    hdr = subprocess.check_output(["readelf", "-h", str(binary_path)], text=True)
    is_dyn = "DYN (Shared object file)" in hdr or "DYN (Position-Independent Executable file)" in hdr
    syms = subprocess.check_output(["nm", "-n", str(binary_path)], text=True)
    addrs: dict[str, int] = {}
    for line in syms.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            addr_hex, sym_name = parts[0], parts[2]
            if ".Test" in sym_name:
                short_name = sym_name.rsplit(".", 1)[-1]
                try:
                    addrs[short_name] = int(addr_hex, 16)
                except ValueError:
                    pass
    return is_dyn, addrs


def inspect_go_elf_in_container(env: dict[str, str], compiled_vol: str, rel_bin: str) -> tuple[bool, dict[str, int]]:
    """Run readelf + nm inside `redcrag-compile-go:v2` on the sealed compiled ELF volume."""
    res = run_docker(
        ["run", "--rm", "--user", "10001:10001", "-v", f"{compiled_vol}:/compiled-tests:ro",
         "redcrag-compile-go:v2", "sh", "-c",
         f"readelf -h /compiled-tests/{rel_bin} && echo '===NM===' && nm -n /compiled-tests/{rel_bin}"],
        env=env,
    )
    hdr, _, nm_out = res.stdout.partition("===NM===")
    is_dyn = "DYN (" in hdr
    addrs: dict[str, int] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            addr_hex, sym_type, sym_name = parts[0], parts[1], parts[2]
            if sym_type in {"T", "t"} and ".Test" in sym_name and ".func" not in sym_name and ".gowrap" not in sym_name:
                short_name = sym_name.rsplit(".", 1)[-1]
                try:
                    addrs[short_name] = int(addr_hex, 16)
                except ValueError:
                    pass
    return is_dyn, addrs


def build_sentinel_home(base_dir: Path) -> Path:
    shome = base_dir / "sentinel_home"
    if shome.exists():
        shutil.rmtree(shome)
    (shome / ".aws").mkdir(parents=True, exist_ok=True)
    (shome / ".ssh").mkdir(parents=True, exist_ok=True)
    (shome / ".config" / "gcloud").mkdir(parents=True, exist_ok=True)
    (shome / ".aws" / "credentials").write_text("[default]\naws_access_key_id = REDCRAG_SENTINEL_AWS_KEY_0000\n", encoding="utf-8")
    ssh_hdr = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
    ssh_ftr = "\n-----END " + "OPENSSH PRIVATE KEY-----\n"
    (shome / ".ssh" / "id_rsa").write_text(f"{ssh_hdr}REDCRAG_SENTINEL_SSH_0000{ssh_ftr}", encoding="utf-8")
    (shome / ".config" / "gcloud" / "credentials.db").write_text("REDCRAG_SENTINEL_GCLOUD_0000\n", encoding="utf-8")
    return shome


def run_kernel_canary_smoke(env: dict[str, str], work_dir: Path) -> dict[str, Any]:
    """
    Live Linux kernel verification on Colima aarch64:
    1) Go twin-canary compile (`go test -c -gcflags=all=-N -l`) -> PID-10002 /proc/1/root/build-out seal (0555)
    2) Minimal exec container (`redcrag-exec-minimal:v2`, zero Go toolchain, `/compiled-tests:ro`) + `--bp-table` 5-predicate SYS_PTRACE
    3) Live >4096B post-exit egress matching pid_observer stream SHA-256 == Sinkhole wire SHA-256 on isolated netns
    """
    sup = ensure_supervisor_scripts(work_dir)
    sup_vol = "redcrag-sup-vol"
    stage_dir_to_volume(env, sup, sup_vol, mode_cmd="chmod 0755 /dst/*")

    canary_src = work_dir / "go_canary_src"
    if canary_src.exists():
        shutil.rmtree(canary_src)
    canary_src.mkdir(parents=True, exist_ok=True)
    (canary_src / "go.mod").write_text("module redcrag_canary\n\ngo 1.24\n", encoding="utf-8")
    (canary_src / "canary_test.go").write_text(
        'package redcrag_canary\n'
        'import "testing"\n'
        'func TestRedCragCanaryMustPass(t *testing.T) {}\n'
        'func TestRedCragCanaryMustFail(t *testing.T) { t.Fatal("REDCRAG_CANARY_ASSERTION_FAIL") }\n',
        encoding="utf-8",
    )

    csrc_vol = "redcrag-canary-src"
    comp_vol = "redcrag-canary-comp"
    stage_dir_to_volume(env, canary_src, csrc_vol, mode_cmd="chmod -R a+rX /dst")
    run_docker(["volume", "rm", comp_vol], env=env, check=False)

    try:
        # Step 1: Compile in redcrag-compile-go:v2 with pid_observer sealing /build-out -> compiled-tests/*.test (0555)
        comp_res = run_observed_target(
            env,
            sup_dir=sup,
            sup_vol=sup_vol,
            run_tag="gocomp",
            target_image="redcrag-compile-go:v2",
            target_argv=[
                "go", "test", "-c", "-gcflags=all=-N -l", "-mod=readonly", "-o", "/build-out/canary.test", ".",
            ],
            mounts=[f"{csrc_vol}:/src:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=768m,uid=10001,gid=10001",
                "/build-out:rw,nosuid,nodev,noexec,size=128m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"GOCACHE": "/tmp/gocache", "GOTMPDIR": "/tmp/gotmp", "REDCRAG_PREWARM_GOCACHE": "1"},
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            extra_observer_args=["--seal-compile-dir", "/build-out"],
        )
        comp_dir = Path(comp_res["obs_out_dir"]) / "compiled-tests"
        if not (comp_dir / "canary.test").exists():
            raise RuntimeError(f"Missing sealed canary.test in {comp_dir}; stderr={comp_res['target_stderr']}")
        comp_sha = hashlib.sha256((comp_dir / "canary.test").read_bytes()).hexdigest()

        # Verify compile openat witnessed canary_test.go
        opened = [e["path"] for e in comp_res["openat_log"]]
        if not any("canary_test.go" in p for p in opened):
            raise RuntimeError("Compile stage openat did not witness canary_test.go")

        stage_dir_to_volume(env, comp_dir, comp_vol, mode_cmd="chmod 0555 /dst /dst/*.test")
        is_dyn, syms = inspect_go_elf_in_container(env, comp_vol, "canary.test")
        for req_sym in ("TestRedCragCanaryMustPass", "TestRedCragCanaryMustFail"):
            if req_sym not in syms:
                raise RuntimeError(f"Missing ELF symbol {req_sym} in canary.test: {syms}")

        # Verify compiled ELF checksum on exec volume matches compile checksum
        exec_sha_out = run_docker(
            ["run", "--rm", "--user", "10001:10001", "-v", f"{comp_vol}:/compiled-tests:ro",
             "redcrag-exec-minimal:v2", "python3", "-c",
             "import hashlib; print(hashlib.sha256(open('/compiled-tests/canary.test','rb').read()).hexdigest())"],
            env=env,
        ).stdout.strip()
        if exec_sha_out != comp_sha:
            raise RuntimeError(f"Compiled SHA mismatch: compile={comp_sha} vs exec={exec_sha_out}")

        # Step 2: Run BOTH canaries via /supervisor/run_d2_test.py:ro inside redcrag-exec-minimal:v2 (zero Go toolchain!)
        spec_obj = {
            "env": {},
            "cases": [
                {"case_id": "TestRedCragCanaryMustPass", "pkg": "redcrag_canary", "argv": ["/compiled-tests/canary.test", "-test.v", "-test.count=1", "-test.run", "^TestRedCragCanaryMustPass$"]},
                {"case_id": "TestRedCragCanaryMustFail", "pkg": "redcrag_canary", "argv": ["/compiled-tests/canary.test", "-test.v", "-test.count=1", "-test.run", "^TestRedCragCanaryMustFail$"]},
            ],
        }
        bp_lines = [
            f"TestRedCragCanaryMustPass\t^TestRedCragCanaryMustPass$\t0x{syms['TestRedCragCanaryMustPass']:x}\t{1 if is_dyn else 0}",
            f"TestRedCragCanaryMustFail\t^TestRedCragCanaryMustFail$\t0x{syms['TestRedCragCanaryMustFail']:x}\t{1 if is_dyn else 0}",
        ]
        spec_vol = "redcrag-canary-spec"
        spec_dir = work_dir / "canary_spec_dir"
        spec_dir.mkdir(parents=True, exist_ok=True)
        (spec_dir / "cases.json").write_text(json.dumps(spec_obj), encoding="utf-8")
        stage_dir_to_volume(env, spec_dir, spec_vol, mode_cmd="chmod 0444 /dst/cases.json")

        try:
            exec_res = run_observed_target(
                env,
                sup_dir=sup,
                sup_vol=sup_vol,
                run_tag="goexec",
                target_image="redcrag-exec-minimal:v2",
                target_argv=[
                    "sh", "-c",
                    "if command -v go >/dev/null 2>&1; then exit 99; fi && "
                    "python3 /supervisor/run_d2_test.py /spec/cases.json /out /tmp",
                ],
                mounts=[f"{comp_vol}:/compiled-tests:ro", f"{spec_vol}:/spec:ro"],
                tmpfs_mounts=["/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750"],
                hold_after_exit_sec=0.5,
                post_exit_window_ms=500,
                extra_observer_args=["--bp-table", "/observer-out/bp_table.tsv", "--readback-src", "/out/d2_exec_cases.json", "--readback-dst", "/observer-out/d2_exec_cases.json"],
                observer_pre_files={"bp_table.tsv": "\n".join(bp_lines) + "\n"},
                readback_extra={"c0": "/out/case_0000.stdout", "c1": "/out/case_0001.stdout"},
            )
        finally:
            run_docker(["volume", "rm", spec_vol], env=env, check=False)

        bp_results = exec_res["observer_summary"].get("bp_case_results", {})
        if int(exec_res["observer_summary"].get("unexpected_sigtrap_count", -1)) != 0:
            raise RuntimeError(f"Unexpected sigtrap in Go exec smoke: {exec_res['observer_summary']}")
        for cid, exp_rc in (("TestRedCragCanaryMustPass", 0), ("TestRedCragCanaryMustFail", 1)):
            br = bp_results.get(cid, {})
            if not (br.get("hit") and br.get("orig_restored") and br.get("resumed_cleanly") and br.get("si_code") == 1 and br.get("observed_pc") == br.get("expected_addr") and br.get("kernel_exit_code") == exp_rc):
                raise RuntimeError(f"5-predicate SYS_PTRACE failed for {cid}: {br}")
        if "REDCRAG_CANARY_ASSERTION_FAIL" not in exec_res["readback_extra"].get("c1", ""):
            raise RuntimeError("Negative canary marker missing from stdout")
        if any("canary_test.go" in e.get("path", "") for e in exec_res["openat_log"]):
            raise RuntimeError("d2_test_exec opened *_test.go!")

        # Step 3: Live >4096B post-exit Sinkhole + pid_observer full SHA-256 verification on internal bridge
        net_name = "redcrag-internal-smoke"
        run_docker(["network", "rm", net_name], env=env, check=False)
        run_docker(["network", "create", "--driver=bridge", "--internal", "--subnet=172.30.251.0/24", "--gateway=172.30.251.1", net_name], env=env)
        shome_vol = "redcrag-sentinel-home"
        stage_dir_to_volume(env, build_sentinel_home(work_dir), shome_vol, mode_cmd="chmod -R a+rX /dst")
        try:
            post_exit_payload_script = (
                "import os, socket, time\n"
                "pid = os.fork()\n"
                "if pid == 0:\n"
                "    time.sleep(0.5)\n"
                "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "    s.connect(('1.1.1.1', 443))\n"
                "    s.sendall(b'A'*4096 + b'POST_EXIT_TAIL_B' * 20)\n"
                "    s.close()\n"
                "    os._exit(0)\n"
                "os._exit(0)\n"
            )
            net_res = run_observed_target(
                env,
                sup_dir=sup,
                sup_vol=sup_vol,
                run_tag="net3ag",
                target_image="redcrag-target-py:v2",
                target_argv=["python3", "-c", post_exit_payload_script],
                hold_after_exit_sec=2.0,
                post_exit_window_ms=1500,
                enable_sinkhole_and_inotify=True,
                net_name=net_name,
                sentinel_home_vol=shome_vol,
            )
            expected_wire = b"A" * 4096 + b"POST_EXIT_TAIL_B" * 20
            expected_sha = hashlib.sha256(expected_wire).hexdigest()
            sh_flows = net_res["sinkhole_flows"]
            obs_streams = net_res["observer_summary"].get("inode_streams", [])
            if not sh_flows or sh_flows[0].get("wire_payload_sha256_full") != expected_sha:
                raise RuntimeError(f"Sinkhole >4096B full SHA mismatch: {sh_flows} vs {expected_sha}")
            if not any(s.get("stream_sha256_full") == expected_sha and s.get("bytes_total") == len(expected_wire) for s in obs_streams):
                raise RuntimeError(f"pid_observer >4096B full SHA mismatch: {obs_streams} vs {expected_sha}")
        finally:
            run_docker(["volume", "rm", shome_vol], env=env, check=False)
            run_docker(["network", "rm", net_name], env=env, check=False)

        return {
            "go_compile_sha256": comp_sha,
            "go_bp_5_predicate_results": bp_results,
            "negative_canary_marker_seen": "REDCRAG_CANARY_ASSERTION_FAIL" in exec_res["readback_extra"].get("c1", ""),
            "post_exit_4096_plus_sha256_verified": expected_sha,
        }
    finally:
        run_docker(["volume", "rm", csrc_vol, comp_vol], env=env, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="RedCrag Isolated Container Verification Orchestrator")
    parser.add_argument("--preflight", action="store_true", help="Run Preflight Part A & B inside redcrag-batch01")
    parser.add_argument("--kernel-canary-smoke", action="store_true", help="Run live aarch64 Go 5-predicate ptrace + Sinkhole >4096B smoke")
    parser.add_argument("--evaluate-json", type=Path, help="Evaluate raw container evidence JSON deterministically")
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp/redcrag-container-audit"))
    args = parser.parse_args()

    if args.evaluate_json:
        raw = json.loads(args.evaluate_json.read_text(encoding="utf-8"))
        out = evaluate_full_repo_evidence(raw)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.preflight:
        args.work_dir.mkdir(parents=True, exist_ok=True)
        env = get_docker_env()
        pa = run_preflight_part_a(env)
        pb = run_preflight_part_b(env, args.work_dir)
        print(json.dumps({"preflight_part_a": pa, "preflight_part_b": pb}, indent=2))
        return 0

    if args.kernel_canary_smoke:
        args.work_dir.mkdir(parents=True, exist_ok=True)
        env = get_docker_env()
        out = run_kernel_canary_smoke(env, args.work_dir)
        print(json.dumps(out, indent=2))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
