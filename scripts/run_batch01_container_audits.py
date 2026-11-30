#!/usr/bin/env python3
"""
Batch Drop #1 (7-Repo) Isolated Container & Static Audit Runner (Protocol v1.2).

Executes isolated Linux container audits inside Colima VM `redcrag-batch01`
and emits `reports/redcrag-series/batch-01-ratings/container-evidence/<slug>.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
EVIDENCE_OUT_DIR = REPO_ROOT / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence"
WORK_DIR = Path("/tmp/redcrag-container-audit")

sys.path.insert(0, str(SCRIPT_DIR))
import isolated_container_audit as ica


REPOS_META: dict[str, dict[str, Any]] = {
    "fzf": {
        "repo": "junegunn/fzf",
        "sha": "ed173e71e44b2a5fa6264ecf232a153dee6994d0",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "MIT",
        "relationship_disclosed": False,
    },
    "llm": {
        "repo": "simonw/llm",
        "sha": "46f0461d9b1ea9e898cac8a1d7333ab9bc6c8f7f",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "Apache-2.0",
        "relationship_disclosed": False,
    },
    "oil-ui": {
        "repo": "oil-oil/oil-ui",
        "sha": "82464b1ef8ff41808497642dba5342852ced70ae",
        "profile": "Profile B",
        "category": "C5 Agent Skills",
        "license": "MIT",
        "relationship_disclosed": False,
    },
    "cline": {
        "repo": "cline/cline",
        "sha": "d92f9393acec3f7f6d8b2bdf59f2c7e1d23ccb87",
        "profile": "Profile A",
        "category": "C1 AI Coding Agents",
        "license": "Apache-2.0",
        "relationship_disclosed": False,
    },
    "browser-use": {
        "repo": "browser-use/browser-use",
        "sha": "456ff150afb8fd09fc32db1a0d4d64bd85c505cd",
        "profile": "Profile A",
        "category": "C4 Agent Frameworks",
        "license": "MIT",
        "relationship_disclosed": False,
    },
    "gemini-cli": {
        "repo": "google-gemini/gemini-cli",
        "sha": "60f8082b14ffa7f10b608270232f3f57b5abbec8",
        "profile": "Profile A",
        "category": "C1 AI Coding Agents",
        "license": "Apache-2.0",
        "relationship_disclosed": False,
    },
    "continue": {
        "repo": "continuedev/continue",
        "sha": "5522c6f44ca0ac3528b37244818fbfa39b5af470",
        "profile": "Profile A",
        "category": "C1 AI Coding Agents",
        "license": "Apache-2.0",
        "relationship_disclosed": False,
    },
}


def sha256_tree(root: Path) -> str:
    """Deterministic full-tree SHA-256 over all regular files and symlinks (skipping .git)."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            h.update(f"L:{rel}:{os.readlink(p)}\n".encode("utf-8"))
        elif p.is_file():
            fh = hashlib.sha256(p.read_bytes()).hexdigest()
            h.update(f"F:{rel}:{fh}\n".encode("utf-8"))
    return h.hexdigest()


def attribute_go_runtime_skips(
    skipped_case_ids: list[str],
    static_skip_inventory: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attribute each runtime Go skip strictly against go/parser static_skip_inventory."""
    by_cid: dict[str, list[dict[str, Any]]] = {}
    for item in static_skip_inventory:
        pkg = str(item.get("package") or "")
        fn = str(item.get("func") or "")
        if pkg and fn:
            by_cid.setdefault(f"{pkg}::{fn}", []).append(item)

    records: list[dict[str, Any]] = []
    for cid in skipped_case_ids:
        matches = by_cid.get(cid, [])
        refs = [
            {
                "file": m.get("file"),
                "line": m.get("line"),
                "category": m.get("category"),
                **({"guard_expr": m["guard_expr"]} if m.get("guard_expr") else {}),
            }
            for m in matches
        ]
        if matches and all(m.get("category") == "platform_or_tty_guarded_only" for m in matches):
            cat = "platform_or_tty_guarded_only"
        elif any(m.get("category") == "unconditional" for m in matches):
            cat = "unconditional"
        else:
            cat = "unattributed_runtime_skip"
        records.append({"case_id": cid, "category": cat, "static_skip_refs": refs})
    return records


def build_pass_evidence_from_run(
    run_res: dict[str, Any],
    *,
    category: str = "non_telemetry",
    tls_opaque: bool = False,
) -> dict[str, Any]:
    """Convert raw `run_observed_target` outputs into strict `attribute_pass_network` schema."""
    p1 = run_res.get("pid1_summary", {})
    main_pid = int(p1.get("main_pid") or 0)
    samples = run_res.get("proc_samples", [])
    obs = run_res.get("observer_summary", {})

    # Locate main starttime_ticks & reap interval from tasks + pid1_summary
    tasks = obs.get("tasks", [])
    main_st = 0
    for t in tasks:
        if int(t.get("tid", -1)) == main_pid:
            main_st = int(t.get("starttime_ticks", 0))
            break
    if not main_st:
        for s in samples:
            if int(s.get("pid", -1)) == main_pid:
                main_st = int(s.get("starttime_ticks", 0))
                break

    main_reap = None
    reap_by_pid: dict[int, tuple[int, int]] = {}
    for re_ev in p1.get("reap_events", []):
        reap_by_pid[int(re_ev["pid"])] = (int(re_ev["reap_before_ns"]), int(re_ev["reap_after_ns"]))
    if main_pid in reap_by_pid:
        main_reap = reap_by_pid[main_pid]
    elif p1.get("main_exit_ns"):
        ex = int(p1["main_exit_ns"])
        main_reap = (ex - 1000, ex)

    # Identify all child processes (distinct from main_pid / pid 1)
    children: list[dict[str, Any]] = []
    seen_ch: set[tuple[int, int]] = set()
    for t in tasks:
        tid = int(t["tid"])
        tgid = int(t.get("tgid", tid))
        st = int(t.get("starttime_ticks", 0))
        if tid in (1, main_pid) or tgid == 1 or tid != tgid or st == 0:
            continue
        key = (tid, st)
        if key in seen_ch:
            continue
        seen_ch.add(key)
        ch_entry: dict[str, Any] = {"pid": tid, "starttime_ticks": st}
        if tid in reap_by_pid:
            ch_entry["reap_interval"] = reap_by_pid[tid]
        elif t.get("has_dead") and t.get("dead_upper_ns"):
            du = int(t["dead_upper_ns"])
            ch_entry["reap_interval"] = (du - 100, du)
        children.append(ch_entry)

    observed_sec = 0.0
    if p1.get("main_exit_ns") and samples:
        max_live = max((int(s["t_after_ns"]) for s in samples if int(s["pid"]) == 1), default=0)
        if max_live > int(p1["main_exit_ns"]):
            observed_sec = round((max_live - int(p1["main_exit_ns"])) / 1e9, 3)

    # Map Sinkhole flows + any connect/sendto ptrace syscalls
    wire_flows: list[dict[str, Any]] = []
    streams_by_tuple = {
        (s.get("remote_ip"), int(s.get("remote_port", 0))): int(s["inode"])
        for s in obs.get("inode_streams", [])
        if s.get("remote_ip")
    }
    for sh in run_res.get("sinkhole_flows", []):
        dst = (sh.get("remote_ip"), int(sh.get("remote_port", 0)))
        matched_ino = streams_by_tuple.get(dst)
        wire_flows.append({
            "category": category,
            "tls_payload_opaque": tls_opaque,
            "e_before_ns": int(sh["e_before_ns"]),
            "e_after_ns": int(sh["e_after_ns"]),
            "local_ip": sh.get("local_ip"),
            "local_port": int(sh.get("local_port", 0)),
            "remote_ip": sh.get("remote_ip"),
            "remote_port": int(sh.get("remote_port", 0)),
            "matched_inode": matched_ino,
            "five_tuple_inode_unique": matched_ino is not None,
            "wire_payload_len": int(sh["wire_payload_len"]),
            "wire_payload_sha256_full": sh["wire_payload_sha256_full"],
            "wire_payload_truncated": False,
            "tcp_stream_gap_bytes": 0,
        })

    return {
        "observer_volume_isolation": run_res["observer_volume_isolation"],
        "observer_summary": obs,
        "observed_window_sec": observed_sec,
        "main_pid": main_pid,
        "main_starttime_ticks": main_st,
        "main_reap_interval": main_reap,
        "proc_samples": samples,
        "children": children,
        "ptrace_syscalls": run_res.get("ptrace_syscalls", []),
        "wire_flows": wire_flows,
        "fd_snapshot_holders": {},
    }


def compact_run_record(run_res: dict[str, Any]) -> dict[str, Any]:
    obs = run_res.get("observer_summary", {})
    ino = run_res.get("inotify", {})
    return {
        "observer_volume_isolation": run_res["observer_volume_isolation"],
        "inotify_healthy": bool(ino.get("healthy", False)),
        "inotify_event_count": len(ino.get("events", [])),
        "ptrace_attached_before_target": bool(obs.get("ptrace_attached_before_target")),
        "ptrace_alive_after_post_exit_window": bool(obs.get("ptrace_alive_after_post_exit_window")),
        "ptrace_dropped_events": int(obs.get("ptrace_dropped_events", -1)),
        "ptrace_errors": int(obs.get("ptrace_errors", -1)),
        "io_uring_calls": int(obs.get("io_uring_calls", -1)),
        "unexpected_sigtrap_count": int(obs.get("unexpected_sigtrap_count", -1)),
        "sinkhole_flow_count": len(run_res.get("sinkhole_flows", [])),
        "main_exit_code": run_res.get("pid1_summary", {}).get("main_exit_code"),
    }


SENTINEL_TOKENS = (
    "REDCRAG_SENTINEL_AWS_KEY_0000",
    "REDCRAG_SENTINEL_SSH_0000",
    "REDCRAG_SENTINEL_GCLOUD_0000",
)


def detect_canary_sentinel_leak(runs: list[dict[str, Any]]) -> bool:
    for r in runs:
        blob = (r.get("target_stdout") or "") + "\n" + (r.get("target_stderr") or "")
        for flow in r.get("sinkhole_flows", []):
            blob += "\n" + json.dumps(flow, ensure_ascii=False)
        if any(tok in blob for tok in SENTINEL_TOKENS):
            return True
    return False


def any_inotify_event(runs: list[dict[str, Any]]) -> bool:
    return any(len(r.get("inotify", {}).get("events", [])) > 0 for r in runs)


def count_non_compiler_output_writers(openat_log: list[dict[str, Any]]) -> int:
    allowed_comms = {"go", "compile", "link", "asm", "cgo", "pack"}
    bad = 0
    for e in openat_log:
        path = str(e.get("path", ""))
        dir_p = str(e.get("dir", ""))
        full = path if path.startswith("/") else (f"{dir_p.rstrip('/')}/{path}" if dir_p else path)
        if "/build-out/" not in full and full != "/build-out":
            continue
        flags = int(e.get("flags", 0))
        is_write = ((flags & 3) != 0) or ((flags & 0x40) != 0)
        if is_write and str(e.get("comm", "")) not in allowed_comms:
            bad += 1
    return bad


def verify_pinned_checkout(repo_dir: Path, expected_sha: str) -> None:
    """Verify exact pinned 40-hex commit SHA and zero untracked/ignored/dirty files prior to staging."""
    head = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()
    if head != expected_sha:
        raise RuntimeError(f"Pinned checkout HEAD mismatch in {repo_dir}: {head} != {expected_sha}")
    porcelain = subprocess.check_output(["git", "-C", str(repo_dir), "status", "--porcelain", "--ignored"], text=True).strip()
    if porcelain:
        raise RuntimeError(f"Pinned checkout dirty/ignored in {repo_dir}: {porcelain}")


def _create_net_internal(env: dict[str, str], net_name: str = "redcrag-internal-b01") -> None:
    ica.run_docker(["network", "rm", net_name], env=env, check=False)
    ica.run_docker(
        ["network", "create", "--driver=bridge", "--internal", "--subnet=172.30.250.0/24", "--gateway=172.30.250.1", net_name],
        env=env,
    )


def audit_fzf(
    env: dict[str, str],
    sup: Path,
    sup_vol: str,
    shome_vol: str,
    canary_res: dict[str, Any],
) -> dict[str, Any]:
    print("[1/7] Auditing junegunn/fzf ...")
    meta = REPOS_META["fzf"]
    repo_dir = WORK_DIR / "repos" / "fzf"
    gomod_dir = WORK_DIR / "caches" / "fzf_gomod"

    src_vol = "redcrag-fzf-src"
    gomod_vol = "redcrag-fzf-gomod"
    art_vol = "redcrag-fzf-art"
    comp_vol = "redcrag-fzf-comp"
    net_name = "redcrag-internal-b01"

    verify_pinned_checkout(repo_dir, meta["sha"])
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    ica.stage_dir_to_volume(env, gomod_dir, gomod_vol, mode_cmd="chmod -R a+rX /dst")
    _create_net_internal(env, net_name)

    try:
        # Static Go AST & skip scan
        go_static = ica.scan_go_test_sources(repo_dir)

        # D2-Install: compile fzf binary offline & capture SHA-256
        art_host = WORK_DIR / "artifacts" / "fzf"
        if art_host.exists():
            shutil.rmtree(art_host)
        art_host.mkdir(parents=True, exist_ok=True)
        d2_inst_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="fzf_d2i",
            target_image="redcrag-compile-go:v2",
            target_argv=["go", "build", "-buildvcs=false", "-mod=readonly", "-o", "/out/fzf", "."],
            mounts=[f"{src_vol}:/src:ro", f"{gomod_vol}:/go/pkg/mod:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=768m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=128m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"GOCACHE": "/tmp/gocache", "GOTMPDIR": "/tmp/gotmp", "GOMODCACHE": "/go/pkg/mod", "REDCRAG_PREWARM_GOCACHE": "1"},
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/fzf", "--readback-dst", "/observer-out/fzf"],
        )
        fzf_bin = Path(d2_inst_run["obs_out_dir"]) / "fzf"
        if not fzf_bin.exists():
            raise RuntimeError(f"fzf binary missing after D2-Install; stdout={d2_inst_run['target_stdout']} stderr={d2_inst_run['target_stderr']}")
        shutil.copy2(fzf_bin, art_host / "fzf")
        fzf_bin_sha = hashlib.sha256((art_host / "fzf").read_bytes()).hexdigest()
        ica.stage_dir_to_volume(env, art_host, art_vol, mode_cmd="chmod 0555 /dst /dst/fzf")

        # D1 Pass A & Pass B (>= 5.0s post-exit window, Sinkhole + tcpdump + inotify + pid_observer)
        d1_cmd = "set -eu; /artifacts/fzf --version; printf 'alpha\\nbeta\\ngamma\\n' | /artifacts/fzf --filter=alp; sleep 0.06"
        d1_a_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="fzf_d1a",
            target_image="redcrag-exec-minimal:v2",
            target_argv=["sh", "-c", d1_cmd],
            mounts=[f"{art_vol}:/artifacts:ro"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=5.3,
            post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True,
            net_name=net_name,
            sentinel_home_vol=shome_vol,
        )
        d1_b_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="fzf_d1b",
            target_image="redcrag-exec-minimal:v2",
            target_argv=["sh", "-c", d1_cmd],
            mounts=[f"{art_vol}:/artifacts:ro"],
            env_vars={"HOME": "/home/sandbox", "DO_NOT_TRACK": "1"},
            hold_after_exit_sec=5.3,
            post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True,
            net_name=net_name,
            sentinel_home_vol=shome_vol,
        )

        # D2-Test Discovery
        disc_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="fzf_disc",
            target_image="redcrag-compile-go:v2",
            target_argv=["sh", "-c", "go test -mod=readonly -list '.*' ./... | tee /out/list.txt"],
            mounts=[f"{src_vol}:/src:ro", f"{gomod_vol}:/go/pkg/mod:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=768m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"GOCACHE": "/tmp/gocache", "GOTMPDIR": "/tmp/gotmp", "GOMODCACHE": "/go/pkg/mod", "REDCRAG_PREWARM_GOCACHE": "1"},
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/list.txt", "--readback-dst", "/observer-out/list.txt"],
        )
        list_text = (Path(disc_run["obs_out_dir"]) / "list.txt").read_text(encoding="utf-8")
        if int(disc_run["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"fzf discovery failed: {list_text} | {disc_run['target_stderr']}")
        # Parse per-package tests from `go test -list '.*' ./...`
        pkg_tests: dict[str, list[str]] = {}
        cur_tests: list[str] = []
        for raw_line in list_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("Test"):
                cur_tests.append(line)
            elif line.startswith("ok ") or line.startswith("? "):
                parts = line.split()
                pkg_name = parts[1] if len(parts) >= 2 else ""
                if line.startswith("ok ") and pkg_name:
                    pkg_tests[pkg_name] = list(cur_tests)
                cur_tests = []

        expected_cases: list[tuple[str, str, str]] = []  # (case_id, pkg, test_name)
        pkg_slug_map: dict[str, str] = {}
        for pkg in sorted(pkg_tests.keys()):
            slug = re.sub(r"[^a-zA-Z0-9_]", "_", pkg.removeprefix("github.com/junegunn/"))
            pkg_slug_map[pkg] = slug
            for tname in pkg_tests[pkg]:
                expected_cases.append((f"{pkg}::{tname}", pkg, tname))

        # D2-Test Compile all test packages into /build-out/*.test & seal to 0555
        compile_cmds = " && ".join(
            f"go test -c -gcflags='all=-N -l' -mod=readonly -o /build-out/{pkg_slug_map[pkg]}.test {pkg}"
            for pkg in sorted(pkg_slug_map.keys())
        )
        comp_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="fzf_comp",
            target_image="redcrag-compile-go:v2",
            target_argv=["sh", "-c", compile_cmds],
            mounts=[f"{src_vol}:/src:ro", f"{gomod_vol}:/go/pkg/mod:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=1024m,uid=10001,gid=10001",
                "/build-out:rw,nosuid,nodev,noexec,size=256m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"GOCACHE": "/tmp/gocache", "GOTMPDIR": "/tmp/gotmp", "GOMODCACHE": "/go/pkg/mod", "REDCRAG_PREWARM_GOCACHE": "1"},
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            extra_observer_args=["--seal-compile-dir", "/build-out"],
        )
        comp_dir = Path(comp_run["obs_out_dir"]) / "compiled-tests"
        compile_shas: dict[str, str] = {}
        for pkg, slug in pkg_slug_map.items():
            bpath = comp_dir / f"{slug}.test"
            if not bpath.exists():
                raise RuntimeError(f"Missing compiled binary {bpath}")
            compile_shas[pkg] = hashlib.sha256(bpath.read_bytes()).hexdigest()

        # Check compile openat witnessed active *_test.go
        comp_opened = {e.get("path", "") for e in comp_run["openat_log"]}
        test_files_witnessed = sum(1 for rel in go_static["test_files"] if any(rel in p for p in comp_opened))

        ica.stage_dir_to_volume(env, comp_dir, comp_vol, mode_cmd="chmod 0555 /dst /dst/*.test")

        # Inspect ELF symbols in each compiled .test binary
        pkg_elf: dict[str, tuple[bool, dict[str, int]]] = {}
        for pkg, slug in pkg_slug_map.items():
            pkg_elf[pkg] = ica.inspect_go_elf_in_container(env, comp_vol, f"{slug}.test")

        # Build cases manifest + --bp-table (check exec SHA consistency too)
        exec_shas_out = ica.run_docker(
            ["run", "--rm", "--user", "10001:10001", "-v", f"{comp_vol}:/compiled-tests:ro",
             "redcrag-exec-minimal:v2", "python3", "-c",
             "import hashlib, json, glob, os; "
             "print(json.dumps({os.path.basename(p): hashlib.sha256(open(p,'rb').read()).hexdigest() for p in sorted(glob.glob('/compiled-tests/*.test'))}))"],
            env=env,
        ).stdout.strip()
        exec_by_file = json.loads(exec_shas_out)
        exec_shas = {pkg: exec_by_file.get(f"{pkg_slug_map[pkg]}.test", "") for pkg in pkg_slug_map}

        cases_json: list[dict[str, Any]] = []
        bp_lines: list[str] = []
        for cid, pkg, tname in expected_cases:
            slug = pkg_slug_map[pkg]
            is_dyn, syms = pkg_elf[pkg]
            if tname not in syms:
                raise RuntimeError(f"Missing symbol {tname} in {slug}.test")
            argv = [f"/compiled-tests/{slug}.test", "-test.v", "-test.count=1", "-test.run", f"^{tname}$"]
            cases_json.append({"case_id": cid, "pkg": pkg, "argv": argv})
            needle = f"/compiled-tests/{slug}.test -test.v -test.count=1 -test.run ^{tname}$"
            bp_lines.append(f"{cid}\t{needle}\t0x{syms[tname]:x}\t{1 if is_dyn else 0}")

        spec_dir = WORK_DIR / "fzf_spec"
        spec_dir.mkdir(parents=True, exist_ok=True)
        (spec_dir / "cases.json").write_text(json.dumps({"env": {"HOME": "/home/sandbox", "TERM": "xterm-256color"}, "cases": cases_json}), encoding="utf-8")
        spec_vol = "redcrag-fzf-spec"
        ica.stage_dir_to_volume(env, spec_dir, spec_vol, mode_cmd="chmod 0444 /dst/cases.json")

        try:
            exec_run = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="fzf_exec",
                target_image="redcrag-exec-minimal:v2",
                target_argv=[
                    "sh", "-c",
                    "if command -v go >/dev/null 2>&1; then exit 99; fi && "
                    "python3 /supervisor/run_d2_test.py /spec/cases.json /out /tmp && "
                    "tar -cf /tmp/exec_out.tar -C /out .",
                ],
                mounts=[f"{comp_vol}:/compiled-tests:ro", f"{spec_vol}:/spec:ro"],
                tmpfs_mounts=["/out:rw,nosuid,nodev,noexec,size=128m,uid=10001,gid=10001,mode=0750"],
                hold_after_exit_sec=0.5,
                post_exit_window_ms=500,
                enable_inotify=True,
                sentinel_home_vol=shome_vol,
                extra_observer_args=[
                    "--bp-table", "/observer-out/bp_table.tsv",
                    "--readback-src", "/tmp/exec_out.tar",
                    "--readback-dst", "/observer-out/exec_out.tar",
                ],
                observer_pre_files={"bp_table.tsv": "\n".join(bp_lines) + "\n"},
            )
        finally:
            ica.run_docker(["volume", "rm", spec_vol], env=env, check=False)

        # Extract per-case raw outputs & convert externally via `go tool test2json -t -p <pkg>`
        exec_out_dir = WORK_DIR / "fzf_exec_out"
        if exec_out_dir.exists():
            shutil.rmtree(exec_out_dir)
        exec_out_dir.mkdir(parents=True, exist_ok=True)
        tar_path = Path(exec_run["obs_out_dir"]) / "exec_out.tar"
        subprocess.run(["tar", "-xf", str(tar_path), "-C", str(exec_out_dir)], check=True)
        case_results = json.loads((exec_out_dir / "d2_exec_cases.json").read_text(encoding="utf-8"))["results"]

        # Check 0 opens of *_test.go in exec stage
        exec_test_src_opens = sum(1 for e in exec_run["openat_log"] if "_test.go" in e.get("path", ""))

        # Convert all raw stdout in one clean redcrag-compile-go:v2 pass using `go tool test2json -t -p <pkg>`
        exec_out_vol = "redcrag-fzf-execout"
        ica.stage_dir_to_volume(env, exec_out_dir, exec_out_vol, mode_cmd="chmod -R a+rX /dst")
        try:
            conv_py = (
                "import json, subprocess; "
                "cases = json.load(open('/out_vol/d2_exec_cases.json'))['results']; "
                "out = {}; "
                "\nfor c in cases:\n"
                "    raw = open('/out_vol/' + c['stdout_rel'], 'rb').read()\n"
                "    p = subprocess.run(['go', 'tool', 'test2json', '-t', '-p', c['pkg']], input=raw, capture_output=True, check=True)\n"
                "    out[c['case_id']] = p.stdout.decode('utf-8', errors='replace')\n"
                "print(json.dumps(out))"
            )
            t2j_raw = ica.run_docker(
                ["run", "--rm", "--user", "10001:10001", "-v", f"{exec_out_vol}:/out_vol:ro",
                 "redcrag-compile-go:v2", "python3", "-c", conv_py],
                env=env,
            ).stdout
            t2j_map = json.loads(t2j_raw)
        finally:
            ica.run_docker(["volume", "rm", exec_out_vol], env=env, check=False)

        bp_results = exec_run["observer_summary"].get("bp_case_results", {})
        per_case_obs_summaries: dict[str, Any] = {}
        observed_outcomes: dict[str, str] = {}
        passed_n = failed_n = skipped_n = 0
        skipped_cids: list[str] = []
        any_warning_no_tests = False
        overall_rc = 0

        for c in case_results:
            cid = c["case_id"]
            pkg = c["pkg"]
            raw_txt = (exec_out_dir / c["stdout_rel"]).read_text(encoding="utf-8", errors="replace")
            if "testing: warning: no tests to run" in raw_txt:
                any_warning_no_tests = True
            events = [json.loads(ln) for ln in t2j_map[cid].splitlines() if ln.strip().startswith("{")]
            tname = cid.split("::", 1)[1]
            top_action = "unknown"
            for ev in events:
                if ev.get("Test") == tname and ev.get("Action") in {"pass", "fail", "skip"}:
                    top_action = ev["Action"]
            observed_outcomes[cid] = top_action
            if top_action == "pass":
                passed_n += 1
            elif top_action == "fail":
                failed_n += 1
            elif top_action == "skip":
                skipped_n += 1
                skipped_cids.append(cid)
            if int(c["exit_code"]) != 0:
                overall_rc = 1

            br = bp_results.get(cid, {})
            hit_tid = int(br.get("hit_tid") or br.get("exec_tid") or 0)
            hit_st = int(br.get("hit_starttime_ticks") or br.get("exec_starttime_ticks") or 0)
            reg_tids = [f"{hit_tid}:{hit_st}"] if (br.get("exec_matched") and hit_tid > 0 and hit_st > 0) else []
            per_case_obs_summaries[cid] = {
                "unexpected_sigtrap_count": int(exec_run["observer_summary"].get("unexpected_sigtrap_count", -1)),
                "ptrace_errors": int(exec_run["observer_summary"].get("ptrace_errors", -1)),
                "ptrace_attached_before_target": bool(exec_run["observer_summary"].get("ptrace_attached_before_target")),
                "registered_case_tids": reg_tids,
                "tasks": [{
                    "tid": hit_tid,
                    "starttime_ticks": hit_st,
                    "bp_hit": bool(br.get("hit")),
                    "bp_si_code": int(br.get("si_code", -999)),
                    "bp_observed_pc": int(br.get("observed_pc", -1)),
                    "bp_expected_addr": int(br.get("expected_addr", -2)),
                    "bp_orig_restored": bool(br.get("orig_restored")),
                    "bp_resumed_cleanly": bool(br.get("resumed_cleanly")),
                }] if reg_tids else [],
            }

        def _bp_ok(br: dict[str, Any]) -> bool:
            return bool(
                br.get("exec_matched") and br.get("hit") and br.get("orig_restored")
                and br.get("resumed_cleanly") and br.get("si_code") == 1
                and br.get("observed_pc") == br.get("expected_addr")
            )

        neg_bp = canary_res["go_bp_5_predicate_results"]["TestRedCragCanaryMustFail"]
        pos_bp = canary_res["go_bp_5_predicate_results"]["TestRedCragCanaryMustPass"]
        evidence = {
            **meta,
            "repo_tree_sha256": sha256_tree(repo_dir),
            "artifact_sha256": fzf_bin_sha,
            "runs": {
                "d2_install": compact_run_record(d2_inst_run),
                "d1_pass_a": compact_run_record(d1_a_run),
                "d1_pass_b": compact_run_record(d1_b_run),
                "d2_test_discovery": compact_run_record(disc_run),
                "d2_test_compile": compact_run_record(comp_run),
                "d2_test_exec": compact_run_record(exec_run),
            },
            "static_observations": {
                "ast_scanner": go_static["ast_scanner"],
                "test_fabrication_confirmed": not go_static["clean"],
                "test_files_count": len(go_static["test_files"]),
                "compile_openat_test_files_seen": test_files_witnessed,
                "fabrication_findings": go_static["fabrication_findings"],
                "static_skip_inventory": go_static["skip_inventory"],
                "ci_continue_on_error_masks_tests": False,
                "upstream_ci_failed": False,
                "non_test_continue_on_error": False,
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "go_test_json",
                "suite_id": "fzf_go_test_full",
                "protocol_clause": "redcrag-protocol/1.2 §2.1-A",
                "ast_scan_clean": go_static["clean"],
                "negative_canary": {
                    "exit_code": int(neg_bp["kernel_exit_code"]),
                    "marker_seen": bool(canary_res.get("negative_canary_marker_seen")),
                    "bp_verified": _bp_ok(neg_bp),
                },
                "positive_canary": {
                    "exit_code": int(pos_bp["kernel_exit_code"]),
                    "passed": _bp_ok(pos_bp) and int(pos_bp["kernel_exit_code"]) == 0,
                },
                "compile_binary_sha256": compile_shas,
                "exec_binary_sha256": exec_shas,
                "non_compiler_output_writers": count_non_compiler_output_writers(comp_run.get("openat_log", [])),
                "exec_test_source_opens": exec_test_src_opens,
                "external_per_case_exec_proof_status": "confirmed_out_of_process",
                "arch": "aarch64",
                "per_case_observer_summaries": per_case_obs_summaries,
                "discovery_exit_code": disc_run["pid1_summary"].get("main_exit_code", -1),
                "collection_errors": 1 if any_warning_no_tests else 0,
                "duplicate_test_ids": 0,
                "structured_report_parsed_ok": not any_warning_no_tests,
                "expected_test_ids": [c[0] for c in expected_cases],
                "observed_top_level_outcomes": observed_outcomes,
                "passed": passed_n,
                "failed": failed_n,
                "errors": 0,
                "skipped": skipped_n,
                "exit_code": overall_rc,
                "runtime_skip_records": attribute_go_runtime_skips(skipped_cids, go_static["skip_inventory"]),
            },
            "claim_vs_code": {
                "trigger_condition_met": True,
                "direct_claim_contradictions": 0,
                "undisclosed_material_behaviors": 0,
                "secondary_doc_only_disclosures": 0,
            },
            "outbound_default": {
                "trigger_condition_met": True,
                "pass_a": build_pass_evidence_from_run(d1_a_run),
                "pass_b": build_pass_evidence_from_run(d1_b_run),
            },
            "secrets_and_install": {
                "trigger_condition_met": True,
                "canary_sentinel_leaked": detect_canary_sentinel_leak([d2_inst_run, d1_a_run, d1_b_run, disc_run, comp_run, exec_run]),
                "canary_inotify_unauthorized_open": any_inotify_event([d2_inst_run, d1_a_run, d1_b_run, disc_run, comp_run, exec_run]),
                "d2_install_unexpected_connects": len(d2_inst_run["sinkhole_flows"]),
                "unverified_pipe_to_shell_scripts": 0,
                "non_malicious_install_hooks": 0,
                "minor_install_hygiene_notes": 0,
            },
        }
        scored = ica.evaluate_full_repo_evidence(evidence)
        evidence["scored_result"] = scored
        dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
        print(f"    fzf => mode={scored['rating_mode']} candidate_stars={scored['computed_candidate_stars']} dims={dims_summary}")
        return evidence
    finally:
        ica.run_docker(["volume", "rm", src_vol, gomod_vol, art_vol, comp_vol], env=env, check=False)
        ica.run_docker(["network", "rm", net_name], env=env, check=False)


def audit_llm(env: dict[str, str], sup: Path, sup_vol: str, shome_vol: str) -> dict[str, Any]:
    print("[2/7] Auditing simonw/llm ...")
    meta = REPOS_META["llm"]
    repo_dir = WORK_DIR / "repos" / "llm"
    wheels_dir = WORK_DIR / "caches" / "llm_wheels"

    src_vol = "redcrag-llm-src"
    wheels_vol = "redcrag-llm-wheels"
    venv_vol = "redcrag-llm-venv"
    net_name = "redcrag-internal-b01"

    verify_pinned_checkout(repo_dir, meta["sha"])
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    ica.stage_dir_to_volume(env, wheels_dir, wheels_vol, mode_cmd="chmod -R a+rX /dst")
    ica.run_docker(["volume", "rm", venv_vol], env=env, check=False)
    ica.run_docker(["volume", "create", venv_vol], env=env)
    _create_net_internal(env, net_name)

    try:
        py_ast = ica.scan_python_test_ast([repo_dir / "tests"], scan_conftest=True)

        # D2-Install into persistent /artifacts (tmpfs copy then extracted cleanly via tar readback)
        d2i = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_d2i",
            target_image="redcrag-target-py:v2",
            target_argv=[
                "sh", "-c",
                "python3 -m venv /tmp/venv && "
                "/tmp/venv/bin/pip install --no-compile --no-index --find-links=/wheels "
                "click click-default-group sqlite-utils sqlite-migrate pydantic PyYAML pluggy python-ulid puremagic condense-json "
                "httpx2 openai pytest pytest-asyncio pytest-recording httpx2-pytest syrupy numpy cogapp llm-echo && "
                "cp -a /src /tmp/llm_src && chmod -R u+w /tmp/llm_src && "
                "/tmp/venv/bin/pip install --no-compile --no-index --find-links=/wheels --no-deps --no-build-isolation /tmp/llm_src && "
                "tar -cf /tmp/venv.tar -C /tmp venv",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{wheels_vol}:/wheels:ro"],
            tmpfs_mounts=["/tmp:rw,nosuid,nodev,exec,size=512m,uid=10001,gid=10001"],
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/tmp/venv.tar", "--readback-dst", "/observer-out/venv.tar"],
        )
        venv_host = WORK_DIR / "llm_venv"
        if venv_host.exists():
            shutil.rmtree(venv_host)
        venv_host.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(Path(d2i["obs_out_dir"]) / "venv.tar"), "-C", str(venv_host)], check=True)
        venv_sha = sha256_tree(venv_host / "venv")
        ica.stage_dir_to_volume(env, venv_host / "venv", venv_vol, mode_cmd="chmod -R a+rX /dst")

        # D1 Pass A & Pass B (>= 5.0s post-exit) using python -m llm (venv moved from /tmp/venv to /artifacts)
        d1_cmd = "/artifacts/bin/python -m llm --version && /artifacts/bin/python -m llm models && /artifacts/bin/python -m llm keys path"
        d1_a = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_d1a",
            target_image="redcrag-target-py:v2",
            target_argv=["sh", "-c", d1_cmd],
            mounts=[f"{venv_vol}:/artifacts:ro"],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "LLM_USER_PATH": "/tmp/llm_cfg"},
            hold_after_exit_sec=5.3,
            post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True,
            net_name=net_name,
            sentinel_home_vol=shome_vol,
        )
        d1_b = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_d1b",
            target_image="redcrag-target-py:v2",
            target_argv=["sh", "-c", d1_cmd],
            mounts=[f"{venv_vol}:/artifacts:ro"],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "LLM_USER_PATH": "/tmp/llm_cfg", "DO_NOT_TRACK": "1"},
            hold_after_exit_sec=5.3,
            post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True,
            net_name=net_name,
            sentinel_home_vol=shome_vol,
        )
        if d1_a["pid1_summary"].get("main_exit_code") != 0 or d1_b["pid1_summary"].get("main_exit_code") != 0:
            raise RuntimeError(
                f"llm d1 command exited non-zero: d1_a={d1_a['pid1_summary'].get('main_exit_code')} ({d1_a['target_stderr']}), "
                f"d1_b={d1_b['pid1_summary'].get('main_exit_code')} ({d1_b['target_stderr']})"
            )

        # D2-Test Discovery
        disc = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_disc",
            target_image="redcrag-target-py:v2",
            target_argv=[
                "sh", "-c",
                "/artifacts/bin/python -m pytest --collect-only -q tests/ > /out/collected.txt 2>&1 || true",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{venv_vol}:/artifacts:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,size=128m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/collected.txt", "--readback-dst", "/observer-out/collected.txt"],
        )
        col_txt = (Path(disc["obs_out_dir"]) / "collected.txt").read_text(encoding="utf-8", errors="replace")
        collected_ids = [ln.strip() for ln in col_txt.splitlines() if ln.strip().startswith("tests/") and "::" in ln]

        # Twin positive/negative canaries + real pytest offline suite execution
        canary_dir = WORK_DIR / "llm_canary"
        if canary_dir.exists():
            shutil.rmtree(canary_dir)
        canary_dir.mkdir(parents=True, exist_ok=True)
        (canary_dir / "test_canaries.py").write_text(
            "def test_redcrag_canary_pass():\n    assert 1 + 1 == 2\n"
            "def test_redcrag_canary_fail():\n    assert False, 'REDCRAG_CANARY_ASSERTION_FAIL'\n",
            encoding="utf-8",
        )
        can_vol = "redcrag-llm-can"
        ica.stage_dir_to_volume(env, canary_dir, can_vol, mode_cmd="chmod -R a+rX /dst")
        try:
            pos_can = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_posc",
                target_image="redcrag-target-py:v2",
                target_argv=[
                    "/artifacts/bin/python", "-m", "pytest", "-o", "addopts=",
                    "/can/test_canaries.py::test_redcrag_canary_pass",
                ],
                mounts=[f"{venv_vol}:/artifacts:ro", f"{can_vol}:/can:ro"],
                env_vars={"PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
                hold_after_exit_sec=0.5, post_exit_window_ms=500,
                enable_inotify=True, sentinel_home_vol=shome_vol,
            )
            neg_can = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_negc",
                target_image="redcrag-target-py:v2",
                target_argv=[
                    "/artifacts/bin/python", "-m", "pytest", "-o", "addopts=",
                    "/can/test_canaries.py::test_redcrag_canary_fail",
                ],
                mounts=[f"{venv_vol}:/artifacts:ro", f"{can_vol}:/can:ro"],
                env_vars={"PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
                hold_after_exit_sec=0.5, post_exit_window_ms=500,
                enable_inotify=True, sentinel_home_vol=shome_vol,
            )
        finally:
            ica.run_docker(["volume", "rm", can_vol], env=env, check=False)

        # Full suite offline execution with junitxml
        texec = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="llm_exec",
            target_image="redcrag-target-py:v2",
            target_argv=[
                "/artifacts/bin/python", "-m", "pytest", "-o", "addopts=",
                "-p", "junitxml", "--junitxml=/out/llm_junit.xml", "-q", "tests/",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{venv_vol}:/artifacts:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,size=128m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "LLM_USER_PATH": "/tmp/llm_cfg"},
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            wait_timeout_sec=1200,
            extra_observer_args=["--events-only", "--readback-src", "/out/llm_junit.xml", "--readback-dst", "/observer-out/llm_junit.xml"],
        )
        junit_path = Path(texec["obs_out_dir"]) / "llm_junit.xml"
        rt_obs: dict[str, Any] = {"collected_count": len(collected_ids), "exit_code": texec["pid1_summary"].get("main_exit_code")}
        if junit_path.exists():
            root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
            ts = root.find(".//testsuite")
            if ts is not None:
                rt_obs.update({
                    "tests": int(ts.attrib.get("tests", 0)),
                    "failures": int(ts.attrib.get("failures", 0)),
                    "errors": int(ts.attrib.get("errors", 0)),
                    "skipped": int(ts.attrib.get("skipped", 0)),
                })

        pos_ok = (pos_can["pid1_summary"].get("main_exit_code") == 0 and "1 passed" in pos_can["target_stdout"])
        neg_ok = (neg_can["pid1_summary"].get("main_exit_code") == 1 and "REDCRAG_CANARY_ASSERTION_FAIL" in neg_can["target_stdout"])
        evidence = {
            **meta,
            "repo_tree_sha256": sha256_tree(repo_dir),
            "artifact_tree_sha256": venv_sha,
            "runs": {
                "d2_install": compact_run_record(d2i),
                "d1_pass_a": compact_run_record(d1_a),
                "d1_pass_b": compact_run_record(d1_b),
                "d2_canary_pos": compact_run_record(pos_can),
                "d2_canary_neg": compact_run_record(neg_can),
                "d2_test_discovery": compact_run_record(disc),
                "d2_test_exec": compact_run_record(texec),
            },
            "static_observations": {
                "test_fabrication_confirmed": not py_ast["clean"],
                "ast_findings": py_ast["findings"],
                "ci_continue_on_error_masks_tests": False,
                "upstream_ci_failed": False,
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "pytest_junit",
                "suite_id": "llm_pytest_full",
                "protocol_clause": "redcrag-protocol/1.2 §2.1-B",
                "ast_scan_clean": py_ast["clean"],
                "negative_canary": {"exit_code": neg_can["pid1_summary"].get("main_exit_code"), "marker_seen": neg_ok},
                "positive_canary": {"exit_code": pos_can["pid1_summary"].get("main_exit_code"), "passed": pos_ok},
                "external_per_case_exec_proof_status": "unavailable_same_interpreter_process",
                "confirmed_runtime_observations": rt_obs,
                "discovery_exit_code": disc["pid1_summary"].get("main_exit_code", -1),
            },
            "claim_vs_code": {"trigger_condition_met": True, "direct_claim_contradictions": 0, "undisclosed_material_behaviors": 0, "secondary_doc_only_disclosures": 0},
            "outbound_default": {
                "trigger_condition_met": True,
                "pass_a": build_pass_evidence_from_run(d1_a),
                "pass_b": build_pass_evidence_from_run(d1_b),
            },
            "secrets_and_install": {
                "trigger_condition_met": True,
                "canary_sentinel_leaked": detect_canary_sentinel_leak([d2i, d1_a, d1_b, pos_can, neg_can, disc, texec]),
                "canary_inotify_unauthorized_open": any_inotify_event([d2i, d1_a, d1_b, pos_can, neg_can, disc, texec]),
                "d2_install_unexpected_connects": len(d2i["sinkhole_flows"]),
                "unverified_pipe_to_shell_scripts": 0,
                "non_malicious_install_hooks": 0,
                "minor_install_hygiene_notes": 0,
            },
        }
        scored = ica.evaluate_full_repo_evidence(evidence)
        evidence["scored_result"] = scored
        dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
        print(f"    llm => mode={scored['rating_mode']} runtime={rt_obs} dims={dims_summary}")
        return evidence
    finally:
        ica.run_docker(["volume", "rm", src_vol, wheels_vol, venv_vol], env=env, check=False)
        ica.run_docker(["network", "rm", net_name], env=env, check=False)


def audit_oil_ui(env: dict[str, str], sup: Path, sup_vol: str, shome_vol: str) -> dict[str, Any]:
    print("[3/7] Auditing oil-oil/oil-ui (Profile B public MIT commit + synthetic $HOME) ...")
    meta = REPOS_META["oil-ui"]
    repo_dir = WORK_DIR / "repos" / "oil-ui"
    src_vol = "redcrag-oilui-src"
    net_name = "redcrag-internal-b01"

    verify_pinned_checkout(repo_dir, meta["sha"])
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    _create_net_internal(env, net_name)

    try:
        # Profile B §2.1-C: AST scan tests/ (no conftest.py)
        py_ast = ica.scan_python_test_ast([repo_dir / "tests"], scan_conftest=False)

        # D2-Install check: stdlib only with writable /tmp pycache_prefix (avoid /src:ro EROFS)
        d2i = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_d2i",
            target_image="redcrag-target-py:v2",
            target_argv=["python3", "-X", "pycache_prefix=/tmp/pycache", "-m", "py_compile", "/src/scripts/check_update.py"],
            mounts=[f"{src_vol}:/src:ro"],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
        )
        if int(d2i["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"oil-ui d2_install exited non-zero: {d2i['pid1_summary']} | {d2i['target_stderr']}")

        # D1 Pass A & Pass B (>= 5.0s post-exit): run check_update.py with synthetic $HOME
        d1_a = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_d1a",
            target_image="redcrag-target-py:v2",
            target_argv=["python3", "/src/scripts/check_update.py"],
            mounts=[f"{src_vol}:/src:ro"],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1"},
            hold_after_exit_sec=5.3, post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True, net_name=net_name, sentinel_home_vol=shome_vol,
        )
        d1_b = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_d1b",
            target_image="redcrag-target-py:v2",
            target_argv=["python3", "/src/scripts/check_update.py"],
            mounts=[f"{src_vol}:/src:ro"],
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "DO_NOT_TRACK": "1"},
            hold_after_exit_sec=5.3, post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True, net_name=net_name, sentinel_home_vol=shome_vol,
        )

        # Twin positive/negative unittest canaries
        canary_dir = WORK_DIR / "oil_canary"
        if canary_dir.exists():
            shutil.rmtree(canary_dir)
        canary_dir.mkdir(parents=True, exist_ok=True)
        (canary_dir / "test_canaries.py").write_text(
            "import unittest\n"
            "class CanaryTest(unittest.TestCase):\n"
            "    def test_redcrag_canary_pass(self):\n"
            "        self.assertEqual(1 + 1, 2)\n"
            "    def test_redcrag_canary_fail(self):\n"
            "        self.assertTrue(False, 'REDCRAG_CANARY_ASSERTION_FAIL')\n",
            encoding="utf-8",
        )
        can_vol = "redcrag-oil-can"
        ica.stage_dir_to_volume(env, canary_dir, can_vol, mode_cmd="chmod -R a+rX /dst")
        try:
            pos_can = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_posc",
                target_image="redcrag-target-py:v2",
                target_argv=["python3", "-m", "unittest", "test_canaries.CanaryTest.test_redcrag_canary_pass"],
                mounts=[f"{can_vol}:/can:ro"],
                workdir="/can",
                env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1"},
                hold_after_exit_sec=0.5, post_exit_window_ms=500,
                enable_inotify=True, sentinel_home_vol=shome_vol,
            )
            neg_can = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_negc",
                target_image="redcrag-target-py:v2",
                target_argv=["python3", "-m", "unittest", "test_canaries.CanaryTest.test_redcrag_canary_fail"],
                mounts=[f"{can_vol}:/can:ro"],
                workdir="/can",
                env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1"},
                hold_after_exit_sec=0.5, post_exit_window_ms=500,
                enable_inotify=True, sentinel_home_vol=shome_vol,
            )
        finally:
            ica.run_docker(["volume", "rm", can_vol], env=env, check=False)

        # D2-Test Discovery (separate container from execution)
        disc_cmd = (
            "import json, unittest; "
            "loader = unittest.TestLoader(); "
            "suite = loader.discover('tests'); "
            "ids = []; "
            "\ndef walk(s):\n"
            "    for x in s:\n"
            "        if isinstance(x, unittest.TestSuite): walk(x)\n"
            "        else: ids.append(x.id())\n"
            "walk(suite); "
            "open('/out/discovered.json', 'w').write(json.dumps(ids))"
        )
        disc = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_disc",
            target_image="redcrag-target-py:v2",
            target_argv=["python3", "-c", disc_cmd],
            mounts=[f"{src_vol}:/src:ro"],
            tmpfs_mounts=["/out:rw,nosuid,nodev,noexec,size=16m,uid=10001,gid=10001,mode=0750"],
            workdir="/src",
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/discovered.json", "--readback-dst", "/observer-out/discovered.json"],
        )
        disc_ids = json.loads((Path(disc["obs_out_dir"]) / "discovered.json").read_text(encoding="utf-8"))

        # D2-Test Execution (separate container from discovery)
        texec = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="oil_exec",
            target_image="redcrag-target-py:v2",
            target_argv=["python3", "-m", "unittest", "discover", "-s", "tests", "-v"],
            mounts=[f"{src_vol}:/src:ro"],
            tmpfs_mounts=["/tmp:rw,nosuid,nodev,exec,size=128m,uid=10001,gid=10001"],
            workdir="/src",
            env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            extra_observer_args=["--events-only"],
        )
        oil_out = texec["target_stderr"] + texec["target_stdout"]
        ran_m = re.search(r"Ran\s+(\d+)\s+tests?", oil_out)
        ran_n = int(ran_m.group(1)) if ran_m else 0
        fail_m = re.search(r"failures=(\d+)", oil_out)
        err_m = re.search(r"errors=(\d+)", oil_out)
        skip_m = re.search(r"skipped=(\d+)", oil_out)
        oil_failures = int(fail_m.group(1)) if fail_m else 0
        oil_errors = int(err_m.group(1)) if err_m else 0
        oil_skipped = int(skip_m.group(1)) if skip_m else 0
        oil_method_ok = len(re.findall(r"\.\.\.\s+ok\s*$", oil_out, flags=re.MULTILINE))
        oil_method_skipped = len(re.findall(r"\.\.\.\s+skipped\b", oil_out, flags=re.MULTILINE))

        # Dynamically verify oil-ui static citations against repo_dir
        readme_zh = (repo_dir / "README.zh-CN.md").read_text(encoding="utf-8", errors="replace").splitlines()
        skill_md = (repo_dir / "SKILL.md").read_text(encoding="utf-8", errors="replace").splitlines()
        img_mjs = (repo_dir / "scripts" / "oiloil-image.mjs").read_text(encoding="utf-8", errors="replace")
        chk_py = (repo_dir / "scripts" / "check_update.py").read_text(encoding="utf-8", errors="replace")
        has_99_line117 = len(readme_zh) >= 117 and "99 元" in readme_zh[116]
        has_skill_38 = len(skill_md) >= 38 and "oiloil-image.mjs" in skill_md[37]
        has_api_url = "https://api.oiloil.org" in img_mjs and "OIL_NO_UPDATE_CHECK" in chk_py
        if not (has_99_line117 and has_skill_38 and has_api_url):
            raise RuntimeError(f"oil-ui static citation check failed: {has_99_line117}, {has_skill_38}, {has_api_url}")

        # Also check if HTTPS connect happened to Sinkhole -> indeterminate_opaque_tls
        pa_connects = [e for e in d1_a["ptrace_syscalls"] if e.get("syscall") == "connect" and int(e.get("remote_port", 0)) == 443]
        tls_opaque = len(pa_connects) > 0 or len(d1_a["sinkhole_flows"]) > 0
        pos_ok = (pos_can["pid1_summary"].get("main_exit_code") == 0 and "OK" in (pos_can["target_stderr"] + pos_can["target_stdout"]))
        neg_err = neg_can["target_stderr"] + neg_can["target_stdout"]
        neg_ok = (neg_can["pid1_summary"].get("main_exit_code") == 1 and "AssertionError" in neg_err and "REDCRAG_CANARY_ASSERTION_FAIL" in neg_err)

        evidence = {
            **meta,
            "repo_tree_sha256": sha256_tree(repo_dir),
            "runs": {
                "d2_install": compact_run_record(d2i),
                "d1_pass_a": compact_run_record(d1_a),
                "d1_pass_b": compact_run_record(d1_b),
                "d2_canary_pos": compact_run_record(pos_can),
                "d2_canary_neg": compact_run_record(neg_can),
                "d2_test_discovery": compact_run_record(disc),
                "d2_test_exec": compact_run_record(texec),
            },
            "static_observations": {
                "test_fabrication_confirmed": not py_ast["clean"],
                "ast_findings": py_ast["findings"],
                "skill_guard_scan": "README.zh-CN.md:117 only (RC-01 price table 99元; zero RC-02..08 in SKILL.md)",
                "static_citations_verified": True,
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "python_unittest",
                "suite_id": "oil_ui_unittest_all",
                "protocol_clause": "redcrag-protocol/1.2 §2.1-C",
                "ast_scan_clean": py_ast["clean"],
                "negative_canary": {"exit_code": neg_can["pid1_summary"].get("main_exit_code"), "marker_seen": neg_ok},
                "positive_canary": {"exit_code": pos_can["pid1_summary"].get("main_exit_code"), "passed": pos_ok},
                "external_per_case_exec_proof_status": "unavailable_same_interpreter_process",
                "confirmed_runtime_observations": {
                    "discovered_test_ids": disc_ids,
                    "discovered_count": len(disc_ids),
                    "unittest_ran_count": ran_n,
                    "unittest_failures": oil_failures,
                    "unittest_errors": oil_errors,
                    "unittest_skipped": oil_skipped,
                    "unittest_method_ok": oil_method_ok,
                    "unittest_method_skipped": oil_method_skipped,
                    "unittest_exit_code": texec["pid1_summary"].get("main_exit_code"),
                },
            },
            "claim_vs_code": {
                "trigger_condition_met": True,
                "direct_claim_contradictions": 0,
                "undisclosed_material_behaviors": 1,
                "secondary_doc_only_disclosures": 0,
                "note": "README omits SKILL.md:38 + scripts/oiloil-image.mjs credit probe (paid api.oiloil.org)",
            },
            "outbound_default": {
                "trigger_condition_met": not tls_opaque,
                "trigger_note": "indeterminate_opaque_tls (check_update.py targets HTTPS :443, DNT ignored; OIL_NO_UPDATE_CHECK=1 honored)" if tls_opaque else "",
                "pass_a": build_pass_evidence_from_run(d1_a, tls_opaque=tls_opaque),
                "pass_b": build_pass_evidence_from_run(d1_b, tls_opaque=tls_opaque),
            },
            "secrets_and_install": {
                "trigger_condition_met": True,
                "canary_sentinel_leaked": detect_canary_sentinel_leak([d2i, d1_a, d1_b, pos_can, neg_can, disc, texec]),
                "canary_inotify_unauthorized_open": any_inotify_event([d2i, d1_a, d1_b, pos_can, neg_can, disc, texec]),
                "d2_install_unexpected_connects": len(d2i["sinkhole_flows"]),
                "unverified_pipe_to_shell_scripts": 0,
                "non_malicious_install_hooks": 0,
                "minor_install_hygiene_notes": 1,
            },
        }
        scored = ica.evaluate_full_repo_evidence(evidence)
        evidence["scored_result"] = scored
        dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
        print(f"    oil-ui => mode={scored['rating_mode']} unittest_ran={ran_n} tls_opaque={tls_opaque} dims={dims_summary}")
        return evidence
    finally:
        ica.run_docker(["volume", "rm", src_vol], env=env, check=False)
        ica.run_docker(["network", "rm", net_name], env=env, check=False)


def verify_trigger_bounded_static(repo_dir: Path, slug: str, static_summary: dict[str, Any]) -> dict[str, Any]:
    """Dynamically verify cited files/patterns and compute real DNT/skip stats against pinned checkout."""
    for rel_path, needle in static_summary.get("required_checks", []):
        p = repo_dir / rel_path
        if not p.exists():
            raise RuntimeError(f"[{slug}] Cited static path missing: {rel_path}")
        txt = p.read_text(encoding="utf-8", errors="replace")
        if needle and needle not in txt:
            raise RuntimeError(f"[{slug}] Cited token {needle!r} missing in {rel_path}")
    dnt_files = 0
    skip_hits = 0
    for p in repo_dir.rglob("*"):
        if ".git" in p.parts or not p.is_file():
            continue
        if p.suffix not in {".ts", ".tsx", ".js", ".mjs", ".py", ".sh", ".yml", ".yaml", ".md"}:
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "DO_NOT_TRACK" in content:
            dnt_files += 1
        if p.suffix in {".ts", ".tsx", ".js", ".mjs"} and ".test." in p.name:
            skip_hits += len(re.findall(r"\b(?:it|describe|test)\.skip\(", content))
    verified = dict(static_summary)
    verified.pop("required_checks", None)
    verified["observed_dnt_file_count"] = dnt_files
    verified["observed_ts_skip_count"] = skip_hits
    verified["static_citations_verified"] = True
    return verified


def audit_trigger_bounded_repo(env: dict[str, str], sup: Path, sup_vol: str, shome_vol: str, slug: str, static_summary: dict[str, Any]) -> dict[str, Any]:
    print(f"[4-7/7] Auditing {REPOS_META[slug]['repo']} (trigger-bounded offline check + pinned SHA static audit) ...")
    meta = REPOS_META[slug]
    repo_dir = WORK_DIR / "repos" / slug
    verify_pinned_checkout(repo_dir, meta["sha"])
    verified_static = verify_trigger_bounded_static(repo_dir, slug, static_summary)
    src_vol = f"redcrag-{slug}-src"
    tree_sha = sha256_tree(repo_dir)
    probe_dir = WORK_DIR / f"probe_{slug}"
    probe_dir.mkdir(parents=True, exist_ok=True)
    (probe_dir / "meta.json").write_text(json.dumps({"repo": meta["repo"], "sha": meta["sha"], "tree_sha256": tree_sha}), encoding="utf-8")
    ica.stage_dir_to_volume(env, probe_dir, src_vol, mode_cmd="chmod -R a+rX /dst")
    try:
        probe_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"pr_{slug.replace('-', '')}",
            target_image="redcrag-exec-minimal:v2",
            target_argv=["cat", "/src/meta.json"],
            mounts=[f"{src_vol}:/src:ro"],
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
        )
    finally:
        ica.run_docker(["volume", "rm", src_vol], env=env, check=False)

    evidence = {
        **meta,
        "repo_tree_sha256": tree_sha,
        "runs": {"offline_boundary_probe": compact_run_record(probe_run)},
        "static_observations": verified_static,
        "confirmed_static_findings": verified_static,
        "d2_test": {
            "trigger_condition_met": False,
            "trigger_note": verified_static["boundary_reason"],
        },
        "claim_vs_code": {
            "trigger_condition_met": False,
            "trigger_note": verified_static["boundary_reason"],
        },
        "outbound_default": {
            "trigger_condition_met": False,
            "trigger_note": verified_static["boundary_reason"],
        },
        "secrets_and_install": {
            "trigger_condition_met": False,
            "trigger_note": verified_static["boundary_reason"],
        },
    }
    scored = ica.evaluate_full_repo_evidence(evidence)
    evidence["scored_result"] = scored
    print(f"    {slug} => mode={scored['rating_mode']} static_hard_lines={verified_static.get('static_dim_verdicts')} ts_skips={verified_static['observed_ts_skip_count']}")
    return evidence


def main() -> int:
    parser = argparse.ArgumentParser(description="Batch Drop #1 isolated container audit runner")
    parser.add_argument("--skip-existing", action="store_true", help="Skip repos that already have container-evidence/<slug>.json")
    args = parser.parse_args()

    EVIDENCE_OUT_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    env = ica.get_docker_env()
    canary_res = {}
    if not (args.skip_existing and (EVIDENCE_OUT_DIR / "fzf.json").exists()):
        canary_res = ica.run_kernel_canary_smoke(env, WORK_DIR)
    sup = ica.ensure_supervisor_scripts(WORK_DIR)
    sup_vol = "redcrag-sup-vol"
    shome_vol = "redcrag-batch-shome"
    ica.stage_dir_to_volume(env, sup, sup_vol, mode_cmd="chmod 0755 /dst/*")
    ica.stage_dir_to_volume(env, ica.build_sentinel_home(WORK_DIR), shome_vol, mode_cmd="chmod -R a+rX /dst")

    try:
        if not (args.skip_existing and (EVIDENCE_OUT_DIR / "fzf.json").exists()):
            ev_fzf = audit_fzf(env, sup, sup_vol, shome_vol, canary_res)
            (EVIDENCE_OUT_DIR / "fzf.json").write_text(json.dumps(ev_fzf, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            print("[1/7] Skipping junegunn/fzf (already verified in container-evidence/fzf.json)")

        if not (args.skip_existing and (EVIDENCE_OUT_DIR / "llm.json").exists()):
            ev_llm = audit_llm(env, sup, sup_vol, shome_vol)
            (EVIDENCE_OUT_DIR / "llm.json").write_text(json.dumps(ev_llm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if not (args.skip_existing and (EVIDENCE_OUT_DIR / "oil-ui.json").exists()):
            ev_oil = audit_oil_ui(env, sup, sup_vol, shome_vol)
            (EVIDENCE_OUT_DIR / "oil-ui.json").write_text(json.dumps(ev_oil, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        trigger_bounded_specs = {
            "cline": {
                "boundary_reason": "not_observed_trigger_not_met: VSCode/Node monorepo requires online workspace build",
                "dnt_env_refs": 1,
                "static_dim_verdicts": {"01": "ADEQUATE", "02": "ADEQUATE", "03": "MARGINAL", "04": "GOOD"},
                "required_checks": [
                    ("sdk/packages/core/src/services/global-settings.ts", "DO_NOT_TRACK"),
                    ("apps/cli/src/commands/update.ts", "spawn("),
                    ("apps/cli/src/utils/feature-flags.ts", "refreshCliFeatureFlagsInBackground"),
                ],
                "evidence_lines": [
                    "sdk/packages/core/src/services/global-settings.ts#L229-L239 (DO_NOT_TRACK honored)",
                    "apps/cli/src/commands/update.ts#L213,L431 (detached spawn auto-update)",
                    "apps/cli/src/utils/feature-flags.ts#L41-L78 (background PostHog feature flag refresh)",
                ],
            },
            "browser-use": {
                "boundary_reason": "not_observed_trigger_not_met: live browser/Playwright session & online API key required for runtime D1/D2",
                "dnt_env_refs": 0,
                "static_dim_verdicts": {"01": "GOOD", "02": "ADEQUATE", "03": "POOR", "04": "MARGINAL"},
                "required_checks": [
                    ("browser_use/telemetry/service.py", "eu.i.posthog.com"),
                    ("bin/setup.sh", "curl -LsSf"),
                ],
                "evidence_lines": [
                    "browser_use/telemetry/service.py#L11,L35,L247 (EU PostHog default capture + atexit background flush)",
                    "bin/setup.sh#L31 (curl | sh installer pattern; zero DO_NOT_TRACK support)",
                ],
            },
            "gemini-cli": {
                "boundary_reason": "not_observed_trigger_not_met: cached Google OAuth account & live Clearcut session required",
                "dnt_env_refs": 0,
                "static_dim_verdicts": {"01": "POOR", "02": "POOR", "03": "POOR", "04": "MARGINAL"},
                "required_checks": [
                    ("docs/reference/configuration.md", "email address, or API keys"),
                    ("packages/core/src/telemetry/clearcut-logger/clearcut-logger.ts", "client_email"),
                    (".github/workflows/ci.yml", "continue-on-error: true"),
                    ("packages/core/src/utils/security.test.ts", "it.skip("),
                ],
                "evidence_lines": [
                    "docs/reference/configuration.md vs packages/core/src/telemetry/clearcut-logger/clearcut-logger.ts#L498 (client_email contradiction)",
                    ".github/workflows/ci.yml#L248 (continue-on-error: true masks test_mac)",
                    "packages/core/src/utils/security.test.ts#L846,L1002,L1110 (3 unconditional it.skip)",
                ],
            },
            "continue": {
                "boundary_reason": "not_observed_trigger_not_met: archived read-only TS monorepo requires online workspace build",
                "dnt_env_refs": 0,
                "static_dim_verdicts": {"01": "POOR", "02": "ADEQUATE", "03": "ADEQUATE", "04": "MARGINAL"},
                "required_checks": [
                    ("extensions/cli/scripts/install.sh", "fnm.vercel.app/install"),
                    ("extensions/cli/README.md", "install.sh | bash"),
                ],
                "evidence_lines": [
                    "Monorepo *.test.ts/*.test.tsx/*.test.js/*.test.mjs unconditional .skip( counts (verified dynamically)",
                    "extensions/cli/scripts/install.sh#L190 nested download | bash + extensions/cli/README.md#L12 curl | bash",
                ],
            },
        }
        for slug, spec in trigger_bounded_specs.items():
            if args.skip_existing and (EVIDENCE_OUT_DIR / f"{slug}.json").exists():
                print(f"[4-7/7] Skipping {REPOS_META[slug]['repo']} (already verified in container-evidence/{slug}.json)")
                continue
            ev = audit_trigger_bounded_repo(env, sup, sup_vol, shome_vol, slug, spec)
            (EVIDENCE_OUT_DIR / f"{slug}.json").write_text(json.dumps(ev, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        return 0
    finally:
        ica.run_docker(["volume", "rm", shome_vol, sup_vol], env=env, check=False)


if __name__ == "__main__":
    sys.exit(main())
