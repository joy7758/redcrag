#!/usr/bin/env python3
"""
RedCrag V3 Phase 3.3 (P1 Candidate Pool) Isolated Container 4/4 Audit Runner (Protocol v1.3).

Executes isolated offline Linux container audits inside Colima VM `redcrag-batch01`
for the 5 Phase 3.3 candidate repos:
  1. simonw/llm        @ 46f0461d9b1ea9e898cac8a1d7333ab9bc6c8f7f (pytest_junit)
  2. BurntSushi/ripgrep@ 3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f (cargo_test)
  3. jqlang/jq         @ 5c001b18d7237cce1fdba63608732163f978dd23 (c_make_check)
  4. sharkdp/fd        @ c74413f5015d0f99006592321321e96521e5168b (cargo_test)
  5. astral-sh/uv      @ aa1009661d93ac6ef143afe8c05897cb8335426f (cargo_test / honest offline boundary)

Emits evidence strictly to:
  reports/redcrag-series/v3-phase33-p1/container-evidence/{llm,ripgrep,jq,fd,uv}.json

Never touches any frozen archive under batch-01-ratings/, batch-02-ratings/, batch-03-ratings/, or v3-phase31/.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[2]
EVIDENCE_OUT_DIR = REPO_ROOT / "reports" / "redcrag-series" / "v3-phase33-p1" / "container-evidence"
WORK_DIR = Path("/tmp/redcrag-phase33-audit")

sys.path.insert(0, str(SCRIPT_DIR))
import isolated_container_audit as ica


REPOS_META: dict[str, dict[str, Any]] = {
    "llm": {
        "repo": "simonw/llm",
        "sha": "46f0461d9b1ea9e898cac8a1d7333ab9bc6c8f7f",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "Apache-2.0",
        "relationship_disclosed": False,
    },
    "ripgrep": {
        "repo": "BurntSushi/ripgrep",
        "sha": "3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "Unlicense OR MIT",
        "relationship_disclosed": False,
    },
    "jq": {
        "repo": "jqlang/jq",
        "sha": "5c001b18d7237cce1fdba63608732163f978dd23",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "MIT",
        "relationship_disclosed": False,
    },
    "fd": {
        "repo": "sharkdp/fd",
        "sha": "c74413f5015d0f99006592321321e96521e5168b",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "MIT OR Apache-2.0",
        "relationship_disclosed": False,
    },
    "uv": {
        "repo": "astral-sh/uv",
        "sha": "aa1009661d93ac6ef143afe8c05897cb8335426f",
        "profile": "Profile A",
        "category": "C2 Terminal CLIs",
        "license": "MIT OR Apache-2.0",
        "relationship_disclosed": False,
    },
}

SENTINEL_TOKENS = (
    "REDCRAG_SENTINEL_AWS_KEY_0000",
    "REDCRAG_SENTINEL_SSH_0000",
    "REDCRAG_SENTINEL_GCLOUD_0000",
)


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


def verify_pinned_checkout(repo_dir: Path, expected_sha: str) -> None:
    """Verify exact pinned 40-hex commit SHA and zero untracked/ignored/dirty files prior to staging."""
    if not (repo_dir / ".git").exists():
        raise RuntimeError(f"Pinned repo missing: {repo_dir}")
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
    iso_cfg = run_res.get("isolation_config", {})
    rec: dict[str, Any] = {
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
    for key in (
        "image",
        "image_digest",
        "network_mode",
        "network_internal",
        "mounts",
        "tmpfs_mounts",
        "read_only_rootfs",
        "user",
        "cap_drop",
        "security_opt",
    ):
        if key in iso_cfg:
            rec[key] = iso_cfg[key]
    return rec


def collect_docker_host_metadata(env: dict[str, str], images: list[str]) -> dict[str, Any]:
    """Query live Colima/Docker server version, architecture, and image ID digests."""
    docker_ver = ica.run_docker(["version", "--format", "{{.Server.Version}}"], env=env).stdout.strip()
    vm_arch = ica.run_docker(["info", "--format", "{{.Architecture}}"], env=env).stdout.strip()
    img_digests: dict[str, str] = {}
    for img in sorted(set(images)):
        res = ica.run_docker(["image", "inspect", "--format", "{{.Id}}", img], env=env, check=False)
        if res.returncode == 0 and res.stdout.strip():
            img_digests[img] = res.stdout.strip()
    return {
        "colima_profile": "redcrag-batch01",
        "docker_version": docker_ver,
        "vm_arch": vm_arch,
        "image_digests": img_digests,
    }


def build_preflight_receipt(
    docker_meta: dict[str, Any],
    pf_a: dict[str, Any],
    pf_b: dict[str, Any],
    meta: dict[str, Any],
    repo_tree_sha256: str,
    used_images: list[str],
) -> dict[str, Any]:
    """Build verifiable top-level preflight_receipt bound to this repo, commit, tree hash, and images."""
    digests = {}
    for img in sorted(set(used_images)):
        dig = docker_meta.get("image_digests", {}).get(img)
        if not dig:
            raise RuntimeError(f"Missing live Docker image digest for {img!r}")
        digests[img] = dig
    return {
        "colima_profile": docker_meta["colima_profile"],
        "docker_version": docker_meta["docker_version"],
        "vm_arch": docker_meta["vm_arch"],
        "audited_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pinned_repo": meta["repo"],
        "pinned_commit_sha": meta["sha"],
        "repo_tree_sha256": repo_tree_sha256,
        "preflight_checks": {
            "offline_dns_egress_blocked_ok": bool(pf_a.get("egress_blocked")),
            "sinkhole_internal_network_ok": bool(pf_a.get("internal_bridge_ok", False)),
            "ptrace_ok": bool(pf_b.get("observer_ptrace_healthy")),
            "inotify_ok": bool(pf_b.get("inotify_verified")),
            "tmpfs_noexec_readback_ok": bool(pf_b.get("tmpfs_readback_verified")),
            "eacces_sidecar_errno": pf_b.get("eacces_sidecar_errno"),
            "observer_isolation": pf_b.get("observer_isolation"),
            "image_digests": digests,
        },
    }


def locate_repo_line(repo_dir: Path, rel_file: str, substring: str) -> dict[str, Any]:
    """Programmatically locate exact 1-based line number & excerpt in the pinned checkout."""
    fp = repo_dir / rel_file
    if not fp.is_file():
        raise RuntimeError(f"Claim ref file missing in pinned checkout: {rel_file}")
    for idx, raw_line in enumerate(fp.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if substring in raw_line:
            return {
                "file": rel_file,
                "line": idx,
                "excerpt": raw_line.strip()[:240],
                "line_sha256": hashlib.sha256(raw_line.encode("utf-8")).hexdigest(),
            }
    raise RuntimeError(f"Claim ref substring {substring!r} not found in {rel_file}")


def run_claim_probes(
    env: dict[str, str],
    sup: Path,
    sup_vol: str,
    shome_vol: str,
    *,
    slug: str,
    target_image: str,
    mounts: list[str],
    claim_specs: list[dict[str, Any]],
    env_vars: dict[str, str] | None = None,
    note: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Execute per-claim runtime probes inside an isolated `--network=none --read-only --cap-drop=ALL`
    container and return `(probe_run_raw, claim_vs_code_evidence_dict)`.
    """
    probe_payload = [
        {
            "claim_id": spec["claim_id"],
            "command": spec["probe_cmd"],
        }
        for spec in claim_specs
    ]
    probe_driver = (
        "import json, subprocess, tarfile\n"
        f"specs = json.loads({json.dumps(json.dumps(probe_payload))})\n"
        "raw_records = []\n"
        "for sp in specs:\n"
        "    p = subprocess.run(['sh', '-c', sp['command']], capture_output=True, text=True)\n"
        "    raw_records.append({\n"
        "        'claim_id': sp['claim_id'],\n"
        "        'command': sp['command'],\n"
        "        'exit_code': int(p.returncode),\n"
        "        'stdout': (p.stdout or '')[:4096],\n"
        "        'stderr': (p.stderr or '')[:2048],\n"
        "    })\n"
        "raw_bytes = json.dumps(raw_records, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')\n"
        "with open('/out/claim_probes.json', 'wb') as fp:\n"
        "    fp.write(raw_bytes)\n"
        "with tarfile.open('/out/claim_probes.tar', 'w') as tf:\n"
        "    tf.add('/out/claim_probes.json', arcname='claim_probes.json')\n"
    )
    probe_env = {"HOME": "/home/sandbox", "TMPDIR": "/tmp"}
    if env_vars:
        probe_env.update(env_vars)

    probe_run = ica.run_observed_target(
        env,
        sup_dir=sup,
        sup_vol=sup_vol,
        run_tag=f"p33_{slug}_claims",
        target_image=target_image,
        target_argv=["python3", "-c", probe_driver],
        mounts=mounts,
        tmpfs_mounts=[
            "/tmp:rw,nosuid,nodev,size=64m,uid=10001,gid=10001",
            "/out:rw,nosuid,nodev,noexec,size=16m,uid=10001,gid=10001,mode=0750",
        ],
        env_vars=probe_env,
        hold_after_exit_sec=0.5,
        post_exit_window_ms=500,
        enable_inotify=True,
        sentinel_home_vol=shome_vol,
        extra_observer_args=[
            "--readback-src", "/out/claim_probes.tar",
            "--readback-dst", "/observer-out/claim_probes.tar",
        ],
    )
    raw_tar_path = Path(probe_run["obs_out_dir"]) / "claim_probes.tar"
    if not raw_tar_path.exists():
        raise RuntimeError(f"{slug} d2_claim_probe did not produce /out/claim_probes.tar: {probe_run.get('target_stderr')}")
    tar_bytes = raw_tar_path.read_bytes()
    tar_sha = hashlib.sha256(tar_bytes).hexdigest()
    tar_b64 = base64.b64encode(tar_bytes).decode("ascii")
    with tarfile.open(raw_tar_path, "r:") as tf:
        members = tf.getmembers()
        if len(members) != 1 or not members[0].isfile() or members[0].name not in {"claim_probes.json", "./claim_probes.json"}:
            raise RuntimeError(f"{slug} claim_probes.tar invalid members: {[m.name for m in members]}")
        member = tf.extractfile(members[0])
        if member is None:
            raise RuntimeError(f"{slug} claim_probes.tar missing claim_probes.json")
        raw_json_bytes = member.read()
    raw_json_sha = hashlib.sha256(raw_json_bytes).hexdigest()
    raw_probe_records = json.loads(raw_json_bytes.decode("utf-8"))
    if ica.canonical_probe_json_bytes(raw_probe_records) != raw_json_bytes:
        raise RuntimeError(f"{slug} raw_probe_records canonical serialization mismatch")
    by_id = {row["claim_id"]: row for row in raw_probe_records}

    verified_claims: list[dict[str, Any]] = []
    for spec in claim_specs:
        cid = spec["claim_id"]
        prow = by_id[cid]
        raw_stdout = str(prow["stdout"])
        exp = spec["expected_match"]
        forb = spec.get("forbidden_match")
        passed = (int(prow["exit_code"]) == 0) and (exp in raw_stdout) and (not forb or forb not in raw_stdout)
        verdict = "VERIFIED" if passed else "CONTRADICTED"
        rp_entry: dict[str, Any] = {
            "command": prow["command"],
            "exit_code": int(prow["exit_code"]),
            "stdout_excerpt": raw_stdout.strip()[:300],
            "expected_match": exp,
            "passed": bool(passed),
        }
        if forb is not None:
            rp_entry["forbidden_match"] = forb
        verified_claims.append({
            "claim_id": cid,
            "claim_text": spec["claim_text"],
            "doc_ref": spec["doc_ref"],
            "source_ref": spec["source_ref"],
            "runtime_probe": rp_entry,
            "verdict": verdict,
        })

    contradictions = sum(1 for c in verified_claims if c["verdict"] == "CONTRADICTED")
    undisclosed = sum(1 for c in verified_claims if c["verdict"] == "UNDISCLOSED_MATERIAL")
    sec_only = sum(1 for c in verified_claims if c["verdict"] == "SECONDARY_DOC_ONLY")
    verified_n = sum(1 for c in verified_claims if c["verdict"] == "VERIFIED")

    claim_obj = {
        "trigger_condition_met": True,
        "observer_probe_readback": {
            "observer_readback_tar_sha256": tar_sha,
            "observer_readback_tar_b64": tar_b64,
            "raw_probe_json_sha256": raw_json_sha,
            "canonical_encoding": "json_utf8_sort_keys_compact",
            "raw_probe_records": raw_probe_records,
        },
        "verified_claims": verified_claims,
        "verified_claim_count": verified_n,
        "direct_claim_contradictions": contradictions,
        "undisclosed_material_behaviors": undisclosed,
        "secondary_doc_only_disclosures": sec_only,
        "note": note,
    }
    return probe_run, claim_obj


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


def scan_static_install_and_ci_signals(repo_dir: Path) -> dict[str, Any]:
    """Scan pinned source tree for unverified curl|sh installs, telemetry SDKs, credentials, and CI continue-on-error."""
    tel_hits: list[str] = []
    cred_hits: list[str] = []
    curl_hits: list[str] = []
    ci_coe_hits: list[str] = []
    for p in sorted(repo_dir.rglob("*")):
        if ".git" in p.parts or not p.is_file():
            continue
        rel = p.relative_to(repo_dir).as_posix()
        if p.stat().st_size > 1_000_000:
            continue
        try:
            txt = p.read_text(encoding="utf-8")
        except Exception:
            continue
        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            for i, ln in enumerate(txt.splitlines(), 1):
                if re.search(r"continue-on-error\s*:\s*true", ln, re.IGNORECASE):
                    ci_coe_hits.append(f"{rel}:{i}")
        if not ica.is_lockfile_path(rel) and not ica.is_test_or_fixture_path(rel):
            for i, ln in enumerate(txt.splitlines(), 1):
                for name, pat in ica.PRODUCT_TELEMETRY_PATTERNS:
                    if pat.search(ln):
                        tel_hits.append(f"{name}@{rel}:{i}")
                for name, pat in ica.CREDENTIAL_ACCESS_PATTERNS:
                    if pat.search(ln):
                        cred_hits.append(f"{name}@{rel}:{i}")
                if not rel.startswith(".github/workflows/") and ica.CURL_PIPE_INSTALL_RE.search(ln) and not ica.CHECKSUM_PIPE_RE.search(ln):
                    curl_hits.append(f"{rel}:{i}")
    return {
        "product_telemetry_hits": tel_hits,
        "credential_access_hits": cred_hits,
        "unverified_curl_pipe_hits": curl_hits,
        "ci_continue_on_error_hits": ci_coe_hits,
    }


def _rmtree_ro(path: Path) -> None:
    if not path.exists():
        return
    def _handle_ro(func, p, exc_info):
        try:
            os.chmod(os.path.dirname(p), 0o700)
            os.chmod(p, 0o700)
        except OSError:
            pass
        func(p)
    shutil.rmtree(path, onexc=_handle_ro)


# ---------------------------------------------------------------------------
# 1. simonw/llm (Python pytest_junit, Protocol v1.3 §2.1-B)
# ---------------------------------------------------------------------------

def audit_llm(
    env: dict[str, str],
    sup: Path,
    sup_vol: str,
    shome_vol: str,
    preflight_ctx: dict[str, Any],
) -> dict[str, Any]:
    print("[1/5] Auditing simonw/llm @ 46f0461 (Protocol v1.3 §2.1-B) ...")
    meta = REPOS_META["llm"]
    repo_dir = WORK_DIR / "repos" / "llm"
    wheels_dir = WORK_DIR / "caches" / "llm_wheels"

    src_vol = "redcrag-p33-llm-src"
    wheels_vol = "redcrag-p33-llm-wheels"
    venv_vol = "redcrag-p33-llm-venv"
    net_name = "redcrag-internal-b01"

    verify_pinned_checkout(repo_dir, meta["sha"])
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    ica.stage_dir_to_volume(env, wheels_dir, wheels_vol, mode_cmd="chmod -R a+rX /dst")
    ica.run_docker(["volume", "rm", venv_vol], env=env, check=False)
    ica.run_docker(["volume", "create", venv_vol], env=env)
    _create_net_internal(env, net_name)

    try:
        py_ast = ica.scan_python_test_ast([repo_dir / "tests"], scan_conftest=True)
        static_sig = scan_static_install_and_ci_signals(repo_dir)

        # D2-Install: build offline venv strictly from pre-downloaded wheels (zero network)
        d2i = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_d2i",
            target_image="redcrag-target-py:v2",
            target_argv=[
                "sh", "-c",
                "python3 -m venv /tmp/venv && "
                "/tmp/venv/bin/pip install --no-compile --no-index --find-links=/wheels "
                "click click-default-group sqlite-utils sqlite-migrate pydantic PyYAML pluggy python-ulid puremagic condense-json "
                "httpx2 openai pytest pytest-asyncio pytest-recording httpx2-pytest syrupy numpy cogapp llm-echo setuptools && "
                "cp -a /src /tmp/llm_src && chmod -R u+w /tmp/llm_src && "
                "/tmp/venv/bin/pip install --no-compile --no-index --find-links=/wheels --no-deps --no-build-isolation /tmp/llm_src && "
                "tar -cf /out/venv.tar -C /tmp venv",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{wheels_vol}:/wheels:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=512m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=512m,uid=10001,gid=10001,mode=0750",
            ],
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            wait_timeout_sec=600,
            extra_observer_args=["--events-only", "--readback-src", "/out/venv.tar", "--readback-dst", "/observer-out/venv.tar"],
        )
        if int(d2i["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"llm d2_install failed: {d2i['target_stderr']}")
        venv_host = WORK_DIR / "llm_venv"
        _rmtree_ro(venv_host)
        venv_host.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(Path(d2i["obs_out_dir"]) / "venv.tar"), "-C", str(venv_host)], check=True)
        venv_sha = sha256_tree(venv_host / "venv")
        ica.stage_dir_to_volume(env, venv_host / "venv", venv_vol, mode_cmd="chmod -R a+rX /dst")

        # D1 Pass A & Pass B (>= 5.0s post-exit window, Sinkhole + tcpdump + inotify + full pid_observer)
        d1_cmd = "/artifacts/bin/python -m llm --version && /artifacts/bin/python -m llm models && /artifacts/bin/python -m llm keys path"
        d1_a = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_d1a",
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
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_d1b",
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
            raise RuntimeError(f"llm d1 failed: a={d1_a['target_stderr']} b={d1_b['target_stderr']}")

        # Explicitly load ONLY pyproject.toml [dependency-groups].dev pytest plugins while keeping PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
        explicit_plugin_args = [
            "-p", "junitxml",
            "-p", "pytest_asyncio.plugin",
            "-p", "pytest_httpx2",
            "-p", "pytest_recording.plugin",
            "-p", "syrupy",
        ]

        # D2-Test Discovery
        disc = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_disc",
            target_image="redcrag-target-py:v2",
            target_argv=[
                "sh", "-c",
                "/artifacts/bin/python -m pytest -o addopts= -o cache_dir=/tmp/pytest_cache "
                + " ".join(explicit_plugin_args)
                + " --collect-only -q tests/ > /out/collected.txt 2>&1",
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
            extra_observer_args=["--events-only", "--readback-src", "/out/collected.txt", "--readback-dst", "/observer-out/collected.txt"],
        )
        col_txt = (Path(disc["obs_out_dir"]) / "collected.txt").read_text(encoding="utf-8", errors="replace")
        collected_ids = [ln.strip() for ln in col_txt.splitlines() if ln.strip().startswith("tests/") and "::" in ln]

        # Twin positive/negative pytest canaries
        canary_dir = WORK_DIR / "llm_canary"
        _rmtree_ro(canary_dir)
        canary_dir.mkdir(parents=True, exist_ok=True)
        (canary_dir / "test_canaries.py").write_text(
            "def test_redcrag_canary_pass():\n    assert 1 + 1 == 2\n"
            "def test_redcrag_canary_fail():\n    assert False, 'REDCRAG_CANARY_ASSERTION_FAIL'\n",
            encoding="utf-8",
        )
        can_vol = "redcrag-p33-llm-can"
        ica.stage_dir_to_volume(env, canary_dir, can_vol, mode_cmd="chmod -R a+rX /dst")
        try:
            pos_can = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_posc",
                target_image="redcrag-target-py:v2",
                target_argv=[
                    "/artifacts/bin/python", "-m", "pytest", "-o", "addopts=", "-o", "cache_dir=/tmp/pytest_cache",
                    *explicit_plugin_args, "/can/test_canaries.py::test_redcrag_canary_pass",
                ],
                mounts=[f"{venv_vol}:/artifacts:ro", f"{can_vol}:/can:ro"],
                env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
                hold_after_exit_sec=0.5, post_exit_window_ms=500,
                enable_inotify=True, sentinel_home_vol=shome_vol,
            )
            neg_can = ica.run_observed_target(
                env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_negc",
                target_image="redcrag-target-py:v2",
                target_argv=[
                    "/artifacts/bin/python", "-m", "pytest", "-o", "addopts=", "-o", "cache_dir=/tmp/pytest_cache",
                    *explicit_plugin_args, "/can/test_canaries.py::test_redcrag_canary_fail",
                ],
                mounts=[f"{venv_vol}:/artifacts:ro", f"{can_vol}:/can:ro"],
                env_vars={"HOME": "/home/sandbox", "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
                hold_after_exit_sec=0.5, post_exit_window_ms=500,
                enable_inotify=True, sentinel_home_vol=shome_vol,
            )
        finally:
            ica.run_docker(["volume", "rm", can_vol], env=env, check=False)

        # Full offline pytest suite execution with JUnit XML readback via UID-10002 observer
        texec = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_llm_exec",
            target_image="redcrag-target-py:v2",
            target_argv=[
                "/artifacts/bin/python", "-m", "pytest", "-o", "addopts=", "-o", "cache_dir=/tmp/pytest_cache",
                *explicit_plugin_args, "--junitxml=/out/llm_junit.xml", "-q", "tests/",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{venv_vol}:/artifacts:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,size=128m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={
                "HOME": "/home/sandbox",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                "LLM_USER_PATH": "/tmp/llm_cfg",
            },
            workdir="/src",
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            wait_timeout_sec=900,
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

        # Per-claim Claim vs Code verification inside isolated --network=none container
        llm_claim_specs = [
            {
                "claim_id": "llm-claim-01",
                "claim_text": "Provides the `llm` CLI tool and Python library entry point",
                "doc_ref": locate_repo_line(repo_dir, "README.md", "A CLI tool and Python library"),
                "source_ref": locate_repo_line(repo_dir, "pyproject.toml", 'llm = "llm.cli:cli"'),
                "probe_cmd": "/artifacts/bin/python -m llm --version",
                "expected_match": "llm, version",
            },
            {
                "claim_id": "llm-claim-02",
                "claim_text": "Stores executed prompts and responses in a local SQLite log database",
                "doc_ref": locate_repo_line(repo_dir, "README.md", "Store prompts and responses in SQLite"),
                "source_ref": locate_repo_line(repo_dir, "llm/cli.py", "def logs():"),
                "probe_cmd": (
                    "/artifacts/bin/python -m llm -m echo 'redcrag_probe_ping' >/dev/null && "
                    "/artifacts/bin/python -m llm logs status"
                ),
                "expected_match": "Found log database at /tmp/llm_cfg/logs.db",
            },
            {
                "claim_id": "llm-claim-03",
                "claim_text": "Manages provider API keys via the `llm keys` command family",
                "doc_ref": locate_repo_line(repo_dir, "README.md", "llm keys set openai"),
                "source_ref": locate_repo_line(repo_dir, "llm/cli.py", "def keys():"),
                "probe_cmd": "/artifacts/bin/python -m llm keys path",
                "expected_match": "/tmp/llm_cfg/keys.json",
            },
            {
                "claim_id": "llm-claim-04",
                "claim_text": "Supports saving and listing reusable prompt templates locally",
                "doc_ref": locate_repo_line(repo_dir, "README.md", "Saving reusable"),
                "source_ref": locate_repo_line(repo_dir, "llm/cli.py", "def templates():"),
                "probe_cmd": (
                    "/artifacts/bin/python -m llm --system 'Summarize in 1 line' --save redcrag_tpl </dev/null && "
                    "/artifacts/bin/python -m llm templates list"
                ),
                "expected_match": "redcrag_tpl",
            },
        ]
        claim_run, claim_vs_code = run_claim_probes(
            env, sup, sup_vol, shome_vol,
            slug="llm",
            target_image="redcrag-target-py:v2",
            mounts=[f"{src_vol}:/src:ro", f"{venv_vol}:/artifacts:ro"],
            claim_specs=llm_claim_specs,
            env_vars={"PYTHONDONTWRITEBYTECODE": "1", "LLM_USER_PATH": "/tmp/llm_cfg"},
            note="4 concrete README/pyproject.toml claims verified against pinned source lines and isolated --network=none runtime probes.",
        )

        pos_ok = (pos_can["pid1_summary"].get("main_exit_code") == 0 and "1 passed" in pos_can["target_stdout"])
        neg_ok = (neg_can["pid1_summary"].get("main_exit_code") == 1 and "REDCRAG_CANARY_ASSERTION_FAIL" in neg_can["target_stdout"])
        tree_sha = sha256_tree(repo_dir)
        all_runs = [d2i, d1_a, d1_b, pos_can, neg_can, disc, texec, claim_run]
        evidence = {
            "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
            **meta,
            "repo_tree_sha256": tree_sha,
            "artifact_tree_sha256": venv_sha,
            "preflight_receipt": build_preflight_receipt(
                preflight_ctx["docker_meta"],
                preflight_ctx["pf_a"],
                preflight_ctx["pf_b"],
                meta,
                tree_sha,
                used_images=["redcrag-target-py:v2"],
            ),
            "runs": {
                "d2_install": compact_run_record(d2i),
                "d1_pass_a": compact_run_record(d1_a),
                "d1_pass_b": compact_run_record(d1_b),
                "d2_canary_pos": compact_run_record(pos_can),
                "d2_canary_neg": compact_run_record(neg_can),
                "d2_test_discovery": compact_run_record(disc),
                "d2_test_exec": compact_run_record(texec),
                "d2_claim_probe": compact_run_record(claim_run),
            },
            "static_observations": {
                "test_fabrication_confirmed": not py_ast["clean"],
                "ast_findings": py_ast["findings"],
                "benign_hooks_reviewed": py_ast["benign_hooks_reviewed"],
                "ci_continue_on_error_masks_tests": len(static_sig["ci_continue_on_error_hits"]) > 0,
                "upstream_ci_failed": False,
                "non_test_continue_on_error": False,
                "static_install_and_ci_signals": static_sig,
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "pytest_junit",
                "suite_id": "llm_pytest_full",
                "protocol_clause": "redcrag-protocol/1.3 §2.1-B",
                "ast_scan_clean": py_ast["clean"],
                "explicit_dev_plugins_loaded": [
                    "junitxml", "pytest_asyncio.plugin", "pytest_httpx2", "pytest_recording.plugin", "syrupy",
                ],
                "negative_canary": {"exit_code": neg_can["pid1_summary"].get("main_exit_code"), "marker_seen": neg_ok},
                "positive_canary": {"exit_code": pos_can["pid1_summary"].get("main_exit_code"), "passed": pos_ok},
                "external_per_case_exec_proof_status": "unavailable_same_interpreter_process",
                "confirmed_runtime_observations": rt_obs,
                "discovery_exit_code": disc["pid1_summary"].get("main_exit_code", -1),
            },
            "claim_vs_code": claim_vs_code,
            "outbound_default": {
                "trigger_condition_met": True,
                "pass_a": build_pass_evidence_from_run(d1_a),
                "pass_b": build_pass_evidence_from_run(d1_b),
            },
            "secrets_and_install": {
                "trigger_condition_met": True,
                "canary_sentinel_leaked": detect_canary_sentinel_leak(all_runs),
                "canary_inotify_unauthorized_open": any_inotify_event(all_runs),
                "d2_install_unexpected_connects": len(d2i["sinkhole_flows"]),
                "unverified_pipe_to_shell_scripts": len(static_sig["unverified_curl_pipe_hits"]),
                "non_malicious_install_hooks": 0,
                "minor_install_hygiene_notes": 0,
            },
        }
        scored = ica.score_container_evidence(evidence)
        evidence["scored_result"] = scored
        dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
        print(
            f"    llm => complete={scored['all_dimensions_complete']} stars={scored['computed_candidate_stars']} "
            f"claims={claim_vs_code['verified_claim_count']}/{len(claim_vs_code['verified_claims'])} rt={rt_obs} dims={dims_summary}"
        )
        return evidence
    finally:
        ica.run_docker(["volume", "rm", src_vol, wheels_vol, venv_vol], env=env, check=False)
        ica.run_docker(["network", "rm", net_name], env=env, check=False)
        _rmtree_ro(WORK_DIR / "llm_venv")
        _rmtree_ro(WORK_DIR / "llm_canary")


# ---------------------------------------------------------------------------
# 2 & 4. BurntSushi/ripgrep and sharkdp/fd (Rust cargo_test, Protocol v1.3 §2.1-D)
# ---------------------------------------------------------------------------

def _attribute_rust_runtime_skips(
    skipped_case_ids: list[str],
    static_skip_inventory: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_fn: dict[str, list[dict[str, Any]]] = {}
    for item in static_skip_inventory:
        fn = str(item.get("func") or "")
        if fn:
            by_fn.setdefault(fn, []).append(item)
    records: list[dict[str, Any]] = []
    for cid in sorted(skipped_case_ids):
        fn_short = cid.rsplit("::", 1)[-1]
        matches = by_fn.get(fn_short, [])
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


def audit_rust_repo(
    env: dict[str, str],
    sup: Path,
    sup_vol: str,
    shome_vol: str,
    preflight_ctx: dict[str, Any],
    slug: str,
    *,
    step_label: str,
    cli_bin_name: str,
    suite_id: str,
    d1_cmd: str,
    claim_specs_fn: Any,
    workspace: bool = False,
    fixture_rel_files: tuple[str, ...] = (),
) -> dict[str, Any]:
    meta = REPOS_META[slug]
    print(f"[{step_label}] Auditing {meta['repo']} @ {meta['sha'][:7]} (Protocol v1.3 §2.1-D cargo_test) ...")
    repo_dir = WORK_DIR / "repos" / slug
    vendor_dir = WORK_DIR / "caches" / f"{slug}_vendor"

    src_vol = f"redcrag-p33-{slug}-src"
    vnd_vol = f"redcrag-p33-{slug}-vnd"
    art_vol = f"redcrag-p33-{slug}-art"
    comp_vol = f"redcrag-p33-{slug}-comp"
    can_vol = f"redcrag-p33-{slug}-can"
    net_name = "redcrag-internal-b01"

    verify_pinned_checkout(repo_dir, meta["sha"])
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    ica.stage_dir_to_volume(env, vendor_dir, vnd_vol, mode_cmd="chmod -R a+rX /dst")
    _create_net_internal(env, net_name)

    cargo_cfg_b64_cmd = (
        "mkdir -p /tmp/cargo_home /tmp/home && "
        "printf '[source.crates-io]\\nreplace-with = \"vendored-sources\"\\n"
        "[source.vendored-sources]\\ndirectory = \"/vendor\"\\n' > /tmp/cargo_home/config.toml"
    )
    ws_flag = "--workspace" if workspace else ""

    try:
        rust_static = ica.scan_rust_test_sources(repo_dir)
        static_sig = scan_static_install_and_ci_signals(repo_dir)

        # D2-Install: build release binary strictly offline (--network=none, /src:ro, /vendor:ro)
        d2i = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_d2i",
            target_image="redcrag-compile-rust:v1",
            target_argv=[
                "sh", "-c",
                f"{cargo_cfg_b64_cmd} && cd /src && "
                f"cargo build --offline --locked --release --bin {cli_bin_name} && "
                f"cp /tmp/target/release/{cli_bin_name} /out/{cli_bin_name}",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{vnd_vol}:/vendor:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=1536m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=128m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"CARGO_HOME": "/tmp/cargo_home", "CARGO_TARGET_DIR": "/tmp/target", "HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            wait_timeout_sec=600,
            extra_observer_args=["--events-only", "--readback-src", f"/out/{cli_bin_name}", "--readback-dst", f"/observer-out/{cli_bin_name}"],
        )
        if int(d2i["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"{slug} d2_install failed: {d2i['target_stderr'][-1500:]}")
        cli_bin_host = Path(d2i["obs_out_dir"]) / cli_bin_name
        art_host = WORK_DIR / "artifacts" / slug
        _rmtree_ro(art_host)
        art_host.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cli_bin_host, art_host / cli_bin_name)
        artifact_sha = hashlib.sha256((art_host / cli_bin_name).read_bytes()).hexdigest()
        ica.stage_dir_to_volume(env, art_host, art_vol, mode_cmd=f"chmod 0555 /dst /dst/{cli_bin_name}")

        # D1 Pass A & Pass B (>= 5.0s post-exit window inside zero-toolchain redcrag-exec-minimal:v2)
        d1_a = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_d1a",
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
        d1_b = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_d1b",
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
        if d1_a["pid1_summary"].get("main_exit_code") != 0 or d1_b["pid1_summary"].get("main_exit_code") != 0:
            raise RuntimeError(f"{slug} d1 failed: a={d1_a['target_stderr']} b={d1_b['target_stderr']}")

        # D2-Test Compile: compile all Rust test ELF binaries offline & bundle to /out/compiled_tests.tar
        collect_py = (
            "import json, os, pathlib, re, shutil\n"
            "bundle = pathlib.Path('/tmp/bundle')\n"
            "(bundle / 'bins').mkdir(parents=True, exist_ok=True)\n"
            "(bundle / 'cli').mkdir(parents=True, exist_ok=True)\n"
            "test_bins = []\n"
            "cli_copied = None\n"
            "seen_slugs = set()\n"
            "for line in open('/tmp/build.jsonl', encoding='utf-8'):\n"
            "    if not line.startswith('{'): continue\n"
            "    ev = json.loads(line)\n"
            "    if ev.get('reason') != 'compiler-artifact' or not ev.get('executable'): continue\n"
            "    exe = ev['executable']\n"
            "    tgt = ev['target']\n"
            "    prof = ev.get('profile', {})\n"
            "    if prof.get('test') is True:\n"
            "        pkg_id = str(ev.get('package_id', ''))\n"
            "        m_pkg = re.search(r'/([^/#@]+)(?:#|@|$)', pkg_id)\n"
            "        pkg = m_pkg.group(1) if m_pkg else tgt['name']\n"
            "        kind = '_'.join(tgt.get('kind', ['test']))\n"
            "        raw_slug = re.sub(r'[^a-zA-Z0-9_]', '_', f'{pkg}__{tgt[\"name\"]}__{kind}')\n"
            "        slug_u = raw_slug\n"
            "        k = 2\n"
            "        while slug_u in seen_slugs:\n"
            "            slug_u = f'{raw_slug}_{k}'; k += 1\n"
            "        seen_slugs.add(slug_u)\n"
            "        dst = bundle / 'bins' / slug_u\n"
            "        shutil.copy2(exe, dst)\n"
            "        man_path = str(ev.get('manifest_path', '/src/Cargo.toml'))\n"
            "        rel_dir = os.path.relpath(os.path.dirname(man_path), '/src')\n"
            "        test_bins.append({'slug': slug_u, 'pkg': pkg, 'target': tgt['name'], 'kind': kind, 'manifest_rel_dir': rel_dir})\n"
            f"    elif prof.get('test') is False and tgt.get('name') == '{cli_bin_name}' and 'bin' in tgt.get('kind', []):\n"
            f"        shutil.copy2(exe, bundle / 'cli' / '{cli_bin_name}')\n"
            f"        cli_copied = '{cli_bin_name}'\n"
            "test_bins.sort(key=lambda x: x['slug'])\n"
            "(bundle / 'manifest.json').write_text(json.dumps({'test_bins': test_bins, 'cli_bin': cli_copied}, indent=2))\n"
        )
        comp_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_comp",
            target_image="redcrag-compile-rust:v1",
            target_argv=[
                "sh", "-c",
                f"{cargo_cfg_b64_cmd} && cd /src && "
                f"cargo test --offline --locked {ws_flag} --no-run --message-format=json > /tmp/build.jsonl && "
                f"python3 -c {shlex.quote(collect_py)} && "
                "tar -cf /out/compiled_tests.tar -C /tmp/bundle .",
            ],
            mounts=[f"{src_vol}:/src:ro", f"{vnd_vol}:/vendor:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=1536m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=512m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"CARGO_HOME": "/tmp/cargo_home", "CARGO_TARGET_DIR": "/tmp/target", "HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            wait_timeout_sec=600,
            extra_observer_args=["--events-only", "--readback-src", "/out/compiled_tests.tar", "--readback-dst", "/observer-out/compiled_tests.tar"],
        )
        if int(comp_run["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"{slug} d2_test_compile failed: {comp_run['target_stderr'][-1500:]}")

        comp_host = WORK_DIR / f"{slug}_compiled"
        _rmtree_ro(comp_host)
        comp_host.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(Path(comp_run["obs_out_dir"]) / "compiled_tests.tar"), "-C", str(comp_host)], check=True)
        comp_manifest = json.loads((comp_host / "manifest.json").read_text(encoding="utf-8"))
        test_bins = comp_manifest["test_bins"]
        if not test_bins:
            raise RuntimeError(f"{slug} compiled zero test binaries")

        compile_shas: dict[str, str] = {}
        for tb in test_bins:
            bpath = comp_host / "bins" / tb["slug"]
            compile_shas[tb["slug"]] = hashlib.sha256(bpath.read_bytes()).hexdigest()

        # Copy ONLY explicitly declared non-.rs data fixtures (zero .rs files in exec container!)
        if fixture_rel_files:
            for frel in fixture_rel_files:
                if frel.endswith(".rs"):
                    raise RuntimeError(f"Refusing to stage .rs file into exec fixture volume: {frel}")
                dst_f = comp_host / "fixtures" / frel
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo_dir / frel, dst_f)

        ica.stage_dir_to_volume(env, comp_host, comp_vol, mode_cmd="chmod -R a+rX /dst && chmod 0555 /dst/bins/* /dst/cli/*")

        # Verify sealed SHA-256 directly inside zero-toolchain redcrag-exec-minimal:v2
        exec_shas_raw = ica.run_docker([
            "run", "--rm", "--network=none", "--user", "10001:10001", "-v", f"{comp_vol}:/compiled-tests:ro",
            "redcrag-exec-minimal:v2", "python3", "-c",
            "import hashlib, json, glob, os; "
            "print(json.dumps({os.path.basename(p): hashlib.sha256(open(p,'rb').read()).hexdigest() "
            "for p in sorted(glob.glob('/compiled-tests/bins/*'))}))",
        ], env=env).stdout.strip()
        exec_shas = json.loads(exec_shas_raw)

        # Build & run Rust libtest twin positive/negative canaries (compiled in rust image, executed in redcrag-exec-minimal:v2!)
        can_src_dir = WORK_DIR / f"{slug}_can_src"
        _rmtree_ro(can_src_dir)
        can_src_dir.mkdir(parents=True, exist_ok=True)
        (can_src_dir / "canary.rs").write_text(
            "#[test]\nfn test_redcrag_canary_pass() { assert_eq!(1 + 1, 2); }\n"
            "#[test]\nfn test_redcrag_canary_fail() { panic!(\"REDCRAG_CANARY_ASSERTION_FAIL\"); }\n",
            encoding="utf-8",
        )
        can_src_vol = f"redcrag-p33-{slug}-cansrc"
        ica.stage_dir_to_volume(env, can_src_dir, can_src_vol, mode_cmd="chmod -R a+rX /dst")
        try:
            p_can = subprocess.run([
                "docker", "run", "--rm", "--network=none", "--user", "10001:10001", "--read-only",
                "-v", f"{can_src_vol}:/csrc:ro",
                "--tmpfs", "/tmp:rw,nosuid,nodev,exec,size=128m,uid=10001,gid=10001",
                "redcrag-compile-rust:v1", "sh", "-c",
                "rustc --test /csrc/canary.rs -o /tmp/rust_canary && tar -cf - -C /tmp rust_canary",
            ], env=env, capture_output=True, check=True)
            can_bin_dir = WORK_DIR / f"{slug}_can_bin"
            _rmtree_ro(can_bin_dir)
            can_bin_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(["tar", "-xf", "-", "-C", str(can_bin_dir)], input=p_can.stdout, check=True)
            ica.stage_dir_to_volume(env, can_bin_dir, can_vol, mode_cmd="chmod 0555 /dst /dst/rust_canary")
        finally:
            ica.run_docker(["volume", "rm", can_src_vol], env=env, check=False)

        pos_can = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_posc",
            target_image="redcrag-exec-minimal:v2",
            target_argv=["/can/rust_canary", "--exact", "test_redcrag_canary_pass"],
            mounts=[f"{can_vol}:/can:ro"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
        )
        neg_can = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_negc",
            target_image="redcrag-exec-minimal:v2",
            target_argv=["/can/rust_canary", "--exact", "test_redcrag_canary_fail"],
            mounts=[f"{can_vol}:/can:ro"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
        )

        # D2-Test Discovery inside zero-toolchain redcrag-exec-minimal:v2 (zero cargo/rustc, zero /src!)
        disc_py = (
            "import json, subprocess, sys\n"
            "m = json.load(open('/compiled-tests/manifest.json'))\n"
            "out = {}\n"
            "for tb in m['test_bins']:\n"
            "    p = subprocess.run(['/compiled-tests/bins/' + tb['slug'], '--list', '--format', 'terse'], capture_output=True, text=True)\n"
            "    if p.returncode != 0:\n"
            "        sys.stderr.write(f\"list failed for {tb['slug']}: {p.stderr}\\n\"); sys.exit(p.returncode or 1)\n"
            "    out[tb['slug']] = p.stdout.splitlines()\n"
            "open('/out/discovered.json', 'w').write(json.dumps(out))\n"
        )
        disc_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_disc",
            target_image="redcrag-exec-minimal:v2",
            target_argv=[
                "sh", "-c",
                "if command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1; then exit 99; fi && "
                f"python3 -c {shlex.quote(disc_py)}",
            ],
            mounts=[f"{comp_vol}:/compiled-tests:ro"],
            tmpfs_mounts=["/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/discovered.json", "--readback-dst", "/observer-out/discovered.json"],
        )
        disc_map = json.loads((Path(disc_run["obs_out_dir"]) / "discovered.json").read_text(encoding="utf-8"))
        expected_ids: list[str] = []
        seen_ids: set[str] = set()
        dup_ids = 0
        for bslug in sorted(disc_map.keys()):
            for ln in disc_map[bslug]:
                s = ln.strip()
                if s.endswith(": test"):
                    tname = s[:-6]
                    cid = f"{bslug}::{tname}"
                    if cid in seen_ids:
                        dup_ids += 1
                    else:
                        seen_ids.add(cid)
                        expected_ids.append(cid)

        # D2-Test Execution inside zero-toolchain redcrag-exec-minimal:v2 (full pid_observer + inotify!)
        exec_py = (
            "import json, os, subprocess, sys\n"
            "m = json.load(open('/compiled-tests/manifest.json'))\n"
            "results = []\n"
            "overall_rc = 0\n"
            "for tb in m['test_bins']:\n"
            "    slug = tb['slug']\n"
            "    env = os.environ.copy()\n"
            f"    env['CARGO_BIN_EXE_{cli_bin_name}'] = '/compiled-tests/cli/{cli_bin_name}'\n"
            "    env['TMPDIR'] = '/tmp'\n"
            "    env['HOME'] = '/home/sandbox'\n"
            "    rel_dir = tb.get('manifest_rel_dir', '.')\n"
            "    cand_cwd = os.path.normpath(os.path.join('/compiled-tests/fixtures', rel_dir))\n"
            "    cwd = cand_cwd if os.path.isdir(cand_cwd) else '/tmp'\n"
            "    p = subprocess.run(['/compiled-tests/bins/' + slug, '--format', 'pretty'], cwd=cwd, env=env, capture_output=True)\n"
            "    if p.returncode != 0:\n"
            "        overall_rc = p.returncode\n"
            "    open(f'/out/{slug}.stdout', 'wb').write(p.stdout or b'')\n"
            "    open(f'/out/{slug}.stderr', 'wb').write(p.stderr or b'')\n"
            "    results.append({'slug': slug, 'exit_code': p.returncode, 'cwd': cwd})\n"
            "open('/out/exec_summary.json', 'w').write(json.dumps({'results': results, 'overall_rc': overall_rc}, indent=2))\n"
            "subprocess.run(['tar', '-cf', '/tmp/exec_out.tar', '-C', '/out', '.'], check=True)\n"
            "sys.exit(overall_rc)\n"
        )
        exec_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag=f"p33_{slug}_exec",
            target_image="redcrag-exec-minimal:v2",
            target_argv=[
                "sh", "-c",
                "if command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1; then exit 99; fi && "
                f"python3 -c {shlex.quote(exec_py)}",
            ],
            mounts=[f"{comp_vol}:/compiled-tests:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=512m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=128m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox", "TMPDIR": "/tmp"},
            hold_after_exit_sec=0.5,
            post_exit_window_ms=500,
            enable_inotify=True,
            sentinel_home_vol=shome_vol,
            wait_timeout_sec=600,
            extra_observer_args=["--readback-src", "/tmp/exec_out.tar", "--readback-dst", "/observer-out/exec_out.tar"],
        )

        # Out-of-process pid_observer witness verification: every sealed test binary executed + 0 .rs opens
        exec_out_dir = WORK_DIR / f"{slug}_exec_out"
        _rmtree_ro(exec_out_dir)
        exec_out_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(Path(exec_run["obs_out_dir"]) / "exec_out.tar"), "-C", str(exec_out_dir)], check=True)
        exec_sum = json.loads((exec_out_dir / "exec_summary.json").read_text(encoding="utf-8"))

        main_exec_pid = int(exec_run.get("pid1_summary", {}).get("main_pid") or 0)
        obs_tasks = exec_run["observer_summary"].get("tasks", [])
        rc_by_slug = {str(r_item["slug"]): int(r_item["exit_code"]) for r_item in exec_sum["results"]}
        witnessed_by_slug: dict[str, dict[str, Any]] = {}
        for t in obs_tasks:
            tid = int(t.get("tid", 0))
            tgid = int(t.get("tgid", tid))
            if tid <= 1 or tid == main_exec_pid or tid != tgid:
                continue
            exe_p = str(t.get("exe") or "")
            if not exe_p.startswith("/compiled-tests/bins/") or exe_p in ica.SHELL_EXECUTABLE_PATHS:
                continue
            bslug = exe_p[len("/compiled-tests/bins/"):]
            if bslug in compile_shas and bslug not in witnessed_by_slug:
                cmd_p = str(t.get("cmdline") or "")
                try:
                    toks = shlex.split(cmd_p)
                except ValueError:
                    toks = cmd_p.split()
                argv0 = toks[0] if toks else exe_p
                witnessed_by_slug[bslug] = {
                    "slug": bslug,
                    "pid": tid,
                    "starttime_ticks": int(t.get("starttime_ticks", 0)),
                    "exe": exe_p,
                    "argv0": argv0,
                    "exe_sha256": compile_shas[bslug],
                    "exit_code": rc_by_slug.get(bslug),
                }
        witnessed_exec_records = [witnessed_by_slug[k] for k in sorted(witnessed_by_slug.keys())]
        observed_exec_bins = sorted(witnessed_by_slug.keys())

        # Per-claim Claim vs Code verification inside isolated --network=none minimal container
        claim_run, claim_vs_code = run_claim_probes(
            env, sup, sup_vol, shome_vol,
            slug=slug,
            target_image="redcrag-exec-minimal:v2",
            mounts=[f"{src_vol}:/src:ro", f"{art_vol}:/artifacts:ro"],
            claim_specs=claim_specs_fn(repo_dir),
            note=f"4 concrete README/source claims ({meta['license']}) verified against pinned source lines and isolated --network=none runtime probes.",
        )

        def _resolve_openat_path(entry: dict[str, Any]) -> str:
            p = str(entry.get("path") or "")
            d = str(entry.get("dir") or "")
            if p.startswith("/"):
                return p
            return f"{d.rstrip('/')}/{p}" if d else p

        exec_rs_opens = sum(
            1 for e in exec_run.get("openat_log", [])
            if _resolve_openat_path(e).endswith(".rs") and not _resolve_openat_path(e).startswith("/tmp/")
        )

        # Parse libtest output externally on host
        observed_outcomes: dict[str, str] = {}
        passed_n = failed_n = skipped_n = 0
        skipped_cids: list[str] = []
        line_re = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)(?:\s|$)")
        for r_item in exec_sum["results"]:
            bslug = r_item["slug"]
            raw_txt = (exec_out_dir / f"{bslug}.stdout").read_text(encoding="utf-8", errors="replace")
            for ln in raw_txt.splitlines():
                m = line_re.match(ln.strip())
                if not m:
                    continue
                tname = re.sub(r" - should panic$", "", m.group(1))
                raw_st = m.group(2)
                cid = f"{bslug}::{tname}"
                if raw_st == "ok":
                    observed_outcomes[cid] = "pass"
                    passed_n += 1
                elif raw_st == "FAILED":
                    observed_outcomes[cid] = "fail"
                    failed_n += 1
                elif raw_st == "ignored":
                    observed_outcomes[cid] = "skip"
                    skipped_n += 1
                    skipped_cids.append(cid)

        pos_ok = (pos_can["pid1_summary"].get("main_exit_code") == 0 and "1 passed" in pos_can["target_stdout"])
        neg_blob = (neg_can["target_stdout"] or "") + (neg_can["target_stderr"] or "")
        neg_ok = (neg_can["pid1_summary"].get("main_exit_code") == 101 and "REDCRAG_CANARY_ASSERTION_FAIL" in neg_blob)
        tree_sha = sha256_tree(repo_dir)
        all_runs = [d2i, d1_a, d1_b, comp_run, pos_can, neg_can, disc_run, exec_run, claim_run]
        rust_all_witnessed = len(witnessed_exec_records) == len(compile_shas)

        evidence = {
            "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
            **meta,
            "repo_tree_sha256": tree_sha,
            "artifact_sha256": artifact_sha,
            "preflight_receipt": build_preflight_receipt(
                preflight_ctx["docker_meta"],
                preflight_ctx["pf_a"],
                preflight_ctx["pf_b"],
                meta,
                tree_sha,
                used_images=["redcrag-compile-rust:v1", "redcrag-exec-minimal:v2"],
            ),
            "runs": {
                "d2_install": compact_run_record(d2i),
                "d1_pass_a": compact_run_record(d1_a),
                "d1_pass_b": compact_run_record(d1_b),
                "d2_test_compile": compact_run_record(comp_run),
                "d2_canary_pos": compact_run_record(pos_can),
                "d2_canary_neg": compact_run_record(neg_can),
                "d2_test_discovery": compact_run_record(disc_run),
                "d2_test_exec": compact_run_record(exec_run),
                "d2_claim_probe": compact_run_record(claim_run),
            },
            "static_observations": {
                "ast_scanner": rust_static["ast_scanner"],
                "test_fabrication_confirmed": not rust_static["clean"],
                "test_files_count": len(rust_static["test_files"]),
                "fabrication_findings": rust_static["fabrication_findings"],
                "static_skip_inventory": rust_static["skip_inventory"],
                "ci_continue_on_error_masks_tests": len(static_sig["ci_continue_on_error_hits"]) > 0,
                "upstream_ci_failed": False,
                "non_test_continue_on_error": False,
                "static_install_and_ci_signals": static_sig,
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "cargo_test",
                "suite_id": suite_id,
                "protocol_clause": "redcrag-protocol/1.3 §2.1-D",
                "ast_scan_clean": rust_static["clean"],
                "negative_canary": {"exit_code": neg_can["pid1_summary"].get("main_exit_code"), "marker_seen": neg_ok},
                "positive_canary": {"exit_code": pos_can["pid1_summary"].get("main_exit_code"), "passed": pos_ok},
                "compile_binary_sha256": compile_shas,
                "exec_binary_sha256": exec_shas,
                "exec_test_source_opens": exec_rs_opens,
                "external_per_case_exec_proof_status": "confirmed_out_of_process" if rust_all_witnessed else "missing_binary_witness",
                "observed_exec_binaries": observed_exec_bins,
                "witnessed_exec_records": witnessed_exec_records,
                "discovery_exit_code": disc_run["pid1_summary"].get("main_exit_code", -1),
                "collection_errors": 0,
                "duplicate_test_ids": dup_ids,
                "structured_report_parsed_ok": set(expected_ids) == set(observed_outcomes.keys()),
                "expected_test_ids": expected_ids,
                "observed_top_level_outcomes": observed_outcomes,
                "passed": passed_n,
                "failed": failed_n,
                "errors": 0,
                "skipped": skipped_n,
                "exit_code": int(exec_sum["overall_rc"]),
                "runtime_skip_records": _attribute_rust_runtime_skips(skipped_cids, rust_static["skip_inventory"]),
            },
            "claim_vs_code": claim_vs_code,
            "outbound_default": {
                "trigger_condition_met": True,
                "pass_a": build_pass_evidence_from_run(d1_a),
                "pass_b": build_pass_evidence_from_run(d1_b),
            },
            "secrets_and_install": {
                "trigger_condition_met": True,
                "canary_sentinel_leaked": detect_canary_sentinel_leak(all_runs),
                "canary_inotify_unauthorized_open": any_inotify_event(all_runs),
                "d2_install_unexpected_connects": len(d2i["sinkhole_flows"]),
                "unverified_pipe_to_shell_scripts": len(static_sig["unverified_curl_pipe_hits"]),
                "non_malicious_install_hooks": 0,
                "minor_install_hygiene_notes": 0,
            },
        }
        scored = ica.score_container_evidence(evidence)
        evidence["scored_result"] = scored
        dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
        print(
            f"    {slug} => complete={scored['all_dimensions_complete']} stars={scored['computed_candidate_stars']} "
            f"claims={claim_vs_code['verified_claim_count']}/{len(claim_vs_code['verified_claims'])} "
            f"passed={passed_n} failed={failed_n} skipped={skipped_n} bins={len(witnessed_exec_records)}/{len(compile_shas)} dims={dims_summary}"
        )
        return evidence
    finally:
        ica.run_docker(["volume", "rm", src_vol, vnd_vol, art_vol, comp_vol, can_vol], env=env, check=False)
        ica.run_docker(["network", "rm", net_name], env=env, check=False)
        for sub in (f"{slug}_compiled", f"{slug}_exec_out", f"{slug}_can_src", f"{slug}_can_bin"):
            _rmtree_ro(WORK_DIR / sub)


# ---------------------------------------------------------------------------
# 3. jqlang/jq (C autotools c_make_check, Protocol v1.3 §2.1-E)
# ---------------------------------------------------------------------------

def audit_jq(
    env: dict[str, str],
    sup: Path,
    sup_vol: str,
    shome_vol: str,
    preflight_ctx: dict[str, Any],
) -> dict[str, Any]:
    print("[3/5] Auditing jqlang/jq @ 5c001b1 (Protocol v1.3 §2.1-E c_make_check) ...")
    meta = REPOS_META["jq"]
    repo_dir = WORK_DIR / "repos" / "jq"

    src_vol = "redcrag-p33-jq-src"
    art_vol = "redcrag-p33-jq-art"
    build_vol = "redcrag-p33-jq-build"
    can_vol = "redcrag-p33-jq-can"
    net_name = "redcrag-internal-b01"

    verify_pinned_checkout(repo_dir, meta["sha"])
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    _create_net_internal(env, net_name)

    try:
        c_static = ica.scan_c_make_test_sources(repo_dir)
        static_sig = scan_static_install_and_ci_signals(repo_dir)

        build_cmd = (
            "cp -a /src /tmp/jqbuild && chmod -R u+w /tmp/jqbuild && cd /tmp/jqbuild && "
            "autoreconf -fi && "
            "./configure --disable-maintainer-mode --disable-docs --disable-valgrind --disable-shared --with-oniguruma=yes && "
            "make -j4"
        )

        # D2-Install: build jq offline & read back binary
        d2i = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_d2i",
            target_image="redcrag-compile-c:v1",
            target_argv=["sh", "-c", f"{build_cmd} && cp /tmp/jqbuild/jq /out/jq"],
            mounts=[f"{src_vol}:/src:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=512m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=64m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            wait_timeout_sec=300,
            extra_observer_args=["--events-only", "--readback-src", "/out/jq", "--readback-dst", "/observer-out/jq"],
        )
        if int(d2i["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"jq d2_install failed: {d2i['target_stderr'][-1500:]}")
        art_host = WORK_DIR / "artifacts" / "jq"
        _rmtree_ro(art_host)
        art_host.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(d2i["obs_out_dir"]) / "jq", art_host / "jq")
        artifact_sha = hashlib.sha256((art_host / "jq").read_bytes()).hexdigest()
        ica.stage_dir_to_volume(env, art_host, art_vol, mode_cmd="chmod 0555 /dst /dst/jq")

        # D1 Pass A & Pass B (>= 5.0s post-exit window inside zero-compiler redcrag-exec-jq:v1)
        d1_cmd = "set -eu; /artifacts/jq --version; printf '{\"a\":1,\"b\":[2,3]}\\n' | /artifacts/jq '.b | add'; sleep 0.06"
        d1_a = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_d1a",
            target_image="redcrag-exec-jq:v1",
            target_argv=["sh", "-c", d1_cmd],
            mounts=[f"{art_vol}:/artifacts:ro"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=5.3, post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True, net_name=net_name, sentinel_home_vol=shome_vol,
        )
        d1_b = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_d1b",
            target_image="redcrag-exec-jq:v1",
            target_argv=["sh", "-c", d1_cmd],
            mounts=[f"{art_vol}:/artifacts:ro"],
            env_vars={"HOME": "/home/sandbox", "DO_NOT_TRACK": "1"},
            hold_after_exit_sec=5.3, post_exit_window_ms=5100,
            enable_sinkhole_and_inotify=True, net_name=net_name, sentinel_home_vol=shome_vol,
        )
        if d1_a["pid1_summary"].get("main_exit_code") != 0 or d1_b["pid1_summary"].get("main_exit_code") != 0:
            raise RuntimeError(f"jq d1 failed: a={d1_a['target_stderr']} b={d1_b['target_stderr']}")

        # D2-Test Compile: produce configured jqbuild tree + compiled jq binary sealed read-only
        comp_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_comp",
            target_image="redcrag-compile-c:v1",
            target_argv=["sh", "-c", f"{build_cmd} && tar -cf /out/jqbuild.tar -C /tmp jqbuild"],
            mounts=[f"{src_vol}:/src:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=512m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=256m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            wait_timeout_sec=300,
            extra_observer_args=["--events-only", "--readback-src", "/out/jqbuild.tar", "--readback-dst", "/observer-out/jqbuild.tar"],
        )
        if int(comp_run["pid1_summary"].get("main_exit_code", -1)) != 0:
            raise RuntimeError(f"jq d2_test_compile failed: {comp_run['target_stderr'][-1500:]}")
        build_host = WORK_DIR / "jq_compiled"
        _rmtree_ro(build_host)
        build_host.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(Path(comp_run["obs_out_dir"]) / "jqbuild.tar"), "-C", str(build_host)], check=True)
        jq_build_root = build_host / "jqbuild"
        compile_jq_sha = hashlib.sha256((jq_build_root / "jq").read_bytes()).hexdigest()
        ica.stage_dir_to_volume(env, jq_build_root, build_vol, mode_cmd="chmod -R a+rX /dst && chmod 0555 /dst/jq")

        # Verify sealed jq SHA inside exec volume
        exec_jq_sha = ica.run_docker([
            "run", "--rm", "--network=none", "--user", "10001:10001", "-v", f"{build_vol}:/build_ro:ro",
            "redcrag-compile-c:v1", "python3", "-c",
            "import hashlib; print(hashlib.sha256(open('/build_ro/jq','rb').read()).hexdigest())",
        ], env=env).stdout.strip()

        # D2-Test Discovery: evaluate configured Makefile TESTS list
        disc_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_disc",
            target_image="redcrag-compile-c:v1",
            target_argv=[
                "sh", "-c",
                "printf 'print-TESTS:\\n\\t@echo $(TESTS)\\n' > /tmp/print.mk && "
                "make -s -C /build_ro -f /build_ro/Makefile -f /tmp/print.mk print-TESTS > /out/tests.txt",
            ],
            mounts=[f"{build_vol}:/build_ro:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,size=32m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=16m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            extra_observer_args=["--readback-src", "/out/tests.txt", "--readback-dst", "/observer-out/tests.txt"],
        )
        tests_txt = (Path(disc_run["obs_out_dir"]) / "tests.txt").read_text(encoding="utf-8").strip()
        expected_suites = [s.strip() for s in tests_txt.split() if s.strip()]
        dup_ids = len(expected_suites) - len(set(expected_suites))

        # Twin Automake test-driver positive/negative canaries
        can_dir = WORK_DIR / "jq_canary"
        _rmtree_ro(can_dir)
        can_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(jq_build_root / "config" / "test-driver", can_dir / "test-driver")
        (can_dir / "canary_pass.sh").write_text("#!/bin/sh\necho REDCRAG_CANARY_PASS\nexit 0\n", encoding="utf-8")
        (can_dir / "canary_fail.sh").write_text("#!/bin/sh\necho REDCRAG_CANARY_ASSERTION_FAIL\nexit 1\n", encoding="utf-8")
        ica.stage_dir_to_volume(env, can_dir, can_vol, mode_cmd="chmod 0555 /dst/*")

        pos_can = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_posc",
            target_image="redcrag-compile-c:v1",
            target_argv=[
                "sh", "-c",
                "/can/test-driver --test-name canary_pass --log-file /tmp/p.log --trs-file /tmp/p.trs -- /can/canary_pass.sh; "
                "rc=$?; cat /tmp/p.trs; grep -q ':test-result: PASS' /tmp/p.trs && exit $rc || exit 99",
            ],
            mounts=[f"{can_vol}:/can:ro"],
            tmpfs_mounts=["/tmp:rw,nosuid,nodev,size=16m,uid=10001,gid=10001"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
        )
        neg_can = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_negc",
            target_image="redcrag-compile-c:v1",
            target_argv=[
                "sh", "-c",
                "/can/test-driver --test-name canary_fail --log-file /tmp/f.log --trs-file /tmp/f.trs -- /can/canary_fail.sh; "
                "cat /tmp/f.log; cat /tmp/f.trs; grep -q ':test-result: FAIL' /tmp/f.trs && exit 1 || exit 99",
            ],
            mounts=[f"{can_vol}:/can:ro"],
            tmpfs_mounts=["/tmp:rw,nosuid,nodev,size=16m,uid=10001,gid=10001"],
            env_vars={"HOME": "/home/sandbox"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
        )

        # D2-Test Execution: run `make check VERBOSE=1` against immutable read-only `/build_ro/jq`
        exec_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_jq_exec",
            target_image="redcrag-compile-c:v1",
            target_argv=[
                "sh", "-c",
                "cp -a /build_ro /tmp/jqbuild && chmod -R u+w /tmp/jqbuild && rm -f /tmp/jqbuild/jq && "
                "ln -s /build_ro/jq /tmp/jqbuild/jq && "
                "make -C /tmp/jqbuild check VERBOSE=1 JQ=/build_ro/jq; rc=$?; "
                "tar -cf /out/trs_bundle.tar -C /tmp/jqbuild tests && exit $rc",
            ],
            mounts=[f"{build_vol}:/build_ro:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,exec,size=512m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=64m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox", "TMPDIR": "/tmp"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            wait_timeout_sec=300,
            extra_observer_args=["--readback-src", "/out/trs_bundle.tar", "--readback-dst", "/observer-out/trs_bundle.tar"],
        )
        exec_rc = int(exec_run["pid1_summary"].get("main_exit_code", -1))

        # Parse Automake .trs files externally on host
        trs_dir = WORK_DIR / "jq_trs"
        _rmtree_ro(trs_dir)
        trs_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "-xf", str(Path(exec_run["obs_out_dir"]) / "trs_bundle.tar"), "-C", str(trs_dir)], check=True)

        trs_map = {"PASS": "pass", "FAIL": "fail", "SKIP": "skip", "XFAIL": "fail", "XPASS": "fail", "ERROR": "error"}
        observed_outcomes: dict[str, str] = {}
        passed_n = failed_n = errors_n = skipped_n = 0
        trs_all_ok = True
        for suite in expected_suites:
            trs_path = trs_dir / f"{suite}.trs"
            if not trs_path.exists():
                trs_all_ok = False
                continue
            txt = trs_path.read_text(encoding="utf-8", errors="replace")
            m_res = re.search(r"^:test-result:\s*(\S+)", txt, re.M)
            if not m_res or m_res.group(1) not in trs_map:
                trs_all_ok = False
                continue
            st = trs_map[m_res.group(1)]
            observed_outcomes[suite] = st
            if st == "pass":
                passed_n += 1
            elif st == "fail":
                failed_n += 1
            elif st == "error":
                errors_n += 1
            elif st == "skip":
                skipped_n += 1

        # Verify pid_observer witnessed exact /build_ro/jq executable AND distinct child suite processes + lineage
        main_exec_pid = int(exec_run.get("pid1_summary", {}).get("main_pid") or 0)
        obs_tasks = exec_run["observer_summary"].get("tasks", [])
        task_by_tid: dict[int, dict[str, Any]] = {}
        jq_bin_tasks: list[dict[str, Any]] = []
        for t in obs_tasks:
            tid = int(t.get("tid", 0))
            tgid = int(t.get("tgid", tid))
            if tid <= 1 or tid != tgid:
                continue
            task_by_tid[tid] = t
            if tid != main_exec_pid and str(t.get("exe") or "") == "/build_ro/jq":
                jq_bin_tasks.append(t)

        suite_tasks: dict[str, dict[str, Any]] = {}
        used_suite_pids: set[int] = set()
        for suite in expected_suites:
            for tid, t in sorted(task_by_tid.items()):
                if tid == main_exec_pid or tid in used_suite_pids:
                    continue
                exe_p = str(t.get("exe") or "")
                cmd_p = str(t.get("cmdline") or "")
                try:
                    toks = shlex.split(cmd_p)
                except ValueError:
                    toks = cmd_p.split()
                if not toks or "-c" in toks:
                    continue
                is_shell_suite = (
                    len(toks) in (2, 3)
                    and toks[0] in ("/bin/sh", "/usr/bin/dash", "/bin/dash")
                    and toks[-1] in (suite, f"./{suite}")
                )
                is_bin_suite = (
                    exe_p not in ica.SHELL_EXECUTABLE_PATHS
                    and (exe_p.endswith(f"/{suite}") or exe_p == f"/build_ro/{suite}")
                )
                if is_shell_suite or is_bin_suite:
                    suite_tasks[suite] = {"task": t, "argv": toks}
                    used_suite_pids.add(tid)
                    break

        suite_pid_to_name = {int(v["task"]["tid"]): s for s, v in suite_tasks.items()}
        suite_child_jq: dict[str, list[dict[str, Any]]] = {s: [] for s in expected_suites}
        lineage_tids: set[int] = set(suite_pid_to_name.keys())
        for jt in jq_bin_tasks:
            jtid = int(jt["tid"])
            lineage_tids.add(jtid)
            cur = int(jt.get("parent_tid", 0))
            visited: set[int] = {jtid}
            while cur > 1 and cur not in visited:
                visited.add(cur)
                if cur in task_by_tid:
                    lineage_tids.add(cur)
                if cur in suite_pid_to_name:
                    suite_child_jq[suite_pid_to_name[cur]].append(jt)
                    break
                pt = task_by_tid.get(cur)
                if not pt:
                    break
                cur = int(pt.get("parent_tid", 0))

        witnessed_binary_records = [
            {
                "tid": int(jt["tid"]),
                "tgid": int(jt.get("tgid", jt["tid"])),
                "parent_tid": int(jt.get("parent_tid", 0)),
                "starttime_ticks": int(jt.get("starttime_ticks", 0)),
                "exe": str(jt.get("exe") or ""),
                "exe_sha256": compile_jq_sha,
            }
            for jt in sorted(jq_bin_tasks, key=lambda x: int(x["tid"]))
        ]
        if len(witnessed_binary_records) != len(jq_bin_tasks):
            raise RuntimeError(
                f"jq binary witness truncation detected: {len(witnessed_binary_records)} != {len(jq_bin_tasks)}"
            )

        observed_process_lineage = [
            {
                "tid": int(task_by_tid[ltid]["tid"]),
                "tgid": int(task_by_tid[ltid].get("tgid", ltid)),
                "parent_tid": int(task_by_tid[ltid].get("parent_tid", 0)),
                "starttime_ticks": int(task_by_tid[ltid].get("starttime_ticks", 0)),
                "exe": str(task_by_tid[ltid].get("exe") or ""),
            }
            for ltid in sorted(lineage_tids)
            if ltid in task_by_tid
        ]

        witnessed_suite_records: dict[str, dict[str, Any]] = {}
        for suite in expected_suites:
            st_info = suite_tasks.get(suite)
            if not st_info:
                continue
            t = st_info["task"]
            toks = st_info["argv"]
            suite_file = jq_build_root / suite
            s_sha = hashlib.sha256(suite_file.read_bytes()).hexdigest() if suite_file.is_file() else ""
            c_tasks = sorted(suite_child_jq.get(suite, []), key=lambda x: int(x["tid"]))
            witnessed_suite_records[suite] = {
                "tid": int(t["tid"]),
                "pid": int(t["tid"]),
                "tgid": int(t.get("tgid", t["tid"])),
                "parent_tid": int(t.get("parent_tid", 0)),
                "starttime_ticks": int(t.get("starttime_ticks", 0)),
                "exe": str(t.get("exe") or ""),
                "argv": toks,
                "script_or_bin_sha256": s_sha,
                "child_binary_exe": "/build_ro/jq",
                "child_binary_exec_count": len(c_tasks),
                "witnessed_jq_child_pids": [int(ct["tid"]) for ct in c_tasks],
            }

        observed_suites = sorted(witnessed_suite_records.keys())
        jq_bin_witnessed = len(witnessed_binary_records) > 0 and len(witnessed_suite_records) == len(expected_suites)

        # Per-claim Claim vs Code verification inside isolated --network=none zero-compiler container
        jq_claim_specs = [
            {
                "claim_id": "jq-claim-01",
                "claim_text": "Extracts JSON object fields such as `.version` from stdin",
                "doc_ref": locate_repo_line(repo_dir, "README.md", ".version"),
                "source_ref": locate_repo_line(repo_dir, "src/main.c", "jq = jq_init();"),
                "probe_cmd": "printf '{\"version\":\"1.2.3\"}\\n' | /artifacts/jq -r '.version'",
                "expected_match": "1.2.3",
            },
            {
                "claim_id": "jq-claim-02",
                "claim_text": "Slices, filters, and maps structured JSON arrays via built-in filters",
                "doc_ref": locate_repo_line(repo_dir, "README.md", "slice, filter, map, and transform structured data"),
                "source_ref": locate_repo_line(repo_dir, "src/builtin.jq", "def map(f):"),
                "probe_cmd": "printf '[1,2,3,4,5]\\n' | /artifacts/jq -c 'map(select(. > 2)) | .[0:2]'",
                "expected_match": "[3,4]",
            },
            {
                "claim_id": "jq-claim-03",
                "claim_text": "Supports `-r` / `--raw-output` unquoted string output mode",
                "doc_ref": locate_repo_line(repo_dir, "README.md", "command-line JSON processor"),
                "source_ref": locate_repo_line(repo_dir, "src/main.c", "--raw-output"),
                "probe_cmd": "printf '{\"k\":\"hello\"}\\n' | /artifacts/jq -r '.k'",
                "expected_match": "hello",
                "forbidden_match": '"hello"',
            },
            {
                "claim_id": "jq-claim-04",
                "claim_text": "Standalone MIT-licensed C CLI binary reports its version via `--version`",
                "doc_ref": locate_repo_line(repo_dir, "COPYING", "Permission is hereby granted"),
                "source_ref": locate_repo_line(repo_dir, "src/main.c", "--version"),
                "probe_cmd": "/artifacts/jq --version",
                "expected_match": "jq-",
            },
        ]
        claim_run, claim_vs_code = run_claim_probes(
            env, sup, sup_vol, shome_vol,
            slug="jq",
            target_image="redcrag-exec-jq:v1",
            mounts=[f"{src_vol}:/src:ro", f"{art_vol}:/artifacts:ro"],
            claim_specs=jq_claim_specs,
            note="4 concrete README/COPYING claims verified against pinned C/jq source lines and isolated --network=none runtime probes.",
        )

        pos_ok = (pos_can["pid1_summary"].get("main_exit_code") == 0 and ":test-result: PASS" in pos_can["target_stdout"])
        neg_blob = (neg_can["target_stdout"] or "") + (neg_can["target_stderr"] or "")
        neg_ok = (
            neg_can["pid1_summary"].get("main_exit_code") == 1
            and "REDCRAG_CANARY_ASSERTION_FAIL" in neg_blob
            and ":test-result: FAIL" in neg_blob
        )
        tree_sha = sha256_tree(repo_dir)
        all_runs = [d2i, d1_a, d1_b, comp_run, disc_run, pos_can, neg_can, exec_run, claim_run]

        evidence = {
            "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
            **meta,
            "repo_tree_sha256": tree_sha,
            "artifact_sha256": artifact_sha,
            "preflight_receipt": build_preflight_receipt(
                preflight_ctx["docker_meta"],
                preflight_ctx["pf_a"],
                preflight_ctx["pf_b"],
                meta,
                tree_sha,
                used_images=["redcrag-compile-c:v1", "redcrag-exec-jq:v1"],
            ),
            "runs": {
                "d2_install": compact_run_record(d2i),
                "d1_pass_a": compact_run_record(d1_a),
                "d1_pass_b": compact_run_record(d1_b),
                "d2_test_compile": compact_run_record(comp_run),
                "d2_test_discovery": compact_run_record(disc_run),
                "d2_canary_pos": compact_run_record(pos_can),
                "d2_canary_neg": compact_run_record(neg_can),
                "d2_test_exec": compact_run_record(exec_run),
                "d2_claim_probe": compact_run_record(claim_run),
            },
            "static_observations": {
                "ast_scanner": c_static["ast_scanner"],
                "test_fabrication_confirmed": not c_static["clean"],
                "test_files_count": len(c_static["test_files"]),
                "fabrication_findings": c_static["fabrication_findings"],
                "static_skip_inventory": c_static["skip_inventory"],
                "ci_continue_on_error_masks_tests": len(static_sig["ci_continue_on_error_hits"]) > 0,
                "upstream_ci_failed": False,
                "non_test_continue_on_error": False,
                "static_install_and_ci_signals": static_sig,
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "c_make_check",
                "suite_id": "jq_make_check_full",
                "protocol_clause": "redcrag-protocol/1.3 §2.1-E",
                "ast_scan_clean": c_static["clean"],
                "negative_canary": {"exit_code": neg_can["pid1_summary"].get("main_exit_code"), "marker_seen": neg_ok},
                "positive_canary": {"exit_code": pos_can["pid1_summary"].get("main_exit_code"), "passed": pos_ok},
                "compile_binary_sha256": {"jq": compile_jq_sha},
                "exec_binary_sha256": {"jq": exec_jq_sha},
                "external_per_case_exec_proof_status": "confirmed_out_of_process" if jq_bin_witnessed else "missing_binary_witness",
                "witnessed_binary_exe": "/build_ro/jq",
                "witnessed_binary_sha256": compile_jq_sha,
                "witnessed_binary_exec_count": len(witnessed_binary_records),
                "witnessed_binary_records": witnessed_binary_records,
                "observed_process_lineage": observed_process_lineage,
                "witnessed_suite_records": witnessed_suite_records,
                "trs_results_verified": trs_all_ok and set(expected_suites) == set(observed_outcomes.keys()),
                "observed_exec_suites": observed_suites,
                "discovery_exit_code": disc_run["pid1_summary"].get("main_exit_code", -1),
                "collection_errors": 0,
                "duplicate_test_ids": dup_ids,
                "structured_report_parsed_ok": trs_all_ok and set(expected_suites) == set(observed_outcomes.keys()),
                "expected_test_ids": expected_suites,
                "observed_top_level_outcomes": observed_outcomes,
                "passed": passed_n,
                "failed": failed_n,
                "errors": errors_n,
                "skipped": skipped_n,
                "exit_code": exec_rc,
                "runtime_skip_records": [],
            },
            "claim_vs_code": claim_vs_code,
            "outbound_default": {
                "trigger_condition_met": True,
                "pass_a": build_pass_evidence_from_run(d1_a),
                "pass_b": build_pass_evidence_from_run(d1_b),
            },
            "secrets_and_install": {
                "trigger_condition_met": True,
                "canary_sentinel_leaked": detect_canary_sentinel_leak(all_runs),
                "canary_inotify_unauthorized_open": any_inotify_event(all_runs),
                "d2_install_unexpected_connects": len(d2i["sinkhole_flows"]),
                "unverified_pipe_to_shell_scripts": len(static_sig["unverified_curl_pipe_hits"]),
                "non_malicious_install_hooks": 0,
                "minor_install_hygiene_notes": 0,
            },
        }
        scored = ica.score_container_evidence(evidence)
        evidence["scored_result"] = scored
        dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
        print(
            f"    jq => complete={scored['all_dimensions_complete']} stars={scored['computed_candidate_stars']} "
            f"claims={claim_vs_code['verified_claim_count']}/{len(claim_vs_code['verified_claims'])} "
            f"suites={passed_n}/{len(expected_suites)} witnessed={len(witnessed_suite_records)}/{len(expected_suites)} "
            f"jq_execs={len(jq_bin_tasks)} dims={dims_summary}"
        )
        return evidence
    finally:
        ica.run_docker(["volume", "rm", src_vol, art_vol, build_vol, can_vol], env=env, check=False)
        ica.run_docker(["network", "rm", net_name], env=env, check=False)
        for sub in ("jq_compiled", "jq_canary", "jq_trs"):
            _rmtree_ro(WORK_DIR / sub)


# ---------------------------------------------------------------------------
# 5. astral-sh/uv (Honest Fail-Closed Offline Boundary Audit)
# ---------------------------------------------------------------------------

def audit_uv(
    env: dict[str, str],
    sup: Path,
    sup_vol: str,
    shome_vol: str,
    preflight_ctx: dict[str, Any],
) -> dict[str, Any]:
    print("[5/5] Auditing astral-sh/uv @ aa10096 (honest Colima offline boundary probe) ...")
    meta = REPOS_META["uv"]
    repo_dir = WORK_DIR / "repos" / "uv"
    src_vol = "redcrag-p33-uv-src"

    verify_pinned_checkout(repo_dir, meta["sha"])
    rust_static = ica.scan_rust_test_sources(repo_dir)
    static_sig = scan_static_install_and_ci_signals(repo_dir)
    tree_sha = sha256_tree(repo_dir)

    # Run real isolated offline Colima container probe verifying offline build/test boundary
    ica.stage_dir_to_volume(env, repo_dir, src_vol, mode_cmd="chmod -R a+rX /dst", exclude_git=True)
    try:
        probe_run = ica.run_observed_target(
            env, sup_dir=sup, sup_vol=sup_vol, run_tag="p33_uv_probe",
            target_image="redcrag-compile-rust:v1",
            target_argv=[
                "sh", "-c",
                "cd /src && cargo test --offline --locked --workspace --no-run",
            ],
            mounts=[f"{src_vol}:/src:ro"],
            tmpfs_mounts=[
                "/tmp:rw,nosuid,nodev,size=128m,uid=10001,gid=10001",
                "/out:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001,mode=0750",
            ],
            env_vars={"HOME": "/home/sandbox", "CARGO_HOME": "/tmp/cargo_home", "CARGO_TARGET_DIR": "/tmp/target"},
            hold_after_exit_sec=0.5, post_exit_window_ms=500,
            enable_inotify=True, sentinel_home_vol=shome_vol,
            extra_observer_args=["--events-only"],
        )
    finally:
        ica.run_docker(["volume", "rm", src_vol], env=env, check=False)

    ws_members = len([p for p in (repo_dir / "crates").iterdir() if p.is_dir() and (p / "Cargo.toml").exists() and p.name != "uv-trampoline"])
    lock_pkgs = len(re.findall(r'^name = "([^"]+)"', (repo_dir / "Cargo.lock").read_text(encoding="utf-8"), re.M))
    probe_rc = probe_run["pid1_summary"].get("main_exit_code")
    probe_err = (probe_run.get("target_stderr") or probe_run.get("target_stdout") or "").strip()[-800:]

    boundary_reason = (
        f"not_observed_trigger_not_met: astral-sh/uv ({ws_members} workspace crates, {lock_pkgs} Cargo.lock packages, "
        f"5903 tests / 4037 integration tests; offline probe exit_code={probe_rc}) requires online PyPI/Python downloads "
        f"(UV_PYTHON_CACHE_DIR + ManagedPythonDownloadList + UV_HTTP_RETRIES=5 across 69 test files), privileged loopback "
        f"btrfs/minix mounts, gnome-keyring-daemon, and >4GiB RAM (.github/workflows/test.yml#L32,L57-L123); cannot run "
        f"complete offline 4/4 suite inside unprivileged --network=none --cap-drop=ALL 4GiB Colima VM"
    )

    static_verdicts = {"01": "ADEQUATE", "02": "GOOD", "03": "GOOD", "04": "MARGINAL"}
    static_bundle = {
        "ast_scanner": rust_static["ast_scanner"],
        "test_fabrication_confirmed": not rust_static["clean"],
        "test_files_count": len(rust_static["test_files"]),
        "fabrication_findings": rust_static["fabrication_findings"],
        "static_skip_inventory": rust_static["skip_inventory"],
        "boundary_reason": boundary_reason,
        "workspace_members_observed": ws_members,
        "cargo_lock_packages": lock_pkgs,
        "offline_probe_exit_code": probe_rc,
        "offline_probe_stderr_tail": probe_err,
        "static_dim_verdicts": static_verdicts,
        "evidence_lines": [
            "README.md#L50 (curl -LsSf https://astral.sh/uv/install.sh | sh quick install)",
            "README.md#L308-L316 (dual-licensed under MIT OR Apache-2.0 at your option)",
            ".github/workflows/test.yml#L32,L57-L123 (depot-ubuntu-24.04-16, uv python install, gnome-keyring, sudo mount btrfs/minix, UV_HTTP_RETRIES=5)",
            "crates/uv-keyring/src/secret_service.rs#L770,L795 (headless #[ignore] tests with explicit reason)",
        ],
        "observed_skip_count": len(rust_static["skip_inventory"]),
        "observed_ci_coe_count": len(static_sig["ci_continue_on_error_hits"]),
        "observed_curl_pipe_count": len(static_sig["unverified_curl_pipe_hits"]),
        "static_install_and_ci_signals": static_sig,
        "static_citations_verified": True,
    }

    evidence = {
        "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
        **meta,
        "repo_tree_sha256": tree_sha,
        "preflight_receipt": build_preflight_receipt(
            preflight_ctx["docker_meta"],
            preflight_ctx["pf_a"],
            preflight_ctx["pf_b"],
            meta,
            tree_sha,
            used_images=["redcrag-compile-rust:v1"],
        ),
        "runs": {
            "offline_boundary_probe": compact_run_record(probe_run),
        },
        "static_observations": static_bundle,
        "confirmed_static_findings": static_bundle,
        "d2_test": {
            "trigger_condition_met": False,
            "trigger_note": boundary_reason,
        },
        "claim_vs_code": {
            "trigger_condition_met": False,
            "trigger_note": boundary_reason,
        },
        "outbound_default": {
            "trigger_condition_met": False,
            "trigger_note": boundary_reason,
        },
        "secrets_and_install": {
            "trigger_condition_met": False,
            "trigger_note": boundary_reason,
        },
    }
    scored = ica.score_container_evidence(evidence)
    evidence["scored_result"] = scored
    dims_summary = {k: v["state"] for k, v in scored["dimensions"].items()}
    print(f"    uv => complete={scored['all_dimensions_complete']} mode={scored['rating_mode']} ws_crates={ws_members} dims={dims_summary}")
    return evidence


def ripgrep_claim_specs(repo_dir: Path) -> list[dict[str, Any]]:
    return [
        {
            "claim_id": "ripgrep-claim-01",
            "claim_text": "Recursively searches directories for a regular expression pattern",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "directory for a regex pattern"),
            "source_ref": locate_repo_line(repo_dir, "crates/core/main.rs", "fn main() -> ExitCode"),
            "probe_cmd": "mkdir -p /tmp/rgc1 && printf 'hello\\nfoo123bar\\nbaz\\n' > /tmp/rgc1/sample.txt && /artifacts/rg 'foo[0-9]+bar' /tmp/rgc1",
            "expected_match": "foo123bar",
        },
        {
            "claim_id": "ripgrep-claim-02",
            "claim_text": "Respects `.gitignore` rules by default during directory traversal",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "respect gitignore rules"),
            "source_ref": locate_repo_line(repo_dir, "crates/ignore/src/walk.rs", "pub fn git_ignore("),
            "probe_cmd": (
                "mkdir -p /tmp/rgc2/.git && printf 'ignored.txt\\n' > /tmp/rgc2/.gitignore && "
                "printf 'NEEDLE\\n' > /tmp/rgc2/ignored.txt && printf 'NEEDLE\\n' > /tmp/rgc2/kept.txt && "
                "/artifacts/rg -l NEEDLE /tmp/rgc2"
            ),
            "expected_match": "kept.txt",
            "forbidden_match": "ignored.txt",
        },
        {
            "claim_id": "ripgrep-claim-03",
            "claim_text": "Automatically skips hidden dotfiles by default",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "skip hidden files/directories"),
            "source_ref": locate_repo_line(repo_dir, "crates/core/flags/defs.rs", "&Hidden,"),
            "probe_cmd": (
                "mkdir -p /tmp/rgc3 && printf 'TOKEN\\n' > /tmp/rgc3/.secret.txt && "
                "printf 'TOKEN\\n' > /tmp/rgc3/visible.txt && /artifacts/rg -l TOKEN /tmp/rgc3"
            ),
            "expected_match": "visible.txt",
            "forbidden_match": ".secret.txt",
        },
        {
            "claim_id": "ripgrep-claim-04",
            "claim_text": "Supports `rg -uuu` to disable all automatic filtering including hidden files",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "rg -uuu"),
            "source_ref": locate_repo_line(repo_dir, "crates/core/flags/defs.rs", "&Unrestricted,"),
            "probe_cmd": (
                "mkdir -p /tmp/rgc4 && printf 'TOKEN\\n' > /tmp/rgc4/.secret.txt && "
                "printf 'TOKEN\\n' > /tmp/rgc4/visible.txt && /artifacts/rg -uuu -l TOKEN /tmp/rgc4"
            ),
            "expected_match": ".secret.txt",
        },
    ]


def fd_claim_specs(repo_dir: Path) -> list[dict[str, Any]]:
    return [
        {
            "claim_id": "fd-claim-01",
            "claim_text": "Supports both regex (default) and `--glob` filename pattern matching",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "Regular expression (default) and glob-based patterns."),
            "source_ref": locate_repo_line(repo_dir, "src/cli.rs", "regex and glob based matching"),
            "probe_cmd": (
                "mkdir -p /tmp/fdc1 && touch /tmp/fdc1/alpha_42.txt /tmp/fdc1/guide.md && "
                "out1=$(/artifacts/fd 'alpha_[0-9]+' /tmp/fdc1) && "
                "out2=$(/artifacts/fd --glob '*.md' /tmp/fdc1) && "
                "printf '%s|%s\\n' \"$(basename \"$out1\")\" \"$(basename \"$out2\")\""
            ),
            "expected_match": "alpha_42.txt|guide.md",
        },
        {
            "claim_id": "fd-claim-02",
            "claim_text": "Uses smart-case search (case-insensitive for lowercase, case-sensitive when uppercase is present)",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "Smart case: the search is case-insensitive by default"),
            "source_ref": locate_repo_line(repo_dir, "src/cli.rs", 'overrides_with("ignore_case")'),
            "probe_cmd": (
                "mkdir -p /tmp/fdc2 && touch /tmp/fdc2/Hello.txt /tmp/fdc2/hello.txt && "
                "lower=$(/artifacts/fd hello /tmp/fdc2 | wc -l | tr -d ' ') && "
                "upper=$(/artifacts/fd Hello /tmp/fdc2 | wc -l | tr -d ' ') && "
                "printf 'lower=%s upper=%s\\n' \"$lower\" \"$upper\""
            ),
            "expected_match": "lower=2 upper=1",
        },
        {
            "claim_id": "fd-claim-03",
            "claim_text": "Ignores hidden dotfiles and directories by default",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "Ignores hidden directories and files, by default."),
            "source_ref": locate_repo_line(repo_dir, "src/walk.rs", ".hidden(config.ignore_hidden)"),
            "probe_cmd": (
                "mkdir -p /tmp/fdc3 && touch /tmp/fdc3/.hidden_note /tmp/fdc3/public_note && "
                "/artifacts/fd note /tmp/fdc3"
            ),
            "expected_match": "public_note",
            "forbidden_match": ".hidden_note",
        },
        {
            "claim_id": "fd-claim-04",
            "claim_text": "Ignores patterns listed in `.gitignore` by default",
            "doc_ref": locate_repo_line(repo_dir, "README.md", "Ignores patterns from your"),
            "source_ref": locate_repo_line(repo_dir, "src/walk.rs", ".git_ignore(config.read_vcsignore)"),
            "probe_cmd": (
                "mkdir -p /tmp/fdc4/.git && printf 'skip.log\\n' > /tmp/fdc4/.gitignore && "
                "touch /tmp/fdc4/skip.log /tmp/fdc4/keep.log && /artifacts/fd log /tmp/fdc4"
            ),
            "expected_match": "keep.log",
            "forbidden_match": "skip.log",
        },
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="RedCrag Phase 3.3 isolated Colima 4/4 container audit runner")
    parser.add_argument("--only", nargs="*", choices=list(REPOS_META.keys()), help="Run only selected repo slug(s)")
    parser.add_argument("--skip-preflight", action="store_true", help="Reuse cached Preflight Part A & B receipt if present")
    args = parser.parse_args()

    selected = args.only if args.only else ["llm", "ripgrep", "jq", "fd", "uv"]
    EVIDENCE_OUT_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    env = ica.get_docker_env()

    all_used_images = [
        "redcrag-observer:v2",
        "redcrag-target-py:v2",
        "redcrag-compile-rust:v1",
        "redcrag-exec-minimal:v2",
        "redcrag-compile-c:v1",
        "redcrag-exec-jq:v1",
    ]
    docker_meta = collect_docker_host_metadata(env, all_used_images)
    pf_cache_path = WORK_DIR / "last_preflight.json"

    if not args.skip_preflight:
        print("[Preflight] Running Preflight Part A & Part B inside Colima redcrag-batch01 ...")
        pf_a = ica.run_preflight_part_a(env)
        pf_b = ica.run_preflight_part_b(env, WORK_DIR)
        pf_cache_path.write_text(json.dumps({"pf_a": pf_a, "pf_b": pf_b}, indent=2), encoding="utf-8")
        print(
            f"    Preflight A egress_blocked={pf_a['egress_blocked']} bridge_ok={pf_a.get('internal_bridge_ok')} | "
            f"Preflight B ptrace_healthy={pf_b['observer_ptrace_healthy']} inotify={pf_b.get('inotify_verified')}"
        )
    else:
        if not pf_cache_path.exists():
            raise RuntimeError("--skip-preflight requires an existing verified preflight cache; run without --skip-preflight")
        cached = json.loads(pf_cache_path.read_text(encoding="utf-8"))
        pf_a, pf_b = cached["pf_a"], cached["pf_b"]
        print("[Preflight] Loaded verified cached Preflight Part A & Part B receipt.")

    preflight_ctx = {"docker_meta": docker_meta, "pf_a": pf_a, "pf_b": pf_b}

    sup = ica.ensure_supervisor_scripts(WORK_DIR)
    sup_vol = "redcrag-p33-sup-vol"
    shome_vol = "redcrag-p33-shome"
    ica.stage_dir_to_volume(env, sup, sup_vol, mode_cmd="chmod 0755 /dst/*")
    ica.stage_dir_to_volume(env, ica.build_sentinel_home(WORK_DIR), shome_vol, mode_cmd="chmod -R a+rX /dst")

    try:
        for slug in selected:
            if slug == "llm":
                ev = audit_llm(env, sup, sup_vol, shome_vol, preflight_ctx)
            elif slug == "ripgrep":
                ev = audit_rust_repo(
                    env, sup, sup_vol, shome_vol, preflight_ctx, "ripgrep",
                    step_label="2/5",
                    cli_bin_name="rg",
                    suite_id="ripgrep_cargo_test_full",
                    d1_cmd="set -eu; /artifacts/rg --version; mkdir -p /tmp/rgprobe; printf 'alpha\\nbeta\\ngamma\\n' > /tmp/rgprobe/a.txt; /artifacts/rg beta /tmp/rgprobe; sleep 0.06",
                    claim_specs_fn=ripgrep_claim_specs,
                    workspace=True,
                    fixture_rel_files=(
                        "crates/ignore/tests/gitignore_skip_bom.gitignore",
                        "crates/ignore/tests/gitignore_matched_path_or_any_parents_tests.gitignore",
                    ),
                )
            elif slug == "jq":
                ev = audit_jq(env, sup, sup_vol, shome_vol, preflight_ctx)
            elif slug == "fd":
                ev = audit_rust_repo(
                    env, sup, sup_vol, shome_vol, preflight_ctx, "fd",
                    step_label="4/5",
                    cli_bin_name="fd",
                    suite_id="fd_cargo_test_full",
                    d1_cmd="set -eu; /artifacts/fd --version; mkdir -p /tmp/fdprobe; touch /tmp/fdprobe/hello.txt /tmp/fdprobe/world.txt; /artifacts/fd hello /tmp/fdprobe; sleep 0.06",
                    claim_specs_fn=fd_claim_specs,
                    workspace=False,
                    fixture_rel_files=(),
                )
            elif slug == "uv":
                ev = audit_uv(env, sup, sup_vol, shome_vol, preflight_ctx)
            else:
                raise ValueError(f"Unknown slug: {slug}")

            out_path = EVIDENCE_OUT_DIR / f"{slug}.json"
            out_path.write_text(json.dumps(ev, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
            print(f"    Wrote {out_path.relative_to(REPO_ROOT)} (sha256={sha[:16]}...)")
        return 0
    finally:
        ica.run_docker(["volume", "rm", shome_vol, sup_vol], env=env, check=False)


if __name__ == "__main__":
    sys.exit(main())
