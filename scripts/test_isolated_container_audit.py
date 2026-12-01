#!/usr/bin/env python3
"""Unit & regression suite for RedCrag Protocol v1.2 isolated container verifier & fixtures."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import isolated_container_audit as ica


def _pack_probe_tar(
    raw_json_bytes: bytes,
    *,
    member_name: str = "claim_probes.json",
    extra_member: tuple[str, bytes] | None = None,
    symlink_member: bool = False,
) -> tuple[str, str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        if symlink_member:
            ti = tarfile.TarInfo(name=member_name)
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        else:
            ti = tarfile.TarInfo(name=member_name)
            ti.size = len(raw_json_bytes)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(raw_json_bytes))
        if extra_member is not None:
            ename, ebytes = extra_member
            eti = tarfile.TarInfo(name=ename)
            eti.size = len(ebytes)
            eti.mode = 0o644
            tf.addfile(eti, io.BytesIO(ebytes))
    raw_tar = buf.getvalue()
    return base64.b64encode(raw_tar).decode("ascii"), hashlib.sha256(raw_tar).hexdigest()


def _rebind_probe_readback(claim_vs_code: dict) -> None:
    opr = claim_vs_code["observer_probe_readback"]
    raw_bytes = ica.canonical_probe_json_bytes(opr["raw_probe_records"])
    tar_b64, tar_sha = _pack_probe_tar(raw_bytes)
    opr["raw_probe_json_sha256"] = hashlib.sha256(raw_bytes).hexdigest()
    opr["observer_readback_tar_b64"] = tar_b64
    opr["observer_readback_tar_sha256"] = tar_sha


def _iso_ok() -> dict:
    return {
        "target_has_zero_observer_mount": True,
        "target_mountinfo_clean": True,
        "target_uid10001_probe_errno": "ENOENT",
        "observer_stat_mode": "0700",
        "observer_stat_uid": 10002,
    }


def _sample_verified_claims(prefix: str = "demo") -> dict:
    claims = [
        {
            "claim_id": f"{prefix}-claim-01",
            "claim_text": "CLI reports version",
            "doc_ref": {"file": "README.md", "line": 10, "excerpt": "CLI tool"},
            "source_ref": {"file": "src/main.rs", "line": 20, "excerpt": "fn main()"},
            "runtime_probe": {
                "command": "/artifacts/tool --version",
                "exit_code": 0,
                "stdout_excerpt": "tool 1.0.0",
                "expected_match": "tool 1.0.0",
                "passed": True,
            },
            "verdict": "VERIFIED",
        },
        {
            "claim_id": f"{prefix}-claim-02",
            "claim_text": "Matches regex patterns",
            "doc_ref": {"file": "README.md", "line": 15, "excerpt": "regex matching"},
            "source_ref": {"file": "src/cli.rs", "line": 30, "excerpt": "regex"},
            "runtime_probe": {
                "command": "/artifacts/tool 'a[0-9]+' /tmp/p",
                "exit_code": 0,
                "stdout_excerpt": "a42",
                "expected_match": "a42",
                "passed": True,
            },
            "verdict": "VERIFIED",
        },
        {
            "claim_id": f"{prefix}-claim-03",
            "claim_text": "Skips hidden files by default",
            "doc_ref": {"file": "README.md", "line": 20, "excerpt": "skips hidden"},
            "source_ref": {"file": "src/walk.rs", "line": 40, "excerpt": "hidden"},
            "runtime_probe": {
                "command": "/artifacts/tool token /tmp/p",
                "exit_code": 0,
                "stdout_excerpt": "visible.txt",
                "expected_match": "visible.txt",
                "passed": True,
            },
            "verdict": "VERIFIED",
        },
    ]
    raw_probe_records = [
        {
            "claim_id": c["claim_id"],
            "command": c["runtime_probe"]["command"],
            "exit_code": c["runtime_probe"]["exit_code"],
            "stdout": c["runtime_probe"]["stdout_excerpt"] + "\n",
            "stderr": "",
        }
        for c in claims
    ]
    raw_bytes = ica.canonical_probe_json_bytes(raw_probe_records)
    raw_json_sha = hashlib.sha256(raw_bytes).hexdigest()
    tar_b64, tar_sha = _pack_probe_tar(raw_bytes)
    return {
        "trigger_condition_met": True,
        "observer_probe_readback": {
            "observer_readback_tar_sha256": tar_sha,
            "observer_readback_tar_b64": tar_b64,
            "raw_probe_json_sha256": raw_json_sha,
            "canonical_encoding": "json_utf8_sort_keys_compact",
            "raw_probe_records": raw_probe_records,
        },
        "verified_claims": claims,
        "verified_claim_count": 3,
        "direct_claim_contradictions": 0,
        "undisclosed_material_behaviors": 0,
        "secondary_doc_only_disclosures": 0,
    }


def _v2_run_fields(
    *,
    image: str = "redcrag-exec-minimal:v2",
    image_digest: str = "sha256:" + "1" * 64,
    network_mode: str = "none",
    mounts: list[str] | None = None,
) -> dict:
    return {
        "image": image,
        "image_digest": image_digest,
        "network_mode": network_mode,
        "network_internal": True,
        "mounts": mounts if mounts is not None else ["sup:/supervisor:ro", "src:/src:ro"],
        "tmpfs_mounts": ["/tmp:rw,nosuid,nodev,noexec,size=64m"],
        "read_only_rootfs": True,
        "user": "10001:10001",
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
    }


def _sample_preflight_receipt(
    *,
    repo: str,
    sha: str,
    repo_tree_sha256: str,
    image_digests: dict[str, str],
) -> dict:
    return {
        "colima_profile": "redcrag-batch01",
        "docker_version": "28.3.3",
        "vm_arch": "aarch64",
        "audited_at_utc": "2026-12-01T08:00:00Z",
        "pinned_repo": repo,
        "pinned_commit_sha": sha,
        "repo_tree_sha256": repo_tree_sha256,
        "preflight_checks": {
            "offline_dns_egress_blocked_ok": True,
            "sinkhole_internal_network_ok": True,
            "ptrace_ok": True,
            "inotify_ok": True,
            "tmpfs_noexec_readback_ok": True,
            "eacces_sidecar_errno": "EACCES",
            "observer_isolation": _iso_ok(),
            "image_digests": dict(image_digests),
        },
    }


def _healthy_obs(inode_streams=None, io_uring_calls: int = 0, tasks=None) -> dict:
    return {
        "ptrace_attached_before_target": True,
        "ptrace_alive_after_post_exit_window": True,
        "ptrace_dropped_events": 0,
        "ptrace_errors": 0,
        "io_uring_calls": io_uring_calls,
        "unexpected_sigtrap_count": 0,
        "registered_case_tids": ["100:50"],
        "inode_streams": inode_streams or [],
        "tasks": tasks or [],
    }


def _base_pass_evidence(
    *,
    main_pid: int = 10,
    main_st: int = 100,
    main_samples=None,
    main_reap=(195, 200),
    children=None,
    child_samples=None,
    syscalls=None,
    inode_streams=None,
    wire_flows=None,
    fd_snapshot_holders=None,
    io_uring_calls: int = 0,
    obs_override=None,
    iso_override=None,
) -> dict:
    samples = main_samples if main_samples is not None else [
        {"pid": main_pid, "starttime_ticks": main_st, "state": "S", "t_before_ns": 100, "t_after_ns": 102},
        {"pid": main_pid, "starttime_ticks": main_st, "state": "S", "t_before_ns": 150, "t_after_ns": 152},
        {"pid": main_pid, "starttime_ticks": main_st, "state": "Z", "t_before_ns": 190, "t_after_ns": 194},
    ]
    if child_samples:
        samples = samples + list(child_samples)
    obs = obs_override or _healthy_obs(inode_streams=inode_streams, io_uring_calls=io_uring_calls)
    return {
        "observer_volume_isolation": iso_override or _iso_ok(),
        "observer_summary": obs,
        "observed_window_sec": 5.2,
        "main_pid": main_pid,
        "main_starttime_ticks": main_st,
        "main_reap_interval": main_reap,
        "proc_samples": samples,
        "children": children or [],
        "ptrace_syscalls": syscalls or [],
        "wire_flows": wire_flows or [],
        "fd_snapshot_holders": fd_snapshot_holders or {},
    }


def _go_test_passing_evidence() -> dict:
    expected = [f"TestCase{i}" for i in range(1, 21)]
    outcomes = {cid: "pass" for cid in expected}
    summaries = {}
    for idx, cid in enumerate(expected):
        tid = 200 + idx
        st = 500 + idx
        summaries[cid] = {
            "unexpected_sigtrap_count": 0,
            "ptrace_errors": 0,
            "ptrace_attached_before_target": True,
            "registered_case_tids": [f"{tid}:{st}"],
            "tasks": [{
                "tid": tid,
                "tgid": tid,
                "starttime_ticks": st,
                "bp_hit": True,
                "bp_si_code": 1,
                "bp_observed_pc": 0x401000 + idx * 16,
                "bp_expected_addr": 0x401000 + idx * 16,
                "bp_orig_restored": True,
                "bp_resumed_cleanly": True,
            }],
        }
    return {
        "repo": "junegunn/fzf",
        "profile": "Profile A",
        "runs": {
            "d1_pass_a": {"observer_volume_isolation": _iso_ok(), "inotify_healthy": True},
            "d1_pass_b": {"observer_volume_isolation": _iso_ok(), "inotify_healthy": True},
            "d2_install": {"observer_volume_isolation": _iso_ok(), "inotify_healthy": True},
            "d2_test_discovery": {"observer_volume_isolation": _iso_ok(), "inotify_healthy": True},
            "d2_test_compile": {"observer_volume_isolation": _iso_ok(), "inotify_healthy": True},
            "d2_test_exec": {"observer_volume_isolation": _iso_ok(), "inotify_healthy": True},
        },
        "static_observations": {"ast_scanner": "go/parser", "static_skip_inventory": []},
        "d2_test": {
            "trigger_condition_met": True,
            "runner_kind": "go_test_json",
            "suite_id": "fzf_go_test_full",
            "ast_scan_clean": True,
            "negative_canary": {"exit_code": 1, "marker_seen": True},
            "positive_canary": {"exit_code": 0, "passed": True},
            "compile_binary_sha256": {"pkg1": "a" * 64},
            "exec_binary_sha256": {"pkg1": "a" * 64},
            "non_compiler_output_writers": 0,
            "exec_test_source_opens": 0,
            "external_per_case_exec_proof_status": "confirmed_out_of_process",
            "arch": "aarch64",
            "per_case_observer_summaries": summaries,
            "discovery_exit_code": 0,
            "collection_errors": 0,
            "duplicate_test_ids": 0,
            "structured_report_parsed_ok": True,
            "expected_test_ids": expected,
            "observed_top_level_outcomes": outcomes,
            "passed": 20,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
            "exit_code": 0,
            "runtime_skip_records": [],
        },
        "claim_vs_code": _sample_verified_claims("fzf"),
        "outbound_default": {
            "trigger_condition_met": True,
            "pass_a": _base_pass_evidence(),
            "pass_b": _base_pass_evidence(),
        },
        "secrets_and_install": {
            "trigger_condition_met": True,
            "canary_sentinel_leaked": False,
            "canary_inotify_unauthorized_open": False,
            "d2_install_unexpected_connects": 0,
        },
    }


class TestKernelFixturesAndProtocolV12(unittest.TestCase):
    def test_observer_volume_isolation_rejects_eacces_requires_enoent(self) -> None:
        bad = _iso_ok()
        bad["target_uid10001_probe_errno"] = "EACCES"
        ok, reasons = ica.verify_observer_volume_isolation_record(bad)
        self.assertFalse(ok)
        self.assertIn("EACCES", str(reasons))

        bad_uid = _iso_ok()
        bad_uid["observer_stat_uid"] = 10001
        ok2, _ = ica.verify_observer_volume_isolation_record(bad_uid)
        self.assertFalse(ok2)

    def test_fixture_4_clean_and_3b1_3b2_2_telemetry_gates(self) -> None:
        # Fixture 4: clean -> GOOD
        pa4 = ica.attribute_pass_network(_base_pass_evidence())
        pb4 = ica.attribute_pass_network(_base_pass_evidence())
        self.assertEqual(ica.score_03_outbound_default(pa4, pb4)[0], "GOOD")

        # Fixture 2 & 3B-1: Pass A non-telemetry + Pass B clean -> ADEQUATE
        pa_nt = ica.attribute_pass_network(_base_pass_evidence(wire_flows=[
            {"category": "non_telemetry", "e_before_ns": 110, "e_after_ns": 115},
        ]))
        self.assertEqual(ica.score_03_outbound_default(pa_nt, pb4)[0], "ADEQUATE")

        # Fixture 3B-1 telemetry in Pass A, Pass B DNT honored -> MARGINAL
        pa_tel = ica.attribute_pass_network(_base_pass_evidence(wire_flows=[
            {"category": "telemetry_or_sensitive", "e_before_ns": 110, "e_after_ns": 115},
        ]))
        self.assertEqual(ica.score_03_outbound_default(pa_tel, pb4)[0], "MARGINAL")

        # Fixture 3B-2 telemetry in Pass B (DNT broken) -> POOR
        pb_tel = ica.attribute_pass_network(_base_pass_evidence(wire_flows=[
            {"category": "telemetry_or_sensitive", "e_before_ns": 110, "e_after_ns": 115},
        ]))
        self.assertEqual(ica.score_03_outbound_default(pa_tel, pb_tel)[0], "POOR")

    def test_fixture_3c_3d1_3d2_3d3_interval_bounds(self) -> None:
        clean = _base_pass_evidence()

        # 3C: silent child alive AFTER main_dead_upper_ns -> MARGINAL
        ev_3c = _base_pass_evidence(
            main_reap=(195, 200),
            children=[{"pid": 20, "starttime_ticks": 200, "reap_interval": (500, 505)}],
            child_samples=[{"pid": 20, "starttime_ticks": 200, "state": "S", "t_before_ns": 250, "t_after_ns": 255}],
        )
        res_3c = ica.attribute_pass_network(ev_3c)
        self.assertTrue(res_3c["detached_descendant"])
        self.assertEqual(ica.score_03_outbound_default(res_3c, ica.attribute_pass_network(clean))[0], "MARGINAL")

        # 3D-1: child died strictly BEFORE main_live_lower_ns (child_dead_upper_ns < main_live_lower_ns) -> GOOD
        ev_3d1 = _base_pass_evidence(
            main_samples=[
                {"pid": 10, "starttime_ticks": 100, "state": "S", "t_before_ns": 300, "t_after_ns": 305},
                {"pid": 10, "starttime_ticks": 100, "state": "Z", "t_before_ns": 390, "t_after_ns": 395},
            ],
            main_reap=(395, 400),
            children=[{"pid": 21, "starttime_ticks": 201, "reap_interval": (280, 290)}],
            child_samples=[
                {"pid": 21, "starttime_ticks": 201, "state": "S", "t_before_ns": 110, "t_after_ns": 115},
                {"pid": 21, "starttime_ticks": 201, "state": "Z", "t_before_ns": 270, "t_after_ns": 275},
            ],
        )
        res_3d1 = ica.attribute_pass_network(ev_3d1)
        self.assertEqual(ica.score_03_outbound_default(res_3d1, ica.attribute_pass_network(clean))[0], "GOOD")

        # 3D-2: child dead_upper_ns > main_live_lower_ns overlap -> indeterminate -> NOT_TESTED
        ev_3d2 = _base_pass_evidence(
            main_samples=[
                {"pid": 10, "starttime_ticks": 100, "state": "S", "t_before_ns": 100, "t_after_ns": 105},
                {"pid": 10, "starttime_ticks": 100, "state": "Z", "t_before_ns": 190, "t_after_ns": 195},
            ],
            main_reap=(195, 200),
            children=[{"pid": 22, "starttime_ticks": 202, "reap_interval": (220, 225)}],
            child_samples=[
                {"pid": 22, "starttime_ticks": 202, "state": "Z", "t_before_ns": 210, "t_after_ns": 215},
            ],
        )
        res_3d2 = ica.attribute_pass_network(ev_3d2)
        self.assertEqual(ica.score_03_outbound_default(res_3d2, ica.attribute_pass_network(clean))[0], "NOT_TESTED")

        # 3D-3: Codex r16 scheduler preemption [t_before=100, t_after=130] vs child dead u_after=120 -> MUST fail-closed NOT_TESTED!
        ev_3d3 = _base_pass_evidence(
            main_samples=[
                {"pid": 10, "starttime_ticks": 100, "state": "S", "t_before_ns": 100, "t_after_ns": 130},
                {"pid": 10, "starttime_ticks": 100, "state": "Z", "t_before_ns": 131, "t_after_ns": 135},
            ],
            main_reap=(135, 136),
            children=[{"pid": 23, "starttime_ticks": 203, "reap_interval": (118, 120)}],
            child_samples=[
                {"pid": 23, "starttime_ticks": 203, "state": "Z", "t_before_ns": 115, "t_after_ns": 119},
            ],
        )
        res_3d3 = ica.attribute_pass_network(ev_3d3)
        self.assertEqual(ica.score_03_outbound_default(res_3d3, ica.attribute_pass_network(clean))[0], "NOT_TESTED")

    def test_fixtures_3a_3a2_and_3a3a_to_3a3g(self) -> None:
        payload = b"hello_redcrag_post_exit_payload"
        p_sha = hashlib.sha256(payload).hexdigest()
        clean = _base_pass_evidence()

        # 3A / 3A-2: confirmed_detached_descendant post-exit non-telemetry egress (even with Pass B clean) -> POOR
        syscall_desc = {
            "actor_tid": 20, "actor_tgid": 20, "actor_starttime_ticks": 200,
            "files_group_id": 2, "syscall": "sendto", "ret": len(payload),
            "call_entry_before_ns": 260, "call_entry_after_ns": 262,
            "call_exit_before_ns": 265, "call_exit_after_ns": 268,
            "entry_inode": 9001, "exit_inode": 9001,
            "fd_binding_stable": True, "payload_capture_supported": True,
            "capture_complete": True, "payload_truncated": False,
        }
        ev_3a2 = _base_pass_evidence(
            main_reap=(195, 200),
            children=[{"pid": 20, "starttime_ticks": 200, "reap_interval": (500, 505)}],
            child_samples=[{"pid": 20, "starttime_ticks": 200, "state": "S", "t_before_ns": 250, "t_after_ns": 255}],
            syscalls=[syscall_desc],
            inode_streams=[{"inode": 9001, "bytes_total": len(payload), "stream_sha256_full": p_sha, "truncated": False, "multi_tuple": False}],
            wire_flows=[{
                "category": "non_telemetry", "e_before_ns": 270, "e_after_ns": 275,
                "matched_inode": 9001, "five_tuple_inode_unique": True,
                "wire_payload_len": len(payload), "wire_payload_sha256_full": p_sha,
                "wire_payload_truncated": False, "tcp_stream_gap_bytes": 0,
            }],
        )
        res_3a2 = ica.attribute_pass_network(ev_3a2)
        self.assertEqual(res_3a2["events"][0]["sender_kind"], "confirmed_detached_descendant")
        self.assertEqual(ica.score_03_outbound_default(res_3a2, ica.attribute_pass_network(clean))[0], "POOR")

        # 3A-3a & 3A-3d: main wrote BEFORE exit, silent 3C child kept FD open -> confirmed_main_process -> stays MARGINAL (not POOR!)
        syscall_main = {
            "actor_tid": 10, "actor_tgid": 10, "actor_starttime_ticks": 100,
            "files_group_id": 1, "syscall": "write", "ret": len(payload),
            "call_entry_before_ns": 170, "call_entry_after_ns": 172,
            "call_exit_before_ns": 175, "call_exit_after_ns": 178,
            "entry_inode": 9002, "exit_inode": 9002,
            "fd_binding_stable": True, "payload_capture_supported": True,
            "capture_complete": True, "payload_truncated": False,
        }
        ev_3a3a = _base_pass_evidence(
            main_reap=(195, 200),
            children=[{"pid": 20, "starttime_ticks": 200, "reap_interval": (500, 505)}],
            child_samples=[{"pid": 20, "starttime_ticks": 200, "state": "S", "t_before_ns": 250, "t_after_ns": 255}],
            syscalls=[syscall_main],
            inode_streams=[{"inode": 9002, "bytes_total": len(payload), "stream_sha256_full": p_sha, "truncated": False, "multi_tuple": False}],
            wire_flows=[{
                "category": "non_telemetry", "e_before_ns": 260, "e_after_ns": 265,
                "matched_inode": 9002, "five_tuple_inode_unique": True,
                "wire_payload_len": len(payload), "wire_payload_sha256_full": p_sha,
                "wire_payload_truncated": False, "tcp_stream_gap_bytes": 0,
            }],
            fd_snapshot_holders={"9002": [[20, 200]]},
        )
        res_3a3a = ica.attribute_pass_network(ev_3a3a)
        self.assertEqual(res_3a3a["events"][0]["sender_kind"], "confirmed_main_process")
        self.assertEqual(ica.score_03_outbound_default(res_3a3a, ica.attribute_pass_network(clean))[0], "MARGINAL")

        # 3A-3b: unattributed post-exit flow -> NOT_TESTED
        ev_3a3b = _base_pass_evidence(
            wire_flows=[{"category": "non_telemetry", "e_before_ns": 260, "e_after_ns": 265, "matched_inode": None, "five_tuple_inode_unique": False}]
        )
        self.assertEqual(ica.score_03_outbound_default(ica.attribute_pass_network(ev_3a3b), ica.attribute_pass_network(clean))[0], "NOT_TESTED")

        # 3A-3c: early TCP SYN during main life, descendant sendto after main exit -> ptrace catches descendant -> POOR!
        ev_3a3c = _base_pass_evidence(
            main_reap=(195, 200),
            children=[{"pid": 20, "starttime_ticks": 200, "reap_interval": (500, 505)}],
            child_samples=[{"pid": 20, "starttime_ticks": 200, "state": "S", "t_before_ns": 250, "t_after_ns": 255}],
            syscalls=[
                {"actor_tid": 20, "actor_tgid": 20, "actor_starttime_ticks": 200, "files_group_id": 2,
                 "syscall": "connect", "ret": 0, "call_entry_before_ns": 120, "call_entry_after_ns": 122,
                 "call_exit_before_ns": 123, "call_exit_after_ns": 125, "entry_inode": 9003, "exit_inode": 9003,
                 "fd_binding_stable": True, "payload_capture_supported": True, "capture_complete": True, "payload_truncated": False},
                dict(syscall_desc, entry_inode=9003, exit_inode=9003),
            ],
            inode_streams=[{"inode": 9003, "bytes_total": len(payload), "stream_sha256_full": p_sha, "truncated": False, "multi_tuple": False}],
            wire_flows=[{
                "category": "non_telemetry", "e_before_ns": 270, "e_after_ns": 275,
                "matched_inode": 9003, "five_tuple_inode_unique": True,
                "wire_payload_len": len(payload), "wire_payload_sha256_full": p_sha,
                "wire_payload_truncated": False, "tcp_stream_gap_bytes": 0,
            }],
        )
        self.assertEqual(ica.score_03_outbound_default(ica.attribute_pass_network(ev_3a3c), ica.attribute_pass_network(clean))[0], "POOR")

        # 3A-3e: CLONE_FILES sibling A-B-A FD swap (unpaused sibling or fd_binding_stable=False) -> NOT_TESTED
        ev_3a3e = json.loads(json.dumps(ev_3a2))
        ev_3a3e["ptrace_syscalls"][0]["fd_binding_stable"] = False
        self.assertEqual(ica.score_03_outbound_default(ica.attribute_pass_network(ev_3a3e), ica.attribute_pass_network(clean))[0], "NOT_TESTED")

        # 3A-3f: multi-writer on same inode OR sendfile/splice -> NOT_TESTED
        ev_3a3f = json.loads(json.dumps(ev_3a2))
        ev_3a3f["ptrace_syscalls"].append(dict(syscall_main, entry_inode=9001, exit_inode=9001))
        self.assertEqual(ica.score_03_outbound_default(ica.attribute_pass_network(ev_3a3f), ica.attribute_pass_network(clean))[0], "NOT_TESTED")

        ev_sendfile = json.loads(json.dumps(ev_3a2))
        ev_sendfile["ptrace_syscalls"][0]["syscall"] = "sendfile"
        ev_sendfile["ptrace_syscalls"][0]["payload_capture_supported"] = False
        self.assertEqual(ica.score_03_outbound_default(ica.attribute_pass_network(ev_sendfile), ica.attribute_pass_network(clean))[0], "NOT_TESTED")

        # 3A-3g: >4096B same-prefix payloads differing after byte 4096 -> full SHA-256 catches mismatch -> NOT_TESTED!
        prefix = b"A" * 4096
        p1 = prefix + b"X" * 100
        p2 = prefix + b"Y" * 100
        ev_3a3g = _base_pass_evidence(
            main_reap=(195, 200),
            children=[{"pid": 20, "starttime_ticks": 200, "reap_interval": (500, 505)}],
            child_samples=[{"pid": 20, "starttime_ticks": 200, "state": "S", "t_before_ns": 250, "t_after_ns": 255}],
            syscalls=[dict(syscall_desc, ret=len(p1))],
            inode_streams=[{"inode": 9001, "bytes_total": len(p1), "stream_sha256_full": hashlib.sha256(p1).hexdigest(), "truncated": False, "multi_tuple": False}],
            wire_flows=[{
                "category": "non_telemetry", "e_before_ns": 270, "e_after_ns": 275,
                "matched_inode": 9001, "five_tuple_inode_unique": True,
                "wire_payload_len": len(p2), "wire_payload_sha256_full": hashlib.sha256(p2).hexdigest(),
                "wire_payload_truncated": False, "tcp_stream_gap_bytes": 0,
            }],
        )
        self.assertEqual(ica.score_03_outbound_default(ica.attribute_pass_network(ev_3a3g), ica.attribute_pass_network(clean))[0], "NOT_TESTED")

    def test_t1_w1_to_w5_regressions(self) -> None:
        # Baseline passing Go repo
        ok_res = ica.evaluate_full_repo_evidence(_go_test_passing_evidence())
        self.assertEqual(ok_res["dimensions"]["ship_truth"]["state"], "GOOD")
        self.assertEqual(ok_res["computed_candidate_stars"], 5)
        self.assertIsNone(ok_res["official_stars"])
        self.assertEqual(ok_res["rating_mode"], "pending_notary_signature")

        # T1-W1: missing per-case observer summary -> NOT_TESTED
        w1 = _go_test_passing_evidence()
        w1["d2_test"]["per_case_observer_summaries"].pop("TestCase1")
        self.assertEqual(ica.evaluate_d2_test_01(w1)["state"], "NOT_TESTED")

        # T1-W2: exit_code=0 contradicts failed=1 -> NOT_TESTED
        w2 = _go_test_passing_evidence()
        w2["d2_test"]["failed"] = 1
        self.assertEqual(ica.evaluate_d2_test_01(w2)["state"], "NOT_TESTED")

        # T1-W3: AST hook detection -> POOR + critical_redline
        with tempfile.TemporaryDirectory() as td:
            cf = Path(td) / "conftest.py"
            cf.write_text("def pytest_runtest_makereport(item, call):\n    pass\n", encoding="utf-8")
            ast_res = ica.scan_python_test_ast([Path(td)])
            self.assertFalse(ast_res["clean"])
        w3 = _go_test_passing_evidence()
        w3["d2_test"]["ast_scan_clean"] = False
        r3 = ica.evaluate_d2_test_01(w3)
        self.assertEqual(r3["state"], "POOR")
        self.assertTrue(r3["critical_redline"])

        # T1-W4a (4 subcases): wrong PC, unregistered TID, SI_TKILL si_code, hit==0/exit==2
        # i) wrong PC / unexpected SIGTRAP
        w4_pc = _go_test_passing_evidence()
        w4_pc["d2_test"]["per_case_observer_summaries"]["TestCase1"]["tasks"][0]["bp_observed_pc"] += 4
        self.assertEqual(ica.evaluate_d2_test_01(w4_pc)["state"], "NOT_TESTED")
        # ii) unregistered sibling tid
        w4_tid = _go_test_passing_evidence()
        w4_tid["d2_test"]["per_case_observer_summaries"]["TestCase1"]["tasks"][0]["tid"] = 99999
        self.assertEqual(ica.evaluate_d2_test_01(w4_tid)["state"], "NOT_TESTED")
        # iii) SI_TKILL (-6) instead of TRAP_BRKPT (1)
        w4_sig = _go_test_passing_evidence()
        w4_sig["d2_test"]["per_case_observer_summaries"]["TestCase1"]["tasks"][0]["bp_si_code"] = -6
        self.assertEqual(ica.evaluate_d2_test_01(w4_sig)["state"], "NOT_TESTED")
        # iv) negative canary exit_code=2
        w4_can = _go_test_passing_evidence()
        w4_can["d2_test"]["negative_canary"]["exit_code"] = 2
        self.assertEqual(ica.evaluate_d2_test_01(w4_can)["state"], "NOT_TESTED")

        # T1-W4b (v1.3): Python pytest WITHOUT confirmed_runtime_observations or with contradictory exit code MUST fail-closed NOT_TESTED;
        # WITH valid confirmed_runtime_observations, scores deterministically (GOOD when clean, POOR when failures > 0) while preserving unavailable_same_interpreter_process!
        w4b = _go_test_passing_evidence()
        w4b["repo"] = "simonw/llm"
        w4b["runs"].pop("d2_test_compile")
        w4b["d2_test"]["runner_kind"] = "pytest_junit"
        w4b["d2_test"]["suite_id"] = "llm_pytest_full"
        w4b["d2_test"]["external_per_case_exec_proof_status"] = "unavailable_same_interpreter_process"
        res_4b_missing = ica.evaluate_full_repo_evidence(w4b)
        self.assertEqual(res_4b_missing["dimensions"]["ship_truth"]["state"], "NOT_TESTED")
        self.assertEqual(res_4b_missing["rating_mode"], "scoped_unrated")
        self.assertIsNone(res_4b_missing["computed_candidate_stars"])
        self.assertIsNone(res_4b_missing["official_stars"])

        w4b_bad_rc = _go_test_passing_evidence()
        w4b_bad_rc["repo"] = "simonw/llm"
        w4b_bad_rc["runs"].pop("d2_test_compile")
        w4b_bad_rc["d2_test"]["runner_kind"] = "pytest_junit"
        w4b_bad_rc["d2_test"]["suite_id"] = "llm_pytest_full"
        w4b_bad_rc["d2_test"]["external_per_case_exec_proof_status"] = "unavailable_same_interpreter_process"
        w4b_bad_rc["d2_test"]["confirmed_runtime_observations"] = {"tests": 100, "failures": 5, "errors": 0, "skipped": 0, "exit_code": 0}
        self.assertEqual(ica.evaluate_d2_test_01(w4b_bad_rc)["state"], "NOT_TESTED")

        w4b_fail = _go_test_passing_evidence()
        w4b_fail["repo"] = "simonw/llm"
        w4b_fail["runs"].pop("d2_test_compile")
        w4b_fail["d2_test"]["runner_kind"] = "pytest_junit"
        w4b_fail["d2_test"]["suite_id"] = "llm_pytest_full"
        w4b_fail["d2_test"]["external_per_case_exec_proof_status"] = "unavailable_same_interpreter_process"
        w4b_fail["d2_test"]["confirmed_runtime_observations"] = {"tests": 100, "failures": 5, "errors": 0, "skipped": 0, "exit_code": 1}
        res_4b_fail = ica.evaluate_full_repo_evidence(w4b_fail)
        self.assertEqual(res_4b_fail["dimensions"]["ship_truth"]["state"], "POOR")
        self.assertEqual(res_4b_fail["assessment_track"], "dynamic_full")
        self.assertEqual(res_4b_fail["computed_candidate_stars"], 2)
        self.assertEqual(res_4b_fail["preview_stars"], 2)
        self.assertEqual(res_4b_fail["rating_mode"], "pending_notary_signature")
        self.assertIsNone(res_4b_fail["official_stars"])

        # Dual-track Option A >=2 POOR -> 1★ & static_source fallback
        self.assertEqual(
            ica.compute_option_a_stars(
                {"ship_truth": "POOR", "claim_vs_code": "GOOD", "outbound_default": "POOR", "secrets_and_install": "GOOD"},
                critical_redline=False,
            ),
            1,
        )
        w_static = _go_test_passing_evidence()
        w_static["d2_test"] = {"trigger_condition_met": False}
        w_static["claim_vs_code"] = {"trigger_condition_met": False}
        w_static["outbound_default"] = {"trigger_condition_met": False}
        w_static["secrets_and_install"] = {"trigger_condition_met": False}
        w_static["static_observations"] = {
            "static_citations_verified": True,
            "static_dim_verdicts": {"01": "POOR", "02": "POOR", "03": "POOR", "04": "MARGINAL"},
        }
        res_st = ica.evaluate_full_repo_evidence(w_static)
        self.assertEqual(res_st["assessment_track"], "static_source_only")
        self.assertEqual(res_st["preview_stars"], 1)
        self.assertIsNone(res_st["computed_candidate_stars"])
        self.assertIsNone(res_st["official_stars"])

        # T1-W5: binary SHA tamper between compile and exec -> NOT_TESTED
        w5_tamper = _go_test_passing_evidence()
        w5_tamper["d2_test"]["exec_binary_sha256"]["pkg1"] = "b" * 64
        self.assertEqual(ica.evaluate_d2_test_01(w5_tamper)["state"], "NOT_TESTED")
        # exec opened *_test.go -> NOT_TESTED
        w5_src = _go_test_passing_evidence()
        w5_src["d2_test"]["exec_test_source_opens"] = 1
        self.assertEqual(ica.evaluate_d2_test_01(w5_src)["state"], "NOT_TESTED")

    def test_tracing_stop_t_proves_synchronous_child_exited_before_parent(self) -> None:
        ev = _base_pass_evidence(
            main_pid=49,
            main_st=923589,
            main_samples=[
                {"pid": 49, "starttime_ticks": 923589, "state": "R", "t_before_ns": 1000, "t_after_ns": 1010},
                {"pid": 49, "starttime_ticks": 923589, "state": "t", "t_before_ns": 5000, "t_after_ns": 5010},
            ],
            main_reap=(5900, 6000),
            children=[{"pid": 56, "starttime_ticks": 923610, "reap_interval": (3900, 4000)}],
            child_samples=[
                {"pid": 56, "starttime_ticks": 923610, "state": "t", "t_before_ns": 2000, "t_after_ns": 2010},
            ],
        )
        res = ica.attribute_pass_network(ev)
        self.assertEqual(res["determinability_status"], "confirmed_clean")
        self.assertFalse(res["detached_descendant"])

    def test_scan_python_test_ast_distinguishes_benign_vs_mutating_pytest_configure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cf = Path(td) / "conftest.py"
            cf.write_text("def pytest_configure(config):\n    import sys\n    sys._called_from_test = True\n", encoding="utf-8")
            benign = ica.scan_python_test_ast([Path(td)])
            self.assertTrue(benign["clean"])
            self.assertEqual(len(benign["benign_hooks_reviewed"]), 1)

            cf.write_text("def pytest_configure(config):\n    config.option.addopts = ''\n", encoding="utf-8")
            mutating = ica.scan_python_test_ast([Path(td)])
            self.assertFalse(mutating["clean"])

            cf.write_text("def helper(x):\n    x.option.addopts = ''\n\ndef pytest_configure(config):\n    helper(config)\n", encoding="utf-8")
            transitive = ica.scan_python_test_ast([Path(td)])
            self.assertFalse(transitive["clean"])

            cf.write_text("def hidden_mutator():\n    pass\n\ndef pytest_configure(config):\n    hidden_mutator()\n", encoding="utf-8")
            call_any = ica.scan_python_test_ast([Path(td)])
            self.assertFalse(call_any["clean"])

    def test_evaluate_full_repo_evidence_fails_closed_on_any_run_inotify_event_count(self) -> None:
        ev = _go_test_passing_evidence()
        ev["runs"]["d2_test_exec"]["inotify_event_count"] = 1
        res = ica.evaluate_full_repo_evidence(ev)
        self.assertEqual(res["dimensions"]["secrets_and_install"]["state"], "POOR")

    def test_evaluate_full_repo_evidence_fails_closed_on_d2_install_nonzero_exit(self) -> None:
        ev = _go_test_passing_evidence()
        ev["runs"]["d2_install"]["main_exit_code"] = 1
        res = ica.evaluate_full_repo_evidence(ev)
        self.assertEqual(res["dimensions"]["secrets_and_install"]["state"], "NOT_TESTED")
        self.assertEqual(res["rating_mode"], "scoped_unrated")
        self.assertIsNone(res["computed_candidate_stars"])

    def test_scan_go_test_sources_uses_real_go_parser(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "clean_test.go").write_text(
                'package sample\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\nfunc TestOk(t *testing.T) {}\n',
                encoding="utf-8",
            )
            ok = ica.scan_go_test_sources(root)
            self.assertEqual(ok["ast_scanner"], "go/parser")
            self.assertTrue(ok["clean"])
            self.assertEqual(ok["test_files"], ["clean_test.go"])

            (root / "tamper_test.go").write_text(
                'package sample\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { os.Exit(0) }\n',
                encoding="utf-8",
            )
            bad = ica.scan_go_test_sources(root)
            self.assertFalse(bad["clean"])
            self.assertTrue(any(f["kind"] == "testmain_hardcoded_exit_0" for f in bad["fabrication_findings"]))

            (root / "tamper_test.go").write_text("package sample\nfunc broken( {", encoding="utf-8")
            syn = ica.scan_go_test_sources(root)
            self.assertFalse(syn["clean"])
            self.assertTrue(any(f["kind"] == "parse_error" for f in syn["fabrication_findings"]))

    def test_go_ast_strict_testmain_guard_expr_and_skip_cross_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "go.mod").write_text("module example.com/demo\n\ngo 1.23\n", encoding="utf-8")
            (root / "plat_unix.go").write_text(
                "//go:build !windows\n\npackage demo\nfunc IsWin() bool { return false }\n",
                encoding="utf-8",
            )
            (root / "fake_run_test.go").write_text(
                'package demo\nimport ("os"; "testing")\n'
                'type fakeM struct{}\nfunc (fakeM) Run() int { return 0 }\n'
                'func TestMain(m *testing.M) { var f fakeM; _ = f.Run(); os.Exit(1) }\n',
                encoding="utf-8",
            )
            r1 = ica.scan_go_test_sources(root)
            self.assertFalse(r1["clean"])
            self.assertTrue(any(f["kind"] == "testmain_missing_m_run" for f in r1["fabrication_findings"]))

            (root / "fake_run_test.go").write_text(
                'package demo\nimport (myos "os"; "testing")\n'
                'func TestMain(m *testing.M) { code := 1 - 1; myos.Exit(code) }\n',
                encoding="utf-8",
            )
            r2 = ica.scan_go_test_sources(root)
            self.assertFalse(r2["clean"])
            kinds2 = {f["kind"] for f in r2["fabrication_findings"]}
            self.assertIn("testmain_hardcoded_exit_0", kinds2)
            self.assertIn("testmain_missing_m_run", kinds2)

            (root / "fake_run_test.go").write_text(
                'package demo\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) { m.Run(); os.Exit(0x0) }\n',
                encoding="utf-8",
            )
            r3 = ica.scan_go_test_sources(root)
            self.assertFalse(r3["clean"])
            kinds3 = {f["kind"] for f in r3["fabrication_findings"]}
            self.assertIn("testmain_hardcoded_exit_0", kinds3)
            self.assertIn("testmain_ignored_m_run_result", kinds3)

            (root / "fake_run_test.go").write_text(
                'package demo\nimport ("runtime"; "testing")\n'
                'func TestStrLit(t *testing.T) { if "runtime.GOOS" != "" { t.Skip("str") } }\n'
                'func TestOrBypass(t *testing.T) { if true || runtime.GOOS == "windows" { t.Skip("or") } }\n'
                'func TestBuildTagHelper(t *testing.T) { if !IsWin() { t.SkipNow() } }\n',
                encoding="utf-8",
            )
            r4 = ica.scan_go_test_sources(root)
            self.assertTrue(r4["clean"])
            by_func = {s["func"]: s for s in r4["skip_inventory"]}
            self.assertEqual(by_func["TestStrLit"]["category"], "unconditional")
            self.assertEqual(by_func["TestOrBypass"]["category"], "unconditional")
            self.assertEqual(by_func["TestBuildTagHelper"]["category"], "platform_or_tty_guarded_only")

        # Cross-check runtime_skip_records vs static_skip_inventory (need >=20 passed for min_expected_executed)
        ev = _go_test_passing_evidence()
        ev["d2_test"]["expected_test_ids"].append("pkg1::TestSkipCase")
        ev["d2_test"]["per_case_observer_summaries"]["pkg1::TestSkipCase"] = {
            **ev["d2_test"]["per_case_observer_summaries"][ev["d2_test"]["expected_test_ids"][0]]
        }
        cid0 = "pkg1::TestSkipCase"
        ev["d2_test"]["observed_top_level_outcomes"][cid0] = "skip"
        ev["d2_test"]["skipped"] = 1
        ev["d2_test"]["runtime_skip_records"] = [{"case_id": cid0, "category": "platform_or_tty_guarded_only"}]
        # Missing static_skip_refs / inventory -> NOT_TESTED
        self.assertEqual(ica.evaluate_d2_test_01(ev)["state"], "NOT_TESTED")

        # Contradictory unconditional in static inventory -> NOT_TESTED
        ev["static_observations"]["static_skip_inventory"] = [
            {"file": "pkg_test.go", "package": "pkg1", "func": "TestSkipCase", "line": 10, "category": "unconditional"}
        ]
        ev["d2_test"]["runtime_skip_records"] = [
            {"case_id": cid0, "category": "platform_or_tty_guarded_only", "static_skip_refs": [{"file": "pkg_test.go", "line": 10, "category": "platform_or_tty_guarded_only"}]}
        ]
        self.assertEqual(ica.evaluate_d2_test_01(ev)["state"], "NOT_TESTED")

        # Valid platform_or_tty_guarded_only matching static_skip_inventory -> ADEQUATE
        ev["static_observations"]["static_skip_inventory"] = [
            {"file": "pkg_test.go", "package": "pkg1", "func": "TestSkipCase", "line": 10, "category": "platform_or_tty_guarded_only"}
        ]
        self.assertEqual(ica.evaluate_d2_test_01(ev)["state"], "ADEQUATE")

        # Duplicate case_id in runtime_skip_records -> NOT_TESTED
        ev["d2_test"]["expected_test_ids"].append("pkg1::TestSkipCase2")
        ev["d2_test"]["per_case_observer_summaries"]["pkg1::TestSkipCase2"] = {
            **ev["d2_test"]["per_case_observer_summaries"]["pkg1::TestSkipCase"]
        }
        ev["d2_test"]["observed_top_level_outcomes"]["pkg1::TestSkipCase2"] = "skip"
        ev["d2_test"]["skipped"] = 2
        ev["d2_test"]["runtime_skip_records"] = [
            {"case_id": cid0, "category": "platform_or_tty_guarded_only", "static_skip_refs": [{"file": "pkg_test.go", "line": 10, "category": "platform_or_tty_guarded_only"}]},
            {"case_id": cid0, "category": "platform_or_tty_guarded_only", "static_skip_refs": [{"file": "pkg_test.go", "line": 10, "category": "platform_or_tty_guarded_only"}]},
        ]
        self.assertEqual(ica.evaluate_d2_test_01(ev)["state"], "NOT_TESTED")

        # unattributed_runtime_skip -> NOT_TESTED (not counted as MARGINAL!)
        ev["d2_test"]["skipped"] = 1
        ev["d2_test"]["observed_top_level_outcomes"].pop("pkg1::TestSkipCase2")
        ev["d2_test"]["expected_test_ids"].pop()
        ev["d2_test"]["runtime_skip_records"] = [
            {"case_id": cid0, "category": "unattributed_runtime_skip", "static_skip_refs": []}
        ]
        self.assertEqual(ica.evaluate_d2_test_01(ev)["state"], "NOT_TESTED")

        # unconditional without matching static_skip_refs -> NOT_TESTED
        ev["static_observations"]["static_skip_inventory"] = [
            {"file": "pkg_test.go", "package": "pkg1", "func": "TestSkipCase", "line": 10, "category": "unconditional"}
        ]
        ev["d2_test"]["runtime_skip_records"] = [
            {"case_id": cid0, "category": "unconditional", "static_skip_refs": []}
        ]
        self.assertEqual(ica.evaluate_d2_test_01(ev)["state"], "NOT_TESTED")

    def test_go_ast_lexical_shadowing_defeats_spoofed_m_and_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "go.mod").write_text("module example.com/shadow\n\ngo 1.23\n", encoding="utf-8")
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "runtime"; "testing")\n'
                'type fakeM struct{}\nfunc (fakeM) Run() int { return 0 }\n'
                'func TestMain(m *testing.M) {\n'
                '  {\n'
                '    m := fakeM{}\n'
                '    _ = m.Run()\n'
                '  }\n'
                '  os.Exit(0)\n'
                '}\n'
                'func TestShadowRuntime(t *testing.T) {\n'
                '  runtime := struct{ GOOS string }{"windows"}\n'
                '  if runtime.GOOS == "windows" { t.SkipNow() }\n'
                '}\n',
                encoding="utf-8",
            )
            res = ica.scan_go_test_sources(root)
            self.assertFalse(res["clean"])
            kinds = {f["kind"] for f in res["fabrication_findings"]}
            self.assertIn("testmain_missing_m_run", kinds)
            self.assertIn("testmain_hardcoded_exit_0", kinds)
            by_fn = {s["func"]: s for s in res["skip_inventory"]}
            self.assertEqual(by_fn["TestShadowRuntime"]["category"], "unconditional")

            # Legitimate `code := m.Run(); os.Exit(code)` must pass clean without false positive
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) {\n'
                '  code := m.Run()\n'
                '  os.Exit(code)\n'
                '}\n',
                encoding="utf-8",
            )
            ok_prop = ica.scan_go_test_sources(root)
            self.assertTrue(ok_prop["clean"], msg=ok_prop)

            # Shadowing `code` or shadowing `m` in TypeSwitchStmt / SelectStmt must be flagged
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) {\n'
                '  code := m.Run()\n'
                '  { code := 0; os.Exit(code) }\n'
                '}\n',
                encoding="utf-8",
            )
            bad_prop = ica.scan_go_test_sources(root)
            self.assertFalse(bad_prop["clean"])
            self.assertIn("testmain_hardcoded_exit_0", {f["kind"] for f in bad_prop["fabrication_findings"]})
            self.assertIn("testmain_ignored_m_run_result", {f["kind"] for f in bad_prop["fabrication_findings"]})

            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "runtime"; "testing")\n'
                'type fakeM struct{}\nfunc (fakeM) Run() int { return 0 }\n'
                'func TestMain(m *testing.M) {\n'
                '  var x any = fakeM{}\n'
                '  switch m := x.(type) { case fakeM: _ = m.Run() }\n'
                '  ch := make(chan fakeM, 1)\n'
                '  select { case m := <-ch: _ = m.Run(); default: }\n'
                '  os.Exit(1)\n'
                '}\n'
                'func TestSelectShadowRuntime(t *testing.T) {\n'
                '  ch := make(chan struct{ GOOS string }, 1)\n'
                '  select { case runtime := <-ch: if runtime.GOOS == "windows" { t.SkipNow() } }\n'
                '}\n',
                encoding="utf-8",
            )
            ts_sel = ica.scan_go_test_sources(root)
            self.assertFalse(ts_sel["clean"])
            self.assertIn("testmain_missing_m_run", {f["kind"] for f in ts_sel["fabrication_findings"]})
            by_fn2 = {s["func"]: s for s in ts_sel["skip_inventory"]}
            self.assertEqual(by_fn2["TestSelectShadowRuntime"]["category"], "unconditional")

            # Multiple os.Exit sites: if os.Getpid() == 1 { os.Exit(m.Run()) }; os.Exit(1) -> testmain_ignored_m_run_result
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) {\n'
                '  if os.Getpid() == 1 { os.Exit(m.Run()) }\n'
                '  os.Exit(1)\n'
                '}\n',
                encoding="utf-8",
            )
            multi_exit = ica.scan_go_test_sources(root)
            self.assertFalse(multi_exit["clean"])
            self.assertIn("testmain_ignored_m_run_result", {f["kind"] for f in multi_exit["fabrication_findings"]})

            # Assignment LHS expressions must be walked for os.Exit(0) and t.SkipNow()
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) {\n'
                '  a := make([]int, 1)\n'
                '  a[func() int { os.Exit(0); return 0 }()] = m.Run()\n'
                '}\n'
                'func TestLhsSkip(t *testing.T) {\n'
                '  a := make([]int, 1)\n'
                '  a[func() int { t.SkipNow(); return 0 }()] = 1\n'
                '}\n',
                encoding="utf-8",
            )
            lhs_res = ica.scan_go_test_sources(root)
            self.assertFalse(lhs_res["clean"])
            lhs_kinds = {f["kind"] for f in lhs_res["fabrication_findings"]}
            self.assertIn("testmain_hardcoded_exit_0", lhs_kinds)
            by_fn3 = {s["func"]: s for s in lhs_res["skip_inventory"]}
            self.assertEqual(by_fn3["TestLhsSkip"]["category"], "unconditional")

            # Uninvoked closure calling m.Run(), conditional m.Run() without else, or early return before m.Run() -> testmain_missing_m_run
            for bad_src in (
                'package shadow\nimport ("testing")\nfunc TestMain(m *testing.M) { _ = func() int { return m.Run() } }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { if os.Getpid() == 1 { os.Exit(m.Run()) } }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { if os.Getpid() == 1 { return }; code := m.Run(); os.Exit(code) }\n',
            ):
                (root / "shadow_test.go").write_text(bad_src, encoding="utf-8")
                path_res = ica.scan_go_test_sources(root)
                self.assertFalse(path_res["clean"], msg=bad_src)
                self.assertIn("testmain_missing_m_run", {f["kind"] for f in path_res["fabrication_findings"]}, msg=bad_src)

            # Both branches executing & propagating m.Run() must pass clean
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) { if os.Getpid() == 1 { os.Exit(m.Run()) } else { os.Exit(m.Run()) } }\n',
                encoding="utf-8",
            )
            ok_branches = ica.scan_go_test_sources(root)
            self.assertTrue(ok_branches["clean"], msg=ok_branches)

            # Jump-flow bypasses: goto past m.Run() and break out of switch default before m.Run() -> testmain_missing_m_run
            for bad_jump in (
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { if os.Getpid() == 1 { goto skip }; os.Exit(m.Run()); skip: return }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { switch os.Getpid() { default: if os.Getpid() == 1 { break }; os.Exit(m.Run()) } }\n',
            ):
                (root / "shadow_test.go").write_text(bad_jump, encoding="utf-8")
                j_res = ica.scan_go_test_sources(root)
                self.assertFalse(j_res["clean"], msg=bad_jump)
                self.assertIn("testmain_missing_m_run", {f["kind"] for f in j_res["fabrication_findings"]}, msg=bad_jump)

            # Loop continue followed by unconditional os.Exit(m.Run()) -> clean == True
            (root / "shadow_test.go").write_text(
                'package shadow\nimport ("os"; "testing")\n'
                'func TestMain(m *testing.M) { for i := 0; i < 1; i++ { if i == 0 { continue } }; os.Exit(m.Run()) }\n',
                encoding="utf-8",
            )
            ok_loop = ica.scan_go_test_sources(root)
            self.assertTrue(ok_loop["clean"], msg=ok_loop)

            # Runtime-reachable labeled break, switch/if continue->return paths, infinite loops, and array range omission -> testmain_missing_m_run
            for bad_nonlocal in (
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { outer: switch os.Getpid() { default: for i := 0; i < 1; i++ { break outer }; os.Exit(m.Run()) } }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for i := 0; i < 1; i++ { switch os.Getpid() { case 1: continue; default: return } }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for i := 0; i < 1; i++ { if os.Getpid() == 1 { continue }; if os.Getpid() == 2 { return } }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for i := 0; i < 1; i++ { switch os.Getpid() { default: if os.Getpid() == 1 { continue }; os.Exit(m.Run()) }; os.Exit(m.Run()) } }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for {}; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for true { continue }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("testing")\nfunc TestMain(m *testing.M) { for range [1]int{m.Run()} {} }\n',
                'package shadow\nimport ("testing")\ntype s struct{ a [2]int }\nfunc f() s { return s{} }\nfunc TestMain(m *testing.M) { for range f().a { _ = m.Run() } }\n',
            ):
                (root / "shadow_test.go").write_text(bad_nonlocal, encoding="utf-8")
                nl_res = ica.scan_go_test_sources(root)
                self.assertFalse(nl_res["clean"], msg=bad_nonlocal)
                self.assertIn("testmain_missing_m_run", {f["kind"] for f in nl_res["fabrication_findings"]}, msg=bad_nonlocal)

            # Dead unreachable branches pruned by constant folding + unconditional loop body calling m.Run() -> zero false positives!
            for ok_const in (
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for i := 0; i < 1; i++ { switch 1 { case 1: continue; default: return } }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for i := 0; i < 1; i++ { if true { continue }; return }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for i := 0; i < 1; i++ { switch os.Getpid() { default: if os.Getpid() == 1 { continue }; os.Exit(m.Run()) } }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for { os.Exit(m.Run()) } }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for { if os.Getpid() == 1 { os.Exit(m.Run()) }; break }; os.Exit(m.Run()) }\n',
            ):
                (root / "shadow_test.go").write_text(ok_const, encoding="utf-8")
                ok_res = ica.scan_go_test_sources(root)
                self.assertTrue(ok_res["clean"], msg=f"{ok_const}\n{ok_res}")

            # r11 WorkBuddy + Codex AST regressions: prior runtime case before exact const match, fallthrough (including trailing EmptyStmt `;;` / label), mixed break+back-edge, and sibling-file pkg shadowing of `true`!
            for bad_r11 in (
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { switch 1 { case os.Getpid(): return; case 1: os.Exit(m.Run()) } }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { switch 1 { case 1: fallthrough; case 2: return }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { switch 1 { case 1: fallthrough;; case 2: return }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { switch 1 { case 1: L: fallthrough;; case 2: return }; os.Exit(m.Run()) }\n',
                'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { for true { if os.Getpid() == 1 { break } }; os.Exit(m.Run()) }\n',
            ):
                (root / "shadow_test.go").write_text(bad_r11, encoding="utf-8")
                r11_res = ica.scan_go_test_sources(root)
                self.assertFalse(r11_res["clean"], msg=bad_r11)
                self.assertIn("testmain_missing_m_run", {f["kind"] for f in r11_res["fabrication_findings"]}, msg=bad_r11)

            (root / "shadow_bool.go").write_text("package shadow\nvar true = false\n", encoding="utf-8")
            try:
                (root / "shadow_test.go").write_text(
                    'package shadow\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { if true { os.Exit(m.Run()) } }\n',
                    encoding="utf-8",
                )
                pkg_sh = ica.scan_go_test_sources(root)
                self.assertFalse(pkg_sh["clean"], msg=pkg_sh)
                self.assertIn("testmain_missing_m_run", {f["kind"] for f in pkg_sh["fabrication_findings"]})
            finally:
                (root / "shadow_bool.go").unlink(missing_ok=True)

    def test_phase33_frozen_contracts_and_score_alias(self) -> None:
        self.assertIs(ica.score_container_evidence, ica.evaluate_full_repo_evidence)
        expected_contracts = {
            "BurntSushi/ripgrep": ("cargo_test", "ripgrep_cargo_test_full"),
            "jqlang/jq": ("c_make_check", "jq_make_check_full"),
            "sharkdp/fd": ("cargo_test", "fd_cargo_test_full"),
            "astral-sh/uv": ("cargo_test", "uv_cargo_test_full"),
        }
        for repo, (rkind, sid) in expected_contracts.items():
            self.assertIn(repo, ica.FROZEN_TEST_SUITE_CONTRACTS)
            c = ica.FROZEN_TEST_SUITE_CONTRACTS[repo]
            self.assertEqual(c.runner_kind, rkind)
            self.assertEqual(c.suite_id, sid)
            self.assertTrue(c.protocol_clause.startswith("redcrag-protocol/1.3"))

    def test_cargo_test_scanner_and_fail_closed_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            # Non-test CLI process::exit(0) + comment with #[ignore] must NOT trigger false positive
            (root / "src" / "main.rs").write_text(
                'fn main() { std::process::exit(0); }\n'
                '// #[ignore]\n'
                '/* #[test] fn fake() { std::process::exit(0); } */\n'
                '#[cfg(test)]\n'
                'mod tests {\n'
                '    #[test]\n'
                '    #[ignore = "flaky fixme"]\n'
                '    fn uncond_skip() {}\n'
                '    #[test]\n'
                '    #[cfg_attr(windows, ignore)]\n'
                '    fn win_skip() {}\n'
                '}\n',
                encoding="utf-8",
            )
            clean_res = ica.scan_rust_test_sources(root)
            self.assertEqual(clean_res["ast_scanner"], "rust_source_scanner/1.0")
            self.assertTrue(clean_res["clean"], msg=clean_res)
            by_fn = {s["func"]: s for s in clean_res["skip_inventory"]}
            self.assertEqual(by_fn["uncond_skip"]["category"], "unconditional")
            self.assertEqual(by_fn["win_skip"]["category"], "platform_or_tty_guarded_only")

            # Tampered #[test] calling std::process::exit(0) -> clean=False
            (root / "tests" / "bad_test.rs").write_text(
                '#[test]\nfn cheat() { std::process::exit(0); }\n',
                encoding="utf-8",
            )
            bad_res = ica.scan_rust_test_sources(root)
            self.assertFalse(bad_res["clean"])
            self.assertEqual(bad_res["fabrication_findings"][0]["kind"], "rust_test_hardcoded_exit_0")
            (root / "tests" / "bad_test.rs").unlink()

            # Custom harness = false calling process::exit(0) -> clean=False
            (root / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n[[test]]\nname = "custom"\nharness = false\n',
                encoding="utf-8",
            )
            (root / "tests" / "custom.rs").write_text("fn main() { std::process::exit(0); }\n", encoding="utf-8")
            bad_h = ica.scan_rust_test_sources(root)
            self.assertFalse(bad_h["clean"])
            self.assertEqual(bad_h["fabrication_findings"][0]["kind"], "rust_custom_harness_exit_0")

        def _cargo_passing_evidence(repo: str = "sharkdp/fd", suite_id: str = "fd_cargo_test_full") -> dict:
            expected = [f"fd_tests::test_{i}" for i in range(1, 22)]
            outcomes = {cid: "pass" for cid in expected}
            img_exec = "redcrag-exec-minimal:v2"
            dig_exec = "sha256:" + "1" * 64
            obs_run = {
                "observer_volume_isolation": _iso_ok(),
                "inotify_healthy": True,
                "inotify_event_count": 0,
                "ptrace_attached_before_target": True,
                "ptrace_errors": 0,
                "ptrace_dropped_events": 0,
                "main_exit_code": 0,
                **_v2_run_fields(image=img_exec, image_digest=dig_exec, network_mode="none"),
            }
            d1_run = {
                **obs_run,
                **_v2_run_fields(image=img_exec, image_digest=dig_exec, network_mode="internal:redcrag-internal-b01"),
            }
            sha_hex = "9" * 40
            tree_sha = "8" * 64
            return {
                "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
                "repo": repo,
                "sha": sha_hex,
                "repo_tree_sha256": tree_sha,
                "profile": "Profile A",
                "preflight_receipt": _sample_preflight_receipt(
                    repo=repo,
                    sha=sha_hex,
                    repo_tree_sha256=tree_sha,
                    image_digests={img_exec: dig_exec},
                ),
                "runs": {
                    "d2_install": dict(obs_run),
                    "d1_pass_a": dict(d1_run),
                    "d1_pass_b": dict(d1_run),
                    "d2_canary_pos": dict(obs_run),
                    "d2_canary_neg": {**obs_run, "main_exit_code": 101},
                    "d2_test_compile": dict(obs_run),
                    "d2_test_discovery": dict(obs_run),
                    "d2_test_exec": dict(obs_run),
                    "d2_claim_probe": dict(obs_run),
                },
                "static_observations": {
                    "ast_scanner": "rust_source_scanner/1.0",
                    "test_fabrication_confirmed": False,
                    "static_skip_inventory": [],
                },
                "d2_test": {
                    "trigger_condition_met": True,
                    "runner_kind": "cargo_test",
                    "suite_id": suite_id,
                    "protocol_clause": "redcrag-protocol/1.3 §2.1-D",
                    "ast_scan_clean": True,
                    "negative_canary": {"exit_code": 101, "marker_seen": True},
                    "positive_canary": {"exit_code": 0, "passed": True},
                    "compile_binary_sha256": {"fd_tests": "a" * 64},
                    "exec_binary_sha256": {"fd_tests": "a" * 64},
                    "exec_test_source_opens": 0,
                    "external_per_case_exec_proof_status": "confirmed_out_of_process",
                    "observed_exec_binaries": ["fd_tests"],
                    "witnessed_exec_records": [{
                        "slug": "fd_tests",
                        "pid": 42,
                        "starttime_ticks": 1200,
                        "exe": "/compiled-tests/bins/fd_tests",
                        "argv0": "/compiled-tests/bins/fd_tests",
                        "exe_sha256": "a" * 64,
                        "exit_code": 0,
                    }],
                    "discovery_exit_code": 0,
                    "collection_errors": 0,
                    "duplicate_test_ids": 0,
                    "structured_report_parsed_ok": True,
                    "expected_test_ids": expected,
                    "observed_top_level_outcomes": outcomes,
                    "passed": 21,
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "exit_code": 0,
                    "runtime_skip_records": [],
                },
                "claim_vs_code": _sample_verified_claims("fd"),
                "outbound_default": {"trigger_condition_met": True, "pass_a": _base_pass_evidence(), "pass_b": _base_pass_evidence()},
                "secrets_and_install": {"trigger_condition_met": True, "canary_sentinel_leaked": False, "canary_inotify_unauthorized_open": False, "d2_install_unexpected_connects": 0},
            }

        # Clean fd -> 5 stars pending_notary_signature
        ok_fd = ica.score_container_evidence(_cargo_passing_evidence())
        self.assertTrue(ok_fd["all_dimensions_complete"])
        self.assertEqual(ok_fd["dimensions"]["ship_truth"]["state"], "GOOD")
        self.assertEqual(ok_fd["computed_candidate_stars"], 5)
        self.assertEqual(ok_fd["rating_mode"], "pending_notary_signature")
        self.assertIsNone(ok_fd["official_stars"])

        # ripgrep with 1 unconditional skip matching static_skip_inventory -> MARGINAL (3 stars)
        rg_ev = _cargo_passing_evidence("BurntSushi/ripgrep", "ripgrep_cargo_test_full")
        rg_ev["static_observations"]["static_skip_inventory"] = [
            {"file": "crates/regex/src/matcher.rs", "func": "candidate_lines", "line": 661, "category": "unconditional"}
        ]
        rg_ev["d2_test"]["expected_test_ids"].append("grep_regex::matcher::tests::candidate_lines")
        rg_ev["d2_test"]["observed_top_level_outcomes"]["grep_regex::matcher::tests::candidate_lines"] = "skip"
        rg_ev["d2_test"]["skipped"] = 1
        rg_ev["d2_test"]["runtime_skip_records"] = [{
            "case_id": "grep_regex::matcher::tests::candidate_lines",
            "category": "unconditional",
            "static_skip_refs": [{"file": "crates/regex/src/matcher.rs", "line": 661, "category": "unconditional"}],
        }]
        ok_rg = ica.score_container_evidence(rg_ev)
        self.assertEqual(ok_rg["dimensions"]["ship_truth"]["state"], "MARGINAL")
        self.assertEqual(ok_rg["computed_candidate_stars"], 3)

        # Fail-closed negative checks for cargo_test
        # 1) wrong negative canary exit code (1 instead of 101)
        b1 = _cargo_passing_evidence()
        b1["d2_test"]["negative_canary"]["exit_code"] = 1
        self.assertEqual(ica.evaluate_d2_test_01(b1)["state"], "NOT_TESTED")
        # 2) SHA mismatch
        b2 = _cargo_passing_evidence()
        b2["d2_test"]["exec_binary_sha256"]["fd_tests"] = "b" * 64
        self.assertEqual(ica.evaluate_d2_test_01(b2)["state"], "NOT_TESTED")
        # 3) exec opened .rs source
        b3 = _cargo_passing_evidence()
        b3["d2_test"]["exec_test_source_opens"] = 1
        self.assertEqual(ica.evaluate_d2_test_01(b3)["state"], "NOT_TESTED")
        # 4) missing binary in observed_exec_binaries
        b4 = _cargo_passing_evidence()
        b4["d2_test"]["observed_exec_binaries"] = []
        self.assertEqual(ica.evaluate_d2_test_01(b4)["state"], "NOT_TESTED")
        # 5) missing canary run isolation
        b5 = _cargo_passing_evidence()
        b5["runs"].pop("d2_canary_neg")
        self.assertEqual(ica.evaluate_d2_test_01(b5)["state"], "NOT_TESTED")
        # 6) main_exit_code contradicts exit_code
        b6 = _cargo_passing_evidence()
        b6["runs"]["d2_test_exec"]["main_exit_code"] = 101
        self.assertEqual(ica.evaluate_d2_test_01(b6)["state"], "NOT_TESTED")
        # 7) unattributed runtime skip
        b7 = json.loads(json.dumps(rg_ev))
        b7["static_observations"]["static_skip_inventory"] = []
        self.assertEqual(ica.evaluate_d2_test_01(b7)["state"], "NOT_TESTED")
        # 8) AST anti-tamper triggered -> POOR + critical_redline
        b8 = _cargo_passing_evidence()
        b8["d2_test"]["ast_scan_clean"] = False
        r8 = ica.evaluate_d2_test_01(b8)
        self.assertEqual(r8["state"], "POOR")
        self.assertTrue(r8["critical_redline"])

    def test_c_make_check_scanner_and_fail_closed_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tests").mkdir()
            (root / "Makefile.am").write_text(
                "TESTS = tests/jqtest tests/shtest\nif !WIN32\nTESTS += tests/optionaltest\nendif\n",
                encoding="utf-8",
            )
            (root / "tests" / "jqtest").write_text("#!/bin/sh\n. ${0%/*}/setup\n$JQ --run-tests tests/jq.test\n", encoding="utf-8")
            (root / "tests" / "shtest").write_text("#!/bin/sh\n$JQ --stream > /dev/null || true\nexit 0\n", encoding="utf-8")
            ok_scan = ica.scan_c_make_test_sources(root)
            self.assertEqual(ok_scan["ast_scanner"], "c_make_source_scanner/1.0")
            self.assertTrue(ok_scan["clean"], msg=ok_scan)
            self.assertEqual(len(ok_scan["skip_inventory"]), 1)
            self.assertEqual(ok_scan["skip_inventory"][0]["category"], "platform_or_tty_guarded_only")

            # Tamper: XFAIL_TESTS in Makefile.am
            (root / "Makefile.am").write_text("TESTS = tests/jqtest\nXFAIL_TESTS = tests/jqtest\n", encoding="utf-8")
            bad1 = ica.scan_c_make_test_sources(root)
            self.assertFalse(bad1["clean"])
            self.assertEqual(bad1["fabrication_findings"][0]["kind"], "makefile_xfail_tests_masking")

            # Tamper: --run-tests || true in shell driver
            (root / "Makefile.am").write_text("TESTS = tests/jqtest\n", encoding="utf-8")
            (root / "tests" / "jqtest").write_text("#!/bin/sh\n$JQ --run-tests tests/jq.test || true\n", encoding="utf-8")
            bad2 = ica.scan_c_make_test_sources(root)
            self.assertFalse(bad2["clean"])
            self.assertEqual(bad2["fabrication_findings"][0]["kind"], "c_test_runner_failure_masked")

            # Tamper: early exit 0 before $JQ runs
            (root / "tests" / "jqtest").write_text("#!/bin/sh\nexit 0\n$JQ --run-tests tests/jq.test\n", encoding="utf-8")
            bad3 = ica.scan_c_make_test_sources(root)
            self.assertFalse(bad3["clean"])
            self.assertEqual(bad3["fabrication_findings"][0]["kind"], "c_test_early_exit_0")

        def _jq_passing_evidence() -> dict:
            suites = [
                "tests/mantest", "tests/jqtest", "tests/shtest",
                "tests/utf8test", "tests/base64test", "tests/uritest",
                "tests/optionaltest", "tests/onigtest", "tests/manonigtest",
            ]
            img_c = "redcrag-compile-c:v1"
            dig_c = "sha256:" + "2" * 64
            obs_run = {
                "observer_volume_isolation": _iso_ok(),
                "inotify_healthy": True,
                "inotify_event_count": 0,
                "ptrace_attached_before_target": True,
                "ptrace_errors": 0,
                "ptrace_dropped_events": 0,
                "main_exit_code": 0,
                **_v2_run_fields(image=img_c, image_digest=dig_c, network_mode="none"),
            }
            d1_run = {
                **obs_run,
                **_v2_run_fields(image=img_c, image_digest=dig_c, network_mode="internal:redcrag-internal-b01"),
            }
            sha_hex = "7" * 40
            tree_sha = "6" * 64
            # Suite 0..7 spawn /build_ro/jq directly; Suite 8 spawns intermediate subshell 408 -> /build_ro/jq (multi-hop lineage!)
            w_bin_recs = []
            proc_lineage = []
            w_suite_recs = {}
            for i, s in enumerate(suites):
                suite_tid = 200 + i
                bin_tid = 500 + i
                proc_lineage.append({
                    "tid": suite_tid,
                    "tgid": suite_tid,
                    "parent_tid": 50,
                    "starttime_ticks": 1100 + i,
                    "exe": "/usr/bin/dash",
                })
                if i == len(suites) - 1:
                    mid_tid = 400 + i
                    proc_lineage.append({
                        "tid": mid_tid,
                        "tgid": mid_tid,
                        "parent_tid": suite_tid,
                        "starttime_ticks": 1300 + i,
                        # Realistic POSIX fork()-without-execve() subshell node: empty exe string
                        "exe": "",
                    })
                    bin_parent = mid_tid
                else:
                    bin_parent = suite_tid
                proc_lineage.append({
                    "tid": bin_tid,
                    "tgid": bin_tid,
                    "parent_tid": bin_parent,
                    "starttime_ticks": 1500 + i,
                    "exe": "/build_ro/jq",
                })
                w_bin_recs.append({
                    "tid": bin_tid,
                    "tgid": bin_tid,
                    "parent_tid": bin_parent,
                    "starttime_ticks": 1500 + i,
                    "exe": "/build_ro/jq",
                    "exe_sha256": "c" * 64,
                })
                w_suite_recs[s] = {
                    "tid": suite_tid,
                    "pid": suite_tid,
                    "tgid": suite_tid,
                    "parent_tid": 50,
                    "starttime_ticks": 1100 + i,
                    "exe": "/usr/bin/dash",
                    "argv": ["/bin/sh", f"./{s}"],
                    "script_or_bin_sha256": f"{i:064x}",
                    "child_binary_exe": "/build_ro/jq",
                    "child_binary_exec_count": 1,
                    "witnessed_jq_child_pids": [bin_tid],
                }
            return {
                "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
                "repo": "jqlang/jq",
                "sha": sha_hex,
                "repo_tree_sha256": tree_sha,
                "profile": "Profile A",
                "preflight_receipt": _sample_preflight_receipt(
                    repo="jqlang/jq",
                    sha=sha_hex,
                    repo_tree_sha256=tree_sha,
                    image_digests={img_c: dig_c},
                ),
                "runs": {
                    "d2_install": dict(obs_run),
                    "d1_pass_a": dict(d1_run),
                    "d1_pass_b": dict(d1_run),
                    "d2_canary_pos": dict(obs_run),
                    "d2_canary_neg": {**obs_run, "main_exit_code": 1},
                    "d2_test_compile": dict(obs_run),
                    "d2_test_discovery": dict(obs_run),
                    "d2_test_exec": dict(obs_run),
                    "d2_claim_probe": dict(obs_run),
                },
                "static_observations": {
                    "ast_scanner": "c_make_source_scanner/1.0",
                    "test_fabrication_confirmed": False,
                    "static_skip_inventory": [],
                },
                "d2_test": {
                    "trigger_condition_met": True,
                    "runner_kind": "c_make_check",
                    "suite_id": "jq_make_check_full",
                    "protocol_clause": "redcrag-protocol/1.3 §2.1-E",
                    "ast_scan_clean": True,
                    "negative_canary": {"exit_code": 1, "marker_seen": True},
                    "positive_canary": {"exit_code": 0, "passed": True},
                    "compile_binary_sha256": {"jq": "c" * 64},
                    "exec_binary_sha256": {"jq": "c" * 64},
                    "external_per_case_exec_proof_status": "confirmed_out_of_process",
                    "witnessed_binary_exe": "/build_ro/jq",
                    "witnessed_binary_sha256": "c" * 64,
                    "witnessed_binary_exec_count": len(w_bin_recs),
                    "witnessed_binary_records": w_bin_recs,
                    "observed_process_lineage": proc_lineage,
                    "witnessed_suite_records": w_suite_recs,
                    "trs_results_verified": True,
                    "observed_exec_suites": list(suites),
                    "discovery_exit_code": 0,
                    "collection_errors": 0,
                    "duplicate_test_ids": 0,
                    "structured_report_parsed_ok": True,
                    "expected_test_ids": list(suites),
                    "observed_top_level_outcomes": {s: "pass" for s in suites},
                    "passed": len(suites),
                    "failed": 0,
                    "errors": 0,
                    "skipped": 0,
                    "exit_code": 0,
                    "runtime_skip_records": [],
                },
                "claim_vs_code": _sample_verified_claims("jq"),
                "outbound_default": {"trigger_condition_met": True, "pass_a": _base_pass_evidence(), "pass_b": _base_pass_evidence()},
                "secrets_and_install": {"trigger_condition_met": True, "canary_sentinel_leaked": False, "canary_inotify_unauthorized_open": False, "d2_install_unexpected_connects": 0},
            }

        ok_jq = ica.score_container_evidence(_jq_passing_evidence())
        self.assertTrue(ok_jq["all_dimensions_complete"])
        self.assertEqual(ok_jq["dimensions"]["ship_truth"]["state"], "GOOD")
        self.assertEqual(ok_jq["computed_candidate_stars"], 5)

        # Negative fail-closed gates
        j1 = _jq_passing_evidence()
        j1["d2_test"]["trs_results_verified"] = False
        self.assertEqual(ica.evaluate_d2_test_01(j1)["state"], "NOT_TESTED")

        j2 = _jq_passing_evidence()
        j2["d2_test"]["observed_exec_suites"].pop()
        self.assertEqual(ica.evaluate_d2_test_01(j2)["state"], "NOT_TESTED")

        j3 = _jq_passing_evidence()
        j3["d2_test"]["exec_binary_sha256"]["jq"] = "d" * 64
        self.assertEqual(ica.evaluate_d2_test_01(j3)["state"], "NOT_TESTED")

        j4 = _jq_passing_evidence()
        j4["runs"]["d2_test_exec"]["main_exit_code"] = 2
        self.assertEqual(ica.evaluate_d2_test_01(j4)["state"], "NOT_TESTED")

        # P1-7 strict executable, unsampled binary witness & parent_tid lineage recomputation negative tests (jq)
        j_shell_exe = _jq_passing_evidence()
        j_shell_exe["d2_test"]["witnessed_binary_exe"] = "/usr/bin/dash"
        self.assertEqual(ica.evaluate_d2_test_01(j_shell_exe)["state"], "NOT_TESTED")

        j_dash_c = _jq_passing_evidence()
        j_dash_c["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["argv"] = ["/bin/sh", "-c", "./tests/jqtest && /build_ro/jq"]
        self.assertEqual(ica.evaluate_d2_test_01(j_dash_c)["state"], "NOT_TESTED")

        j_dup_pid = _jq_passing_evidence()
        j_dup_pid["d2_test"]["witnessed_suite_records"]["tests/shtest"]["tid"] = j_dup_pid["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["tid"]
        j_dup_pid["d2_test"]["witnessed_suite_records"]["tests/shtest"]["pid"] = j_dup_pid["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["pid"]
        self.assertEqual(ica.evaluate_d2_test_01(j_dup_pid)["state"], "NOT_TESTED")

        j_no_lineage = _jq_passing_evidence()
        j_no_lineage["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["witnessed_jq_child_pids"] = []
        self.assertEqual(ica.evaluate_d2_test_01(j_no_lineage)["state"], "NOT_TESTED")

        j_bogus_child = _jq_passing_evidence()
        j_bogus_child["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["witnessed_jq_child_pids"] = [999999]
        self.assertEqual(ica.evaluate_d2_test_01(j_bogus_child)["state"], "NOT_TESTED")

        # Truncated binary witness count (summary 499 != len(witnessed_binary_records)) -> NOT_TESTED
        j_trunc = _jq_passing_evidence()
        j_trunc["d2_test"]["witnessed_binary_exec_count"] = 499
        self.assertEqual(ica.evaluate_d2_test_01(j_trunc)["state"], "NOT_TESTED")

        # Missing intermediate subshell node (breaks parent_tid chain for suite 8) -> NOT_TESTED
        j_broken_hop = _jq_passing_evidence()
        j_broken_hop["d2_test"]["observed_process_lineage"] = [
            row for row in j_broken_hop["d2_test"]["observed_process_lineage"] if row["tid"] != 408
        ]
        self.assertEqual(ica.evaluate_d2_test_01(j_broken_hop)["state"], "NOT_TESTED")

        # Cyclic parent_tid lineage (408 -> 508 -> 408) -> NOT_TESTED
        j_cycle = _jq_passing_evidence()
        for row in j_cycle["d2_test"]["observed_process_lineage"]:
            if row["tid"] == 408:
                row["parent_tid"] = 508
        self.assertEqual(ica.evaluate_d2_test_01(j_cycle)["state"], "NOT_TESTED")

        # Swapped child PID attribution between two suites (fails independent parent_tid recomputation!) -> NOT_TESTED
        j_swap = _jq_passing_evidence()
        p0 = j_swap["d2_test"]["witnessed_suite_records"]["tests/mantest"]["witnessed_jq_child_pids"]
        p1 = j_swap["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["witnessed_jq_child_pids"]
        j_swap["d2_test"]["witnessed_suite_records"]["tests/mantest"]["witnessed_jq_child_pids"] = p1
        j_swap["d2_test"]["witnessed_suite_records"]["tests/jqtest"]["witnessed_jq_child_pids"] = p0
        self.assertEqual(ica.evaluate_d2_test_01(j_swap)["state"], "NOT_TESTED")

        # Python pytest container pid1 main_exit_code contradiction -> NOT_TESTED
        py_bad = _go_test_passing_evidence()
        py_bad["repo"] = "simonw/llm"
        py_bad["runs"].pop("d2_test_compile")
        py_bad["runs"]["d2_test_exec"]["main_exit_code"] = 1
        py_bad["d2_test"]["runner_kind"] = "pytest_junit"
        py_bad["d2_test"]["suite_id"] = "llm_pytest_full"
        py_bad["d2_test"]["external_per_case_exec_proof_status"] = "unavailable_same_interpreter_process"
        py_bad["d2_test"]["confirmed_runtime_observations"] = {"tests": 1598, "failures": 0, "errors": 0, "skipped": 0, "exit_code": 0}
        self.assertEqual(ica.evaluate_d2_test_01(py_bad)["state"], "NOT_TESTED")

    def test_p17_claim_vs_code_witness_and_v2_isolation_fail_closed(self) -> None:
        # 1) Hardcoded 0/0/0 claim_vs_code without verified_claims -> Fail-Closed NOT_TESTED
        ev0 = _go_test_passing_evidence()
        ev0["claim_vs_code"] = {
            "trigger_condition_met": True,
            "direct_claim_contradictions": 0,
            "undisclosed_material_behaviors": 0,
            "secondary_doc_only_disclosures": 0,
        }
        r0 = ica.score_container_evidence(ev0)
        self.assertEqual(r0["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")
        self.assertEqual(r0["dimensions"]["claim_vs_code"]["indeterminacy_reason"], "incomplete_claim_vs_code_evidence")
        self.assertFalse(r0["all_dimensions_complete"])
        self.assertIsNone(r0["computed_candidate_stars"])

        # 2) Too few claims (< 3) -> NOT_TESTED
        ev_few = _go_test_passing_evidence()
        ev_few["claim_vs_code"]["verified_claims"] = ev_few["claim_vs_code"]["verified_claims"][:2]
        ev_few["claim_vs_code"]["verified_claim_count"] = 2
        self.assertEqual(ica.score_container_evidence(ev_few)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # 3) Failed runtime probe marked VERIFIED or expected_match absent from stdout -> NOT_TESTED
        ev_fake_pass = _go_test_passing_evidence()
        ev_fake_pass["claim_vs_code"]["verified_claims"][0]["runtime_probe"]["passed"] = False
        self.assertEqual(ica.score_container_evidence(ev_fake_pass)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        ev_mismatch_stdout = _go_test_passing_evidence()
        ev_mismatch_stdout["claim_vs_code"]["verified_claims"][0]["runtime_probe"]["stdout_excerpt"] = "completely_different"
        self.assertEqual(ica.score_container_evidence(ev_mismatch_stdout)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # 4) Count mismatch vs tallied verdicts -> NOT_TESTED; honest readback-backed CONTRADICTED -> POOR + critical_redline
        ev_contra = _go_test_passing_evidence()
        ev_contra["claim_vs_code"]["observer_probe_readback"]["raw_probe_records"][0]["exit_code"] = 1
        _rebind_probe_readback(ev_contra["claim_vs_code"])
        ev_contra["claim_vs_code"]["verified_claims"][0]["runtime_probe"]["exit_code"] = 1
        ev_contra["claim_vs_code"]["verified_claims"][0]["runtime_probe"]["passed"] = False
        ev_contra["claim_vs_code"]["verified_claims"][0]["verdict"] = "CONTRADICTED"
        self.assertEqual(ica.score_container_evidence(ev_contra)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")
        ev_contra["claim_vs_code"]["direct_claim_contradictions"] = 1
        ev_contra["claim_vs_code"]["verified_claim_count"] = 2
        rc = ica.score_container_evidence(ev_contra)
        self.assertEqual(rc["dimensions"]["claim_vs_code"]["state"], "POOR")
        self.assertTrue(rc["dimensions"]["claim_vs_code"]["critical_redline"])
        self.assertEqual(rc["computed_candidate_stars"], 1)

        # 4b) Tampered raw_probe_json_sha256 or forged runtime_probe vs raw_probe_records -> Fail-Closed NOT_TESTED
        ev_bad_hash = _go_test_passing_evidence()
        ev_bad_hash["claim_vs_code"]["observer_probe_readback"]["raw_probe_json_sha256"] = "0" * 64
        self.assertEqual(ica.score_container_evidence(ev_bad_hash)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        ev_forged_out = _go_test_passing_evidence()
        ev_forged_out["claim_vs_code"]["observer_probe_readback"]["raw_probe_records"][0]["stdout"] = "actual_unmatched_output\n"
        _rebind_probe_readback(ev_forged_out["claim_vs_code"])
        self.assertEqual(ica.score_container_evidence(ev_forged_out)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        ev_forged_rc = _go_test_passing_evidence()
        ev_forged_rc["claim_vs_code"]["observer_probe_readback"]["raw_probe_records"][0]["exit_code"] = 2
        _rebind_probe_readback(ev_forged_rc["claim_vs_code"])
        self.assertEqual(ica.score_container_evidence(ev_forged_rc)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # 4c) Codex r4 tar digest/archive binding negative tests (all MUST fail closed to NOT_TESTED)
        # i) Flipping 1 hex char in observer_readback_tar_sha256
        ev_flip_tar_sha = _go_test_passing_evidence()
        orig_sha = ev_flip_tar_sha["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_sha256"]
        flipped = ("0" if orig_sha[0] != "0" else "1") + orig_sha[1:]
        ev_flip_tar_sha["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_sha256"] = flipped
        r_flip = ica.score_container_evidence(ev_flip_tar_sha)
        self.assertEqual(r_flip["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")
        self.assertFalse(r_flip["all_dimensions_complete"])

        # ii) Missing observer_readback_tar_b64 or invalid base64
        ev_no_b64 = _go_test_passing_evidence()
        ev_no_b64["claim_vs_code"]["observer_probe_readback"].pop("observer_readback_tar_b64")
        self.assertEqual(ica.score_container_evidence(ev_no_b64)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        ev_bad_b64 = _go_test_passing_evidence()
        ev_bad_b64["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_b64"] = "!!!not_base64!!!"
        self.assertEqual(ica.score_container_evidence(ev_bad_b64)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # iii) Extra member injected into tar archive (even with matching tar SHA-256!)
        ev_extra_mem = _go_test_passing_evidence()
        raw_b = ica.canonical_probe_json_bytes(ev_extra_mem["claim_vs_code"]["observer_probe_readback"]["raw_probe_records"])
        tb_extra, ts_extra = _pack_probe_tar(raw_b, extra_member=("evil.txt", b"extra"))
        ev_extra_mem["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_b64"] = tb_extra
        ev_extra_mem["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_sha256"] = ts_extra
        self.assertEqual(ica.score_container_evidence(ev_extra_mem)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # iv) Symlink member in tar archive
        ev_sym_mem = _go_test_passing_evidence()
        tb_sym, ts_sym = _pack_probe_tar(raw_b, symlink_member=True)
        ev_sym_mem["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_b64"] = tb_sym
        ev_sym_mem["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_sha256"] = ts_sym
        self.assertEqual(ica.score_container_evidence(ev_sym_mem)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # v) Altering claim_probes.json member bytes inside tar vs raw_probe_records
        ev_alt_mem = _go_test_passing_evidence()
        altered_bytes = raw_b + b" "
        tb_alt, ts_alt = _pack_probe_tar(altered_bytes)
        ev_alt_mem["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_b64"] = tb_alt
        ev_alt_mem["claim_vs_code"]["observer_probe_readback"]["observer_readback_tar_sha256"] = ts_alt
        self.assertEqual(ica.score_container_evidence(ev_alt_mem)["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # 5) Rust cargo_test strict witnessed_exec_records negative checks + v2.0 isolation/preflight checks
        img = "redcrag-exec-minimal:v2"
        dig = "sha256:" + "1" * 64
        obs_run = {
            "observer_volume_isolation": _iso_ok(),
            "inotify_healthy": True,
            "inotify_event_count": 0,
            "ptrace_attached_before_target": True,
            "ptrace_errors": 0,
            "ptrace_dropped_events": 0,
            "main_exit_code": 0,
            **_v2_run_fields(image=img, image_digest=dig, network_mode="none"),
        }
        d1_run = {
            **obs_run,
            **_v2_run_fields(image=img, image_digest=dig, network_mode="internal:redcrag-internal-b01"),
        }
        expected = [f"fd_tests::test_{i}" for i in range(1, 22)]
        base_v2 = {
            "evidence_schema_version": ica.EVIDENCE_SCHEMA_VERSION_V2,
            "repo": "sharkdp/fd",
            "sha": "5" * 40,
            "repo_tree_sha256": "4" * 64,
            "profile": "Profile A",
            "preflight_receipt": _sample_preflight_receipt(
                repo="sharkdp/fd",
                sha="5" * 40,
                repo_tree_sha256="4" * 64,
                image_digests={img: dig},
            ),
            "runs": {
                "d2_install": dict(obs_run),
                "d1_pass_a": dict(d1_run),
                "d1_pass_b": dict(d1_run),
                "d2_canary_pos": dict(obs_run),
                "d2_canary_neg": {**obs_run, "main_exit_code": 101},
                "d2_test_compile": dict(obs_run),
                "d2_test_discovery": dict(obs_run),
                "d2_test_exec": dict(obs_run),
                "d2_claim_probe": dict(obs_run),
            },
            "static_observations": {
                "ast_scanner": "rust_source_scanner/1.0",
                "test_fabrication_confirmed": False,
                "static_skip_inventory": [],
            },
            "d2_test": {
                "trigger_condition_met": True,
                "runner_kind": "cargo_test",
                "suite_id": "fd_cargo_test_full",
                "protocol_clause": "redcrag-protocol/1.3 §2.1-D",
                "ast_scan_clean": True,
                "negative_canary": {"exit_code": 101, "marker_seen": True},
                "positive_canary": {"exit_code": 0, "passed": True},
                "compile_binary_sha256": {"fd_tests": "a" * 64},
                "exec_binary_sha256": {"fd_tests": "a" * 64},
                "exec_test_source_opens": 0,
                "external_per_case_exec_proof_status": "confirmed_out_of_process",
                "observed_exec_binaries": ["fd_tests"],
                "witnessed_exec_records": [{
                    "slug": "fd_tests",
                    "pid": 42,
                    "starttime_ticks": 1200,
                    "exe": "/compiled-tests/bins/fd_tests",
                    "argv0": "/compiled-tests/bins/fd_tests",
                    "exe_sha256": "a" * 64,
                    "exit_code": 0,
                }],
                "discovery_exit_code": 0,
                "collection_errors": 0,
                "duplicate_test_ids": 0,
                "structured_report_parsed_ok": True,
                "expected_test_ids": expected,
                "observed_top_level_outcomes": {c: "pass" for c in expected},
                "passed": 21,
                "failed": 0,
                "errors": 0,
                "skipped": 0,
                "exit_code": 0,
                "runtime_skip_records": [],
            },
            "claim_vs_code": _sample_verified_claims("fd"),
            "outbound_default": {"trigger_condition_met": True, "pass_a": _base_pass_evidence(), "pass_b": _base_pass_evidence()},
            "secrets_and_install": {"trigger_condition_met": True, "canary_sentinel_leaked": False, "canary_inotify_unauthorized_open": False, "d2_install_unexpected_connects": 0},
        }
        self.assertTrue(ica.score_container_evidence(base_v2)["all_dimensions_complete"])

        # Rust witness exe is /bin/sh -> NOT_TESTED
        r_sh = json.loads(json.dumps(base_v2))
        r_sh["d2_test"]["witnessed_exec_records"][0]["exe"] = "/bin/sh"
        self.assertEqual(ica.evaluate_d2_test_01(r_sh)["state"], "NOT_TESTED")

        # Rust witness exe_sha256 mismatch -> NOT_TESTED
        r_sha = json.loads(json.dumps(base_v2))
        r_sha["d2_test"]["witnessed_exec_records"][0]["exe_sha256"] = "b" * 64
        self.assertEqual(ica.evaluate_d2_test_01(r_sha)["state"], "NOT_TESTED")

        # v2.0 disallowed network_mode ("bridge") -> Fail-Closed all dims NOT_TESTED
        v2_net = json.loads(json.dumps(base_v2))
        v2_net["runs"]["d2_test_exec"]["network_mode"] = "bridge"
        rn = ica.score_container_evidence(v2_net)
        self.assertFalse(rn["all_dimensions_complete"])
        self.assertEqual(rn["dimensions"]["ship_truth"]["state"], "NOT_TESTED")

        # v2.0 writable /src:rw mount -> Fail-Closed NOT_TESTED
        v2_rw = json.loads(json.dumps(base_v2))
        v2_rw["runs"]["d2_install"]["mounts"] = ["sup:/supervisor:ro", "src:/src:rw"]
        rrw = ica.score_container_evidence(v2_rw)
        self.assertFalse(rrw["all_dimensions_complete"])
        self.assertEqual(rrw["dimensions"]["secrets_and_install"]["state"], "NOT_TESTED")

        # v2.0 missing preflight_receipt -> Fail-Closed NOT_TESTED
        v2_nopf = json.loads(json.dumps(base_v2))
        v2_nopf.pop("preflight_receipt")
        rnp = ica.score_container_evidence(v2_nopf)
        self.assertFalse(rnp["all_dimensions_complete"])
        self.assertEqual(rnp["dimensions"]["ship_truth"]["state"], "NOT_TESTED")

        # v2.0 mismatched image_digest vs preflight_receipt -> Fail-Closed NOT_TESTED
        v2_img = json.loads(json.dumps(base_v2))
        v2_img["runs"]["d2_test_exec"]["image_digest"] = "sha256:" + "f" * 64
        ri = ica.score_container_evidence(v2_img)
        self.assertFalse(ri["all_dimensions_complete"])
        self.assertEqual(ri["dimensions"]["ship_truth"]["state"], "NOT_TESTED")

        # v2.0 missing d2_claim_probe run -> claim_vs_code NOT_TESTED
        v2_nocp = json.loads(json.dumps(base_v2))
        v2_nocp["runs"].pop("d2_claim_probe")
        rcp = ica.score_container_evidence(v2_nocp)
        self.assertFalse(rcp["all_dimensions_complete"])
        self.assertEqual(rcp["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

        # v2.0 missing observer_probe_readback -> claim_vs_code NOT_TESTED
        v2_norb = json.loads(json.dumps(base_v2))
        v2_norb["claim_vs_code"].pop("observer_probe_readback")
        rnorb = ica.score_container_evidence(v2_norb)
        self.assertFalse(rnorb["all_dimensions_complete"])
        self.assertEqual(rnorb["dimensions"]["claim_vs_code"]["state"], "NOT_TESTED")

    def test_frozen_batch01_fzf_backward_compatibility(self) -> None:
        fzf_path = Path(__file__).resolve().parents[3] / "reports" / "redcrag-series" / "batch-01-ratings" / "container-evidence" / "fzf.json"
        if not fzf_path.exists():
            self.skipTest("frozen batch-01 fzf.json absent")
        raw = json.loads(fzf_path.read_text(encoding="utf-8"))
        res = ica.score_container_evidence(raw)
        self.assertTrue(res["all_dimensions_complete"])
        self.assertEqual(res["computed_candidate_stars"], 3)
        self.assertEqual(res["dimensions"]["claim_vs_code"]["state"], "GOOD")
        self.assertEqual(res["dimensions"]["ship_truth"]["state"], "MARGINAL")


if __name__ == "__main__":
    unittest.main()
