#!/usr/bin/env python3
"""Unit & regression suite for RedCrag Protocol v1.2 isolated container verifier & fixtures."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import isolated_container_audit as ica


def _iso_ok() -> dict:
    return {
        "target_has_zero_observer_mount": True,
        "target_mountinfo_clean": True,
        "target_uid10001_probe_errno": "ENOENT",
        "observer_stat_mode": "0700",
        "observer_stat_uid": 10002,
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
        "claim_vs_code": {"trigger_condition_met": True, "direct_claim_contradictions": 0, "undisclosed_material_behaviors": 0, "secondary_doc_only_disclosures": 0},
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


if __name__ == "__main__":
    unittest.main()
