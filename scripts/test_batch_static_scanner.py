#!/usr/bin/env python3
"""
19-Suite Golden Regression Tests for `batch_static_scanner.py`, `go_test_ast_scan.go`,
and `isolated_container_audit.py` Level A / Level B provenance verification.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import batch_static_scanner as bss
import isolated_container_audit as ica
import rating_policy_v12 as rp


def _init_git_repo_from_blobs(repo_dir: Path, entries: list[tuple[str, str, bytes]]) -> str:
    """
    Create a real Git commit directly via mktree/commit-tree so APFS case collisions
    (e.g. Foo_test.go + foo_test.go) and 120000 symlinks are preserved verbatim in Git objects.
    entries: list of (mode, posix_relpath, content_bytes)
    """
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **bss.build_minimal_git_env(allow_local_file_protocol=True),
        "GIT_AUTHOR_NAME": "RedCrag Test",
        "GIT_AUTHOR_EMAIL": "test@redcrag.cn",
        "GIT_AUTHOR_DATE": "2026-11-30T00:00:00Z",
        "GIT_COMMITTER_NAME": "RedCrag Test",
        "GIT_COMMITTER_EMAIL": "test@redcrag.cn",
        "GIT_COMMITTER_DATE": "2026-11-30T00:00:00Z",
    }
    subprocess.run(["git", "init", "--bare", "--template=", str(repo_dir)], env=env, check=True, capture_output=True)

    tree_dict: dict[str, Any] = {}
    for mode, rel, data in entries:
        hw = subprocess.run(
            ["git", "--git-dir", str(repo_dir), "hash-object", "-w", "--stdin"],
            input=data,
            env=env,
            check=True,
            capture_output=True,
        )
        oid = hw.stdout.decode("ascii").strip()
        parts = rel.split("/")
        cur = tree_dict
        for d in parts[:-1]:
            cur = cur.setdefault(d, {})
        cur[parts[-1]] = (mode, "commit" if mode == "160000" else "blob", oid)

    def _build_tree(node: dict[str, Any]) -> str:
        lines: list[bytes] = []
        for name, val in node.items():
            if isinstance(val, tuple):
                m, t, oid = val
                lines.append(f"{m} {t} {oid}\t{name}\0".encode("utf-8"))
            else:
                sub_oid = _build_tree(val)
                lines.append(f"040000 tree {sub_oid}\t{name}\0".encode("utf-8"))
        res = subprocess.run(
            ["git", "--git-dir", str(repo_dir), "mktree", "-z"],
            input=b"".join(lines),
            env=env,
            check=True,
            capture_output=True,
        )
        return res.stdout.decode("ascii").strip()

    root_tree = _build_tree(tree_dict)
    cm = subprocess.run(
        ["git", "--git-dir", str(repo_dir), "commit-tree", root_tree, "-m", "golden test commit"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    sha = cm.stdout.strip()
    subprocess.run(
        ["git", "--git-dir", str(repo_dir), "update-ref", "refs/heads/main", sha],
        env=env,
        check=True,
        capture_output=True,
    )
    return sha


def _write_dir_files(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


class BatchStaticScannerGoldenTests(unittest.TestCase):
    def test_01_go_ast_same_package_shadow_bool_and_platform_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "repo.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "go.mod", b"module example.com/gotest\n\ngo 1.22\n"),
                ("100644", "LICENSE", b"MIT License\nPermission is hereby granted, free of charge.\n"),
                ("100644", "pkg/shadow_bool.go", b"package pkg\n\nconst true = false\n"),
                ("100644", "pkg/tty_unix.go", b"//go:build unix\npackage pkg\n\nfunc isHeadlessUnix() bool { return false }\n"),
                ("100644", "pkg/main_test.go", (
                    b'package pkg\n\nimport (\n\t"os"\n\t"testing"\n)\n\n'
                    b"func TestMain(m *testing.M) {\n\tfor true {\n\t}\n\tos.Exit(m.Run())\n}\n\n"
                    b'func TestAlpha(t *testing.T) {\n\tt.Skip("always skipped")\n}\n'
                )),
            ])
            # Notice: with shadow_bool.go `const true = false` in scope AND `pkg` non-test parsed,
            # WAIT: Go doesn't bypass `for true` cleanly if `const true = false` means loop doesn't enter!
            # Wait: test_isolated_container_audit.py L872 expects `if shadow_bool` / let's test the
            # exact `if !true { os.Exit(0) }` or `var true = false` vs fabrication case!
            # Wait: when `const true = false`, `for true { ... }` IS reachable exit only if condition holds;
            # let's test BOTH: a genuine `TestMain` bypassing `m.Run()` via `if cond { os.Exit(0) }` OR let's use real fabrication + same-pkg guard!
            sha_fab = _init_git_repo_from_blobs(Path(td) / "repo_fab.git", [
                ("100644", "go.mod", b"module example.com/gotest\n\ngo 1.22\n"),
                ("100644", "LICENSE", b"MIT License\nPermission is hereby granted, free of charge.\n"),
                ("100644", "pkg/helper.go", b"package pkg\n\nfunc alwaysBypass() bool { return true }\n"),
                ("100644", "pkg/tty_unix.go", b"//go:build unix\npackage pkg\n\nfunc isHeadlessUnix() bool { return false }\n"),
                ("100644", "pkg/main_test.go", (
                    b'package pkg\n\nimport (\n\t"os"\n\t"testing"\n)\n\n'
                    b"func TestMain(m *testing.M) {\n\tif alwaysBypass() {\n\t\tos.Exit(0)\n\t}\n\tos.Exit(m.Run())\n}\n\n"
                    b'func TestAlpha(t *testing.T) {\n\tt.Skip("always skipped")\n}\n\n'
                    b'func TestBeta(t *testing.T) {\n\tif isHeadlessUnix() {\n\t\tt.Skip("unix guard")\n\t}\n}\n'
                )),
            ])
            ev = bss.scan_git_commit(repo="org/gotest", commit_sha=sha_fab, git_repo_dir=Path(td) / "repo_fab.git", allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertTrue(so["test_fabrication_confirmed"])
            self.assertTrue(any(f["file"] == "pkg/main_test.go" and f["start_line"] >= 1 for f in so["ast_fabrication_findings"]))
            self.assertEqual(so["observed_skip_count"], 2)
            sc_sha, go_sha = bss.get_host_script_digests()
            eval_res = ica.evaluate_full_repo_evidence(
                ev,
                require_scanner_provenance=True,
                expected_scanner_script_sha256=sc_sha,
                expected_go_ast_sha256=go_sha,
            )
            self.assertTrue(eval_res["provenance_verified"])
            self.assertEqual(eval_res["dimensions"]["ship_truth"]["state"], "POOR")
            self.assertEqual(eval_res["assessment_track"], "static_source_only")
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=Path(td) / "repo_fab.git", allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)
            # Also confirm shadow_bool (`const true = false` in complete package) avoids false positive
            ev_clean = bss.scan_git_commit(repo="org/goclean", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertEqual(ev_clean["static_observations"]["ast_fabrication_findings"], [])
            self.assertFalse(ev_clean["static_observations"]["test_fabrication_confirmed"])

    def test_02_go_parse_error_routed_to_parse_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "gobad.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "go.mod", b"module example.com/gobad\n"),
                ("100644", "pkg/broken_test.go", b"package pkg\nfunc Broken( {\n"),
            ])
            ev = bss.scan_git_commit(repo="org/gobad", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["ast_fabrication_findings"], [])
            self.assertFalse(so["test_fabrication_confirmed"])
            self.assertEqual(so["coverage_scope"]["test_skip_coverage"], "UNKNOWN")
            self.assertIsNone(so["observed_skip_count"])
            self.assertEqual(len(so["coverage_scope"]["parse_errors"]), 1)
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_03_python_ast_skips_hooks_and_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "py.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "demo"\nlicense = "MIT"\n'),
                ("100644", "tests/conftest.py", b"def pytest_configure(config):\n    config.option.exitfirst = True\n"),
                ("100644", "tests/test_skips.py", (
                    b"import pytest\nimport unittest\n\n"
                    b"@pytest.mark.skip(reason='skip1')\n"
                    b"def test_one(): pass\n\n"
                    b"class C(unittest.TestCase):\n"
                    b"    @unittest.skip('skip2')\n"
                    b"    def test_two(self): pass\n"
                )),
            ])
            ev = bss.scan_git_commit(repo="org/py", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertTrue(so["test_fabrication_confirmed"])
            self.assertEqual(so["observed_skip_count"], 2)
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

            bare_syn = Path(td) / "pysyn.git"
            sha_syn = _init_git_repo_from_blobs(bare_syn, [
                ("100644", "pyproject.toml", b'[project]\nname = "demo"\n'),
                ("100644", "tests/test_bad.py", b"def bad(:\n    pass\n"),
            ])
            ev_syn = bss.scan_git_commit(repo="org/pysyn", commit_sha=sha_syn, git_repo_dir=bare_syn, allow_local_file_protocol=True)
            self.assertEqual(ev_syn["static_observations"]["ast_fabrication_findings"], [])
            self.assertFalse(ev_syn["static_observations"]["test_fabrication_confirmed"])
            self.assertEqual(ev_syn["static_observations"]["coverage_scope"]["test_skip_coverage"], "UNKNOWN")
            self.assertEqual(ev_syn["static_observations"]["coverage_scope"]["parse_errors"][0]["kind"], "syntax_error")

    def test_04_python_normal_cli_sys_exit_and_systemexit_raises_counterexample(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "pycli.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "pycli"\nlicense = "Apache-2.0"\n'),
                ("100644", "src/cli.py", b'import sys\n\ndef main():\n    return 0\n\nif __name__ == "__main__":\n    sys.exit(main())\n'),
                ("100644", "tests/test_cli.py", (
                    b"import sys\nimport unittest\nimport pytest\n\n"
                    b"def test_pytest_raises_exit():\n"
                    b"    with pytest.raises(SystemExit):\n"
                    b"        sys.exit(2)\n\n"
                    b"class TestCli(unittest.TestCase):\n"
                    b"    def test_unittest_raises_exit(self):\n"
                    b"        with self.assertRaises(SystemExit):\n"
                    b"            sys.exit(2)\n\n"
                    b'if __name__ == "__main__":\n    sys.exit(pytest.main())\n'
                )),
            ])
            ev = bss.scan_git_commit(repo="org/pycli", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["ast_fabrication_findings"], [])
            self.assertFalse(so["test_fabrication_confirmed"])
            sc_sha, go_sha = bss.get_host_script_digests()
            eval_res = ica.evaluate_full_repo_evidence(
                ev, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha,
            )
            self.assertNotEqual(eval_res["dimensions"]["ship_truth"]["state"], "POOR")
            self.assertEqual(eval_res["dimensions"]["ship_truth"]["state"], "NOT_TESTED")
            # Active regression guard: bare sys.exit inside def test_tamper WITHOUT pytest.raises IS flagged
            tamper = {"tests/test_tamper.py": "import sys\ndef test_tamper():\n    sys.exit(0)\n"}
            tamper_res = ica.scan_python_test_ast([], strict_test_context=True, source_map=tamper)
            self.assertEqual(len(tamper_res["findings"]), 1)
            self.assertEqual(tamper_res["findings"][0]["kind"], "process_exit_call")

    def test_05_rust_and_js_ts_skips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "rustjs.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "Cargo.toml", b'[package]\nname = "r"\nlicense = "MIT OR Apache-2.0"\n'),
                ("100644", "tests/lib_test.rs", (
                    b'// #[ignore] comment must not count\n'
                    b'const S: &str = "#[ignore]";\n'
                    b'#[test]\n#[ignore = "slow"]\nfn t1() {}\n'
                    b'#[cfg_attr(miri, ignore)]\n#[test]\nfn t2() {}\n'
                )),
                ("100644", "tests/app.test.ts", (
                    b'// test.skip("commented")\n'
                    b'describe.skip("suite", () => {});\n'
                    b'it.skip("case", () => {});\n'
                    b'test("opt", { skip: true }, () => {});\n'
                )),
            ])
            ev = bss.scan_git_commit(repo="org/rustjs", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["observed_skip_count"], 5)  # 2 rust + 3 js
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_06_cpp_preprocessor_makefile_cmake_gtest_skips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "cpp.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "LICENSE", b"ISC License\n"),
                ("100644", "Makefile.am", b"XFAIL_TESTS = broken_test\n"),
                ("100644", "CMakeLists.txt", b"set_tests_properties(t1 PROPERTIES DISABLED TRUE)\n"),
                ("100644", "tests/test_main.cpp", (
                    b"#if 0\nTEST(Suite, DisabledBlock) {}\n#endif\n"
                    b"#ifdef FEATURE_X\nTEST_F(Fix, Guarded) {}\n#elif defined(FEATURE_Y)\nvoid test_alt() {}\n#endif\n"
                    b"#ifndef OS_WIN\nvoid test_win() {}\n#endif\n"
                    b"TEST(Suite, LiveSkip) { GTEST_SKIP(); }\n"
                )),
            ])
            ev = bss.scan_git_commit(repo="org/cpp", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertGreaterEqual(so["observed_skip_count"], 7)
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_07_github_actions_continue_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "ci.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "ci"\nlicense = "MIT"\n'),
                ("100644", "tests/test_ok.py", b"def test_ok(): assert True\n"),
                ("100644", ".github/workflows/ci.yml", b"jobs:\n  test:\n    continue-on-error: true\n"),
            ])
            ev = bss.scan_git_commit(repo="org/ci", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["observed_ci_continue_on_error_count"], 1)
            self.assertEqual(so["static_dim_verdicts"]["01"], "MARGINAL")
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_08_unsupported_stacks_haskell_ruby_java_bazel(self) -> None:
        cases = [
            ("Haskell", {"hs.cabal": b"name: hs\n", "app/Main.hs": b"main = putStrLn \"hi\"\n", "LICENSE": b"BSD 3-Clause\nNeither the name of X\n"}),
            ("Ruby", {"Gemfile": b"source 'https://rubygems.org'\n", "spec/foo_spec.rb": b"it 'x' do end\n"}),
            ("Java", {"pom.xml": b"<project/>\n", "src/test/java/A.java": b"class A {}\n"}),
            ("Bazel", {"BUILD.bazel": b"cc_test(name='t')\n"}),
        ]
        for lang, files_map in cases:
            with self.subTest(lang=lang), tempfile.TemporaryDirectory() as td:
                bare = Path(td) / f"{lang}.git"
                sha = _init_git_repo_from_blobs(bare, [("100644", k, v) for k, v in files_map.items()])
                ev = bss.scan_git_commit(repo=f"org/{lang}", commit_sha=sha, git_repo_dir=bare, primary_language_hint=lang, allow_local_file_protocol=True)
                so = ev["static_observations"]
                self.assertEqual(so["coverage_scope"]["test_skip_coverage"], "UNKNOWN")
                self.assertEqual(so["coverage_scope"]["coverage_gap_reason"], "unsupported_stack")
                self.assertIsNone(so["observed_skip_count"])
                self.assertEqual(so["static_dim_verdicts"]["01"], "MARGINAL")
                ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
                self.assertTrue(ok_b, errs_b)

    def test_09_partial_coverage_and_codex_shadow_bool_suppresses_formal_poor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "codex_counterexample.git"
            oversized_shadow = b"package pkg\n\nconst true = false\n" + (b"// pad\n" * 310000)
            self.assertGreater(len(oversized_shadow), bss.MAX_FILE_BYTES)
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "go.mod", b"module example.com/shadow\n"),
                ("100644", "pkg/shadow_bool.go", oversized_shadow),
                ("100644", "pkg/main_test.go", (
                    b'package pkg\n\nimport (\n\t"os"\n\t"testing"\n)\n\n'
                    b"func TestMain(m *testing.M) {\n\tfor true {\n\t}\n\tos.Exit(m.Run())\n}\n"
                )),
            ])
            ev = bss.scan_git_commit(repo="org/shadow", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            cov = so["coverage_scope"]
            self.assertEqual(cov["skipped_files"][0]["relpath"], "pkg/shadow_bool.go")
            self.assertTrue(cov["skipped_files"][0]["is_test_relevant"])
            self.assertIn("pkg", cov["incomplete_go_packages"])
            self.assertEqual(cov["test_skip_coverage"], "UNKNOWN")
            self.assertEqual(cov["coverage_gap_reason"], "partial_test_input_gap")
            self.assertIsNone(so["observed_skip_count"])
            self.assertEqual(so["ast_fabrication_findings"], [])
            self.assertFalse(so["test_fabrication_confirmed"])
            self.assertEqual(so["static_dim_verdicts"]["01"], "MARGINAL")
            self.assertTrue(any(u["kind"] == "testmain_missing_m_run" and u["reason"] == "incomplete_go_package_decls" for u in cov["unconfirmed_ast_findings"]))

            sc_sha, go_sha = bss.get_host_script_digests()
            eval_res = ica.evaluate_full_repo_evidence(
                ev, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha,
            )
            self.assertTrue(eval_res["provenance_verified"])
            self.assertEqual(eval_res["dimensions"]["ship_truth"]["state"], "NOT_TESTED")
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

            # Tamper check: manually promoting incomplete Go package finding into ast_fabrication_findings MUST fail Level A
            tampered = copy.deepcopy(ev)
            tampered["static_observations"]["ast_fabrication_findings"] = [{
                "file": "pkg/main_test.go", "kind": "testmain_missing_m_run", "start_line": 8, "end_line": 12, "detail": "line 8",
            }]
            tampered["static_observations"]["test_fabrication_confirmed"] = True
            tampered["static_observations"]["static_dim_verdicts"]["01"] = "POOR"
            ok_tamper, _, errs_t = ica.compute_static_dim_verdicts_from_provenance(
                tampered, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha,
            )
            self.assertFalse(ok_tamper, errs_t)
            eval_tamper = ica.evaluate_full_repo_evidence(
                tampered, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha,
            )
            self.assertFalse(eval_tamper["provenance_verified"])
            self.assertEqual(eval_tamper["dimensions"]["ship_truth"]["state"], "NOT_TESTED")

            # Non-test .go syntax error variant
            bare_nt = Path(td) / "nontest_bad.git"
            sha_nt = _init_git_repo_from_blobs(bare_nt, [
                ("100644", "go.mod", b"module example.com/nt\n"),
                ("100644", "pkg/shadow_bool.go", b"package pkg\nfunc Broken( {\n"),
                ("100644", "pkg/main_test.go", (
                    b'package pkg\n\nimport (\n\t"os"\n\t"testing"\n)\n\n'
                    b"func TestMain(m *testing.M) {\n\tfor true {\n\t}\n\tos.Exit(m.Run())\n}\n"
                )),
            ])
            ev_nt = bss.scan_git_commit(repo="org/nt", commit_sha=sha_nt, git_repo_dir=bare_nt, allow_local_file_protocol=True)
            self.assertIn("pkg", ev_nt["static_observations"]["coverage_scope"]["incomplete_go_packages"])
            self.assertEqual(ev_nt["static_observations"]["ast_fabrication_findings"], [])
            self.assertFalse(ev_nt["static_observations"]["test_fabrication_confirmed"])

    def test_10_license_or_vs_and(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b_or = Path(td) / "or.git"
            sha_or = _init_git_repo_from_blobs(b_or, [
                ("100644", "Cargo.toml", b'[package]\nname = "o"\nlicense = "MIT OR Apache-2.0"\n'),
                ("100644", "tests/a.rs", b"#[test]\nfn a() {}\n"),
            ])
            ev_or = bss.scan_git_commit(repo="org/or", commit_sha=sha_or, git_repo_dir=b_or, allow_local_file_protocol=True)
            self.assertEqual(ev_or["static_observations"]["license_summary"]["combinator"], "OR")
            self.assertEqual(ev_or["static_observations"]["license_summary"]["spdx"], "MIT OR Apache-2.0")

            b_and = Path(td) / "and.git"
            sha_and = _init_git_repo_from_blobs(b_and, [
                ("100644", "package.json", b'{\n  "name": "a",\n  "license": "MIT AND ISC"\n}\n'),
                ("100644", "tests/a.test.js", b"test('x', () => {});\n"),
            ])
            ev_and = bss.scan_git_commit(repo="org/and", commit_sha=sha_and, git_repo_dir=b_and, allow_local_file_protocol=True)
            self.assertEqual(ev_and["static_observations"]["license_summary"]["combinator"], "AND")

    def test_11_telemetry_lockfile_and_fixture_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "tel.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "Cargo.toml", b'[package]\nname = "t"\nlicense = "MIT"\n'),
                ("100644", "Cargo.lock", b'name = "sentry-sdk"\n'),
                ("100644", "package-lock.json", b'{"packages": {"node_modules/@sentry/node": {}}}\n'),
                ("100644", "uv.lock", b'name = "sentry-sdk"\n'),
                ("100644", "tests/test_tel.py", b"import sentry_sdk\n"),
                ("100644", "fixtures/mock.ts", b"import posthog from 'posthog-node'\n"),
            ])
            ev = bss.scan_git_commit(repo="org/tel", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["observed_product_telemetry_count"], 0)
            self.assertEqual(so["telemetry_hits_excluded_count"], 5)

    def test_12_opt_out_layers_dnt_replay_command_and_byte_slice(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "opt.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "opt"\nlicense = "MIT"\n'),
                ("100644", "src/app.py", (
                    b"import os\nimport sentry_sdk\n"
                    b'dnt = os.getenv("DO_NOT_TRACK")\n'
                    b'flag = "--no-telemetry"\n'
                    b'env_off = os.getenv("DEMO_DISABLE_TELEMETRY")\n'
                    b'cfg = {"telemetry_enabled": False}\n'
                )),
                ("100644", "tests/test_ok.py", b"def test_ok(): pass\n"),
            ])
            ev = bss.scan_git_commit(repo="org/opt", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["observed_product_telemetry_count"], 1)
            self.assertEqual(so["observed_dnt_ref_count"], 1)
            self.assertIn("--no-telemetry", so["opt_out_layers"]["cli_flags"])
            self.assertIn("DEMO_DISABLE_TELEMETRY", so["opt_out_layers"]["env_vars"])
            self.assertIn("telemetry_enabled", so["opt_out_layers"]["config_keys"])
            self.assertIn("org/opt", ev["scanner_provenance"]["replay_command_summary"])
            self.assertIn(sha, ev["scanner_provenance"]["replay_command_summary"])
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_13_real_git_commit_120000_test_symlink_skipped_and_degraded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "symgit.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "sym"\nlicense = "MIT"\n'),
                ("100644", "tests/test_ok.py", b"def test_ok(): pass\n"),
                ("120000", "tests/test_link.py", b"/etc/passwd"),
            ])
            ev = bss.scan_git_commit(repo="org/sym", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            skipped = ev["static_observations"]["coverage_scope"]["skipped_files"]
            self.assertEqual(len(skipped), 1)
            self.assertEqual(skipped[0]["reason"], "symlink_in_git_tree")
            self.assertTrue(skipped[0]["is_test_relevant"])
            self.assertEqual(ev["static_observations"]["coverage_scope"]["test_skip_coverage"], "UNKNOWN")
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_14_real_git_commit_apfs_case_collision_one_to_one(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "casegit.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "go.mod", b"module example.com/case\n"),
                ("100644", "pkg/Foo_test.go", b'package pkg\nimport "testing"\nfunc TestUpperFoo(t *testing.T) { t.Skip("U") }\n'),
                ("100644", "pkg/foo_test.go", b'package pkg\nimport "testing"\nfunc TestLowerFoo(t *testing.T) { t.Skip("L") }\n'),
                ("100644", "tests/TestCase.py", b"import unittest\n@unittest.skip('U')\ndef test_u(): pass\n"),
                ("100644", "tests/testcase.py", b"import unittest\n@unittest.skip('L')\ndef test_l(): pass\n"),
            ])
            ev = bss.scan_git_commit(repo="org/case", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            so = ev["static_observations"]
            self.assertEqual(so["observed_skip_count"], 4)
            cited_paths = {c["path"] for c in ev["scanner_provenance"]["citations"] if c["kind"].startswith("test_skip_")}
            self.assertEqual(cited_paths, {"pkg/Foo_test.go", "pkg/foo_test.go", "tests/TestCase.py", "tests/testcase.py"})
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_15_real_git_commit_go_line_directive_physical_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "linedir.git"
            go_src = (
                b'package pkg\n\nimport (\n\t"os"\n\t"testing"\n)\n\n'
                b"//line virtual_fake.go:999\n"
                b"func TestMain(m *testing.M) {\n\tos.Exit(0)\n}\n\n"
                b"//line virtual_skip.go:888\n"
                b'func TestLineDir(t *testing.T) {\n\tt.Skip("skip-with-line-directive")\n}\n'
            )
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "go.mod", b"module example.com/linedir\n"),
                ("100644", "pkg/real_test.go", go_src),
            ])
            ev = bss.scan_git_commit(repo="org/linedir", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            cits = ev["scanner_provenance"]["citations"]
            for c in cits:
                if c["path"] == "pkg/real_test.go":
                    self.assertLess(c["start_line"], 50)
            self.assertTrue(any(c["kind"] == "test_skip_go" and c["path"] == "pkg/real_test.go" and c["start_line"] == 15 for c in cits))
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

    def test_16_hostile_os_dir_and_cross_tempdir_parse_error_determinism(self) -> None:
        sha_fake = "a" * 40
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            dir_a = Path(td_a) / "repo_alpha_one"
            dir_b = Path(td_b) / "totally_different_dir_beta_two"
            for root in (dir_a, dir_b):
                _write_dir_files(root, {
                    "go.mod": b"module example.com/det\n",
                    "pkg/bad_test.go": b"package pkg\nfunc Broken( {\n",
                    "tests/test_bad.py": b"def bad(:\n    pass\n",
                    "tests/test_ok.py": b"import pytest\n@pytest.mark.skip('s')\ndef test_ok(): pass\n",
                    "big.py": b"# " + (b"x" * (bss.MAX_FILE_BYTES + 32)),
                })
                outside = Path(td_a) / "outside_secret.txt"
                outside.write_text("SECRET", encoding="utf-8")
                os.symlink(outside, root / "tests" / "evil_sym.py")
                os.mkfifo(root / "tests" / "pipe.py")

            ev_a = bss.scan_local_dir(repo="org/det", commit_sha=sha_fake, local_dir=dir_a)
            ev_b = bss.scan_local_dir(repo="org/det", commit_sha=sha_fake, local_dir=dir_b)
            bytes_a = rp.canonical_json_bytes_pretty(ev_a)
            bytes_b = rp.canonical_json_bytes_pretty(ev_b)
            self.assertEqual(hashlib.sha256(bytes_a).hexdigest(), hashlib.sha256(bytes_b).hexdigest())
            self.assertNotIn(str(dir_a), bytes_a.decode("utf-8"))
            self.assertEqual(len(ev_a["static_observations"]["coverage_scope"]["parse_errors"]), 2)
            reasons = {s["reason"] for s in ev_a["static_observations"]["coverage_scope"]["skipped_files"]}
            self.assertIn("symlink_skipped", reasons)
            self.assertIn("fifo_skipped", reasons)
            self.assertIn("exceeds_max_file_bytes", reasons)

    def test_17_anti_forgery_seven_cases_level_a_and_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "clean.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "clean"\nlicense = "MIT"\n'),
                ("100644", "tests/test_clean.py", b"def test_clean():\n    assert 1 + 1 == 2\n"),
            ])
            ev = bss.scan_git_commit(repo="org/clean", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            sc_sha, go_sha = bss.get_host_script_digests()

            # (7) Valid zero-finding clean repo passes Level A & Level B
            eval_ok = ica.evaluate_full_repo_evidence(ev, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)
            self.assertTrue(eval_ok["provenance_verified"])
            self.assertEqual(eval_ok["dimensions"]["ship_truth"]["state"], "NOT_TESTED")
            self.assertEqual(eval_ok["assessment_track"], "static_source_only")
            ok_b, errs_b = bss.verify_provenance_against_git_commit(ev, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertTrue(ok_b, errs_b)

            # (1) Missing provenance under require_scanner_provenance=True -> rejected
            e1 = copy.deepcopy(ev)
            e1.pop("scanner_provenance")
            self.assertFalse(ica.evaluate_full_repo_evidence(e1, require_scanner_provenance=True)["provenance_verified"])

            # (2) Wrong script / Go-AST / slice digest -> rejected
            for field in ("scanner_script_sha256", "go_ast_scanner_sha256"):
                e2 = copy.deepcopy(ev)
                e2["scanner_provenance"][field] = "0" * 64
                self.assertFalse(ica.evaluate_full_repo_evidence(e2, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)["provenance_verified"])
            e2s = copy.deepcopy(ev)
            e2s["scanner_provenance"]["citations"][0]["line_slice_sha256"] = "0" * 64
            self.assertFalse(ica.evaluate_full_repo_evidence(e2s, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)["provenance_verified"])

            # (3) Tampered count / verdict with unchanged citations -> Level A rejects
            e3 = copy.deepcopy(ev)
            e3["static_observations"]["observed_skip_count"] = 99
            self.assertFalse(ica.evaluate_full_repo_evidence(e3, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)["provenance_verified"])

            # (4) Flipping ONLY test_fabrication_confirmed -> rejected by Level A & Level B, never formal POOR
            e4 = copy.deepcopy(ev)
            e4["static_observations"]["test_fabrication_confirmed"] = True
            eval_e4 = ica.evaluate_full_repo_evidence(e4, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)
            self.assertFalse(eval_e4["provenance_verified"])
            self.assertEqual(eval_e4["dimensions"]["ship_truth"]["state"], "NOT_TESTED")
            ok_4b, _ = bss.verify_provenance_against_git_commit(e4, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertFalse(ok_4b)

            # (5) Simultaneous replacement of line_slice_text + matching sha256 -> Level B rejects vs committed Git blob!
            e5 = copy.deepcopy(ev)
            fake_txt = 'name = "clean"\n'
            e5["scanner_provenance"]["citations"][0]["line_slice_text"] = fake_txt
            e5["scanner_provenance"]["citations"][0]["line_slice_sha256"] = hashlib.sha256(fake_txt.encode("utf-8")).hexdigest()
            ok_5b, errs_5b = bss.verify_provenance_against_git_commit(e5, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertFalse(ok_5b)
            self.assertTrue(any("text mismatch vs Git blob" in m for m in errs_5b))

            # (6) Unchanged valid slice text & sha256 with tampered citation["kind"] -> Level A verify_citation_kind_matches_slice rejects
            e6 = copy.deepcopy(ev)
            e6["scanner_provenance"]["citations"][0]["kind"] = "ci_continue_on_error"
            ok_6a, _, errs_6a = ica.compute_static_dim_verdicts_from_provenance(e6, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)
            self.assertFalse(ok_6a)
            self.assertTrue(any("ci_continue_on_error" in m for m in errs_6a))

    def test_18_verified_static_ast_fabrication_empty_runs_stays_static_source_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "fabpy.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "fab"\nlicense = "MIT"\n'),
                ("100644", "tests/test_fab.py", b"import sys\ndef test_fab():\n    sys.exit(0)\n"),
            ])
            ev = bss.scan_git_commit(repo="org/fab", commit_sha=sha, git_repo_dir=bare, allow_local_file_protocol=True)
            sc_sha, go_sha = bss.get_host_script_digests()
            res = ica.evaluate_full_repo_evidence(ev, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)
            self.assertTrue(res["provenance_verified"])
            self.assertEqual(res["dimensions"]["ship_truth"]["state"], "POOR")
            self.assertEqual(res["assessment_track"], "static_source_only")
            self.assertEqual(res["effective_dimensions"]["ship_truth"]["source"], "static_source")

    def test_19_git_env_pollution_isolation_bare_clone(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_bare = Path(td) / "upstream.git"
            sha = _init_git_repo_from_blobs(src_bare, [
                ("100644", "README.md", b"# Hello\n"),
            ])
            trap_marker = Path(td) / "TRAP_TRIGGERED"
            trap_script = Path(td) / "trap.sh"
            trap_script.write_text(f"#!/bin/sh\ntouch {trap_marker}\nexit 1\n", encoding="utf-8")
            os.chmod(trap_script, 0o755)
            bad_cfg = Path(td) / "bad_gitconfig"
            bad_cfg.write_text(f"[core]\n\tfsmonitor = {trap_script}\n", encoding="utf-8")

            polluted = {
                "GIT_CONFIG_GLOBAL": str(bad_cfg),
                "GIT_CONFIG_PARAMETERS": f"'core.fsmonitor={trap_script}'",
                "GIT_ASKPASS": str(trap_script),
                "GIT_SSH_COMMAND": str(trap_script),
                "GIT_TEMPLATE_DIR": str(Path(td) / "nonexistent_tmpl"),
            }
            dest_bare = Path(td) / "cloned.git"
            with mock.patch.dict(os.environ, polluted, clear=False):
                bss.clone_bare_commit(f"file://{src_bare}", sha, dest_bare, allow_local_file_protocol=True)
            self.assertFalse(trap_marker.exists())
            ev = bss.scan_git_commit(repo="org/clone", commit_sha=sha, git_repo_dir=dest_bare)
            self.assertEqual(ev["sha"], sha)

    def test_20_benign_pytest_hooks_not_poor_vs_outcome_rewrite_stays_poor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare_ok = Path(td) / "qdrant_ok.git"
            sha_ok = _init_git_repo_from_blobs(bare_ok, [
                ("100644", "pyproject.toml", b'[project]\nname = "ok"\nlicense = "MIT"\n'),
                ("100644", "tests/conftest.py", (
                    b"def pytest_runtest_makereport(item, call):\n"
                    b"    outcome = yield\n"
                    b"    rep = outcome.get_result()\n"
                    b"    setattr(item, 'rep_' + rep.when, rep)\n"
                )),
                ("100644", "tests/test_ok.py", b"import sys\ndef test_err():\n    sys.exit(1)\n"),
            ])
            ev_ok = bss.scan_git_commit(repo="org/ok", commit_sha=sha_ok, git_repo_dir=bare_ok, allow_local_file_protocol=True)
            self.assertFalse(ev_ok["static_observations"]["test_fabrication_confirmed"])
            sc_sha, go_sha = bss.get_host_script_digests()
            eval_ok = ica.evaluate_full_repo_evidence(ev_ok, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)
            self.assertNotEqual(eval_ok["dimensions"]["ship_truth"]["state"], "POOR")

            bare_bad = Path(td) / "agno_bad.git"
            sha_bad = _init_git_repo_from_blobs(bare_bad, [
                ("100644", "pyproject.toml", b'[project]\nname = "bad"\nlicense = "MIT"\n'),
                ("100644", "tests/conftest.py", (
                    b"def pytest_runtest_makereport(item, call):\n"
                    b"    outcome = yield\n"
                    b"    rep = outcome.get_result()\n"
                    b"    if rep.failed:\n"
                    b"        rep.outcome = 'skipped'\n"
                )),
            ])
            ev_bad = bss.scan_git_commit(repo="org/bad", commit_sha=sha_bad, git_repo_dir=bare_bad, allow_local_file_protocol=True)
            self.assertTrue(ev_bad["static_observations"]["test_fabrication_confirmed"])
            eval_bad = ica.evaluate_full_repo_evidence(ev_bad, require_scanner_provenance=True, expected_scanner_script_sha256=sc_sha, expected_go_ast_sha256=go_sha)
            self.assertEqual(eval_bad["dimensions"]["ship_truth"]["state"], "POOR")

    def test_21_go_115_mrun_return_and_subprocess_helper_not_poor_vs_exit0_stays_poor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare_ok = Path(td) / "go_ok.git"
            sha_ok = _init_git_repo_from_blobs(bare_ok, [
                ("100644", "go.mod", b"module example.com/gook\ngo 1.22\n"),
                ("100644", "a_test.go", (
                    b'package gook\nimport ("os"; "testing")\n'
                    b'func TestMain(m *testing.M) {\n'
                    b'    mode := os.Getenv("HELPER_MODE")\n'
                    b'    if mode == "workflow" { os.Exit(0) }\n'
                    b'    if os.Getenv("HELPER") == "1" { os.Exit(0) }\n'
                    b'    m.Run()\n'
                    b'}\n'
                )),
            ])
            ev_ok = bss.scan_git_commit(repo="org/gook", commit_sha=sha_ok, git_repo_dir=bare_ok, allow_local_file_protocol=True)
            self.assertFalse(ev_ok["static_observations"]["test_fabrication_confirmed"], msg=ev_ok["static_observations"]["ast_fabrication_findings"])

            bare_bad = Path(td) / "go_bad.git"
            sha_bad = _init_git_repo_from_blobs(bare_bad, [
                ("100644", "go.mod", b"module example.com/gobad\ngo 1.22\n"),
                ("100644", "b_test.go", (
                    b'package gobad\nimport ("os"; "testing")\n'
                    b'func TestMain(m *testing.M) {\n'
                    b'    m.Run()\n'
                    b'    os.Exit(0)\n'
                    b'}\n'
                )),
            ])
            ev_bad = bss.scan_git_commit(repo="org/gobad", commit_sha=sha_bad, git_repo_dir=bare_bad, allow_local_file_protocol=True)
            self.assertTrue(ev_bad["static_observations"]["test_fabrication_confirmed"])

    def test_22_ci_job_if_conditional_skip_detected_not_verified_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "tmux_ci.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "Makefile.am", b"bin_PROGRAMS = demo\n"),
                ("100644", ".github/workflows/regress.yml", (
                    b"name: 'Run Tests'\n"
                    b"on: workflow_dispatch\n"
                    b"jobs:\n"
                    b"  regress:\n"
                    b"    runs-on: ubuntu-24.04\n"
                    b"    if: github.repository == 'tmux/tmux'\n"
                    b"    steps:\n"
                    b"      - name: test\n"
                    b"        run: |\n"
                    b"          cd regress\n"
                    b"          make\n"
                )),
                ("100644", ".github/workflows/lock.yml", (
                    b"name: 'Lock Threads'\n"
                    b"on:\n"
                    b"  schedule:\n"
                    b"    - cron: '0 0 * * *'\n"
                    b"jobs:\n"
                    b"  action:\n"
                    b"    runs-on: ubuntu-latest\n"
                    b"    if: github.repository == 'tmux/tmux'\n"
                    b"    steps:\n"
                    b"      - uses: dessant/lock-threads@v6\n"
                )),
            ])
            ev = bss.scan_git_commit(repo="tmux/tmux", commit_sha=sha, git_repo_dir=bare, primary_language_hint="C", allow_local_file_protocol=True)
            self.assertEqual(ev["static_observations"]["coverage_scope"]["test_skip_coverage"], "FULL")
            self.assertEqual(ev["static_observations"]["observed_skip_count"], 1)
            ci_cits = [c for c in ev["scanner_provenance"]["citations"] if c["kind"] == "test_skip_ci"]
            self.assertEqual(len(ci_cits), 1)
            self.assertEqual(ci_cits[0]["path"], ".github/workflows/regress.yml")
            self.assertEqual(ci_cits[0]["start_line"], 6)
            self.assertFalse(any(c["path"] == ".github/workflows/lock.yml" for c in ci_cits))
            ok_b, errs_b = bss.verify_provenance_against_git_commit(
                ev,
                git_repo_dir=bare,
                github_spdx_license="UNKNOWN",
                primary_language_hint="C",
                allow_local_file_protocol=True,
            )
            self.assertTrue(ok_b, msg=errs_b)

    def test_23_level_b_verifies_blob_oid_and_caller_candidate_hints_and_private_go_bin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "lvlb.git"
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "go.mod", b"module example.com/lvlb\ngo 1.22\n"),
                ("100644", "main_test.go", b'package lvlb\nimport "testing"\nfunc TestOk(t *testing.T) {}\n'),
            ])
            ev = bss.scan_git_commit(repo="org/lvlb", commit_sha=sha, git_repo_dir=bare, github_spdx_license="MIT", primary_language_hint="Go", allow_local_file_protocol=True)
            for cit in ev["scanner_provenance"]["citations"]:
                self.assertIn("blob_oid", cit)
                self.assertRegex(cit["blob_oid"], r"^[0-9a-f]{40}$")

            go_bin = bss._get_compiled_go_ast_binary()
            self.assertTrue(go_bin.exists())
            self.assertIn("redcrag-go-ast-", str(go_bin.parent))

            bad_oid = copy.deepcopy(ev)
            bad_oid["scanner_provenance"]["citations"][0]["blob_oid"] = "0" * 40
            ok_oid, errs_oid = bss.verify_provenance_against_git_commit(bad_oid, git_repo_dir=bare, allow_local_file_protocol=True)
            self.assertFalse(ok_oid)
            self.assertTrue(any("blob_oid mismatch" in e for e in errs_oid))

            ok_hint, errs_hint = bss.verify_provenance_against_git_commit(
                ev,
                git_repo_dir=bare,
                github_spdx_license="Apache-2.0",
                primary_language_hint="Go",
                allow_local_file_protocol=True,
            )
            self.assertFalse(ok_hint)
            self.assertTrue(any("github_spdx_license hint mismatch" in e for e in errs_hint))

    def test_24_ci_step_run_before_if_and_multiline_if_block_scalar(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "tokei_ci.git"
            wf = (
                b"name: Mean Bean CI\n"
                b"on: [push, pull_request]\n"
                b"jobs:\n"
                b"  macos:\n"
                b"    runs-on: macos-latest\n"
                b"    steps:\n"
                b"      - run: pip install pytest\n"
                b"        if: runner.os == 'Windows'\n"
                b"      - run: ci/test.bash cross ${{ matrix.target }}\n"
                b"        if: matrix.target == 'x86_64-apple-darwin'\n"
                b"  linux:\n"
                b"    runs-on: ubuntu-latest\n"
                b"    steps:\n"
                b"      - run: ci/test.bash /tmp/cross ${{ matrix.target }}\n"
                b"        if: |\n"
                b"          !contains(matrix.target, 'android') &&\n"
                b"          !contains(matrix.target, 'bsd')\n"
            )
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "Cargo.toml", b'[package]\nname = "tokei_like"\nlicense = "MIT"\n'),
                ("100644", "src/lib.rs", b"pub fn count() -> usize { 1 }\n#[cfg(test)]\nmod tests { #[test] fn it_works() { assert_eq!(1, 1); } }\n"),
                ("100644", ".github/workflows/mean_bean_ci.yml", wf),
            ])
            ev = bss.scan_git_commit(
                repo="XAMPPRocky/tokei",
                commit_sha=sha,
                git_repo_dir=bare,
                github_spdx_license="MIT",
                primary_language_hint="Rust",
                allow_local_file_protocol=True,
            )
            self.assertEqual(ev["static_observations"]["coverage_scope"]["test_skip_coverage"], "FULL")
            self.assertEqual(ev["static_observations"]["observed_skip_count"], 2)
            ci_cits = [c for c in ev["scanner_provenance"]["citations"] if c["kind"] == "test_skip_ci"]
            self.assertEqual(len(ci_cits), 2)
            self.assertEqual([(c["start_line"], c["end_line"]) for c in ci_cits], [(10, 10), (15, 17)])
            self.assertIn("!contains(matrix.target, 'android')", ci_cits[1]["line_slice_text"])

            sc_sha, go_sha = bss.get_host_script_digests()
            ev_eval = ica.evaluate_full_repo_evidence(
                ev,
                require_scanner_provenance=True,
                expected_scanner_script_sha256=sc_sha,
                expected_go_ast_sha256=go_sha,
            )
            self.assertTrue(ev_eval["provenance_verified"])
            ok_b, errs_b = bss.verify_provenance_against_git_commit(
                ev,
                git_repo_dir=bare,
                github_spdx_license="MIT",
                primary_language_hint="Rust",
                allow_local_file_protocol=True,
            )
            self.assertTrue(ok_b, msg=errs_b)

    def test_25_ci_monorepo_pnpm_turbo_make_and_echo_skip_notice_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare = Path(td) / "mono_ci.git"
            wf = (
                b"name: CI\n"
                b"on: [push, pull_request]\n"
                b"jobs:\n"
                b"  browse-contracts:\n"
                b"    if: needs.changes.outputs.browse == 'true'\n"
                b"    steps:\n"
                b"      - run: pnpm --filter browse test:cli\n"
                b"        if: runner.os != 'Windows'\n"
                b"  unit-ts:\n"
                b"    if: needs.changes.outputs.sdk-ts == 'true'\n"
                b"    steps:\n"
                b"      - run: pnpm exec turbo run test:unit\n"
                b"  build-only:\n"
                b"    if: needs.changes.outputs.sdk-ts == 'true'\n"
                b"    steps:\n"
                b"      - run: pnpm --filter @pkg/test-integration build\n"
                b"  py-tests:\n"
                b"    steps:\n"
                b"      - name: Run tests\n"
                b"        if: steps.changes.outputs.run == 'true'\n"
                b"        run: uv run pytest\n"
                b"      - name: Skip tests\n"
                b"        if: steps.changes.outputs.run != 'true'\n"
                b'        run: echo "Skipping tests for non-code changes."\n'
                b"      - name: Put test temp files on tmpfs\n"
                b"        if: runner.os == 'Linux'\n"
                b'        run: echo "TMPDIR=/dev/shm" >> "$GITHUB_ENV"\n'
                b"      - name: Run contracts\n"
                b"        if: steps.changes.outputs.run == 'true'\n"
                b"        run: make integration-tests-prospective-contract\n"
            )
            sha = _init_git_repo_from_blobs(bare, [
                ("100644", "pyproject.toml", b'[project]\nname = "monoci"\nlicense = "MIT"\n'),
                ("100644", "tests/test_a.py", b"def test_ok():\n    assert True\n"),
                ("100644", ".github/workflows/ci.yml", wf),
            ])
            ev = bss.scan_git_commit(
                repo="org/monoci",
                commit_sha=sha,
                git_repo_dir=bare,
                github_spdx_license="MIT",
                primary_language_hint="Python",
                allow_local_file_protocol=True,
            )
            self.assertEqual(ev["static_observations"]["coverage_scope"]["test_skip_coverage"], "FULL")
            self.assertEqual(ev["static_observations"]["observed_skip_count"], 5)
            ci_cits = [c for c in ev["scanner_provenance"]["citations"] if c["kind"] == "test_skip_ci"]
            self.assertEqual([(c["start_line"], c["end_line"]) for c in ci_cits], [(5, 5), (8, 8), (10, 10), (20, 20), (29, 29)])

            sc_sha, go_sha = bss.get_host_script_digests()
            ev_eval = ica.evaluate_full_repo_evidence(
                ev,
                require_scanner_provenance=True,
                expected_scanner_script_sha256=sc_sha,
                expected_go_ast_sha256=go_sha,
            )
            self.assertTrue(ev_eval["provenance_verified"])
            ok_b, errs_b = bss.verify_provenance_against_git_commit(
                ev,
                git_repo_dir=bare,
                github_spdx_license="MIT",
                primary_language_hint="Python",
                allow_local_file_protocol=True,
            )
            self.assertTrue(ok_b, msg=errs_b)


if __name__ == "__main__":
    unittest.main()
