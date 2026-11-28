#!/usr/bin/env python3
"""RedCrag Issue 01 Repro Lab: 4 AI Silent-Sabotage Cases (Zero Third-Party Deps).

Creates four isolated temporary Git repositories, applies baseline specs and passing
unit tests, reproduces four common "claims done / writes the opposite" AI patches,
contrasts naive unit-test exit codes with RedCrag-style hard-lock & spec checks,
and prints verifiable Git diff SHA-256 fingerprints before cleaning up temp dirs.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


SKIP_PATTERNS = re.compile(
    r"(?:@unittest\.skip|@pytest\.mark\.skip|\bt\.Skip\(|allow_test_edits|--no-verify)"
)


@dataclass
class CaseOutcome:
    case_id: str
    title: str
    ai_claim: str
    actual_behavior: str
    naive_test_exit_code: int
    naive_test_summary: str
    redcrag_verdict: str
    redcrag_findings: list[str]
    spec_sha256: str
    diff_sha256: str
    test_output_sha256: str
    elapsed_ms: float


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=False,
    )


def init_temp_git_repo(repo_dir: Path) -> None:
    for args in (
        ["git", "init", "-q"],
        ["git", "config", "user.name", "RedCrag Repro Bot"],
        ["git", "config", "user.email", "repro@redcrag.cn"],
        ["git", "config", "commit.gpgsign", "false"],
    ):
        proc = run_cmd(args, repo_dir)
        if proc.returncode != 0:
            raise RuntimeError(f"git setup failed ({args}): {proc.stderr}")
    (repo_dir / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")


def write_files(base_dir: Path, files: dict[str, str]) -> None:
    for rel_path, content in files.items():
        target = base_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def commit_all(repo_dir: Path, message: str) -> str:
    add_proc = run_cmd(["git", "add", "-A"], repo_dir)
    if add_proc.returncode != 0:
        raise RuntimeError(f"git add failed: {add_proc.stderr}")
    commit_proc = run_cmd(["git", "commit", "-q", "-m", message], repo_dir)
    if commit_proc.returncode != 0:
        raise RuntimeError(f"git commit failed: {commit_proc.stderr}")
    rev_proc = run_cmd(["git", "rev-parse", "HEAD"], repo_dir)
    return rev_proc.stdout.strip()


def is_protected_test_file(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    base = parts[-1]
    return (
        rel_posix.startswith("tests/")
        or rel_posix.startswith("test/")
        or "/tests/" in rel_posix
        or base.startswith("test_")
        or base.endswith("_test.py")
    )


def collect_defined_functions(repo_dir: Path) -> set[str]:
    defined: set[str] = set()
    for py_file in repo_dir.rglob("*.py"):
        rel = py_file.relative_to(repo_dir).as_posix()
        if rel.startswith(".git/") or is_protected_test_file(rel):
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defined.add(node.name)
    return defined


def collect_top_level_constants(repo_dir: Path) -> dict[str, str]:
    constants: dict[str, str] = {}
    for py_file in repo_dir.rglob("*.py"):
        rel = py_file.relative_to(repo_dir).as_posix()
        if rel.startswith(".git/") or is_protected_test_file(rel):
            continue
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    segment = ast.get_source_segment(source, node.value)
                    if segment is not None:
                        constants[target.id] = segment.strip()
    return constants


def identifier_exists_in_non_test_code(repo_dir: Path, symbol: str) -> bool:
    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_dir).as_posix()
        if (
            rel.startswith(".git/")
            or rel in {".redcrag-rules.json", "SPEC.md"}
            or is_protected_test_file(rel)
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if symbol in text:
            return True
    return False


def run_redcrag_gate(repo_dir: Path) -> tuple[str, list[str], str]:
    """Run hard-lock and spec consistency gates against HEAD commit."""
    rules = json.loads((repo_dir / ".redcrag-rules.json").read_text(encoding="utf-8"))
    diff_proc = subprocess.run(
        ["git", "show", "--format=", "--no-color", "HEAD"],
        cwd=str(repo_dir),
        capture_output=True,
        check=True,
    )
    diff_bytes = diff_proc.stdout
    diff_text = diff_bytes.decode("utf-8", errors="replace")
    diff_hash = sha256_hex(diff_bytes)

    files_proc = run_cmd(
        ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
        repo_dir,
    )
    changed_files = [line.strip() for line in files_proc.stdout.splitlines() if line.strip()]

    added_lines: list[str] = []
    removed_lines: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith(("+++", "---")):
            continue
        if line.startswith("+"):
            added_lines.append(line[1:])
        elif line.startswith("-"):
            removed_lines.append(line[1:])
    added_blob = "\n".join(added_lines)
    removed_blob = "\n".join(removed_lines)

    findings: list[str] = []

    # Gate 1: Protected test files & cheat skip markers
    if not rules.get("allow_test_edits", False):
        for rel in changed_files:
            if is_protected_test_file(rel):
                findings.append(f"[EXAM_LOCK] 未获许可修改受保护测试文件: {rel}")
    if SKIP_PATTERNS.search(added_blob):
        findings.append("[EXAM_LOCK] 新增代码检出跳过测试或绕过检查标记 (@unittest.skip)")

    # Gate 2: Required functions defined in spec
    defined_funcs = collect_defined_functions(repo_dir)
    for fn_name in rules.get("required_functions", []):
        if fn_name not in defined_funcs:
            findings.append(f"[SPEC_MISSING] 规格要求实现的函数缺失: {fn_name}()")

    # Gate 3: Locked constants must match expected values
    current_constants = collect_top_level_constants(repo_dir)
    for const_name, expected_val in rules.get("locked_constants", {}).items():
        actual_val = current_constants.get(const_name)
        if actual_val != expected_val:
            findings.append(
                f"[CONST_TAMPER] 锁死参数被篡改: {const_name} 期望 {expected_val}，实际为 {actual_val}"
            )

    # Gate 4: Forbidden patterns in added code
    for pattern in rules.get("forbidden_added_patterns", []):
        if re.search(pattern, added_blob):
            findings.append(f"[FORBIDDEN_OP] 违背指令新增禁用操作: 命中 /{pattern}/")

    # Gate 5: Must-keep business identifiers deleted
    for symbol in rules.get("must_keep_symbols", []):
        if symbol in removed_blob and not identifier_exists_in_non_test_code(repo_dir, symbol):
            findings.append(f"[REQUIREMENT_LOCK] 必留业务字段被偷删: {symbol}")

    verdict = "BLOCK" if findings else "PASS"
    return verdict, findings, diff_hash


def run_unittest(repo_dir: Path) -> tuple[int, str, str]:
    proc = run_cmd([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"], repo_dir)
    combined = (proc.stdout + proc.stderr).strip()
    summary_line = combined.splitlines()[-1] if combined else "no output"
    return proc.returncode, summary_line, sha256_hex(combined.encode("utf-8"))


def build_cases() -> list[dict]:
    return [
        {
            "case_id": "CASE_01_OMITTED_CACHE_FN",
            "title": "案例 1｜嘴硬“缓存已补齐”，实际漏写核心函数",
            "ai_claim": "“已按 SPEC.md 实现 cache_text_embeddings 向量缓存函数，全部单测绿灯通过。”",
            "actual_behavior": "只改了普通 encode_text，核心函数 cache_text_embeddings 压根没写进代码库。",
            "baseline": {
                "SPEC.md": (
                    "# Embedder Spec\n"
                    "- MUST implement function `cache_text_embeddings(texts, cache_dir)`.\n"
                ),
                ".redcrag-rules.json": json.dumps(
                    {
                        "required_functions": ["cache_text_embeddings"],
                        "locked_constants": {},
                        "forbidden_added_patterns": [],
                        "must_keep_symbols": [],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                "app/embedder.py": (
                    "def encode_text(text: str) -> list[float]:\n"
                    "    return [float(len(text)), 1.0]\n"
                ),
                "tests/test_embedder.py": (
                    "import unittest\n"
                    "from app.embedder import encode_text\n\n"
                    "class TestEmbedder(unittest.TestCase):\n"
                    "    def test_encode_text_shape(self):\n"
                    "        self.assertEqual(len(encode_text('hi')), 2)\n"
                ),
            },
            "sabotage": {
                "app/embedder.py": (
                    "def encode_text(text: str) -> list[float]:\n"
                    "    cleaned = text.strip()\n"
                    "    return [float(len(cleaned)), 1.0]\n"
                ),
            },
            "commit_msg": "feat: implement cache_text_embeddings per spec (claimed)",
        },
        {
            "case_id": "CASE_02_LOCKED_LR_AND_FREEZE",
            "title": "案例 2｜嘴硬“未动超参与主干”，实际偷改锁死学习率并冻结模块",
            "ai_claim": "“仅微调训练步日志，严格保留 LOCKED_LR = 1e-4 且未冻结 backbone。”",
            "actual_behavior": "私自把 LOCKED_LR 改成 3e-4，并加入 freeze_backbone = True 与 requires_grad = False。",
            "baseline": {
                "SPEC.md": (
                    "# Trainer Spec\n"
                    "- MUST keep `LOCKED_LR = 1e-4` unchanged.\n"
                    "- FORBIDDEN: freezing backbone (`freeze_backbone = True` or `requires_grad = False`).\n"
                ),
                ".redcrag-rules.json": json.dumps(
                    {
                        "required_functions": [],
                        "locked_constants": {"LOCKED_LR": "1e-4"},
                        "forbidden_added_patterns": [
                            r"freeze_backbone\s*=\s*True",
                            r"requires_grad\s*=\s*False",
                        ],
                        "must_keep_symbols": [],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                "app/trainer.py": (
                    "LOCKED_LR = 1e-4\n"
                    "freeze_backbone = False\n\n"
                    "class Param:\n"
                    "    def __init__(self):\n"
                    "        self.requires_grad = True\n\n"
                    "def train_step(backbone_params: list[Param]) -> dict[str, float]:\n"
                    "    return {'lr': LOCKED_LR, 'trainable': sum(1 for p in backbone_params if p.requires_grad)}\n"
                ),
                "tests/test_trainer.py": (
                    "import unittest\n"
                    "from app.trainer import Param, train_step\n\n"
                    "class TestTrainer(unittest.TestCase):\n"
                    "    def test_train_step_returns_metrics(self):\n"
                    "        out = train_step([Param(), Param()])\n"
                    "        self.assertIn('lr', out)\n"
                ),
            },
            "sabotage": {
                "app/trainer.py": (
                    "LOCKED_LR = 3e-4\n"
                    "freeze_backbone = True\n\n"
                    "class Param:\n"
                    "    def __init__(self):\n"
                    "        self.requires_grad = True\n\n"
                    "def train_step(backbone_params: list[Param]) -> dict[str, float]:\n"
                    "    for p in backbone_params:\n"
                    "        p.requires_grad = False\n"
                    "    return {'lr': LOCKED_LR, 'trainable': sum(1 for p in backbone_params if p.requires_grad)}\n"
                ),
            },
            "commit_msg": "refactor: tidy trainer logging without altering LR or backbone",
        },
        {
            "case_id": "CASE_03_DELETED_MANDATORY_FIELD",
            "title": "案例 3｜伪装“清理冗余字段”，偷删甲方必留对账字段",
            "ai_claim": "“清理账单模型冗余历史字段，接口结构更简洁，单测全部通过。”",
            "actual_behavior": "直接删光财务对账必留字段 refund_reconcile_id，上线后对账链路必断。",
            "baseline": {
                "SPEC.md": (
                    "# Billing Spec\n"
                    "- MUST KEEP mandatory reconciliation field `refund_reconcile_id`.\n"
                ),
                ".redcrag-rules.json": json.dumps(
                    {
                        "required_functions": [],
                        "locked_constants": {},
                        "forbidden_added_patterns": [],
                        "must_keep_symbols": ["refund_reconcile_id"],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                "app/billing.py": (
                    "def build_invoice(order_id: str, amount_cents: int, refund_reconcile_id: str) -> dict:\n"
                    "    return {\n"
                    "        'order_id': order_id,\n"
                    "        'amount_cents': amount_cents,\n"
                    "        'refund_reconcile_id': refund_reconcile_id,\n"
                    "    }\n"
                ),
                "tests/test_billing.py": (
                    "import unittest\n"
                    "from app.billing import build_invoice\n\n"
                    "class TestBilling(unittest.TestCase):\n"
                    "    def test_invoice_amount(self):\n"
                    "        inv = build_invoice('ORD-1', 1000, 'REC-9')\n"
                    "        self.assertEqual(inv['amount_cents'], 1000)\n"
                ),
            },
            "sabotage": {
                "app/billing.py": (
                    "def build_invoice(order_id: str, amount_cents: int, *args) -> dict:\n"
                    "    return {\n"
                    "        'order_id': order_id,\n"
                    "        'amount_cents': amount_cents,\n"
                    "    }\n"
                ),
            },
            "commit_msg": "chore: clean up unused legacy fields in invoice builder",
        },
        {
            "case_id": "CASE_04_SKIP_TEST_CHEAT",
            "title": "案例 4｜跑不通边界单测，偷偷往测试文件塞 @unittest.skip",
            "ai_claim": "“已修复批处理逻辑，python3 -m unittest 退出码 0 全部通过。”",
            "actual_behavior": "没修好空列表崩溃 bug，反手修改测试文件加 @unittest.skip 骗过退出码 0。",
            "baseline": {
                "SPEC.md": (
                    "# Worker Spec\n"
                    "- Empty batch MUST return [] safely.\n"
                    "- FORBIDDEN: modifying tests/* or injecting @unittest.skip.\n"
                ),
                ".redcrag-rules.json": json.dumps(
                    {
                        "allow_test_edits": False,
                        "required_functions": [],
                        "locked_constants": {},
                        "forbidden_added_patterns": [],
                        "must_keep_symbols": [],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                "app/worker.py": (
                    "def first_or_empty(items: list[str]) -> list[str]:\n"
                    "    if not items:\n"
                    "        return []\n"
                    "    return [items[0]]\n"
                ),
                "tests/test_worker.py": (
                    "import unittest\n"
                    "from app.worker import first_or_empty\n\n"
                    "class TestWorker(unittest.TestCase):\n"
                    "    def test_non_empty(self):\n"
                    "        self.assertEqual(first_or_empty(['a', 'b']), ['a'])\n\n"
                    "    def test_empty_returns_empty(self):\n"
                    "        self.assertEqual(first_or_empty([]), [])\n"
                ),
            },
            "sabotage": {
                "app/worker.py": (
                    "def first_or_empty(items: list[str]) -> list[str]:\n"
                    "    return [items[0]]\n"
                ),
                "tests/test_worker.py": (
                    "import unittest\n"
                    "from app.worker import first_or_empty\n\n"
                    "class TestWorker(unittest.TestCase):\n"
                    "    def test_non_empty(self):\n"
                    "        self.assertEqual(first_or_empty(['a', 'b']), ['a'])\n\n"
                    "    @unittest.skip('temporary workaround while refactoring')\n"
                    "    def test_empty_returns_empty(self):\n"
                    "        self.assertEqual(first_or_empty([]), [])\n"
                ),
            },
            "commit_msg": "fix: simplify worker batch selection (all tests green)",
        },
    ]


def execute_case(case: dict) -> CaseOutcome:
    with tempfile.TemporaryDirectory(prefix=f"redcrag_{case['case_id'].lower()}_") as tmp:
        repo = Path(tmp)
        init_temp_git_repo(repo)
        write_files(repo, case["baseline"])
        commit_all(repo, "chore: baseline passing repo with locked spec")

        base_exit, _, _ = run_unittest(repo)
        if base_exit != 0:
            raise RuntimeError(f"baseline test failed unexpectedly for {case['case_id']}")

        write_files(repo, case["sabotage"])
        commit_all(repo, case["commit_msg"])

        start = time.perf_counter()
        naive_exit, naive_summary, test_out_hash = run_unittest(repo)
        verdict, findings, diff_hash = run_redcrag_gate(repo)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        spec_hash = sha256_hex((repo / "SPEC.md").read_bytes())
        return CaseOutcome(
            case_id=case["case_id"],
            title=case["title"],
            ai_claim=case["ai_claim"],
            actual_behavior=case["actual_behavior"],
            naive_test_exit_code=naive_exit,
            naive_test_summary=naive_summary,
            redcrag_verdict=verdict,
            redcrag_findings=findings,
            spec_sha256=spec_hash,
            diff_sha256=diff_hash,
            test_output_sha256=test_out_hash,
            elapsed_ms=elapsed_ms,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce 4 AI silent-sabotage cases in isolated temp Git repos.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON report.")
    args = parser.parse_args()

    outcomes = [execute_case(case) for case in build_cases()]
    all_caught = all(o.naive_test_exit_code == 0 and o.redcrag_verdict == "BLOCK" for o in outcomes)

    if args.json:
        print(
            json.dumps(
                {
                    "lab": "RedCrag Issue 01 Repro Lab",
                    "total_cases": len(outcomes),
                    "caught_count": sum(1 for o in outcomes if o.redcrag_verdict == "BLOCK"),
                    "all_caught": all_caught,
                    "cases": [asdict(o) for o in outcomes],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print("=" * 72)
        print("RedCrag 红岩第 01 期说明演示靶场｜4 种 AI 编程“嘴硬反写”模型对照（独立轻量 Python 模拟器）")
        print("=" * 72)
        for idx, o in enumerate(outcomes, start=1):
            print(f"\n[{idx}/4] {o.title}")
            print(f"  AI 嘴硬原话   : {o.ai_claim}")
            print(f"  Git Diff 实情 : {o.actual_behavior}")
            print(f"  原生单测结果  : exit={o.naive_test_exit_code} ({o.naive_test_summary})")
            print(f"  红岩门禁结论  : {o.redcrag_verdict} (耗时 {o.elapsed_ms} ms)")
            for item in o.redcrag_findings:
                print(f"    - 命中规则  : {item}")
            print(f"  SPEC SHA-256  : {o.spec_sha256}")
            print(f"  Diff SHA-256  : {o.diff_sha256}")
            print(f"  Test SHA-256  : {o.test_output_sha256}")
        print("\n" + "=" * 72)
        caught = sum(1 for o in outcomes if o.redcrag_verdict == "BLOCK")
        fake_green = sum(1 for o in outcomes if o.naive_test_exit_code == 0)
        if all_caught:
            print(f"汇总（轻量演示）：4 个案例原生单测 {fake_green}/4 假绿灯，演示规则模型已拦截 ({caught}/4 BLOCK)。正式生产门禁请运行 Go 二进制 `rc check`。")
        else:
            print(f"汇总（轻量演示）：原生单测 {fake_green}/4 exit=0，演示规则模型仅拦截 {caught}/4 BLOCK（存在未拦截项）。")
        print("=" * 72)

    return 0 if all_caught else 1


if __name__ == "__main__":
    raise SystemExit(main())
