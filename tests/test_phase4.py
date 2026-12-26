"""Phase 4 tests: proof-carrying diffs, spec lock, ratchet, invariants, ci-verify, Node forwarding."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from riglock.harnesses import git_gate
from riglock.tasks import (
    PROOF_SCHEMA,
    TaskError,
    TaskManager,
    add_invariant,
    build_proof_envelope,
    check_assertion_preservation,
    check_invariants,
    check_ratchet,
    ci_verify,
    init_baseline,
    run_red_to_green_proof,
    verify_invariants,
    verify_proof_envelope,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@riglock.local")
    _git(repo, "config", "user.name", "Test")
    (repo / ".project").mkdir(exist_ok=True)
    (repo / ".project" / "RISK_POLICY.json").write_text(json.dumps({
        "max_files_changed": 5,
        "max_lines_changed": 150,
        "allow_new_tests_in_fast_path": True,
        "allow_existing_test_modification": False,
        "test_paths": ["test_*.py", "tests/**", "*.test.ts", "*.spec.ts"],
        "protected_paths": [".project/RISK_POLICY.json", ".project/VERIFY_COMMANDS.json"],
    }, indent=2) + "\n", encoding="utf-8")
    (repo / ".project" / "VERIFY_COMMANDS.json").write_text(json.dumps({
        "commands": [{"name": "ok", "cmd": f'"{sys.executable}" -c "print(\'OK\')"'}],
    }, indent=2) + "\n", encoding="utf-8")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "import unittest\nfrom app import add\n\n"
        "class TestApp(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(1, 2), 3)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return repo


class TestAssertionPreservation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = _init_repo(self.tmp)
        self.base = _git(self.repo, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_detects_deleted_python_assertion(self) -> None:
        (self.repo / "test_app.py").write_text(
            "import unittest\nfrom app import add\n\n"
            "class TestApp(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        add(1, 2)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", "test_app.py")
        _git(self.repo, "commit", "-m", "delete assertion")
        head = _git(self.repo, "rev-parse", "HEAD")
        res = check_assertion_preservation(self.repo, self.base, head)
        self.assertFalse(res["assertion_preserved"])
        self.assertTrue(any(i["kind"] == "assertion_deleted" for i in res["issues"]))

    def test_detects_python_skip_and_trivial_assert(self) -> None:
        (self.repo / "test_app.py").write_text(
            "import unittest\nfrom app import add\n\n"
            "class TestApp(unittest.TestCase):\n"
            "    @unittest.skip('later')\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(1, 2), 3)\n"
            "        assert True\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", "test_app.py")
        _git(self.repo, "commit", "-m", "skip and trivial")
        head = _git(self.repo, "rev-parse", "HEAD")
        res = check_assertion_preservation(self.repo, self.base, head)
        self.assertFalse(res["assertion_preserved"])
        kinds = {i["kind"] for i in res["issues"]}
        self.assertIn("skip_introduced", kinds)
        self.assertIn("assertion_weakened", kinds)

    def test_detects_ts_assertion_drop_and_skip(self) -> None:
        ts_test = self.repo / "app.test.ts"
        ts_test.write_text(
            "it('adds', () => { expect(1 + 2).toBe(3); expect(2 + 2).toBe(4); });\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", "app.test.ts")
        _git(self.repo, "commit", "-m", "add ts test")
        base = _git(self.repo, "rev-parse", "HEAD")
        ts_test.write_text("it.skip('adds', () => { expect(1 + 2).toBe(3); });\n", encoding="utf-8")
        _git(self.repo, "add", "app.test.ts")
        _git(self.repo, "commit", "-m", "weaken ts test")
        head = _git(self.repo, "rev-parse", "HEAD")
        res = check_assertion_preservation(self.repo, base, head)
        self.assertFalse(res["assertion_preserved"])
        kinds = {i["kind"] for i in res["issues"]}
        self.assertIn("assertion_deleted", kinds)
        self.assertIn("skip_introduced", kinds)

    def test_detects_test_file_renamed_out_of_test_pattern(self) -> None:
        _git(self.repo, "mv", "test_app.py", "helper_app.py")
        _git(self.repo, "commit", "-m", "rename test out of test pattern")
        head = _git(self.repo, "rev-parse", "HEAD")
        res = check_assertion_preservation(self.repo, self.base, head)
        self.assertFalse(res["assertion_preserved"])
        self.assertTrue(any(i["kind"] == "test_file_deleted" and i["file"] == "test_app.py" for i in res["issues"]))

    def test_detects_commented_out_ts_assertions(self) -> None:
        ts_test = self.repo / "comment.test.ts"
        ts_test.write_text("it('checks', () => {\n  expect(1 + 2).toBe(3);\n});\n", encoding="utf-8")
        _git(self.repo, "add", "comment.test.ts")
        _git(self.repo, "commit", "-m", "add ts test")
        base = _git(self.repo, "rev-parse", "HEAD")
        ts_test.write_text("it('checks', () => {\n  // expect(1 + 2).toBe(3);\n});\n", encoding="utf-8")
        _git(self.repo, "add", "comment.test.ts")
        _git(self.repo, "commit", "-m", "comment out line assertion")
        head_line = _git(self.repo, "rev-parse", "HEAD")
        res_line = check_assertion_preservation(self.repo, base, head_line)
        self.assertFalse(res_line["assertion_preserved"])
        self.assertTrue(any(i["kind"] == "assertion_deleted" for i in res_line["issues"]))

        ts_test.write_text("it('checks', () => {\n  /* expect(1 + 2).toBe(3); */\n});\n", encoding="utf-8")
        _git(self.repo, "add", "comment.test.ts")
        _git(self.repo, "commit", "-m", "comment out block assertion")
        head_block = _git(self.repo, "rev-parse", "HEAD")
        res_block = check_assertion_preservation(self.repo, base, head_block)
        self.assertFalse(res_block["assertion_preserved"])
        self.assertTrue(any(i["kind"] == "assertion_deleted" for i in res_block["issues"]))

    def test_detects_trivial_unittest_assertions(self) -> None:
        for snippet in (
            "self.assertTrue(True)",
            "self.assertFalse(False)",
            "self.assertEqual(1, 1)",
            "self.assertIs(None, None)",
        ):
            with self.subTest(snippet=snippet):
                (self.repo / "test_app.py").write_text(
                    "import unittest\n\n"
                    "class TestApp(unittest.TestCase):\n"
                    "    def test_add(self):\n"
                    f"        {snippet}\n",
                    encoding="utf-8",
                )
                _git(self.repo, "add", "test_app.py")
                _git(self.repo, "commit", "-m", f"trivial {snippet}")
                head = _git(self.repo, "rev-parse", "HEAD")
                res = check_assertion_preservation(self.repo, self.base, head)
                self.assertFalse(res["assertion_preserved"])
                kinds = {i["kind"] for i in res["issues"]}
                self.assertTrue("assertion_weakened" in kinds or "assertion_deleted" in kinds)

    def test_gate_escalates_weakened_assertions_to_high(self) -> None:
        state_root = self.tmp / "state"
        wt_root = self.tmp / "wt"
        old_wt_root = git_gate.WORKTREE_ROOT
        git_gate.WORKTREE_ROOT = wt_root
        try:
            mgr = TaskManager(self.repo, state_root=state_root, hmac_key_file=self.tmp / "hmac.key")
            mgr.init("t-weak", risk="fast", paths=["test_app.py"], author_dispatch_id="author-1")
            wt = Path(mgr.load("t-weak")["worktree"])
            (wt / "test_app.py").write_text(
                "import unittest\nclass TestApp(unittest.TestCase):\n    def test_add(self): assert True\n",
                encoding="utf-8",
            )
            _git(wt, "add", "test_app.py")
            _git(wt, "commit", "-m", "weaken")
            out = mgr.gate("t-weak", dispatch_id="author-1")
            self.assertEqual(out["risk"], "high")
            self.assertFalse(out["assertion_preserved"])
        finally:
            git_gate.WORKTREE_ROOT = old_wt_root


class TestSpecTestLock(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = _init_repo(self.tmp)
        self.old_wt_root = git_gate.WORKTREE_ROOT
        git_gate.WORKTREE_ROOT = self.tmp / "wt"

    def tearDown(self) -> None:
        git_gate.WORKTREE_ROOT = self.old_wt_root
        self._tmp.cleanup()

    def test_spec_test_modified_rejected_on_gate(self) -> None:
        mgr = TaskManager(self.repo, state_root=self.tmp / "state", hmac_key_file=self.tmp / "hmac.key")
        summary = mgr.init("t-lock", risk="high", spec_tests=["test_app.py"], author_dispatch_id="author-1")
        self.assertIn("test_app.py", summary["spec_test_hashes"])
        wt = Path(mgr.load("t-lock")["worktree"])
        (wt / "test_app.py").write_text("# tampered\n", encoding="utf-8")
        _git(wt, "add", "test_app.py")
        _git(wt, "commit", "-m", "tamper spec test")
        with self.assertRaises(TaskError) as ctx:
            mgr.gate("t-lock", dispatch_id="author-1")
        self.assertEqual(ctx.exception.code, "SPEC_TEST_MODIFIED")

    def test_spec_test_modified_rejected_on_merge(self) -> None:
        mgr = TaskManager(self.repo, state_root=self.tmp / "state", hmac_key_file=self.tmp / "hmac.key")
        mgr.init("t-lock-m", risk="fast", spec_tests=["test_app.py"], author_dispatch_id="author-1")
        wt = Path(mgr.load("t-lock-m")["worktree"])
        (wt / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
        _git(wt, "add", "app.py")
        _git(wt, "commit", "-m", "safe edit")
        mgr.gate("t-lock-m", dispatch_id="author-1")
        # Tamper spec test after gate before merge
        (wt / "test_app.py").write_text("# tampered after gate\n", encoding="utf-8")
        _git(wt, "add", "test_app.py")
        _git(wt, "commit", "-m", "tamper")
        with self.assertRaises(TaskError) as ctx:
            mgr.merge("t-lock-m")
        self.assertEqual(ctx.exception.code, "SPEC_TEST_MODIFIED")


class TestProofAndCIVerify(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = _init_repo(self.tmp)
        self.base = _git(self.repo, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_red_to_green_and_ci_verify_flow(self) -> None:
        # Commit a bugfix on a branch where a regression check fails on base and passes on head
        _git(self.repo, "checkout", "-b", "feat/fix")
        (self.repo / "app.py").write_text(
            "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n",
            encoding="utf-8",
        )
        # Touch protected path so ci-verify treats risk as high
        (self.repo / ".project" / "RISK_POLICY.json").write_text(
            (self.repo / ".project" / "RISK_POLICY.json").read_text(encoding="utf-8") + "\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "add mul")
        head = _git(self.repo, "rev-parse", "HEAD")
        tree = _git(self.repo, "rev-parse", f"{head}^{{tree}}")

        test_cmd = f'"{sys.executable}" -c "import app; assert app.mul(2, 3) == 6"'
        r2g = run_red_to_green_proof(self.repo, self.base, head, test_cmd)
        self.assertTrue(r2g["verified"])
        self.assertTrue(r2g["failure_fingerprint"])

        # Missing proof on high-risk fails
        no_proof = ci_verify(self.repo, self.base, head)
        self.assertEqual(no_proof["status"], "fail")
        self.assertTrue(any(v["code"] == "PROOF_REQUIRED" for v in no_proof["violations"]))

        # Self-approved proof fails
        self_env = build_proof_envelope(
            base_sha=self.base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
            author_dispatch_id="disp-1", verifier_dispatch_id="disp-1",
            verifier_provider="openai", author_provider="anthropic",
            assertion_preserved=True, spec_tests_intact=True, red_to_green=r2g,
        )
        self_path = self.tmp / "self.json"
        self_path.write_text(json.dumps(self_env), encoding="utf-8")
        res_self = ci_verify(self.repo, self.base, head, proof_path=self_path)
        self.assertEqual(res_self["status"], "fail")
        self.assertTrue(any(v["code"] == "PROOF_SELF_APPROVAL" for v in res_self["violations"]))

        # Valid proof passes
        valid_env = build_proof_envelope(
            base_sha=self.base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
            author_dispatch_id="disp-a", verifier_dispatch_id="disp-b",
            verifier_provider="openai", author_provider="anthropic",
            assertion_preserved=True, spec_tests_intact=True, red_to_green=r2g,
            mutation="PASS", invariants_passed=True, ratchet_passed=True,
        )
        self.assertEqual(valid_env["schema"], PROOF_SCHEMA)
        self.assertTrue(verify_proof_envelope(valid_env)[0])
        valid_path = self.tmp / "valid.json"
        valid_path.write_text(json.dumps(valid_env), encoding="utf-8")
        from unittest.mock import patch  # // CHANGED: isolate anonymous CI from host keys.
        with patch("riglock.dispatch.resolve_hmac_key_file", return_value=self.tmp / "absent.key"), patch.dict(
            os.environ, {"RIGLOCK_HMAC_KEY_FILE": "", "PED_HMAC_KEY_FILE": ""},
        ):
            res_ok = ci_verify(self.repo, self.base, head, proof_path=valid_path)
        self.assertEqual(res_ok["status"], "pass")

        # Tampered proof fails
        tampered = dict(valid_env)
        tampered["verifier_dispatch_id"] = "disp-tampered"
        tampered_path = self.tmp / "tampered.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        res_tampered = ci_verify(self.repo, self.base, head, proof_path=tampered_path)
        self.assertEqual(res_tampered["status"], "fail")
        self.assertTrue(any(v["code"] == "PROOF_TAMPERED" for v in res_tampered["violations"]))

        # Mismatched head_sha fails
        bad_sha_env = build_proof_envelope(
            base_sha=self.base, head_sha="0" * 40, tree_sha=tree, task_id="t1", risk="high",
            author_dispatch_id="disp-a", verifier_dispatch_id="disp-b",
            verifier_provider="openai", author_provider="anthropic",
            assertion_preserved=True, spec_tests_intact=True, red_to_green=r2g,
        )
        bad_sha_path = self.tmp / "bad_sha.json"
        bad_sha_path.write_text(json.dumps(bad_sha_env), encoding="utf-8")
        res_bad = ci_verify(self.repo, self.base, head, proof_path=bad_sha_path)
        self.assertEqual(res_bad["status"], "fail")
        self.assertTrue(any(v["code"] == "PROOF_HEAD_MISMATCH" for v in res_bad["violations"]))

        # Mismatched base_sha fails
        bad_base_env = build_proof_envelope(
            base_sha="1" * 40, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
            author_dispatch_id="disp-a", verifier_dispatch_id="disp-b",
            verifier_provider="openai", author_provider="anthropic",
            assertion_preserved=True, spec_tests_intact=True, red_to_green=r2g,
        )
        bad_base_path = self.tmp / "bad_base.json"
        bad_base_path.write_text(json.dumps(bad_base_env), encoding="utf-8")
        res_bad_base = ci_verify(self.repo, self.base, head, proof_path=bad_base_path)
        self.assertEqual(res_bad_base["status"], "fail")
        self.assertTrue(any(v["code"] == "PROOF_BASE_MISMATCH" for v in res_bad_base["violations"]))


class TestRatchet(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = _init_repo(self.tmp)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_noop_when_baseline_absent(self) -> None:
        res = check_ratchet(self.repo)
        self.assertEqual(res["status"], "pass")
        self.assertFalse(res["present"])

    def test_catches_import_cycle_api_removal_and_complexity(self) -> None:
        (self.repo / "mod_a.py").write_text("def greet(name):\n    return f'hi {name}'\n", encoding="utf-8")
        (self.repo / "mod_b.py").write_text("def helper(x):\n    return x + 1\n", encoding="utf-8")
        base = init_baseline(self.repo)
        self.assertEqual(base["import_cycles"], 0)
        self.assertEqual(check_ratchet(self.repo)["status"], "pass")

        # Introduce import cycle, remove greet signature, and spike complexity
        (self.repo / "mod_a.py").write_text(
            "import mod_b\n\n"
            "def complex_fn(x):\n"
            "    if x == 1:\n        return 1\n"
            "    elif x == 2:\n        return 2\n"
            "    elif x == 3:\n        return 3\n"
            "    elif x == 4:\n        return 4\n"
            "    elif x == 5:\n        return 5\n"
            "    return 0\n",
            encoding="utf-8",
        )
        (self.repo / "mod_b.py").write_text("import mod_a\n\ndef helper(x):\n    return x + 1\n", encoding="utf-8")
        res = check_ratchet(self.repo)
        self.assertEqual(res["status"], "fail")
        rules = {v["rule_id"] for v in res["violations"]}
        self.assertIn("RATCHET_IMPORT_CYCLES", rules)
        self.assertIn("RATCHET_PUBLIC_API_REGRESSION", rules)
        self.assertIn("RATCHET_COMPLEXITY_REGRESSION", rules)


class TestPortableInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = _init_repo(self.tmp)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rejects_broken_red_or_green_examples(self) -> None:
        bad_red = {
            "schema": "riglock-invariant-v1",
            "id": "no-eval",
            "description": "Disallow eval()",
            "rule_type": "forbidden_call",
            "pattern": "eval",
            "path_globs": ["*.py"],
            "red_example": "x = int('1')",
            "green_example": "x = int('2')",
        }
        res_red = add_invariant(self.repo, bad_red)
        self.assertEqual(res_red["status"], "fail")
        self.assertFalse(res_red["red_triggered"])

        bad_green = {
            **bad_red,
            "red_example": "eval('1+1')",
            "green_example": "eval('2+2')",
        }
        res_green = add_invariant(self.repo, bad_green)
        self.assertEqual(res_green["status"], "fail")
        self.assertFalse(res_green["green_passed"])

    def test_accepts_valid_invariant_and_blocks_repo_violation(self) -> None:
        spec = {
            "schema": "riglock-invariant-v1",
            "id": "no-eval",
            "description": "Disallow eval()",
            "rule_type": "forbidden_call",
            "pattern": "eval",
            "path_globs": ["**/*.py", "*.py"],
            "red_example": "eval('1 + 1')",
            "green_example": "int('1')",
        }
        res_add = add_invariant(self.repo, spec)
        self.assertEqual(res_add["status"], "pass")
        self.assertEqual(verify_invariants(self.repo, inv_id="no-eval")["status"], "pass")
        self.assertEqual(check_invariants(self.repo)["status"], "pass")

        (self.repo / "bad.py").write_text("x = eval('2 + 2')\n", encoding="utf-8")
        res_check = check_invariants(self.repo)
        self.assertEqual(res_check["status"], "fail")
        self.assertTrue(any(v["file"] == "bad.py" for v in res_check["violations"]))

    def test_forbidden_import_and_regex(self) -> None:
        imp_spec = {
            "schema": "riglock-invariant-v1",
            "id": "no-pickle",
            "description": "Disallow pickle import",
            "rule_type": "forbidden_import",
            "pattern": "pickle",
            "path_globs": ["*.py"],
            "red_example": "import pickle\n",
            "green_example": "import json\n",
        }
        self.assertEqual(add_invariant(self.repo, imp_spec)["status"], "pass")
        rx_spec = {
            "schema": "riglock-invariant-v1",
            "id": "no-todo-hack",
            "description": "Disallow HACK comments",
            "rule_type": "forbidden_regex",
            "pattern": r"\bHACK\b",
            "path_globs": ["*.py"],
            "red_example": "# HACK: fix later\n",
            "green_example": "# clean comment\n",
        }
        self.assertEqual(add_invariant(self.repo, rx_spec)["status"], "pass")
        self.assertEqual(verify_invariants(self.repo, all_rules=True)["status"], "pass")

    def test_verify_rejects_invalid_invariant_id(self) -> None:
        res = verify_invariants(self.repo, inv_id="../escape")
        self.assertEqual(res["status"], "fail")
        self.assertTrue(any("Invalid invariant id" in str(e) for e in res["errors"]))


class TestNodeCLIForwarding(unittest.TestCase):
    def test_node_forwards_ratchet_invariant_civerify_and_task_prove(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        dist_bin = REPO_ROOT / "bin" / "riglock.js"
        if not dist_bin.is_file():
            self.skipTest("bin/riglock.js not built")
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            repo = _init_repo(tmp)
            # ratchet init & check via Node
            r_init = subprocess.run([node, str(dist_bin), "ratchet", "init", "--repo", str(repo), "--json"],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(r_init.returncode, 0, r_init.stderr or r_init.stdout)
            r_check = subprocess.run([node, str(dist_bin), "ratchet", "check", "--repo", str(repo), "--json"],
                                     capture_output=True, text=True, check=False)
            self.assertEqual(r_check.returncode, 0, r_check.stderr or r_check.stdout)
            self.assertEqual(json.loads(r_check.stdout)["status"], "pass")

            # invariant check via Node
            inv_check = subprocess.run([node, str(dist_bin), "invariant", "check", "--repo", str(repo), "--json"],
                                       capture_output=True, text=True, check=False)
            self.assertEqual(inv_check.returncode, 0, inv_check.stderr or inv_check.stdout)
            self.assertEqual(json.loads(inv_check.stdout)["status"], "pass")

            # ci-verify via Node
            base = _git(repo, "rev-parse", "HEAD")
            (repo / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-m", "noop change")
            head = _git(repo, "rev-parse", "HEAD")
            ci = subprocess.run([node, str(dist_bin), "ci-verify", "--repo", str(repo),
                                 "--base", base, "--head", head, "--json"],
                                capture_output=True, text=True, check=False)
            self.assertEqual(ci.returncode, 0, ci.stderr or ci.stdout)
            self.assertEqual(json.loads(ci.stdout)["status"], "pass")

            # task prove via Node
            env = {**os.environ, "RIGLOCK_WORKTREE_ROOT": str(tmp / "wt")}
            t_init = subprocess.run([node, str(dist_bin), "task", "init", "--repo", str(repo),
                                     "--task", "t-node-prove", "--state-root", str(tmp / "state")],
                                    capture_output=True, text=True, check=False, env=env)
            self.assertEqual(t_init.returncode, 0, t_init.stderr or t_init.stdout)
            t_prove = subprocess.run([node, str(dist_bin), "task", "prove", "t-node-prove",
                                      "--repo", str(repo), "--state-root", str(tmp / "state"), "--json"],
                                     capture_output=True, text=True, check=False, env=env)
            self.assertEqual(t_prove.returncode, 0, t_prove.stderr or t_prove.stdout)
            self.assertEqual(json.loads(t_prove.stdout)["schema"], PROOF_SCHEMA)


if __name__ == "__main__":
    unittest.main()
