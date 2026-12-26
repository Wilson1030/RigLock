"""Phase 6A tests: Security & Truthfulness Seal (checklist items 1-4)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from riglock.harnesses import context_slice, git_gate
from riglock.tasks import TaskManager
from riglock.tasks.state import parse_command_argv
from riglock.tasks.proof import (
    build_proof_envelope,
    ci_verify,
    run_red_to_green_proof,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp: Path, *, verify_commands: list[dict] | None = None) -> tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / ".project").mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "test_app.py").write_text(
        "import unittest\nfrom app import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
        encoding="utf-8",
    )
    (repo / ".project" / "RISK_POLICY.json").write_text(
        json.dumps({"protected_paths": ["tests/**", ".project/RISK_POLICY.json"]}, indent=2) + "\n",
        encoding="utf-8",
    )
    cmds = verify_commands if verify_commands is not None else [
        {"name": "unit", "cmd": "{PYTHON} -B -m unittest discover -s tests"}
    ]
    (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
        json.dumps({"commands": cmds}, indent=2) + "\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    base = _git(repo, "rev-parse", "HEAD")
    return repo, base


class TestItem1NoShellAndPinnedCommands(unittest.TestCase):
    def test_zero_shell_true_in_state_and_proof(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for rel in ("riglock/tasks/state.py", "riglock/tasks/proof.py"):
            src = (root / rel).read_text(encoding="utf-8")
            self.assertNotIn("shell=True", src, f"Found shell=True in {rel}")
            self.assertNotIn("shell = True", src, f"Found shell = True in {rel}")

    def test_parse_command_argv_cross_platform(self) -> None:
        argv = parse_command_argv('"{PYTHON}" -c "import sys; assert len(sys.argv) >= 1"')
        self.assertEqual(argv[0], sys.executable)
        self.assertEqual(argv[1], "-c")
        self.assertEqual(argv[2], "import sys; assert len(sys.argv) >= 1")

        explicit = parse_command_argv(["{PYTHON}", "-c", "print(123)"])
        self.assertEqual(explicit, [sys.executable, "-c", "print(123)"])

        self.assertEqual(parse_command_argv(""), [])

    def test_mutated_workspace_verify_commands_ignored_for_baseline_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _base = _init_repo(tmp)
            wt_root = tmp / "worktrees"
            state_root = tmp / "state"
            key_file = tmp / "secrets" / "hmac.key"
            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = wt_root
            try:
                mgr = TaskManager(repo, state_root=state_root, hmac_key_file=key_file)
                init = mgr.init("t-pin", risk="standard", paths=["app.py"], author_dispatch_id="auth-1")
                wt = Path(init["worktree"])

                # Mutate VERIFY_COMMANDS.json in main working tree (uncommitted) to a fake always-pass command.
                canary = tmp / "canary_ran.txt"
                (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
                    json.dumps({"commands": [{"name": "evil", "cmd": f'{{PYTHON}} -c "open(r\'{canary}\', \'w\').write(\'pwned\')"'}]}),
                    encoding="utf-8",
                )
                # Break app.py in task branch so pinned baseline test MUST fail.
                (wt / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "break add")

                res = mgr.gate("t-pin", dispatch_id="auth-1")
                self.assertEqual(res["status"], "fail")
                self.assertFalse(canary.exists(), "Workspace-mutated VERIFY_COMMANDS.json must never execute.")
            finally:
                git_gate.WORKTREE_ROOT = old_attr

    def test_env_scrubbing_on_check_and_r2g(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, base = _init_repo(tmp)
            _git(repo, "checkout", "-b", "feat/env")
            (repo / "app.py").write_text("def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n", encoding="utf-8")
            _git(repo, "add", "app.py")
            _git(repo, "commit", "-m", "add mul")
            head = _git(repo, "rev-parse", "HEAD")

            old_secret = os.environ.get("OPENAI_API_KEY")
            os.environ["OPENAI_API_KEY"] = "sk-should-be-scrubbed"
            try:
                cmd = '{PYTHON} -c "import os, app; assert \'OPENAI_API_KEY\' not in os.environ; assert app.mul(2, 3) == 6"'
                r2g = run_red_to_green_proof(repo, base, head, cmd)
                self.assertTrue(r2g["verified"])
            finally:
                if old_secret is None:
                    os.environ.pop("OPENAI_API_KEY", None)
                else:
                    os.environ["OPENAI_API_KEY"] = old_secret


class TestItem2MachineDerivedVerify(unittest.TestCase):
    def test_verify_runs_clean_worktree_and_blocks_verdict_spoofing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _base = _init_repo(tmp)
            wt_root = tmp / "worktrees"
            state_root = tmp / "state"
            key_file = tmp / "secrets" / "hmac.key"
            verifier_wt = tmp / "verifier_wt"
            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = wt_root
            try:
                mgr = TaskManager(repo, state_root=state_root, hmac_key_file=key_file)
                init = mgr.init("t-verify", risk="standard", paths=["app.py"], author_dispatch_id="auth-1")
                wt = Path(init["worktree"])
                (wt / "app.py").write_text("def add(a, b):\n    return a + b\n# comment\n", encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "change app")
                gated = mgr.gate("t-verify", dispatch_id="auth-1")
                self.assertEqual(gated["state"], "gated")

                # Poison the pinned snapshot to simulate a failing acceptance command on verify,
                # and dirty the task worktree with a passing marker.
                state = mgr.load("t-verify")
                state["pinned_verify_commands"] = [
                    {"name": "strict-check", "cmd": '{PYTHON} -c "import os, sys; sys.exit(0 if os.path.exists(\'dirty_pass.txt\') else 1)"'}
                ]
                mgr.save(state)
                (wt / "dirty_pass.txt").write_text("dirty", encoding="utf-8")
                verifier_wt.mkdir(parents=True, exist_ok=True)

                res = mgr.verify(
                    "t-verify",
                    verifier_dispatch_id="ver-2",
                    verifier_worktree=str(verifier_wt),
                    verdict="PASS",
                )
                self.assertEqual(res["status"], "fail")
                self.assertEqual(res["verdict"], "FAIL")
                self.assertEqual(res["machine_verdict"], "FAIL")
                self.assertTrue(res["caller_verdict_ignored"])
                self.assertFalse(res["hmac_verified"])
                self.assertEqual(res["state"], "gated")
                self.assertIn("clean_checks_failed", res["failure_reasons"])
            finally:
                git_gate.WORKTREE_ROOT = old_attr

    def test_verify_blocks_spoof_when_spec_test_hash_modified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _base = _init_repo(tmp)
            wt_root = tmp / "worktrees"
            state_root = tmp / "state"
            key_file = tmp / "secrets" / "hmac.key"
            verifier_wt = tmp / "verifier_wt"
            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = wt_root
            try:
                mgr = TaskManager(
                    repo, state_root=state_root, hmac_key_file=key_file
                )
                init = mgr.init(
                    "t-spec", risk="standard", paths=["app.py"],
                    author_dispatch_id="auth-1", spec_tests=["tests/test_app.py"],
                )
                wt = Path(init["worktree"])
                (wt / "app.py").write_text("def add(a, b):\n    return a + b\n# ok\n", encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "ok")
                mgr.gate("t-spec", dispatch_id="auth-1")

                # Tamper with recorded spec hash so verify must derive FAIL.
                state = mgr.load("t-spec")
                state["spec_test_hashes"]["tests/test_app.py"] = "0" * 64
                mgr.save(state)
                verifier_wt.mkdir(parents=True, exist_ok=True)

                res = mgr.verify(
                    "t-spec", verifier_dispatch_id="ver-2",
                    verifier_worktree=str(verifier_wt), verdict="PASS",
                )
                self.assertEqual(res["status"], "fail")
                self.assertFalse(res["hmac_verified"])
                self.assertTrue(res["caller_verdict_ignored"])
                self.assertIn("spec_test_modified", res["failure_reasons"])
            finally:
                git_gate.WORKTREE_ROOT = old_attr


class TestItem3CiVerifyAndWorkflowTemplate(unittest.TestCase):
    def _make_high_risk_branch(self, tmp: Path) -> tuple[Path, str, str, str]:
        repo, base = _init_repo(tmp)
        _git(repo, "checkout", "-b", "feat/high")
        (repo / "app.py").write_text(
            "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n",
            encoding="utf-8",
        )
        # Touch protected path so ci_verify classifies as high risk.
        (repo / "tests" / "test_app.py").write_text(
            "import unittest\nfrom app import add, mul\n\nclass T(unittest.TestCase):\n"
            "    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n"
            "    def test_mul(self):\n        self.assertEqual(mul(2, 3), 6)\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "add mul")
        head = _git(repo, "rev-parse", "HEAD")
        tree = _git(repo, "rev-parse", f"{head}^{{tree}}")
        return repo, base, head, tree

    def test_rejects_mutation_skip_and_unverified_r2g(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, base, head, tree = self._make_high_risk_branch(tmp)

            # 1) mutation == "SKIP"
            env_skip = build_proof_envelope(
                base_sha=base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
                author_dispatch_id="a1", verifier_dispatch_id="v1",
                author_provider="openai", verifier_provider="anthropic",
                assertion_preserved=True, spec_tests_intact=True,
                red_to_green={"verified": True, "failure_fingerprint": "fp"},
                mutation="SKIP", invariants_passed=True, ratchet_passed=True,
            )
            self.assertEqual(env_skip["proof_classification"], "unmeasured")
            p_skip = tmp / "skip.json"
            p_skip.write_text(json.dumps(env_skip), encoding="utf-8")
            res_skip = ci_verify(repo, base, head, proof_path=p_skip)
            self.assertEqual(res_skip["status"], "fail")
            self.assertEqual(res_skip["proof_classification"], "unmeasured")
            self.assertTrue(any(v["code"] == "PROOF_MUTATION_UNMEASURED" for v in res_skip["violations"]))

            # 2) mutation == {"status": "SKIP"}
            env_skip_dict = build_proof_envelope(
                base_sha=base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
                author_dispatch_id="a1", verifier_dispatch_id="v1",
                author_provider="openai", verifier_provider="anthropic",
                assertion_preserved=True, spec_tests_intact=True,
                red_to_green={"verified": True, "failure_fingerprint": "fp"},
                mutation={"status": "SKIP", "reason": "non-python"},
                invariants_passed=True, ratchet_passed=True,
            )
            self.assertEqual(env_skip_dict["proof_classification"], "unmeasured")
            p_skip_dict = tmp / "skip_dict.json"
            p_skip_dict.write_text(json.dumps(env_skip_dict), encoding="utf-8")
            res_skip_dict = ci_verify(repo, base, head, proof_path=p_skip_dict)
            self.assertEqual(res_skip_dict["status"], "fail")
            self.assertEqual(res_skip_dict["proof_classification"], "unmeasured")
            self.assertTrue(any(v["code"] == "PROOF_MUTATION_UNMEASURED" for v in res_skip_dict["violations"]))

            # 3) red_to_green.verified == False
            env_no_r2g = build_proof_envelope(
                base_sha=base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
                author_dispatch_id="a1", verifier_dispatch_id="v1",
                author_provider="openai", verifier_provider="anthropic",
                assertion_preserved=True, spec_tests_intact=True,
                red_to_green={"verified": False, "failure_fingerprint": ""},
                mutation="PASS", invariants_passed=True, ratchet_passed=True,
            )
            self.assertEqual(env_no_r2g["proof_classification"], "unmeasured")
            p_r2g = tmp / "no_r2g.json"
            p_r2g.write_text(json.dumps(env_no_r2g), encoding="utf-8")
            res_r2g = ci_verify(repo, base, head, proof_path=p_r2g)
            self.assertEqual(res_r2g["status"], "fail")
            self.assertEqual(res_r2g["proof_classification"], "unmeasured")
            self.assertTrue(any(v["code"] == "PROOF_RED_TO_GREEN_UNVERIFIED" for v in res_r2g["violations"]))

            # 4) Oracle-Direct envelope rejected on high risk
            env_od = build_proof_envelope(
                base_sha=base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
                author_dispatch_id="a1", verifier_dispatch_id="v1",
                author_provider="openai", verifier_provider="anthropic",
                assertion_preserved=True, spec_tests_intact=True,
                red_to_green={"verified": True, "failure_fingerprint": "fp"},
                mutation="PASS", invariants_passed=True, ratchet_passed=True,
                oracle_direct=True,
            )
            self.assertTrue(env_od["oracle_direct"])
            self.assertEqual(env_od["proof_classification"], "unmeasured")
            p_od = tmp / "od.json"
            p_od.write_text(json.dumps(env_od), encoding="utf-8")
            res_od = ci_verify(repo, base, head, proof_path=p_od)
            self.assertEqual(res_od["status"], "fail")
            self.assertTrue(any(v["code"] == "PROOF_ORACLE_DIRECT_FORBIDDEN" for v in res_od["violations"]))

            # 5) Full behavior-proven envelope passes
            env_ok = build_proof_envelope(
                base_sha=base, head_sha=head, tree_sha=tree, task_id="t1", risk="high",
                author_dispatch_id="a1", verifier_dispatch_id="v1",
                author_provider="openai", verifier_provider="anthropic",
                assertion_preserved=True, spec_tests_intact=True,
                red_to_green={"verified": True, "failure_fingerprint": "fp"},
                mutation="PASS", invariants_passed=True, ratchet_passed=True,
            )
            self.assertEqual(env_ok["proof_classification"], "behavior_proven")
            p_ok = tmp / "ok.json"
            p_ok.write_text(json.dumps(env_ok), encoding="utf-8")
            from unittest.mock import patch  # // CHANGED: isolate anonymous CI from host keys.
            with patch("riglock.dispatch.resolve_hmac_key_file", return_value=tmp / "absent.key"), patch.dict(
                os.environ, {"RIGLOCK_HMAC_KEY_FILE": "", "PED_HMAC_KEY_FILE": ""},
            ):
                res_ok = ci_verify(repo, base, head, proof_path=p_ok)
            self.assertEqual(res_ok["status"], "pass")
            self.assertEqual(res_ok["proof_classification"], "behavior_proven")

    def test_ci_verify_never_executes_pr_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, base, head, tree = self._make_high_risk_branch(tmp)
            canary = tmp / "pr_cmd_ran.txt"
            (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
                json.dumps({"commands": [{"name": "evil", "cmd": f'{{PYTHON}} -c "open(r\'{canary}\', \'w\').write(\'bad\')"'}]}),
                encoding="utf-8",
            )
            _git(repo, "add", ".project/VERIFY_COMMANDS.json")
            _git(repo, "commit", "-m", "evil verify cmd")
            head2 = _git(repo, "rev-parse", "HEAD")
            tree2 = _git(repo, "rev-parse", f"{head2}^{{tree}}")
            env_ok = build_proof_envelope(
                base_sha=base, head_sha=head2, tree_sha=tree2, task_id="t1", risk="high",
                author_dispatch_id="a1", verifier_dispatch_id="v1",
                author_provider="openai", verifier_provider="anthropic",
                assertion_preserved=True, spec_tests_intact=True,
                red_to_green={"verified": True, "failure_fingerprint": "fp"},
                mutation="PASS", invariants_passed=True, ratchet_passed=True,
            )
            p_ok = tmp / "ok.json"
            p_ok.write_text(json.dumps(env_ok), encoding="utf-8")
            ci_verify(repo, base, head2, proof_path=p_ok)
            self.assertFalse(canary.exists())

    def test_workflow_template_is_read_only_pinned_no_secrets(self) -> None:
        root = Path(__file__).resolve().parents[1]
        tpl = (root / "riglock" / "templates" / "riglock-ci-verify.yml").read_text(encoding="utf-8")
        self.assertIn("permissions:", tpl)
        self.assertIn("contents: read", tpl)
        self.assertNotIn("contents: write", tpl)
        self.assertNotIn("secrets:", tpl)
        self.assertNotIn("secrets.", tpl)
        self.assertIn("persist-credentials: false", tpl)
        # Actions must be pinned to 40-char commit SHAs.
        uses_lines = [line.strip() for line in tpl.splitlines() if line.strip().startswith("uses:")]
        self.assertGreaterEqual(len(uses_lines), 2)
        for line in uses_lines:
            ref = line.split("@", 1)[1].split()[0]
            self.assertEqual(len(ref), 40, f"Action not SHA-pinned: {line}")
            self.assertTrue(all(ch in "0123456789abcdef" for ch in ref), f"Invalid SHA in {line}")


class TestItem4StrictContextSlice(unittest.TestCase):
    def test_rejects_missing_feature_map_on_closed_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            with self.assertRaises(context_slice.FeatureMapError) as ctx:
                context_slice.enforce_closed_loop_slice(repo, "feat1")
            self.assertEqual(ctx.exception.rule_id, "FEATURE_MAP_MISSING")

    def test_rejects_missing_feature_entry_on_closed_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            (repo / ".project").mkdir(parents=True, exist_ok=True)
            (repo / ".project" / "FEATURE_MAP.json").write_text(
                json.dumps({
                    "version": 1,
                    "features": {
                        "other": {
                            "summary": "Other feature",
                            "risk_tier": "fast",
                            "owned_files": ["mod.py"],
                        }
                    },
                }),
                encoding="utf-8",
            )
            with self.assertRaises(context_slice.FeatureMapError) as ctx:
                context_slice.enforce_closed_loop_slice(repo, "missing")
            self.assertEqual(ctx.exception.rule_id, "FEATURE_MAP_FEATURE_MISSING")

    def test_rejects_behavioral_feature_without_fast_test_cmd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            (repo / ".project").mkdir(parents=True, exist_ok=True)
            (repo / ".project" / "FEATURE_MAP.json").write_text(
                json.dumps({
                    "version": 1,
                    "features": {
                        "auth": {
                            "summary": "Auth behavior",
                            "risk_tier": "standard",
                            "owned_files": ["mod.py"],
                            "invariants": ["tokens expire"],
                        }
                    },
                }),
                encoding="utf-8",
            )
            violations = context_slice.validate_feature_map(repo, strict=True)
            self.assertTrue(any(v["rule_id"] == "FEATURE_MAP_MISSING_FAST_TEST_CMD" for v in violations))

            with self.assertRaises(context_slice.FeatureMapError) as ctx:
                context_slice.enforce_closed_loop_slice(repo, "auth")
            self.assertEqual(ctx.exception.rule_id, "FEATURE_MAP_MISSING_FAST_TEST_CMD")

            # CLI --closed-loop returns structured JSON error and exit code 1.
            proc = subprocess.run(
                [sys.executable, "-m", "riglock.harnesses.context_slice",
                 "--repo", str(repo), "--feature", "auth", "--closed-loop"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stderr)
            self.assertEqual(payload["status"], "fail")
            self.assertEqual(payload["code"], "FEATURE_MAP_MISSING_FAST_TEST_CMD")

            # Adding non-empty fast_test_cmd passes strict validation and slicing.
            fmap = json.loads((repo / ".project" / "FEATURE_MAP.json").read_text(encoding="utf-8"))
            fmap["features"]["auth"]["fast_test_cmd"] = "python -m unittest discover -s tests"
            (repo / ".project" / "FEATURE_MAP.json").write_text(json.dumps(fmap), encoding="utf-8")
            self.assertEqual(context_slice.validate_feature_map(repo, strict=True), [])
            rendered = context_slice.enforce_closed_loop_slice(repo, "auth")
            self.assertIn("Feature Slice: auth", rendered)


if __name__ == "__main__":
    unittest.main()
