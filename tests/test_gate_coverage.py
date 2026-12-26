"""Wave 1 regression tests: gate coverage matrix, unified envelope, exit codes, risk & env."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock import cli
from riglock.harnesses import git_gate
from riglock.tasks import proof
from riglock.tasks.mcp_server import RigLockMCPServer
from riglock.tasks.state import TaskManager


def _git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed:\n{proc.stdout}\n{proc.stderr}")
    return proc


def _init_fixture_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Fixture Owner")
    _git(repo, "config", "user.email", "owner@example.invalid")
    policy = {
        "max_files_changed": 5,
        "max_lines_changed": 150,
        "allow_new_tests_in_fast_path": True,
        "allow_existing_test_modification": False,
        "test_paths": ["tests/**", "test_*.py"],
        "protected_paths": ["db.py", ".project/RISK_POLICY.json", ".project/VERIFY_COMMANDS.json"],
        "custom_diff_rules": [],
    }
    verify = {
        "commands": [
            {
                "name": "ast",
                "cmd": '{PYTHON} -c "import ast,pathlib; ast.parse(pathlib.Path(\'app.py\').read_text(encoding=\'utf-8\')); print(\'OK\')"',
            }
        ]
    }
    (repo / ".project").mkdir(parents=True, exist_ok=True)
    (repo / ".project" / "RISK_POLICY.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    (repo / ".project" / "VERIFY_COMMANDS.json").write_text(json.dumps(verify, indent=2) + "\n", encoding="utf-8")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "test_app.py").write_text(
        "from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    (repo / ".riglock" / "invariants").mkdir(parents=True, exist_ok=True)
    (repo / ".riglock" / "invariants" / "no-eval.json").write_text(
        json.dumps(
            {
                "schema": "riglock-invariant-v1",
                "id": "no-eval",
                "description": "Disallow eval()",
                "rule_type": "forbidden_call",
                "pattern": "eval",
                "path_globs": ["**/*.py"],
                "red_example": "eval('1')\n",
                "green_example": "int('1')\n",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


class TestGateContractAndEnvelope(unittest.TestCase):
    def test_contract_registry_and_envelope_schema(self) -> None:
        from riglock.gate.contract import CHECKS, CheckOutcome, CheckSpec
        from riglock.gate.envelope import (
            ENVELOPE_SCHEMA,
            build_envelope,
            exit_code_for_status,
            validate_envelope,
        )

        self.assertIsInstance(CHECKS, tuple)
        self.assertGreaterEqual(len(CHECKS), 5)
        ids = {spec.id for spec in CHECKS}
        for required in (
            "assertion_preservation",
            "invariants",
            "ratchet",
            "static_quality_gate",
            "public_signature_lock",
            "tree_stability",
            "hmac_verification",
        ):
            self.assertIn(required, ids)
        for spec in CHECKS:
            self.assertIsInstance(spec, CheckSpec)
        outcome = CheckOutcome(
            id="invariants",
            status="pass",
            violations=(),
            evidence={"checked": 1},
            cost_ms=1.2,
        )
        self.assertEqual(outcome.status, "pass")

        head_sha = "a" * 40
        env = build_envelope(
            status="pass",
            head=head_sha,
            coverage={"invariants": "pass"},
            data={"task": "t1"},
            violations=[],
        )
        self.assertEqual(env["schema_version"], ENVELOPE_SCHEMA)
        self.assertEqual(env["schema_version"], "riglock-envelope-v1")
        self.assertEqual(env["head"], head_sha)
        self.assertEqual(validate_envelope(env), [])
        self.assertEqual(exit_code_for_status("pass"), 0)
        self.assertEqual(exit_code_for_status("error"), 1)
        self.assertEqual(exit_code_for_status("fail"), 2)
        self.assertEqual(exit_code_for_status("blocked"), 2)
        self.assertEqual(exit_code_for_status("audit_required"), 3)

    def test_git_gate_emit_json_preserves_metadata_in_envelope(self) -> None:
        head = "b" * 40
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            git_gate.emit(
                "fail",
                task="task-1",
                head=head,
                mode="standard",
                diff_stat="1 files, +2 lines",
                evidence="/tmp/ev",
                fmt="json",
            )
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["schema_version"], "riglock-envelope-v1")
        self.assertEqual(payload["status"], "fail")
        self.assertEqual(payload["head"], head)
        self.assertEqual(payload["data"]["task"], "task-1")
        self.assertEqual(payload["data"]["mode"], "standard")
        self.assertEqual(payload["data"]["diff_stat"], "1 files, +2 lines")
        self.assertEqual(payload["data"]["evidence"], "/tmp/ev")

    def test_cli_emit_json_never_returns_zero_on_failure_statuses(self) -> None:
        for status, expected in (
            ("pass", 0),
            ("ok", 0),
            ("error", 1),
            ("fail", 2),
            ("blocked", 2),
            ("audit_required", 3),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli._emit_json({"status": status, "violations": []})
            self.assertEqual(rc, expected, f"status={status} returned {rc}, expected {expected}")

    def test_missing_check_appears_as_missing_in_coverage(self) -> None:
        from riglock.gate.engine import UnifiedGateEngine

        engine = UnifiedGateEngine()
        outcomes = engine.run(
            engine="ci_verify",
            risk_tier="standard",
            handlers={},
        )
        cov = engine.coverage_map(outcomes)
        self.assertIn("invariants", cov)
        self.assertEqual(cov["invariants"], "missing")
        self.assertEqual(cov["ratchet"], "missing")
        self.assertEqual(cov["static_quality_gate"], "missing")


class TestRiskAndEnvUnification(unittest.TestCase):
    def test_classify_risk_defaults_standard_and_is_not_sticky(self) -> None:
        from riglock.policy.risk import classify_risk

        self.assertEqual(classify_risk(), "standard")
        risky_decision = {
            "changed_files": ["db.py"],
            "protected_hits": ["db.py"],
            "policy_touched": [],
            "tests_edited": [],
            "reasons": ["protected:['db.py']"],
        }
        clean_decision = {
            "changed_files": ["notes.md"],
            "protected_hits": [],
            "policy_touched": [],
            "tests_edited": [],
            "reasons": [],
        }
        self.assertEqual(classify_risk(risky_decision), "high")
        self.assertEqual(classify_risk(clean_decision), "fast")

    def test_task_manager_risk_drops_after_risky_diff_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            _init_fixture_repo(repo)
            old_wt = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "wt"
            try:
                mgr = TaskManager(
                    repo,
                    state_root=tmp / "state",
                    hmac_key_file=tmp / "secrets" / "hmac.key",
                )
                init = mgr.init("t-unstick", author_dispatch_id="auth-1")
                wt = Path(init["worktree"])
                (wt / "db.py").write_text("X = 1\n", encoding="utf-8")
                _git(wt, "add", "db.py")
                _git(wt, "commit", "-m", "touch protected")
                first = mgr.gate("t-unstick", dispatch_id="auth-1")
                self.assertEqual(first["risk"], "high")

                # Reset branch to remove risky db.py edit and add safe notes.md edit.
                _git(wt, "reset", "--hard", "main")
                (wt / "notes.md").write_text("safe doc update\n", encoding="utf-8")
                _git(wt, "add", "notes.md")
                _git(wt, "commit", "-m", "safe edit")
                second = mgr.gate("t-unstick", dispatch_id="auth-1")
                self.assertEqual(second["risk"], "fast")
            finally:
                git_gate.WORKTREE_ROOT = old_wt

    def test_unified_scrubbed_env_strips_secrets_and_git_gate_uses_it(self) -> None:
        from riglock.policy.env import scrubbed_env

        base = {
            "PATH": os.environ.get("PATH", ""),
            "GITHUB_TOKEN": "ghp_secret",
            "ANTHROPIC_AUTH_TOKEN": "sk-ant-secret",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "GIT_ASKPASS": "/bin/evil",
            "OPENAI_API_KEY": "sk-secret",
        }
        cleaned = scrubbed_env(base=base)
        for secret in ("GITHUB_TOKEN", "ANTHROPIC_AUTH_TOKEN", "AWS_SECRET_ACCESS_KEY", "GIT_ASKPASS", "OPENAI_API_KEY"):
            self.assertNotIn(secret, cleaned)
        self.assertIn("PATH", cleaned)

        with patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_leak", "AWS_SECRET_ACCESS_KEY": "aws_leak"}, clear=False):
            proc = git_gate.sh(
                [sys.executable, "-c", "import os; print(os.environ.get('GITHUB_TOKEN',''), os.environ.get('AWS_SECRET_ACCESS_KEY',''))"],
                Path.cwd(),
            )
        self.assertEqual(proc.stdout.strip(), "")

    def test_dead_code_removed_and_orca_provenance_opt_in(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.assertFalse((root / "riglock" / "harnesses" / "artifact_checks.py").exists())
        self.assertFalse((root / "riglock" / "harnesses" / "ped_dispatch.py").exists())

        with patch.dict(os.environ, {"ORCA_CLI_COMMAND": "orca"}, clear=False), patch.object(
            git_gate.subprocess, "run"
        ) as mock_run:
            self.assertFalse(git_gate.verify_orca_dispatch_provenance("disp-1"))
            mock_run.assert_not_called()


class TestCrossEngineCoverageParity(unittest.TestCase):
    def test_same_fixture_diff_matches_across_all_four_engines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            base = _init_fixture_repo(repo)
            old_wt = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "wt"
            key_file = tmp / "secrets" / "hmac.key"
            state_root = tmp / "state"
            try:
                # Initialize offline locks so git_gate.cmd_gate runs cleanly.
                git_gate.main(["init-repo", "--repo", str(repo)])
                _git(repo, "add", "-A")
                _git(repo, "commit", "-m", "init locks", check=False)
                base = _git(repo, "rev-parse", "HEAD").stdout.strip()

                # 1. git_gate CLI `gate`
                git_gate.main(["spawn", "--repo", str(repo), "--task", "gg1", "--hmac-key-file", str(key_file)])
                gg_meta = git_gate.meta_task(repo, "gg1")
                gg_wt = Path(gg_meta["worktree"])
                (gg_wt / "app.py").write_text(
                    "def add(a: int, b: int) -> int:\n    return a + b\n\ndef sub(a: int, b: int) -> int:\n    return a - b\n",
                    encoding="utf-8",
                )
                _git(gg_wt, "add", "app.py")
                _git(gg_wt, "commit", "-m", "add sub")
                gg_head = _git(gg_wt, "rev-parse", "HEAD").stdout.strip()

                gg_buf = io.StringIO()
                with contextlib.redirect_stdout(gg_buf):
                    gg_rc = git_gate.main(
                        ["gate", "--repo", str(repo), "--task", "gg1", "--format", "json", "--hmac-key-file", str(key_file)]
                    )
                self.assertEqual(gg_rc, 0, gg_buf.getvalue())
                gg_env = json.loads(gg_buf.getvalue())
                self.assertEqual(gg_env["schema_version"], "riglock-envelope-v1")
                self.assertEqual(gg_env["status"], "pass")
                self.assertEqual(gg_env["head"], gg_head)

                # 2. TaskManager.gate
                mgr = TaskManager(repo, state_root=state_root, hmac_key_file=key_file)
                t_init = mgr.init("tg1", author_dispatch_id="auth-1")
                t_wt = Path(t_init["worktree"])
                (t_wt / "app.py").write_text(
                    "def add(a: int, b: int) -> int:\n    return a + b\n\ndef sub(a: int, b: int) -> int:\n    return a - b\n",
                    encoding="utf-8",
                )
                _git(t_wt, "add", "app.py")
                _git(t_wt, "commit", "-m", "add sub")
                tg_out = mgr.gate("tg1", dispatch_id="auth-1")
                self.assertEqual(tg_out["schema_version"], "riglock-envelope-v1")
                self.assertTrue(tg_out["gate_hmac_verified"])

                # 3. MCP verify_change
                server = RigLockMCPServer(repo, state_root=state_root, hmac_key_file=key_file)
                mcp_resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "verify_change", "arguments": {"task_id": "tg1", "dispatch_id": "auth-1"}},
                    }
                )
                assert mcp_resp is not None
                mcp_payload = json.loads(mcp_resp["result"]["content"][0]["text"])
                self.assertEqual(mcp_payload["gate"]["schema_version"], "riglock-envelope-v1")

                # 4. ci-verify
                ci_out = proof.ci_verify(repo, base, gg_head)
                self.assertEqual(ci_out["schema_version"], "riglock-envelope-v1")
                self.assertEqual(ci_out["status"], "pass")

                # Shared core checks must be present with matching statuses across all 4 engines.
                shared_checks = {
                    "assertion_preservation",
                    "invariants",
                    "ratchet",
                    "static_quality_gate",
                    "public_signature_lock",
                }
                gg_cov = {k: gg_env["coverage"][k] for k in shared_checks}
                tg_cov = {k: tg_out["coverage"][k] for k in shared_checks}
                mcp_cov = {k: mcp_payload["gate"]["coverage"][k] for k in shared_checks}
                ci_cov = {k: ci_out["coverage"][k] for k in shared_checks}
                self.assertEqual(gg_cov, tg_cov)
                self.assertEqual(tg_cov, mcp_cov)
                self.assertEqual(tg_cov, ci_cov)
                self.assertNotIn("missing", gg_cov.values())

                # Failing invariant commit should produce exit code 2 on ci-verify CLI.
                (gg_wt / "app.py").write_text("eval('1')\n", encoding="utf-8")
                _git(gg_wt, "add", "app.py")
                _git(gg_wt, "commit", "-m", "bad eval")
                bad_head = _git(gg_wt, "rev-parse", "HEAD").stdout.strip()
                bad_buf = io.StringIO()
                with contextlib.redirect_stdout(bad_buf):
                    bad_rc = cli.main(["ci-verify", "--repo", str(repo), "--base", base, "--head", bad_head, "--json"])
                self.assertEqual(bad_rc, 2)
                bad_env = json.loads(bad_buf.getvalue())
                self.assertEqual(bad_env["schema_version"], "riglock-envelope-v1")
                self.assertEqual(bad_env["status"], "fail")
                self.assertEqual(bad_env["coverage"]["invariants"], "fail")
            finally:
                git_gate.WORKTREE_ROOT = old_wt


if __name__ == "__main__":
    unittest.main()
