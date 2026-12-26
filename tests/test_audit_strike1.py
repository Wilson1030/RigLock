"""Strike-1 regression tests for all 10 verified GPT-6.3-Astra audit findings on 34c4f4b."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock import dispatch
from riglock.gate.contract import CHECKS
from riglock.harnesses import git_gate
from riglock.policy.authorization import issue_authorization_ticket, verify_authorization_ticket
from riglock.policy.env import scrubbed_env
from riglock.storage.store import LeaseContentionError, StateStore
from riglock.tasks import proof
from riglock.tasks.state import TaskError, TaskManager, _repo_guard


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed:\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout.strip()


def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Owner")
    _git(repo, "config", "user.email", "owner@example.invalid")
    (repo / ".project").mkdir(parents=True, exist_ok=True)
    (repo / ".project" / "RISK_POLICY.json").write_text(
        json.dumps(
            {
                "max_files_changed": 5,
                "max_lines_changed": 150,
                "protected_paths": ["db.py", ".project/RISK_POLICY.json"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
        json.dumps({"commands": [{"name": "ok", "cmd": '{PYTHON} -c "print(1)"'}]}) + "\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "test_app.py").write_text(
        "def test_ok():\n    val = 2\n    assert val == 2\n    assert val + 1 == 3\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


class TestFinding1NullJsonProof(unittest.TestCase):
    def test_ci_verify_rejects_null_and_non_dict_proof_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            base = _init_repo(repo)
            (repo / "db.py").write_text("SECRET = 1\n", encoding="utf-8")
            _git(repo, "add", "db.py")
            _git(repo, "commit", "-m", "high risk edit")
            head = _git(repo, "rev-parse", "HEAD")

            for bad_json in ("null", "[]", '"str"', "123"):
                proof_file = tmp / "proof.json"
                proof_file.write_text(bad_json, encoding="utf-8")
                res = proof.ci_verify(repo, base, head, proof_path=proof_file)
                self.assertEqual(res["status"], "fail", f"payload={bad_json} unexpectedly passed: {res}")
                self.assertFalse(res["proof_valid"], f"payload={bad_json} had proof_valid=True")
                self.assertEqual(res["coverage"]["proof_envelope"], "fail")


class TestFinding2TaskGateMissingHmacAndAssertions(unittest.TestCase):
    def test_missing_hmac_does_not_promote_fast_task_to_ready_to_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            _init_repo(repo)
            old_wt = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "wt"
            try:
                mgr = TaskManager(
                    repo,
                    state_root=tmp / "state",
                    hmac_key_file=tmp / "secrets" / "hmac.key",
                )
                init = mgr.init("t-hmac-miss", author_dispatch_id="auth-1")
                wt = Path(init["worktree"])
                (wt / "notes.md").write_text("safe doc\n", encoding="utf-8")
                _git(wt, "add", "notes.md")
                _git(wt, "commit", "-m", "doc")
                with patch.object(dispatch, "sign_record", side_effect=RuntimeError("hmac broken")):
                    out = mgr.gate("t-hmac-miss", dispatch_id="auth-1")
                self.assertEqual(out["status"], "fail", out)
                self.assertEqual(out["coverage"]["hmac_verification"], "missing")
                self.assertNotEqual(out["state"], "ready_to_merge")
                self.assertTrue(out["violations"])
            finally:
                git_gate.WORKTREE_ROOT = old_wt

    def test_failed_assertion_preservation_fails_gate_with_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            _init_repo(repo)
            old_wt = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "wt"
            try:
                mgr = TaskManager(
                    repo,
                    state_root=tmp / "state",
                    hmac_key_file=tmp / "secrets" / "hmac.key",
                )
                init = mgr.init("t-assert-fail", author_dispatch_id="auth-1")
                wt = Path(init["worktree"])
                (wt / "tests" / "test_app.py").write_text("def test_ok():\n    val = 2\n    assert val == 2\n", encoding="utf-8")
                _git(wt, "add", "tests/test_app.py")
                _git(wt, "commit", "-m", "delete assertion")
                out = mgr.gate("t-assert-fail", dispatch_id="auth-1")
                self.assertEqual(out["status"], "fail", out)
                self.assertEqual(out["coverage"]["assertion_preservation"], "fail")
                self.assertTrue(out["violations"])
                self.assertNotEqual(out["state"], "gated")
                self.assertNotEqual(out["state"], "ready_to_merge")
            finally:
                git_gate.WORKTREE_ROOT = old_wt


class TestFinding3CiHmacVerification(unittest.TestCase):
    def test_hmac_verification_in_ci_verify_scope_and_tamper_rejected(self) -> None:
        spec = next(s for s in CHECKS if s.id == "hmac_verification")
        self.assertIn("ci_verify", spec.engine_scope)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            base = _init_repo(repo)
            (repo / "db.py").write_text("SECRET = 1\n", encoding="utf-8")
            _git(repo, "add", "db.py")
            _git(repo, "commit", "-m", "high risk")
            head = _git(repo, "rev-parse", "HEAD")
            tree = _git(repo, "rev-parse", "HEAD^{tree}")
            key_file = tmp / "secrets" / "hmac.key"

            env = proof.build_proof_envelope(
                base_sha=base,
                head_sha=head,
                tree_sha=tree,
                task_id="t1",
                risk="high",
                author_dispatch_id="auth-1",
                verifier_dispatch_id="ver-1",
                author_provider="openai",
                verifier_provider="anthropic",
                assertion_preserved=True,
                spec_tests_intact=True,
                red_to_green={"verified": True, "failure_fingerprint": "fp"},
                mutation="PASS",
                invariants_passed=True,
                ratchet_passed=True,
                oracle_direct=False,
                key_file=key_file,
                repo_root=repo,
            )
            self.assertIn("hmac_sha256", env)
            pf = tmp / "proof.json"
            pf.write_text(json.dumps(env), encoding="utf-8")

            ok_res = proof.ci_verify(repo, base, head, proof_path=pf, hmac_key_file=key_file)
            self.assertEqual(ok_res["status"], "pass", ok_res)
            self.assertEqual(ok_res["coverage"]["hmac_verification"], "pass")
            self.assertTrue(ok_res["hmac_verified"])

            # Tamper HMAC signature while keeping proof_sha256 valid -> must fail!
            bad_env = dict(env)
            bad_env["hmac_sha256"] = "0" * 64
            bad_env["proof_sha256"] = proof.compute_proof_sha256(bad_env)
            bad_pf = tmp / "bad_proof.json"
            bad_pf.write_text(json.dumps(bad_env), encoding="utf-8")
            bad_res = proof.ci_verify(repo, base, head, proof_path=bad_pf, hmac_key_file=key_file)
            self.assertEqual(bad_res["status"], "fail")
            self.assertEqual(bad_res["coverage"]["hmac_verification"], "fail")
            self.assertFalse(bad_res["hmac_verified"])

            # // CHANGED
            del env["hmac_sha256"]
            env["proof_sha256"] = proof.compute_proof_sha256(env)
            pf.write_text(json.dumps(env), encoding="utf-8")
            with patch.dict(os.environ, {"RIGLOCK_HMAC_KEY_FILE": str(key_file)}):
                stripped = proof.ci_verify(repo, base, head, proof_path=pf)
            self.assertEqual(stripped["status"], "fail")
            self.assertEqual(stripped["coverage"]["hmac_verification"], "fail")
            self.assertFalse(stripped["hmac_verified"])
            with patch.dict(os.environ, {"RIGLOCK_HMAC_KEY_FILE": "", "PED_HMAC_KEY_FILE": ""}):
                with patch.object(dispatch, "DEFAULT_HMAC_KEY_FILE", key_file):
                    self.assertEqual(proof.verify_proof_hmac(env)[0], "fail")
                with patch.object(dispatch, "DEFAULT_HMAC_KEY_FILE", tmp / "absent"):
                    anonymous = proof.ci_verify(repo, base, head, proof_path=pf)
                    self.assertEqual(anonymous["status"], "pass")
                    self.assertFalse(anonymous["hmac_verified"])


class TestFinding4SingleUseTicketReplay(unittest.TestCase):
    def test_ticket_consumed_on_first_verification_and_replay_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            _init_repo(repo)
            key_file = tmp / "secrets" / "hmac.key"

            issue_authorization_ticket(
                repo,
                paths=[".project/RISK_POLICY.json"],
                scope="policy_edit",
                key_file=key_file,
            )
            first = git_gate.check_policy_self_protection(
                [".project/RISK_POLICY.json"], repo=repo, key_file=key_file
            )
            self.assertEqual(first, [])
            second = git_gate.check_policy_self_protection(
                [".project/RISK_POLICY.json"], repo=repo, key_file=key_file
            )
            self.assertTrue(second, "Replayed single-use ticket must be rejected")

            # Same single ticket must still cover both checks in ONE gate run when passed via cache.
            issue_authorization_ticket(
                repo,
                paths=[".project/RISK_POLICY.json", "tests/test_app.py"],
                scope="both",
                key_file=key_file,
            )
            consumed_nonce: set[str] = set()
            ok1, _ = verify_authorization_ticket(
                repo, [".project/RISK_POLICY.json"], scope="policy_edit",
                key_file=key_file, consume=True, already_consumed_nonces=consumed_nonce,
            )
            ok2, _ = verify_authorization_ticket(
                repo, ["tests/test_app.py"], scope="test_edit",
                key_file=key_file, consume=True, already_consumed_nonces=consumed_nonce,
            )
            self.assertTrue(ok1)
            self.assertTrue(ok2)
            ok3, _ = verify_authorization_ticket(
                repo, [".project/RISK_POLICY.json"], scope="policy_edit",
                key_file=key_file, consume=True,
            )
            self.assertFalse(ok3)


class TestFinding5PytestAntiGamingBypasses(unittest.TestCase):
    def test_collect_ignore_ignore_glob_m_flag_and_alias_indirection_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)

            (repo / "tests" / "conftest.py").write_text(
                'collect_ignore_glob = ["test_*.py"]\n', encoding="utf-8"
            )
            _git(repo, "add", "tests/conftest.py")
            _git(repo, "commit", "-m", "collect_ignore_glob")
            v1 = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("ANTI_GAMING_CONFIG_BYPASS", {v["rule_id"] for v in v1})

            (repo / "pytest.ini").write_text(
                '[pytest]\naddopts = --ignore-glob=tests/test_*.py -m "not slow"\n',
                encoding="utf-8",
            )
            _git(repo, "add", "pytest.ini")
            _git(repo, "commit", "-m", "ignore-glob and -m")
            v2 = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("ANTI_GAMING_CONFIG_BYPASS", {v["rule_id"] for v in v2})

            (repo / "tests" / "test_indirect_alias.py").write_text(
                "import pytest\n"
                "m = pytest.mark\n"
                "pytestmark = m.skip\n"
                "@m.skip(reason='bypass')\n"
                "def test_ind():\n"
                "    assert 1 == 1\n",
                encoding="utf-8",
            )
            _git(repo, "add", "tests/test_indirect_alias.py")
            _git(repo, "commit", "-m", "indirect alias skip")
            v3 = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("anti_gaming_test_skip", {v["rule_id"] for v in v3})


class TestFinding6And10EnvWhitelist(unittest.TestCase):
    def test_dangerous_git_vars_blocked_and_safe_git_and_update_vars_allowed(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "GIT_CONFIG_PARAMETERS": "'core.hooksPath=/evil'",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.pager",
            "GIT_CONFIG_VALUE_0": "evil",
            "GIT_SSH_COMMAND": "evil",
            "GIT_EXEC_PATH": "/evil",
            "GIT_ASKPASS": "/evil",
            "GIT_EXTERNAL_DIFF": "/evil",
            "GIT_AUTHOR_NAME": "Wilson",
            "GIT_AUTHOR_EMAIL": "w@example.invalid",
            "GIT_COMMITTER_NAME": "Wilson",
            "GIT_COMMITTER_EMAIL": "w@example.invalid",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "RIGLOCK_NO_UPDATE_CHECK": "1",
            "RIGLOCK_NO_AUTO_UPDATE": "1",
            "RIGLOCK_HOME": "/home/u/.riglock",
            "RIGLOCK_HMAC_KEY_FILE": "/secret.key",
            "GITHUB_TOKEN": "ghp_secret",
        }
        cleaned = scrubbed_env(base=base)
        for blocked in (
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_SSH_COMMAND",
            "GIT_EXEC_PATH",
            "GIT_ASKPASS",
            "GIT_EXTERNAL_DIFF",
            "GIT_PAGER",  # // CHANGED
            "RIGLOCK_HMAC_KEY_FILE",
            "GITHUB_TOKEN",
        ):
            self.assertNotIn(blocked, cleaned, f"{blocked} leaked!")
        for allowed in (
            "GIT_AUTHOR_NAME",
            "GIT_AUTHOR_EMAIL",
            "GIT_COMMITTER_NAME",
            "GIT_COMMITTER_EMAIL",
            "GIT_TERMINAL_PROMPT",
            "RIGLOCK_NO_UPDATE_CHECK",
            "RIGLOCK_NO_AUTO_UPDATE",
            "RIGLOCK_HOME",
        ):
            self.assertIn(allowed, cleaned, f"{allowed} unexpectedly stripped!")


class TestFinding7And8RiskAndExitCode(unittest.TestCase):
    def test_git_gate_resolve_risk_tier_escalates_protected_decision_to_high(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)

            class Args:
                feature = ""
                risk_tier = "fast"

            decision = {
                "changed_files": ["db.py"],
                "protected_hits": ["db.py"],
                "policy_touched": [],
                "tests_edited": [],
                "reasons": ["protected:['db.py']"],
            }
            tier = git_gate._resolve_risk_tier(
                repo, Args(), {}, {}, "standard", decision=decision
            )
            self.assertEqual(tier, "high")

    def test_pre_commit_json_failure_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "bad.py").write_text("def broken(:\n", encoding="utf-8")
            _git(repo, "add", "bad.py")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = git_gate.main(["pre-commit-check", "--repo", str(repo), "--format", "json"])
            self.assertEqual(rc, 2)


class TestFinding9SqliteBusyAndHeartbeat(unittest.TestCase):
    def test_sqlite_operational_error_wrapped_as_lease_contention_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(Path(td) / "state.db")
            with patch.object(
                store, "_connect", side_effect=sqlite3.OperationalError("database is locked")
            ):
                with self.assertRaises(LeaseContentionError):
                    store.acquire_lease("repo:test", owner_id="a")

    def test_repo_guard_renews_heartbeat_while_held(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            repo.mkdir()
            db_path = tmp / "state.db"
            with patch("riglock.tasks.state._GUARD_LEASE_TTL", 0.3), patch(
                "riglock.tasks.state._GUARD_HEARTBEAT_INTERVAL", 0.08
            ):
                with _repo_guard(repo, tmp / "state", db_path=db_path):
                    store = StateStore(db_path)
                    scope = f"repo:{repo.resolve()}"
                    first = store.get_lease(scope)
                    assert first is not None
                    time.sleep(0.45)
                    second = store.get_lease(scope)
                    assert second is not None
                    self.assertGreater(second["heartbeat_at"], first["heartbeat_at"])


if __name__ == "__main__":
    unittest.main()
