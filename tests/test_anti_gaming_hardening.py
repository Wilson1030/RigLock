"""Wave 2 regression tests: 3-layer anti-gaming hardening and signed HMAC authorization tickets."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from riglock import cli
from riglock.harnesses import git_gate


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
        json.dumps({"max_files_changed": 5, "max_lines_changed": 150}) + "\n", encoding="utf-8"
    )
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "test_sample.py").write_text(
        "def test_add():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


class TestConfigLayerAntiGaming(unittest.TestCase):
    def test_conftest_pytest_collection_modifyitems_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "tests" / "conftest.py").write_text(
                "def pytest_collection_modifyitems(items):\n    items.clear()\n",
                encoding="utf-8",
            )
            _git(repo, "add", "tests/conftest.py")
            _git(repo, "commit", "-m", "add conftest hook")
            viols = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            rule_ids = {v["rule_id"] for v in viols}
            self.assertIn("ANTI_GAMING_CONFIG_BYPASS", rule_ids)

    def test_pytest_ini_and_pyproject_deselect_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "pytest.ini").write_text("[pytest]\naddopts = --deselect tests/test_sample.py\n", encoding="utf-8")
            _git(repo, "add", "pytest.ini")
            _git(repo, "commit", "-m", "deselect in pytest.ini")
            viols_ini = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("ANTI_GAMING_CONFIG_BYPASS", {v["rule_id"] for v in viols_ini})

            (repo / "pyproject.toml").write_text(
                '[tool.pytest.ini_options]\naddopts = "-k not slow --ignore=tests/bad"\n',
                encoding="utf-8",
            )
            _git(repo, "add", "pyproject.toml")
            _git(repo, "commit", "-m", "deselect in pyproject")
            viols_pyproj = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("ANTI_GAMING_CONFIG_BYPASS", {v["rule_id"] for v in viols_pyproj})


class TestSemanticAstSkipDetection(unittest.TestCase):
    def test_aliased_and_pytestmark_skips_blocked_but_comments_docstrings_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            (repo / "tests" / "test_alias.py").write_text(
                "from pytest import mark\n\n@mark.skip(reason='bypass')\ndef test_a():\n    assert 1 == 1\n",
                encoding="utf-8",
            )
            _git(repo, "add", "tests/test_alias.py")
            _git(repo, "commit", "-m", "aliased skip")
            viols_alias = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("anti_gaming_test_skip", {v["rule_id"] for v in viols_alias})

            (repo / "tests" / "test_mark_assign.py").write_text(
                "import pytest\npytestmark = pytest.mark.skip\n\ndef test_b():\n    assert 2 == 2\n",
                encoding="utf-8",
            )
            _git(repo, "add", "tests/test_mark_assign.py")
            _git(repo, "commit", "-m", "pytestmark skip")
            viols_pm = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertIn("anti_gaming_test_skip", {v["rule_id"] for v in viols_pm})

            # Comments and docstrings mentioning skip markers must NOT false-positive.
            (repo / "tests" / "test_clean_doc.py").write_text(
                '"""Explains why @pytest.mark.skip and unittest.skip are forbidden."""\n'
                "# Never call pytest.skip('x') here\n"
                "def test_ok():\n    assert 3 == 3\n",
                encoding="utf-8",
            )
            _git(repo, "add", "tests/test_clean_doc.py")
            _git(repo, "commit", "-m", "clean docs")
            viols_clean = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
            self.assertEqual(viols_clean, [])


class TestSignedAuthorizationTicket(unittest.TestCase):
    def test_unsigned_env_bypasses_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            with patch.dict(os.environ, {"PED_ALLOW_POLICY_EDIT": "1", "PED_ALLOW_TEST_EDIT": "1"}, clear=False):
                policy_viols = git_gate.check_policy_self_protection([".project/RISK_POLICY.json"], repo=repo)
                self.assertTrue(policy_viols, "PED_ALLOW_POLICY_EDIT=1 must NOT bypass policy self-protection")

                (repo / "tests" / "test_sample.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
                _git(repo, "add", "tests/test_sample.py")
                _git(repo, "commit", "-m", "drop assertion")
                test_viols = git_gate.check_anti_gaming(repo, ("HEAD~1..HEAD",))
                self.assertIn("anti_gaming_assertion_drop", {v["rule_id"] for v in test_viols})

    def test_hmac_ticket_cli_allows_exact_head_and_rejects_expired_wrong_head_or_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            head = _init_repo(repo)
            key_file = tmp / "secrets" / "hmac.key"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(
                    [
                        "policy", "authorize", "--edit",
                        "--repo", str(repo),
                        "--paths", ".project/RISK_POLICY.json",
                        "--ttl", "10m",
                        "--hmac-key-file", str(key_file),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            ticket_path = repo / ".riglock" / "authorization.json"
            self.assertTrue(ticket_path.is_file())
            ticket = json.loads(ticket_path.read_text(encoding="utf-8"))
            self.assertEqual(ticket["head_sha"], head)
            self.assertIn("hmac_sha256", ticket)

            # Authorized path at exact HEAD succeeds.
            self.assertEqual(
                git_gate.check_policy_self_protection([".project/RISK_POLICY.json"], repo=repo, key_file=key_file),
                [],
            )
            # Unauthorized path fails.
            self.assertTrue(
                git_gate.check_policy_self_protection([".project/VERIFY_COMMANDS.json"], repo=repo, key_file=key_file)
            )
            # New commit (wrong HEAD) fails.
            (repo / "README.md").write_text("move head\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "move head")
            self.assertTrue(
                git_gate.check_policy_self_protection([".project/RISK_POLICY.json"], repo=repo, key_file=key_file)
            )
            # Expired ticket fails even when re-signed at current HEAD.
            from riglock.policy.authorization import issue_authorization_ticket

            expired_at = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
            issue_authorization_ticket(
                repo,
                paths=[".project/RISK_POLICY.json"],
                scope="policy_edit",
                expires_at=expired_at,
                key_file=key_file,
            )
            self.assertTrue(
                git_gate.check_policy_self_protection([".project/RISK_POLICY.json"], repo=repo, key_file=key_file)
            )


if __name__ == "__main__":
    unittest.main()
