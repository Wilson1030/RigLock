"""Strike-2 regression tests. // CHANGED"""

import contextlib
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.harnesses import git_gate
from riglock.policy.authorization import AUTH_TICKET_REL, issue_authorization_ticket, verify_authorization_ticket
from riglock.storage.store import LeaseContentionError, StateStore
from riglock.tasks.state import TaskError, _repo_guard
from tests.test_audit_strike1 import _git, _init_repo


class TestAuditStrike2(unittest.TestCase):
    def test_linked_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            repo, linked = tmp_path / "repo", tmp_path / "linked"
            _init_repo(repo)
            _git(repo, "worktree", "add", "--detach", str(linked), "HEAD")
            paths = ["tests/test_app.py"]
            args = dict(scope="test_edit", key_file=tmp_path / "key")
            issue_authorization_ticket(repo, paths=paths, **args)
            ticket = linked / AUTH_TICKET_REL
            ticket.parent.mkdir(exist_ok=True)
            ticket.write_bytes((repo / AUTH_TICKET_REL).read_bytes())
            self.assertTrue(verify_authorization_ticket(repo, paths, consume=True, **args)[0])
            ok, reason = verify_authorization_ticket(linked, paths, consume=True, **args)
            self.assertFalse(ok)
            self.assertIn("already been consumed", reason)

    def test_addopts(self) -> None:
        for flag in ("-kok", "-mfast", "-pno:cacheprovider", "tests/my-key-module"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as td:
                tmp_path = Path(td)
                _init_repo(tmp_path)
                (tmp_path / "pytest.ini").write_text(f"[pytest]\naddopts = {flag}\n", encoding="utf-8")
                _git(tmp_path, "add", "pytest.ini")
                hits = git_gate.check_anti_gaming(tmp_path, ("--cached",))
                self.assertEqual(
                    any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits),
                    flag.startswith("-"),
                )

    def test_heartbeat_retries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            renewed = threading.Event()
            original = StateStore.renew_lease
            attempts = 0

            def renew(store, scope, owner, **kwargs):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise LeaseContentionError(scope, owner_id="sqlite-busy", host_pid=0, expires_at=0)
                original(store, scope, owner, **kwargs)
                renewed.set()

            with patch.object(StateStore, "renew_lease", renew), patch("riglock.tasks.state._GUARD_HEARTBEAT_INTERVAL", .02):
                with _repo_guard(tmp_path, tmp_path, db_path=tmp_path / "state.db"):
                    self.assertTrue(renewed.wait(1))

    def test_lost_lease(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            lost = threading.Event()

            def renew(store, scope, owner, **kwargs):
                lost.set()
                raise LeaseContentionError(scope, owner_id="other", host_pid=1, expires_at=10)

            with patch.object(StateStore, "renew_lease", renew), patch("riglock.tasks.state._GUARD_HEARTBEAT_INTERVAL", .02):
                with self.assertRaisesRegex(TaskError, "lost"):
                    with _repo_guard(tmp_path, tmp_path, db_path=tmp_path / "state.db"):
                        self.assertTrue(lost.wait(1))

    def test_busy_release(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch("riglock.storage.store.BUSY_TIMEOUT_MS", 20):
            tmp_path = Path(td)
            store = StateStore(tmp_path / "state.db")
            store.acquire_lease("repo", "a")
            with contextlib.closing(sqlite3.connect(store.db_path)) as blocker, blocker:
                blocker.execute("BEGIN IMMEDIATE")
                with self.assertRaises(LeaseContentionError):
                    store.release_lease("repo", "a")
            self.assertTrue(store.release_lease("repo", "a"))

    def test_dist_pager(self) -> None:
        script = """import {buildPythonEnv} from './dist/python.js';
    if ('GIT_PAGER' in buildPythonEnv({GIT_PAGER:'evil'})) process.exit(1);"""
        subprocess.run(["node", "--input-type=module", "-e", script], cwd=Path(__file__).resolve().parents[1], check=True)


if __name__ == "__main__":
    unittest.main()
