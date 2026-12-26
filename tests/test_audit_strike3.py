"""Strike-3 regressions. // CHANGED"""

import contextlib
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.harnesses import git_gate
from riglock.storage.store import LeaseContentionError, StateStore
from riglock.tasks.state import TaskError, TaskManager
from tests.test_audit_strike1 import _git, _init_repo


class TestAuditStrike3(unittest.TestCase):
    def test_config(self) -> None:
        cases = [
            (".pytest.ini", "addopts = -kok", True),
            ("nested/.pytest.ini", "addopts = -kok", True),
            ("pytest.ini", "addopts = -qkok", True),
            ("pytest.ini", "addopts = -qmfast", True),
            ("pytest.ini", "addopts = -qpno:cacheprovider", True),
            ("pytest.ini", "addopts =\n    -vk ok", True),
            ("pytest.ini", "addopts = -qp no:cacheprovider", True),
            ("pytest.ini", "addopts = -qp\n    no:cacheprovider", True),
            ("pyproject.toml", 'addopts = [\n    "-qmfast",\n]', True),
            ("pytest.ini", "markers = fast: run with -mfast", False),
            ("pytest.ini", "addopts = -q\nmarkers =\n    fast: run with -mfast", False),
            ("pytest.ini", "addopts = -pmyplugin", False),
        ]
        for name, setting, blocked in cases:
            with self.subTest(name=name, setting=setting, blocked=blocked), tempfile.TemporaryDirectory() as td:
                tmp_path = Path(td)
                _init_repo(tmp_path)
                path = tmp_path / name
                path.parent.mkdir(exist_ok=True)
                section = "[tool.pytest.ini_options]" if name.endswith("toml") else "[pytest]"
                path.write_text(f"{section}\n{setting}\n", encoding="utf-8")
                _git(tmp_path, "add", name)
                hits = git_gate.check_anti_gaming(tmp_path, ("--cached",))
                self.assertEqual(any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits), blocked)

    def test_successor_keeps_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            with patch("riglock.tasks.state._GUARD_LEASE_TTL", .060), patch("riglock.storage.store.BUSY_TIMEOUT_MS", 12):
                manager = TaskManager(tmp_path, state_root=tmp_path / "state")
                store = manager._store()
                scope = f"repo:{tmp_path.resolve()}"
                busy = threading.Event()
                acquired = threading.Event()
                renew = StateStore.renew_lease

                def pause_after_timeout(*args, **kwargs):
                    try:
                        return renew(*args, **kwargs)
                    except LeaseContentionError as exc:
                        if exc.owner_id == "sqlite-busy":
                            busy.set()
                            acquired.wait(1)
                        raise

                with patch.object(StateStore, "renew_lease", pause_after_timeout):
                    with self.assertRaises(TaskError) as lost:
                        with manager._guard():
                            with contextlib.closing(sqlite3.connect(store.db_path)) as blocker, blocker:
                                blocker.execute("BEGIN IMMEDIATE")
                                time.sleep(.110)
                                self.assertTrue(busy.is_set())
                            store.acquire_lease(scope, "successor")
                            acquired.set()
                            store.put_task("one", tmp_path, {"task_id": "one", "value": "fresh"})
                            manager.save({"task_id": "one", "value": "stale"})
                            self.fail("stale write returned successfully")
                    self.assertEqual(lost.exception.code, "LOCK_LOST")
                    self.assertEqual(store.get_task("one")["value"], "fresh")

    def test_expired_fence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            store = StateStore(tmp_path / "state.db")
            store.acquire_lease("scope", "first", ttl_sec=1, now=10)
            with self.assertRaises(LeaseContentionError):
                store.put_task("one", tmp_path, {}, fence_scope="scope", fence_owner_id="first", now=12)
            self.assertIsNone(store.get_task("one"))


if __name__ == "__main__":
    unittest.main()
