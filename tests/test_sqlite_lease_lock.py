"""Wave 2 regression tests: SQLite WAL state store, TTL lease locks, legacy state.json migration."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.tasks.state import TaskError, TaskManager, _default_pid


class TestSqliteLeaseLock(unittest.TestCase):
    def test_active_lease_contention_raises_structured_error_and_expired_reclaims(self) -> None:
        from riglock.storage.store import LeaseContentionError, StateStore

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / ".riglock" / "state.db"
            store = StateStore(db_path)

            lease = store.acquire_lease("repo:demo", owner_id="owner-a", ttl_sec=60.0, now=1000.0)
            self.assertEqual(lease["owner_id"], "owner-a")

            # Active contention raises LeaseContentionError (not raw OSError).
            with self.assertRaises(LeaseContentionError) as ctx:
                store.acquire_lease("repo:demo", owner_id="owner-b", ttl_sec=60.0, now=1030.0)
            self.assertNotIsInstance(ctx.exception, OSError)
            self.assertEqual(ctx.exception.scope, "repo:demo")

            # Same owner can renew.
            renewed = store.renew_lease("repo:demo", owner_id="owner-a", now=1040.0)
            self.assertEqual(renewed["heartbeat_at"], 1040.0)

            # After TTL expiry (now > 1040 + 60), owner-b automatically reclaims without --release-stale.
            reclaimed = store.acquire_lease("repo:demo", owner_id="owner-b", ttl_sec=60.0, now=1101.0)
            self.assertEqual(reclaimed["owner_id"], "owner-b")

            self.assertTrue(store.release_lease("repo:demo", owner_id="owner-b"))
            self.assertIsNone(store.get_lease("repo:demo"))

    def test_default_pid_ignores_forgeable_riglock_parent_pid(self) -> None:
        with patch.dict(os.environ, {"RIGLOCK_PARENT_PID": "999999"}, clear=False):
            pid = _default_pid()
        self.assertNotEqual(pid, 999999)
        expected = os.getppid() if os.getppid() > 0 else os.getpid()
        self.assertEqual(pid, expected)

    def test_legacy_state_json_migrated_read_only_into_sqlite(self) -> None:
        from riglock.storage.store import StateStore
        import riglock.tasks.ledger as ledger

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            repo.mkdir()
            state_root = tmp / "state"
            legacy_dir = ledger.repo_state_dir(repo, state_root) / "legacy-1"
            legacy_dir.mkdir(parents=True)
            legacy_file = legacy_dir / "state.json"
            legacy_payload = {
                "task_id": "legacy-1",
                "state": "approved",
                "risk": "standard",
                "paths": ["app.py"],
                "lock": None,
            }
            legacy_file.write_text(json.dumps(legacy_payload, indent=2) + "\n", encoding="utf-8")
            original_bytes = legacy_file.read_bytes()

            mgr = TaskManager(repo, state_root=state_root)
            loaded = mgr.load("legacy-1")
            self.assertEqual(loaded["task_id"], "legacy-1")
            self.assertEqual(loaded["risk"], "standard")

            # Legacy file must remain untouched on disk.
            self.assertTrue(legacy_file.is_file())
            self.assertEqual(legacy_file.read_bytes(), original_bytes)

            # Persisted in SQLite WAL store.
            store = StateStore(mgr.db_path)
            self.assertIsNotNone(store.get_task("legacy-1"))

    def test_task_manager_guard_maps_contention_to_task_error(self) -> None:
        from riglock.storage.store import StateStore

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            repo.mkdir()
            mgr = TaskManager(repo, state_root=tmp / "state")
            store = StateStore(mgr.db_path)
            store.acquire_lease(f"repo:{mgr.repo}", owner_id="external-holder", ttl_sec=60.0)
            with patch("riglock.tasks.state._GUARD_WAIT_TIMEOUT", 0.05):
                with self.assertRaises(TaskError) as ctx:
                    with mgr._guard():
                        pass
            self.assertEqual(ctx.exception.code, "LOCK_CONTENDED")


if __name__ == "__main__":
    unittest.main()
