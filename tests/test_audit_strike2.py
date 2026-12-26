"""Strike-2 regression tests. // CHANGED"""

import sqlite3
import subprocess
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from riglock.harnesses import git_gate
from riglock.policy.authorization import AUTH_TICKET_REL, issue_authorization_ticket, verify_authorization_ticket
from riglock.storage.store import LeaseContentionError, StateStore
from riglock.tasks.state import TaskError, _repo_guard
from tests.test_audit_strike1 import _git, _init_repo


def test_linked_replay(tmp_path):
    repo, linked = tmp_path / "repo", tmp_path / "linked"
    _init_repo(repo)
    _git(repo, "worktree", "add", "--detach", str(linked), "HEAD")
    paths = ["tests/test_app.py"]
    args = dict(scope="test_edit", key_file=tmp_path / "key")
    issue_authorization_ticket(repo, paths=paths, **args)
    ticket = linked / AUTH_TICKET_REL
    ticket.parent.mkdir(exist_ok=True)
    ticket.write_bytes((repo / AUTH_TICKET_REL).read_bytes())
    assert verify_authorization_ticket(repo, paths, consume=True, **args)[0]
    ok, reason = verify_authorization_ticket(linked, paths, consume=True, **args)
    assert not ok and "already been consumed" in reason


@pytest.mark.parametrize("flag", ["-kok", "-mfast", "-pno:cacheprovider", "tests/my-key-module"])
def test_addopts(tmp_path, flag):
    _init_repo(tmp_path)
    (tmp_path / "pytest.ini").write_text(f"[pytest]\naddopts = {flag}\n", encoding="utf-8")
    _git(tmp_path, "add", "pytest.ini")
    hits = git_gate.check_anti_gaming(tmp_path, ("--cached",))
    assert any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits) == flag.startswith("-")


def test_heartbeat_retries(tmp_path):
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
            assert renewed.wait(1)


def test_lost_lease(tmp_path):
    lost = threading.Event()

    def renew(store, scope, owner, **kwargs):
        lost.set()
        raise LeaseContentionError(scope, owner_id="other", host_pid=1, expires_at=10)

    with patch.object(StateStore, "renew_lease", renew), patch("riglock.tasks.state._GUARD_HEARTBEAT_INTERVAL", .02):
        with pytest.raises(TaskError, match="lost"), _repo_guard(tmp_path, tmp_path, db_path=tmp_path / "state.db"):
            assert lost.wait(1)


def test_busy_release(tmp_path, monkeypatch):
    monkeypatch.setattr("riglock.storage.store.BUSY_TIMEOUT_MS", 20)
    store = StateStore(tmp_path / "state.db")
    store.acquire_lease("repo", "a")
    with sqlite3.connect(store.db_path) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(LeaseContentionError):
            store.release_lease("repo", "a")
    assert store.release_lease("repo", "a")


def test_dist_pager():
    script = """import {buildPythonEnv} from './dist/python.js';
    if ('GIT_PAGER' in buildPythonEnv({GIT_PAGER:'evil'})) process.exit(1);"""
    subprocess.run(["node", "--input-type=module", "-e", script], cwd=Path(__file__).resolve().parents[1], check=True)
