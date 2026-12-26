"""Wave 1 regression tests: hook preservation, core.hooksPath, linked worktree, doctor."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from riglock import lifecycle
from riglock.adapters import HOOK_ORIG_NAME, HOOK_START, resolve_git_hooks_dir
from riglock.harnesses import git_gate


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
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
    return proc


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Fixture Owner")
    _git(repo, "config", "user.email", "owner@example.invalid")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")


class TestHookAndWorktreeSafety(unittest.TestCase):
    def test_sync_hooks_preserves_existing_pre_commit_and_passes_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            hooks_dir = resolve_git_hooks_dir(repo)
            user_hook = hooks_dir / "pre-commit"
            user_bytes = b"#!/bin/sh\necho USER_PRE_COMMIT_OK\nexit 0\n"
            user_hook.write_bytes(user_bytes)
            try:
                user_hook.chmod(0o755)
            except OSError:
                pass

            git_gate.sync_hooks(repo)
            orig = hooks_dir / HOOK_ORIG_NAME
            self.assertTrue(orig.is_file(), "pre-existing user pre-commit hook must be backed up")
            self.assertEqual(orig.read_bytes(), user_bytes)
            hook_text = user_hook.read_text(encoding="utf-8", errors="replace")
            self.assertIn(HOOK_START, hook_text)

            doc = lifecycle.run_doctor(repo_root=repo)
            hook_check = next(c for c in doc["checks"] if c["name"] == "git_hook")
            self.assertEqual(hook_check["status"], "ok", hook_check)

    def test_sync_hooks_and_apply_locks_respect_custom_hooks_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _init_repo(repo)
            custom_hooks = repo / ".githooks"
            custom_hooks.mkdir()
            _git(repo, "config", "core.hooksPath", str(custom_hooks))

            user_hook = custom_hooks / "pre-commit"
            user_bytes = b"#!/bin/sh\necho CUSTOM_HOOKS_PATH_OK\n"
            user_hook.write_bytes(user_bytes)

            git_gate.apply_locks(repo)
            git_gate.require_locks(repo)

            self.assertTrue((custom_hooks / "pre-push").is_file())
            self.assertTrue((custom_hooks / HOOK_ORIG_NAME).is_file())
            self.assertEqual((custom_hooks / HOOK_ORIG_NAME).read_bytes(), user_bytes)
            self.assertIn(HOOK_START, user_hook.read_text(encoding="utf-8", errors="replace"))
            # Default .git/hooks must NOT have been clobbered/created with pre-push.
            self.assertFalse((repo / ".git" / "hooks" / "pre-push").exists())

            doc = lifecycle.run_doctor(repo_root=repo)
            hook_check = next(c for c in doc["checks"] if c["name"] == "git_hook")
            self.assertEqual(hook_check["status"], "ok", hook_check)

    def test_linked_worktree_dot_git_file_supported_by_sync_and_locks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            wt = base / "linked-wt"
            _init_repo(repo)
            _git(repo, "worktree", "add", "-b", "feat/linked", str(wt), "main")
            self.assertTrue((wt / ".git").is_file(), "linked worktree must use .git file")

            git_gate.apply_locks(wt)
            git_gate.require_locks(wt)

            hooks_dir = resolve_git_hooks_dir(wt)
            self.assertTrue((hooks_dir / "pre-push").is_file())
            self.assertTrue((hooks_dir / "pre-commit").is_file())
            self.assertIn(HOOK_START, (hooks_dir / "pre-commit").read_text(encoding="utf-8", errors="replace"))

            doc = lifecycle.run_doctor(repo_root=wt)
            hook_check = next(c for c in doc["checks"] if c["name"] == "git_hook")
            self.assertEqual(hook_check["status"], "ok", hook_check)


if __name__ == "__main__":
    unittest.main()
