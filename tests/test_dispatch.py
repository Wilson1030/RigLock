"""Tests for riglock.dispatch (standalone worktree + HMAC anti-self-approval)."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from riglock.dispatch import (
    DispatchError,
    authorize_verification,
    create_worktree,
    ensure_hmac_key,
    remove_worktree,
    verify_authorization_binding,
    verify_record,
)


class TestDispatch(unittest.TestCase):
    def _init_repo(self, repo: Path) -> str:
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), capture_output=True, check=True)
        (repo / "README.md").write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=str(repo), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), capture_output=True, check=True)
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(repo), capture_output=True, text=True, check=True
        ).stdout.strip()

    def test_worktree_isolation_and_hmac_signing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            self._init_repo(repo)
            key_file = base / "secrets" / "coordinator_hmac.key"

            rec = create_worktree(repo, "t100", dispatch_id="disp_author_1", key_file=key_file)
            self.assertTrue(Path(rec["worktree"]).is_dir())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
            unsigned = {k: v for k, v in rec.items() if k != "hmac"}
            self.assertTrue(verify_record(unsigned, rec["hmac"], key_file=key_file, repo_root=repo))

            remove_worktree(repo, rec["worktree"], branch=rec["branch"])
            self.assertFalse(Path(rec["worktree"]).exists())

    def test_anti_self_approval_rejects_same_dispatch_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "secrets" / "coordinator_hmac.key"
            with self.assertRaises(DispatchError) as ctx:
                authorize_verification(
                    task_id="t100",
                    author_dispatch_id="disp_same",
                    verifier_dispatch_id="disp_same",
                    verdict="PASS",
                    commit_sha="abc1234",
                    key_file=key_file,
                )
            self.assertEqual(ctx.exception.code, "VERDICT_SELF_APPROVAL")

    def test_distinct_verifier_succeeds_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "secrets" / "coordinator_hmac.key"
            binding = authorize_verification(
                task_id="t100",
                author_dispatch_id="disp_author",
                verifier_dispatch_id="disp_verifier",
                verdict="PASS",
                commit_sha="abc1234",
                key_file=key_file,
            )
            self.assertTrue(binding["approved"])
            self.assertTrue(verify_authorization_binding(binding, key_file=key_file))

            tampered = dict(binding, verifier_dispatch_id="disp_author")
            self.assertFalse(verify_authorization_binding(tampered, key_file=key_file))

    def test_hmac_key_refused_inside_repo_and_worktree_even_without_repo_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            self._init_repo(repo)

            # With explicit repo_root
            with self.assertRaises(DispatchError) as ctx1:
                ensure_hmac_key(repo / "coordinator_hmac.key", repo_root=repo)
            self.assertEqual(ctx1.exception.code, "UNSAFE_KEY_LOCATION")

            # Without repo_root (mandatory containment must still fail closed)
            with self.assertRaises(DispatchError) as ctx2:
                ensure_hmac_key(repo / "sub" / "nested" / "coordinator_hmac.key")
            self.assertEqual(ctx2.exception.code, "UNSAFE_KEY_LOCATION")
            self.assertFalse((repo / "sub" / "nested" / "coordinator_hmac.key").exists())

            # Inside a linked worktree without repo_root
            wt = base / "wt"
            subprocess.run(["git", "worktree", "add", "-b", "feat/key", str(wt)], cwd=str(repo), capture_output=True, check=True)
            try:
                with self.assertRaises(DispatchError) as ctx3:
                    ensure_hmac_key(wt / "wt.key")
                self.assertEqual(ctx3.exception.code, "UNSAFE_KEY_LOCATION")
            finally:
                subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=str(repo), capture_output=True, check=False)


if __name__ == "__main__":
    unittest.main()
