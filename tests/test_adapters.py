"""Tests for riglock.adapters."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from riglock.adapters import (
    EVIDENCE_EXCLUDE_ENTRY,
    HOOK_END,
    HOOK_START,
    chain_pre_commit_hook,
    ensure_git_info_exclude,
    install_host_adapter,
    unchain_pre_commit_hook,
)
from riglock.lifecycle import run_uninstall
from riglock.solver import solve_tiers


class TestAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self.solved = solve_tiers(["anthropic", "openai", "deepseek"])

    def test_all_five_host_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            orca_res = install_host_adapter("orca", base / "orca_bot", self.solved, user_language="English")
            self.assertTrue((base / "orca_bot" / "SOUL.md").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "CHARTER.md").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "manifest.json").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "skills" / "deep-trace" / "SKILL.md").is_file())
            self.assertGreater(len(orca_res["written_files"]), 5)

            install_host_adapter("claude-code", base / "claude_proj", self.solved)
            self.assertTrue((base / "claude_proj" / "CLAUDE.md").is_file())
            self.assertTrue((base / "claude_proj" / ".claude" / "skills" / "interrogate" / "SKILL.md").is_file())

            install_host_adapter("codex", base / "codex_proj", self.solved)
            self.assertTrue((base / "codex_proj" / "AGENTS.md").is_file())
            self.assertTrue((base / "codex_proj" / ".agents" / "skills" / "laziness-refactor" / "SKILL.md").is_file())

            install_host_adapter("cursor", base / "cursor_proj", self.solved)
            mdc = base / "cursor_proj" / ".cursor" / "rules" / "riglock.mdc"
            self.assertTrue(mdc.is_file())
            self.assertIn("alwaysApply: true", mdc.read_text(encoding="utf-8"))

            install_host_adapter("generic", base / "generic_proj", self.solved)
            self.assertTrue((base / "generic_proj" / "AGENTS.md").is_file())

    def test_non_invasive_husky_hook_chaining_and_exclude_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)

            # Simulate pre-existing Husky hook + user .gitignore
            hook_file = repo / ".git" / "hooks" / "pre-commit"
            husky_content = "#!/usr/bin/env sh\n. \"$(dirname -- \"$0\")/_/husky.sh\"\nnpx lint-staged\n"
            hook_file.write_text(husky_content, encoding="utf-8")
            gitignore = repo / ".gitignore"
            gitignore.write_text("node_modules/\n", encoding="utf-8")

            chain_res = chain_pre_commit_hook(repo)
            self.assertEqual(chain_res["action"], "chained")
            chained_text = hook_file.read_text(encoding="utf-8")
            self.assertIn("npx lint-staged", chained_text)
            self.assertIn(HOOK_START, chained_text)
            self.assertIn(HOOK_END, chained_text)

            # Idempotent update
            chain_res2 = chain_pre_commit_hook(repo)
            self.assertEqual(chain_res2["action"], "updated")
            self.assertEqual(hook_file.read_text(encoding="utf-8").count(HOOK_START), 1)

            # .git/info/exclude without mutating .gitignore
            ex_res = ensure_git_info_exclude(repo)
            self.assertEqual(ex_res["action"], "added")
            self.assertEqual(gitignore.read_text(encoding="utf-8"), "node_modules/\n")
            self.assertIn(EVIDENCE_EXCLUDE_ENTRY, (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8"))

            # Install cursor adapter then clean uninstall
            install_host_adapter("cursor", repo, self.solved)
            un_res = run_uninstall(repo_root=repo, host="cursor", target_root=repo)
            self.assertEqual(un_res["status"], "uninstalled")
            self.assertFalse((repo / ".cursor" / "rules" / "riglock.mdc").exists())

            # Husky hook remains intact after RigLock block removal
            remaining_hook = hook_file.read_text(encoding="utf-8")
            self.assertIn("npx lint-staged", remaining_hook)
            self.assertNotIn(HOOK_START, remaining_hook)
            self.assertNotIn(EVIDENCE_EXCLUDE_ENTRY, (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8"))

    def test_unchain_deletes_hook_only_if_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            chain_pre_commit_hook(repo)
            res = unchain_pre_commit_hook(repo)
            self.assertEqual(res["action"], "deleted_empty_hook")
            self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())


if __name__ == "__main__":
    unittest.main()
