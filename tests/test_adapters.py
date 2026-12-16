"""Tests for riglock.adapters."""

from __future__ import annotations

import json  # CHANGED
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.adapters import (
    EVIDENCE_EXCLUDE_ENTRY,
    HOOK_END,
    HOOK_ORIG_NAME,
    HOOK_START,
    chain_pre_commit_hook,
    ensure_git_info_exclude,
    install_host_adapter,
    resolve_git_hooks_dir,
    unchain_pre_commit_hook,
)
from riglock.lifecycle import run_doctor, run_uninstall
from riglock.solver import solve_tiers
from riglock.wizard import apply_configuration


def _git_init_with_commit(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), capture_output=True, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), capture_output=True, check=True)
    (repo / "base.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "base.py"], cwd=str(repo), capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), capture_output=True, check=True)


class TestAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self.solved = solve_tiers(["anthropic", "openai", "deepseek"])

    def test_hook_auto_uses_python_when_native_contract_is_missing(self) -> None:  # CHANGED
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            _git_init_with_commit(repo)
            chain_pre_commit_hook(repo)
            if os.name == "nt":
                native = base / "bitelock.cmd"
                script = ('@echo off\nif "%1"=="--help" (\n echo   gate   Run gate\n exit /b 0\n)\n'
                          'echo called>native-called\necho RECEIPT_MISSING 1>&2\nexit /b 1\n')
            else:
                native = base / "bitelock"
                script = ("#!/bin/sh\nif [ \"$1\" = '--help' ]; then echo '  gate   Run gate'; exit 0; fi\n"
                          "touch native-called\necho RECEIPT_MISSING >&2\nexit 1\n")
            native.write_text(script, encoding="utf-8")
            native.chmod(0o755)
            env = {**os.environ, "PATH": str(base) + os.pathsep + os.environ["PATH"]}

            for policy_present, source, exit_code in ((False, "x = 1\n", 0), (True, "x = 2\n", 0),
                                                       (True, "import json\nx = 3\n", 1)):
                if policy_present:
                    (repo / ".project").mkdir(exist_ok=True)
                    (repo / ".project" / "RISK_POLICY.json").write_text("{}", encoding="utf-8")
                (repo / "app.py").write_text(source, encoding="utf-8")
                subprocess.run(["git", "add", "app.py"], cwd=repo, capture_output=True, check=True)
                proc = subprocess.run(["git", "commit", "-m", "Check staged code"], cwd=repo, env=env,
                                      capture_output=True, encoding="utf-8", errors="replace")
                self.assertEqual(proc.returncode, exit_code, proc.stdout + proc.stderr)
                self.assertEqual((repo / "native-called").exists(), policy_present)
                if exit_code:
                    self.assertIn("SIMPLICITY_UNUSED_IMPORT", proc.stderr + proc.stdout)

    def test_shared_git_resources_survive_until_last_worktree_uninstalls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "main"
            worktree = base / "linked"
            _git_init_with_commit(repo)
            subprocess.run(["git", "worktree", "add", "-b", "linked", str(worktree)], cwd=repo,
                           capture_output=True, check=True)
            hook = resolve_git_hooks_dir(repo) / "pre-commit"
            original = b"#!/bin/sh\nexit 0\n"
            hook.write_bytes(original)
            hook.chmod(0o755)
            exclude = repo / ".git" / "info" / "exclude"
            exclude.write_bytes(b"# custom rules\r\n*.local")
            before = exclude.read_bytes()
            with patch.dict(os.environ, {"RIGLOCK_HMAC_KEY_FILE": str(base / "hmac.key")}):
                for root in (repo, worktree, worktree):
                    apply_configuration(host="generic", target_dir=root, solved=self.solved, install_hook=True)

            linked_result = run_uninstall(target_root=worktree)
            self.assertEqual(linked_result["hook"]["action"], "retained_shared")
            self.assertEqual(linked_result["exclude"]["action"], "retained_shared")
            self.assertTrue((repo / ".riglock" / "install-state.json").is_file())
            self.assertFalse((worktree / ".riglock" / "install-state.json").exists())
            self.assertIsNone(run_uninstall(target_root=worktree)["hook"])
            self.assertIn(HOOK_START.encode(), hook.read_bytes())
            self.assertIn(EVIDENCE_EXCLUDE_ENTRY.encode(), exclude.read_bytes())
            run_uninstall(target_root=repo)
            self.assertEqual(hook.read_bytes(), original)
            self.assertEqual(exclude.read_bytes(), before)
            self.assertFalse((repo / ".git" / "riglock-shared-owners.json").exists())

    def test_user_manifest_remains_unowned_even_after_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for host, dept in (("generic", ".riglock"), ("orca", "dept")):
                with self.subTest(host=host):
                    root = Path(tmp) / host
                    manifest = root / dept / "manifest.json"
                    manifest.parent.mkdir(parents=True)
                    user_content = b'{"schema": "riglock-manifest-v1", "user_data": true}\n'
                    manifest.write_bytes(user_content)
                    for force in (False, True):
                        result = install_host_adapter(host, root, self.solved, preserve_manifest=False, force=force)
                        self.assertNotIn(str(manifest.resolve()), result["owned_files"])
                        if force:
                            self.assertIn("model_tiers", json.loads(manifest.read_bytes()))
                        else:
                            self.assertEqual(manifest.read_bytes(), user_content)
                        before = manifest.read_bytes()
                        run_uninstall(target_root=root)
                        self.assertEqual(manifest.read_bytes(), before)

    def test_all_five_host_targets_and_discoverable_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            orca_res = install_host_adapter("orca", base / "orca_bot", self.solved, user_language="English")
            self.assertTrue((base / "orca_bot" / "SOUL.md").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "CHARTER.md").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "manifest.json").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "install-state.json").is_file())
            self.assertTrue((base / "orca_bot" / "dept" / "skills" / "deep-trace" / "SKILL.md").is_file())
            self.assertGreater(len(orca_res["written_files"]), 5)

            install_host_adapter("claude-code", base / "claude_proj", self.solved)
            self.assertTrue((base / "claude_proj" / "CLAUDE.md").is_file())
            self.assertTrue((base / "claude_proj" / ".riglock" / "manifest.json").is_file())
            self.assertTrue((base / "claude_proj" / ".claude" / "skills" / "interrogate" / "SKILL.md").is_file())

            install_host_adapter("codex", base / "codex_proj", self.solved)
            self.assertTrue((base / "codex_proj" / "AGENTS.md").is_file())
            self.assertTrue((base / "codex_proj" / ".riglock" / "manifest.json").is_file())
            self.assertTrue((base / "codex_proj" / ".agents" / "skills" / "laziness-refactor" / "SKILL.md").is_file())

            install_host_adapter("cursor", base / "cursor_proj", self.solved)
            mdc = base / "cursor_proj" / ".cursor" / "rules" / "riglock.mdc"
            self.assertTrue(mdc.is_file())
            self.assertTrue((base / "cursor_proj" / ".riglock" / "manifest.json").is_file())
            self.assertIn("alwaysApply: true", mdc.read_text(encoding="utf-8"))

            install_host_adapter("generic", base / "generic_proj", self.solved)
            self.assertTrue((base / "generic_proj" / "AGENTS.md").is_file())
            self.assertTrue((base / "generic_proj" / ".riglock" / "manifest.json").is_file())
            self.assertTrue((base / "generic_proj" / ".riglock" / "install-state.json").is_file())

    def test_real_git_hook_execution_clean_and_violating(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _git_init_with_commit(repo)
            chain_pre_commit_hook(repo)

            # Clean staged change -> git commit / hook passes (exit 0)
            (repo / "clean.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")
            subprocess.run(["git", "add", "clean.py"], cwd=str(repo), capture_output=True, check=True)
            ok_proc = subprocess.run(
                ["git", "hook", "run", "pre-commit"],
                cwd=str(repo),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, f"Clean hook failed: {ok_proc.stdout}\n{ok_proc.stderr}")

            # Policy-violating staged change (unused import) -> hook blocks (exit != 0)
            (repo / "bad.py").write_text("import os\n\ndef bad() -> int:\n    return 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "bad.py"], cwd=str(repo), capture_output=True, check=True)
            fail_proc = subprocess.run(
                ["git", "hook", "run", "pre-commit"],
                cwd=str(repo),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0, "Expected pre-commit hook to block unused import")
            self.assertIn("SIMPLICITY_UNUSED_IMPORT", fail_proc.stderr + fail_proc.stdout)

    def test_core_hooks_path_husky_and_linked_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            _git_init_with_commit(repo)

            # 1. core.hooksPath = .husky
            husky_dir = repo / ".husky"
            husky_dir.mkdir()
            husky_hook = husky_dir / "pre-commit"
            husky_bytes = b"#!/usr/bin/env sh\n# husky marker\necho HUSKY_OK\n"
            husky_hook.write_bytes(husky_bytes)
            os.chmod(husky_hook, 0o755)
            subprocess.run(["git", "config", "core.hooksPath", ".husky"], cwd=str(repo), check=True)

            self.assertEqual(resolve_git_hooks_dir(repo), husky_dir.resolve())
            res = chain_pre_commit_hook(repo)
            self.assertEqual(res["action"], "chained")
            self.assertEqual(Path(res["hook_path"]).resolve(), husky_hook.resolve())
            self.assertEqual((husky_dir / HOOK_ORIG_NAME).read_bytes(), husky_bytes)

            doc = run_doctor(repo_root=repo)
            hook_chk = next(c for c in doc["checks"] if c["name"] == "git_hook")
            self.assertEqual(hook_chk["status"], "ok")

            # Uninstall restores exact husky bytes
            unchain_res = unchain_pre_commit_hook(repo)
            self.assertEqual(unchain_res["action"], "restored_original")
            self.assertEqual(husky_hook.read_bytes(), husky_bytes)
            self.assertFalse((husky_dir / HOOK_ORIG_NAME).exists())

            # 2. Linked worktree (.git is a file)
            subprocess.run(["git", "config", "--unset", "core.hooksPath"], cwd=str(repo), check=True)
            wt = base / "linked_wt"
            subprocess.run(["git", "worktree", "add", "-b", "feat/wt", str(wt)], cwd=str(repo), capture_output=True, check=True)
            try:
                self.assertTrue((wt / ".git").is_file())
                wt_chain = chain_pre_commit_hook(wt)
                self.assertEqual(wt_chain["action"], "created")
                self.assertEqual(Path(wt_chain["hook_path"]).resolve(), (repo / ".git" / "hooks" / "pre-commit").resolve())

                # Run real hook inside linked worktree
                (wt / "bad_wt.py").write_text("import json\n\nx = 1\n", encoding="utf-8")
                subprocess.run(["git", "add", "bad_wt.py"], cwd=str(wt), capture_output=True, check=True)
                wt_fail = subprocess.run(["git", "hook", "run", "pre-commit"], cwd=str(wt), capture_output=True, check=False)
                self.assertNotEqual(wt_fail.returncode, 0)

                unchain_wt = unchain_pre_commit_hook(wt)
                self.assertEqual(unchain_wt["action"], "deleted_empty_hook")
            finally:
                subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=str(repo), capture_output=True, check=False)

    def test_non_shell_python_hook_and_shell_exit0_chaining_and_byte_mode_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Existing Python hook: fail aborts, pass chains to RigLock
            repo_py = Path(tmp) / "repo_py"
            _git_init_with_commit(repo_py)
            py_exe = Path(sys.executable).as_posix()
            orig_py_hook = repo_py / ".git" / "hooks" / "pre-commit"
            orig_py_bytes = (
                f"#!{py_exe}\n"
                "import os, sys\n"
                "if os.environ.get('FAIL_ORIG') == '1':\n"
                "    sys.stderr.write('ORIG_PY_BLOCKED\\n')\n"
                "    sys.exit(7)\n"
                "sys.exit(0)\n"
            ).encode("utf-8")
            orig_py_hook.write_bytes(orig_py_bytes)
            os.chmod(orig_py_hook, 0o750)
            expected_mode = stat.S_IMODE(orig_py_hook.stat().st_mode)

            res = chain_pre_commit_hook(repo_py)
            self.assertEqual(res["action"], "chained")

            # Stage clean file, trigger ORIG_PY_BLOCKED -> exits 7 from Python hook
            (repo_py / "clean.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "clean.py"], cwd=str(repo_py), capture_output=True, check=True)
            blocked_orig = subprocess.run(
                ["git", "hook", "run", "pre-commit"],
                cwd=str(repo_py),
                env={**os.environ, "FAIL_ORIG": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(blocked_orig.returncode, 7)
            self.assertIn("ORIG_PY_BLOCKED", blocked_orig.stderr)

            # Stage violating file with passing Python hook -> RigLock STILL catches it!
            (repo_py / "bad.py").write_text("import sys\n\nx = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "bad.py"], cwd=str(repo_py), capture_output=True, check=True)
            blocked_riglock = subprocess.run(
                ["git", "hook", "run", "pre-commit"],
                cwd=str(repo_py),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(blocked_riglock.returncode, 0)
            self.assertIn("SIMPLICITY_UNUSED_IMPORT", blocked_riglock.stderr)

            # Uninstall restores exact bytes & mode
            unchain_res = unchain_pre_commit_hook(repo_py)
            self.assertEqual(unchain_res["action"], "restored_original")
            self.assertEqual(orig_py_hook.read_bytes(), orig_py_bytes)
            self.assertEqual(stat.S_IMODE(orig_py_hook.stat().st_mode), expected_mode)

            # 2. Existing shell hook with explicit `exit 0` + shebang-only hook restoration
            repo_sh = Path(tmp) / "repo_sh"
            _git_init_with_commit(repo_sh)
            sh_hook = repo_sh / ".git" / "hooks" / "pre-commit"
            sh_bytes = b"#!/bin/sh\necho USER_HOOK_DONE\nexit 0\n"
            sh_hook.write_bytes(sh_bytes)
            os.chmod(sh_hook, 0o755)
            chain_pre_commit_hook(repo_sh)

            (repo_sh / "bad.py").write_text("import math\n\ny = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "bad.py"], cwd=str(repo_sh), capture_output=True, check=True)
            res_sh = subprocess.run(["git", "hook", "run", "pre-commit"], cwd=str(repo_sh), capture_output=True, text=True, check=False)
            self.assertNotEqual(res_sh.returncode, 0, "RigLock must still run even when original shell hook runs `exit 0`")
            unchain_pre_commit_hook(repo_sh)
            self.assertEqual(sh_hook.read_bytes(), sh_bytes)

            # 3. Shebang-only hook must NOT be deleted on uninstall
            shebang_only = b"#!/bin/sh\n"
            sh_hook.write_bytes(shebang_only)
            chain_pre_commit_hook(repo_sh)
            res_shebang = unchain_pre_commit_hook(repo_sh)
            self.assertEqual(res_shebang["action"], "restored_original")
            self.assertTrue(sh_hook.is_file())
            self.assertEqual(sh_hook.read_bytes(), shebang_only)

    def test_ownership_preserves_preexisting_exclude_and_agents_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _git_init_with_commit(repo)

            # Pre-existing .git/info/exclude containing RigLock's entry + custom entry
            exclude_file = repo / ".git" / "info" / "exclude"
            exclude_file.parent.mkdir(parents=True, exist_ok=True)
            exclude_file.write_text(f"*.local\n{EVIDENCE_EXCLUDE_ENTRY}\n", encoding="utf-8")

            # Pre-existing user-owned AGENTS.md
            agents_md = repo / "AGENTS.md"
            user_agents = "# My Custom Project Rules\nDo not delete me.\n"
            agents_md.write_text(user_agents, encoding="utf-8")

            ex_res = ensure_git_info_exclude(repo)
            self.assertEqual(ex_res["action"], "already_present")
            self.assertFalse(ex_res["owned"])

            ad_res = install_host_adapter("codex", repo, self.solved)
            self.assertIn(str(agents_md.resolve()), ad_res["preserved_user_files"])
            self.assertEqual(agents_md.read_text(encoding="utf-8"), user_agents)
            self.assertTrue((repo / ".agents" / "skills" / "deep-trace" / "SKILL.md").is_file())

            un_res = run_uninstall(repo_root=repo, host="codex", target_root=repo)
            self.assertEqual(un_res["status"], "uninstalled")
            # Pre-existing AGENTS.md and pre-existing exclude lines remain intact!
            self.assertTrue(agents_md.is_file())
            self.assertEqual(agents_md.read_text(encoding="utf-8"), user_agents)
            exclude_after = exclude_file.read_text(encoding="utf-8")
            self.assertIn("*.local", exclude_after)
            self.assertIn(EVIDENCE_EXCLUDE_ENTRY, exclude_after)
            self.assertFalse((repo / ".agents" / "skills" / "deep-trace" / "SKILL.md").exists())

            # With force=True, AGENTS.md is overwritten and owned
            ad_force = install_host_adapter("codex", repo, self.solved, force=True)
            self.assertIn(str(agents_md.resolve()), ad_force["written_files"])
            self.assertIn("RigLock", agents_md.read_text(encoding="utf-8"))

    def test_non_invasive_husky_hook_chaining_and_exclude_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _git_init_with_commit(repo)

            hook_file = repo / ".git" / "hooks" / "pre-commit"
            husky_content = "#!/usr/bin/env sh\n. \"$(dirname -- \"$0\")/_/husky.sh\"\nnpx lint-staged\n"
            hook_file.write_text(husky_content, encoding="utf-8")
            gitignore = repo / ".gitignore"
            gitignore.write_text("node_modules/\n", encoding="utf-8")

            chain_res = chain_pre_commit_hook(repo)
            self.assertEqual(chain_res["action"], "chained")
            chained_text = hook_file.read_text(encoding="utf-8")
            self.assertIn(HOOK_ORIG_NAME, chained_text)
            self.assertIn(HOOK_START, chained_text)
            self.assertIn(HOOK_END, chained_text)
            self.assertEqual((repo / ".git" / "hooks" / HOOK_ORIG_NAME).read_text(encoding="utf-8"), husky_content)

            # Idempotent update
            chain_res2 = chain_pre_commit_hook(repo)
            self.assertEqual(chain_res2["action"], "updated")
            self.assertEqual(hook_file.read_text(encoding="utf-8").count(HOOK_START), 1)

            # .git/info/exclude without mutating .gitignore
            ex_res = ensure_git_info_exclude(repo)
            self.assertEqual(ex_res["action"], "added")
            self.assertTrue(ex_res["owned"])
            self.assertEqual(gitignore.read_text(encoding="utf-8"), "node_modules/\n")
            self.assertIn(EVIDENCE_EXCLUDE_ENTRY, (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8"))

            # Install cursor adapter then clean uninstall
            install_host_adapter("cursor", repo, self.solved)
            un_res = run_uninstall(repo_root=repo, host="cursor", target_root=repo)
            self.assertEqual(un_res["status"], "uninstalled")
            self.assertFalse((repo / ".cursor" / "rules" / "riglock.mdc").exists())

            # Husky hook remains byte-for-byte intact after uninstall
            remaining_hook = hook_file.read_text(encoding="utf-8")
            self.assertEqual(remaining_hook, husky_content)
            self.assertNotIn(HOOK_START, remaining_hook)
            self.assertNotIn(EVIDENCE_EXCLUDE_ENTRY, (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8"))

    def test_unchain_deletes_hook_only_if_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _git_init_with_commit(repo)
            chain_pre_commit_hook(repo)
            res = unchain_pre_commit_hook(repo)
            self.assertEqual(res["action"], "deleted_empty_hook")
            self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())

    def test_grok_gemini_deepseek_install_agents_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for host in ("grok", "gemini", "deepseek"):
                with self.subTest(host=host):
                    proj = base / f"{host}_proj"
                    res = install_host_adapter(host, proj, self.solved)
                    self.assertEqual(res["host"], host)
                    self.assertTrue((proj / "AGENTS.md").is_file())
                    manifest_path = proj / ".riglock" / "manifest.json"
                    self.assertTrue(manifest_path.is_file())
                    self.assertEqual(json.loads(manifest_path.read_text(encoding="utf-8"))["host"], host)
                    self.assertTrue((proj / ".riglock" / "install-state.json").is_file())
                    self.assertTrue((proj / ".agents" / "skills" / "laziness-refactor" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
