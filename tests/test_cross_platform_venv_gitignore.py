"""Wave 1 regression tests: POSIX venv resolution, .gitignore-aware scanning, digest caching."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.harnesses import git_gate, static_quality_gate


def _git(cwd: Path, *args: str) -> None:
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


class TestCrossPlatformVenvAndGitignore(unittest.TestCase):
    def test_resolve_venv_python_handles_windows_and_posix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            posix_py = repo / ".venv" / "bin" / "python"
            posix_py.parent.mkdir(parents=True)
            posix_py.write_text("#!/bin/sh\n", encoding="utf-8")

            with patch.object(git_gate.os, "name", "posix"):
                self.assertEqual(git_gate.resolve_venv_python(repo), posix_py)

            win_py = repo / ".venv" / "Scripts" / "python.exe"
            win_py.parent.mkdir(parents=True)
            win_py.write_bytes(b"")

            with patch.object(git_gate.os, "name", "nt"):
                self.assertEqual(git_gate.resolve_venv_python(repo), win_py)

            empty_repo = Path(td) / "empty"
            empty_repo.mkdir()
            self.assertEqual(git_gate.resolve_venv_python(empty_repo), Path(git_gate.sys.executable))

    def test_static_quality_gate_excludes_gitignored_directories(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Owner")
            _git(repo, "config", "user.email", "owner@example.invalid")
            (repo / ".gitignore").write_text("generated_ignored/\n*.gen.py\n", encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "real.py").write_text("X = 1\n", encoding="utf-8")
            (repo / "generated_ignored").mkdir()
            (repo / "generated_ignored" / "ignored.py").write_text("Y = 2\n", encoding="utf-8")
            (repo / "temp.gen.py").write_text("Z = 3\n", encoding="utf-8")
            _git(repo, "add", ".gitignore", "src/real.py")
            _git(repo, "commit", "-m", "init")

            discovered = [p.relative_to(repo).as_posix() for p in static_quality_gate.discover_python_files(repo)]
            self.assertIn("src/real.py", discovered)
            self.assertNotIn("generated_ignored/ignored.py", discovered)
            self.assertNotIn("temp.gen.py", discovered)

    def test_execute_verify_command_does_not_force_unconditional_no_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            ev = repo / "ev.json"
            ledger = repo / "ledger.json"

            class Args:
                timeout = 30.0
                no_cache = False

            captured: list[list[str]] = []

            def fake_sh(cmd, cwd, env=None, check=True):
                captured.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with patch.object(git_gate, "sh", side_effect=fake_sh):
                git_gate._execute_verify_command(
                    Args(), repo, repo, "ast", "python -V", ev, "python", ledger, {}
                )
            self.assertEqual(len(captured), 1)
            self.assertNotIn("--no-cache", captured[0])

            captured.clear()
            Args.no_cache = True
            with patch.object(git_gate, "sh", side_effect=fake_sh):
                git_gate._execute_verify_command(
                    Args(), repo, repo, "ast", "python -V", ev, "python", ledger, {}
                )
            self.assertIn("--no-cache", captured[0])


if __name__ == "__main__":
    unittest.main()
