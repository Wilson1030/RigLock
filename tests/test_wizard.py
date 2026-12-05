"""Tests for RigLock Python ANSI wizard and init -> doctor -> reconfigure -> uninstall lifecycle."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from riglock.cli import main as cli_main
from riglock.lifecycle import run_doctor, run_uninstall
from riglock.wizard import run_wizard


class TestWizard(unittest.TestCase):
    def test_dry_run_creates_no_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "workspace"
            target.mkdir()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main([
                    "init",
                    "--yes",
                    "--dry-run",
                    "--preset",
                    "dual",
                    "--host",
                    "codex",
                    "--target-dir",
                    str(target),
                    "--no-color",
                ])
            self.assertEqual(rc, 0)
            self.assertFalse((target / "AGENTS.md").exists())
            self.assertFalse((target / ".riglock").exists())
            self.assertIn("RigLock Init - Local Only · Zero Telemetry", buf.getvalue())
            self.assertIn("Dry-run complete", buf.getvalue())

    def test_theme_blue_purple_and_no_color(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ws"
            target.mkdir()

            for theme in ("blue", "purple"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    res = run_wizard(
                        theme=theme,
                        no_color=True,
                        assume_yes=True,
                        preset="gate-only",
                        dry_run=True,
                        target_dir=str(target),
                        host="generic",
                    )
                self.assertEqual(res["status"], "ok")
                self.assertNotIn("\x1b[", buf.getvalue())

    def test_full_lifecycle_init_doctor_reconfigure_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_base:
            repo = Path(tmp_base) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)

            key_file = Path(tmp_base) / "secrets" / "hmac.key"
            old_env = os.environ.get("RIGLOCK_HMAC_KEY_FILE")
            os.environ["RIGLOCK_HMAC_KEY_FILE"] = str(key_file)
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main([
                        "init",
                        "--yes",
                        "--preset",
                        "dual",
                        "--host",
                        "orca",
                        "--target-dir",
                        str(repo),
                        "--no-color",
                    ])
                self.assertEqual(rc, 0)
                self.assertTrue((repo / "SOUL.md").is_file())
                self.assertTrue((repo / "dept" / "CHARTER.md").is_file())
                self.assertTrue((repo / "dept" / "manifest.json").is_file())
                self.assertTrue((repo / ".git" / "hooks" / "pre-commit").is_file())
                self.assertTrue(key_file.is_file())

                doc = run_doctor(repo_root=repo, manifest_path=repo / "dept" / "manifest.json", key_file=key_file)
                self.assertEqual(doc["status"], "ok", f"Doctor checks: {doc['checks']}")

                buf_reconf = io.StringIO()
                with contextlib.redirect_stdout(buf_reconf):
                    rc2 = cli_main([
                        "reconfigure",
                        "--yes",
                        "--preset",
                        "single",
                        "--host",
                        "orca",
                        "--target-dir",
                        str(repo),
                        "--no-color",
                    ])
                self.assertEqual(rc2, 0)
                manifest = json.loads((repo / "dept" / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["solver_mode"], "single-vendor")

                uninst = run_uninstall(repo_root=repo, host="orca", target_root=repo)
                self.assertEqual(uninst["status"], "uninstalled")
                self.assertFalse((repo / "SOUL.md").exists())
                self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())
            finally:
                if old_env is None:
                    os.environ.pop("RIGLOCK_HMAC_KEY_FILE", None)
                else:
                    os.environ["RIGLOCK_HMAC_KEY_FILE"] = old_env


if __name__ == "__main__":
    unittest.main()
