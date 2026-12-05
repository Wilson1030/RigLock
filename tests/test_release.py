"""Tests for scripts/build_release.py allowlist packaging, POSIX modes, and safe installers."""

from __future__ import annotations

import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts.build_release import REPO_ROOT, build_release, verify_release


class TestReleaseBuilder(unittest.TestCase):
    def test_build_and_verify_release_archives_and_exec_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist-release"
            artifacts = build_release(output_dir=out_dir)
            self.assertTrue(artifacts["zip"].is_file())
            self.assertTrue(artifacts["tar_gz"].is_file())
            self.assertTrue(artifacts["sha256sums"].is_file())
            verify_release(artifacts)

            with tarfile.open(artifacts["tar_gz"], "r:gz") as tf:
                modes = {m.name.split("/", 1)[1]: (m.mode & 0o777) for m in tf.getmembers() if "/" in m.name}
            self.assertEqual(modes["install.sh"], 0o755)
            self.assertEqual(modes["bin/riglock.js"], 0o755)
            self.assertEqual(modes["init.py"], 0o755)

    def test_allowlist_excludes_untracked_env_and_bytecode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            copy_root = base / "repo_copy"
            copy_root.mkdir()
            for item in ("LICENSE", "README.md", "init.py", "install.sh", "install.ps1", "package.json", "tsconfig.json"):
                shutil.copy2(REPO_ROOT / item, copy_root / item)
            shutil.copytree(REPO_ROOT / "riglock", copy_root / "riglock", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            shutil.copytree(REPO_ROOT / "bin", copy_root / "bin")
            shutil.copytree(REPO_ROOT / "src", copy_root / "src")

            # Inject untracked sensitive / scratch / bytecode files
            (copy_root / ".env").write_text("SECRET=should_not_ship\n", encoding="utf-8")
            (copy_root / ".env.local").write_text("SECRET2=nope\n", encoding="utf-8")
            (copy_root / "scratch_notes.txt").write_text("local scratch\n", encoding="utf-8")
            pycache = copy_root / "riglock" / "__pycache__"
            pycache.mkdir(parents=True, exist_ok=True)
            (pycache / "dummy.cpython-312.pyc").write_bytes(b"\x00\x01\x02")
            (copy_root / "riglock" / ".env").write_text("HIDDEN=nope\n", encoding="utf-8")

            out_dir = base / "out"
            artifacts = build_release(output_dir=out_dir, repo_root=copy_root)
            verify_release(artifacts)

            with zipfile.ZipFile(artifacts["zip"], "r") as zf:
                znames = zf.namelist()
            with tarfile.open(artifacts["tar_gz"], "r:gz") as tf:
                tnames = tf.getnames()

            for names in (znames, tnames):
                self.assertFalse(any(".env" in n for n in names), f"Unexpected .env in {names}")
                self.assertFalse(any("scratch_notes" in n for n in names))
                self.assertFalse(any(".pyc" in n or "__pycache__" in n for n in names))

    def test_install_ps1_safe_staging_refuses_non_riglock_destination(self) -> None:
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if not ps_bin:
            return
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            stage_src = base / "staged_src"
            stage_src.mkdir()
            (stage_src / "init.py").write_text("print('ok')\n", encoding="utf-8")
            (stage_src / "riglock").mkdir()

            user_dir = base / "user_data"
            user_dir.mkdir()
            (user_dir / "important.txt").write_text("keep me\n", encoding="utf-8")

            stage_root = base / "stage_root"
            stage_root.mkdir()
            script_path = (REPO_ROOT / "install.ps1").resolve()

            # Load function definitions from install.ps1 up to invocation marker or test directly via AST/helper
            cmd = (
                f"$raw = Get-Content -Raw '{str(script_path).replace(chr(39), chr(39)*2)}'; "
                f"$idx = $raw.IndexOf('$ScriptDir ='); "
                f"Invoke-Expression $raw.Substring(0, $idx); "
                f"Install-StagedRigLock -SourceRoot '{stage_src}' -Destination '{user_dir}' -StageRoot '{stage_root}'"
            )
            proc = subprocess.run([ps_bin, "-NoProfile", "-Command", cmd], capture_output=True, text=True, check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Refusing to overwrite non-RigLock directory", proc.stderr + proc.stdout)
            self.assertEqual((user_dir / "important.txt").read_text(encoding="utf-8"), "keep me\n")


if __name__ == "__main__":
    unittest.main()
