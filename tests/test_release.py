"""Tests for scripts/build_release.py allowlist packaging, POSIX modes, and safe installers."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts.build_release import REPO_ROOT, build_release, verify_release


class TestReleaseBuilder(unittest.TestCase):
    def setUp(self) -> None:
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        riglock_home = Path(state.name) / "riglock_home"
        riglock_home.mkdir()
        env = patch.dict(
            os.environ,
            {
                "RIGLOCK_HOME": str(riglock_home),
                "RIGLOCK_NO_UPDATE_CHECK": "1",
            },
            clear=False,
        )
        env.start()
        self.addCleanup(env.stop)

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

    def test_extracted_skeleton_and_ci(self):
        def initialize(root, target):
            subprocess.run([sys.executable, "-B", "-m", "riglock", "skeleton", "init", "--target", str(target)],
                           cwd=root, check=True, capture_output=True)
            return {p.relative_to(target): p.read_bytes() for p in target.rglob("*") if p.is_file()}

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            artifacts = build_release(output_dir=base)
            expected = initialize(REPO_ROOT, base / "source")
            self.assertEqual(len(expected), 11)
            for key in ("zip", "tar_gz"):
                with self.subTest(key=key):
                    dest = base / key
                    shutil.unpack_archive(artifacts[key], dest)
                    root, = dest.iterdir()
                    self.assertEqual(initialize(root, base / (key + "-init")), expected)
                    ci = "riglock/templates/riglock-ci-verify.yml"
                    self.assertEqual((root / ci).read_bytes(), (REPO_ROOT / ci).read_bytes())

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
            subprocess.run(["git", "init"], cwd=copy_root, capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=copy_root, capture_output=True, check=True)

            # Inject untracked sensitive / scratch / bytecode files
            (copy_root / ".env").write_text("SECRET=should_not_ship\n", encoding="utf-8")
            (copy_root / ".env.local").write_text("SECRET2=nope\n", encoding="utf-8")
            (copy_root / "scratch_notes.txt").write_text("local scratch\n", encoding="utf-8")
            (copy_root / "riglock" / "local_probe.py").write_text("probe = True\n", encoding="utf-8")
            (copy_root / "dist").mkdir()
            for name in ("index.js", "local_probe.js"):
                (copy_root / "dist" / name).touch()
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
                self.assertFalse(any("local_probe" in n for n in names))
                self.assertTrue(any(n.endswith("/dist/index.js") for n in names))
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
            (user_dir / "keep.txt").write_text("keep me\n", encoding="utf-8")
            (user_dir / "init.py").touch()
            (user_dir / "riglock").mkdir()
            (user_dir / ".riglock-managed-install").write_bytes(b"incorrect-marker")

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
            proc = subprocess.run([ps_bin, "-NoProfile", "-Command", cmd], capture_output=True,
                                  encoding="utf-8", errors="replace", check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Refusing to overwrite non-RigLock directory", proc.stderr + proc.stdout)
            self.assertEqual((user_dir / "keep.txt").read_text(encoding="utf-8"), "keep me\n")
            owned_dir = base / "owned"
            install_owned = cmd.replace(f"-Destination '{user_dir}'", f"-Destination '{owned_dir}'")
            subprocess.run([ps_bin, "-NoProfile", "-Command", install_owned], capture_output=True,
                           encoding="utf-8", errors="replace", check=True)
            self.assertEqual((owned_dir / ".riglock-managed-install").read_bytes(), b"riglock-installer-v1")
            subprocess.run([ps_bin, "-NoProfile", "-Command", install_owned], capture_output=True,
                           encoding="utf-8", errors="replace", check=True)

    def test_install_ps1_pure_ascii_and_no_block_comment_header(self) -> None:
        raw_bytes = (REPO_ROOT / "install.ps1").read_bytes()
        text = raw_bytes.decode("ascii")
        self.assertNotIn("<#", text, "install.ps1 should avoid <# ... #> block comments for PS 5.1 iex compatibility")
        self.assertFalse(text.startswith("#!"), "install.ps1 should not start with a Unix shebang")
        for ps_name in ("powershell", "pwsh"):
            ps_bin = shutil.which(ps_name)
            if not ps_bin:
                continue
            script_path = str((REPO_ROOT / "install.ps1").resolve()).replace("'", "''")
            cmd = (
                f"$s = Get-Content -Raw '{script_path}' | Out-String; "
                "$err = $null; $tok = $null; "
                "[void][System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$tok, [ref]$err); "
                "if ($err.Count -gt 0) { $err | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            proc = subprocess.run([ps_bin, "-NoProfile", "-Command", cmd], capture_output=True,
                                  encoding="utf-8", errors="replace", check=False)
            self.assertEqual(proc.returncode, 0, f"{ps_name} parse failed: {proc.stderr}\n{proc.stdout}")

    def test_install_sh_safe_staging_refuses_non_riglock_destination(self) -> None:
        sh_bin = shutil.which("sh")
        if not sh_bin and os.name == "nt":
            git_exec = subprocess.check_output(["git", "--exec-path"], encoding="utf-8").strip()
            sh_bin = str(Path(git_exec).parents[2] / "bin" / "sh.exe")
        if not sh_bin or not Path(sh_bin).is_file():
            self.skipTest("POSIX shell unavailable")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ("new", "user"):
                payload = base / name
                (payload / "riglock").mkdir(parents=True)
                (payload / "init.py").touch()
            keep = base / "user" / "keep.txt"
            keep.write_bytes(b"keep me")
            script = (REPO_ROOT / "install.sh").read_text(encoding="utf-8").split("# Check if running")[0]
            script += '\npromote_staged_dir "$1" "$2" .\n'
            proc = subprocess.run([sh_bin, "-c", script, "test", "new", "user"], cwd=base,
                                  capture_output=True, encoding="utf-8", errors="replace", check=False)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("Refusing to overwrite non-RigLock directory", proc.stderr)
            self.assertEqual(keep.read_bytes(), b"keep me")
            proc = subprocess.run([sh_bin, "-c", script, "test", "new", "owned"], cwd=base,
                                  capture_output=True, encoding="utf-8", errors="replace", check=True)
            self.assertEqual((base / "owned" / ".riglock-managed-install").read_bytes(), b"riglock-installer-v1")
            (base / "new" / "riglock").mkdir(parents=True)
            (base / "new" / "init.py").write_bytes(b"updated")
            subprocess.run([sh_bin, "-c", script, "test", "new", "owned"], cwd=base,
                           capture_output=True, encoding="utf-8", errors="replace", check=True)
            self.assertEqual((base / "owned" / "init.py").read_bytes(), b"updated")


if __name__ == "__main__":
    unittest.main()
