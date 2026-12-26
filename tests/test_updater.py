"""Red-first tests for RigLock v0.2.3 updater, persistent reminder, config, and self-upgrade."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestUpdaterUnit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "riglock_home"
        self.home.mkdir()
        self._env_patch = patch.dict(
            os.environ,
            {
                "RIGLOCK_HOME": str(self.home),
            },
            clear=False,
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def test_semver_comparison(self) -> None:
        from riglock.updater import is_newer_version, parse_semver

        self.assertEqual(parse_semver("0.2.2"), (0, 2, 2))
        self.assertEqual(parse_semver("v0.2.3"), (0, 2, 3))
        self.assertEqual(parse_semver("1.0.0-beta.1"), (1, 0, 0))
        self.assertIsNone(parse_semver("not-a-version"))
        self.assertTrue(is_newer_version("0.2.3", "0.2.2"))
        self.assertTrue(is_newer_version("v1.0.0", "0.9.9"))
        self.assertFalse(is_newer_version("0.2.2", "0.2.2"))
        self.assertFalse(is_newer_version("0.2.1", "0.2.2"))
        self.assertFalse(is_newer_version("invalid", "0.2.2"))

    def test_default_config_and_set_get(self) -> None:
        from riglock.updater import get_config, set_config, update_state_path

        self.assertEqual(update_state_path(), self.home / "update_state.json")
        self.assertEqual(
            get_config(),
            {
                "update_check": True,
                "auto_update": True,
                "update_notify": True,
                "remind_interval": "24h",
                "pinned_version": None,
                "notify_language": "auto",
            },
        )

        updated = set_config("auto_update", "false")
        self.assertEqual(updated["auto_update"], False)
        self.assertEqual(get_config()["auto_update"], False)

        updated = set_config("update_check", False)
        self.assertEqual(updated["update_check"], False)

        set_config("update_notify", "false")
        self.assertEqual(get_config()["update_notify"], False)
        set_config("remind_interval", "12h")
        self.assertEqual(get_config()["remind_interval"], "12h")
        set_config("pinned_version", "v0.3.0")
        self.assertEqual(get_config()["pinned_version"], "0.3.0")
        set_config("pinned_version", "null")
        self.assertIsNone(get_config()["pinned_version"])
        set_config("notify_language", "zh")
        self.assertEqual(get_config()["notify_language"], "zh")

        with self.assertRaises(ValueError):
            set_config("unknown_key", "true")
        with self.assertRaises(ValueError):
            set_config("auto_update", "maybe")
        with self.assertRaises(ValueError):
            set_config("remind_interval", "bogus")
        with self.assertRaises(ValueError):
            set_config("pinned_version", "not-semver")
        with self.assertRaises(ValueError):
            set_config("notify_language", "fr")

    def test_24h_cache_hit_and_miss(self) -> None:
        from riglock.updater import CACHE_TTL_SECONDS, check_for_update

        t0 = 1_700_000_000.0
        with patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": "", "RIGLOCK_NO_UPDATE_CHECK": ""}):
            with patch("riglock.updater.fetch_latest_version", return_value=("0.3.0", "npm")) as mock_fetch:
                r1 = check_for_update(current_version="0.2.3", now=t0)
                self.assertTrue(r1["update_available"])
                self.assertEqual(r1["latest"], "0.3.0")
                self.assertFalse(r1["cached"])
                self.assertEqual(mock_fetch.call_count, 1)

                # Within 24h -> cache hit, zero network call
                r2 = check_for_update(current_version="0.2.3", now=t0 + CACHE_TTL_SECONDS - 10)
                self.assertTrue(r2["update_available"])
                self.assertEqual(r2["latest"], "0.3.0")
                self.assertTrue(r2["cached"])
                self.assertEqual(mock_fetch.call_count, 1)

                # Past 24h -> cache miss, re-fetch
                r3 = check_for_update(current_version="0.2.3", now=t0 + CACHE_TTL_SECONDS + 10)
                self.assertFalse(r3["cached"])
                self.assertEqual(mock_fetch.call_count, 2)

    def test_zero_network_overrides(self) -> None:
        from riglock.updater import check_for_update, is_network_blocked

        with patch("riglock.updater.fetch_latest_version", side_effect=AssertionError("network must not be called")):
            # --offline
            r_off = check_for_update(current_version="0.2.3", offline=True)
            self.assertFalse(r_off["update_available"])
            self.assertEqual(r_off["source"], "offline")

            # RIGLOCK_NO_UPDATE_CHECK=1
            with patch.dict(os.environ, {"RIGLOCK_NO_UPDATE_CHECK": "1", "CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": ""}):
                self.assertTrue(is_network_blocked())
                r_env = check_for_update(current_version="0.2.3")
                self.assertFalse(r_env["update_available"])

            # CI=true
            with patch.dict(os.environ, {"CI": "true", "RIGLOCK_NO_UPDATE_CHECK": ""}):
                self.assertTrue(is_network_blocked())
                r_ci = check_for_update(current_version="0.2.3")
                self.assertFalse(r_ci["update_available"])

            # GITHUB_ACTIONS=true
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "CI": "", "RIGLOCK_NO_UPDATE_CHECK": ""}):
                self.assertTrue(is_network_blocked())

            # PYTEST_CURRENT_TEST
            with patch.dict(os.environ, {"PYTEST_CURRENT_TEST": "tests/test_x.py::test_y", "CI": "", "GITHUB_ACTIONS": ""}):
                self.assertTrue(is_network_blocked())

    def test_stderr_only_notice_and_persistent_reminder_after_skip(self) -> None:
        from riglock.updater import maybe_notify_update, save_update_state

        save_update_state({
            "update_check": True,
            "auto_update": False,
            "last_checked_at": time.time(),
            "latest_version": "0.9.9",
            "source": "npm",
        })

        with patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": ""}):
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with patch("sys.stdout", stdout_buf), patch("riglock.updater.detect_install_method", return_value="npm-global"), patch("riglock.updater.spawn_background_updater", return_value=True) as mock_spawn:
                res1 = maybe_notify_update(
                    current_version="0.2.3",
                    interactive_tty=True,
                    stream=stderr_buf,
                )
            self.assertEqual(mock_spawn.call_count, 1)
            self.assertTrue(res1["notified"])
            self.assertEqual(stdout_buf.getvalue(), "")
            self.assertIn("0.2.3", stderr_buf.getvalue())
            self.assertIn("0.9.9", stderr_buf.getvalue())
            self.assertIn("riglock upgrade", stderr_buf.getvalue())

            # git-clone shows git pull instead of mutating working tree
            stderr_git = io.StringIO()
            with patch("riglock.updater.detect_install_method", return_value="git-clone"):
                res_git = maybe_notify_update(
                    current_version="0.2.3",
                    interactive_tty=True,
                    stream=stderr_git,
                )
            self.assertTrue(res_git["notified"])
            self.assertIn("git pull", stderr_git.getvalue())

            # Next launch still reminds (skip is session-only)
            stderr_buf2 = io.StringIO()
            res2 = maybe_notify_update(
                current_version="0.2.3",
                interactive_tty=True,
                stream=stderr_buf2,
            )
            self.assertTrue(res2["notified"])
            self.assertIn("0.9.9", stderr_buf2.getvalue())

            # Suppressed in --json mode
            stderr_buf3 = io.StringIO()
            res3 = maybe_notify_update(
                current_version="0.2.3",
                json_output=True,
                interactive_tty=True,
                stream=stderr_buf3,
            )
            self.assertFalse(res3["notified"])
            self.assertEqual(stderr_buf3.getvalue(), "")

    def test_install_method_detection(self) -> None:
        from riglock.updater import detect_install_method

        git_dir = Path(self._tmp.name) / "git_install"
        (git_dir / ".git").mkdir(parents=True)
        self.assertEqual(detect_install_method(git_dir), "git-clone")

        arch_dir = Path(self._tmp.name) / "arch_install"
        (arch_dir / "riglock").mkdir(parents=True)
        (arch_dir / "init.py").write_text("", encoding="utf-8")
        (arch_dir / ".riglock-managed-install").write_text("riglock-installer-v1", encoding="utf-8")
        self.assertEqual(detect_install_method(arch_dir), "archive")

        npm_dir = Path(self._tmp.name) / "lib" / "node_modules" / "@wilson1030" / "riglock"
        npm_dir.mkdir(parents=True)
        self.assertEqual(detect_install_method(npm_dir), "npm-global")

        npx_dir = Path(self._tmp.name) / "npm-cache" / "_npx" / "abc123" / "node_modules" / "@wilson1030" / "riglock"
        npx_dir.mkdir(parents=True)
        self.assertEqual(detect_install_method(npx_dir), "ephemeral")

    def test_sha256_pass_and_fail_closed_mismatch(self) -> None:
        from riglock.updater import parse_sha256sums, upgrade_from_archive, verify_sha256

        install_dir = Path(self._tmp.name) / "app"
        install_dir.mkdir()
        (install_dir / "init.py").write_text("# old\n", encoding="utf-8")
        (install_dir / "riglock").mkdir()
        (install_dir / "riglock" / "__init__.py").write_text('__version__ = "0.2.2"\n', encoding="utf-8")
        (install_dir / ".riglock-managed-install").write_text("riglock-installer-v1", encoding="utf-8")

        # Build a valid synthetic archive for current platform
        is_win = sys.platform == "win32"
        ext = "zip" if is_win else "tar.gz"
        arch_name = f"riglock-v0.2.3.{ext}"
        buf = io.BytesIO()
        if is_win:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("riglock-v0.2.3/init.py", "# new\n")
                zf.writestr("riglock-v0.2.3/riglock/__init__.py", '__version__ = "0.2.3"\n')
        else:
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for rel, content in [
                    ("riglock-v0.2.3/init.py", b"# new\n"),
                    ("riglock-v0.2.3/riglock/__init__.py", b'__version__ = "0.2.3"\n'),
                ]:
                    info = tarfile.TarInfo(name=rel)
                    info.size = len(content)
                    tf.addfile(info, io.BytesIO(content))
        archive_bytes = buf.getvalue()
        good_sha = hashlib.sha256(archive_bytes).hexdigest()
        sums_good = f"{good_sha}  {arch_name}\n".encode("utf-8")
        sums_bad = f"{'0' * 64}  {arch_name}\n".encode("utf-8")

        self.assertEqual(parse_sha256sums(sums_good.decode("utf-8"), arch_name), good_sha)
        tmp_file = Path(self._tmp.name) / arch_name
        tmp_file.write_bytes(archive_bytes)
        self.assertTrue(verify_sha256(tmp_file, good_sha))
        self.assertFalse(verify_sha256(tmp_file, "0" * 64))

        # Fail closed on SHA-256 mismatch
        def bad_fetcher(url: str, timeout: float = 30.0) -> bytes:
            return sums_bad if url.endswith("SHA256SUMS.txt") else archive_bytes

        res_bad = upgrade_from_archive("0.2.3", install_dir, fetcher=bad_fetcher)
        self.assertEqual(res_bad["status"], "error")
        self.assertIn("SHA-256", res_bad["error"])
        self.assertEqual((install_dir / "init.py").read_text(encoding="utf-8"), "# old\n")

        # Pass on valid SHA-256
        def good_fetcher(url: str, timeout: float = 30.0) -> bytes:
            return sums_good if url.endswith("SHA256SUMS.txt") else archive_bytes

        res_ok = upgrade_from_archive("0.2.3", install_dir, fetcher=good_fetcher)
        self.assertEqual(res_ok["status"], "upgraded")
        self.assertEqual((install_dir / "init.py").read_text(encoding="utf-8"), "# new\n")
        self.assertIn("0.2.3", (install_dir / "riglock" / "__init__.py").read_text(encoding="utf-8"))

    def test_auto_update_respects_toggle_and_git_clone(self) -> None:
        from riglock.updater import is_auto_update_blocked, run_self_upgrade, set_config

        with patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": "", "RIGLOCK_NO_AUTO_UPDATE": ""}):
            self.assertFalse(is_auto_update_blocked())
            self.assertTrue(is_auto_update_blocked(json_output=True))
            self.assertTrue(is_auto_update_blocked(dry_run=True))
            self.assertTrue(is_auto_update_blocked(offline=True))

            with patch.dict(os.environ, {"RIGLOCK_NO_AUTO_UPDATE": "1"}):
                self.assertTrue(is_auto_update_blocked())

            set_config("auto_update", False)
            self.assertTrue(is_auto_update_blocked())

        # git-clone never mutates working tree
        git_dir = Path(self._tmp.name) / "dev_repo"
        (git_dir / ".git").mkdir(parents=True)
        with patch("riglock.updater.check_for_update", return_value={
            "status": "ok",
            "current": "0.2.2",
            "latest": "0.2.3",
            "update_available": True,
            "source": "npm",
            "cached": True,
        }):
            res = run_self_upgrade(current_version="0.2.2", package_root=git_dir, install_method="git-clone")
        self.assertEqual(res["status"], "git_clone")
        self.assertIn("git pull", res["message"])


class TestUpdaterCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "riglock_home"
        self.home.mkdir()
        self._env_patch = patch.dict(os.environ, {"RIGLOCK_HOME": str(self.home)}, clear=False)
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "RIGLOCK_HOME": str(self.home),
            "RIGLOCK_NO_UPDATE_CHECK": "1",
            "PYTHONPATH": str(REPO_ROOT),
        }
        return subprocess.run(
            [sys.executable, "-B", "-m", "riglock", *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_config_list_get_set(self) -> None:
        p1 = self._run_cli("config", "list", "--json")
        self.assertEqual(p1.returncode, 0, p1.stderr)
        d1 = json.loads(p1.stdout)
        self.assertEqual(d1["update_check"], True)
        self.assertEqual(d1["auto_update"], True)

        p2 = self._run_cli("config", "set", "auto_update", "false", "--json")
        self.assertEqual(p2.returncode, 0, p2.stderr)
        d2 = json.loads(p2.stdout)
        self.assertEqual(d2["auto_update"], False)

        p3 = self._run_cli("config", "get", "auto_update", "--json")
        self.assertEqual(p3.returncode, 0, p3.stderr)
        d3 = json.loads(p3.stdout)
        self.assertEqual(d3["key"], "auto_update")
        self.assertEqual(d3["value"], False)

    def test_cli_upgrade_check_offline_json(self) -> None:
        p = self._run_cli("upgrade", "--check", "--offline", "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        d = json.loads(p.stdout)
        self.assertIn("current", d)
        self.assertIn("install_method", d)
        self.assertFalse(d["update_available"])

    def test_upgrade_check_cached_respects_update_check_disabled_and_ttl(self) -> None:
        from riglock.updater import run_self_upgrade, save_update_state, set_config

        # Disabled update_check -> cached check skips network and reports disabled
        set_config("update_check", False)
        with patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": "", "RIGLOCK_NO_UPDATE_CHECK": ""}):
            with patch("riglock.updater.fetch_latest_version", side_effect=AssertionError("network must not be called")):
                res_disabled = run_self_upgrade(check_only=True, cached=True, current_version="0.2.3")
        self.assertEqual(res_disabled["status"], "disabled")
        self.assertFalse(res_disabled["update_available"])

        # CLI path: riglock upgrade --check --cached --json honors update_check=false
        p = self._run_cli("upgrade", "--check", "--cached", "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        d = json.loads(p.stdout)
        self.assertEqual(d["status"], "disabled")
        self.assertFalse(d["update_available"])

        # Enabled update_check + fresh 24h cache -> zero network call, returns cached result
        save_update_state({
            "update_check": True,
            "auto_update": True,
            "last_checked_at": time.time(),
            "latest_version": "0.9.9",
            "source": "npm",
        })
        with patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": "", "RIGLOCK_NO_UPDATE_CHECK": ""}):
            with patch("riglock.updater.fetch_latest_version", side_effect=AssertionError("network must not be called")):
                res_cached = run_self_upgrade(check_only=True, cached=True, current_version="0.2.3")
        self.assertEqual(res_cached["status"], "ok")
        self.assertTrue(res_cached["cached"])
        self.assertTrue(res_cached["update_available"])
        self.assertEqual(res_cached["latest"], "0.9.9")

        # Node wizard calls upgrade --check --cached --json
        wizard_ts = (REPO_ROOT / "src" / "wizard.ts").read_text(encoding="utf-8")
        self.assertIn('["upgrade", "--check", "--cached", "--json"', wizard_ts)

    def test_riglock_home_isolation_leaves_user_home_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "user_home"
            real_riglock = fake_home / ".riglock"
            real_riglock.mkdir(parents=True)
            state_file = real_riglock / "update_state.json"
            journal_file = real_riglock / "updater_journal.json"
            initial_state = json.dumps({"update_check": True, "auto_update": True}, indent=2) + "\n"
            initial_journal = json.dumps({"agent_notice": "keep-untouched"}, indent=2) + "\n"
            state_file.write_text(initial_state, encoding="utf-8")
            journal_file.write_text(initial_journal, encoding="utf-8")
            before_mtimes = (state_file.stat().st_mtime_ns, journal_file.stat().st_mtime_ns)

            isolated_home = root / "isolated_riglock_home"
            isolated_home.mkdir()
            env = {
                **os.environ,
                "USERPROFILE": str(fake_home),
                "HOME": str(fake_home),
                "RIGLOCK_HOME": str(isolated_home),
                "PYTHONPATH": str(REPO_ROOT),
            }
            for key in ("RIGLOCK_NO_UPDATE_CHECK", "CI", "GITHUB_ACTIONS", "PYTEST_CURRENT_TEST"):
                env.pop(key, None)

            py_proc = subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "config", "set", "update_check", "false", "--json"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(py_proc.returncode, 0, py_proc.stderr)
            self.assertFalse(json.loads(py_proc.stdout)["update_check"])
            self.assertFalse(json.loads((isolated_home / "update_state.json").read_text(encoding="utf-8"))["update_check"])

            node_bin = shutil.which("node")
            if node_bin and (REPO_ROOT / "dist" / "index.js").is_file():
                node_proc = subprocess.run(
                    [node_bin, str(REPO_ROOT / "bin" / "riglock.js"), "config", "set", "auto_update", "false", "--json"],
                    cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(node_proc.returncode, 0, node_proc.stderr)
                self.assertFalse(json.loads(node_proc.stdout)["auto_update"])
                self.assertFalse(json.loads((isolated_home / "update_state.json").read_text(encoding="utf-8"))["auto_update"])

            self.assertEqual(state_file.read_text(encoding="utf-8"), initial_state)
            self.assertEqual(journal_file.read_text(encoding="utf-8"), initial_journal)
            self.assertEqual((state_file.stat().st_mtime_ns, journal_file.stat().st_mtime_ns), before_mtimes)
            self.assertEqual(sorted(p.name for p in real_riglock.iterdir()), ["update_state.json", "updater_journal.json"])


if __name__ == "__main__":
    unittest.main()
