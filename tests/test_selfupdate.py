"""Unit tests for v0.3.0 tiered auto-update, detached selfupdate, rollback, and lazy refresh."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from riglock.lifecycle import maybe_lazy_refresh_repo
from riglock.selfupdate import is_process_alive
from riglock.updater import (
    acquire_updater_lock,
    classify_update_tier,
    get_config,
    is_pinned_blocking,
    load_journal,
    maybe_notify_update,
    run_self_upgrade,
    save_journal,
    schedule_rollback,
    upgrade_from_archive,
    upgrade_via_npm,
)


class TestV030SelfUpdate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "riglock_home"
        self.home.mkdir()
        self._env_patch = patch.dict(os.environ, {"RIGLOCK_HOME": str(self.home)}, clear=False)
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def test_version_tiering_pre_and_post_1_0(self) -> None:
        self.assertEqual(classify_update_tier("0.3.0", "0.3.1"), "minor")
        self.assertEqual(classify_update_tier("0.3.0", "0.3.9"), "minor")
        self.assertEqual(classify_update_tier("0.3.0", "0.4.0"), "major")
        self.assertEqual(classify_update_tier("0.2.3", "0.3.0"), "major")
        self.assertEqual(classify_update_tier("0.9.9", "1.0.0"), "major")
        self.assertEqual(classify_update_tier("1.0.0", "1.1.0"), "minor")
        self.assertEqual(classify_update_tier("1.2.3", "2.0.0"), "major")
        self.assertEqual(classify_update_tier("0.3.0", "0.3.0"), "none")
        self.assertEqual(classify_update_tier("0.3.1", "0.3.0"), "none")

    def test_pinned_version_blocking(self) -> None:
        self.assertFalse(is_pinned_blocking("0.3.5", None))
        self.assertFalse(is_pinned_blocking("0.3.0", "0.3.0"))
        self.assertTrue(is_pinned_blocking("0.3.1", "0.3.0"))
        self.assertTrue(is_pinned_blocking("0.4.0", "0.3.2"))

    def test_upgrade_via_npm_requires_exact_semver(self) -> None:
        res_latest = upgrade_via_npm("latest")
        self.assertEqual(res_latest["status"], "error")
        self.assertIn("exact semver", res_latest["error"])

        mock_proc = MagicMock(returncode=0, stdout="", stderr="")
        with patch("shutil.which", return_value="/usr/bin/npm"), patch("subprocess.run", return_value=mock_proc) as mock_run:
            res_ok = upgrade_via_npm("0.3.1")
            self.assertEqual(res_ok["status"], "upgraded")
            self.assertEqual(res_ok["package"], "@wilson1030/riglock@0.3.1")
            self.assertIn("@wilson1030/riglock@0.3.1", mock_run.call_args[0][0])

    def test_major_consent_requires_exact_version_and_protocol_ignores_uri(self) -> None:
        with patch("riglock.updater.check_for_update", return_value={
            "status": "ok",
            "current": "0.3.0",
            "latest": "0.4.0",
            "update_available": True,
            "tier": "major",
            "source": "npm",
            "cached": True,
        }):
            # Generic --yes MUST NOT consent to major
            r_yes = run_self_upgrade(yes=True, current_version="0.3.0", install_method="npm-global")
            self.assertEqual(r_yes["status"], "major_consent_required")

            # Mismatched --accept-major MUST NOT consent
            r_bad = run_self_upgrade(accept_major="0.3.9", current_version="0.3.0", install_method="npm-global")
            self.assertEqual(r_bad["status"], "major_consent_required")

            # Exact --accept-major proceeds
            with patch("riglock.updater.install_version", return_value={"status": "upgraded", "install_method": "npm-global", "latest": "0.4.0"}):
                r_ok = run_self_upgrade(accept_major="0.4.0", current_version="0.3.0", install_method="npm-global")
                self.assertEqual(r_ok["status"], "upgraded")

            # Protocol handler ignores untrusted URI version and only honors journal major_offer
            save_journal({"major_offer": {"version": "0.4.0", "current": "0.3.0"}})
            with patch("riglock.updater.install_version", return_value={"status": "upgraded", "install_method": "npm-global", "latest": "0.4.0"}) as mock_inst:
                r_proto = run_self_upgrade(from_protocol="riglock://update?version=9.9.9", current_version="0.3.0", install_method="npm-global")
                self.assertEqual(r_proto["status"], "upgraded")
                self.assertEqual(mock_inst.call_args[0][0], "0.4.0")

    def test_non_tty_agent_notice_stderr_only_and_zero_network(self) -> None:
        save_journal({"agent_notice": "riglock_updated: 0.3.0 -> 0.3.1", "last_attempt_at": time.time()})
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf), patch("riglock.updater.fetch_latest_version", side_effect=AssertionError("NO INLINE NETWORK")), patch("riglock.updater.spawn_background_updater") as mock_spawn:
            res = maybe_notify_update(current_version="0.3.1", interactive_tty=False, stream=stderr_buf)
        self.assertTrue(res["notified"])
        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(stderr_buf.getvalue().strip(), "riglock_updated: 0.3.0 -> 0.3.1")
        self.assertIsNone(load_journal().get("agent_notice"))
        mock_spawn.assert_not_called()

    def test_advisory_lock_prevents_concurrent_claim(self) -> None:
        lock_file = self.home / "test.lock"
        with acquire_updater_lock(lock_file) as first:
            self.assertTrue(first)
            with acquire_updater_lock(lock_file) as second:
                self.assertFalse(second)

    def test_schedule_rollback_pins_or_disables_auto_update(self) -> None:
        # Rolling back to >= 0.3.0 sets pinned_version
        save_journal({"previous_version": "0.3.0"})
        r1 = schedule_rollback(current_version="0.3.1", install_method="npm-global", spawn=False)
        self.assertEqual(r1["status"], "rollback_scheduled")
        self.assertEqual(get_config()["pinned_version"], "0.3.0")

        # Rolling back to <= 0.2.3 disables auto_update (since legacy ignores pinned_version)
        r2 = schedule_rollback("0.2.3", current_version="0.3.0", install_method="npm-global", spawn=False)
        self.assertEqual(r2["status"], "rollback_scheduled")
        self.assertFalse(get_config()["auto_update"])

    def test_archive_upgrade_persists_app_prev_backup(self) -> None:
        install_dir = Path(self._tmp.name) / "app"
        install_dir.mkdir()
        (install_dir / "init.py").write_text("# old 0.3.0\n", encoding="utf-8")
        (install_dir / "riglock").mkdir()
        (install_dir / "riglock" / "__init__.py").write_text('__version__ = "0.3.0"\n', encoding="utf-8")
        (install_dir / ".riglock-managed-install").write_text("riglock-installer-v1", encoding="utf-8")

        is_win = sys.platform == "win32"
        ext = "zip" if is_win else "tar.gz"
        arch_name = f"riglock-v0.3.1.{ext}"
        buf = io.BytesIO()
        if is_win:
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("riglock-v0.3.1/init.py", "# new 0.3.1\n")
                zf.writestr("riglock-v0.3.1/riglock/__init__.py", '__version__ = "0.3.1"\n')
        else:
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for rel, content in [
                    ("riglock-v0.3.1/init.py", b"# new 0.3.1\n"),
                    ("riglock-v0.3.1/riglock/__init__.py", b'__version__ = "0.3.1"\n'),
                ]:
                    info = tarfile.TarInfo(name=rel)
                    info.size = len(content)
                    tf.addfile(info, io.BytesIO(content))
        archive_bytes = buf.getvalue()
        good_sha = hashlib.sha256(archive_bytes).hexdigest()
        sums_good = f"{good_sha}  {arch_name}\n".encode("utf-8")

        def fetcher(url: str, timeout: float = 30.0) -> bytes:
            return sums_good if url.endswith("SHA256SUMS.txt") else archive_bytes

        res = upgrade_from_archive("0.3.1", install_dir, fetcher=fetcher, previous_version="0.3.0")
        self.assertEqual(res["status"], "upgraded")
        backup_dir = self.home / "app.prev"
        self.assertTrue(backup_dir.is_dir())
        self.assertEqual((backup_dir / "init.py").read_text(encoding="utf-8"), "# old 0.3.0\n")
        self.assertEqual(load_journal().get("previous_version"), "0.3.0")

    def test_windows_is_process_alive_never_calls_os_kill(self) -> None:
        mock_k32 = MagicMock()
        mock_k32.OpenProcess.return_value = 123
        mock_k32.WaitForSingleObject.return_value = 0x00000102  # WAIT_TIMEOUT => alive
        mock_ctypes = MagicMock()
        mock_ctypes.windll.kernel32 = mock_k32
        with patch("sys.platform", "win32"), patch("riglock.selfupdate.ctypes", mock_ctypes), patch("os.kill", side_effect=AssertionError("os.kill MUST NOT be called on Windows")):
            self.assertTrue(is_process_alive(4242))
            mock_k32.CloseHandle.assert_called_once_with(123)

            mock_k32.WaitForSingleObject.return_value = 0x00000000  # WAIT_OBJECT_0 => exited
            self.assertFalse(is_process_alive(4242))

    def test_lazy_refresh_preserves_user_edits_and_skips_non_tty(self) -> None:
        repo = Path(self._tmp.name) / "repo"
        repo.mkdir()
        rig_dir = repo / ".riglock"
        rig_dir.mkdir()
        agents_md = repo / "AGENTS.md"
        orig_content = "# Original RigLock\n"
        agents_md.write_text(orig_content, encoding="utf-8")
        orig_sha = hashlib.sha256(orig_content.encode("utf-8")).hexdigest()
        manifest = rig_dir / "manifest.json"
        manifest.write_text(json.dumps({"bot_name": "Bot", "bot_slug": "bot"}), encoding="utf-8")
        state_path = rig_dir / "install-state.json"
        state_path.write_text(json.dumps({
            "version": 1,
            "riglock_version": "0.2.3",
            "host": "codex",
            "target_root": str(repo.resolve()),
            "dept_dir": str(rig_dir.resolve()),
            "manifest_path": str(manifest.resolve()),
            "owned_files": [str(agents_md.resolve())],
            "owned_file_hashes": {str(agents_md.resolve()): orig_sha},
            "preserved_user_files": [],
        }), encoding="utf-8")

        # User edits AGENTS.md
        user_edit = "# My Custom Rules\nKeep this!\n"
        agents_md.write_text(user_edit, encoding="utf-8")

        # Non-TTY never writes
        stderr_nt = io.StringIO()
        r_nt = maybe_lazy_refresh_repo(repo, interactive_tty=False, stream=stderr_nt)
        self.assertFalse(r_nt["refreshed"])
        self.assertEqual(agents_md.read_text(encoding="utf-8"), user_edit)

        # TTY warns and preserves user-modified file byte-for-byte
        stderr_tty = io.StringIO()
        with patch.dict(os.environ, {"CI": "", "GITHUB_ACTIONS": "", "PYTEST_CURRENT_TEST": ""}):
            r_tty = maybe_lazy_refresh_repo(repo, interactive_tty=True, stream=stderr_tty)
        self.assertIn("user-modified", stderr_tty.getvalue())
        self.assertEqual(agents_md.read_text(encoding="utf-8"), user_edit)
        self.assertIn(str(agents_md.resolve()), r_tty.get("skipped_user_modified", []))


if __name__ == "__main__":
    unittest.main()
