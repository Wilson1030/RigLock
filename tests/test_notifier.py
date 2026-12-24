"""Unit tests for cross-platform desktop notifier (riglock/notifier.py)."""

from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

from riglock.notifier import (
    build_notification_copy,
    build_windows_toast_xml,
    detect_notify_language,
    icon_path,
    parse_duration_seconds,
    send_notification,
)


class TestNotifier(unittest.TestCase):
    def test_icon_asset_exists(self) -> None:
        p = icon_path()
        self.assertTrue(p.is_file(), f"Missing monochrome lock icon at {p}")
        data = p.read_bytes()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_parse_duration_seconds(self) -> None:
        self.assertEqual(parse_duration_seconds("24h"), 86400)
        self.assertEqual(parse_duration_seconds("30m"), 1800)
        self.assertEqual(parse_duration_seconds("2d"), 172800)
        self.assertEqual(parse_duration_seconds("45s"), 45)
        self.assertEqual(parse_duration_seconds("120"), 120)
        with self.assertRaises(ValueError):
            parse_duration_seconds("0h")
        with self.assertRaises(ValueError):
            parse_duration_seconds("abc")

    def test_detect_notify_language(self) -> None:
        self.assertEqual(detect_notify_language("zh"), "zh")
        self.assertEqual(detect_notify_language("en"), "en")
        with patch.dict(os.environ, {"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}):
            self.assertEqual(detect_notify_language("auto"), "zh")
        with patch.dict(os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": "en_US.UTF-8"}):
            if sys.platform != "win32":
                self.assertEqual(detect_notify_language("auto"), "en")

    def test_four_notification_templates_en_and_zh(self) -> None:
        for kind in ("major_available", "minor_installed", "major_installed", "update_failed"):
            en = build_notification_copy(
                kind, current_version="0.3.0", latest_version="0.4.0", headline="New rules", reason="SHA mismatch", language="en"
            )
            zh = build_notification_copy(
                kind, current_version="0.3.0", latest_version="0.4.0", headline="新规则", reason="校验失败", language="zh"
            )
            self.assertEqual(en["lang"], "en")
            self.assertEqual(zh["lang"], "zh")
            self.assertTrue(en["title"] and en["body"])
            self.assertTrue(zh["title"] and zh["body"])
            self.assertNotIn("!", en["title"])
            self.assertNotIn("!", zh["title"])

    def test_windows_toast_xml_buttons_and_fallback(self) -> None:
        copy = build_notification_copy(
            "major_available", current_version="0.3.0", latest_version="0.4.0", headline="Breaking", language="en"
        )
        xml_interactive = build_windows_toast_xml(copy, interactive_buttons=True)
        self.assertIn('arguments="riglock://update"', xml_interactive)
        self.assertIn('activationType="protocol"', xml_interactive)
        self.assertIn('arguments="dismiss"', xml_interactive)

        xml_fallback = build_windows_toast_xml(copy, interactive_buttons=False)
        self.assertNotIn("riglock://update", xml_fallback)
        self.assertIn("https://github.com/Wilson1030/RigLock/releases/tag/v0.4.0", xml_fallback)

    def test_linux_headless_noop(self) -> None:
        with patch("sys.platform", "linux"), patch.dict(os.environ, {"DISPLAY": "", "WAYLAND_DISPLAY": ""}):
            res = send_notification("minor_installed", current_version="0.3.0", latest_version="0.3.1", language="en")
            self.assertFalse(res["sent"])
            self.assertEqual(res["backend"], "headless")

    def test_macos_fallback_to_osascript(self) -> None:
        mock_proc = MagicMock(returncode=0, stdout="", stderr="")
        with patch("sys.platform", "darwin"), patch("shutil.which", side_effect=lambda name: "/usr/bin/osascript" if name == "osascript" else None), patch("subprocess.run", return_value=mock_proc) as mock_run:
            res = send_notification("major_available", current_version="0.3.0", latest_version="0.4.0", language="en")
            self.assertTrue(res["sent"])
            self.assertEqual(res["backend"], "osascript")
            self.assertIn("Run riglock upgrade", mock_run.call_args[0][0][2])

    def test_macos_prefers_terminal_notifier(self) -> None:
        mock_proc = MagicMock(returncode=0, stdout="", stderr="")
        with patch("sys.platform", "darwin"), patch("shutil.which", side_effect=lambda name: "/opt/homebrew/bin/terminal-notifier" if name == "terminal-notifier" else None), patch("subprocess.run", return_value=mock_proc) as mock_run:
            res = send_notification("major_available", current_version="0.3.0", latest_version="0.4.0", language="en")
            self.assertTrue(res["sent"])
            self.assertEqual(res["backend"], "terminal-notifier")
            self.assertEqual(mock_run.call_args[0][0][0], "/opt/homebrew/bin/terminal-notifier")


if __name__ == "__main__":
    unittest.main()
