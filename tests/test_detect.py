"""Tests for riglock.detect."""

from __future__ import annotations

import json
import os
import unittest
from collections.abc import Iterator, Mapping
from unittest.mock import patch

from riglock.detect import (
    API_KEY_ENV_VARS,
    _safe_version,
    _sanitized_probe_env,
    detect_api_keys,
    detect_environment,
    detect_hosts,
)


class _PresenceOnlyEnv(Mapping[str, str]):
    """Mapping that raises if any code attempts to read a secret value."""

    def __init__(self, keys: dict[str, str]) -> None:
        self._keys = keys

    def __getitem__(self, key: str) -> str:
        raise AssertionError(f"Secret value read attempted for {key!r}")

    def get(self, key: str, default: str | None = None) -> str | None:
        raise AssertionError(f"Secret value .get() attempted for {key!r}")

    def __iter__(self) -> Iterator[str]:
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)


class TestDetect(unittest.TestCase):
    def test_bitelock_detection_does_not_execute_a_wrapper(self) -> None:  # CHANGED
        lookups = {"bitelock": "bitelock-wrapper", "git": "git", "node": "node"}
        with (
            patch("riglock.detect._find_cli", side_effect=lookups.get),
            patch("riglock.detect._safe_version", return_value="1.0") as probe,
        ):
            detected = detect_environment()["tools"]["bitelock"]
        self.assertEqual(detected, {"available": True, "path": "bitelock-wrapper", "version": None})
        self.assertEqual({call.args[0] for call in probe.call_args_list}, {"git", "node"})

    def test_api_keys_presence_only_never_reads_or_leaks_secret(self) -> None:
        fake_secrets = _PresenceOnlyEnv({
            "ANTHROPIC_API_KEY": "sk-ant-SUPER_SECRET_VALUE_12345",
            "OPENAI_API_KEY": "sk-openai-ANOTHER_SECRET_99999",
            "GEMINI_API_KEY": "",
        })
        with patch("riglock.detect.os.environ", fake_secrets):  # CHANGED
            keys = detect_api_keys()
        self.assertTrue(keys["ANTHROPIC_API_KEY"])
        self.assertTrue(keys["OPENAI_API_KEY"])
        # Empty-but-present keys are detected by name alone.
        self.assertTrue(keys["GEMINI_API_KEY"])
        self.assertFalse(keys["XAI_API_KEY"])

        env_report = detect_environment(env=fake_secrets)
        serialized = json.dumps(env_report)
        self.assertNotIn("SUPER_SECRET_VALUE_12345", serialized)
        self.assertNotIn("ANOTHER_SECRET_99999", serialized)
        for var in API_KEY_ENV_VARS:
            self.assertIsInstance(env_report["api_keys"][var], bool)

    def test_version_probe_strips_secret_env_vars(self) -> None:
        with patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-secret",
                "ANTHROPIC_API_KEY": "sk-ant-secret",
                "CUSTOM_BEARER_TOKEN": "tok-123",
                "APP_SECRET": "sec-456",
                "AWS_ACCESS_KEY_ID": "aws-test",  # CHANGED
                "GITHUB_PAT": "pat-test",
                "PED_HMAC_KEY_FILE": "key-path-test",
                "UNRECOGNIZED_VALUE": "arbitrary-test",
            },
            clear=False,
        ):
            sanitized = _sanitized_probe_env()
            self.assertNotIn("OPENAI_API_KEY", sanitized)
            self.assertNotIn("ANTHROPIC_API_KEY", sanitized)
            self.assertNotIn("CUSTOM_BEARER_TOKEN", sanitized)
            self.assertNotIn("APP_SECRET", sanitized)
            self.assertIn("PATH", sanitized)

            captured_env: dict[str, str] = {}

            def _fake_run(*args, **kwargs):
                captured_env.update(kwargs.get("env") or {})
                class _Proc:
                    returncode = 0
                    stdout = "git version 2.45.0\n"
                    stderr = ""
                return _Proc()

            with patch("riglock.detect.subprocess.run", side_effect=_fake_run):
                ver = _safe_version("git")
            self.assertEqual(ver, "git version 2.45.0")
            self.assertNotIn("OPENAI_API_KEY", captured_env)
            self.assertNotIn("ANTHROPIC_API_KEY", captured_env)
            self.assertNotIn("CUSTOM_BEARER_TOKEN", captured_env)
            self.assertNotIn("APP_SECRET", captured_env)
            self.assertNotIn("AWS_ACCESS_KEY_ID", captured_env)
            self.assertNotIn("GITHUB_PAT", captured_env)
            self.assertNotIn("PED_HMAC_KEY_FILE", captured_env)
            self.assertNotIn("UNRECOGNIZED_VALUE", captured_env)

    def test_detect_structure(self) -> None:
        env_report = detect_environment(env={})
        self.assertIn("os", env_report)
        self.assertIn("python", env_report)
        self.assertTrue(env_report["python"]["supported"])
        self.assertIn("tools", env_report)
        self.assertIn("git", env_report["tools"])
        self.assertIn("clis", env_report)
        self.assertIn("generic", env_report["hosts"])

    def test_detect_hosts_grok_gemini_deepseek(self) -> None:
        cases = (
            ({"grok": {"available": True}}, "grok"),
            ({"gemini": {"available": True}}, "gemini"),
            ({"antigravity": {"available": True}}, "gemini"),
            ({"deepseek": {"available": True}}, "deepseek"),
            ({"pi": {"available": True}}, "deepseek"),
        )
        for clis, expected_host in cases:
            with self.subTest(clis=clis, expected=expected_host):
                hosts = detect_hosts(clis)
                self.assertIn(expected_host, hosts)
                self.assertEqual(hosts[-1], "generic")


if __name__ == "__main__":
    unittest.main()
