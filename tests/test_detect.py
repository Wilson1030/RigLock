"""Tests for riglock.detect."""

from __future__ import annotations

import json
import unittest

from riglock.detect import API_KEY_ENV_VARS, detect_api_keys, detect_environment


class TestDetect(unittest.TestCase):
    def test_api_keys_presence_only_never_leaks_secret(self) -> None:
        fake_secrets = {
            "ANTHROPIC_API_KEY": "sk-ant-SUPER_SECRET_VALUE_12345",
            "OPENAI_API_KEY": "sk-openai-ANOTHER_SECRET_99999",
            "GEMINI_API_KEY": "",
        }
        keys = detect_api_keys(env=fake_secrets)
        self.assertTrue(keys["ANTHROPIC_API_KEY"])
        self.assertTrue(keys["OPENAI_API_KEY"])
        self.assertFalse(keys["GEMINI_API_KEY"])
        self.assertFalse(keys["XAI_API_KEY"])

        env_report = detect_environment(env=fake_secrets)
        serialized = json.dumps(env_report)
        self.assertNotIn("SUPER_SECRET_VALUE_12345", serialized)
        self.assertNotIn("ANOTHER_SECRET_99999", serialized)
        for var in API_KEY_ENV_VARS:
            self.assertIsInstance(env_report["api_keys"][var], bool)

    def test_detect_structure(self) -> None:
        env_report = detect_environment(env={})
        self.assertIn("os", env_report)
        self.assertIn("python", env_report)
        self.assertTrue(env_report["python"]["supported"])
        self.assertIn("tools", env_report)
        self.assertIn("git", env_report["tools"])
        self.assertIn("clis", env_report)
        self.assertIn("generic", env_report["hosts"])


if __name__ == "__main__":
    unittest.main()
