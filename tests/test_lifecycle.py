"""Tests for riglock.lifecycle and riglock.cli."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from riglock.adapters import chain_pre_commit_hook, install_host_adapter
from riglock.dispatch import ensure_hmac_key
from riglock.lifecycle import run_demo, run_doctor, run_upgrade
from riglock.solver import solve_tiers


class TestLifecycle(unittest.TestCase):
    def test_doctor_and_upgrade_preserve_custom_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            chain_pre_commit_hook(repo)

            bot_dir = base / "orca_bot"
            dept_dir = bot_dir / "dept"
            solved = solve_tiers(["anthropic", "openai"])
            install_host_adapter("orca", bot_dir, solved, dept_dir=dept_dir)

            manifest_path = dept_dir / "manifest.json"
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest_data["custom_rule"] = "keep-me-intact"
            manifest_data["model_tiers"]["TIER_BUILD"]["model"] = "custom-pinned-model"
            manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            key_file = base / "secrets" / "coordinator_hmac.key"
            ensure_hmac_key(key_file, repo_root=repo)

            doc = run_doctor(repo_root=repo, manifest_path=manifest_path, key_file=key_file)
            self.assertEqual(doc["status"], "ok")
            self.assertIn(doc["spine_backend"], ("python", "bitelock"))

            up = run_upgrade("orca", bot_dir, dept_dir=dept_dir, manifest_path=manifest_path)
            self.assertEqual(up["status"], "upgraded")
            self.assertTrue(up["manifest_preserved"])

            after_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(after_manifest["custom_rule"], "keep-me-intact")
            self.assertEqual(after_manifest["model_tiers"]["TIER_BUILD"]["model"], "custom-pinned-model")

    def test_demo_end_to_end(self) -> None:
        result = run_demo()
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["cleaned_up"])
        steps = {s["step"]: s for s in result["steps"]}
        self.assertTrue(steps["violating_gate_check"]["blocked"])
        self.assertTrue(steps["strike_1_fix_gate_check"]["passed"])

    def test_cli_detect_and_solve_json(self) -> None:
        p1 = subprocess.run(
            [sys.executable, "-m", "riglock", "detect"],
            capture_output=True,
            text=True,
            check=True,
        )
        d1 = json.loads(p1.stdout)
        self.assertIn("api_keys", d1)

        p2 = subprocess.run(
            [sys.executable, "-m", "riglock", "solve", "--providers", "anthropic", "openai"],
            capture_output=True,
            text=True,
            check=True,
        )
        d2 = json.loads(p2.stdout)
        self.assertEqual(d2["mode"], "dual-vendor")


if __name__ == "__main__":
    unittest.main()
