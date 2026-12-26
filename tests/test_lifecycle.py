"""Tests for riglock.lifecycle, spine_adapter, git_gate telemetry, and riglock.cli."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.adapters import chain_pre_commit_hook, install_host_adapter
from riglock.dispatch import ensure_hmac_key
from riglock.harnesses import git_gate, spine_adapter
from riglock.lifecycle import run_demo, run_doctor, run_uninstall, run_upgrade
from riglock.solver import solve_tiers


class TestLifecycle(unittest.TestCase):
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

    def test_bare_upgrade_and_uninstall_infer_target_and_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "proj"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            key_file = base / "secrets" / "hmac.key"
            env = {
                **os.environ,
                "RIGLOCK_HMAC_KEY_FILE": str(key_file),
                "PYTHONPATH": str(Path(__file__).resolve().parent.parent),
            }

            subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "init", "--yes", "--host", "generic", "--preset", "gate-only", "--no-color"],
                cwd=str(repo),
                env=env,
                capture_output=True,
                check=True,
            )
            self.assertTrue((repo / "AGENTS.md").is_file())
            self.assertTrue((repo / ".riglock" / "manifest.json").is_file())
            self.assertTrue((repo / ".riglock" / "install-state.json").is_file())

            nested = repo / "nested"
            nested.mkdir()
            # Bare upgrade from a subdirectory without --host or --target.
            up_proc = subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "upgrade"],
                cwd=str(nested),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            up_data = json.loads(up_proc.stdout)
            self.assertEqual(up_data["status"], "upgraded")
            self.assertEqual(up_data["host"], "generic")
            self.assertTrue(up_data["manifest_preserved"])
            self.assertEqual(up_data["target_root"], str(repo.resolve()))
            self.assertFalse((nested / ".riglock").exists())

            # Bare doctor in cwd without --repo or --manifest
            doc_proc = subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "doctor"],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            doc_data = json.loads(doc_proc.stdout)
            self.assertEqual(doc_data["status"], "ok")

            # Bare uninstall from a subdirectory without --repo, --host, or --target.
            un_proc = subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "uninstall"],
                cwd=str(nested),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            un_data = json.loads(un_proc.stdout)
            self.assertEqual(un_data["status"], "uninstalled")
            self.assertEqual(un_data["target_root"], str(repo.resolve()))
            self.assertFalse((repo / "AGENTS.md").exists())
            self.assertFalse((repo / ".riglock").exists())
            self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())

    def test_spine_adapter_routes_bitelock_and_falls_back_to_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(repo), check=True)
            (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "ok.py"], cwd=str(repo), check=True)

            # Fallback to PythonSpine when bitelock binary is absent
            res_py = spine_adapter.run_with_spine("auto", "pre-commit-check", ["--repo", str(repo), "--format", "json"], repo)
            self.assertEqual(res_py["backend"], "python")
            self.assertTrue(res_py["fallback_used"])
            self.assertEqual(res_py["exit_code"], 0)

            # Route through BiteLockSpine when bitelock binary exists and supports `gate`
            fake_bin = base / "bitelock.cmd" if os.name == "nt" else base / "bitelock"
            if os.name == "nt":
                fake_bin.write_text(
                    "@echo off\r\n"
                    "if \"%1\"==\"--help\" (\r\n"
                    "  echo Commands:\r\n"
                    "  echo   gate   Run gate check\r\n"
                    "  exit /b 0\r\n"
                    ")\r\n"
                    "echo {\"status\":\"pass\",\"backend\":\"fake-bitelock\"}\r\n"
                    "exit /b 0\r\n",
                    encoding="utf-8",
                )
            else:
                fake_bin.write_text(
                    "#!/bin/sh\n"
                    "if [ \"$1\" = \"--help\" ]; then\n"
                    "  echo 'Commands:'\n"
                    "  echo '  gate   Run gate check'\n"
                    "  exit 0\n"
                    "fi\n"
                    "echo '{\"status\":\"pass\",\"backend\":\"fake-bitelock\"}'\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
                os.chmod(fake_bin, 0o755)

            (repo / ".project").mkdir()
            (repo / ".project" / "RISK_POLICY.json").write_text("{}", encoding="utf-8")
            res_bl = spine_adapter.run_with_spine(
                "auto",
                "pre-commit-check",
                ["--repo", str(repo), "--format", "json"],
                repo,
                bitelock_bin=str(fake_bin),
            )
            self.assertEqual(res_bl["backend"], "bitelock")
            self.assertFalse(res_bl["fallback_used"])
            self.assertEqual(res_bl["exit_code"], 0)
            self.assertIn("fake-bitelock", res_bl["stdout"])

    def test_merge_telemetry_strictly_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            wt_root = base / "wt"
            key_file = base / "secrets" / "hmac.key"
            telemetry_file = base / "telemetry.jsonl"
            env_patch = {
                "RIGLOCK_WORKTREE_ROOT": str(wt_root),
                "PED_HMAC_KEY_FILE": str(key_file),
            }
            old_default = git_gate.DEFAULT_TELEMETRY_FILE
            git_gate.DEFAULT_TELEMETRY_FILE = base / "default_telemetry.jsonl"
            try:
                with patch.dict(os.environ, env_patch, clear=False):
                    os.environ.pop("RIGLOCK_TELEMETRY", None)
                    gate_py = Path(git_gate.__file__).resolve()

                    def _run_gate(*args: str, extra_env: dict[str, str] | None = None) -> None:
                        subprocess.run(
                            [sys.executable, "-B", str(gate_py), *args],
                            cwd=str(repo),
                            env={**os.environ, **(extra_env or {})},
                            capture_output=True,
                            text=True,
                            check=True,
                        )

                    repo.mkdir()
                    _run_gate("init-repo", "--repo", str(repo))
                    subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
                    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

                    # Task 1: default merge without --telemetry or RIGLOCK_TELEMETRY=1 -> ZERO telemetry written
                    _run_gate("spawn", "--repo", str(repo), "--task", "t1", "--hmac-key-file", str(key_file))
                    wt1 = wt_root / repo.name / "t1"
                    (wt1 / "a.py").write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
                    subprocess.run(["git", "add", "a.py"], cwd=str(wt1), check=True)
                    subprocess.run(["git", "commit", "-m", "feat: a"], cwd=str(wt1), check=True, capture_output=True)
                    _run_gate("gate", "--repo", str(repo), "--task", "t1", "--requested-mode", "fast", "--hmac-key-file", str(key_file))
                    _run_gate("merge", "--repo", str(repo), "--task", "t1", "--hmac-key-file", str(key_file), "--telemetry-file", str(telemetry_file))
                    self.assertFalse(telemetry_file.exists())
                    self.assertFalse(git_gate.DEFAULT_TELEMETRY_FILE.exists())

                    # Task 2: explicit --telemetry opt-in -> writes telemetry_file
                    _run_gate("spawn", "--repo", str(repo), "--task", "t2", "--hmac-key-file", str(key_file))
                    wt2 = wt_root / repo.name / "t2"
                    (wt2 / "b.py").write_text("def g() -> int:\n    return 2\n", encoding="utf-8")
                    subprocess.run(["git", "add", "b.py"], cwd=str(wt2), check=True)
                    subprocess.run(["git", "commit", "-m", "feat: b"], cwd=str(wt2), check=True, capture_output=True)
                    _run_gate("gate", "--repo", str(repo), "--task", "t2", "--requested-mode", "fast", "--hmac-key-file", str(key_file))
                    # a clean branch at the same commit is still the wrong destination.
                    merge_args = ("merge", "--repo", str(repo), "--task", "t2", "--hmac-key-file", str(key_file))
                    subprocess.run(["git", "switch", "-qc", "other"], cwd=repo, check=True)
                    with self.assertRaises(subprocess.CalledProcessError) as failed:
                        _run_gate(*merge_args)
                    self.assertIn("verified main branch", failed.exception.stdout + failed.exception.stderr)
                    subprocess.run(["git", "switch", "-q", "main"], cwd=repo, check=True)
                    log = base / "private-session.jsonl"
                    log.write_text(json.dumps({"message": {"model": "demo", "usage": {
                        "input": 7, "cacheRead": 2, "output": 3}}}), encoding="utf-8")
                    with self.assertRaises(subprocess.CalledProcessError) as disabled:
                        _run_gate(*merge_args, "--session-file", str(log))
                    self.assertIn("--telemetry", disabled.exception.stdout + disabled.exception.stderr)
                    self.assertFalse(telemetry_file.exists())
                    _run_gate(*merge_args, "--telemetry", "--telemetry-file", str(telemetry_file),
                              "--session-file", str(log), "--session-file", str(log))
                    record = telemetry_file.read_text(encoding="utf-8")
                    self.assertEqual(len(record.splitlines()), 1)
                    self.assertNotIn(log.name, record)
                    data = json.loads(record)
                    self.assertTrue(data["per_model_complete"])
                    self.assertEqual(data["per_model"]["demo"], {
                        "uncached_input_tokens": 7, "cache_read_tokens": 2, "output_tokens": 3})
            finally:
                git_gate.DEFAULT_TELEMETRY_FILE = old_default

    def test_demo_end_to_end(self) -> None:
        result = run_demo()
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["cleaned_up"])
        steps = {s["step"]: s for s in result["steps"]}
        self.assertTrue(steps["violating_gate_check"]["blocked"])
        self.assertTrue(steps["strike_1_fix_gate_check"]["passed"])

    def test_cli_detect_and_solve_json(self) -> None:
        p1 = subprocess.run(
            [sys.executable, "-B", "-m", "riglock", "detect"],
            capture_output=True,
            text=True,
            check=True,
        )
        d1 = json.loads(p1.stdout)
        self.assertIn("api_keys", d1)

        p2 = subprocess.run(
            [sys.executable, "-B", "-m", "riglock", "solve", "--providers", "anthropic", "openai"],
            capture_output=True,
            text=True,
            check=True,
        )
        d2 = json.loads(p2.stdout)
        self.assertEqual(d2["mode"], "dual-vendor")

    def test_grok_gemini_deepseek_cli_dry_run_upgrade_and_uninstall(self) -> None:
        solved = solve_tiers(["anthropic", "openai"])
        repo_root = str(Path(__file__).resolve().parent.parent)
        for host in ("grok", "gemini", "deepseek"):
            with self.subTest(host=host), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                repo = base / "proj"
                repo.mkdir()
                env = {
                    **os.environ,
                    "RIGLOCK_HMAC_KEY_FILE": str(base / "secrets" / "hmac.key"),
                    "PYTHONPATH": repo_root,
                }
                proc = subprocess.run(
                    [
                        sys.executable, "-B", "-m", "riglock",
                        "init", "--host", host, "--yes", "--dry-run", "--preset", "gate-only", "--json",
                    ],
                    cwd=str(repo),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                init_data = json.loads(proc.stdout)
                self.assertEqual(init_data["host"], host)
                self.assertTrue(init_data["dry_run"])

                install_host_adapter(host, repo, solved)
                up = run_upgrade(host, repo)
                self.assertEqual(up["status"], "upgraded")
                self.assertEqual(up["host"], host)
                self.assertTrue(up["manifest_preserved"])

                un = run_uninstall(repo_root=repo, host=host, target_root=repo)
                self.assertEqual(un["status"], "uninstalled")
                self.assertEqual(un["host"], host)
                self.assertFalse((repo / "AGENTS.md").exists())
                self.assertFalse((repo / ".agents" / "skills" / "laziness-refactor" / "SKILL.md").exists())


if __name__ == "__main__":
    unittest.main()
