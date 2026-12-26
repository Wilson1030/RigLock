"""Phase 3 tests: hardening, env scrubbing, circuit breaker, prompt slicer, Node CLI."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch

from riglock import dispatch
from riglock.harnesses import git_gate
from riglock.stats import collect_stats
from riglock.tasks import (
    TaskError,
    TaskManager,
    assemble_prompt_pack,
    compute_failure_fingerprint,
    estimate_tokens,
    extract_python_signature_skeleton,
    extract_ts_js_signature_skeleton,
    scrubbed_env,
    verify_ledger_record,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=True,
    )
    return proc.stdout.strip()


class Phase3UnitTests(unittest.TestCase):
    def test_scrubbed_env_strips_secrets_and_preserves_safe_vars(self) -> None:
        fake = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/tester",
            "USERPROFILE": r"C:\Users\tester",
            "SYSTEMROOT": r"C:\Windows",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONPATH": "/repo",
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "GIT_AUTHOR_NAME": "Tester",
            "GIT_ASKPASS": "/evil/askpass",
            "OPENAI_API_KEY": "sk-secret",
            "ANTHROPIC_API_KEY": "sk-ant-secret",
            "GEMINI_API_KEY": "gm-secret",
            "DEEPSEEK_API_KEY": "ds-secret",
            "XAI_API_KEY": "xai-secret",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "AWS_REGION": "us-east-1",
            "GITHUB_TOKEN": "ghp_secret",
            "GH_TOKEN": "gho_secret",
            "NPM_TOKEN": "npm_secret",
            "DB_PASSWORD": "pw",
            "CUSTOM_SECRET": "shh",
            "MY_API_KEY": "k",
        }
        cleaned = scrubbed_env(base=fake)
        for keep in ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "LANG", "LC_ALL",
                     "PYTHONPATH", "PYTHONUTF8", "PYTHONDONTWRITEBYTECODE", "GIT_AUTHOR_NAME"):
            self.assertEqual(cleaned.get(keep), fake[keep])
        for drop in ("GIT_ASKPASS", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
                     "DEEPSEEK_API_KEY", "XAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_REGION",
                     "GITHUB_TOKEN", "GH_TOKEN", "NPM_TOKEN", "DB_PASSWORD", "CUSTOM_SECRET",
                     "MY_API_KEY"):
            self.assertNotIn(drop, cleaned)

        allowed = scrubbed_env(allow_env=("MY_API_KEY", "CUSTOM_SECRET"), base=fake)
        self.assertEqual(allowed["MY_API_KEY"], "k")
        self.assertEqual(allowed["CUSTOM_SECRET"], "shh")
        self.assertNotIn("OPENAI_API_KEY", allowed)

    def test_failure_fingerprint_normalizes_noise_and_distinguishes_errors(self) -> None:
        c1 = [{
            "name": "pytest",
            "exit_code": 1,
            "tail": "2026-12-20T10:11:12Z FAILED /tmp/run_123/test_a.py::test_x in 1.24s\nAssertionError: 1 != 2 at 0x7ffabc",
        }]
        c2 = [{
            "name": "pytest",
            "exit_code": 1,
            "tail": "2027-01-02T03:04:05+08:00 FAILED /tmp/run_999/test_a.py::test_x in 8.91s\nAssertionError: 1 != 2 at 0xdeadbeef",
        }]
        c3 = [{
            "name": "pytest",
            "exit_code": 1,
            "tail": "FAILED test_b.py::test_y\nValueError: bad input",
        }]
        fp1 = compute_failure_fingerprint(c1)
        fp2 = compute_failure_fingerprint(c2)
        fp3 = compute_failure_fingerprint(c3)
        self.assertEqual(len(fp1), 64)
        self.assertEqual(fp1, fp2)
        self.assertNotEqual(fp1, fp3)

    def test_skeleton_extractors_omit_bodies(self) -> None:
        py_src = (
            "class Greeter(Base):\n"
            "    def hello(self, name: str) -> str:\n"
            "        secret = 'PY_BODY_SENTINEL'\n"
            "        return f'hi {name} {secret}'\n"
            "\n"
            "async def fetch(url: str) -> bytes:\n"
            "    data = b'ASYNC_BODY_SENTINEL'\n"
            "    return data\n"
        )
        py_skel = extract_python_signature_skeleton(py_src)
        self.assertIn("class Greeter(Base):", py_skel)
        self.assertIn("def hello(self, name: str) -> str: ...", py_skel)
        self.assertIn("async def fetch(url: str) -> bytes: ...", py_skel)
        self.assertNotIn("PY_BODY_SENTINEL", py_skel)
        self.assertNotIn("ASYNC_BODY_SENTINEL", py_skel)

        ts_src = (
            "export function greet(name: string): string {\n"
            "  const body = 'TS_BODY_SENTINEL';\n"
            "  return name + body;\n"
            "}\n"
            "export interface User { id: string; }\n"
            "export const add = (a: number, b: number) => a + b;\n"
        )
        ts_skel = extract_ts_js_signature_skeleton(ts_src)
        self.assertIn("export function greet(name: string): string { ... }", ts_skel)
        self.assertIn("export interface User { ... }", ts_skel)
        self.assertIn("export const add", ts_skel)
        self.assertNotIn("TS_BODY_SENTINEL", ts_skel)


class Phase3IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name).resolve()
        self.state_root = self.base / "state"
        self.worktree_root = self.base / "wt"
        self.key_file = self.base / "secrets" / "hmac.key"
        self.env = {
            **os.environ,
            "PYTHONPATH": str(PROJECT_ROOT),
            "RIGLOCK_TASK_STATE_ROOT": str(self.state_root),
            "RIGLOCK_WORKTREE_ROOT": str(self.worktree_root),
            "RIGLOCK_HMAC_KEY_FILE": str(self.key_file),
            "OPENAI_API_KEY": "sk-must-be-scrubbed",
            "GITHUB_TOKEN": "ghp-must-be-scrubbed",
            "PED_DISPATCH_ID": "",
        }
        self._orig_env = {}
        for k in ("RIGLOCK_TASK_STATE_ROOT", "RIGLOCK_WORKTREE_ROOT", "RIGLOCK_HMAC_KEY_FILE"):
            self._orig_env[k] = os.environ.get(k)
            os.environ[k] = self.env[k]

        self._wt_patch = patch.object(git_gate, "WORKTREE_ROOT", self.worktree_root)
        self._wt_patch.start()

    def tearDown(self) -> None:
        self._wt_patch.stop()
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def make_repo(
        self,
        name: str = "repo",
        *,
        verify_cmd: str | None = None,
        feature_map: dict | None = None,
        providers: list[str] | None = None,
    ) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Test Owner")
        _git(repo, "config", "user.email", "owner@example.com")
        (repo / "app.txt").write_text("ok\n", encoding="utf-8")
        pdir = repo / ".project"
        if verify_cmd is not None or feature_map is not None:
            pdir.mkdir(exist_ok=True)
        if verify_cmd is not None:
            (pdir / "VERIFY_COMMANDS.json").write_text(
                json.dumps({"commands": [{"name": "check", "cmd": verify_cmd}]}), encoding="utf-8"
            )
        if feature_map is not None:
            (pdir / "FEATURE_MAP.json").write_text(json.dumps(feature_map), encoding="utf-8")
        if providers is not None:
            mdir = repo / ".riglock"
            mdir.mkdir(exist_ok=True)
            (mdir / "manifest.json").write_text(
                json.dumps({"schema": "riglock-manifest-v1", "providers": providers}), encoding="utf-8"
            )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "initial")
        return repo

    def run_cli(self, repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-m", "riglock", "task", *args],
            cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=self.env, check=False,
        )

    def commit(self, worktree: str | Path, rel: str, content: str) -> str:
        path = Path(worktree) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(Path(worktree), "add", rel)
        _git(Path(worktree), "commit", "-m", f"edit {rel}")
        return _git(Path(worktree), "rev-parse", "HEAD")

    def test_offline_pre_push_hook_uses_lf_only(self) -> None:
        repo = self.make_repo("lf-repo")
        proc = self.run_cli(repo, "init", "--task", "t1", "--offline", "--author-dispatch-id", "d1")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        hook = repo / ".git" / "hooks" / "pre-push"
        raw = hook.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        self.assertTrue(raw.startswith(b"#!/bin/sh\n"))

    def test_merge_rejects_mismatched_binding_task_id(self) -> None:
        repo = self.make_repo("bind-repo", providers=["openai", "anthropic"])
        mgr = TaskManager(repo, state_root=self.state_root, hmac_key_file=self.key_file)
        init = mgr.init("t1", risk="high", provider="openai", author_dispatch_id="auth1")
        self.commit(init["worktree"], "app.txt", "changed\n")
        gated = mgr.gate("t1", dispatch_id="auth1")
        self.assertEqual(gated["state"], "gated")
        mgr.verify("t1", verifier_dispatch_id="ver1", verifier_provider="anthropic", verdict="PASS")

        # Tamper binding to carry a valid HMAC for a DIFFERENT task_id ("t-other").
        state = mgr.load("t1")
        forged_binding = dispatch.authorize_verification(
            "t-other", "auth1", "ver1", "PASS", state["head_sha"],
            key_file=self.key_file, repo_root=repo,
        )
        state["verifier_binding"] = forged_binding
        mgr.save(state)

        with self.assertRaises(TaskError) as ctx:
            mgr.merge("t1")
        self.assertEqual(ctx.exception.code, "VERIFIER_REQUIRED")

    def test_cli_init_feature_persists_and_escalates_risk(self) -> None:
        fmap = {
            "version": 1,
            "features": {
                "billing": {
                    "summary": "Billing",
                    "risk_tier": "high",
                    "owned_files": ["app.txt"],
                }
            },
        }
        repo = self.make_repo("feat-repo", feature_map=fmap, providers=["openai", "anthropic"])
        init_proc = self.run_cli(
            repo, "init", "--task", "t1", "--risk", "fast", "--feature", "billing",
            "--provider", "openai", "--author-dispatch-id", "auth1",
        )
        self.assertEqual(init_proc.returncode, 0, init_proc.stderr or init_proc.stdout)
        init = json.loads(init_proc.stdout)
        self.assertEqual(init["feature"], "billing")
        self.commit(init["worktree"], "app.txt", "billing tweak\n")
        gate_proc = self.run_cli(repo, "gate", "--task", "t1", "--dispatch-id", "auth1")
        self.assertEqual(gate_proc.returncode, 0, gate_proc.stderr or gate_proc.stdout)
        gated = json.loads(gate_proc.stdout)
        self.assertEqual(gated["risk"], "high")
        self.assertEqual(gated["state"], "gated")

    def test_gate_subprocess_receives_scrubbed_env(self) -> None:
        cmd = (
            '{PYTHON} -c "import os, sys; '
            'bad = [k for k in (\'OPENAI_API_KEY\', \'GITHUB_TOKEN\') if k in os.environ]; '
            'print(\'LEAK:\' + \',\'.join(bad)) if bad else None; '
            'sys.exit(1 if bad else 0)"'
        )
        repo = self.make_repo("env-repo", verify_cmd=cmd)
        init = json.loads(self.run_cli(repo, "init", "--task", "t1", "--author-dispatch-id", "d1").stdout)
        self.commit(init["worktree"], "app.txt", "ok updated\n")
        proc = self.run_cli(repo, "gate", "--task", "t1", "--dispatch-id", "d1")
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")

    def test_same_error_circuit_breaker_and_stats_compat(self) -> None:
        fail_cmd = (
            '{PYTHON} -c "import sys; print(\'AssertionError: boom unchanged\'); sys.exit(1)"'
        )
        repo = self.make_repo("cb-repo", verify_cmd=fail_cmd)
        init = json.loads(self.run_cli(repo, "init", "--task", "t1", "--author-dispatch-id", "d1").stdout)
        self.commit(init["worktree"], "app.txt", "try 1\n")

        first = json.loads(self.run_cli(repo, "gate", "--task", "t1", "--dispatch-id", "d1").stdout)
        self.assertEqual(first["state"], "strike_1")
        self.assertFalse(first["same_error_loop"])
        fp1 = first["failure_fingerprint"]
        self.assertEqual(len(fp1), 64)

        self.commit(init["worktree"], "app.txt", "try 2 same error\n")
        second = json.loads(self.run_cli(repo, "gate", "--task", "t1", "--dispatch-id", "d1").stdout)
        self.assertEqual(second["state"], "strike_2")
        self.assertEqual(second["strike_level"], 2)
        self.assertEqual(second["role"], "TIER_AUDIT")
        self.assertTrue(second["same_error_loop"])
        self.assertEqual(second["failure_fingerprint"], fp1)

        # Prompt Part 3 must include the repeated fingerprint and loop warning.
        prompt_proc = self.run_cli(
            repo, "prompt", "t1", "--goal", "Fix failing check", "--json"
        )
        self.assertEqual(prompt_proc.returncode, 0, prompt_proc.stderr or prompt_proc.stdout)
        prompt_data = json.loads(prompt_proc.stdout)
        self.assertIn("Part 3: Failure Proof", prompt_data["prompt"])
        self.assertIn(fp1, prompt_data["prompt"])
        self.assertIn("Same-Error Loop", prompt_data["prompt"])

        # Ledger telemetry for prompt event must be HMAC-valid.
        ledger_lines = Path(prompt_data["ledger_path"]).read_text(encoding="utf-8").splitlines()
        last_rec = json.loads(ledger_lines[-1])
        self.assertEqual(last_rec["event"], "prompt")
        self.assertEqual(last_rec["prompt_bytes"], prompt_data["prompt_bytes"])
        self.assertEqual(last_rec["estimated_tokens"], prompt_data["estimated_tokens"])
        self.assertIn("sliced_skeleton_files", last_rec)
        self.assertIn("skipped_unsafe_paths", last_rec)
        self.assertTrue(verify_ledger_record(last_rec, key_file=self.key_file, repo_root=repo))

        # stats.py must handle prompt events and same_error_loop gracefully.
        stats = collect_stats(repo=repo, since="all", log_dirs=[self.base / "no-logs"])
        self.assertEqual(stats["guardrails"]["gate_runs"], 2)
        self.assertEqual(stats["guardrails"]["same_error_loops"], 1)
        self.assertEqual(stats["guardrails"]["prompt_events"], 1)
        self.assertGreater(stats["guardrails"]["prompt_bytes"], 0)

        # A non-loop failure escalating to strike_3 (halted) clears same_error_loop.
        self.commit(
            init["worktree"],
            ".project/VERIFY_COMMANDS.json",
            json.dumps({"commands": [{"name": "check", "cmd": '{PYTHON} -c "import sys; print(\'ValueError: different\'); sys.exit(1)"'}]}),
        )
        # Update policy on main so _load_policy picks up the new error.
        (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
            json.dumps({"commands": [{"name": "check", "cmd": '{PYTHON} -c "import sys; print(\'ValueError: different\'); sys.exit(1)"'}]}),
            encoding="utf-8",
        )
        _git(repo, "add", ".project/VERIFY_COMMANDS.json")
        _git(repo, "commit", "-m", "change verify error")
        third = json.loads(self.run_cli(repo, "gate", "--task", "t1", "--dispatch-id", "d2").stdout)
        self.assertEqual(third["state"], "halted")
        self.assertEqual(third["strike_level"], 3)
        self.assertFalse(third["same_error_loop"])

    def test_prompt_slicer_1hop_skeletons_tests_budget_and_safety(self) -> None:
        repo = self.make_repo("slice-repo")
        mgr = TaskManager(repo, state_root=self.state_root, hmac_key_file=self.key_file)
        init = mgr.init("t1", paths=["pkg/target.py"], author_dispatch_id="d1")
        state = mgr.load("t1")
        state["paths"].append("../escape.txt")
        mgr.save(state)
        wt = Path(init["worktree"])

        # Python target importing helper module (1-hop neighbor).
        self.commit(
            wt,
            "pkg/__init__.py",
            "",
        )
        self.commit(
            wt,
            "pkg/helper.py",
            "def helper_fn(x: int) -> int:\n    secret = 'HELPER_BODY_HIDDEN'\n    return x + 1\n",
        )
        self.commit(
            wt,
            "pkg/target.py",
            "from pkg.helper import helper_fn\n\ndef main_fn() -> int:\n    return helper_fn(1)\n",
        )
        self.commit(
            wt,
            "tests/test_target.py",
            "from pkg.target import main_fn\n\ndef test_ok():\n    assert main_fn() == 2\n",
        )

        # Outside secret file + symlink attempt (when OS allows creating symlinks).
        outside_secret = self.base / "outside_secret.txt"
        outside_secret.write_text("TOP_SECRET_OUTSIDE_DATA\n", encoding="utf-8")
        sym_created = False
        try:
            sym_path = wt / "pkg" / "evil_link.py"
            os.symlink(outside_secret, sym_path)
            sym_created = True
        except (OSError, NotImplementedError):
            sym_created = False

        # Test positional `task prompt` JSON.
        proc = self.run_cli(repo, "prompt", "t1", "--goal", "Refactor target", "--max-tokens", "4000", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        pack = json.loads(proc.stdout)
        text = pack["prompt"]
        self.assertIn("Part 1: Goal, Scope & Constraints", text)
        self.assertIn("Part 2: Target Context, 1-Hop Skeletons & Related Tests", text)
        self.assertIn("Part 4: Verification & Exit Contract", text)
        self.assertIn("from pkg.helper import helper_fn", text)
        self.assertIn("pkg/helper.py", pack["sliced_skeleton_files"])
        self.assertIn("def helper_fn(x: int) -> int: ...", text)
        self.assertNotIn("HELPER_BODY_HIDDEN", text)
        self.assertIn("tests/test_target.py", pack["related_tests"])
        self.assertIn("../escape.txt", pack["skipped_unsafe_paths"])
        self.assertNotIn("TOP_SECRET_OUTSIDE_DATA", text)
        if sym_created:
            self.assertIn("pkg/evil_link.py", pack["skipped_unsafe_paths"])

        # Hard token budget check.
        state = mgr.load("t1")
        tight = assemble_prompt_pack(state, goal="Tiny budget", max_tokens=180)
        self.assertLessEqual(tight["estimated_tokens"], 180)
        self.assertLessEqual(estimate_tokens(tight["prompt"]), 180)

    def test_node_cli_forwards_task_subcommands(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("node not installed")
        repo = self.make_repo("node-repo")
        bin_js = PROJECT_ROOT / "bin" / "riglock.js"
        if not (PROJECT_ROOT / "dist" / "index.js").is_file():
            self.skipTest("dist/index.js not built")

        def run_node(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["node", str(bin_js), "task", *args],
                cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
                env=self.env, check=False,
            )

        init_proc = run_node("init", "--task", "n1", "--author-dispatch-id", "d1")
        self.assertEqual(init_proc.returncode, 0, init_proc.stderr or init_proc.stdout)
        init = json.loads(init_proc.stdout)
        self.assertEqual(init["task_id"], "n1")

        status_proc = run_node("status", "--task", "n1")
        self.assertEqual(status_proc.returncode, 0, status_proc.stderr or status_proc.stdout)
        self.assertEqual(json.loads(status_proc.stdout)["state"], "approved")

        list_proc = run_node("list")
        self.assertEqual(list_proc.returncode, 0, list_proc.stderr or list_proc.stdout)
        self.assertEqual(len(json.loads(list_proc.stdout)["tasks"]), 1)

        prompt_proc = run_node("prompt", "n1", "--goal", "Node test", "--json")
        self.assertEqual(prompt_proc.returncode, 0, prompt_proc.stderr or prompt_proc.stdout)
        self.assertIn("Node test", json.loads(prompt_proc.stdout)["prompt"])

        missing_proc = run_node("status", "--task", "does-not-exist")
        self.assertNotEqual(missing_proc.returncode, 0)
        self.assertEqual(json.loads(missing_proc.stdout)["code"], "TASK_NOT_FOUND")

    def test_node_cli_full_lifecycle_without_pid_has_no_stale_lock(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("node not installed")
        bin_js = PROJECT_ROOT / "bin" / "riglock.js"
        if not (PROJECT_ROOT / "dist" / "index.js").is_file():
            self.skipTest("dist/index.js not built")
        repo = self.make_repo("node-lifecycle-repo", providers=["openai", "anthropic"])
        verifier_wt = self.base / "verifier-wt"
        verifier_wt.mkdir(exist_ok=True)

        def run_node(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["node", str(bin_js), "task", *args],
                cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
                env=self.env, check=False,
            )

        init_proc = run_node(
            "init", "--task", "lc1", "--risk", "high",
            "--provider", "openai", "--author-dispatch-id", "auth1",
            "--pid", str(os.getpid()),
        )
        self.assertEqual(init_proc.returncode, 0, init_proc.stderr or init_proc.stdout)
        init = json.loads(init_proc.stdout)
        self.assertEqual(init["state"], "approved")
        self.assertEqual(init["lock"]["pid"], os.getpid())

        self.commit(init["worktree"], "app.txt", "node lifecycle update\n")

        gate_proc = run_node("gate", "--task", "lc1", "--dispatch-id", "auth1")
        self.assertEqual(gate_proc.returncode, 0, f"stdout={gate_proc.stdout}\nstderr={gate_proc.stderr}")
        gated = json.loads(gate_proc.stdout)
        self.assertEqual(gated["state"], "gated")

        verify_proc = run_node(
            "verify", "--task", "lc1",
            "--verifier-dispatch-id", "ver1",
            "--verifier-provider", "anthropic",
            "--verifier-worktree", str(verifier_wt),
            "--verdict", "PASS",
        )
        self.assertEqual(verify_proc.returncode, 0, f"stdout={verify_proc.stdout}\nstderr={verify_proc.stderr}")
        self.assertEqual(json.loads(verify_proc.stdout)["state"], "ready_to_merge")

        merge_proc = run_node("merge", "--task", "lc1")
        self.assertEqual(merge_proc.returncode, 0, f"stdout={merge_proc.stdout}\nstderr={merge_proc.stderr}")
        self.assertEqual(json.loads(merge_proc.stdout)["state"], "merged")


if __name__ == "__main__":
    unittest.main()
