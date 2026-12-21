"""Phase 2 task state machine tests: strikes, risk/verifier, locks, ledger."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.stats import collect_stats

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FAIL_ON_MARKER = (
    '{PYTHON} -c "import sys; sys.exit(0 if \'FAIL\' not in open(\'app.txt\').read() else 1)"'
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=True)
    return proc.stdout.strip()


class TaskHarness(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name).resolve()
        self.state_root = self.base / "state"
        self.worktree_root = self.base / "wt"
        self.env = {
            **os.environ,
            "PYTHONPATH": str(PROJECT_ROOT),
            "RIGLOCK_TASK_STATE_ROOT": str(self.state_root),
            "RIGLOCK_WORKTREE_ROOT": str(self.worktree_root),
            "RIGLOCK_HMAC_KEY_FILE": str(self.base / "secrets" / "hmac.key"),
            "PED_DISPATCH_ID": "",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_repo(self, name: str = "repo", *, verify_cmd: str | None = None,
                  providers: list[str] | None = None) -> Path:
        repo = self.base / name
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Test Owner")
        _git(repo, "config", "user.email", "owner@example.com")
        (repo / "app.txt").write_text("ok\n", encoding="utf-8")
        if verify_cmd is not None:
            policy_dir = repo / ".project"
            policy_dir.mkdir()
            (policy_dir / "VERIFY_COMMANDS.json").write_text(
                json.dumps({"commands": [{"name": "check", "cmd": verify_cmd}]}), encoding="utf-8")
        if providers is not None:
            manifest_dir = repo / ".riglock"
            manifest_dir.mkdir()
            (manifest_dir / "manifest.json").write_text(
                json.dumps({"schema": "riglock-manifest-v1", "providers": providers}), encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "initial")
        return repo

    def run_task(self, repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-m", "riglock", "task", *args],
            cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=self.env, check=False,
        )

    def ok(self, proc: subprocess.CompletedProcess[str]) -> dict:
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        return json.loads(proc.stdout)

    def fail_json(self, proc: subprocess.CompletedProcess[str]) -> dict:
        self.assertNotEqual(proc.returncode, 0, f"expected failure, stdout={proc.stdout}")
        return json.loads(proc.stdout)

    def commit(self, worktree: str | Path, name: str, content: str) -> str:
        path = Path(worktree) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(Path(worktree), "add", name)
        _git(Path(worktree), "commit", "-m", f"edit {name}")
        return _git(Path(worktree), "rev-parse", "HEAD")


class TaskFlowTests(TaskHarness):
    def test_clone_with_origin_local_merge_keeps_remote_config(self) -> None:
        seed = self.make_repo("seed")
        origin = self.base / "origin.git"
        subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
        _git(seed, "remote", "add", "origin", str(origin))
        _git(seed, "push", "-u", "origin", "main")
        _git(origin, "symbolic-ref", "HEAD", "refs/heads/main")
        repo = self.base / "clone"
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        _git(repo, "config", "user.name", "Clone Owner")
        _git(repo, "config", "user.email", "clone@example.com")
        before = _git(repo, "config", "--local", "--list")
        remote_before = _git(repo, "remote", "-v")

        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--author-dispatch-id", "d1"))
        self.assertEqual(init["state"], "approved")
        self.assertEqual(_git(repo, "remote", "-v"), remote_before)
        self.assertEqual(_git(repo, "config", "--local", "--list"), before)

        self.commit(init["worktree"], "app.txt", "ok local merge\n")
        gated = self.ok(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d1"))
        self.assertEqual(gated["state"], "ready_to_merge")
        merged = self.ok(self.run_task(repo, "merge", "--task", "t1"))
        self.assertEqual(merged["state"], "merged")
        self.assertEqual(_git(repo, "remote", "-v"), remote_before)
        self.assertEqual(_git(repo, "config", "--local", "--list"), before)
        self.assertIn("ok local merge", (repo / "app.txt").read_text(encoding="utf-8"))
        self.assertEqual(_git(repo, "rev-parse", "origin/main"), _git(seed, "rev-parse", "main"))

    def test_strike_ladder_and_human_approval_reset(self) -> None:
        repo = self.make_repo(verify_cmd=FAIL_ON_MARKER)
        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--author-dispatch-id", "d1"))
        wt = init["worktree"]
        self.commit(wt, "app.txt", "FAIL\n")

        first = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d1"))
        self.assertEqual((first["state"], first["strike_level"]), ("strike_1", 1))
        ledger_path = Path(first["ledger_path"])
        last = json.loads(ledger_path.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual((last["strike_level"], last["role"], last["mutation"]), (1, "TIER_BUILD", "SKIP"))
        for field in ("provider", "author_dispatch_id", "verifier_dispatch_id", "hmac_verified"):
            self.assertIn(field, last)

        wrong = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d2"))
        self.assertEqual(wrong["code"], "STRIKE1_AUTHOR_ONLY")
        self.assertEqual(self.ok(self.run_task(repo, "status", "--task", "t1"))["state"], "strike_1")

        second = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d1"))
        self.assertEqual((second["state"], second["strike_level"], second["role"]),
                         ("strike_2", 2, "TIER_AUDIT"))
        reused = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d1"))
        self.assertEqual(reused["code"], "NEW_DISPATCH_REQUIRED")
        self.assertEqual(self.ok(self.run_task(repo, "status", "--task", "t1"))["state"], "strike_2")

        third = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d2"))
        self.assertEqual((third["state"], third["strike_level"]), ("halted", 3))
        halted = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d3"))
        self.assertEqual(halted["code"], "HALTED")

        approved = self.ok(self.run_task(repo, "approve", "--task", "t1"))
        self.assertEqual((approved["state"], approved["strike_level"], approved["role"]),
                         ("approved", 0, "TIER_BUILD"))
        self.commit(wt, "app.txt", "ok fixed\n")
        passed = self.ok(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d3"))
        self.assertEqual(passed["state"], "ready_to_merge")

    def test_high_risk_merge_requires_distinct_provider_verifier(self) -> None:
        repo = self.make_repo(providers=["openai", "anthropic"])
        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--risk", "fast",
                                     "--provider", "openai", "--author-dispatch-id", "auth1"))
        self.commit(init["worktree"], "db.py", "VALUE = 1\n")
        gated = self.ok(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "auth1",
                                      "--risk", "fast"))
        self.assertEqual((gated["risk"], gated["state"]), ("high", "gated"))

        missing = self.fail_json(self.run_task(repo, "merge", "--task", "t1"))
        self.assertEqual(missing["code"], "VERIFIER_REQUIRED")
        same = self.fail_json(self.run_task(repo, "merge", "--task", "t1",
                                       "--verifier-dispatch-id", "ver1", "--verifier-provider", "openai"))
        self.assertEqual(same["code"], "VERIFIER_PROVIDER_CONFLICT")
        merged = self.ok(self.run_task(repo, "merge", "--task", "t1",
                                       "--verifier-dispatch-id", "ver1", "--verifier-provider", "anthropic"))
        self.assertEqual(merged["state"], "merged")
        self.assertTrue(merged["hmac_verified"])
        last = json.loads(Path(merged["ledger_path"]).read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(last["event"], "merge")
        self.assertTrue(last["hmac_verified"])
        self.assertEqual((last["author_dispatch_id"], last["verifier_dispatch_id"]), ("auth1", "ver1"))

    def test_single_provider_verifier_needs_new_dispatch_and_separate_worktree(self) -> None:
        repo = self.make_repo(providers=["openai"])
        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--risk", "high",
                                     "--provider", "openai", "--author-dispatch-id", "auth1"))
        self.commit(init["worktree"], "app.txt", "ok high\n")
        self.ok(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "auth1"))
        self.assertEqual(self.fail_json(self.run_task(repo, "merge", "--task", "t1"))["code"],
                         "VERIFIER_REQUIRED")
        self.assertEqual(self.fail_json(self.run_task(
            repo, "merge", "--task", "t1", "--verifier-dispatch-id", "auth1",
            "--verifier-worktree", str(self.base / "verifier-wt")))["code"], "SELF_APPROVAL")
        self.assertEqual(self.fail_json(self.run_task(
            repo, "merge", "--task", "t1", "--verifier-dispatch-id", "ver1"))["code"],
            "VERIFIER_WORKTREE_REQUIRED")
        self.assertEqual(self.fail_json(self.run_task(
            repo, "merge", "--task", "t1", "--verifier-dispatch-id", "ver1",
            "--verifier-worktree", init["worktree"]))["code"], "VERIFIER_WORKTREE_NOT_SEPARATE")
        separate = self.base / "verifier-wt"
        separate.mkdir()
        merged = self.ok(self.run_task(
            repo, "merge", "--task", "t1", "--verifier-dispatch-id", "ver1",
            "--verifier-worktree", str(separate)))
        self.assertEqual(merged["state"], "merged")
        self.assertTrue(merged["hmac_verified"])

    def test_oracle_direct_fast_merge_records_unverified_hmac_and_mutation_skip(self) -> None:
        repo = self.make_repo()
        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--author-dispatch-id", "auth1"))
        self.commit(init["worktree"], "notes.md", "documentation only\n")
        gated = self.ok(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "auth1"))
        self.assertEqual((gated["risk"], gated["state"]), ("fast", "ready_to_merge"))
        self.assertTrue(gated["oracle_direct"])
        self.assertEqual(gated["mutation"], "SKIP")
        self.assertIn("no Python files changed", gated["mutation_reason"])
        merged = self.ok(self.run_task(repo, "merge", "--task", "t1"))
        self.assertIs(merged["hmac_verified"], False)
        self.assertTrue(merged["oracle_direct"])
        last = json.loads(Path(merged["ledger_path"]).read_text(encoding="utf-8").splitlines()[-1])
        self.assertIs(last["hmac_verified"], False)
        self.assertEqual(last["mutation"], "SKIP")
        self.assertTrue(last["mutation_reason"])

    def test_write_lock_blocks_overlap_and_stale_lock_requires_release(self) -> None:
        repo = self.make_repo()
        t1 = self.ok(self.run_task(repo, "init", "--task", "t1", "--paths", "src/a.py",
                                   "--author-dispatch-id", "a1"))
        t2 = self.ok(self.run_task(repo, "init", "--task", "t2", "--paths", "src/a.py",
                                   "--author-dispatch-id", "a2"))
        self.assertEqual(t1["state"], "approved")
        self.assertIn("lock", t1)
        self.assertEqual(t2["state"], "approved")
        self.assertIsNone(t2["lock"])
        self.assertIn("t1", t2["lock_waiting_on"])
        blocked = self.fail_json(self.run_task(repo, "gate", "--task", "t2", "--dispatch-id", "a2"))
        self.assertEqual(blocked["code"], "PATH_LOCK_HELD")
        self.assertEqual(self.ok(self.run_task(repo, "status", "--task", "t2"))["state"], "approved")

        self.ok(self.run_task(repo, "abort", "--task", "t1"))
        self.assertIsNone(self.ok(self.run_task(repo, "status", "--task", "t2"))["lock"])
        approved = self.ok(self.run_task(repo, "approve", "--task", "t2"))
        self.assertIsNotNone(approved["lock"])
        self.ok(self.run_task(repo, "abort", "--task", "t2"))

        stale = self.ok(self.run_task(repo, "init", "--task", "t3", "--paths", "src/b.py",
                                      "--pid", "999999", "--author-dispatch-id", "a3"))
        status = self.ok(self.run_task(repo, "status"))
        self.assertIn("t3", [s["task_id"] for s in status["stale_locks"]])
        self.assertTrue(status["stale_locks"][0]["stale"])
        t4 = self.ok(self.run_task(repo, "init", "--task", "t4", "--paths", "src/b.py",
                                   "--author-dispatch-id", "a4"))
        self.assertEqual((t4["state"], t4["lock"]), ("approved", None))
        wait = self.fail_json(self.run_task(repo, "gate", "--task", "t4", "--dispatch-id", "a4"))
        self.assertEqual(wait["code"], "PATH_LOCK_HELD")
        still_stale = self.ok(self.run_task(repo, "status", "--task", "t3"))
        self.assertIsNotNone(still_stale["lock"])
        self.assertTrue(still_stale["lock"]["stale"])

        released = self.ok(self.run_task(repo, "approve", "--task", "t3", "--release-stale"))
        self.assertIn("t3", released["released_stale"])
        self.commit(t4["worktree"], "src/b.py", "VALUE = 1\n")
        gated = self.ok(self.run_task(repo, "gate", "--task", "t4", "--dispatch-id", "a4"))
        self.assertIsNotNone(gated["lock"])
        self.assertEqual(gated["state"], "ready_to_merge")
        self.assertEqual(self.ok(self.run_task(repo, "status"))["stale_locks"], [])
        self.assertEqual(stale["task_id"], "t3")

    def test_concurrent_overlapping_init_has_exactly_one_lock_owner(self) -> None:
        repo = self.make_repo()
        barrier = self.base / "barrier"
        barrier.mkdir()
        script = (
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "from riglock.tasks import TaskManager\n"
            "repo, task, ready_dir, expected = sys.argv[1], sys.argv[2], Path(sys.argv[3]), int(sys.argv[4])\n"
            "_orig_all_states = TaskManager._all_states\n"
            "def _slow_all_states(self):\n"
            "    data = _orig_all_states(self)\n"
            "    time.sleep(0.4)\n"
            "    return data\n"
            "TaskManager._all_states = _slow_all_states\n"
            "(ready_dir / f'ready-{task}').write_text('1')\n"
            "deadline = time.time() + 20\n"
            "while len(list(ready_dir.glob('ready-*'))) < expected and time.time() < deadline:\n"
            "    time.sleep(0.005)\n"
            "try:\n"
            "    out = TaskManager(repo, pid=os.getppid()).init(task, paths=['src/shared.py'], author_dispatch_id=f'auth-{task}')\n"
            "    print(json.dumps({'ok': True, 'task': task, 'lock': out.get('lock') is not None}))\n"
            "except Exception as exc:\n"
            "    print(json.dumps({'ok': False, 'task': task, 'code': getattr(exc, 'code', ''), 'error': str(exc)}))\n"
        )
        count = 6
        procs = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", script, str(repo), f"t{i}", str(barrier), str(count)],
                cwd=str(repo), env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace",
            )
            for i in range(count)
        ]
        results = []
        for proc in procs:
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, f"{out}\n{err}")
            results.append(json.loads(out.strip().splitlines()[-1]))
        self.assertEqual(len(results), count)
        status = self.ok(self.run_task(repo, "status"))
        owners = [t["task_id"] for t in status["tasks"] if t.get("lock") is not None]
        self.assertEqual(len(owners), 1, results)
        for task in status["tasks"]:
            if task["task_id"] == owners[0]:
                self.assertFalse(task["lock"]["stale"])
            else:
                self.assertIn(owners[0], task["lock_waiting_on"], task)

    @unittest.skipUnless(os.name == "nt", "Windows case-insensitive path semantics")
    def test_windows_case_alias_paths_conflict(self) -> None:
        repo = self.make_repo()
        upper = self.ok(self.run_task(repo, "init", "--task", "upper", "--paths", "src/A.py",
                                      "--author-dispatch-id", "a1"))
        self.assertIsNotNone(upper["lock"])
        lower = self.ok(self.run_task(repo, "init", "--task", "lower", "--paths", "src/a.py",
                                      "--author-dispatch-id", "a2"))
        self.assertIsNone(lower["lock"])
        self.assertIn("upper", lower["lock_waiting_on"])

    def test_glob_paths_overlap_conservatively_and_distinct_globs_do_not(self) -> None:
        from riglock.tasks import paths_overlap

        self.assertTrue(paths_overlap("src/a*.py", "src/*b.py"))
        self.assertTrue(paths_overlap("src/**/x.py", "src/pkg/x.py"))
        self.assertFalse(paths_overlap("src/a*.py", "src/c*.py"))

    def test_invalid_path_init_leaves_no_worktree_branch_or_state_and_retry_works(self) -> None:
        repo = self.make_repo()
        before = _git(repo, "worktree", "list", "--porcelain")
        proc = self.run_task(repo, "init", "--task", "bad", "--paths", "../outside")
        self.assertEqual(self.fail_json(proc)["code"], "INVALID_PATH")
        self.assertEqual(_git(repo, "worktree", "list", "--porcelain"), before)
        self.assertEqual(_git(repo, "branch", "--list", "task/bad"), "")
        self.assertEqual(self.ok(self.run_task(repo, "list"))["tasks"], [])
        retry = self.ok(self.run_task(repo, "init", "--task", "bad", "--paths", "src/ok.py"))
        self.assertEqual(retry["state"], "approved")
        self.assertIn("task/bad", _git(repo, "branch", "--list", "task/bad"))

    def test_explicit_policy_risk_high_cannot_be_downgraded(self) -> None:
        repo = self.make_repo()
        policy_dir = repo / ".project"
        policy_dir.mkdir(exist_ok=True)
        (policy_dir / "RISK_POLICY.json").write_text(json.dumps({"risk_tier": "high"}), encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "high risk policy")
        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--author-dispatch-id", "auth1"))
        self.commit(init["worktree"], "notes.md", "small note\n")
        gated = self.ok(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "auth1", "--risk", "fast"))
        self.assertEqual(gated["risk"], "high")
        self.assertEqual(gated["state"], "gated")
        self.assertFalse(gated["oracle_direct"])
        self.assertEqual(self.fail_json(self.run_task(repo, "merge", "--task", "t1"))["code"], "VERIFIER_REQUIRED")

    def test_non_python_ledger_and_stats_sum_strike_level(self) -> None:
        repo = self.make_repo(verify_cmd=FAIL_ON_MARKER)
        init = self.ok(self.run_task(repo, "init", "--task", "t1", "--author-dispatch-id", "d1"))
        self.commit(init["worktree"], "notes.md", "non-python change\n")
        self.commit(init["worktree"], "app.txt", "FAIL\n")
        self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d1"))
        second = self.fail_json(self.run_task(repo, "gate", "--task", "t1", "--dispatch-id", "d1"))
        ledger_path = Path(second["ledger_path"])
        rows = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines()]
        gate_rows = [r for r in rows if r["event"] == "gate"]
        self.assertEqual([r["strike_level"] for r in gate_rows], [1, 2])
        self.assertTrue(all(r["mutation"] == "SKIP" and r["mutation_reason"] for r in gate_rows))
        self.assertEqual(gate_rows[-1]["role"], "TIER_AUDIT")
        self.assertEqual(gate_rows[-1]["state"], "strike_2")

        with patch.dict(os.environ, {"RIGLOCK_TASK_STATE_ROOT": str(self.state_root)}):
            stats = collect_stats(repo=repo, log_dirs=[self.base / "no-logs"])
        guardrails = stats["guardrails"]
        self.assertEqual(guardrails["gate_runs"], 2)
        self.assertEqual(guardrails["strikes"], {"strike_1": 1, "strike_2": 1, "strike_3": 0})


if __name__ == "__main__":
    unittest.main()
