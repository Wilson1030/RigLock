"""Phase 6C tests: closed-loop queue, boundary crash probe, tightened templates, skeleton, benchmark."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock import cli
from riglock.harnesses import git_gate
from riglock.tasks import TaskManager, benchmark, boundary, queue, renderer, skeleton, snapshot
from riglock.tasks.spec_compiler import canonical_json

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = PROJECT_ROOT / "riglock" / "templates"
SKELETONS_DIR = PROJECT_ROOT / "riglock" / "skeletons"


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=True,
    )
    return proc.stdout.strip()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _stub(func: str, params: str, ret: str) -> str:
    return f"def {func}({params}) -> {ret}:\n    raise NotImplementedError({func!r})\n"


def _test_source(pkg: str, func: str, happy: tuple[str, str], edge: tuple[str, str]) -> str:
    cls = "Test" + func.capitalize()
    return (
        "import sys\n"
        "import unittest\n"
        "from pathlib import Path\n\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / \"src\"))\n\n"
        f"from python_lib import {pkg}  # noqa: E402\n\n\n"
        f"class {cls}(unittest.TestCase):\n"
        f"    def test_{func}_happy(self):\n"
        f"        self.assertEqual({pkg}.{happy[0]}, {happy[1]})\n\n"
        f"    def test_{func}_edge(self):\n"
        f"        self.assertEqual({pkg}.{edge[0]}, {edge[1]})\n\n"
        f"    def test_{func}_error(self):\n"
        "        with self.assertRaises(TypeError):\n"
        f"            {pkg}.{func}(None)\n\n\n"
        "if __name__ == \"__main__\":\n"
        "    unittest.main()\n"
    )


FEATURE_DEFS: dict[str, dict] = {
    "add": {
        "pkg": "addmod", "func": "add", "params": "a: int, b: int", "ret": "int",
        "rel": "src/python_lib/addmod.py",
        "happy": ("add(1, 2)", "3"), "edge": ("add(0, 0)", "0"),
    },
    "sub": {
        "pkg": "submod", "func": "sub", "params": "a: int, b: int", "ret": "int",
        "rel": "src/python_lib/submod.py",
        "happy": ("sub(5, 2)", "3"), "edge": ("sub(0, 0)", "0"),
    },
    "scale": {
        "pkg": "scalemod", "func": "scale", "params": "a: int, b: int", "ret": "int",
        "rel": "src/python_lib/scalemod.py",
        "happy": ("scale(2, 3)", "6"), "edge": ("scale(0, 0)", "0"),
    },
}


def _build_repo(
    tmp: Path,
    feature_ids: list[str],
    *,
    prereqs: dict[str, list[str]] | None = None,
    owned: dict[str, list[str]] | None = None,
    tiers: dict[str, dict] | None = None,
    confirm: bool = True,
) -> Path:
    """Create a confirmed python-lib-style contract repo for queue tests."""
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    created = skeleton.init_skeleton(repo)
    assert created["status"] == "ok", created
    skeleton_defaults: dict[str, str] = {}
    features: dict[str, dict] = {}
    prereqs = prereqs or {}
    owned = owned or {}
    for fid in feature_ids:
        spec = FEATURE_DEFS[fid]
        stub = _stub(spec["func"], spec["params"], spec["ret"])
        skeleton_defaults[spec["rel"]] = stub
        (repo / spec["rel"]).parent.mkdir(parents=True, exist_ok=True)
        (repo / spec["rel"]).write_text(stub, encoding="utf-8")
        (repo / "tests" / f"test_{spec['pkg']}.py").write_text(
            _test_source(spec["pkg"], spec["func"], spec["happy"], spec["edge"]), encoding="utf-8"
        )
        features[fid] = {
            "summary": f"Deterministic {spec['func']} helper.",
            "risk_tier": "fast",
            "behavioral": True,
            "owned_files": owned.get(fid, [spec["rel"]]),
            "prerequisites": list(prereqs.get(fid, [])),
            "public_interfaces": [f"{spec['rel']}:def {spec['func']}({spec['params']}) -> {spec['ret']}"],
            "fast_test_cmd": ["{PYTHON}", "-B", f"tests/test_{spec['pkg']}.py"],
            "acceptance_tests": [f"tests/test_{spec['pkg']}.py"],
            "invariants": [f"{spec['func']} stays pure and typed"],
        }
    fmap = {
        "version": 1,
        "goal": "Closed-loop queue test contract.",
        "non_goals": ["No network access"],
        "io_contract": {"inputs": ["int operands"], "outputs": ["int"]},
        "unmeasured": ["provider latency"],
        "skeleton_defaults": skeleton_defaults,
        "skeleton_defaults_hash": _sha(canonical_json(skeleton_defaults)),
        "features": features,
    }
    (repo / ".project" / "FEATURE_MAP.json").write_text(
        json.dumps(fmap, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (repo / ".riglock" / "invariants").mkdir(parents=True, exist_ok=True)
    (repo / ".riglock" / "invariants" / "no-eval.json").write_text(json.dumps({
        "schema": "riglock-invariant-v1",
        "id": "no-eval",
        "description": "Never call eval",
        "rule_type": "forbidden_call",
        "pattern": "eval",
        "path_globs": ["*.py"],
        "red_example": "eval('1')\n",
        "green_example": "int('1')\n",
    }, indent=2) + "\n", encoding="utf-8")
    manifest_tiers = tiers if tiers is not None else {
        "TIER_BUILD": {"enabled": True, "agent": "mock-builder", "model": "mock-model-build",
                       "effort": "medium", "role": "BUILD"},
        "TIER_CORE": {"enabled": True, "agent": "mock-core", "model": "mock-model-core",
                      "effort": "high", "role": "CORE"},
    }
    (repo / "manifest.json").write_text(
        json.dumps({"schema": "riglock-manifest-v1", "model_tiers": manifest_tiers}, indent=2) + "\n",
        encoding="utf-8",
    )
    from riglock.tasks.ratchet import init_baseline

    init_baseline(repo)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "core.autocrlf", "false")
    render = renderer.render_and_write(repo)
    assert render["status"] == "ok", render
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "baseline")
    if confirm:
        confirmed = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
        assert confirmed["status"] == "pass", confirmed.get("violations")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "confirm snapshot")
    return repo


def _impl_writer(table: dict[tuple[str, int], str]):
    """Deterministic mock worker: writes a per-(feature, shot) implementation body."""
    calls: list[dict] = []

    def execute(context: dict) -> dict:
        calls.append(dict(context))
        fid = str(context.get("feature") or "")
        shot = int(context.get("shot") or 1)
        spec = FEATURE_DEFS[fid]
        body = table.get((fid, shot))
        if body is None:
            return {"ok": False, "error": f"no deterministic output for {fid} shot {shot}", "diff": ""}
        target = Path(str(context.get("repo") or "")) / spec["rel"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            f"def {spec['func']}({spec['params']}) -> {spec['ret']}:\n    {body}\n", encoding="utf-8"
        )
        return {"ok": True, "diff": f"{spec['rel']}: {body}", "failure_location": ""}

    execute.calls = calls  # type: ignore[attr-defined]
    return execute


class TestBoundaryCrashProbe(unittest.TestCase):
    def test_boundary_probe_flags_only_crash_exceptions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "probe_mod.py").write_text(
                "def divide(a: int, b: int) -> int:\n"
                "    if b == 0:\n"
                "        raise ValueError('zero divisor is a contract rejection')\n"
                "    return a // b\n\n"
                "def indexer(values: list) -> int:\n"
                "    return values[3]\n\n"
                "def zerodiv(a: int, b: int) -> int:\n"
                "    return a / b\n\n"
                "def strict(text: str) -> str:\n"
                "    if text == '':\n"
                "        raise TypeError('empty text is a contract rejection')\n"
                "    return text\n",
                encoding="utf-8",
            )
            interfaces = [
                "probe_mod.py:def divide(a: int, b: int) -> int",
                "probe_mod.py:def indexer(values: list) -> int",
                "probe_mod.py:def zerodiv(a: int, b: int) -> int",
                "probe_mod.py:def strict(text: str) -> str",
            ]
            result = boundary.run_boundary_probe(work, interfaces)
            self.assertEqual(result["status"], "fail")
            exceptions = {row["exception"] for row in result["crashes"]}
            self.assertIn("IndexError", exceptions)
            self.assertIn("ZeroDivisionError", exceptions)
            self.assertNotIn("ValueError", exceptions)
            self.assertNotIn("TypeError", exceptions)
            functions = {row["function"] for row in result["crashes"]}
            self.assertEqual(functions, {"indexer", "zerodiv"})
            self.assertTrue(result["executed"])
            self.assertGreater(result["calls"], 0)

    def test_boundary_probe_passes_for_contract_rejections_and_normal_returns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "safe_mod.py").write_text(
                "def parse(text: str) -> int:\n"
                "    raise ValueError('always rejected by contract')\n\n"
                "def echo(text: str) -> str:\n"
                "    return text\n",
                encoding="utf-8",
            )
            interfaces = [
                "safe_mod.py:def parse(text: str) -> int",
                "safe_mod.py:def echo(text: str) -> str",
            ]
            result = boundary.run_boundary_probe(work, interfaces)
            self.assertEqual(result["status"], "pass", result["violations"])
            self.assertEqual(result["crashes"], [])
            self.assertTrue(result["executed"])
            self.assertEqual(result["interfaces"], 2)

    def test_boundary_table_is_deterministic_per_type(self) -> None:
        desc_str = boundary.describe_signature("def f(text: str, count: int, flag: bool) -> str")
        self.assertEqual(desc_str["kinds"], ["str", "int", "bool"])
        desc_col = boundary.describe_signature("def g(items: list, mapping: dict, tags: set) -> int")
        self.assertEqual(desc_col["kinds"], ["list", "dict", "set"])
        driver = boundary._DRIVER
        for value in ('"../etc/passwd"', "a\\r\\nb", "10 ** 9", "[[]]", "{}", "set()", "False", "True"):
            self.assertIn(value, driver)

    def test_boundary_probe_fails_closed_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "spin_mod.py").write_text(
                "def spin(a: int) -> int:\n"
                "    while True:\n"
                "        pass\n",
                encoding="utf-8",
            )
            result = boundary.run_boundary_probe(
                work, ["spin_mod.py:def spin(a: int) -> int"], timeout=1.0,
            )
            self.assertEqual(result["status"], "fail", result)
            self.assertTrue(result["executed"])
            self.assertTrue(result.get("timeout"))
            self.assertTrue(result["violations"])
            self.assertIn("timed out", " ".join(result["violations"]).lower())

    def test_boundary_probe_fails_closed_on_hard_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "die_mod.py").write_text(
                "import os\n\n"
                "def die(a: int) -> int:\n"
                "    os._exit(1)\n",
                encoding="utf-8",
            )
            result = boundary.run_boundary_probe(work, ["die_mod.py:def die(a: int) -> int"])
            self.assertEqual(result["status"], "fail", result)
            self.assertTrue(result["executed"])
            self.assertEqual(result["crashes"], [])
            joined = " ".join(result["violations"]).lower()
            self.assertTrue(
                "exit" in joined or "result" in joined or "probe" in joined, result["violations"]
            )

    def test_boundary_probe_isolated_from_stdout_noise_still_reports_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "noisy_mod.py").write_text(
                "import sys\n\n"
                "def noisy(a: int) -> int:\n"
                "    sys.stdout.write('NOISE')\n"
                "    return a\n\n"
                "def boom(values: list) -> int:\n"
                "    return values[3]\n",
                encoding="utf-8",
            )
            interfaces = [
                "noisy_mod.py:def noisy(a: int) -> int",
                "noisy_mod.py:def boom(values: list) -> int",
            ]
            result = boundary.run_boundary_probe(work, interfaces)
            self.assertEqual(result["status"], "fail", result)
            self.assertTrue(result["executed"])
            self.assertIn("IndexError", {row["exception"] for row in result["crashes"]})
            self.assertGreater(result["calls"], 0)

    def test_boundary_probe_isolated_from_stdout_noise_without_crashes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "noisy_only.py").write_text(
                "import sys\n\n"
                "def noisy(a: int) -> int:\n"
                "    sys.stdout.write('NOISE')\n"
                "    return a\n",
                encoding="utf-8",
            )
            result = boundary.run_boundary_probe(work, ["noisy_only.py:def noisy(a: int) -> int"])
            self.assertEqual(result["status"], "pass", result)
            self.assertTrue(result["executed"])
            self.assertEqual(result["crashes"], [])
            self.assertGreater(result["calls"], 0)


class TestBoundaryGateIntegration(unittest.TestCase):
    def _repo_with_crashy_add(self, tmp: Path) -> Path:
        repo = _build_repo(tmp, ["add"])
        self.assertTrue((repo / ".project" / "SNAPSHOT.json").is_file())
        return repo

    def test_gate_fails_on_boundary_crash_and_feeds_failure_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._repo_with_crashy_add(tmp)
            old_root = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-boundary", paths=["src/python_lib/addmod.py"],
                                author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                target = wt / "src" / "python_lib" / "addmod.py"
                target.write_text(
                    "def add(a: int, b: int) -> int:\n"
                    "    return a + b + {0: 0, 2: 0}[b]\n",
                    encoding="utf-8",
                )
                _git(wt, "add", ".")
                _git(wt, "commit", "-m", "boundary crashing add")
                res = mgr.gate("t-boundary", dispatch_id="d1", timeout=90.0)
                self.assertEqual(res["status"], "fail", res)
                checks = mgr.load("t-boundary")["checks"]
                probe_rows = [c for c in checks if c["name"] == "boundary_probe"]
                self.assertEqual(len(probe_rows), 1, checks)
                self.assertNotEqual(probe_rows[0]["exit_code"], 0)
                self.assertIn("KeyError", probe_rows[0]["tail"])
                self.assertTrue(res.get("failure_fingerprint"))

                # The crash is a gate failure; removing it passes the same gate.
                target.write_text(
                    "def add(a: int, b: int) -> int:\n"
                    "    return a + b\n",
                    encoding="utf-8",
                )
                _git(wt, "add", ".")
                _git(wt, "commit", "-m", "contract rejecting add")
                res2 = mgr.gate("t-boundary", dispatch_id="d1", timeout=90.0)
                self.assertNotEqual(res2.get("status"), "fail", res2)
                self.assertNotIn("boundary_probe", [c["name"] for c in res2.get("checks", [])])
            finally:
                git_gate.WORKTREE_ROOT = old_root

    def test_gate_fails_closed_when_boundary_probe_child_hard_exits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._repo_with_crashy_add(tmp)
            old_root = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-hardexit", paths=["src/python_lib/addmod.py"],
                                author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                (wt / "src" / "python_lib" / "addmod.py").write_text(
                    "import os\n\n"
                    "def add(a: int, b: int) -> int:\n"
                    "    os._exit(1)\n",
                    encoding="utf-8",
                )
                _git(wt, "add", ".")
                _git(wt, "commit", "-m", "boundary probe hard exit")
                res = mgr.gate("t-hardexit", dispatch_id="d1", timeout=90.0)
                self.assertEqual(res["status"], "fail", res)
                checks = mgr.load("t-hardexit")["checks"]
                probe_rows = [c for c in checks if c["name"] == "boundary_probe"]
                self.assertEqual(len(probe_rows), 1, checks)
                self.assertNotEqual(probe_rows[0]["exit_code"], 0)
                self.assertTrue(probe_rows[0]["tail"].strip())
                self.assertTrue(res.get("failure_fingerprint"))
            finally:
                git_gate.WORKTREE_ROOT = old_root


class TestQueueClosedLoop(unittest.TestCase):
    def test_queue_parallel_batch_then_shot2_rescue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add", "sub", "scale"])
            table = {
                ("add", 1): "return a + b",
                ("sub", 1): "return a + b",     # wrong: fails shot 1
                ("sub", 2): "return a - b",     # rescued on stronger tier
                ("scale", 1): "return a * b",
            }
            executor = _impl_writer(table)
            runner = queue.QueueRunner(repo, manifest_path=repo / "manifest.json",
                                       executor=executor, goal="Queue test")
            report = runner.run()
            self.assertEqual(report["status"], "pass", report.get("finalization"))
            self.assertEqual(report["delivery"], "ready")
            self.assertEqual(report["schema"], "riglock-queue-v1")

            # Independent features run in one deterministic ready batch.
            self.assertEqual(report["batches"][0], ["add", "scale", "sub"])
            self.assertEqual(report["features"]["add"]["calls"], 1)
            self.assertEqual(report["features"]["scale"]["calls"], 1)
            self.assertEqual(report["features"]["sub"]["calls"], 2)
            tiers = [a["tier"] for a in report["features"]["sub"]["attempts"]]
            self.assertEqual(tiers, ["TIER_BUILD", "TIER_CORE"])
            self.assertEqual(report["features"]["sub"]["status"], "proven")
            self.assertFalse(report["features"]["sub"]["attempts"][1]["same_fingerprint"])

            # Shot 2 prompt carries the same capped prompt + failure location + shot-1 diff.
            shot2_contexts = [c for c in executor.calls if c["shot"] == 2]
            self.assertEqual(len(shot2_contexts), 1)
            self.assertIn("### Failure Location", shot2_contexts[0]["prompt"])
            self.assertIn("### Minimal Diff From Shot 1", shot2_contexts[0]["prompt"])
            self.assertTrue(shot2_contexts[0]["shot1_diff"])
            self.assertTrue(shot2_contexts[0]["failure_location"])
            self.assertEqual(shot2_contexts[0]["tier"], "TIER_CORE")

            metrics = report["cost_metrics"]
            self.assertEqual(metrics["human_interventions"], 0)
            self.assertEqual(metrics["coordinator_tokens"], 0)
            self.assertLessEqual(metrics["max_calls_per_feature"], 2)
            prompt_metrics = report["prompt_metrics"]
            self.assertLessEqual(prompt_metrics["max_prompt_bytes"], prompt_metrics["prompt_byte_cap"])
            self.assertTrue(prompt_metrics["immutable_prefix_byte_identical"])
            self.assertEqual(report["finalization"]["render_check"]["status"], "pass")
            self.assertEqual(report["finalization"]["merge"]["status"], "committed")

            status = queue.queue_status(repo)
            self.assertEqual(status["schema"], "riglock-queue-v1")
            self.assertEqual(status["status"], "pass")

    def test_queue_manifest_without_stronger_tier_aborts_after_shot1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tiers = {"TIER_BUILD": {"enabled": True, "agent": "mock-builder", "model": "mock-model-build",
                                    "effort": "medium", "role": "BUILD"}}
            repo = _build_repo(Path(td), ["sub", "add"], prereqs={"add": ["sub"]}, tiers=tiers)
            table = {("sub", 1): "return a + b", ("add", 1): "return a + b"}
            executor = _impl_writer(table)
            report = queue.QueueRunner(repo, manifest_path=repo / "manifest.json",
                                       executor=executor, goal="No stronger tier").run()
            sub_state = report["features"]["sub"]
            self.assertEqual(sub_state["status"], "incomplete")
            self.assertEqual(sub_state["calls"], 1)
            self.assertEqual(sub_state["reason"], "no_stronger_tier_in_manifest")
            self.assertEqual(len(sub_state["attempts"]), 1)
            # Rolled back to the locked stub: no leftover shot-1 edits.
            spec = FEATURE_DEFS["sub"]
            self.assertEqual(
                (repo / spec["rel"]).read_text(encoding="utf-8"),
                _stub(spec["func"], spec["params"], spec["ret"]),
            )
            # Dependent is incomplete with zero model calls.
            add_state = report["features"]["add"]
            self.assertEqual(add_state["status"], "incomplete")
            self.assertEqual(add_state["calls"], 0)
            self.assertEqual(add_state["reason"], "prerequisite_incomplete:sub")
            self.assertEqual([c["shot"] for c in executor.calls], [1])
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["delivery"], "refused")

    def test_baseline_error_and_missing_tier_do_not_touch_files(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            target = (repo / FEATURE_DEFS["add"]["rel"]).resolve()
            before = target.read_bytes()
            read = Path.read_bytes

            def denied(path):
                if path.resolve() == target:
                    raise PermissionError("denied")
                return read(path)

            with patch.object(Path, "read_bytes", denied):
                report = queue.QueueRunner(repo).run()
            self.assertEqual(target.read_bytes(), before)
            self.assertEqual(report["code"], "BASELINE_UNREADABLE")
            self.assertFalse((repo / queue.QUEUE_STATE_REL).exists())
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(cli.main(["queue", "run", "--repo", str(repo), "--json"]), 1)
            self.assertEqual(json.loads(buf.getvalue())["features"]["add"]["rolled_back"], [])

    def test_partial_delivery_and_restore_failure(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add", "sub"])
            manifest = repo / "manifest.json"
            executor = _impl_writer({("add", 1): "return a + b"})
            with patch.object(queue, "load_executor", return_value=executor), contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = cli.main(["queue", "run", "--repo", str(repo), "--manifest", str(manifest),
                               "--executor", "mock", "--json"])
            report = json.loads(buf.getvalue())
            self.assertEqual((rc, report["delivery"], report["proven"], report["incomplete"]),
                             (1, "partial", ["add"], ["sub"]))
            before = _git(repo, "rev-parse", "HEAD")
            with patch.object(Path, "write_bytes", side_effect=PermissionError("denied")):
                report = queue.QueueRunner(repo, manifest_path=manifest, executor=executor).run()
            self.assertEqual(report["delivery"], "refused")
            self.assertIn(FEATURE_DEFS["sub"]["rel"], queue.render_queue_text(report))
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), before)

    def test_queue_rolls_back_failed_feature_and_isolates_transitive_dependents(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(
                Path(td), ["sub", "add", "scale"],
                prereqs={"add": ["sub"], "scale": ["add"]},
            )
            table = {
                ("sub", 1): "return a + b",   # wrong on shot 1
                ("sub", 2): "return a + b",   # same failure fingerprint on shot 2
                ("add", 1): "return a + b",
                ("scale", 1): "return a * b",
            }
            executor = _impl_writer(table)
            report = queue.QueueRunner(repo, manifest_path=repo / "manifest.json",
                                       executor=executor, goal="Rollback").run()
            sub_state = report["features"]["sub"]
            self.assertEqual(sub_state["status"], "incomplete")
            self.assertEqual(sub_state["calls"], 2)
            self.assertEqual(sub_state["reason"], "shot2_gate_failed")
            self.assertTrue(sub_state["attempts"][1]["same_fingerprint"])
            self.assertTrue(sub_state["rolled_back"])
            spec = FEATURE_DEFS["sub"]
            self.assertEqual(
                (repo / spec["rel"]).read_text(encoding="utf-8"),
                _stub(spec["func"], spec["params"], spec["ret"]),
            )
            for fid in ("add", "scale"):
                state = report["features"][fid]
                self.assertEqual(state["status"], "incomplete", fid)
                self.assertEqual(state["calls"], 0, fid)
                self.assertEqual(state["attempts"], [], fid)
            self.assertEqual(report["features"]["scale"]["reason"], "prerequisite_incomplete:sub")
            self.assertEqual([c["feature"] for c in executor.calls], ["sub", "sub"])
            self.assertEqual(report["cost_metrics"]["max_calls_per_feature"], 2)

    def test_queue_single_path_write_lock_serializes_overlapping_features(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _build_repo(tmp, ["add", "sub"])
            snap_path = repo / ".project" / "SNAPSHOT.json"
            snap = json.loads(snap_path.read_text(encoding="utf-8"))
            snap["features"] = {
                "p1": {"summary": "one", "risk_tier": "fast", "behavioral": True,
                       "owned_files": ["shared.py"], "prerequisites": []},
                "p2": {"summary": "two", "risk_tier": "fast", "behavioral": True,
                       "owned_files": ["shared.py"], "prerequisites": []},
                "q": {"summary": "three", "risk_tier": "fast", "behavioral": True,
                      "owned_files": ["other.py"], "prerequisites": []},
            }
            snap["public_interfaces"] = {"p1": [], "p2": [], "q": []}
            snap["acceptance"] = {fid: {"fast_test_cmd": [], "files": {}} for fid in ("p1", "p2", "q")}
            snap["snapshot_sha256"] = snapshot.snapshot_sha256(snap)
            snap_path.write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            report = queue.QueueRunner(
                repo, manifest_path=repo / "manifest.json", executor=None, goal="overlap",
            ).run()
            self.assertEqual(report["batches"], [["p1", "q"], ["p2"]])
            self.assertEqual(report["features"]["p1"]["status"], "incomplete")
            self.assertEqual(report["features"]["p2"]["status"], "incomplete")

    def test_dirty_index_refused_before_executor_and_finalization(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            executor = _impl_writer({("add", 1): "return a + b"})
            runner = queue.QueueRunner(repo, manifest_path=repo / "manifest.json", executor=executor)
            self.assertEqual(runner._load_contract()["status"], "pass")
            (repo / "other").write_bytes(b"staged")
            _git(repo, "add", "other")
            index = repo / ".git/index"
            before = index.read_bytes(), _git(repo, "rev-parse", "HEAD")
            self.assertEqual(runner._finalize(["add"])["status"], "fail")
            self.assertEqual(runner.run()["status"], "fail")
            self.assertEqual(executor.calls, [])
            self.assertEqual((index.read_bytes(), _git(repo, "rev-parse", "HEAD")), before)

    def test_status_rejects_legacy_incomplete_ready_reports(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / queue.QUEUE_STATE_REL
            path.parent.mkdir()
            for proven, delivery in [([], "refused"), (["add"], "partial")]:
                data = {"schema": queue.QUEUE_SCHEMA, "status": "pass", "delivery": "ready",
                        "proven": proven, "incomplete": ["sub"], "finalization": {"status": "pass"}}
                path.write_text(json.dumps(data), encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()) as buf:
                    rc = cli.main(["queue", "status", "--repo", td, "--json"])
                report = json.loads(buf.getvalue())
                self.assertEqual((rc, report["status"], report["delivery"]), (1, "fail", delivery))
                self.assertEqual(report["proven"], proven)
                self.assertEqual(json.loads(path.read_text(encoding="utf-8")), data)

    def test_index_probe_errors_prevent_calls(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            executor = _impl_writer({("add", 1): "return a + b"})
            runner = queue.QueueRunner(repo, manifest_path=repo / "manifest.json", executor=executor)
            with patch.object(queue, "_git", return_value=subprocess.CompletedProcess([], 128, "", "bad index")):
                report = runner.run()
            self.assertEqual(executor.calls, [])
            self.assertEqual(report["code"], "INDEX_NOT_CLEAN")
            self.assertIn("bad index", report["error"])

    def test_shared_owned_path_keeps_proven_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add", "sub"], prereqs={"sub": ["add"]})
            snap = repo / ".project/SNAPSHOT.json"
            data = json.loads(snap.read_text(encoding="utf-8"))
            rel = FEATURE_DEFS["add"]["rel"]
            data["features"]["sub"]["owned_files"].append(rel)
            data["snapshot_sha256"] = snapshot.snapshot_sha256(data)
            snap.write_text(json.dumps(data), encoding="utf-8")
            implement = _impl_writer({("add", 1): "return a + b"})

            def execute(ctx):
                if ctx["feature"] == "sub":
                    (repo / rel).write_bytes(b"bad")
                    return {"ok": False}
                return implement(ctx)

            runner = queue.QueueRunner(repo, manifest_path=repo / "manifest.json", executor=execute)
            report = runner.run()
            self.assertEqual((report["proven"], report["delivery"]), (["add"], "partial"))
            self.assertIn("return a + b", _git(repo, "show", f"HEAD:{rel}"))

    def test_cli_ready_and_noop(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            executor = _impl_writer({("add", 1): "return a + b"})
            for expected in ("committed", "noop"):
                with patch.object(queue, "load_executor", return_value=executor), contextlib.redirect_stdout(io.StringIO()) as buf:
                    rc = cli.main(["queue", "run", "--repo", str(repo), "--manifest", str(repo / "manifest.json"),
                                   "--executor", "mock", "--json"])
                report = json.loads(buf.getvalue())
                self.assertEqual((rc, report["delivery"], report["finalization"]["merge"]["status"]),
                                 (0, "ready", expected))

    def test_rollback_empty_and_absent(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add", "sub"])
            empty, absent = (repo / FEATURE_DEFS[f]["rel"] for f in ("add", "sub"))
            empty.write_bytes(b"")
            absent.unlink()
            runner = queue.QueueRunner(repo)
            self.assertEqual(runner._load_contract()["status"], "pass")
            for target in (empty, absent):
                target.write_bytes(b"change")
            self.assertEqual(len(runner._rollback(list(runner.baseline))), 2)
            self.assertEqual(empty.read_bytes(), b"")
            self.assertFalse(absent.exists())

    def test_queue_requires_confirmed_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _build_repo(tmp, ["add"], confirm=False)
            report = queue.QueueRunner(repo, manifest_path=repo / "manifest.json", executor=None).run()
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["code"], "SNAPSHOT_MISSING")

        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            snap_path = repo / ".project" / "SNAPSHOT.json"
            data = json.loads(snap_path.read_text(encoding="utf-8"))
            data["features"]["add"]["owned_files"] = ["tampered.py"]
            snap_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            report = queue.QueueRunner(repo, manifest_path=repo / "manifest.json", executor=None).run()
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["code"], "SNAPSHOT_TAMPERED")

    def test_queue_finalization_refuses_delivery_on_real_one_byte_disk_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            head_before = _git(repo, "rev-parse", "HEAD")
            doc = repo / ".project" / "PROJECT.md"
            original = doc.read_bytes()
            doc.write_bytes(original + b" ")
            self.assertEqual(renderer.check_docs(repo)["status"], "fail")

            executor = _impl_writer({("add", 1): "return a + b"})
            report = queue.QueueRunner(
                repo, manifest_path=repo / "manifest.json", executor=executor, goal="real disk drift",
            ).run()
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["delivery"], "refused")
            self.assertEqual(report["finalization"]["render_check"]["status"], "fail")
            drift_files = [row.get("file") for row in report["finalization"]["render_check"]["drift"]]
            self.assertIn("PROJECT.md", drift_files)
            self.assertEqual(report["finalization"]["merge"]["status"], "skipped")
            # The drifted bytes are not silently overwritten and no merge commit is created.
            self.assertEqual(doc.read_bytes(), original + b" ")
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), head_before)

    def test_queue_finalization_refuses_proof_doc_drift_too(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            doc = repo / ".project" / "PROOF.md"
            doc.write_bytes(doc.read_bytes() + b"!")
            executor = _impl_writer({("add", 1): "return a + b"})
            report = queue.QueueRunner(
                repo, manifest_path=repo / "manifest.json", executor=executor, goal="proof drift",
            ).run()
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["delivery"], "refused")
            drift_files = [row.get("file") for row in report["finalization"]["render_check"]["drift"]]
            self.assertIn("PROOF.md", drift_files)

    def test_queue_finalization_clean_rerender_still_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            executor = _impl_writer({("add", 1): "return a + b"})
            report = queue.QueueRunner(
                repo, manifest_path=repo / "manifest.json", executor=executor, goal="clean",
            ).run()
            self.assertEqual(report["status"], "pass", report.get("finalization"))
            self.assertEqual(report["delivery"], "ready")
            self.assertEqual(report["finalization"]["render_check"]["status"], "pass")
            self.assertEqual(report["finalization"]["merge"]["status"], "committed")

    def test_merge_proven_ignores_absent_optional_owned_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rel = FEATURE_DEFS["add"]["rel"]
            optional_rel = "src/python_lib/optional_never_created.py"
            created_rel = "src/python_lib/created_helper.py"
            repo = _build_repo(Path(td), ["add"])
            snap = repo / ".project/SNAPSHOT.json"
            data = json.loads(snap.read_text(encoding="utf-8"))
            data["features"]["add"]["owned_files"] = [rel, optional_rel, created_rel]
            data["snapshot_sha256"] = snapshot.snapshot_sha256(data)
            snap.write_text(json.dumps(data), encoding="utf-8")
            implement = _impl_writer({("add", 1): "return a + b"})

            def execute(ctx):
                (repo / created_rel).write_text("VALUE = 1\n", encoding="utf-8")
                return implement(ctx)

            runner = queue.QueueRunner(repo, manifest_path=repo / "manifest.json", executor=execute, goal="optional owned")
            orig_commit_only = runner._commit_only

            def stage_unrelated_then_commit(paths, additions, merge):
                (repo / "unrelated.txt").write_text("keep staged\n", encoding="utf-8")
                _git(repo, "add", "unrelated.txt")
                return orig_commit_only(paths, additions, merge)

            with patch.object(runner, "_commit_only", side_effect=stage_unrelated_then_commit):
                report = runner.run()
            self.assertEqual(report["status"], "pass", report.get("finalization"))
            self.assertEqual(report["delivery"], "ready")
            self.assertEqual(report["finalization"]["merge"]["status"], "committed")
            self.assertIn("return a + b", _git(repo, "show", f"HEAD:{rel}"))
            self.assertEqual(_git(repo, "show", f"HEAD:{created_rel}").strip(), "VALUE = 1")
            self.assertFalse((repo / optional_rel).exists())
            head_files = _git(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines()
            self.assertNotIn("unrelated.txt", head_files)
            self.assertIn("unrelated.txt", _git(repo, "diff", "--cached", "--name-only").splitlines())

    def test_merge_proven_commits_tracked_deletion_with_absent_optional_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rel = FEATURE_DEFS["add"]["rel"]
            obsolete_rel = "src/python_lib/obsolete.py"
            optional_rel = "src/python_lib/optional_never_created.py"
            repo = _build_repo(Path(td), ["add"])
            (repo / obsolete_rel).write_text("OLD = 1\n", encoding="utf-8")
            _git(repo, "add", obsolete_rel)
            _git(repo, "commit", "-m", "add obsolete file")
            snap = repo / ".project/SNAPSHOT.json"
            data = json.loads(snap.read_text(encoding="utf-8"))
            data["features"]["add"]["owned_files"] = [rel, obsolete_rel, optional_rel]
            data["snapshot_sha256"] = snapshot.snapshot_sha256(data)
            snap.write_text(json.dumps(data), encoding="utf-8")
            implement = _impl_writer({("add", 1): "return a + b"})

            def execute(ctx):
                (repo / obsolete_rel).unlink()
                return implement(ctx)

            report = queue.QueueRunner(
                repo, manifest_path=repo / "manifest.json", executor=execute, goal="delete tracked",
            ).run()
            self.assertEqual(report["status"], "pass", report.get("finalization"))
            self.assertEqual(report["finalization"]["merge"]["status"], "committed")
            head_files = _git(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines()
            self.assertNotIn(obsolete_rel, head_files)
            self.assertIn("return a + b", _git(repo, "show", f"HEAD:{rel}"))


class TestTightenedTemplatesAndSkeleton(unittest.TestCase):
    def test_project_intake_template_outputs_red_commands_contract_fields_and_sign_off(self) -> None:
        text = (TEMPLATES_DIR / "skills" / "project-intake" / "SKILL.md.tmpl").read_text(encoding="utf-8")
        for token in ("_happy", "_edge", "_error", "RED"):
            self.assertIn(token, text)
        for field in ("`goal`", "`non_goals`", "`io_contract`", "`skeleton_defaults`"):
            self.assertIn(field, text)
        for column in ("proven_behaviors", "automatic_defaults", "questions_closed_after_confirmation"):
            self.assertIn(column, text)
        self.assertIn("riglock render", text)
        self.assertIn("riglock confirm", text)
        self.assertNotIn("gotchas", text)

    def test_feature_map_builder_template_stops_instructing_gotchas(self) -> None:
        text = (TEMPLATES_DIR / "skills" / "feature-map-builder" / "SKILL.md.tmpl").read_text(encoding="utf-8")
        self.assertNotIn("gotchas", text)
        self.assertIn("unmeasured", text)
        self.assertIn("invariants", text)
        self.assertIn("acceptance", text)
        for field in ("goal", "non_goals", "io_contract", "skeleton_defaults", "prerequisites",
                      "public_interfaces"):
            self.assertIn(field, text)

    def test_soul_and_charter_templates_are_trimmed_to_identity_language_and_pointers(self) -> None:
        soul = (TEMPLATES_DIR / "SOUL.md.tmpl").read_text(encoding="utf-8")
        charter = (TEMPLATES_DIR / "CHARTER.md.tmpl").read_text(encoding="utf-8")
        self.assertLessEqual(len(soul.splitlines()), 15)
        self.assertLessEqual(len(charter.splitlines()), 30)
        self.assertIn("{{BOT_NAME}}", soul)
        self.assertIn("{{USER_LANGUAGE}}", soul)
        self.assertIn("task state machine", soul)
        self.assertIn("generated by the renderer", soul)
        self.assertIn("task state machine", charter)
        self.assertIn("generated by the renderer", charter)
        self.assertIn("{{USER_LANGUAGE}}", charter)
        # Old operating-procedure prose must be gone.
        self.assertNotIn("mutation_probe.py", soul)
        self.assertNotIn("Oracle-Direct", soul)
        self.assertNotIn("## 5. 0-Token Gates", charter)
        self.assertNotIn("Anti-Self-Approval", charter)
        # Every placeholder is a known wizard substitution variable.
        allowed = {
            "HOST", "BOT_NAME", "BOT_SLUG", "BOT_DIR", "DEPT_DIR", "HARNESS_DIR", "USER_LANGUAGE",
            "MANIFEST_FILE", "SOLVER_MODE", "COST_PROFILE", "MODEL_TIERS_JSON", "PACKAGE_VERSION",
            "PED_VERSION",
        }
        for text in (soul, charter):
            for name in re.findall(r"\{\{([A-Z_]+)\}\}", text):
                self.assertIn(name, allowed)

    def test_single_python_skeleton_init_creates_importable_layout(self) -> None:
        self.assertEqual(skeleton.list_skeletons(), ["python-lib"])
        names = sorted(entry.name for entry in SKELETONS_DIR.iterdir() if entry.is_dir())
        self.assertEqual(names, ["python-lib"])
        for forbidden in ("cli-tool", "api-service", "web-app"):
            self.assertFalse((SKELETONS_DIR / forbidden).exists())

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "lib"
            out = skeleton.init_skeleton(target)
            self.assertEqual(out["status"], "ok", out)
            for rel in (".project/FEATURE_MAP.json", ".riglock/baseline.json", "src/python_lib/__init__.py",
                        "tests/test_smoke.py"):
                self.assertTrue((target / rel).is_file(), rel)
            fmap = json.loads((target / ".project" / "FEATURE_MAP.json").read_text(encoding="utf-8"))
            self.assertEqual(fmap["version"], 1)
            self.assertEqual(fmap["features"], {})
            self.assertEqual(sorted(k for k in fmap if k != "version"),
                             ["features", "goal", "io_contract", "non_goals", "skeleton_defaults",
                              "skeleton_defaults_hash", "unmeasured"])
            baseline = json.loads((target / ".riglock" / "baseline.json").read_text(encoding="utf-8"))
            self.assertEqual(baseline["schema"], "riglock-ratchet-v1")
            from riglock.tasks.ratchet import check_ratchet

            self.assertEqual(check_ratchet(target)["status"], "pass")
            proc = subprocess.run(
                ["python", "-B", "tests/test_smoke.py"], cwd=str(target), capture_output=True,
                text=True, encoding="utf-8", errors="replace", check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

            # Re-init refuses to clobber different content unless --force.
            (target / "src" / "python_lib" / "__init__.py").write_text("# edited\n", encoding="utf-8")
            again = skeleton.init_skeleton(target)
            self.assertEqual(again["status"], "fail")
            self.assertEqual(again["code"], "TARGET_NOT_EMPTY")
            forced = skeleton.init_skeleton(target, force=True)
            self.assertEqual(forced["status"], "ok")
            self.assertIn("src/python_lib/__init__.py", forced["conflicts_overwritten"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["skeleton", "init", "--target", str(Path(td) / "cli-lib"), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["skeleton"], "python-lib")

    def test_skeleton_force_refuses_symlink_file_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target = base / "lib"
            self.assertEqual(skeleton.init_skeleton(target)["status"], "ok")
            outside = base / "outside.py"
            outside.write_text("KEEP = 1\n", encoding="utf-8")
            link = target / "src" / "python_lib" / "__init__.py"
            link.unlink()
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation unavailable on this host (no SeCreateSymbolicLinkPrivilege)")
            out = skeleton.init_skeleton(target, force=True)
            self.assertEqual(out["status"], "fail", out)
            self.assertEqual(out["code"], "TARGET_SYMLINK_UNSAFE")
            self.assertTrue(out.get("unsafe"))
            # Never write through the link into the outside file.
            self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP = 1\n")
            self.assertTrue(link.is_symlink())

    def test_skeleton_force_refuses_symlink_or_junction_parent_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target = base / "lib"
            self.assertEqual(skeleton.init_skeleton(target)["status"], "ok")
            outside = base / "outside_tests"
            outside.mkdir()
            shutil.rmtree(target / "tests")
            linked = False
            if os.name == "nt":
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(target / "tests"), str(outside)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
                )
                linked = proc.returncode == 0
            else:
                try:
                    os.symlink(outside, target / "tests")
                    linked = True
                except (OSError, NotImplementedError):
                    linked = False
            if not linked:
                self.skipTest("junction/symlink creation unavailable on this host")
            out = skeleton.init_skeleton(target, force=True)
            self.assertEqual(out["status"], "fail", out)
            self.assertEqual(out["code"], "TARGET_SYMLINK_UNSAFE")
            self.assertIn("tests", " ".join(out.get("unsafe") or []))
            # The outside directory must not receive skeleton files through the link.
            self.assertEqual(list(outside.iterdir()), [])

    def test_skeleton_force_refuses_link_at_exact_destination_path(self) -> None:
        if os.name != "nt":
            self.skipTest("junction coverage is Windows-specific; POSIX symlink test covers this path")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target = base / "lib"
            self.assertEqual(skeleton.init_skeleton(target)["status"], "ok")
            outside = base / "outside_dir"
            outside.mkdir()
            link = target / "src" / "python_lib" / "__init__.py"
            link.unlink()
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
            )
            if proc.returncode != 0:
                self.skipTest("junction creation unavailable on this host")
            out = skeleton.init_skeleton(target, force=True)
            self.assertEqual(out["status"], "fail", out)
            self.assertEqual(out["code"], "TARGET_SYMLINK_UNSAFE")
            self.assertIn("src/python_lib/__init__.py", " ".join(out.get("unsafe") or []))
            self.assertEqual(list(outside.iterdir()), [])

    def test_package_files_allowlist_covers_new_modules_skeletons_and_templates(self) -> None:
        pkg = json.loads((PROJECT_ROOT / "package.json").read_text(encoding="utf-8"))
        files = pkg["files"]
        # Skeleton assets ship via explicit extension globs so nested __pycache__ never leaks into tarballs.
        for pattern in ("riglock/skeletons/**/*.json", "riglock/skeletons/**/*.toml", "riglock/skeletons/**/*.md"):
            self.assertIn(pattern, files)
        self.assertNotIn("riglock/skeletons/**", files)
        self.assertIn("riglock/**/*.py", files)
        self.assertIn("riglock/**/*.tmpl", files)
        # Every new Phase 6C module is a .py under riglock/ and the skeleton tree is covered.
        for rel in ("riglock/tasks/queue.py", "riglock/tasks/boundary.py", "riglock/tasks/skeleton.py",
                    "riglock/tasks/benchmark.py",
                    "riglock/skeletons/python-lib/.project/FEATURE_MAP.json",
                    "riglock/skeletons/python-lib/.riglock/baseline.json"):
            self.assertTrue((PROJECT_ROOT / rel).is_file(), rel)

        index_ts = (PROJECT_ROOT / "src" / "index.ts").read_text(encoding="utf-8")
        for command in ('"queue"', '"skeleton"', '"benchmark"'):
            self.assertIn(command, index_ts)


class TestItem11Benchmark(unittest.TestCase):
    def test_step11_benchmark_measures_hard_criteria(self) -> None:
        payload = benchmark.run_step11_benchmark()
        self.assertEqual(payload["status"], "pass", payload.get("criteria"))
        self.assertTrue(payload["hard_pass"])
        criteria = payload["criteria"]
        self.assertTrue(all(criteria.values()), criteria)

        metrics = payload["metrics"]
        self.assertEqual(metrics["human_interventions"], 0)
        self.assertEqual(metrics["coordinator_tokens"], 0)
        self.assertGreater(metrics["max_prompt_bytes"], 0)
        self.assertLessEqual(metrics["max_prompt_bytes"], metrics["prompt_byte_cap"])
        self.assertLessEqual(metrics["max_calls_per_feature"], 2)
        self.assertTrue(metrics["immutable_prefix_byte_identical"])

        features = payload["features"]
        self.assertEqual(features["alpha"]["status"], "proven")
        self.assertEqual(features["alpha"]["calls"], 1)
        self.assertEqual(features["beta"]["status"], "proven")
        self.assertEqual(features["beta"]["calls"], 1)
        self.assertEqual(features["gamma"]["status"], "proven")
        self.assertEqual(features["gamma"]["calls"], 2)
        self.assertEqual([a["tier"] for a in features["gamma"]["attempts"]], ["TIER_BUILD", "TIER_CORE"])
        self.assertEqual(features["delta"]["status"], "incomplete")
        self.assertEqual(features["delta"]["calls"], 2)
        self.assertEqual(features["epsilon"]["status"], "incomplete")
        self.assertEqual(features["epsilon"]["calls"], 0)

        # Parallel independent features share the first ready batch.
        first_batch = metrics["batches"][0]
        self.assertIn("alpha", first_batch)
        self.assertIn("beta", first_batch)
        # Real measured before/after prompt bytes (never an unmeasured multiplier claim).
        self.assertGreater(metrics["unsliced_baseline_bytes"], metrics["riglock_max_prompt_bytes"])
        self.assertGreater(metrics["prompt_bytes_ratio_max"], 1.0)
        self.assertTrue(payload["finalization"]["render_check"]["status"] == "pass")
        self.assertEqual(payload["delivery"], "partial")

    def test_benchmark_cli_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["benchmark", "--json"])
        self.assertEqual(rc, 0, buf.getvalue()[-500:])
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["schema"], "riglock-benchmark-v1")
        self.assertEqual(payload["metrics"]["human_interventions"], 0)
        self.assertEqual(payload["metrics"]["coordinator_tokens"], 0)


class TestQueueCli(unittest.TestCase):
    def test_queue_cli_run_and_status_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _build_repo(tmp, ["add", "sub"])
            executor_path = tmp / "worker.py"
            executor_path.write_text(
                "from pathlib import Path\n\n"
                "IMPLS = {\n"
                "    ('add', 1): ('src/python_lib/addmod.py', 'def add(a: int, b: int) -> int:\\n    return a + b\\n'),\n"
                "    ('sub', 1): ('src/python_lib/submod.py', 'def sub(a: int, b: int) -> int:\\n    return a + b\\n'),\n"
                "    ('sub', 2): ('src/python_lib/submod.py', 'def sub(a: int, b: int) -> int:\\n    return a - b\\n'),\n"
                "}\n\n"
                "def execute(context):\n"
                "    key = (context['feature'], int(context['shot']))\n"
                "    if key not in IMPLS:\n"
                "        return {'ok': False, 'error': 'no output', 'diff': ''}\n"
                "    rel, source = IMPLS[key]\n"
                "    target = Path(context['repo']) / rel\n"
                "    target.write_text(source, encoding='utf-8')\n"
                "    return {'ok': True, 'diff': source, 'failure_location': ''}\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "queue", "run", "--repo", str(repo), "--manifest", str(repo / "manifest.json"),
                    "--executor", f"{executor_path}::execute", "--goal", "CLI queue", "--json",
                ])
            self.assertEqual(rc, 0, buf.getvalue()[-1000:])
            report = json.loads(buf.getvalue())
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["features"]["add"]["status"], "proven")
            self.assertEqual(report["features"]["sub"]["status"], "proven")
            self.assertEqual(report["cost_metrics"]["human_interventions"], 0)
            self.assertEqual(report["cost_metrics"]["coordinator_tokens"], 0)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["queue", "status", "--repo", str(repo), "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(json.loads(buf.getvalue())["proven"], ["add", "sub"])

    def test_queue_cli_reports_invalid_executor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _build_repo(Path(td), ["add"])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["queue", "run", "--repo", str(repo), "--executor",
                               str(Path(td) / "missing.py::execute"), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["code"], "EXECUTOR_INVALID")


if __name__ == "__main__":
    unittest.main()
