"""Phase 6B tests: immutable contract snapshot, 6-file renderer, 0-token spec compiler, micro-prompt."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import multiprocessing
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from riglock import cli
from riglock.harnesses import git_gate
from riglock.tasks import TaskManager, proof, renderer, snapshot, spec_compiler
from riglock.tasks.state import TaskError
from riglock.tasks.prompt import (
    PER_FEATURE_DELTA_MARKER,
    assemble_prompt_pack,
    estimate_tokens,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


APP_STUB = 'def add(a: int, b: int) -> int:\n    raise NotImplementedError("add")\n'
APP_IMPL = "def add(a: int, b: int) -> int:\n    return a + b\n"
MUL_STUB = 'def mul(a: int, b: int) -> int:\n    raise NotImplementedError("mul")\n'

SENTINEL_PATHS = (
    "PROJECT.md",
    "ACCEPTANCE.md",
    "STRUCTURE.md",
    "INTERFACES.md",
    "INVARIANTS.md",
    "PROOF.md",
    "docs/APP_PRD_v2.md",
    "prd.md",
    "SKILL.md",
    "SOUL.md",
    "CHARTER.md",
    "AGENTS.md",
    "CLAUDE.md",
)


def _test_source(module: str, fn: str, expected: int) -> str:
    return (
        "import sys\n"
        "import unittest\n"
        "from pathlib import Path\n\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n"
        f"import {module}\n\n\n"
        f"class Test{fn.capitalize()}(unittest.TestCase):\n"
        f"    def test_{fn}_happy(self):\n"
        f"        self.assertEqual({module}.{fn}(1, 2), {expected})\n\n"
        f"    def test_{fn}_edge(self):\n"
        f"        self.assertEqual({module}.{fn}(0, 0), 0)\n\n"
        f"    def test_{fn}_error(self):\n"
        "        with self.assertRaises(TypeError):\n"
        f"            {module}.{fn}(None, None)\n\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n"
    )


def _make_repo(
    tmp: Path,
    *,
    implemented: bool = False,
    with_mul: bool = False,
    fmap_mutator=None,
    test_mutator=None,
    extra_files: dict[str, str] | None = None,
    fast_test_cmd=None,
    acceptance_tests=None,
) -> Path:
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "core.autocrlf", "false")
    (repo / ".gitattributes").write_text("* -text\n", encoding="utf-8")
    (repo / ".project").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / ".riglock" / "invariants").mkdir(parents=True, exist_ok=True)

    (repo / "app.py").write_text(APP_IMPL if implemented else APP_STUB, encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(_test_source("app", "add", 3), encoding="utf-8")

    skeleton_defaults: dict[str, str] = {"app.py": APP_STUB}
    features: dict[str, dict] = {
        "add": {
            "summary": "Integer addition",
            "risk_tier": "fast",
            "behavioral": True,
            "owned_files": ["app.py"],
            "prerequisites": [],
            "public_interfaces": ["def add(a: int, b: int) -> int"],
            "fast_test_cmd": fast_test_cmd if fast_test_cmd is not None else ["{PYTHON}", "-B", "tests/test_app.py"],
            "acceptance_tests": acceptance_tests if acceptance_tests is not None else ["tests/test_app.py"],
            "invariants": ["add returns the arithmetic sum"],
        }
    }
    if with_mul:
        (repo / "mul.py").write_text(MUL_STUB, encoding="utf-8")
        (repo / "tests" / "test_mul.py").write_text(_test_source("mul", "mul", 2), encoding="utf-8")
        skeleton_defaults["mul.py"] = MUL_STUB
        features["mul"] = {
            "summary": "Integer multiplication",
            "risk_tier": "fast",
            "behavioral": True,
            "owned_files": ["mul.py"],
            "prerequisites": ["add"],
            "public_interfaces": ["def mul(a: int, b: int) -> int"],
            "fast_test_cmd": ["{PYTHON}", "-B", "tests/test_mul.py"],
            "acceptance_tests": ["tests/test_mul.py"],
            "invariants": [],
        }

    fmap: dict = {
        "version": 1,
        "goal": "Expose deterministic integer arithmetic helpers.",
        "non_goals": ["No floating point math", "No CLI entrypoint"],
        "io_contract": {"inputs": ["int operands"], "outputs": ["int result"]},
        "unmeasured": ["performance under load"],
        "skeleton_defaults": skeleton_defaults,
        "skeleton_defaults_hash": _sha(_canonical(skeleton_defaults)),
        "features": features,
    }
    if fmap_mutator is not None:
        fmap = fmap_mutator(fmap) or fmap
    (repo / ".project" / "FEATURE_MAP.json").write_text(
        json.dumps(fmap, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (repo / ".project" / "RISK_POLICY.json").write_text(
        json.dumps({
            "max_files_changed": 30,
            "max_lines_changed": 800,
            "allow_new_tests_in_fast_path": True,
            "allow_existing_test_modification": True,
            "test_paths": ["tests/**"],
            "protected_paths": [".project/RISK_POLICY.json", ".project/VERIFY_COMMANDS.json"],
            "custom_diff_rules": [],
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
        json.dumps({"commands": [{"name": "unit", "cmd": "{PYTHON} -B tests/test_app.py"}]}, indent=2) + "\n",
        encoding="utf-8",
    )
    (repo / ".riglock" / "invariants" / "no-eval.json").write_text(
        json.dumps({
            "schema": "riglock-invariant-v1",
            "id": "no-eval",
            "description": "Never call eval",
            "rule_type": "forbidden_call",
            "pattern": "eval",
            "path_globs": ["*.py"],
            "red_example": "eval('1')\n",
            "green_example": "int('1')\n",
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    if test_mutator is not None:
        target = repo / "tests" / "test_app.py"
        target.write_text(test_mutator(target.read_text(encoding="utf-8")), encoding="utf-8")
    if extra_files:
        for rel, content in extra_files.items():
            dest = repo / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return repo


def _prepared_repo(tmp: Path, **kwargs) -> Path:
    repo = _make_repo(tmp, **kwargs)
    out = renderer.render_and_write(repo)
    assert out["status"] == "ok", out
    return repo


def _snapshot_state(repo: Path, *, feature: str = "add", paths: list[str] | None = None, **overrides) -> dict:
    state = {
        "task_id": "t1",
        "state": "approved",
        "strike_level": 0,
        "risk": "fast",
        "provider": "local",
        "role": "TIER_BUILD",
        "feature": feature,
        "paths": paths if paths is not None else ["app.py"],
        "worktree": str(repo),
        "repo_root": str(repo),
        "base_sha": "",
        "branch": "task/t1",
        "checks": [],
        "mutation": "SKIP",
        "mutation_reason": "",
        "same_error_loop": False,
        "last_failure_fingerprint": "",
    }
    state.update(overrides)
    return state


class TestItem5ContractAndSpecCompiler(unittest.TestCase):
    def test_contract_validation_accepts_complete_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), with_mul=True)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "pass", res["violations"])
            contract = res["contract"]
            self.assertEqual(contract["goal"], "Expose deterministic integer arithmetic helpers.")
            self.assertEqual(contract["non_goals"], ["No floating point math", "No CLI entrypoint"])
            self.assertNotIn("gotchas", contract)
            self.assertEqual(contract["skeleton_defaults_hash"], _sha(_canonical(contract["skeleton_defaults"])))
            self.assertEqual(
                contract["features"]["add"]["public_interfaces"],
                ["app.py:def add(a: int, b: int) -> int"],
            )
            self.assertEqual(contract["features"]["mul"]["prerequisites"], ["add"])

    def test_contract_rejects_gotchas_at_root_and_feature(self) -> None:
        def mutate(fmap: dict) -> dict:
            fmap["gotchas"] = ["root gotcha must not enter contract"]
            fmap["features"]["add"]["gotchas"] = ["feature gotcha must not enter contract"]
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "fail")
            codes = [v["rule_id"] for v in res["violations"]]
            self.assertIn("FEATURE_MAP_GOTCHAS_FORBIDDEN", codes)
            gotcha_violations = [v for v in res["violations"] if v["rule_id"] == "FEATURE_MAP_GOTCHAS_FORBIDDEN"]
            self.assertGreaterEqual(len(gotcha_violations), 2)

    def test_contract_rejects_missing_root_fields_and_bad_skeleton_hash(self) -> None:
        def mutate(fmap: dict) -> dict:
            fmap["goal"] = "  "
            fmap["non_goals"] = []
            fmap["io_contract"] = {}
            fmap["skeleton_defaults_hash"] = "0" * 64
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            codes = {v["rule_id"] for v in res["violations"]}
            self.assertEqual(res["status"], "fail")
            self.assertIn("CONTRACT_GOAL_MISSING", codes)
            self.assertIn("CONTRACT_NON_GOALS_INVALID", codes)
            self.assertIn("CONTRACT_IO_INVALID", codes)
            self.assertIn("CONTRACT_SKELETON_HASH_MISMATCH", codes)

        def missing(fmap: dict) -> dict:
            for key in ("goal", "non_goals", "io_contract", "skeleton_defaults", "skeleton_defaults_hash"):
                fmap.pop(key, None)
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=missing)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "fail")
            self.assertGreaterEqual(len(res["violations"]), 5)

    def test_contract_rejects_missing_prerequisites_and_public_interfaces(self) -> None:
        def mutate(fmap: dict) -> dict:
            fmap["features"]["add"].pop("prerequisites")
            fmap["features"]["add"].pop("public_interfaces")
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            codes = {v["rule_id"] for v in res["violations"]}
            self.assertEqual(res["status"], "fail")
            self.assertIn("FEATURE_PREREQUISITES_INVALID", codes)
            self.assertIn("FEATURE_PUBLIC_INTERFACES_MISSING", codes)

    def test_assertion_density_three_case_shape_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            report = spec_compiler.check_assertion_density(repo, "add", {
                "fast_test_cmd": ["{PYTHON}", "-B", "tests/test_app.py"],
                "acceptance_tests": ["tests/test_app.py"],
            })
            self.assertEqual(report["status"], "pass", report["issues"])
            for category in ("happy", "edge", "error"):
                self.assertTrue(report["cases"][category]["present"])
                self.assertGreaterEqual(report["cases"][category]["nontrivial_assertions"], 1)

    def test_assertion_density_rejects_missing_case(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                test_mutator=lambda src: src.replace("def test_add_edge", "def test_add_other"),
            )
            report = spec_compiler.check_assertion_density(repo, "add", {
                "acceptance_tests": ["tests/test_app.py"],
            })
            self.assertEqual(report["status"], "fail")
            self.assertFalse(report["cases"]["edge"]["present"])
            codes = [i["rule_id"] for i in report["issues"]]
            self.assertIn("ASSERTION_DENSITY_MISSING_CASE", codes)

    def test_assertion_density_rejects_trivial_assertions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                test_mutator=lambda src: src.replace(
                    "        self.assertEqual(app.add(1, 2), 3)",
                    "        assert True",
                ),
            )
            report = spec_compiler.check_assertion_density(repo, "add", {
                "acceptance_tests": ["tests/test_app.py"],
            })
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["cases"]["happy"]["nontrivial_assertions"], 0)
            codes = [i["rule_id"] for i in report["issues"]]
            self.assertIn("ASSERTION_DENSITY_TRIVIAL_ONLY", codes)

            repo2 = _prepared_repo(
                Path(td) / "second",
                test_mutator=lambda src: src.replace(
                    "        self.assertEqual(app.add(1, 2), 3)",
                    "        self.assertEqual(1, 1)",
                ),
            )
            report2 = spec_compiler.check_assertion_density(repo2, "add", {
                "acceptance_tests": ["tests/test_app.py"],
            })
            self.assertEqual(report2["status"], "fail")
            self.assertIn("ASSERTION_DENSITY_TRIVIAL_ONLY", [i["rule_id"] for i in report2["issues"]])

    def test_assertion_density_rejects_empty_test_body(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                test_mutator=lambda src: src.replace(
                    "        self.assertEqual(app.add(0, 0), 0)",
                    "        pass",
                ),
            )
            report = spec_compiler.check_assertion_density(repo, "add", {
                "acceptance_tests": ["tests/test_app.py"],
            })
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["cases"]["edge"]["nontrivial_assertions"], 0)
            self.assertIn("ASSERTION_DENSITY_TRIVIAL_ONLY", [i["rule_id"] for i in report["issues"]])

    def test_stub_precompile_generates_typed_not_implemented_stubs(self) -> None:
        result = spec_compiler.compile_python_stubs(["def add(a: int, b: int) -> int"])
        self.assertEqual(result["issues"], [])
        source = result["sources"]["<stub>"]
        self.assertIn("def add(a: int, b: int) -> int:", source)
        self.assertIn("raise NotImplementedError", source)
        compile(source, "<stub>", "exec")

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "pass", res["violations"])
            compiled = res["contract"]["skeleton"]
            self.assertIn("app.py", compiled)
            compile(compiled["app.py"], "app.py", "exec")
            self.assertIn("raise NotImplementedError", compiled["app.py"])

    def test_stub_precompile_rejects_untyped_or_invalid_signature(self) -> None:
        with self.assertRaises(ValueError):
            spec_compiler.parse_public_interface("def add(a, b) -> int")
        with self.assertRaises(ValueError):
            spec_compiler.parse_public_interface("def add(a: int, b: int)")
        with self.assertRaises(ValueError):
            spec_compiler.parse_public_interface("not a signature")
        with self.assertRaises(ValueError):
            spec_compiler.parse_public_interface("def _private(a: int) -> int")

        def mutate(fmap: dict) -> dict:
            fmap["features"]["add"]["public_interfaces"] = ["def add(a, b) -> int"]
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "fail")
            self.assertIn("PUBLIC_INTERFACE_INVALID", {v["rule_id"] for v in res["violations"]})

    def test_stub_precompile_rejects_skeleton_syntax_error(self) -> None:
        def mutate(fmap: dict) -> dict:
            fmap["skeleton_defaults"] = {"app.py": "def add(a: int, b: int) -> int\n    raise NotImplementedError\n"}
            fmap["skeleton_defaults_hash"] = _sha(_canonical(fmap["skeleton_defaults"]))
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "fail")
            self.assertIn("SKELETON_SYNTAX_ERROR", {v["rule_id"] for v in res["violations"]})

    def test_contract_rejects_skeleton_stub_signature_mismatch(self) -> None:
        mismatched = 'def add(x: str, y: str, z: int = 0) -> str:\n    raise NotImplementedError("add")\n'

        def mutate(fmap: dict) -> dict:
            fmap["skeleton_defaults"] = {"app.py": mismatched}
            fmap["skeleton_defaults_hash"] = _sha(_canonical(fmap["skeleton_defaults"]))
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "fail")
            self.assertIn("SKELETON_SIGNATURE_MISMATCH", {v["rule_id"] for v in res["violations"]})

    def test_contract_rejects_untyped_vararg_kwarg_in_skeleton(self) -> None:
        vararg_stub = 'def add(*args, **kwargs) -> int:\n    raise NotImplementedError("add")\n'

        def mutate(fmap: dict) -> dict:
            fmap["skeleton_defaults"] = {"app.py": vararg_stub}
            fmap["skeleton_defaults_hash"] = _sha(_canonical(fmap["skeleton_defaults"]))
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = spec_compiler.validate_closed_loop_contract(repo)
            rules = {v["rule_id"] for v in res["violations"]}
            self.assertEqual(res["status"], "fail")
            self.assertIn("SKELETON_SIGNATURE_MISMATCH", rules)
            self.assertIn("PUBLIC_INTERFACE_UNTYPED", rules)

    def test_red_check_rejects_missing_executable_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fast_test_cmd=["__riglock_nonexistent_test_runner_xyz__", "tests/test_app.py"],
                acceptance_tests=["tests/test_app.py"],
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=30.0)
            self.assertEqual(res["status"], "fail")
            rules = {v["rule_id"] for v in res["violations"]}
            self.assertIn("ACCEPTANCE_COMMAND_ERROR", rules)
            self.assertNotIn("ACCEPTANCE_NOT_RED", rules)
            self.assertFalse((repo / ".project" / "SNAPSHOT.json").exists())

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fast_test_cmd=["{PYTHON}", "-B", "-c", "import time; time.sleep(10)"],
                acceptance_tests=["tests/test_app.py"],
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=0.5)
            self.assertEqual(res["status"], "fail")
            rules = {v["rule_id"] for v in res["violations"]}
            self.assertIn("ACCEPTANCE_COMMAND_ERROR", rules)
            self.assertNotIn("ACCEPTANCE_NOT_RED", rules)

    def test_assertion_density_rejects_constant_tautology_variants(self) -> None:
        tautologies = (
            "assert 1 == 1",
            "assert not False",
            "self.assertTrue(1 == 1)",
            "self.assertTrue(2 + 2 == 4)",
            "self.assertIsNone(None)",
            "self.assertNotEqual(1, 2)",
        )
        for index, snippet in enumerate(tautologies):
            with self.subTest(snippet=snippet):
                with tempfile.TemporaryDirectory() as td:
                    repo = _prepared_repo(
                        Path(td) / f"taut_{index}",
                        test_mutator=lambda src, s=snippet: src.replace(
                            "        self.assertEqual(app.add(1, 2), 3)",
                            f"        {s}",
                        ),
                    )
                    report = spec_compiler.check_assertion_density(
                        repo, "add", {"acceptance_tests": ["tests/test_app.py"]}
                    )
                    self.assertEqual(report["status"], "fail", report)
                    self.assertEqual(report["cases"]["happy"]["nontrivial_assertions"], 0)
                    self.assertIn(
                        "ASSERTION_DENSITY_TRIVIAL_ONLY", [i["rule_id"] for i in report["issues"]]
                    )

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td) / "real",
                test_mutator=lambda src: src.replace(
                    "        self.assertEqual(app.add(1, 2), 3)",
                    "        self.assertNotEqual(app.add(1, 2), 0)",
                ),
            )
            report = spec_compiler.check_assertion_density(
                repo, "add", {"acceptance_tests": ["tests/test_app.py"]}
            )
            self.assertEqual(report["status"], "pass", report["issues"])
            self.assertGreaterEqual(report["cases"]["happy"]["nontrivial_assertions"], 1)

    def test_fast_feature_without_behavioral_flag_still_enforces_density_and_red(self) -> None:
        def drop_behavioral(fmap: dict) -> dict:
            fmap["features"]["add"].pop("behavioral", None)
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=drop_behavioral)
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "pass", res["violations"])
            self.assertTrue(res["contract"]["features"]["add"]["behavioral"])
            self.assertIn("add", res["density"])

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fmap_mutator=drop_behavioral,
                test_mutator=lambda src: src.replace("def test_add_edge", "def test_add_other"),
            )
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["status"], "fail")
            self.assertIn("ASSERTION_DENSITY_MISSING_CASE", {v["rule_id"] for v in res["violations"]})

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fmap_mutator=drop_behavioral,
                fast_test_cmd=["{PYTHON}", "-B", "-c", "print('already green')"],
                acceptance_tests=["tests/test_app.py"],
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=30.0)
            self.assertEqual(res["status"], "fail")
            self.assertIn("ACCEPTANCE_NOT_RED", {v["rule_id"] for v in res["violations"]})

    def test_constant_fold_pow_is_bounded(self) -> None:
        import ast as _ast

        def fold(expr: str):
            return proof._constant_fold(_ast.parse(expr, mode="eval").body)

        ok, value = fold("2 ** 10")
        self.assertTrue(ok)
        self.assertEqual(value, 1024)
        ok, value = fold("2 ** 64")
        self.assertTrue(ok)
        self.assertEqual(value, 2 ** 64)
        # Huge exponents must not be folded (DoS guard).
        self.assertEqual(fold("2 ** 100000"), (False, None))
        self.assertEqual(fold("(10 ** 7) ** 2"), (False, None))
        self.assertEqual(fold("2 ** -100000"), (False, None))
        # Tautology via an unbounded pow must not be treated as a constant tautology.
        tree = _ast.parse("assert 2 ** 100000 == 0")
        self.assertFalse(proof._is_trivial_py_assert(tree.body[0]))

    def test_fast_test_cmd_argv_array_and_no_shell_true(self) -> None:
        argv = spec_compiler.parse_fast_test_cmd(["{PYTHON}", "-B", "tests/test_app.py"])
        self.assertEqual(argv[1:], ["-B", "tests/test_app.py"])
        self.assertTrue(argv[0])
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            res = spec_compiler.validate_closed_loop_contract(repo)
            self.assertEqual(res["contract"]["features"]["add"]["fast_test_cmd"][1:], ["-B", "tests/test_app.py"])
        for rel in (
            "riglock/tasks/spec_compiler.py",
            "riglock/tasks/renderer.py",
            "riglock/tasks/snapshot.py",
            "riglock/tasks/prompt.py",
        ):
            src = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("shell=True", src, f"Found shell=True in {rel}")
            self.assertNotIn("shell = True", src, f"Found shell = True in {rel}")


class TestItem6Renderer(unittest.TestCase):
    def test_renderer_writes_exactly_six_docs_and_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            first = renderer.render_docs(repo)
            second = renderer.render_docs(repo)
            self.assertEqual(sorted(first), sorted(renderer.RENDERED_DOC_NAMES))
            self.assertEqual(len(first), 6)
            for name in renderer.RENDERED_DOC_NAMES:
                self.assertEqual(first[name], second[name], f"{name} not deterministic")
                self.assertNotIn(b"\r\n", first[name])
            for name in renderer.RENDERED_DOC_NAMES:
                self.assertTrue((repo / ".project" / name).is_file(), name)

    def test_renderer_docs_contain_contract_sections(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            docs = {name: text.decode("utf-8") for name, text in renderer.render_docs(repo).items()}
            project = docs["PROJECT.md"]
            self.assertIn("## 目标", project)
            self.assertIn("Expose deterministic integer arithmetic helpers.", project)
            self.assertIn("## 不做的事", project)
            self.assertIn("No CLI entrypoint", project)
            self.assertIn("## 输入输出", project)
            self.assertIn('"inputs"', project)
            self.assertIn("## 验收跑法", project)
            self.assertIn("tests/test_app.py", project)

            acceptance = docs["ACCEPTANCE.md"]
            self.assertIn("tests/test_app.py", acceptance)
            disk_hash = hashlib.sha256((repo / "tests" / "test_app.py").read_bytes()).hexdigest()
            self.assertIn(disk_hash, acceptance)
            self.assertIn("red", acceptance.lower())
            self.assertIn("{PYTHON}", acceptance)

            structure = docs["STRUCTURE.md"]
            self.assertIn("app.py", structure)
            self.assertIn("raise NotImplementedError", structure)

            interfaces = docs["INTERFACES.md"]
            self.assertIn("def add(a: int, b: int) -> int", interfaces)
            self.assertNotIn("raise NotImplementedError", interfaces)

            invariants = docs["INVARIANTS.md"]
            self.assertIn("no-eval", invariants)
            self.assertIn("Never call eval", invariants)
            self.assertEqual(len([ln for ln in invariants.splitlines() if ln.startswith("- `no-eval`")]), 1)

            proof = docs["PROOF.md"]
            self.assertIn("## 已证明", proof)
            self.assertIn("## 未完成", proof)
            self.assertIn("## 未测量", proof)
            self.assertIn("performance under load", proof)

    def test_renderer_check_passes_then_fails_on_one_byte_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            ok = renderer.check_docs(repo)
            self.assertEqual(ok["status"], "pass")
            self.assertEqual(ok["drift"], [])

            target = repo / ".project" / "PROJECT.md"
            original = target.read_bytes()
            target.write_bytes(original + b" ")
            drifted = renderer.check_docs(repo)
            self.assertEqual(drifted["status"], "fail")
            self.assertEqual([d["file"] for d in drifted["drift"]], ["PROJECT.md"])
            self.assertEqual(drifted["drift"][0]["reason"], "byte_diff")
            self.assertNotEqual(
                drifted["files"]["PROJECT.md"]["expected_sha256"],
                drifted["files"]["PROJECT.md"]["actual_sha256"],
            )
            target.write_bytes(original)
            self.assertEqual(renderer.check_docs(repo)["status"], "pass")

            (repo / ".project" / "PROOF.md").unlink()
            missing = renderer.check_docs(repo)
            self.assertEqual(missing["status"], "fail")
            self.assertEqual(missing["drift"][0]["file"], "PROOF.md")
            self.assertEqual(missing["drift"][0]["reason"], "missing")

    def test_renderer_cli_render_and_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_repo(Path(td))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["render", "--repo", str(repo), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(sorted(payload["files"]), sorted(renderer.RENDERED_DOC_NAMES))

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["render", "--repo", str(repo), "--check", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["status"], "pass")

            (repo / ".project" / "INTERFACES.md").write_bytes(
                (repo / ".project" / "INTERFACES.md").read_bytes() + b"\n"
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["render", "--repo", str(repo), "--check", "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "fail")
            self.assertEqual(payload["drift"][0]["file"], "INTERFACES.md")

            # Custom --out-dir renders and checks independently.
            custom_dir = repo.parent / "custom_docs"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["render", "--repo", str(repo), "--out-dir", str(custom_dir), "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            for name in renderer.RENDERED_DOC_NAMES:
                self.assertTrue((custom_dir / name).is_file(), name)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "render", "--repo", str(repo), "--out-dir", str(custom_dir), "--check", "--json"
                ])
            self.assertEqual(rc, 0, buf.getvalue())

    def test_gate_fails_on_rendered_docs_one_byte_drift_when_snapshot_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-drift", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                self.assertTrue((wt / ".project" / "SNAPSHOT.json").is_file())

                doc = wt / ".project" / "PROJECT.md"
                original = doc.read_bytes()
                doc.write_bytes(original + b"x")
                _git(wt, "add", ".project/PROJECT.md")
                _git(wt, "commit", "-m", "one byte doc drift")

                res = mgr.gate("t-drift", dispatch_id="d1")
                self.assertEqual(res["status"], "fail")
                checks = mgr.load("t-drift")["checks"]
                drift_checks = [c for c in checks if c["name"] == "rendered_docs"]
                self.assertEqual(len(drift_checks), 1, checks)
                self.assertNotEqual(drift_checks[0]["exit_code"], 0)
                self.assertIn("PROJECT.md", drift_checks[0]["tail"])

                doc.write_bytes(original)
                _git(wt, "add", ".project/PROJECT.md")
                _git(wt, "commit", "-m", "restore rendered doc")
                res2 = mgr.gate("t-drift", dispatch_id="d1")
                self.assertNotEqual(res2.get("status"), "fail", res2)
                self.assertNotIn("rendered_docs", [c["name"] for c in res2.get("checks", [])])
            finally:
                git_gate.WORKTREE_ROOT = old_attr


    def test_gate_fails_on_public_signature_drift_after_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-sig", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                fmap_path = wt / ".project" / "FEATURE_MAP.json"
                fmap = json.loads(fmap_path.read_text(encoding="utf-8"))
                fmap["features"]["add"]["public_interfaces"] = ["def add(a: int, b: int, c: int) -> int"]
                fmap_path.write_text(
                    json.dumps(fmap, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                renderer.render_and_write(wt)
                _git(wt, "add", ".")
                _git(wt, "commit", "-m", "signature drift after confirmation")

                res = mgr.gate("t-sig", dispatch_id="d1")
                self.assertEqual(res["status"], "fail")
                names = [c["name"] for c in mgr.load("t-sig")["checks"]]
                self.assertIn("snapshot_contract_lock", names)
            finally:
                git_gate.WORKTREE_ROOT = old_attr


    def test_gate_fails_on_post_confirm_optional_param_signature_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-opt", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                (wt / "app.py").write_text(
                    "def add(a: int, b: int, extra: int = 0) -> int:\n    return a + b + extra\n",
                    encoding="utf-8",
                )
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "add optional defaulted param")

                res = mgr.gate("t-opt", dispatch_id="d1")
                self.assertEqual(res["status"], "fail")
                self.assertIn(
                    "public_signature_lock", [c["name"] for c in res.get("checks") or []]
                )
                state = mgr.load("t-opt")
                checks = {c["name"]: c["exit_code"] for c in state["checks"]}
                self.assertNotEqual(checks.get("public_signature_lock", 0), 0, checks)
                self.assertTrue(state.get("snapshot_integrity_passed"))
                self.assertTrue(state.get("rendered_docs_passed"))
                self.assertFalse(state.get("public_signatures_passed"))
                self.assertIn("add", " ".join(c["tail"] for c in state["checks"] if c["name"] == "public_signature_lock"))

                # Exact locked signature passes again (strike_1 allows the same author dispatch).
                (wt / "app.py").write_text(APP_IMPL, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "restore exact signature")
                res2 = mgr.gate("t-opt", dispatch_id="d1")
                self.assertNotEqual(res2.get("status"), "fail", res2)
                self.assertEqual(res2.get("state"), "ready_to_merge")
            finally:
                git_gate.WORKTREE_ROOT = old_attr

    def test_merge_refuses_public_signature_drift_after_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")
            main_before = _git(repo, "rev-parse", "HEAD")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-merge", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                (wt / "app.py").write_text(
                    "def add(a: int, b: int) -> int:\n    return a + b  # benign\n",
                    encoding="utf-8",
                )
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "exact signature")
                gated = mgr.gate("t-merge", dispatch_id="d1")
                self.assertNotEqual(gated.get("status"), "fail", gated)
                self.assertEqual(gated.get("state"), "ready_to_merge")

                # Simulate a state-file bypass: drift the signature, then keep ready_to_merge with new head_sha.
                (wt / "app.py").write_text(
                    "def add(a: int, b: int, extra: int = 0) -> int:\n    return a + b + extra\n",
                    encoding="utf-8",
                )
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "signature drift after gate")
                state = mgr.load("t-merge")
                state["head_sha"] = _git(wt, "rev-parse", "HEAD")
                state["main_sha"] = main_before
                mgr.save(state)

                with self.assertRaises(TaskError) as ctx:
                    mgr.merge("t-merge")
                self.assertEqual(ctx.exception.code, "SNAPSHOT_LOCK_VIOLATION")
                self.assertEqual(_git(repo, "rev-parse", "HEAD"), main_before)
            finally:
                git_gate.WORKTREE_ROOT = old_attr

    def test_renderer_and_gate_tolerate_crlf_checkout_but_detect_content_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-crlf", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                # Simulate a Windows core.autocrlf=true checkout: every contract doc/map is CRLF.
                for rel in (*renderer.RENDERED_DOC_NAMES, "FEATURE_MAP.json"):
                    target = wt / ".project" / rel
                    target.write_bytes(target.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
                self.assertEqual(renderer.check_docs(wt)["status"], "pass")

                doc = wt / ".project" / "PROJECT.md"
                crlf_original = doc.read_bytes()
                self.assertIn(b"\r\n", crlf_original)
                doc.write_bytes(bytes([crlf_original[0] ^ 0x01]) + crlf_original[1:])
                self.assertEqual(renderer.check_docs(wt)["status"], "fail")
                doc.write_bytes(crlf_original)
                self.assertEqual(renderer.check_docs(wt)["status"], "pass")

                _git(wt, "add", ".project")
                _git(wt, "commit", "-m", "crlf checkout of contract docs")
                gated = mgr.gate("t-crlf", dispatch_id="d1")
                self.assertNotEqual(gated.get("status"), "fail", gated)
                self.assertEqual(gated.get("state"), "ready_to_merge")
                state = mgr.load("t-crlf")
                self.assertTrue(state.get("rendered_docs_passed"))
                self.assertNotIn("snapshot_contract_lock", [c["name"] for c in state.get("checks", [])])
            finally:
                git_gate.WORKTREE_ROOT = old_attr


    def test_public_signature_lock_rejects_shadowing_and_rebinding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            snap = confirm["snapshot"]
            app = repo / "app.py"
            exact = APP_IMPL

            self.assertEqual(spec_compiler.verify_public_signature_lock(repo, snap)["status"], "pass")

            duplicate = (
                "def add(a: int, b: int) -> int:\n"
                "    raise NotImplementedError('shadowed')\n\n\n"
                "def add(a: int, b: int, extra: int = 0) -> int:\n"
                "    return a + b + extra\n"
            )
            reassign = (
                "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                "add = lambda a, b, extra=0: a + b + extra\n"
            )
            variants = {
                "duplicate_def": (duplicate, "PUBLIC_SIGNATURE_DUPLICATE"),
                "top_level_reassign": (reassign, "PUBLIC_SIGNATURE_REBOUND"),
                "augassign": ("def add(a: int, b: int) -> int:\n    return a + b\n\nadd += 1\n", "PUBLIC_SIGNATURE_REBOUND"),
                "ann_assign": ("def add(a: int, b: int) -> int:\n    return a + b\n\nadd: object = 123\n", "PUBLIC_SIGNATURE_REBOUND"),
                "class_shadow": ("def add(a: int, b: int) -> int:\n    return a + b\n\nclass add:  # noqa\n    pass\n", "PUBLIC_SIGNATURE_REBOUND"),
                "import_shadow": ("def add(a: int, b: int) -> int:\n    return a + b\n\nfrom math import add\n", "PUBLIC_SIGNATURE_REBOUND"),
                "delete_symbol": ("def add(a: int, b: int) -> int:\n    return a + b\n\ndel add\n", "PUBLIC_SIGNATURE_REBOUND"),
                "if_block_def_shadow": (
                    "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                    "if True:\n    def add(a: int, b: int, extra: int = 0) -> int:\n        return a + b + extra\n",
                    "PUBLIC_SIGNATURE_DUPLICATE",
                ),
                "try_block_def_shadow": (
                    "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                    "try:\n    def add(a: int, b: int, extra: int = 0) -> int:\n        return a + b + extra\n"
                    "except Exception:\n    pass\n",
                    "PUBLIC_SIGNATURE_DUPLICATE",
                ),
            }
            for label, (source, expected_rule) in variants.items():
                with self.subTest(variant=label):
                    app.write_text(source, encoding="utf-8")
                    res = spec_compiler.verify_public_signature_lock(repo, snap)
                    self.assertEqual(res["status"], "fail", label)
                    rules = {v["rule_id"] for v in res["violations"]}
                    self.assertIn(expected_rule, rules, f"{label}: {rules}")
                    if label == "duplicate_def":
                        self.assertIn("PUBLIC_SIGNATURE_DRIFT", rules)

            app.write_text(exact, encoding="utf-8")
            self.assertEqual(spec_compiler.verify_public_signature_lock(repo, snap)["status"], "pass")

    def test_gate_and_merge_block_duplicate_def_shadowing(self) -> None:
        duplicate = (
            "def add(a: int, b: int) -> int:\n"
            "    raise NotImplementedError('shadowed')\n\n\n"
            "def add(a: int, b: int, extra: int = 0) -> int:\n"
            "    return a + b + extra\n"
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-dup", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                (wt / "app.py").write_text(duplicate, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "duplicate def shadowing")

                res = mgr.gate("t-dup", dispatch_id="d1")
                self.assertEqual(res["status"], "fail")
                self.assertIn(
                    "public_signature_lock", [c["name"] for c in res.get("checks") or []]
                )
                state = mgr.load("t-dup")
                checks = {c["name"]: c["exit_code"] for c in state["checks"]}
                self.assertNotEqual(checks.get("public_signature_lock", 0), 0, checks)
                self.assertFalse(state.get("public_signatures_passed"))
                tail = "\n".join(c["tail"] for c in state["checks"] if c["name"] == "public_signature_lock")
                self.assertIn("add", tail)

                # Simulate a gate bypass: clean gate, then duplicate-def drift with synced head_sha.
                (wt / "app.py").write_text(APP_IMPL, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "restore exact signature")
                gated = mgr.gate("t-dup", dispatch_id="d1")
                self.assertNotEqual(gated.get("status"), "fail", gated)
                self.assertEqual(gated.get("state"), "ready_to_merge")
                main_before = _git(repo, "rev-parse", "HEAD")

                (wt / "app.py").write_text(duplicate, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "duplicate def after gate")
                st = mgr.load("t-dup")
                st["head_sha"] = _git(wt, "rev-parse", "HEAD")
                st["main_sha"] = main_before
                mgr.save(st)
                with self.assertRaises(TaskError) as ctx:
                    mgr.merge("t-dup")
                self.assertEqual(ctx.exception.code, "SNAPSHOT_LOCK_VIOLATION")
                self.assertEqual(_git(repo, "rev-parse", "HEAD"), main_before)
            finally:
                git_gate.WORKTREE_ROOT = old_attr

    def test_gate_and_merge_block_control_flow_nested_def_shadowing(self) -> None:
        if_shadow = (
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "if True:\n    def add(a: int, b: int, extra: int = 0) -> int:\n        return a + b + extra\n"
        )
        try_shadow = (
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "try:\n    def add(a: int, b: int, extra: int = 0) -> int:\n        return a + b + extra\n"
            "except Exception:\n    pass\n"
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _prepared_repo(tmp, implemented=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "confirm contract")

            old_attr = git_gate.WORKTREE_ROOT
            git_gate.WORKTREE_ROOT = tmp / "worktrees"
            try:
                mgr = TaskManager(repo, state_root=tmp / "state", hmac_key_file=tmp / "secrets" / "hmac.key")
                init = mgr.init("t-nested", paths=["app.py"], author_dispatch_id="d1", feature="add")
                wt = Path(init["worktree"])
                (wt / "app.py").write_text(if_shadow, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "if-block nested def shadowing")

                res = mgr.gate("t-nested", dispatch_id="d1")
                self.assertEqual(res["status"], "fail")
                self.assertIn(
                    "public_signature_lock", [c["name"] for c in res.get("checks") or []]
                )
                state = mgr.load("t-nested")
                self.assertFalse(state.get("public_signatures_passed"))
                tail = "\n".join(
                    c["tail"] for c in state["checks"] if c["name"] == "public_signature_lock"
                )
                self.assertIn("PUBLIC_SIGNATURE_DUPLICATE", tail)
                self.assertIn("add", tail)

                # Simulate a gate bypass with a try-block nested def and pinned head_sha.
                (wt / "app.py").write_text(APP_IMPL, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "restore exact signature")
                gated = mgr.gate("t-nested", dispatch_id="d1")
                self.assertNotEqual(gated.get("status"), "fail", gated)
                self.assertEqual(gated.get("state"), "ready_to_merge")
                main_before = _git(repo, "rev-parse", "HEAD")

                (wt / "app.py").write_text(try_shadow, encoding="utf-8")
                _git(wt, "add", "app.py")
                _git(wt, "commit", "-m", "try-block nested def after gate")
                st = mgr.load("t-nested")
                st["head_sha"] = _git(wt, "rev-parse", "HEAD")
                st["main_sha"] = main_before
                mgr.save(st)
                with self.assertRaises(TaskError) as ctx:
                    mgr.merge("t-nested")
                self.assertEqual(ctx.exception.code, "SNAPSHOT_LOCK_VIOLATION")
                self.assertIn("PUBLIC_SIGNATURE_DUPLICATE", json.dumps(ctx.exception.extra or {}))
                self.assertEqual(_git(repo, "rev-parse", "HEAD"), main_before)
            finally:
                git_gate.WORKTREE_ROOT = old_attr

    def test_renderer_rejects_mixed_lf_crlf_but_accepts_uniform_crlf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            target = repo / ".project" / "ACCEPTANCE.md"
            lf = target.read_bytes()
            self.assertNotIn(b"\r\n", lf)

            # Single CRLF line among LF lines is mixed and must fail.
            mixed = lf.replace(b"\n", b"\r\n", 1)
            self.assertIn(b"\r\n", mixed)
            target.write_bytes(mixed)
            res = renderer.check_docs(repo)
            self.assertEqual(res["status"], "fail")
            self.assertEqual([d["file"] for d in res["drift"]], ["ACCEPTANCE.md"])
            self.assertFalse(res["files"]["ACCEPTANCE.md"]["eol_normalized"])

            # A lone CR (CR-only line endings) is not a valid checkout either.
            target.write_bytes(lf.replace(b"\n", b"\r"))
            self.assertEqual(renderer.check_docs(repo)["status"], "fail")

            # Uniform CRLF is the only tolerated translation.
            target.write_bytes(lf.replace(b"\n", b"\r\n"))
            res = renderer.check_docs(repo)
            self.assertEqual(res["status"], "pass", res)
            self.assertTrue(res["files"]["ACCEPTANCE.md"]["eol_normalized"])

            # Any content byte difference in a uniform CRLF file still fails.
            uniform = lf.replace(b"\n", b"\r\n")
            target.write_bytes(bytes([uniform[0] ^ 0x01]) + uniform[1:])
            self.assertEqual(renderer.check_docs(repo)["status"], "fail")
            target.write_bytes(lf)
            self.assertEqual(renderer.check_docs(repo)["status"], "pass")


class TestItem7Prompt(unittest.TestCase):
    def test_dependency_signature_once(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.py").write_text("import b", encoding="utf-8")
            (repo / "b.py").write_text("def neighbor(): pass", encoding="utf-8")
            pack = assemble_prompt_pack(_snapshot_state(repo, paths=["a.py"]), include_diff=False)
            self.assertEqual(pack["prompt"].count("def neighbor("), 1)
            self.assertEqual(pack["sliced_skeleton_files"], ["b.py"])

    def test_byte_cap_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for name in ("a.py", "b.py"):
                (repo / name).write_text("value = '中文'", encoding="utf-8")
            state = _snapshot_state(repo, paths=["a.py", "b.py"])
            for role in ("build", "verify"):
                full = assemble_prompt_pack(state, role=role, include_diff=False)["prompt"]
                cut = len(full[:full.index("#### `b.py`")].encode()) + len("\n... [truncated to byte cap]")
                for cap, files in [(20, []), (cut, ["a.py"])]:
                    pack = assemble_prompt_pack(state, max_bytes=cap, role=role, include_diff=False)
                    self.assertEqual(pack["target_files"], files)
                    self.assertFalse(pack["sliced_skeleton_files"] or pack["related_tests"])
                    self.assertLessEqual(pack["prompt_bytes"], cap)
                    self.assertEqual(pack["immutable_prefix_sha256"],
                                     hashlib.sha256(pack["prompt"].split(PER_FEATURE_DELTA_MARKER)[0].encode()).hexdigest())

    def test_prompt_refuses_rendered_docs_prd_and_skill_prose(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sentinels = {rel: f"SENTINEL_SECRET_{index}_DO_NOT_LEAK" for index, rel in enumerate(SENTINEL_PATHS)}
            repo = _prepared_repo(Path(td), extra_files=sentinels)
            state = _snapshot_state(repo, paths=["app.py", *SENTINEL_PATHS])
            pack = assemble_prompt_pack(state, goal="Refactor add", max_tokens=4000)
            text = pack["prompt"]
            for rel, sentinel in sentinels.items():
                self.assertNotIn(sentinel, text, f"Refused path content leaked: {rel}")
                self.assertIn(rel, pack["skipped_unsafe_paths"], f"{rel} not recorded as refused")
            self.assertIn("app.py", text)

    def test_prompt_records_missing_refused_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            state = _snapshot_state(
                repo, paths=["app.py", "nonexistent/PRD.md", "missing/CLAUDE.md"]
            )
            pack = assemble_prompt_pack(state, goal="Refactor add", max_tokens=4000)
            self.assertIn("nonexistent/PRD.md", pack["skipped_unsafe_paths"])
            self.assertIn("missing/CLAUDE.md", pack["skipped_unsafe_paths"])
            self.assertIn("app.py", pack["prompt"])

    def test_prompt_immutable_prefix_byte_identical_across_features(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), with_mul=True)
            confirm = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(confirm["status"], "pass", confirm.get("violations"))

            add_pack = assemble_prompt_pack(
                _snapshot_state(repo, feature="add", paths=["app.py"], task_id="t-add"),
                goal="Implement add",
                max_tokens=4000,
            )
            mul_pack = assemble_prompt_pack(
                _snapshot_state(repo, feature="mul", paths=["mul.py"], task_id="t-mul", goal="different"),
                goal="Implement mul",
                max_tokens=4000,
            )
            add_prefix, add_delta = add_pack["prompt"].split(PER_FEATURE_DELTA_MARKER, 1)
            mul_prefix, mul_delta = mul_pack["prompt"].split(PER_FEATURE_DELTA_MARKER, 1)
            self.assertEqual(add_prefix.encode("utf-8"), mul_prefix.encode("utf-8"))
            self.assertEqual(
                add_pack["immutable_prefix_sha256"],
                mul_pack["immutable_prefix_sha256"],
            )
            self.assertNotEqual(add_delta, mul_delta)
            self.assertIn("def add(a: int, b: int) -> int", add_prefix)
            self.assertIn("def mul(a: int, b: int) -> int", add_prefix)
            self.assertIn("Skeleton Constraints", add_prefix)
            self.assertIn("tests/test_app.py", add_delta)
            self.assertIn("tests/test_mul.py", mul_delta)

    def test_prompt_prefix_has_no_timestamps_or_random_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), with_mul=True)
            snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            p1 = assemble_prompt_pack(
                _snapshot_state(repo, feature="add", task_id="t-one"), goal="g1", max_tokens=4000
            )
            p2 = assemble_prompt_pack(
                _snapshot_state(repo, feature="mul", paths=["mul.py"], task_id="t-two"),
                goal="g2",
                max_tokens=4000,
            )
            prefix1 = p1["prompt"].split(PER_FEATURE_DELTA_MARKER, 1)[0]
            prefix2 = p2["prompt"].split(PER_FEATURE_DELTA_MARKER, 1)[0]
            self.assertEqual(prefix1, prefix2)
            self.assertIsNone(re.search(r"\d{4}-\d{2}-\d{2}", prefix1))
            self.assertNotIn("disp_", prefix1)
            self.assertNotIn("t-one", prefix1)
            self.assertNotIn("t-two", prefix1)

    def test_prompt_hard_byte_and_token_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), with_mul=True)
            state = _snapshot_state(repo, paths=["app.py", "mul.py"])
            capped = assemble_prompt_pack(state, goal="Cap test", max_tokens=4000, max_bytes=600)
            self.assertLessEqual(len(capped["prompt"].encode("utf-8")), 600)
            self.assertEqual(capped["max_bytes"], 600)
            self.assertEqual(capped["prompt_bytes"], len(capped["prompt"].encode("utf-8")))

            token_capped = assemble_prompt_pack(state, goal="Cap test", max_tokens=200)
            self.assertLessEqual(estimate_tokens(token_capped["prompt"]), 200)
            self.assertLessEqual(len(token_capped["prompt"].encode("utf-8")), 800)

            parser_out = cli.build_parser().parse_args(["task", "prompt", "t1", "--max-bytes", "1234"])
            self.assertEqual(parser_out.max_bytes, 1234)

    def test_prompt_shot2_has_failure_location_and_minimal_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            base = _git(repo, "rev-parse", "HEAD")
            (repo / "app.py").write_text(APP_STUB + "\n# shot 2 edit\n", encoding="utf-8")
            long_tail = "\n".join(f"line {i}: failure detail" for i in range(40))
            state = _snapshot_state(
                repo,
                base_sha=base,
                strike_level=2,
                state="strike_2",
                checks=[{"name": "unit", "cmd": "tests", "exit_code": 1, "tail": long_tail}],
            )
            pack = assemble_prompt_pack(state, goal="Fix add", max_tokens=4000)
            text = pack["prompt"]
            self.assertIn("### Failure Location", text)
            self.assertIn("### Minimal Diff From Shot 1", text)
            self.assertIn("app.py", text)
            location_block = text.split("### Failure Location", 1)[1].split("### ", 1)[0]
            fenced = location_block.split("```", 2)
            self.assertEqual(len(fenced), 3, location_block)
            # First line is the fence language tag (``text``).
            lines = [ln for ln in fenced[1].splitlines()[1:] if ln.strip()]
            self.assertLessEqual(len(lines), 15)
            self.assertLessEqual(len(text.splitlines()), 400)

            shot1 = assemble_prompt_pack(_snapshot_state(repo, base_sha=base), goal="Fix add", max_tokens=4000)
            self.assertNotIn("### Minimal Diff From Shot 1", shot1["prompt"])
            self.assertIn("(no failure recorded)", shot1["prompt"])
            self.assertNotIn("line 0: failure detail", shot1["prompt"])

    def test_prompt_deduplicates_last_non_empty_failure_tail_when_trailing_check_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            base = _git(repo, "rev-parse", "HEAD")
            state_two = _snapshot_state(
                repo,
                base_sha=base,
                strike_level=1,
                state="strike_1",
                checks=[
                    {"name": "unit", "cmd": "tests", "exit_code": 1, "tail": "AssertionError: boom1"},
                    {"name": "lint", "cmd": "lint", "exit_code": 2, "tail": ""},
                ],
            )
            text_two = assemble_prompt_pack(state_two, goal="Fix add", max_tokens=4000)["prompt"]
            self.assertEqual(text_two.count("AssertionError: boom1"), 1)
            self.assertIn("### Failing check: `lint` (exit=2)", text_two)

            state_three = _snapshot_state(
                repo,
                base_sha=base,
                strike_level=1,
                state="strike_1",
                checks=[
                    {"name": "unit", "cmd": "tests", "exit_code": 1, "tail": "AssertionError: earlier_0"},
                    {"name": "typecheck", "cmd": "mypy", "exit_code": 1, "tail": "AssertionError: last_non_empty_1"},
                    {"name": "lint", "cmd": "lint", "exit_code": 2, "tail": "   \n  "},
                ],
            )
            text_three = assemble_prompt_pack(state_three, goal="Fix add", max_tokens=4000)["prompt"]
            self.assertEqual(text_three.count("AssertionError: earlier_0"), 1)
            self.assertEqual(text_three.count("AssertionError: last_non_empty_1"), 1)
            location_block = text_three.split("### Failure Location", 1)[1].split("### ", 1)[0]
            self.assertIn("AssertionError: last_non_empty_1", location_block)


def _publish_snapshot(repo, target, barrier, results):
    from unittest.mock import patch

    publish = snapshot.os.link
    replace = snapshot.os.replace
    resolved_target = Path(target).resolve()

    def synchronized(fn):
        def write(src, dst):
            if Path(dst).resolve() == resolved_target:
                barrier.wait(timeout=30)
            return fn(src, dst)
        return write

    with patch.object(snapshot.os, "link", synchronized(publish)), patch.object(
        snapshot.os, "replace", synchronized(replace)
    ):
        result = snapshot.build_confirmation_snapshot(repo, out_path=target)
        results.put((result["code"], result.get("snapshot_sha256")))


class TestItem8SnapshotConfirm(unittest.TestCase):
    def test_concurrent_publish(self):
        ctx = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            first = _prepared_repo(root / "a")
            other = _prepared_repo(root / "b")
            path = other / ".project/FEATURE_MAP.json"
            contract = json.loads(path.read_text(encoding="utf-8"))
            contract["goal"] = "A different confirmation contract."
            path.write_text(json.dumps(contract), encoding="utf-8")
            renderer.render_and_write(other)
            for second, expected in [(first, "SNAPSHOT_UNCHANGED"), (other, "SNAPSHOT_IMMUTABLE")]:
                with self.subTest(expected=expected):
                    target = root / (expected + ".json")
                    barrier, results = ctx.Barrier(2), ctx.Queue()
                    workers = [ctx.Process(target=_publish_snapshot, args=(r, target, barrier, results))
                               for r in (first, second)]
                    for worker in workers:
                        worker.start()
                    for worker in workers:
                        worker.join(45)
                        self.assertEqual(worker.exitcode, 0)
                    rows = [results.get(timeout=5) for _ in workers]
                    self.assertCountEqual([code for code, _ in rows], ["CONFIRMED", expected])
                    self.assertEqual(snapshot.verify_snapshot_file(target)["snapshot_sha256"], dict(rows)["CONFIRMED"])
                    self.assertFalse(list(root.glob("*.tmp")))


    def test_confirm_writes_immutable_snapshot_with_hashes_and_confirmation_view(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "pass", res.get("violations"))
            snap_path = repo / ".project" / "SNAPSHOT.json"
            self.assertEqual(Path(res["snapshot_path"]).resolve(), snap_path.resolve())
            self.assertTrue(snap_path.is_file())
            snap = json.loads(snap_path.read_text(encoding="utf-8"))
            self.assertEqual(snap["schema"], "riglock-snapshot-v1")
            self.assertEqual(snap["snapshot_sha256"], snapshot.snapshot_sha256(snap))
            self.assertEqual(snap["snapshot_sha256"], res["snapshot_sha256"])

            self.assertEqual(snap["feature_map"]["path"], ".project/FEATURE_MAP.json")
            self.assertEqual(
                snap["feature_map"]["sha256"],
                hashlib.sha256((repo / ".project" / "FEATURE_MAP.json").read_bytes()).hexdigest(),
            )
            expected_test_sha = hashlib.sha256((repo / "tests" / "test_app.py").read_bytes()).hexdigest()
            self.assertEqual(snap["acceptance"]["add"]["files"], {"tests/test_app.py": expected_test_sha})
            self.assertEqual(snap["public_interfaces"], {"add": ["app.py:def add(a: int, b: int) -> int"]})
            self.assertEqual(snap["skeleton_defaults"], {"app.py": APP_STUB})
            self.assertEqual(snap["skeleton_defaults_hash"], _sha(_canonical({"app.py": APP_STUB})))
            for name in renderer.RENDERED_DOC_NAMES:
                self.assertIn(name, snap["rendered_docs"])
                self.assertEqual(
                    snap["rendered_docs"][name]["sha256"],
                    hashlib.sha256((repo / ".project" / name).read_bytes()).hexdigest(),
                )
            self.assertTrue(snap["red_baseline"]["add"]["red"])
            self.assertNotEqual(snap["red_baseline"]["add"]["exit_code"], 0)

            view = snap["confirmation_view"]
            self.assertEqual(
                sorted(view),
                ["automatic_defaults", "proven_behaviors", "questions_closed_after_confirmation"],
            )
            self.assertTrue(view["proven_behaviors"])
            self.assertTrue(view["automatic_defaults"])
            self.assertTrue(view["questions_closed_after_confirmation"])

    def test_confirm_rejects_missing_three_case_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                test_mutator=lambda src: src.replace("def test_add_error", "def test_add_other"),
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "fail")
            codes = {v["rule_id"] for v in res["violations"]}
            self.assertIn("ASSERTION_DENSITY_MISSING_CASE", codes)
            self.assertFalse((repo / ".project" / "SNAPSHOT.json").exists())

    def test_confirm_rejects_trivial_assertions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                test_mutator=lambda src: src.replace(
                    "        self.assertEqual(app.add(1, 2), 3)",
                    "        self.assertEqual(1, 1)",
                ),
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "fail")
            self.assertIn("ASSERTION_DENSITY_TRIVIAL_ONLY", {v["rule_id"] for v in res["violations"]})
            self.assertFalse((repo / ".project" / "SNAPSHOT.json").exists())

    def test_confirm_rejects_overlapping_owned_files_without_prerequisites(self) -> None:
        def mutate(fmap: dict) -> dict:
            fmap["skeleton_defaults"]["extra.py"] = 'def add2(a: int, b: int) -> int:\n    raise NotImplementedError("add2")\n'
            fmap["skeleton_defaults_hash"] = _sha(_canonical(fmap["skeleton_defaults"]))
            fmap["features"]["add2"] = {
                "summary": "Second addition helper",
                "risk_tier": "fast",
                "behavioral": True,
                "owned_files": ["app.py"],
                "prerequisites": [],
                "public_interfaces": ["def add2(a: int, b: int) -> int"],
                "fast_test_cmd": ["{PYTHON}", "-B", "tests/test_second.py"],
                "acceptance_tests": ["tests/test_second.py"],
                "invariants": [],
            }
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fmap_mutator=mutate,
                extra_files={"tests/test_second.py": _test_source("app", "add2", 3)},
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "fail")
            self.assertIn("OWNED_FILES_OVERLAP_UNORDERED", {v["rule_id"] for v in res["violations"]})

        def ordered(fmap: dict) -> dict:
            mutate(fmap)
            fmap["features"]["add2"]["prerequisites"] = ["add"]
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fmap_mutator=ordered,
                extra_files={"tests/test_second.py": _test_source("app", "add2", 3)},
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "pass", res.get("violations"))

    def test_confirm_rejects_gotchas(self) -> None:
        def mutate(fmap: dict) -> dict:
            fmap["features"]["add"]["gotchas"] = ["watch out"]
            return fmap

        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td), fmap_mutator=mutate)
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "fail")
            self.assertIn("FEATURE_MAP_GOTCHAS_FORBIDDEN", {v["rule_id"] for v in res["violations"]})

    def test_confirm_rejects_green_acceptance_command_against_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(
                Path(td),
                fast_test_cmd=["{PYTHON}", "-B", "-c", "print('already green')"],
                acceptance_tests=["tests/test_app.py"],
            )
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "fail")
            self.assertIn("ACCEPTANCE_NOT_RED", {v["rule_id"] for v in res["violations"]})

    def test_confirm_rejects_rendered_docs_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            target = repo / ".project" / "ACCEPTANCE.md"
            target.write_bytes(target.read_bytes() + b"!")
            res = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(res["status"], "fail")
            self.assertIn("RENDERED_DOCS_DRIFT", {v["rule_id"] for v in res["violations"]})
            self.assertFalse((repo / ".project" / "SNAPSHOT.json").exists())

    def test_confirm_refuses_mutating_existing_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            first = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(first["status"], "pass", first.get("violations"))
            repeat = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(repeat["status"], "pass")
            self.assertEqual(repeat["code"], "SNAPSHOT_UNCHANGED")

            fmap_path = repo / ".project" / "FEATURE_MAP.json"
            fmap = json.loads(fmap_path.read_text(encoding="utf-8"))
            fmap["goal"] = "Changed contract goal after confirmation."
            fmap_path.write_text(json.dumps(fmap, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            renderer.render_and_write(repo)
            second = snapshot.build_confirmation_snapshot(repo, timeout=90.0)
            self.assertEqual(second["status"], "fail")
            self.assertEqual(second["code"], "SNAPSHOT_IMMUTABLE")

    def test_confirm_cli_exit_codes_and_node_cli_forwarding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _prepared_repo(Path(td))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["confirm", "--repo", str(repo), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["snapshot_sha256"], payload["snapshot"]["snapshot_sha256"])

            (repo / ".project" / "PROOF.md").write_bytes(
                (repo / ".project" / "PROOF.md").read_bytes() + b" "
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["confirm", "--repo", str(repo), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["status"], "fail")

        index_ts = (PROJECT_ROOT / "src" / "index.ts").read_text(encoding="utf-8")
        self.assertIn('"render"', index_ts)
        self.assertIn('"confirm"', index_ts)

        dist_index = PROJECT_ROOT / "dist" / "index.js"
        if shutil.which("node") is not None and dist_index.is_file():
            with tempfile.TemporaryDirectory() as td:
                repo = _prepared_repo(Path(td))
                proc = subprocess.run(
                    ["node", str(PROJECT_ROOT / "bin" / "riglock.js"),
                     "render", "--repo", str(repo), "--check", "--json"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                self.assertEqual(json.loads(proc.stdout)["status"], "pass")
                proc2 = subprocess.run(
                    ["node", str(PROJECT_ROOT / "bin" / "riglock.js"),
                     "confirm", "--repo", str(repo), "--json"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
                )
                self.assertEqual(proc2.returncode, 0, proc2.stderr or proc2.stdout)
                self.assertEqual(json.loads(proc2.stdout)["code"], "CONFIRMED")


if __name__ == "__main__":
    unittest.main()
