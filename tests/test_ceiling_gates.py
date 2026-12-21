"""Red/green regression tests for the RigLock ceiling gates.

Covers: COMMENT_NOISE (narration + dead-code comments), run_toolchain_probe
wired into git_gate and ci-verify, architecture_boundaries enforced in both
gates, strike -> rule promotion, and RigLock dogfooding its own .riglock/.
"""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock import cli
from riglock.harnesses import git_gate
from riglock.harnesses import static_quality_gate as sqg
from riglock.tasks import invariants, promote, proof, ratchet

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=True,
    ).stdout.strip()


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _init_repo(root: Path, files: dict[str, str]) -> str:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "core.autocrlf", "false")
    _write_files(root, files)
    _git(root, "add", ".")
    _git(root, "commit", "-m", "base")
    return _git(root, "rev-parse", "HEAD")


def _commit_all(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", message)
    return _git(root, "rev-parse", "HEAD")


class CommentNoiseTests(unittest.TestCase):
    def test_narration_comment_fails_with_actionable_fix_hint(self):
        source = "# CHANGED: renamed helper\nVALUE = 1\n"
        hits = sqg.detect_comment_noise("app.py", [(1, "# CHANGED: renamed helper")], source=source)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rule_id"], "COMMENT_NOISE")
        self.assertEqual(hits[0]["line"], 1)
        self.assertIn("Delete narration/dead-code comment", hits[0]["fix_hint"])

    def test_narration_trailing_comment_and_ts_slashes_are_detected(self):
        source = "VALUE = 1  # FIXED: off by one\n"
        hits = sqg.detect_comment_noise("app.py", [(1, source.rstrip())], source=source)
        self.assertEqual([h["rule_id"] for h in hits], ["COMMENT_NOISE"])
        ts_hits = sqg.detect_comment_noise("app.ts", [(1, "// UPDATED: new flag")])
        self.assertEqual([h["line"] for h in ts_hits], [1])

    def test_clean_why_comments_directives_and_docstrings_pass(self):
        source = (
            '"""Module docstring: why this exists."""\n'
            "# Retry once because the provider drops the first connection.\n"
            "import os  # noqa: F401\n"
            "VALUE = 1  # type: ignore[assignment]\n"
            "OTHER = 2  # pragma: no cover\n"
        )
        added = [(idx, line) for idx, line in enumerate(source.splitlines(), 1)]
        self.assertEqual(sqg.detect_comment_noise("app.py", added, source=source), [])

    def test_narration_inside_string_literal_is_not_flagged(self):
        source = 'MESSAGE = "# CHANGED: not a comment"\n'
        self.assertEqual(sqg.detect_comment_noise("app.py", [(1, source.rstrip())], source=source), [])

    def test_commented_out_dead_code_block_fails_and_prose_block_passes(self):
        dead = "# total = compute_total()\n# print(total)\n# return total\n"
        hits = sqg.detect_comment_noise(
            "app.py", list(enumerate(dead.splitlines(), 1)), source=dead,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 1)
        self.assertIn("Commented-out dead code block", hits[0]["detail"])

        prose = "# Retry once because the upstream proxy drops idle connections\n# and the CLI would otherwise exit with a confusing timeout error\n# before the user sees the actionable hint.\n"
        self.assertEqual(sqg.detect_comment_noise("app.py", list(enumerate(prose.splitlines(), 1)), source=prose), [])

    def test_license_header_and_type_directive_block_pass(self):
        license_block = (
            "# Copyright 2025 RigLock Authors\n"
            "# Licensed under the MIT License\n"
            "# See LICENSE for details\n"
        )
        hits = sqg.detect_comment_noise(
            "app.py", list(enumerate(license_block.splitlines(), 1)), source=license_block,
        )
        self.assertEqual(hits, [])

    def test_js_commented_out_block_is_detected(self):
        js = "// const total = computeTotal();\n// console.log(total);\n// return total;\n"
        hits = sqg.detect_comment_noise("app.ts", list(enumerate(js.splitlines(), 1)))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rule_id"], "COMMENT_NOISE")

    def test_git_gate_check_comment_noise_is_diff_scoped_red_then_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {"app.py": "VALUE = 1\n"})
            _write_files(repo, {"app.py": "# CHANGED: bump value\nVALUE = 2\n"})
            _commit_all(repo, "red")
            red = git_gate.check_comment_noise(repo, ("HEAD~1..HEAD",))
            self.assertEqual([v["rule_id"] for v in red], ["COMMENT_NOISE"])
            self.assertEqual(red[0]["line"], 1)
            self.assertIn("Delete narration/dead-code comment", red[0]["fix_hint"])

            _write_files(repo, {"app.py": "# Value is pinned by the contract test.\nVALUE = 2\n"})
            _commit_all(repo, "green")
            self.assertEqual(git_gate.check_comment_noise(repo, ("HEAD~1..HEAD",)), [])

    def test_pre_commit_check_blocks_staged_comment_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {"app.py": "VALUE = 1\n"})
            _write_files(repo, {"app.py": "# FIXED: narration\nVALUE = 2\n"})
            _git(repo, "add", "app.py")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = git_gate.main(["pre-commit-check", "--repo", str(repo), "--format", "json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual([v["rule_id"] for v in payload["violations"]], ["COMMENT_NOISE"])

            _write_files(repo, {"app.py": "VALUE = 2\n"})
            _git(repo, "add", "app.py")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = git_gate.main(["pre-commit-check", "--repo", str(repo), "--format", "json"])
            self.assertEqual(rc, 0, buf.getvalue())


class ToolchainProbeGateTests(unittest.TestCase):
    def test_git_gate_static_check_fails_closed_on_missing_required_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"pkg/app.py": "VALUE = 1\n"})
            violations, status = git_gate._run_static_quality_check(
                repo, {}, ["pkg/app.py"], require_tools=["definitely-not-installed-linter"],
            )
            self.assertEqual([v["rule_id"] for v in violations], ["REQUIRED_TOOL_MISSING"])
            self.assertEqual(status["status"], "FAIL")

    def test_git_gate_static_check_optional_toolchain_skips_cleanly_when_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"pkg/app.py": "VALUE = 1\n"})
            with patch.object(sqg.shutil, "which", return_value=None):
                violations, status = git_gate._run_static_quality_check(
                    repo, {"toolchain": {"typecheck": True}}, ["pkg/app.py"],
                )
            self.assertEqual(violations, [])
            self.assertEqual(status["status"], "PASS")
            self.assertEqual(status["toolchain"]["status"], "SKIP")

    def test_toolchain_failure_fails_closed_when_tool_runs_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"pkg/app.py": "VALUE = 1\n"})
            with patch.object(sqg.shutil, "which", return_value="/usr/bin/mypy"), patch.object(
                sqg.subprocess, "run",
                return_value=subprocess.CompletedProcess(["mypy"], 1, "", "app.py:1: error"),
            ):
                violations, status = git_gate._run_static_quality_check(
                    repo, {}, ["pkg/app.py"], require_tools=["mypy"],
                )
            self.assertEqual([v["rule_id"] for v in violations], ["TOOLCHAIN_PROBE_FAILED"])
            self.assertEqual(status["toolchain"]["status"], "FAIL")

    def test_evaluate_repo_reads_policy_require_tools_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {
                ".project/RISK_POLICY.json": json.dumps({
                    "toolchain": {"typecheck": False, "require_tools": ["missing-linter-xyz"]},
                }),
                "pkg/app.py": "VALUE = 1\n",
            })
            report = sqg.evaluate_repo(repo)
            self.assertFalse(report["passed"])
            self.assertEqual([v["rule_id"] for v in report["violations"]], ["REQUIRED_TOOL_MISSING"])

            _write_files(repo, {".project/RISK_POLICY.json": json.dumps({"toolchain": {"typecheck": False}})})
            self.assertTrue(sqg.evaluate_repo(repo)["passed"])

    def test_ci_verify_enforces_required_tool_red_then_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps({
                    "max_files_changed": 20, "max_lines_changed": 500,
                    "allow_existing_test_modification": True,
                }),
                "src/pkg/__init__.py": "",
                "src/pkg/app.py": "VALUE = 1\n",
                "tests/test_app.py": "def test_value():\n    assert 1 == 1\n",
            })
            _write_files(repo, {"src/pkg/app.py": "VALUE = 2\n"})
            head = _commit_all(repo, "change value")
            red = proof.ci_verify(repo, base, head, require_tools=["missing-linter-xyz"])
            self.assertEqual(red["status"], "fail")
            self.assertIn("REQUIRED_TOOL_MISSING", [v["code"] for v in red["violations"]])
            green = proof.ci_verify(repo, base, head)
            self.assertEqual(green["status"], "pass", green["violations"])


class ArchitectureBoundaryGateTests(unittest.TestCase):
    def test_git_gate_static_check_rejects_cross_layer_import_and_passes_clean(self):
        policy = {
            "architecture_boundaries": [{
                "rule_id": "CORE_NO_CLI",
                "from_glob": "pkg/core/*.py",
                "forbid_import": "pkg.cli",
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {
                "pkg/cli/app.py": "VALUE = 1\n",
                "pkg/core/mod.py": "from pkg.cli import app\n",
            })
            violations, status = git_gate._run_static_quality_check(repo, policy, ["pkg/core/mod.py"])
            self.assertEqual([v["rule_id"] for v in violations], ["CORE_NO_CLI"])
            self.assertEqual(status["status"], "FAIL")

            _write_files(repo, {"pkg/core/mod.py": "VALUE = 2\n"})
            violations, status = git_gate._run_static_quality_check(repo, policy, ["pkg/core/mod.py"])
            self.assertEqual(violations, [])
            self.assertEqual(status["status"], "PASS")

    def test_pinned_main_boundaries_cannot_be_bypassed_from_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".riglock/architecture_boundaries.json": json.dumps({
                    "architecture_boundaries": [{
                        "rule_id": "CORE_NO_CLI",
                        "from_glob": "pkg/core/*.py",
                        "forbid_import": "pkg.cli",
                    }],
                }),
                "pkg/cli/__init__.py": "",
                "pkg/cli/app.py": "VALUE = 1\n",
                "pkg/core/__init__.py": "",
            })
            _write_files(repo, {
                ".riglock/architecture_boundaries.json": json.dumps({"architecture_boundaries": []}),
                "pkg/core/mod.py": "from pkg.cli import app\n",
            })
            _git(repo, "add", "-A")
            rules = git_gate._pinned_boundary_rules(repo, base)
            self.assertEqual([r["rule_id"] for r in rules], ["CORE_NO_CLI"])
            violations, _status = git_gate._run_static_quality_check(
                repo, {}, ["pkg/core/mod.py"], main_rules=rules,
            )
            self.assertEqual([v["rule_id"] for v in violations], ["CORE_NO_CLI"])

    def test_ci_verify_enforces_architecture_boundaries_red_then_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps({
                    "max_files_changed": 20, "max_lines_changed": 500,
                    "allow_existing_test_modification": True,
                }),
                ".riglock/architecture_boundaries.json": json.dumps({
                    "architecture_boundaries": [{
                        "rule_id": "CORE_NO_CLI",
                        "from_glob": "src/core/*.py",
                        "forbid_import": "src.cli",
                    }],
                }),
                "src/__init__.py": "",
                "src/cli/__init__.py": "",
                "src/cli/entry.py": "VALUE = 1\n",
                "src/core/__init__.py": "",
                "tests/test_smoke.py": "def test_ok():\n    assert 1 == 1\n",
            })
            _write_files(repo, {"src/core/leak.py": "from src.cli import entry\n\nVALUE = entry.VALUE\n"})
            red_head = _commit_all(repo, "red: illegal cross-layer import")
            red = proof.ci_verify(repo, base, red_head)
            self.assertEqual(red["status"], "fail")
            self.assertIn("CORE_NO_CLI", [v["code"] for v in red["violations"]])

            _write_files(repo, {"src/core/leak.py": "VALUE = 1\n"})
            green_head = _commit_all(repo, "green: layered import removed")
            green = proof.ci_verify(repo, base, green_head)
            self.assertEqual(green["status"], "pass", green["violations"])


class PromotionTests(unittest.TestCase):
    def test_promote_pattern_to_invariant_is_self_verified_and_blocks_red(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"src/app.py": "VALUE = 1\n"})
            out = promote.promote_failure_pattern(
                repo, rule_id="no-print-debug", pattern=r"print\(", rule_kind="regex",
                path_globs=["src/**/*.py"], target="invariant",
            )
            self.assertEqual(out["status"], "pass", out)
            self.assertTrue((repo / ".riglock" / "invariants" / "no-print-debug.json").is_file())
            self.assertEqual(invariants.verify_invariants(repo, inv_id="no-print-debug")["status"], "pass")
            self.assertEqual(invariants.check_invariants(repo)["status"], "pass")

            _write_files(repo, {"src/app.py": "print('debug')\n"})
            red = invariants.check_invariants(repo)
            self.assertEqual(red["status"], "fail")
            self.assertEqual(red["violations"][0]["id"], "no-print-debug")

    def test_promote_rejects_pattern_whose_red_example_never_triggers(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"src/app.py": "VALUE = 1\n"})
            out = promote.promote_failure_pattern(
                repo, rule_id="never-matches", pattern=r"^\d{3}$",
                rule_kind="regex", path_globs=["src/**/*.py"], target="invariant",
            )
            self.assertEqual(out["status"], "fail")
            self.assertFalse((repo / ".riglock" / "invariants" / "never-matches.json").exists())

    def test_promote_pattern_to_custom_diff_rule_blocks_matching_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {"src/app.py": "VALUE = 1\n", ".project/RISK_POLICY.json": "{}"})
            out = promote.promote_failure_pattern(
                repo, rule_id="NO_OS_SYSTEM", pattern=r"os\.system\(", rule_kind="regex",
                path_globs=["src/*.py"], target="custom-diff-rule", fix_hint="Use subprocess.run with a list.",
            )
            self.assertEqual(out["status"], "pass", out)
            policy = json.loads((repo / ".project" / "RISK_POLICY.json").read_text(encoding="utf-8"))
            self.assertEqual([r["id"] for r in policy["custom_diff_rules"]], ["NO_OS_SYSTEM"])
            self.assertEqual(len(git_gate.compile_custom_diff_rules(policy)), 1)

            _write_files(repo, {"src/bad.py": "import os\n\nos.system('ls')\n"})
            _commit_all(repo, "red")
            red = git_gate.check_custom_diff_rules(repo, policy, ("HEAD~1..HEAD",))
            self.assertEqual([v["rule_id"] for v in red], ["NO_OS_SYSTEM"])

            _write_files(repo, {"src/bad.py": "VALUE = 2\n"})
            _commit_all(repo, "green")
            self.assertEqual(git_gate.check_custom_diff_rules(repo, policy, ("HEAD~1..HEAD",)), [])

    def test_cli_promote_emits_json_and_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"src/app.py": "VALUE = 1\n"})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "promote", "--repo", str(repo), "--id", "no-eval-call", "--pattern", "eval",
                    "--rule-kind", "call", "--path-glob", "src/**/*.py", "--json",
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["target"], "invariant")
            self.assertTrue(payload["self_verified"])

    def test_git_gate_promote_cli_still_appends_custom_diff_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {".project/RISK_POLICY.json": json.dumps({"custom_diff_rules": []})})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = git_gate.main([
                    "promote", "--repo", str(repo), "--format", "json", "--id", "NO_TEMP",
                    "--glob", "src/*.py", "--regex", "FIXME", "--reason", "No FIXME markers.",
                    "--fix-hint", "Resolve or file an issue instead.",
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            policy = json.loads((repo / ".project" / "RISK_POLICY.json").read_text(encoding="utf-8"))
            self.assertEqual(policy["custom_diff_rules"][0]["id"], "NO_TEMP")


class SkeletonCeilingTests(unittest.TestCase):
    def test_python_lib_skeleton_ships_strict_config_invariants_and_boundaries(self):
        from riglock.tasks import skeleton

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "lib"
            out = skeleton.init_skeleton(target)
            self.assertEqual(out["status"], "ok", out)
            pyproject = (target / "pyproject.toml").read_text(encoding="utf-8")
            self.assertIn("[tool.ruff]", pyproject)
            self.assertIn("[tool.mypy]", pyproject)
            self.assertIn("strict = true", pyproject)
            self.assertTrue((target / ".project" / "RISK_POLICY.json").is_file())
            self.assertTrue((target / ".riglock" / "architecture_boundaries.json").is_file())
            self.assertEqual(invariants.verify_invariants(target, all_rules=True)["status"], "pass")
            self.assertEqual(invariants.check_invariants(target)["status"], "pass")
            rules = sqg.load_boundary_rules(target, None)
            self.assertIn("LIB_MUST_NOT_IMPORT_TESTS", {r["rule_id"] for r in rules})
            self.assertTrue(sqg.evaluate_repo(target, typecheck=False)["passed"])

            _write_files(target, {"src/python_lib/leak.py": "print('debug')\n"})
            red = invariants.check_invariants(target)
            self.assertEqual(red["status"], "fail")
            self.assertEqual(red["violations"][0]["id"], "no-print-in-lib")

            _write_files(target, {
                "src/python_lib/leak.py": "import tests\n\nVALUE = 1\n",
                "tests/__init__.py": "",
            })
            boundary = sqg.evaluate_repo(target, typecheck=False)
            self.assertFalse(boundary["passed"])
            self.assertIn("LIB_MUST_NOT_IMPORT_TESTS", [v["rule_id"] for v in boundary["violations"]])


class DogfoodRigLockTests(unittest.TestCase):
    def test_riglock_invariants_are_self_verified_and_pass(self):
        verified = invariants.verify_invariants(PROJECT_ROOT, all_rules=True)
        self.assertEqual(verified["status"], "pass", verified)
        self.assertGreaterEqual(verified["verified"], 3)
        self.assertEqual(invariants.check_invariants(PROJECT_ROOT)["status"], "pass")

    def test_riglock_architecture_boundaries_isolate_layers(self):
        rules = sqg.load_boundary_rules(PROJECT_ROOT, None)
        rule_ids = {r["rule_id"] for r in rules}
        self.assertIn("HARNESS_NO_UPWARD_IMPORT", rule_ids)
        self.assertIn("TASKS_NO_PRESENTATION_IMPORT", rule_ids)
        self.assertIn("CORE_NO_UPWARD_IMPORT", rule_ids)
        report = sqg.evaluate_repo(PROJECT_ROOT, typecheck=False)
        self.assertTrue(report["passed"], report["violations"])

    def test_riglock_ratchet_and_render_are_green(self):
        self.assertEqual(ratchet.check_ratchet(PROJECT_ROOT)["status"], "pass")
        from riglock.tasks import renderer

        checked = renderer.check_docs(PROJECT_ROOT)
        self.assertEqual(checked["status"], "pass", checked["drift"])


if __name__ == "__main__":
    unittest.main()
