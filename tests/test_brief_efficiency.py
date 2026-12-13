#!/usr/bin/env python3
"""Offline pinned-review navigation and bounded-ingestion regressions."""

# // CHANGED: All Git repositories, source fixtures and evidence stay under caller-owned temporary roots.
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from riglock.harnesses import git_gate, mutation_probe


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode:
        raise AssertionError(proc.stdout + proc.stderr)
    return proc.stdout.strip()


def _repo(root: Path, source: str = "changed\n") -> tuple[Path, dict]:
    repo = root / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "fixture@local")
    _git(repo, "config", "user.name", "Offline Fixture")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "source.txt").write_text("before\ncontext_before\nold\ncontext_after\n", encoding="utf-8")
    (repo / ".project").mkdir()
    (repo / ".project/01_VERIFY_SPEC.md").write_text("Boundary: keep core pure.\n", encoding="utf-8")
    (repo / git_gate.POLICY).write_text(json.dumps(git_gate.DEFAULT_POLICY), encoding="utf-8")
    (repo / git_gate.VERIFY).write_text(json.dumps({"commands": []}), encoding="utf-8")
    (repo / ".gitignore").write_text(git_gate.ACTIVE + "/\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "baseline")
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-b", "candidate")
    (repo / "source.txt").write_text("before\ncontext_before\n" + source + "context_after\n", encoding="utf-8")
    _git(repo, "commit", "-am", "candidate")
    summary = {"task": "fixture", "main_sha": base, "head_sha": _git(repo, "rev-parse", "HEAD"),
               "computed_mode": "standard", "risk_tier": "high", "oracle_passed": False, "all_passed": False,
               "evidence_files": [{"name": "behavior", "exit_code": 0}], "warnings": [{"reason": "review boundary"}],
               "simplicity_stats": {"max_lines": 4}, "changed_files": ["source.txt"]}
    return repo, summary


def _brief_summary(text: str) -> dict:
    return json.loads(text.split("```json\n", 1)[1].split("\n```", 1)[0])


def brief_ingestion_fixture(root: Path) -> dict[str, str]:
    """Return token-ready legacy patch, bounded full brief and first-context index; no tokenizer assumptions."""
    payload = "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(1024))
    repo, summary = _repo(root, "DATA = '" + payload + "'\n")
    revision = summary["main_sha"] + ".." + summary["head_sha"]
    legacy_patch = _git(repo, "diff", "--no-color", revision)
    brief = git_gate.write_audit_brief(repo, repo, "fixture", summary)
    return {"legacy_patch": legacy_patch, "brief": brief.read_text(encoding="utf-8"),
            "index": brief.with_name("AUDIT_INDEX.md").read_text(encoding="utf-8")}


class BriefEfficiencyTests(unittest.TestCase):
    def test_token_ready_long_line_fixture_is_bounded_and_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fixture = brief_ingestion_fixture(Path(td))
            self.assertGreater(len(fixture["legacy_patch"]), 65536)
            self.assertLess(len(fixture["index"]), 4096)
            summary = _brief_summary(fixture["brief"])
            self.assertTrue(summary["diff_truncated"])
            self.assertEqual(summary["diff_preview"]["clipped_lines"], 1)
            self.assertLessEqual(summary["diff_preview"]["preview_chars"], 24576)
            preview = fixture["brief"].split("```diff\n", 1)[1].split("\n```", 1)[0]
            self.assertLessEqual(max(map(len, preview.splitlines())), 512)
            self.assertIn("truncated", preview)
            self.assertIn(summary["diff_range"], fixture["index"])
            self.assertIn("every changed path", fixture["index"])
            self.assertIn("coordinator-authenticated", fixture["index"])
            self.assertIn("unsigned index", fixture["index"])

    def test_total_patch_and_line_count_limits_preserve_expansion_directions(self) -> None:
        long = "\n".join("+" + str(i) + "x" * 500 for i in range(1000))
        bounded, info = git_gate._bounded_audit_text(long, 0)
        self.assertLessEqual(len(bounded), 24576)
        self.assertTrue(info["truncated"])
        self.assertEqual(info["total_lines"], 1000)
        self.assertIn("expand the pinned source before verdict", bounded)
        bounded, info = git_gate._bounded_audit_text(long, 5)
        self.assertIn("truncated: showing 5 of 1000 diff lines", bounded)
        self.assertTrue(info["truncated"])

    def test_semantic_fields_and_ordinary_diff_context_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, original = _repo(Path(td))
            violations = [{"rule_id": "SCOPE_OUT_OF_BOUNDS", "file": "source.txt", "reason": "outside scope"}]
            brief = git_gate.write_audit_brief(repo, repo, "fixture", original, violations=violations)
            text = brief.read_text(encoding="utf-8")
            summary = _brief_summary(text)
            for key in ("task", "head_sha", "computed_mode", "risk_tier", "oracle_passed", "all_passed", "simplicity_stats", "warnings"):
                self.assertEqual(summary[key], original[key])
            self.assertEqual(summary["violations"], violations)
            self.assertEqual(summary["evidence_exit_codes"], {"behavior": 0})
            self.assertIn("Boundary: keep core pure.", text)
            self.assertIn(" context_before\n-old\n+changed\n context_after", text)
            self.assertFalse(summary["diff_truncated"])
            self.assertIn("Risk: high; gate passed: False", brief.with_name("AUDIT_INDEX.md").read_text())

    def test_preview_uses_pinned_commits_after_branch_moves(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            (repo / "source.txt").write_text("NEWER_UNREVIEWED_ONLY\n", encoding="utf-8")
            _git(repo, "commit", "-am", "later candidate")
            _git(repo, "branch", "-f", "main", "HEAD")
            brief = git_gate.write_audit_brief(repo, repo, "fixture", summary)
            text = brief.read_text()
            self.assertIn("+changed", text)
            self.assertNotIn("NEWER_UNREVIEWED_ONLY", text)
            self.assertEqual(_brief_summary(text)["diff_range"], summary["main_sha"] + ".." + summary["head_sha"])

    def test_single_diff_supplies_both_artifacts_without_re_resolving_pins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            with patch.object(git_gate, "git", wraps=git_gate.git) as calls:
                brief = git_gate.write_audit_brief(repo, repo, "fixture", summary)
            diffs = [c for c in calls.call_args_list if "diff" in c.args]
            self.assertEqual(len(diffs), 1)
            self.assertNotIn("--unified=0", diffs[0].args)
            self.assertIn(summary["main_sha"] + ".." + summary["head_sha"], diffs[0].args)
            self.assertFalse(any("rev-parse" in c.args for c in calls.call_args_list))
            self.assertTrue(brief.with_name("AUDIT_INDEX.md").is_file())

    def test_missing_summary_pins_resolve_once_and_contract_long_lines_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            summary.pop("main_sha")
            summary.pop("head_sha")
            (repo / ".project/01_VERIFY_SPEC.md").write_text("CONTRACT" * 10000, encoding="utf-8")
            with patch.object(git_gate, "git", wraps=git_gate.git) as calls:
                brief = git_gate.write_audit_brief(repo, repo, "fixture", summary)
            self.assertEqual(sum("rev-parse" in c.args for c in calls.call_args_list), 1)
            self.assertIn("contract lines", brief.read_text())
            self.assertLess(len(brief.read_text()), 16384)
            self.assertTrue(_brief_summary(brief.read_text())["head_sha"])

    def test_high_risk_and_failed_gate_paths_generate_index_but_fast_oracle_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            summary_path = Path(td) / "summary.json"
            summary_path.write_text(json.dumps(summary))
            args = SimpleNamespace(max_diff_lines=5)
            for task, risk, oracle, mode in (("high", "high", True, "fast"), ("failed", "standard", False, "standard")):
                git_gate._maybe_write_audit_brief(args, repo, repo, task, summary_path, risk, oracle, mode)
                self.assertTrue((git_gate.task_paths(repo, task)["active"] / "AUDIT_INDEX.md").is_file())
            git_gate._maybe_write_audit_brief(args, repo, repo, "fast", summary_path, "fast", True, "fast")
            self.assertFalse((git_gate.task_paths(repo, "fast")["active"] / "AUDIT_INDEX.md").exists())

    def test_static_failure_writes_index_and_complete_violation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            paths = git_gate.task_paths(repo, "failure")
            paths["active"].mkdir(parents=True)
            args = SimpleNamespace(task="failure", requested_mode="standard", allowed_paths="other.txt", max_diff_lines=5)
            decision = git_gate.classify(repo, {})
            totals = git_gate._numstat_totals(repo, summary["main_sha"] + ".." + summary["head_sha"])
            patch_text = _git(repo, "diff", "--unified=0", "main..HEAD")
            with self.assertRaises(git_gate.GateError):
                git_gate._run_static_gate_checks(args, repo, repo, paths, summary["head_sha"], summary["main_sha"],
                                                 {}, decision, totals, patch_text)
            brief = paths["active"] / "AUDIT_BRIEF.md"
            self.assertTrue(brief.with_name("AUDIT_INDEX.md").is_file())
            actual = _brief_summary(brief.read_text())
            self.assertFalse(actual["all_passed"])
            self.assertTrue(any(v["rule_id"] == "SCOPE_OUT_OF_BOUNDS" for v in actual["violations"]))

    def test_mutation_failure_writes_index_without_executing_external_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            (repo / "source.py").write_text("def check(age):\n    return age >= 18\n", encoding="utf-8")
            _git(repo, "add", "source.py")
            _git(repo, "commit", "-m", "python candidate")
            summary["head_sha"] = _git(repo, "rev-parse", "HEAD")
            paths = git_gate.task_paths(repo, "mutation")
            paths["active"].mkdir(parents=True)
            args = SimpleNamespace(task="mutation", timeout=60, max_mutants=1, max_diff_lines=5)
            probe = {"status": "SURVIVORS_FOUND", "survivors": [{"file": "source.py", "line": 2,
                     "original": ">=", "mutated": ">", "context": "boundary"}], "mutants_tested": 1}
            with patch.object(mutation_probe, "run_mutation_probe", return_value=probe):
                with self.assertRaises(git_gate.GateError):
                    git_gate._run_mutation_gate(args, repo, repo, paths, summary["head_sha"], summary["main_sha"],
                                                "standard", git_gate.classify(repo, {}), [], [],
                                                {"mutation_test_cmd": "python -m unittest"}, "high", {})
            brief = paths["active"] / "AUDIT_BRIEF.md"
            self.assertTrue(brief.with_name("AUDIT_INDEX.md").is_file())
            self.assertIn("MUTATION_SURVIVOR", brief.read_text())

    # // CHANGED: Within a single gate, classification and checks share pinned statistics and commands.
    def test_gate_snapshot_removes_duplicate_numstats_and_command_reads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            (repo / "source.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            _git(repo, "add", "source.py")
            _git(repo, "commit", "-m", "python scope")
            summary["head_sha"] = _git(repo, "rev-parse", "HEAD")
            paths = git_gate.task_paths(repo, "reads")
            paths["active"].mkdir(parents=True)
            args = SimpleNamespace(task="reads", requested_mode="standard", allowed_paths="source.txt,source.py", timeout=60)
            base, head = summary["main_sha"], summary["head_sha"]
            with patch.object(git_gate, "git", wraps=git_gate.git) as calls:
                policy, commands, totals, text, decision = git_gate._gate_read_inputs(repo, repo, base, head)
                mode, _, _, quality = git_gate._run_static_gate_checks(args, repo, repo, paths, head, base,
                                                                      policy, decision, totals, text)
                evidence, skipped, mode = git_gate._run_verify_commands(args, repo, repo, paths, head, base,
                                                                       mode, decision, {}, commands)
                git_gate._run_mutation_gate(args, repo, repo, paths, head, base, mode, decision,
                                            evidence, skipped, policy, "standard", quality, commands)
            self.assertEqual(sum("--numstat" in c.args for c in calls.call_args_list), 1)
            self.assertEqual(sum(f"{base}:{git_gate.VERIFY}" in c.args for c in calls.call_args_list), 1)
            self.assertEqual(sum("--unified=0" in c.args for c in calls.call_args_list), 1)
            self.assertEqual(decision, git_gate.classify(repo, policy))
            with patch.object(git_gate, "git", wraps=git_gate.git) as separate:
                original_decision = git_gate.classify(repo, policy)
                original_mode, _, _, original_quality = git_gate._run_static_gate_checks(args, repo, repo, paths,
                                                                                        head, base, policy, original_decision)
                original_ev, original_skip, original_mode = git_gate._run_verify_commands(args, repo, repo, paths,
                                                                                        head, base, mode, original_decision, {})
                git_gate._run_mutation_gate(args, repo, repo, paths, head, base, original_mode, original_decision,
                                            original_ev, original_skip, policy, "standard", original_quality)
            self.assertEqual(sum("--numstat" in c.args for c in separate.call_args_list), 2)
            self.assertEqual(sum(f"{base}:{git_gate.VERIFY}" in c.args for c in separate.call_args_list), 2)
            self.assertEqual((evidence, skipped, mode, decision), (original_ev, original_skip, original_mode, original_decision))

    # // CHANGED: Each call refreshes source state; existing tree-stability rejection is retained.
    def test_gate_snapshot_refreshes_for_changed_tree_and_rejects_stale_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            base, head = summary["main_sha"], summary["head_sha"]
            original = git_gate._gate_read_inputs(repo, repo, base, head)
            fingerprint = git_gate.compute_tree_fingerprint(repo)
            git_gate._require_stable_gate_tree(repo, fingerprint, head)
            with (repo / "source.txt").open("a", encoding="utf-8") as source:
                source.write("another changed line\n")
            _git(repo, "commit", "-am", "new tree")
            with self.assertRaises(git_gate.GateError):
                git_gate._require_stable_gate_tree(repo, fingerprint, head)
            current_head = _git(repo, "rev-parse", "HEAD")
            refreshed = git_gate._gate_read_inputs(repo, repo, base, current_head)
            self.assertNotEqual(original[2], refreshed[2])
            self.assertNotEqual(original[3], refreshed[3])
            self.assertEqual(refreshed[4], git_gate.classify(repo, refreshed[0]))

    # // CHANGED: Moving main cannot swap policy or verifier definitions into an existing pinned snapshot.
    def test_gate_snapshot_keeps_original_main_policy_and_command_definitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, summary = _repo(Path(td))
            base, head = summary["main_sha"], summary["head_sha"]
            original = git_gate._gate_read_inputs(repo, repo, base, head)
            policy = {**git_gate.DEFAULT_POLICY, "risk_tier": "high"}
            (repo / git_gate.POLICY).write_text(json.dumps(policy), encoding="utf-8")
            (repo / git_gate.VERIFY).write_text(json.dumps({"commands": [{"name": "replacement", "cmd": "echo replaced"}]}), encoding="utf-8")
            _git(repo, "commit", "-am", "new main policy")
            _git(repo, "branch", "-f", "main", "HEAD")
            pinned = git_gate._gate_read_inputs(repo, repo, base, head)
            self.assertEqual(pinned, original)
            self.assertEqual(git_gate.main_json(repo, git_gate.POLICY)["risk_tier"], "high")
            self.assertEqual(git_gate.main_json(repo, git_gate.VERIFY)["commands"][0]["name"], "replacement")


if __name__ == "__main__":
    unittest.main()
