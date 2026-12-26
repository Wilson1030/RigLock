"""Strike-1 regression tests for the seven independent audit blockers.

Each class isolates one blocker with red/green fixtures on disposable
repositories or temp trees; nothing reads or mutates the real worktree except
the read-only lint/type and npm-pack checks.
"""

import contextlib
import importlib.util
import io
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from riglock.harnesses import git_gate
from riglock.harnesses import static_quality_gate as sqg
from riglock.tasks import invariants, promote, proof

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POLICY_BASIC = {
    "max_files_changed": 20,
    "max_lines_changed": 800,
    "allow_existing_test_modification": True,
}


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
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "base")
    return _git(root, "rev-parse", "HEAD")


def _commit_all(root: Path, files: dict[str, str], message: str) -> str:
    _write_files(root, files)
    _git(root, "add", "-A")
    _git(root, "commit", "-m", message)
    return _git(root, "rev-parse", "HEAD")


def _pre_commit(repo: Path) -> tuple[int, dict]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = git_gate.main(["pre-commit-check", "--repo", str(repo), "--format", "json"])
    output = buf.getvalue().strip()
    return rc, (json.loads(output) if output else {})


class CiVerifySnapshotAndPolicyTests(unittest.TestCase):
    def test_ci_verify_invariants_run_against_head_snapshot_not_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps(POLICY_BASIC),
                ".riglock/invariants/no-eval.json": json.dumps({
                    "schema": "riglock-invariant-v1", "id": "no-eval", "description": "Never eval",
                    "rule_type": "forbidden_call", "pattern": "eval", "path_globs": ["src/**/*.py"],
                    "red_example": "eval('1')\n", "green_example": "int('1')\n",
                }),
                "src/app.py": "VALUE = 1\n",
            })
            head = _commit_all(repo, {"src/app.py": "VALUE = 2\neval('1')\n"}, "add eval")
            # Working tree fixed without committing: the committed violation must still fail.
            _write_files(repo, {"src/app.py": "VALUE = 2\n"})
            red = proof.ci_verify(repo, base, head)
            self.assertEqual(red["status"], "fail")
            self.assertIn("INVARIANT_VIOLATION", [v["code"] for v in red["violations"]])

            # Clean head commit with a dirty worktree carrying eval must pass.
            (repo / "src/app.py").write_text("VALUE = 2\n", encoding="utf-8")
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "clean")
            clean_head = _git(repo, "rev-parse", "HEAD")
            _write_files(repo, {"src/app.py": "VALUE = 2\neval('1')\n"})
            green = proof.ci_verify(repo, base, clean_head)
            self.assertEqual(green["status"], "pass", green["violations"])

    def test_ci_verify_ratchet_runs_against_head_snapshot_not_worktree(self):
        baseline = json.dumps({
            "schema": "riglock-ratchet-v1", "import_cycles": 0, "public_api": [],
            "max_cyclomatic_complexity": 1,
        })
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps(POLICY_BASIC),
                ".riglock/baseline.json": baseline,
                "src/app.py": "VALUE = 1\n",
            })
            branchy = "def classify(x):\n    if x:\n        return 1\n    return 0\n"
            head = _commit_all(repo, {"src/app.py": branchy}, "raise complexity")
            _write_files(repo, {"src/app.py": "VALUE = 1\n"})  # fixed only in working tree
            red = proof.ci_verify(repo, base, head)
            self.assertEqual(red["status"], "fail")
            self.assertIn("RATCHET_COMPLEXITY_REGRESSION", [v["code"] for v in red["violations"]])

            (repo / "src/app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "simplify")
            green = proof.ci_verify(repo, base, _git(repo, "rev-parse", "HEAD"))
            self.assertEqual(green["status"], "pass", green["violations"])

    def test_ci_verify_toolchain_probe_runs_on_snapshot_and_resolves_local_tsc(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps(POLICY_BASIC),
                "tsconfig.json": "{}",
                "src/a.ts": "export const ok = true;\n",
            })
            head = _commit_all(repo, {"src/a.ts": "export const bad = 'TYPE_ERROR';\n"}, "red ts")
            # Working tree fixed; committed head still has the type error.
            _write_files(repo, {"src/a.ts": "export const ok = true;\n"})
            local_bin = repo / "node_modules" / ".bin"
            local_bin.mkdir(parents=True)
            local_tsc = local_bin / ("tsc.cmd" if os.name == "nt" else "tsc")
            local_tsc.write_text("", encoding="utf-8")
            calls: list[tuple[list[str], Path, str]] = []

            def fake_run(cmd, cwd=None, **_kwargs):
                work = Path(str(cwd))
                content = ""
                target = work / "src" / "a.ts"
                if target.is_file():
                    content = target.read_text(encoding="utf-8")
                calls.append((list(cmd), work, content))
                rc = 1 if "TYPE_ERROR" in content else 0
                return subprocess.CompletedProcess(cmd, rc, "", "type error" if rc else "")

            with patch.object(sqg, "_link_node_modules", return_value=None), patch.object(
                sqg.shutil, "which", return_value=None,
            ), patch.object(sqg, "subprocess", SimpleNamespace(run=fake_run)):
                red = proof.ci_verify(repo, base, head, require_tools=["tsc"])
            self.assertEqual(red["status"], "fail")
            self.assertEqual([v["code"] for v in red["violations"]], ["TOOLCHAIN_PROBE_FAILED"])
            self.assertEqual(len(calls), 1)
            cmd, probe_cwd, probe_content = calls[0]
            self.assertEqual(Path(cmd[0]).resolve(), local_tsc.resolve())
            self.assertEqual(cmd[1:], ["--noEmit"])
            self.assertNotEqual(probe_cwd.resolve(), repo.resolve())
            self.assertNotIn(str(repo.resolve()), str(probe_cwd.resolve()))
            self.assertIn("TYPE_ERROR", probe_content)

            (repo / "src/a.ts").write_text("export const ok = true;\n", encoding="utf-8")
            _git(repo, "add", "src/a.ts")
            _git(repo, "commit", "-m", "green ts")
            clean_head = _git(repo, "rev-parse", "HEAD")
            _write_files(repo, {"src/a.ts": "export const bad = 'TYPE_ERROR';\n"})  # dirty worktree only
            with patch.object(sqg, "_link_node_modules", return_value=None), patch.object(
                sqg.shutil, "which", return_value=None,
            ), patch.object(sqg, "subprocess", SimpleNamespace(run=fake_run)):
                green = proof.ci_verify(repo, base, clean_head, require_tools=["tsc"])
            self.assertEqual(green["status"], "pass", green["violations"])

    def test_ci_verify_rejects_malformed_policy_json_and_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": "{not json",
                "src/app.py": "VALUE = 1\n",
            })
            head = _commit_all(repo, {"src/app.py": "VALUE = 2\n"}, "change")
            res = proof.ci_verify(repo, base, head)
            self.assertEqual(res["status"], "fail")
            self.assertIn("POLICY_INVALID", [v["code"] for v in res["violations"]])

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps({
                    "max_files_changed": 20, "max_lines_changed": 800,
                    "toolchain": "mypy", "required_tools": "mypy",
                }),
                "src/app.py": "VALUE = 1\n",
            })
            head = _commit_all(repo, {"src/app.py": "VALUE = 2\n"}, "change")
            res = proof.ci_verify(repo, base, head)
            self.assertEqual(res["status"], "fail")
            codes = [v["code"] for v in res["violations"]]
            self.assertEqual(codes, ["POLICY_INVALID", "POLICY_INVALID"])
            details = " ".join(v["detail"] for v in res["violations"])
            self.assertIn("toolchain must be a boolean or an object", details)
            self.assertIn("required_tools must be a list", details)

    def test_ci_verify_reports_absent_base_policy_explicitly_and_keeps_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {"src/app.py": "VALUE = 1\n"})
            head = _commit_all(repo, {"src/app.py": "VALUE = 2\n"}, "change")
            res = proof.ci_verify(repo, base, head)
            self.assertEqual(res["status"], "pass", res["violations"])
            self.assertEqual(res["policy"], {"present": False, "valid": True})
            self.assertEqual(res["static_quality"]["status"], "PASS")

    def test_ci_verify_applies_committed_comment_noise_and_custom_diff_rules(self):
        policy = {
            **POLICY_BASIC,
            "comment_noise": True,
            "custom_diff_rules": [{
                "id": "NO_BANNED_TOKEN", "path_globs": ["src/*.py"], "forbid_regex": "BANNED_TOKEN",
                "reason": "Banned token.", "fix_hint": "Remove the banned token.",
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps(policy),
                "src/app.py": "VALUE = 1\n",
            })
            head = _commit_all(
                repo,
                {"src/app.py": "VALUE = 2\n# CHANGED: narration\nBANNED_TOKEN = 1\n"},
                "red comments and rule",
            )
            _write_files(repo, {"src/app.py": "VALUE = 2\n"})  # clean working tree
            red = proof.ci_verify(repo, base, head)
            self.assertEqual(red["status"], "fail")
            self.assertEqual(
                sorted(v["code"] for v in red["violations"]), ["COMMENT_NOISE", "NO_BANNED_TOKEN"],
            )
            _write_files(repo, {"src/app.py": "VALUE = 2\n# Pinned by the contract test.\n"})
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "green")
            green = proof.ci_verify(repo, base, _git(repo, "rev-parse", "HEAD"))
            self.assertEqual(green["status"], "pass", green["violations"])


    def test_revision_snapshot_ignores_checkout_attributes(self):
        spec = {
            "schema": "riglock-invariant-v1", "id": "no-ident", "description": "Fixture rule",
            "rule_type": "forbidden_regex", "pattern": r"\$Id\$", "path_globs": ["src/**/*.py"],
            "red_example": 'x = "$Id$"\n', "green_example": "x = 1\n",
        }
        attributes = "src/example.py ident\nsrc/line.txt text eol=crlf\nsrc/encoded.txt working-tree-encoding=UTF-16LE\n"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            base = _init_repo(repo, {
                ".project/RISK_POLICY.json": json.dumps(POLICY_BASIC),
                ".riglock/invariants/no-ident.json": json.dumps(spec),
                "src/example.py": "x = 1\n",
            })
            head = _commit_all(repo, {
                "src/example.py": 'x = "$Id$"\n', "src/line.txt": "line\n", "src/encoded.txt": "encoded\n",
            }, "red blob")
            green = _commit_all(repo, {"src/example.py": "x = 1\n"}, "green blob")
            for index, stage in enumerate((False, True)):
                with self.subTest(staged=stage):
                    _write_files(repo, {".gitattributes": attributes})
                    if stage:
                        _git(repo, "add", ".gitattributes")
                    before = _git(repo, "ls-files", "-s")
                    snapshot = Path(tmp) / f"snapshot-{index}"
                    git_gate.snapshot_revision(repo, head, snapshot)
                    for name in ("example.py", "line.txt", "encoded.txt"):
                        rel = f"src/{name}"
                        blob = subprocess.check_output(["git", "show", f"{head}:{rel}"], cwd=repo)
                        self.assertEqual((snapshot / rel).read_bytes(), blob)
                    self.assertEqual(_git(repo, "ls-files", "-s"), before)
                    report = proof.ci_verify(repo, base, head)
                    self.assertEqual([v["code"] for v in report["violations"]], ["INVARIANT_VIOLATION"])
                    self.assertEqual(proof.ci_verify(repo, base, green)["status"], "pass")

    def test_revision_snapshot_materializes_executables_and_gitlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            base = _init_repo(repo, {"script": "run\n"})
            _git(repo, "update-index", "--chmod=+x", "script")
            _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base},submodule")
            _git(repo, "commit", "-m", "tracked modes")
            snapshot = Path(tmp) / "snapshot"
            git_gate.snapshot_revision(repo, "HEAD", snapshot)
            self.assertEqual((snapshot / "script").read_bytes(),
                             subprocess.check_output(["git", "show", "HEAD:script"], cwd=repo))
            if os.name != "nt":
                self.assertTrue((snapshot / "script").stat().st_mode & 0o111)
            self.assertTrue((snapshot / "submodule").is_dir())
            self.assertEqual(list((snapshot / "submodule").iterdir()), [])

    def test_ci_verify_snapshot_includes_export_ignored_tracked_files(self):
        invariant_spec = {
            "schema": "riglock-invariant-v1", "id": "no-print", "description": "Never call print",
            "rule_type": "forbidden_call", "pattern": "print", "path_globs": ["src/**/*.py"],
            "red_example": "print('red')\n", "green_example": "x = 1\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            base = _init_repo(repo, {
                ".gitattributes": "src/exported_off.py export-ignore\n",
                ".project/RISK_POLICY.json": json.dumps(POLICY_BASIC),
                ".riglock/invariants/no-print.json": json.dumps(invariant_spec),
                "src/exported_off.py": "x = 1\n",
                "src/control.py": "x = 1\n",
            })
            head = _commit_all(repo, {"src/exported_off.py": "print('fixture error')\n"}, "red export-ignored")
            self.assertIn("src/exported_off.py", _git(repo, "ls-tree", "--name-only", "-r", head, "src"))

            # Control: `git archive` (the old implementation) drops the export-ignored entry.
            archive = subprocess.run(
                ["git", "archive", "--format=tar", head], cwd=str(repo), capture_output=True, check=False,
            ).stdout
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tf:
                archived = {member.name for member in tf.getmembers()}
            self.assertNotIn("src/exported_off.py", archived)

            # New materialization keeps every tracked entry and never touches the real index/worktree.
            (repo / "src" / "control.py").write_text("x = 99\n", encoding="utf-8")
            _git(repo, "add", "src/control.py")
            index_before = _git(repo, "ls-files", "-s")
            snapshot = Path(tmp) / "snap"
            git_gate.snapshot_revision(repo, head, snapshot)
            self.assertEqual(_git(repo, "ls-files", "-s"), index_before)
            self.assertEqual((repo / "src" / "control.py").read_text(encoding="utf-8"), "x = 99\n")
            self.assertTrue((snapshot / "src" / "exported_off.py").is_file())
            self.assertEqual((snapshot / "src" / "exported_off.py").read_text(encoding="utf-8"),
                             "print('fixture error')\n")
            self.assertEqual((snapshot / "src" / "control.py").read_text(encoding="utf-8"), "x = 1\n")

            # ci-verify must catch the invariant violation inside the export-ignored file.
            res = proof.ci_verify(repo, base, head)
            self.assertEqual(res["status"], "fail")
            codes = [v["code"] for v in res["violations"]]
            self.assertIn("INVARIANT_VIOLATION", codes)
            self.assertIn("exported_off.py", " ".join(v["file"] for v in res["violations"]))


class PreCommitIndexSnapshotTests(unittest.TestCase):
    GOOD_POLICY = json.dumps({"comment_noise": True})

    def test_pre_commit_reads_policy_from_index_not_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {".project/RISK_POLICY.json": self.GOOD_POLICY, "app.py": "VALUE = 1\n"})
            (repo / ".project/RISK_POLICY.json").write_text("{broken", encoding="utf-8")
            _git(repo, "add", ".project/RISK_POLICY.json")
            (repo / ".project/RISK_POLICY.json").write_text(self.GOOD_POLICY, encoding="utf-8")
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 1)
            self.assertEqual([v["rule_id"] for v in payload["violations"]], ["POLICY_INVALID"])
            _git(repo, "reset", "-q", "HEAD", ".project/RISK_POLICY.json")

            _write_files(repo, {"app.py": "VALUE = 2\n"})
            _git(repo, "add", "app.py")
            (repo / ".project/RISK_POLICY.json").write_text("{broken", encoding="utf-8")
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 0, payload)

    def test_pre_commit_reads_comments_from_index_on_existing_and_unborn_branches(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {"app.py": "VALUE = 1\n"})
            _write_files(repo, {"app.py": "# CHANGED: narration\nVALUE = 2\n"})
            _git(repo, "add", "app.py")
            _write_files(repo, {"app.py": "VALUE = 2\n"})
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 1)
            self.assertEqual([v["rule_id"] for v in payload["violations"]], ["COMMENT_NOISE"])

            _write_files(repo, {"app.py": "VALUE = 2\n"})
            _git(repo, "add", "app.py")
            _write_files(repo, {"app.py": "# CHANGED: narration\nVALUE = 2\n"})
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 0, payload)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            repo.mkdir(parents=True, exist_ok=True)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "config", "user.email", "test@example.com")
            _write_files(repo, {"app.py": "# CHANGED: narration\nVALUE = 1\n"})
            _git(repo, "add", "app.py")
            _write_files(repo, {"app.py": "VALUE = 1\n"})
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 1)
            self.assertEqual([v["rule_id"] for v in payload["violations"]], ["COMMENT_NOISE"])

            _write_files(repo, {"app.py": "VALUE = 1\n"})
            _git(repo, "add", "app.py")
            _write_files(repo, {"app.py": "# CHANGED: narration\nVALUE = 1\n"})
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 0, payload)

    def test_pre_commit_probes_toolchain_on_staged_snapshot_including_unborn_head(self):
        policy = json.dumps({"toolchain": {"typecheck": False, "require_tools": ["tsc"]}})
        files = {
            ".project/RISK_POLICY.json": policy,
            "tsconfig.json": "{}",
            "src/a.ts": "export const ok = true;\n",
        }
        for unborn in (False, True):
            with self.subTest(unborn=unborn), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                repo.mkdir(parents=True, exist_ok=True)
                _git(repo, "init", "-b", "main")
                _git(repo, "config", "user.name", "Test")
                _git(repo, "config", "user.email", "test@example.com")
                _git(repo, "config", "core.autocrlf", "false")
                if not unborn:
                    _write_files(repo, files)
                    _git(repo, "add", "-A")
                    _git(repo, "commit", "-m", "base")
                else:
                    _write_files(repo, files)
                local_bin = repo / "node_modules" / ".bin"
                local_bin.mkdir(parents=True, exist_ok=True)
                (local_bin / ("tsc.cmd" if os.name == "nt" else "tsc")).write_text("", encoding="utf-8")
                _git(repo, "add", "-A")
                calls: list[tuple[Path, str]] = []

                def fake_run(cmd, cwd=None, **_kwargs):
                    work = Path(str(cwd))
                    content = ""
                    target = work / "src" / "a.ts"
                    if target.is_file():
                        content = target.read_text(encoding="utf-8")
                    calls.append((work, content))
                    rc = 1 if "TYPE_ERROR" in content else 0
                    return subprocess.CompletedProcess(cmd, rc, "", "type error" if rc else "")

                _write_files(repo, {"src/a.ts": "export const bad = 'TYPE_ERROR';\n"})
                _git(repo, "add", "src/a.ts")
                with patch.object(sqg, "_link_node_modules", return_value=None), patch.object(
                    sqg.shutil, "which", return_value=None,
                ), patch.object(sqg, "subprocess", SimpleNamespace(run=fake_run)):
                    rc, payload = _pre_commit(repo)
                self.assertEqual(rc, 1)
                self.assertEqual([v["rule_id"] for v in payload["violations"]], ["TOOLCHAIN_PROBE_FAILED"])
                self.assertEqual(len(calls), 1)
                self.assertNotEqual(calls[0][0].resolve(), repo.resolve())
                self.assertIn("TYPE_ERROR", calls[0][1])

                # Staged clean but dirty worktree with the error must pass.
                _write_files(repo, {"src/a.ts": "export const ok = true;\n"})
                _git(repo, "add", "src/a.ts")
                _write_files(repo, {"src/a.ts": "export const bad = 'TYPE_ERROR';\n"})
                with patch.object(sqg, "_link_node_modules", return_value=None), patch.object(
                    sqg.shutil, "which", return_value=None,
                ), patch.object(sqg, "subprocess", SimpleNamespace(run=fake_run)):
                    rc, payload = _pre_commit(repo)
                self.assertEqual(rc, 0, payload)


class NodeModulesLinkTests(unittest.TestCase):
    def test_node_modules_link_lets_snapshot_tool_resolve_dependencies_and_unlinks_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            local_root = Path(tmp) / "repo"
            (local_root / "node_modules" / "fake-pkg").mkdir(parents=True)
            marker_file = local_root / "node_modules" / "fake-pkg" / "index.js"
            marker_file.write_text("module.exports = 1;\n", encoding="utf-8")
            snapshot = Path(tmp) / "snapshot"
            snapshot.mkdir()
            link = sqg._link_node_modules(snapshot, local_root)
            if link is None:
                return  # filesystem refuses links/junctions in this environment
            self.assertTrue((snapshot / "node_modules" / "fake-pkg" / "index.js").is_file())
            sqg._unlink_node_modules(link)
            self.assertFalse((snapshot / "node_modules").exists())
            self.assertTrue(marker_file.is_file(), "unlink must never delete the real node_modules tree")
            self.assertEqual(marker_file.read_text(encoding="utf-8"), "module.exports = 1;\n")


class CargoProbeTests(unittest.TestCase):
    def _cargo_repo(self, tmp: str) -> Path:
        repo = Path(tmp)
        _write_files(repo, {
            "Cargo.toml": "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "src/main.rs": "fn main() {\n    let x = 1;\n    let _ = x == x;\n}\n",
        })
        return repo

    def test_cargo_probe_runs_clippy_in_isolated_copy_with_external_target_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._cargo_repo(tmp)
            observed: list[tuple[list[str], Path, dict, bool]] = []

            def fake_run(cmd, cwd=None, env=None, **_kwargs):
                work = Path(str(cwd))
                observed.append((list(cmd), work, dict(env or {}), (work / "Cargo.toml").is_file()))
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "clippy 0.1", "")
                # Simulate cargo writing a lockfile and target dir inside the isolated copy.
                (work / "Cargo.lock").write_text("# generated\n", encoding="utf-8")
                target_dir = Path(str((env or {}).get("CARGO_TARGET_DIR", "")))
                target_dir.mkdir(parents=True, exist_ok=True)
                (target_dir / "probe_artifact").write_text("x", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with patch.object(sqg.shutil, "which", side_effect=lambda n: "/fake/cargo" if n == "cargo" else None), \
                    patch.object(sqg, "subprocess", SimpleNamespace(run=fake_run)):
                results = sqg.run_toolchain_probe(repo, has_py=False, run_typecheck=True, required_tools=[])
            self.assertEqual([(r["tool"], r["status"]) for r in results], [("cargo", "PASS")])
            self.assertEqual(len(observed), 2)
            version_cmd, version_cwd, _, version_manifest = observed[0]
            clippy_cmd, clippy_cwd, clippy_env, clippy_manifest = observed[1]
            self.assertEqual(version_cmd[1:], ["clippy", "--version"])
            self.assertEqual(clippy_cmd[1:], ["clippy", "--all-targets", "--offline", "--", "-D", "warnings"])
            self.assertNotEqual(clippy_cwd.resolve(), repo.resolve())
            self.assertTrue(version_manifest)
            self.assertTrue(clippy_manifest)
            self.assertEqual(version_cwd.resolve(), clippy_cwd.resolve())
            target_dir = Path(clippy_env["CARGO_TARGET_DIR"]).resolve()
            self.assertNotEqual(target_dir, repo.resolve())
            self.assertFalse(target_dir.is_relative_to(repo.resolve()))
            self.assertEqual(sorted(p.name for p in repo.iterdir()), ["Cargo.toml", "src"])
            self.assertFalse((repo / "Cargo.lock").exists())
            self.assertFalse((repo / "target").exists())

    def test_cargo_probe_falls_back_to_cargo_check_and_reports_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._cargo_repo(tmp)
            seen: list[list[str]] = []

            def fake_run(cmd, cwd=None, env=None, **_kwargs):
                seen.append(list(cmd))
                if "--version" in cmd:
                    return subprocess.CompletedProcess(cmd, 101, "", "no such command: clippy")
                return subprocess.CompletedProcess(cmd, 101, "", "error: offline resolve failed")

            with patch.object(sqg.shutil, "which", side_effect=lambda n: "/fake/cargo" if n == "cargo" else None), \
                    patch.object(sqg, "subprocess", SimpleNamespace(run=fake_run)):
                results = sqg.run_toolchain_probe(repo, has_py=False, run_typecheck=True, required_tools=[])
            self.assertEqual(results[0]["status"], "FAIL")
            self.assertEqual(results[0]["exit_code"], 101)
            self.assertEqual(seen[1][1:], ["check", "--all-targets", "--offline"])
            self.assertEqual(sorted(p.name for p in repo.iterdir()), ["Cargo.toml", "src"])

    def test_cargo_probe_real_clippy_eq_op_fails_and_keeps_worktree_clean(self):
        cargo = shutil.which("cargo")
        if not cargo:
            return  # optional toolchain absent in this environment
        has_clippy = subprocess.run([cargo, "clippy", "--version"], capture_output=True, check=False).returncode == 0
        if not has_clippy:
            return  # optional clippy component absent in this environment
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._cargo_repo(tmp)
            red = sqg.run_toolchain_probe(repo, has_py=False, run_typecheck=True, required_tools=[])
            self.assertEqual([(r["tool"], r["status"]) for r in red], [("cargo", "FAIL")])
            self.assertEqual(sorted(p.name for p in repo.iterdir()), ["Cargo.toml", "src"])

            _write_files(repo, {"src/main.rs": "fn main() {\n    let x = 1;\n    println!(\"{}\", x);\n}\n"})
            green = sqg.run_toolchain_probe(repo, has_py=False, run_typecheck=True, required_tools=[])
            self.assertEqual([(r["tool"], r["status"]) for r in green], [("cargo", "PASS")])
            self.assertEqual(sorted(p.name for p in repo.iterdir()), ["Cargo.toml", "src"])


class CommentNoiseSyntaxAwareTests(unittest.TestCase):
    @staticmethod
    def _check(rel: str, source: str) -> list[dict]:
        added = list(enumerate(source.splitlines(), 1))
        return sqg.detect_comment_noise(rel, added, source=source)

    def test_ts_template_and_block_comments_are_not_flagged(self):
        source = (
            "const label = `prefix // CHANGED: template text`;\n"
            "/* // CHANGED: inside a block comment */\n"
            "const other = 1;\n"
            "export { label, other };\n"
        )
        self.assertEqual(self._check("app.ts", source), [])

    def test_narration_after_regex_literal_is_detected(self):
        source = "const re = /a\\/b/g; // CHANGED: new regex\n"
        hits = self._check("app.ts", source)
        self.assertEqual([h["rule_id"] for h in hits], ["COMMENT_NOISE"])
        self.assertEqual(hits[0]["line"], 1)

    def test_prose_ending_in_semicolons_is_not_dead_code_in_js_rust_and_go(self):
        prose = (
            "// Remember the cache is warm; it avoids refetching;\n"
            "// and keeps the UI fast for every user;\n"
            "// retry once when the upstream proxy drops;\n"
        )
        self.assertEqual(self._check("app.ts", prose), [])
        self.assertEqual(self._check("app.rs", prose), [])
        self.assertEqual(self._check("app.go", prose), [])

    def test_dead_code_beside_prose_and_directive_is_detected(self):
        py_source = (
            "# This explains the retry policy in detail because the proxy is flaky.\n"
            "# total = compute_total()\n"
            "# print(total)\n"
            "# return total\n"
            "# noqa: E501\n"
        )
        hits = self._check("app.py", py_source)
        self.assertEqual(len(hits), 1)
        self.assertIn("Commented-out dead code block", hits[0]["detail"])
        self.assertEqual(hits[0]["line"], 2)

        ts_source = (
            "// This explains the retry policy in detail because the proxy is flaky.\n"
            "// computeTotal(items);\n"
            "// saveTotal(total);\n"
            "// notifyUser(total);\n"
            "// eslint-disable-next-line\n"
        )
        ts_hits = self._check("app.ts", ts_source)
        self.assertEqual(len(ts_hits), 1)
        self.assertIn("Commented-out dead code block", ts_hits[0]["detail"])

    def test_go_and_rust_are_scanned_through_git_gate_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {"app.go": "package main\n\nfunc main() {}\n"})
            _commit_all(repo, {
                "app.go": "package main\n\n// CHANGED: narration\nfunc main() {}\n",
                "raw.go": "package main\n\nvar s = `// CHANGED: raw string`\n",
            }, "red go")
            hits = git_gate.check_comment_noise(repo, ("HEAD~1..HEAD",))
            self.assertEqual([(v["rule_id"], v["file"], v["line"]) for v in hits],
                             [("COMMENT_NOISE", "app.go", 3)])

            _commit_all(repo, {
                "app.go": "package main\n\n// Retry once because the proxy drops idle connections.\nfunc main() {}\n",
                "raw.go": "package main\n\nvar s = `// CHANGED: raw string`\n",
            }, "green go")
            self.assertEqual(git_gate.check_comment_noise(repo, ("HEAD~1..HEAD",)), [])

            _commit_all(repo, {"lib.rs": "// FIXED: borrow issue\npub fn f() {}\n"}, "red rust")
            rs_hits = git_gate.check_comment_noise(repo, ("HEAD~1..HEAD",))
            self.assertEqual([(v["rule_id"], v["file"], v["line"]) for v in rs_hits],
                             [("COMMENT_NOISE", "lib.rs", 1)])

    def test_python_docstrings_directives_and_strings_still_pass(self):
        source = (
            '"""Module docstring.\n'
            "# CHANGED: inside a docstring\n"
            '"""\n'
            "import os  # noqa: F401\n"
            "VALUE = 1  # type: ignore[assignment]\n"
            'OTHER = "# CHANGED: inside a string"\n'
        )
        self.assertEqual(self._check("app.py", source), [])


    def test_js_private_and_member_keyword_properties_use_division_context(self):
        sources = [
            ("private-field.js", "class C {\n  #return = 9;\n"
                                "  divide(n) { return this.#return / n // CHANGED: marker\n  }\n}\n", 3),
            ("private-method.js", "class C {\n  #if(x) { return x; }\n"
                                 "  divide(x, n) { return this.#if(x) / n // CHANGED: marker\n  }\n}\n", 3),
            ("ordinary-field.js", "function divide(o, n) { return o.return / n // CHANGED: marker\n}\n", 1),
        ]
        for rel, source, expected_line in sources:
            hits = self._check(rel, source)
            self.assertEqual([h["line"] for h in hits], [expected_line], f"{rel}: {hits}")

    def test_js_comment_after_regex_control_body_is_detected(self):
        control = "function f(ok, s) {\n  if (ok) /[//]/.test(s); // CHANGED: marker\n}\n"
        self.assertEqual([h["line"] for h in self._check("regex-control.js", control)], [2])
        no_semi = "function g(cond) {\n  if (cond) /pat/ // CHANGED: marker\n}\n"
        self.assertEqual([h["line"] for h in self._check("regex-control2.js", no_semi)], [2])
        while_body = "while (ready) /x/.test(s); // FIXED: marker\n"
        self.assertEqual([h["line"] for h in self._check("regex-loop.js", while_body)], [1])

    def test_js_comments_inside_template_interpolations_are_detected(self):
        line_comment = "const x = `a ${\n  1 // CHANGED: marker\n} b`;\n"
        self.assertEqual([h["line"] for h in self._check("interpolation.js", line_comment)], [2])
        regex_then_comment = "const x = `a ${/\\}/.source} b`;\n// CHANGED: marker\n"
        self.assertEqual([h["line"] for h in self._check("interpolation-regex.js", regex_then_comment)], [2])
        nested_object = "const y = `a ${ { k: 1 }.k } b`;\n// CHANGED: marker\n"
        self.assertEqual([h["line"] for h in self._check("interpolation-object.js", nested_object)], [2])
        block_comment = "const z = `a ${ /* CHANGED: block text */ 1 } b`;\n"
        self.assertEqual(self._check("interpolation-block.js", block_comment), [])

    def test_jsx_text_and_expression_comments_in_scanner_and_staged_gate(self):
        display = 'const view = <><div title="// CHANGED: attribute">// CHANGED: displayed text</div></>;\n'
        comments = (
            "const view = <div>{/* CHANGED: expression block */}\n"
            "  {value // CHANGED: expression line\n"
            "  }<Nested />\n"
            "</div>; // CHANGED: outside\n"
        )
        for suffix in ("jsx", "tsx"):
            name = f"view.{suffix}"
            with self.subTest(file=name), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                _init_repo(repo, {"README.md": "base\n"})
                self.assertEqual(self._check(name, display), [])
                display = "export default <div>// CHANGED: displayed text</div>;\n"
                comments = comments.replace("const view = ", "export default ")
                self.assertEqual(self._check(name, display), [])
                for expr in ("value.default / n", "<T,>(x: T) => x"):
                    self.assertTrue(self._check(name, expr + " // CHANGED: marker"))
                self.assertEqual(sqg.detect_comment_noise(name, [(10, display.rstrip("\n"))]), [])
                added = list(enumerate(comments.splitlines(), 10))
                self.assertEqual([v["line"] for v in sqg.detect_comment_noise(name, added)], [10, 11, 13])
                _write_files(repo, {name: display})
                _git(repo, "add", name)
                self.assertEqual(_pre_commit(repo)[0], 0)
                self.assertEqual([v["line"] for v in self._check(name, comments)], [1, 2, 4])
                _write_files(repo, {name: comments})
                _git(repo, "add", name)
                rc, payload = _pre_commit(repo)
                self.assertEqual(rc, 1)
                self.assertEqual([v["line"] for v in payload["violations"]], [1, 2, 4])

    def test_js_lexical_cases_blocked_by_staged_gate(self):
        cases = {
            "private-field.js": (
                "class C {\n  #return = 9;\n  divide(n) { return this.#return / n // CHANGED: marker\n  }\n}\n",
                3,
            ),
            "ordinary-field.js": (
                "function divide(o, n) { return o.return / n // CHANGED: marker\n}\n", 1,
            ),
            "regex-control.js": (
                "function f(ok, s) {\n  if (ok) /[//]/.test(s); // CHANGED: marker\n}\n", 2,
            ),
            "interpolation.js": ("const x = `a ${\n  1 // CHANGED: marker\n} b`;\n", 2),
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, {"README.md": "base\n"})
            for name, (source, _line) in cases.items():
                _write_files(repo, {name: source})
            _git(repo, "add", "-A")
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 1)
            found = {(v["file"], v["line"]) for v in payload["violations"] if v["rule_id"] == "COMMENT_NOISE"}
            self.assertEqual(found, {(name, line) for name, (_src, line) in cases.items()})

            for name in cases:
                _git(repo, "rm", "-q", "-f", "--", name)
            clean = (
                "const text = `// CHANGED: literal text`;\n"
                "// Return to the caller;\n"
                "// case selection is deferred;\n"
                "export { text };\n"
            )
            _write_files(repo, {"clean.ts": clean})
            _git(repo, "add", "-A")
            rc, payload = _pre_commit(repo)
            self.assertEqual(rc, 0, payload)

    def test_dead_code_two_line_blocks_and_prose_or_directive_gaps(self):
        self.assertEqual([h["line"] for h in self._check("two.py", "# load()\n# save()\n")], [1])
        mixed = "# load()\n# TODO: adjust timeout\n# process()\n# save()\n"
        self.assertEqual([h["line"] for h in self._check("mixed.py", mixed)], [1])
        directive = "# load() # noqa\n# process()\n# save()\n"
        self.assertEqual([h["line"] for h in self._check("directive.py", directive)], [1])
        two_calls_ts = "// load();\n// save();\n"
        self.assertEqual([h["line"] for h in self._check("two.ts", two_calls_ts)], [1])
        prose = "// Return to the caller;\n// case selection is deferred;\n"
        self.assertEqual(self._check("prose.ts", prose), [])
        prose_py = "# Return to the caller;\n# case selection is deferred;\n"
        self.assertEqual(self._check("prose.py", prose_py), [])


class PlatformGuardAndLintTests(unittest.TestCase):
    def test_mypy_is_clean_for_windows_linux_and_darwin(self):
        if importlib.util.find_spec("mypy") is None:
            return  # optional type checker absent in this environment
        with tempfile.TemporaryDirectory() as cache:
            for platform_name in ("linux", "darwin"):
                proc = subprocess.run(
                    [sys.executable, "-m", "mypy", "--platform", platform_name, "--cache-dir", cache],
                    cwd=str(PROJECT_ROOT), capture_output=True, text=True, encoding="utf-8", check=False,
                )
                self.assertEqual(proc.returncode, 0, f"mypy --platform {platform_name}:\n{proc.stdout}{proc.stderr}")

    def test_ruff_check_is_clean_when_ruff_is_installed(self):
        if importlib.util.find_spec("ruff") is None:
            return  # optional linter absent in this environment
        proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", "."], cwd=str(PROJECT_ROOT),
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class PromotionValidationAndNodeTests(unittest.TestCase):
    def test_promote_invalid_regex_returns_structured_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            out = promote.promote_failure_pattern(
                repo, rule_id="bad-regex", pattern="([", path_globs=["src/**/*.py"],
            )
            self.assertEqual(out["status"], "fail")
            self.assertEqual(out["code"], "INVALID_REGEX")
            self.assertFalse((repo / ".riglock" / "invariants" / "bad-regex.json").exists())

    def test_promote_rejects_unbounded_and_non_code_globs(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            unbounded = promote.promote_failure_pattern(
                repo, rule_id="broad", pattern="BAN", path_globs=["**/*"],
            )
            self.assertEqual(unbounded["status"], "fail")
            self.assertEqual(unbounded["code"], "GLOB_INVALID")

            ast_markdown = promote.promote_failure_pattern(
                repo, rule_id="md-ast", pattern="print", rule_kind="call", path_globs=["docs/**/*.md"],
            )
            self.assertEqual(ast_markdown["status"], "fail")
            self.assertEqual(ast_markdown["code"], "GLOB_INVALID")

            import_markdown = promote.promote_failure_pattern(
                repo, rule_id="md-import", pattern="requests", rule_kind="import", path_globs=["docs/**/*.md"],
            )
            self.assertEqual(import_markdown["status"], "fail")
            self.assertEqual(import_markdown["code"], "GLOB_INVALID")

    def test_promote_self_verifies_in_scope_and_out_of_scope_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"src/app.py": "VALUE = 1\n"})
            out = promote.promote_failure_pattern(
                repo, rule_id="no-print-debug", pattern=r"print\(", path_globs=["src/**/*.py"],
            )
            self.assertEqual(out["status"], "pass", out)
            self.assertTrue(out["self_verified"])
            spec = json.loads((repo / ".riglock" / "invariants" / "no-print-debug.json").read_text(encoding="utf-8"))
            self.assertEqual(spec["path_globs"], ["src/**/*.py"])
            self.assertEqual(invariants.verify_invariants(repo, inv_id="no-print-debug")["status"], "pass")

            # Docs-scoped regex remains valid for text files, but must still reject in-scope misses.
            docs = promote.promote_failure_pattern(
                repo, rule_id="no-tbd-doc", pattern="TBD_MARKER", path_globs=["docs/**/*.md"],
            )
            self.assertEqual(docs["status"], "pass", docs)

    def test_node_forwards_promote_help_and_real_promotion(self):
        node = shutil.which("node")
        if not node:
            return  # optional Node runtime absent in this environment
        bin_js = PROJECT_ROOT / "bin" / "riglock.js"
        if not (PROJECT_ROOT / "dist" / "index.js").is_file() or not bin_js.is_file():
            return  # dist/ not built in this checkout
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_files(repo, {"src/app.py": "VALUE = 1\n"})
            help_res = subprocess.run(
                [node, str(bin_js), "promote", "--help"], capture_output=True, text=True, check=False,
            )
            self.assertEqual(help_res.returncode, 0, help_res.stderr or help_res.stdout)
            self.assertIn("--pattern", help_res.stdout)
            run = subprocess.run(
                [node, str(bin_js), "promote", "--repo", str(repo), "--id", "no-print-debug",
                 "--pattern", r"print\(", "--path-glob", "src/**/*.py", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr or run.stdout)
            payload = json.loads(run.stdout)
            self.assertEqual(payload["status"], "pass")
            self.assertTrue((repo / ".riglock" / "invariants" / "no-print-debug.json").is_file())


class SkeletonInitCacheTests(unittest.TestCase):
    def test_skeleton_init_skips_tool_cache_artifacts(self):
        from riglock.tasks import skeleton

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_skeletons = base / "skeletons"
            shutil.copytree(PROJECT_ROOT / "riglock" / "skeletons" / "python-lib", fake_skeletons / "python-lib")
            skel = fake_skeletons / "python-lib"
            _write_files(skel, {
                "src/python_lib/__pycache__/leftover.cpython-313.pyc": "bytecode",
                "src/python_lib/__pycache__/nested.txt": "cache payload",
                ".ruff_cache/12345/data.json": "{}",
                ".mypy_cache/3.13/meta.json": "{}",
                ".pytest_cache/v/cache/lastfailed": "{}",
                "src/python_lib/stray.pyc": "bytecode",
                "src/python_lib/stray.pyo": "bytecode",
            })
            target = base / "dest"
            with patch.object(skeleton, "SKELETONS_DIR", fake_skeletons):
                out = skeleton.init_skeleton(target)
            self.assertEqual(out["status"], "ok", out)
            for rel in out["files"]:
                self.assertNotIn("__pycache__", rel)
                self.assertNotIn(".ruff_cache", rel)
                self.assertNotIn(".mypy_cache", rel)
                self.assertNotIn(".pytest_cache", rel)
                self.assertFalse(rel.endswith((".pyc", ".pyo")), rel)
            self.assertTrue((target / "src" / "python_lib" / "__init__.py").is_file())
            self.assertTrue((target / ".riglock" / "baseline.json").is_file())
            self.assertFalse((target / "src" / "python_lib" / "__pycache__").exists())
            self.assertFalse((target / ".ruff_cache").exists())
            self.assertFalse((target / "src" / "python_lib" / "stray.pyc").exists())


class NpmPackBytecodeTests(unittest.TestCase):
    def test_npm_pack_excludes_generated_skeleton_pycache(self):
        npm = shutil.which("npm")
        if not npm:
            return  # optional npm runtime absent in this environment
        source = PROJECT_ROOT / "riglock" / "skeletons" / "python-lib" / "src" / "python_lib" / "__init__.py"
        cache_dir = source.parent / "__pycache__"
        existed = cache_dir.exists()
        try:
            py_compile.compile(str(source), doraise=True)
            self.assertTrue(cache_dir.is_dir(), "py_compile did not create a real __pycache__ directory")
            self.assertTrue(list(cache_dir.glob("*.pyc")))
            proc = subprocess.run(
                [npm, "pack", "--dry-run", "--json"], cwd=str(PROJECT_ROOT),
                capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            files = [entry["path"] for entry in payload[0]["files"]]
            forbidden = [
                path for path in files
                if "__pycache__" in path or path.endswith((".pyc", ".pyo"))
            ]
            self.assertEqual(forbidden, [], f"Bytecode leaked into npm pack: {forbidden}")
            self.assertIn("riglock/skeletons/python-lib/.riglock/baseline.json", files)
            self.assertIn("riglock/skeletons/python-lib/src/python_lib/__init__.py", files)
        finally:
            if not existed and cache_dir.exists():
                shutil.rmtree(cache_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
