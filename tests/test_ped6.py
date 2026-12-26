"""Portable PED 6.0 slice and local runner regressions."""
import ast
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from riglock.harnesses import context_slice, run_check


class ContextTests(unittest.TestCase):
    def test_mapped_symbol_after_early_outline_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "many.py"
            source = "".join(f"def f{i}(): pass\n" for i in range(500))
            path.write_text(source+"class Tail:\n    @staticmethod\n    def run(): pass\n")
            feat = {"entrypoints": ["many.py:Tail.run", "many.py:f499", "many.py:missing"],
                    "invariants": ["Keep public results stable"], "shared_locks": ["boundary"]}
            text = context_slice._dispatch_slice(root, [path.name], "task", feat, 64)
            for value in ("502-503 Tail.run", "500-500 f499", "missing not found", "boundary",
                          "Keep public results stable", "callers not scanned", "mapped symbols only"):
                self.assertIn(value, text)
            self.assertNotIn("1-1 f0", text)

    def test_large_outline_keeps_scope_and_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "wide.py").write_text("".join("def f" + "x"*300 + str(i) + "(): pass\n" for i in range(50)))
            text = context_slice._dispatch_slice(root, ["wide.py"], "", {"invariants": ["stable"]}, 64)
            self.assertLessEqual(len(text), 4096)
            self.assertIn("truncated", text)
            self.assertIn("stable", text)
            with self.assertRaises(ValueError):
                context_slice._dispatch_slice(root, ["wide.py"], "", {"invariants": ["x"*4097]}, 64)

    def test_compact_never_walks_repo_and_full_reuses_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".project").mkdir()
            (root / "m.py").write_text("def f(): pass\n@wrap\nasync def last(): pass\n")
            (root / "client.py").write_text("from m import f\nf()\n")
            feat = {"summary": "feature", "entrypoints": ["m.py:f", "m.py:last"], "owned_files": ["m.py"]}
            (root / ".project/FEATURE_MAP.json").write_text(json.dumps({"version": 1, "features": {"a": feat}}))
            with patch.object(context_slice, "_walk_python_files", side_effect=AssertionError):
                compact = context_slice.build_feature_slice(root, "a", compact=True)
                self.assertIn("2-3 last", compact)
                with self.assertRaises(ValueError):
                    context_slice.build_feature_slice(root, "missing", compact=True)
            with patch.object(context_slice.ast, "parse", wraps=ast.parse) as parse:
                full = context_slice.build_feature_slice(root, "a")
                self.assertIn("client.py", full)
                self.assertEqual(parse.call_count, 2)
            cache = {}
            context_slice.find_reverse_callers(root, ["m.py"], cache)
            self.assertEqual(list(cache), [(root / "m.py").resolve()])
            (root / "m.py").write_text("def f(:\n")
            self.assertIn("FEATURE_MAP_SYNTAX_ERROR", {v["rule_id"] for v in context_slice.validate_feature_map(root)})

    def test_expanding_an_explicit_scope_keeps_the_same_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".project").mkdir()
            (root / "mapped.py").write_text("def mapped(): pass")
            (root / "target.py").write_text("def requested(): pass")
            feat = {"owned_files": ["mapped.py"], "entrypoints": ["mapped.py:mapped"]}
            (root / ".project/FEATURE_MAP.json").write_text(json.dumps({"version": 1, "features": {"a": feat}}))
            for compact in (True, False):
                rendered = context_slice.build_feature_slice(root, "a", files=["target.py"], compact=compact)
                self.assertIn("requested", rendered)
                self.assertNotIn("def mapped()", rendered)

    def test_explicit_and_hidden_paths_confined_before_render(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for escape in ("../outside.py", str(root.parent / "outside.py"), "C:/file.py"):
                with self.assertRaisesRegex(ValueError, "project-relative"):
                    context_slice._render_feature(root, "x", {"entrypoints": [escape + ":hidden"]}, 1)
                for compact in (True, False):
                    with self.assertRaisesRegex(ValueError, "project-relative"):
                        context_slice.build_feature_slice(root, "", files=["safe.py", escape], compact=compact)

    def test_fallback_keeps_non_python_targets_and_rename_destination(self):
        payload = b"R  moved file.go\0original.go\0?? new.txt\0"
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "run") as git:
            git.return_value = subprocess.CompletedProcess([], 0, payload)
            result = context_slice.build_feature_slice(Path(tmp), "")
            self.assertIn("moved file.go, new.txt", result)
            self.assertNotIn("original.go", result)
            git.assert_called_once()

    def test_plain_command_needs_no_repository_or_digest(self):
        with patch("sys.argv", ["run_check.py", "--cmd", "test"]), redirect_stdout(io.StringIO()), \
             patch.object(run_check, "git_probe", side_effect=AssertionError), \
             patch.object(run_check, "compute_input_digest", side_effect=AssertionError), \
             patch.object(run_check, "run_command", return_value=(0, "", False)):
            self.assertEqual(run_check.main(), 0)

    def test_bounded_diagnostics_keep_error_and_utf8_limit(self):  #
        message = "x" * 64000 + " TypeError: invalid operand"
        result = run_check.extract_bounded_snippet(["noise"] * 70 + [message], 1)
        self.assertIn("TypeError: invalid operand", result[-1])
        self.assertLessEqual(len(result[-1]), 512)
        self.assertLessEqual(len(run_check.build_tail(["\U0001f600" * 5000]).encode()), 4096)

    def test_large_success_output_stays_bounded(self):  #
        out = io.StringIO()
        with patch("sys.argv", ["run_check.py", "--cmd", "test"]), redirect_stdout(out), \
             patch.object(run_check, "run_command", return_value=(0, "x" * 64000, False)):
            self.assertEqual(run_check.main(), 0)
        self.assertIn("[truncated]", out.getvalue())
        self.assertLess(len(out.getvalue()), 1024)

    def test_parallel_digest_retains_exact_status_file_patch_order(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True).stdout
            git("init", "-b", "main")
            (root / "app.py").write_text("value = 1\n")
            git("add", "app.py")
            git("-c", "user.name=PED", "-c", "user.email=ped@example.invalid", "commit", "-m", "seed")
            (root / "app.py").write_text("value = 2\n")
            git("add", "app.py")
            (root / "app.py").write_text("value = 3\n")
            (root / "untracked.bin").write_bytes(b"fixture\0")
            status = git("-c", "core.quotepath=false", "status", "--porcelain", "-z", "--untracked-files=all")
            expected = hashlib.sha256(b"check" + status)
            for record in status.split(b"\0")[:-1]:
                path = record[3:]
                expected.update(len(path).to_bytes(8, "big") + path)
                expected.update(hashlib.sha256((root / path.decode()).read_bytes()).digest())
            expected.update(git("diff", "--no-color", "--binary", "HEAD"))
            self.assertEqual(run_check.compute_input_digest(root, "check"), expected.hexdigest())
