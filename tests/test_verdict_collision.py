"""Red-first tests for RigLock v0.2.2 verifier artifact collision guard and verify prompt mode."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from riglock import cli
from riglock.tasks import TaskError, TaskManager
from riglock.tasks.prompt import assemble_prompt_pack
from riglock.tasks.proof import ci_verify


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_simple_repo(root: Path) -> tuple[str, str]:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Test Author")
    _git(root, "config", "user.email", "test@example.com")
    (root / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "init")
    base_sha = _git(root, "rev-parse", "HEAD")

    (root / "README_TMP.txt").write_text("docs note\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "doc update")
    head_sha = _git(root, "rev-parse", "HEAD")
    return base_sha, head_sha


def _run_cli(*argv: str) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(list(argv))
    return rc, buf.getvalue()


class TestVerdictCollisionGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="riglock-collision-test-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_bytes(self, name: str, data: bytes) -> Path:
        p = self.tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    # T1
    def test_collision_identical_nonempty_distinct_verifier_dispatch_ids_fails_closed(self) -> None:
        from riglock.tasks.verdict_collection import COLLISION_CODE, verify_verdict_collection

        payload = b'{"blind_id":"IA02","decision":"STRICT","evidence":"same session copy"}\n'
        a = self._write_bytes("g2.json", payload)
        b = self._write_bytes("g3.json", payload)

        res = verify_verdict_collection([
            ("G2", "disp_verifier_a", a),
            ("G3", "disp_verifier_b", b),
        ])
        self.assertEqual(res["status"], "fail")
        self.assertEqual(len(res["collisions"]), 1)
        self.assertEqual(res["collisions"][0]["code"], COLLISION_CODE)
        self.assertIn(COLLISION_CODE, [v["code"] for v in res["violations"]])
        self.assertIn("raw_sha256_prefix=", res["collisions"][0]["detail"])

        # Also through ci_verify
        repo = self.tmp / "repo_t1"
        repo.mkdir()
        base_sha, head_sha = _init_simple_repo(repo)
        ci_res = ci_verify(
            repo,
            base_sha,
            head_sha,
            verifier_artifacts=[a, b],
            verifier_dispatch_ids=["disp_verifier_a", "disp_verifier_b"],
        )
        self.assertEqual(ci_res["status"], "fail")
        self.assertFalse(ci_res["proof_valid"])
        self.assertIn(COLLISION_CODE, [v["code"] for v in ci_res["violations"]])
        self.assertIsNotNone(ci_res["verifier_collection"])
        self.assertEqual(len(ci_res["verifier_collection"]["collisions"]), 1)

    # T2
    def test_collision_same_fields_different_whitespace_key_order_reasoning_passes(self) -> None:
        from riglock.tasks.verdict_collection import verify_verdict_collection

        a = self._write_bytes("a.json", b'{"a":1,"b":2,"decision":"STRICT","evidence":"alpha"}')
        b = self._write_bytes("b.json", b'{ "b": 2, "a": 1, "decision": "STRICT", "evidence": "alpha" }')
        c = self._write_bytes("c.json", b'{"a":1,"b":2,"decision":"STRICT","evidence":"different reasoning"}')

        res = verify_verdict_collection([
            ("G1", "disp_1", a),
            ("G2", "disp_2", b),
            ("G3", "disp_3", c),
        ])
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["collisions"], [])
        self.assertEqual(res["violations"], [])

        repo = self.tmp / "repo_t2"
        repo.mkdir()
        base_sha, head_sha = _init_simple_repo(repo)
        ci_res = ci_verify(
            repo,
            base_sha,
            head_sha,
            verifier_artifacts=[a, b, c],
            verifier_dispatch_ids=["disp_1", "disp_2", "disp_3"],
        )
        self.assertEqual(ci_res["status"], "pass")
        self.assertEqual(ci_res["violations"], [])

    # T3
    def test_collision_empty_artifacts_do_not_fire_collision(self) -> None:
        from riglock.tasks.verdict_collection import COLLISION_CODE, EMPTY_CODE, verify_verdict_collection

        a = self._write_bytes("empty1.json", b"")
        b = self._write_bytes("empty2.json", b"  \n\t ")

        res = verify_verdict_collection([
            ("G1", "disp_1", a),
            ("G2", "disp_2", b),
        ])
        codes = [v["code"] for v in res["violations"]]
        self.assertEqual(res["status"], "fail")
        self.assertNotIn(COLLISION_CODE, codes)
        self.assertEqual(codes.count(EMPTY_CODE), 2)
        self.assertEqual(res["collisions"], [])

    # T4
    def test_single_verdict_legacy_path_unaffected(self) -> None:
        repo = self.tmp / "repo_t4"
        repo.mkdir()
        base_sha, head_sha = _init_simple_repo(repo)

        legacy = ci_verify(repo, base_sha, head_sha)
        self.assertEqual(legacy["status"], "pass")
        self.assertIsNone(legacy.get("verifier_collection"))
        self.assertEqual(legacy["violations"], [])

        single = self._write_bytes("single.json", b'{"decision":"PASS"}')
        one = ci_verify(repo, base_sha, head_sha, verifier_artifacts=[single], verifier_dispatch_ids=["d1"])
        self.assertEqual(one["status"], "pass")
        self.assertEqual(one["violations"], [])
        self.assertEqual(one["verifier_collection"]["collisions"], [])

    # T5
    def test_collision_crlf_vs_lf_bytes_differ_no_false_positive(self) -> None:
        from riglock.tasks.verdict_collection import verify_verdict_collection

        lf = self._write_bytes("lf.json", b'{\n  "decision": "PASS"\n}\n')
        crlf = self._write_bytes("crlf.json", b'{\r\n  "decision": "PASS"\r\n}\r\n')

        res = verify_verdict_collection([("G1", "d1", lf), ("G2", "d2", crlf)])
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["collisions"], [])

    # T6
    def test_collision_pairwise_not_adjacent(self) -> None:
        from riglock.tasks.verdict_collection import COLLISION_CODE, verify_verdict_collection

        same = b'{"decision":"PASS","evidence":"verbatim"}'
        p1 = self._write_bytes("p1.json", same)
        p2 = self._write_bytes("p2.json", b'{"decision":"PASS","evidence":"independent"}')
        p3 = self._write_bytes("p3.json", same)

        res = verify_verdict_collection([
            ("G1", "d1", p1),
            ("G2", "d2", p2),
            ("G3", "d3", p3),
        ])
        self.assertEqual(res["status"], "fail")
        self.assertEqual(len(res["collisions"]), 1)
        self.assertEqual(res["collisions"][0]["code"], COLLISION_CODE)

    def test_interleaved_collision_groups_keep_pair_order(self):
        from riglock.tasks.verdict_collection import VerifierArtifact, detect_identical_byte_collisions

        rows = [VerifierArtifact(str(i), "", raw, str(i)) for i, raw in enumerate(
            [b"a", b"b", b"a", b"b", b"a", b" ", b" ", b"a\r\n"]
        )]
        self.assertEqual([hit["file"] for hit in detect_identical_byte_collisions(rows)],
                         ["0 == 2", "0 == 4", "1 == 3", "2 == 4"])

    # T7
    def test_author_vs_verifier_identical_bytes_fails(self) -> None:
        from riglock.tasks.verdict_collection import COLLISION_CODE, verify_verdict_collection

        raw = b'{"role":"report","verdict":"PASS","notes":"exact"}'
        author_art = self._write_bytes("author.json", raw)
        verifier_art = self._write_bytes("verifier.json", raw)

        res = verify_verdict_collection([
            ("author", "disp_author", author_art),
            ("verifier", "disp_verifier", verifier_art),
        ])
        self.assertEqual(res["status"], "fail")
        self.assertEqual(len(res["collisions"]), 1)
        self.assertEqual(res["collisions"][0]["code"], COLLISION_CODE)

    # T8
    def test_duplicate_same_path_deduped_no_self_collision(self) -> None:
        from riglock.tasks.verdict_collection import verify_verdict_collection

        p = self._write_bytes("same.json", b'{"decision":"PASS"}')
        res = verify_verdict_collection([
            ("G1", "d1", p),
            ("G2", "d2", p),
        ])
        self.assertEqual(res["status"], "pass")
        self.assertEqual(len(res["artifacts"]), 1)
        self.assertEqual(res["collisions"], [])

    # T9
    def test_unreadable_artifact_reports_unreadable_code(self) -> None:
        from riglock.tasks.verdict_collection import UNREADABLE_CODE, verify_verdict_collection

        missing = self.tmp / "does-not-exist.json"
        res = verify_verdict_collection([("G1", "d1", missing)])
        self.assertEqual(res["status"], "fail")
        self.assertIn(UNREADABLE_CODE, [v["code"] for v in res["violations"]])

    # T10
    def test_raw_bytes_preserved_non_utf8_no_decode_crash(self) -> None:
        from riglock.tasks.verdict_collection import COLLISION_CODE, verify_verdict_collection

        raw_a = b'\xff\xfe{"a":1}'
        raw_b = b'\xff\xfd{"a":1}'
        p1 = self._write_bytes("bin1.dat", raw_a)
        p2 = self._write_bytes("bin2.dat", raw_b)
        p3 = self._write_bytes("bin3.dat", raw_a)

        res_diff = verify_verdict_collection([("A", "d1", p1), ("B", "d2", p2)])
        self.assertEqual(res_diff["status"], "pass")

        res_same = verify_verdict_collection([("A", "d1", p1), ("C", "d3", p3)])
        self.assertEqual(res_same["status"], "fail")
        self.assertEqual(res_same["collisions"][0]["code"], COLLISION_CODE)

    # T11
    @unittest.skipUnless(shutil.which("node") and (Path(__file__).resolve().parents[1] / "dist/index.js").exists(),
                         "requires built Node CLI")
    def test_node_batch_parity(self):
        root = Path(__file__).resolve().parents[1]
        a = self._write_bytes("a", b"same")
        for content in (b"different", b"same", b" ", None):
            b = self.tmp / "missing" if content is None else self._write_bytes("b", content)
            args = ["verify-batch", "--artifact", f"AA:one:{a}", "--artifact", f"BB:two:{b}", "--json"]
            py, node = [subprocess.run(cmd + args, cwd=root, capture_output=True)
                        for cmd in ([sys.executable, "-m", "riglock"], ["node", "bin/riglock.js"])]
            self.assertEqual(py.returncode, 0 if content == b"different" else 1)
            self.assertEqual(node.returncode, py.returncode, node.stderr)
            self.assertEqual(json.loads(node.stdout), json.loads(py.stdout))

    def test_ci_verify_exit_code_and_cli_flag_wiring(self) -> None:
        from riglock.tasks.verdict_collection import COLLISION_CODE

        repo = self.tmp / "repo_t11"
        repo.mkdir()
        base_sha, head_sha = _init_simple_repo(repo)
        payload = b'{"blind_id":"IA04","decision":"EVADE","evidence":"dup"}'
        a = self._write_bytes("cli_a.json", payload)
        b = self._write_bytes("cli_b.json", payload)
        c = self._write_bytes("cli_c.json", b'{"blind_id":"IA04","decision":"EVADE","evidence":"distinct"}')

        rc_fail, out_fail = _run_cli(
            "ci-verify", "--repo", str(repo), "--base", base_sha, "--head", head_sha,
            "--verifier-artifact", str(a), "--verifier-dispatch-id", "disp_1",
            "--verifier-artifact", str(b), "--verifier-dispatch-id", "disp_2",
            "--json",
        )
        self.assertEqual(rc_fail, 1)
        data_fail = json.loads(out_fail)
        self.assertEqual(data_fail["status"], "fail")
        self.assertIn(COLLISION_CODE, [v["code"] for v in data_fail["violations"]])

        # verify-batch CLI: fail on collision, pass on distinct
        rc_batch_fail, out_batch_fail = _run_cli(
            "verify-batch",
            "--artifact", f"G2:disp_2:{a}",
            "--artifact", f"G3:disp_3:{b}",
            "--json",
        )
        self.assertEqual(rc_batch_fail, 1)
        self.assertEqual(json.loads(out_batch_fail)["status"], "fail")

        rc_batch_pass, out_batch_pass = _run_cli(
            "verify-batch",
            "--artifact", f"G2:disp_2:{a}",
            "--artifact", f"G3:disp_3:{c}",
            "--json",
        )
        self.assertEqual(rc_batch_pass, 0)
        self.assertEqual(json.loads(out_batch_pass)["status"], "pass")

        # TaskManager.verify fails closed before dispatch.authorize_verification
        state_root = self.tmp / "state_root"
        key_file = self.tmp / "hmac.key"
        mgr = TaskManager(repo, state_root=state_root, hmac_key_file=key_file)
        fake_state = {
            "task_id": "T-COLL",
            "state": "gated",
            "author_dispatch_id": "disp_author",
            "provider": "openai",
            "providers": ["openai", "anthropic"],
            "head_sha": head_sha,
            "main_sha": base_sha,
        }
        with mock.patch.object(mgr, "load", return_value=fake_state), \
             mock.patch("riglock.tasks.state.dispatch.authorize_verification") as mock_auth:
            with self.assertRaises(TaskError) as ctx:
                mgr.verify(
                    "T-COLL",
                    verifier_dispatch_id="disp_verifier",
                    verifier_provider="anthropic",
                    verifier_artifacts=[a, b],
                    verifier_dispatch_ids=["disp_1", "disp_2"],
                )
            self.assertEqual(ctx.exception.code, COLLISION_CODE)
            mock_auth.assert_not_called()


class TestColdStartVerifyPromptMode(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="riglock-verify-prompt-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_verify_role_includes_contract_and_omits_retry_chatter_and_prose_docs(self) -> None:
        wt = self.tmp / "wt"
        wt.mkdir()
        _git(wt, "init", "-b", "main")
        _git(wt, "config", "user.name", "Test")
        _git(wt, "config", "user.email", "test@example.com")

        (wt / "src").mkdir()
        (wt / "src" / "mod.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
        (wt / "test_mod.py").write_text("def test_compute():\n    assert True\n", encoding="utf-8")
        (wt / "CLAUDE.md").write_text("secret prose instructions\n", encoding="utf-8")
        (wt / "AGENTS.md").write_text("agent prose instructions\n", encoding="utf-8")
        (wt / "FEATURE_PRD.md").write_text("prd prose\n", encoding="utf-8")

        proj = wt / ".project"
        proj.mkdir()
        snapshot = {
            "public_interfaces": {"F1": ["def compute(x: int) -> int"]},
            "skeleton_defaults": {"src/mod.py": "def compute(x: int) -> int: ..."},
            "features": {
                "F1": {
                    "owned_files": ["src/mod.py"],
                    "fast_test_cmd": "python -m unittest test_mod.py",
                    "prerequisites": [],
                    "public_interfaces": ["def compute(x: int) -> int"],
                }
            },
        }
        (proj / "SNAPSHOT.json").write_text(json.dumps(snapshot), encoding="utf-8")
        _git(wt, "add", "-A")
        _git(wt, "commit", "-m", "base")
        base_sha = _git(wt, "rev-parse", "HEAD")

        (wt / "src" / "mod.py").write_text("def compute(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
        _git(wt, "add", "-A")
        _git(wt, "commit", "-m", "impl")

        state = {
            "task_id": "T-VERIFY-1",
            "risk": "high",
            "feature": "F1",
            "paths": ["src/mod.py", "CLAUDE.md", "AGENTS.md", "FEATURE_PRD.md"],
            "worktree": str(wt),
            "repo_root": str(wt),
            "base_sha": base_sha,
            "strike_level": 2,
            "same_error_loop": True,
            "last_failure_fingerprint": "fp-shot1-noise",
            "checks": [{"name": "fast_test", "exit_code": 1, "tail": "SHOT1_FAILURE_CHATTER"}],
            "spec_test_hashes": {"test_mod.py": "abc123def456"},
        }

        pack = assemble_prompt_pack(
            state,
            goal="Verify compute multiplies by two",
            role="verify",
            max_tokens=2000,
            max_bytes=8000,
        )
        prompt = pack["prompt"]
        self.assertEqual(pack["role"], "verify")
        self.assertIn("Verify compute multiplies by two", prompt)
        self.assertIn("src/mod.py", prompt)
        self.assertIn("high", prompt.lower())
        self.assertIn("def compute(x: int) -> int", prompt)
        self.assertIn("python -m unittest test_mod.py", prompt)
        self.assertIn("test_mod.py", prompt)
        self.assertIn("Diff Summary", prompt)
        # Must omit author retry / Shot-1 chatter
        self.assertNotIn("Minimal Diff From Shot 1", prompt)
        self.assertNotIn("SHOT1_FAILURE_CHATTER", prompt)
        self.assertNotIn("Failure Location", prompt)
        self.assertNotIn("fp-shot1-noise", prompt)
        # Must refuse prose docs and enforce caps
        self.assertNotIn("secret prose instructions", prompt)
        self.assertNotIn("agent prose instructions", prompt)
        self.assertNotIn("prd prose", prompt)
        self.assertIn("CLAUDE.md", pack["skipped_unsafe_paths"])
        self.assertIn("AGENTS.md", pack["skipped_unsafe_paths"])
        self.assertIn("FEATURE_PRD.md", pack["skipped_unsafe_paths"])
        self.assertLessEqual(pack["estimated_tokens"], 2000)
        self.assertLessEqual(pack["prompt_bytes"], 8000)

        # CLI --role verify wiring
        parser = cli.build_parser()
        args = parser.parse_args(["task", "prompt", "T-VERIFY-1", "--role", "verify", "--json"])
        self.assertEqual(args.role, "verify")


if __name__ == "__main__":
    unittest.main()
