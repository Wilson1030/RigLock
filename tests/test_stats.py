"""Unit and CLI integration tests for `riglock stats` local ROI ledger."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from riglock.cli import main
from riglock.stats import collect_stats, render_html, render_terminal

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class TestRiglockStats(unittest.TestCase):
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

    def test_empty_repo_and_missing_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            missing_logs = root / "no-logs"
            stats = collect_stats(repo=root, since="7d", log_dirs=[missing_logs])
            self.assertEqual(stats["repo_path"], str(root))
            self.assertFalse(stats["guardrails"]["has_guardrail_data"])
            self.assertEqual(stats["guardrails"]["gate_runs"], 0)
            self.assertFalse(stats["tokens"]["has_token_data"])
            self.assertIsNone(stats["tokens"]["cache_hit_rate"])
            self.assertIsNone(stats["context_diet"]["agent_doc_bytes"])

            term = render_terminal(stats, no_color=True)
            self.assertIn("n/a", term)
            self.assertNotRegex(term, _ANSI_RE)

    def test_telemetry_archive_and_since_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            now = datetime.now(timezone.utc)
            recent_iso = (now - timedelta(days=1)).isoformat(timespec="seconds")
            old_iso = (now - timedelta(days=20)).isoformat(timespec="seconds")

            telemetry = root / ".riglock" / "telemetry.jsonl"
            telemetry.parent.mkdir(parents=True, exist_ok=True)
            rows = [
                {
                    "ts": recent_iso,
                    "gate_retries": 1,
                    "violations_caught": 2,
                    "author_dispatch_id": "auth_1",
                    "verifier_dispatch_id": "ver_1",
                    "verdict": "fail",
                },
                {
                    "ts": recent_iso,
                    "gate_retries": 0,
                    "first_pass_green": True,
                    "author_dispatch_id": "auth_2",
                    "verifier_dispatch_id": "auth_2",
                    "verdict": "pass",
                },
                {
                    "ts": old_iso,
                    "gate_retries": 2,
                    "author_dispatch_id": "auth_old",
                    "verifier_dispatch_id": "ver_old",
                    "verdict": "blocked",
                },
            ]
            telemetry.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            archive_item = root / ".project" / "03_EVIDENCE" / "archive" / "20261216_120000_abc1234_t1"
            archive_item.mkdir(parents=True, exist_ok=True)
            (archive_item / "merge_audit.json").write_text(
                json.dumps({
                    "ts": recent_iso,
                    "gate_retries": 2,
                    "spawn_binding": {"author_dispatch_id": "auth_3"},
                    "verifier_binding": {"verifier_dispatch_id": "ver_3"},
                    "verdict": "pass",
                }),
                encoding="utf-8",
            )

            stats_7d = collect_stats(repo=root, since="7d", log_dirs=[root / "none"])
            g7 = stats_7d["guardrails"]
            self.assertTrue(g7["has_guardrail_data"])
            self.assertEqual(g7["gate_runs"], 3)
            self.assertEqual(g7["blocked_runs"], 2)
            self.assertEqual(g7["violations_caught"], 2)
            self.assertEqual(g7["strikes"], {"strike_1": 1, "strike_2": 1, "strike_3": 0})
            self.assertEqual(g7["blind_verifications"], 2)
            self.assertEqual(g7["blind_blocked"], 1)
            self.assertEqual(len(g7["daily_runs"]), 7)
            self.assertEqual(sum(g7["daily_runs"]), 3)

            stats_30d = collect_stats(repo=root, since="30d", log_dirs=[root / "none"])
            self.assertEqual(stats_30d["guardrails"]["gate_runs"], 4)
            self.assertEqual(stats_30d["guardrails"]["blind_verifications"], 3)
            self.assertEqual(stats_30d["guardrails"]["blind_blocked"], 2)

    def test_session_log_aggregation_and_models(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            log_dir = root / "logs"
            log_dir.mkdir()
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            events = [
                {
                    "timestamp": now_iso,
                    "message": {
                        "provider": "pi",
                        "model": "claude-sonnet-4",
                        "usage": {"input": 1000, "output": 200, "cacheRead": 3000},
                    },
                },
                {
                    "timestamp": now_iso,
                    "message": {
                        "provider": "pi",
                        "model": "gpt-5.4",
                        "usage": {"input": 500, "output": 100, "cacheRead": 500},
                    },
                },
            ]
            (log_dir / "session.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            stats = collect_stats(repo=root, since="7d", log_dirs=[log_dir])
            t = stats["tokens"]
            self.assertTrue(t["has_token_data"])
            self.assertEqual(t["tokens_in"], 1500)
            self.assertEqual(t["tokens_out"], 300)
            self.assertEqual(t["cache_read_tokens"], 3500)
            self.assertEqual(t["turns"], 2)
            self.assertIsNone(t["estimated_cost"])
            self.assertAlmostEqual(t["cache_hit_rate"], 3500 / (1500 + 3500), places=4)
            self.assertEqual([m["model"] for m in t["models"]], ["claude-sonnet-4", "gpt-5.4"])

    def test_terminal_themes_and_no_color(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            stats = collect_stats(repo=root, since="7d", log_dirs=[root / "none"])
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NO_COLOR", None)
                plain = render_terminal(stats, theme="blue", no_color=True)
                self.assertNotRegex(plain, _ANSI_RE)
                self.assertIn("+--", plain)

                blue = render_terminal(stats, theme="blue", no_color=False)
                purple = render_terminal(stats, theme="purple", no_color=False)
                self.assertIn("\x1b[38;2;10;132;255m", blue)
                self.assertIn("\x1b[38;2;167;139;250m", purple)

    def test_json_schema_completeness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = main(["stats", "--repo", str(root), "--log-dir", str(root / "none"), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            for key in ("repo", "repo_path", "window", "generated_at", "guardrails", "tokens", "context_diet"):
                self.assertIn(key, payload)
            self.assertEqual(payload["repo_path"], str(root))

    def test_html_self_contained_and_xss_escaped(self) -> None:
        stats = {
            "repo": '<script>alert("xss")</script>',
            "repo_path": "/tmp/evil",
            "window": "7d",
            "generated_at": "2026-12-17T00:00:00+00:00",
            "guardrails": {
                "has_guardrail_data": True,
                "gate_runs": 5,
                "blocked_runs": 2,
                "violations_caught": 3,
                "strikes": {"strike_1": 1, "strike_2": 1, "strike_3": 0},
                "blind_verifications": 2,
                "blind_blocked": 1,
                "daily_runs": [0, 1, 0, 2, 1, 0, 1],
            },
            "tokens": {
                "has_token_data": True,
                "tokens_in": 1000,
                "tokens_out": 250,
                "cache_read_tokens": 4000,
                "turns": 4,
                "cache_hit_rate": 0.8,
                "estimated_cost": None,
                "models": [{"model": '<img src=x onerror="alert(1)">', "total_tokens": 5250, "share_pct": 100.0}],
            },
            "context_diet": {
                "agent_doc_bytes": 12000,
                "max_doc_bytes": 45000,
                "doc_budget_pct": 26.7,
                "source_loc": 420,
            },
        }
        doc = render_html(stats)
        self.assertLess(len(doc.encode("utf-8")), 15_000)
        self.assertIn("<svg", doc)
        self.assertNotIn("http://", doc)
        self.assertNotIn("https://", doc)
        self.assertNotIn("<script>", doc)
        self.assertIn("&lt;script&gt;", doc)
        self.assertNotIn("<img ", doc)
        self.assertIn("&lt;img ", doc)

    def test_cli_integration_json_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            html_out = root / "out" / "roi.html"
            res_json = subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "stats", "--repo", str(root), "--log-dir", str(root / "none"), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            self.assertEqual(json.loads(res_json.stdout)["repo_path"], str(root))

            res_html = subprocess.run(
                [sys.executable, "-B", "-m", "riglock", "stats", "--repo", str(root), "--log-dir", str(root / "none"), "--no-color", "--html", str(html_out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res_html.returncode, 0, res_html.stderr)
            self.assertTrue(html_out.is_file())
            self.assertIn("<svg", html_out.read_text(encoding="utf-8"))

    def test_archive_telemetry_dedup_and_archive_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

            # Archive-only task with meta.json (gate_attempts=3 -> 2 retries) + merge_audit.json
            arch1 = root / ".project" / "03_EVIDENCE" / "archive" / "20261217_010000_aaa1111_t_arch"
            arch1.mkdir(parents=True)
            (arch1 / "meta.json").write_text(json.dumps({"task_id": "t_arch", "gate_attempts": 3}), encoding="utf-8")
            (arch1 / "merge_audit.json").write_text(
                json.dumps({
                    "ts": now_iso,
                    "task_id": "t_arch",
                    "head_sha": "aaa1111",
                    "spawn_binding": {"spawn_id": "sp_arch", "author_dispatch_id": "a1"},
                    "verifier_binding": {"verifier_dispatch_id": "v1"},
                    "verdict": "pass",
                }),
                encoding="utf-8",
            )

            # Shared task appearing in both telemetry.jsonl and archive -> must be counted once
            arch2 = root / ".project" / "03_EVIDENCE" / "archive" / "20261217_020000_bbb2222_t_shared"
            arch2.mkdir(parents=True)
            (arch2 / "merge_audit.json").write_text(
                json.dumps({
                    "ts": now_iso,
                    "task_id": "t_shared",
                    "head_sha": "bbb2222",
                    "spawn_binding": {"spawn_id": "sp_shared", "author_dispatch_id": "a2"},
                    "verifier_binding": {"verifier_dispatch_id": "v2"},
                    "verdict": "pass",
                }),
                encoding="utf-8",
            )
            telemetry = root / ".riglock" / "telemetry.jsonl"
            telemetry.parent.mkdir(parents=True)
            telemetry.write_text(
                json.dumps({"ts": now_iso, "task_id": "t_shared", "gate_retries": 1, "first_pass_green": False}) + "\n",
                encoding="utf-8",
            )

            g = collect_stats(repo=root, since="7d", log_dirs=[root / "none"])["guardrails"]
            self.assertEqual(g["gate_runs"], 2)
            self.assertEqual(g["blocked_runs"], 2)
            self.assertEqual(g["blind_verifications"], 2)
            self.assertEqual(g["strikes"], {"strike_1": 1, "strike_2": 1, "strike_3": 0})
            self.assertEqual(g["violations_caught"], 0)

    def test_retries_do_not_inflate_violations_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            telemetry = root / ".riglock" / "telemetry.jsonl"
            telemetry.parent.mkdir(parents=True)
            telemetry.write_text(
                json.dumps({"ts": now_iso, "task_id": "t_retry", "gate_retries": 2, "verdict": "fail"}) + "\n",
                encoding="utf-8",
            )
            g = collect_stats(repo=root, since="7d", log_dirs=[root / "none"])["guardrails"]
            self.assertEqual(g["blocked_runs"], 1)
            self.assertEqual(g["strikes"]["strike_2"], 1)
            self.assertEqual(g["violations_caught"], 0)

    def test_unknown_tokens_stay_none_and_codex_inclusive_cache_rate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

            # Missing cacheRead -> cache_read_tokens and cache_hit_rate must be None (not 0)
            missing_dir = root / "missing_cache"
            missing_dir.mkdir()
            (missing_dir / "pi.jsonl").write_text(
                json.dumps({
                    "timestamp": now_iso,
                    "message": {"provider": "pi", "model": "m1", "usage": {"input": 500, "output": 100}},
                }) + "\n",
                encoding="utf-8",
            )
            t_missing = collect_stats(repo=root, since="7d", log_dirs=[missing_dir])["tokens"]
            self.assertEqual(t_missing["tokens_in"], 500)
            self.assertIsNone(t_missing["cache_read_tokens"])
            self.assertIsNone(t_missing["cache_hit_rate"])

            # Codex inclusive input_tokens=1000 with cached_input_tokens=800 -> 800/1000 = 0.8
            codex_dir = root / "codex_logs"
            codex_dir.mkdir()
            codex_rows = [
                {"timestamp": now_iso, "type": "turn_context", "payload": {"model": "gpt-5.4"}},
                {
                    "timestamp": now_iso,
                    "type": "event_msg",
                    "payload": {
                        "type": "token_count",
                        "info": {
                            "total_token_usage": {
                                "input_tokens": 1000,
                                "output_tokens": 150,
                                "cached_input_tokens": 800,
                            }
                        },
                    },
                },
            ]
            (codex_dir / "rollout-1.jsonl").write_text("\n".join(json.dumps(r) for r in codex_rows) + "\n", encoding="utf-8")
            t_codex = collect_stats(repo=root, since="7d", log_dirs=[codex_dir])["tokens"]
            self.assertAlmostEqual(t_codex["cache_hit_rate"], 0.8, places=4)

    def test_since_overflow_and_invalid_windows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for bad in ("999999999d", "0d", "-5d", "bogus"):
                with self.assertRaises(ValueError):
                    collect_stats(repo=root, since=bad, log_dirs=[root / "none"])
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["stats", "--repo", str(root), f"--since={bad}"]), 2)

    def test_pure_ascii_and_ansi_stripped_in_no_color(self) -> None:
        stats = {
            "repo": "\x1b[31mEvilRepo\x1b[0m",
            "repo_path": "/tmp/evil",
            "window": "7d",
            "generated_at": "2026-12-17T00:00:00+00:00",
            "guardrails": {"has_guardrail_data": False, "daily_runs": [0] * 7},
            "tokens": {
                "has_token_data": True,
                "turns": 1,
                "tokens_in": 100,
                "tokens_out": 20,
                "cache_read_tokens": 50,
                "cache_hit_rate": 0.3333,
                "estimated_cost": None,
                "models": [{"model": "\x1b[32mhacked-model\x1b[0m", "total_tokens": 170, "share_pct": 100.0}],
            },
            "context_diet": {"agent_doc_bytes": None, "max_doc_bytes": 45000, "doc_budget_pct": None, "source_loc": None},
        }
        plain = render_terminal(stats, no_color=True)
        self.assertNotRegex(plain, _ANSI_RE)
        self.assertNotIn("\x1b", plain)
        self.assertTrue(all(ord(ch) < 128 for ch in plain))
        self.assertIn("EvilRepo", plain)
        self.assertIn("hacked-model", plain)

    def test_distinct_merges_same_task_id_not_collapsed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            telemetry = root / ".riglock" / "telemetry.jsonl"
            telemetry.parent.mkdir(parents=True)
            rows = [
                {"ts": now_iso, "task_id": "t_same", "head_sha": "aaa1111", "gate_retries": 0},
                {"ts": now_iso, "task_id": "t_same", "commit_sha": "bbb2222", "gate_retries": 1},
            ]
            telemetry.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            g = collect_stats(repo=root, since="7d", log_dirs=[root / "none"])["guardrails"]
            self.assertEqual(g["gate_runs"], 2)
            self.assertEqual(g["blocked_runs"], 1)

    def test_extreme_utc_overflow_and_future_daily_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            future_iso = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(timespec="seconds")
            telemetry = root / ".riglock" / "telemetry.jsonl"
            telemetry.parent.mkdir(parents=True)
            rows = [
                {"ts": "0001-01-01T00:00:00+14:00", "task_id": "t_min"},
                {"ts": "9999-12-31T23:59:59-14:00", "task_id": "t_max"},
                {"ts": future_iso, "task_id": "t_future"},
            ]
            telemetry.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            g = collect_stats(repo=root, since="7d", log_dirs=[root / "none"])["guardrails"]
            self.assertEqual(g["gate_runs"], 1)
            self.assertEqual(sum(g["daily_runs"]), 0)

    def test_osc_private_csi_and_non_ascii_stripped_in_no_color(self) -> None:
        stats = {
            "repo": "\x1b]0;pwn\x07\x1b[?25lRepo·Name",
            "repo_path": "/tmp/r",
            "window": "7d",
            "generated_at": "2026-12-17T00:00:00+00:00",
            "guardrails": {"has_guardrail_data": False, "daily_runs": [0] * 7},
            "tokens": {
                "has_token_data": True,
                "turns": 1,
                "tokens_in": 100,
                "tokens_out": 20,
                "cache_read_tokens": 50,
                "cache_hit_rate": 0.3333,
                "estimated_cost": None,
                "models": [{"model": "\x1b]8;;http://x\x1b\\mod·el\x1b[?25h", "total_tokens": 170, "share_pct": 100.0}],
            },
            "context_diet": {"agent_doc_bytes": None, "max_doc_bytes": 45000, "doc_budget_pct": None, "source_loc": None},
        }
        plain = render_terminal(stats, no_color=True)
        self.assertNotIn("\x1b", plain)
        self.assertTrue(all(ord(ch) < 128 for ch in plain))
        self.assertIn("Repo?Name", plain)
        self.assertIn("mod?el", plain)


if __name__ == "__main__":
    unittest.main()
