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
            self.assertEqual(g7["violations_caught"], 4)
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


if __name__ == "__main__":
    unittest.main()
