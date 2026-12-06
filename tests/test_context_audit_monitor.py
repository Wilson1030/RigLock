"""Verify the optional context audit's exit codes, privacy, and recommendations."""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from riglock.cli import main


class TestContextAudit(unittest.TestCase):
    def test_healthy_silence_and_all_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
            source = root / "example.py"
            source.write_text("pass\n", encoding="utf-8")
            telemetry = root / "telemetry.jsonl"
            sample = {"project": "private-workspace", "gate_retries": 1,
                      "stage_ms": {"check": 61_000}, "tokens_in": 51_000, "tokens_out": 500}
            telemetry.write_text((json.dumps(sample) + "\n") * 4, encoding="utf-8")
            baseline = root / "baseline.json"
            args = ["audit-check", "--repo", tmp, "--json"]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main([*args, "--write-baseline", str(baseline)]), 0)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(json.loads(baseline.read_text(encoding="utf-8")), {"source_loc": 1})
            (root / "AGENTS.md").write_text("Long instructions.\n", encoding="utf-8")
            source.write_text("pass\n" * 4, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main([*args, "--baseline", str(baseline), "--max-doc-bytes", "10",
                                       "--telemetry", str(telemetry)]), 2)
            observed = out.getvalue()
            self.assertNotIn("private-workspace", observed)
            self.assertNotIn(tmp, observed)
            results = {item["metric"]: (item["skill"], item.get("mode"))
                       for item in json.loads(observed)["recommendations"]}
            self.assertEqual(results, {
                "agent_doc_bytes": ("context-ablation-audit", None),
                "source_loc": ("extreme-optimization", "delete-half"),
                "strike_rate": ("extreme-optimization", "cut-token-burn"),
                "latency_ms": ("extreme-optimization", "100x-speed"),
                "tokens": ("extreme-optimization", "cut-token-burn"),
            })
