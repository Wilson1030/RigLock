"""Unit tests for riglock.harnesses.static_quality_gate."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.harnesses import static_quality_gate as gate

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_files(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


class StaticQualityGateTests(unittest.TestCase):
    def test_top_level_circular_import_detected_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "a.py": "import b\n",
                    "b.py": "import a\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["cycles"], ["a -> b -> a"])
            self.assertEqual(report["violations"][0]["rule_id"], "CIRCULAR_IMPORT")

    def test_function_local_lazy_import_breaks_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "a.py": "import b\n",
                    "b.py": (
                        "def sync_use():\n"
                        "    import a\n"
                        "    return a\n\n"
                        "async def async_use():\n"
                        "    from a import something\n"
                        "    return something\n"
                    ),
                },
            )
            report = gate.evaluate_repo(root)
            self.assertTrue(report["passed"])
            self.assertEqual(report["cycles"], [])
            self.assertEqual(report["violations"], [])

    def test_type_checking_imports_do_not_trigger_circular_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "a.py": "import b\nimport c\n",
                    "b.py": (
                        "from typing import TYPE_CHECKING\n"
                        "if TYPE_CHECKING:\n"
                        "    import a\n"
                    ),
                    "c.py": (
                        "import typing\n"
                        "if typing.TYPE_CHECKING:\n"
                        "    from a import Helper\n"
                    ),
                },
            )
            report = gate.evaluate_repo(root)
            self.assertTrue(report["passed"])
            self.assertEqual(report["cycles"], [])
            self.assertEqual(report["violations"], [])

    def test_architecture_boundaries_enforced_for_top_level_and_local_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    ".project/RISK_POLICY.json": json.dumps(
                        {
                            "architecture_boundaries": [
                                {
                                    "rule_id": "NO_INFRA_IN_DOMAIN",
                                    "from_glob": "domain/*.py",
                                    "forbid_import": "infra.db",
                                },
                                {
                                    "rule_id": "NO_UI_IN_DOMAIN",
                                    "from_glob": "domain/*.py",
                                    "forbid_imports": ["ui.views"],
                                },
                            ]
                        }
                    ),
                    "infra/db.py": "VALUE = 1\n",
                    "ui/views.py": "VIEW = 1\n",
                    "domain/top_level.py": "import infra.db\n",
                    "domain/local_only.py": (
                        "def render():\n"
                        "    from ui import views\n"
                        "    return views\n"
                    ),
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["cycles"], [])
            rule_ids = {v["rule_id"] for v in report["violations"]}
            files = {v["file"] for v in report["violations"]}
            self.assertEqual(rule_ids, {"NO_INFRA_IN_DOMAIN", "NO_UI_IN_DOMAIN"})
            self.assertEqual(files, {"domain/top_level.py", "domain/local_only.py"})

    def test_run_toolchain_probe_resolves_cmd_and_local_tsc_and_reports_skip_vs_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tsconfig.json").write_text("{}", encoding="utf-8")

            # Case 1: shutil.which returns a Windows .cmd shim path -> subprocess receives full exe path.
            with patch.object(gate.shutil, "which", return_value=r"C:\tools\tsc.cmd"), patch.object(
                gate.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["tsc"], 0, "ok", ""),
            ) as run_mock:
                results = gate.run_toolchain_probe(root, has_py=False, run_typecheck=True, required_tools=[])
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "PASS")
            self.assertEqual(run_mock.call_args.args[0], [r"C:\tools\tsc.cmd", "--noEmit"])

            # Case 2: tsc not on PATH, but present in local node_modules/.bin/.
            tsc_name = "tsc.cmd" if os.name == "nt" else "tsc"
            local_tsc = root / "node_modules" / ".bin" / tsc_name
            local_tsc.parent.mkdir(parents=True, exist_ok=True)
            local_tsc.write_text("", encoding="utf-8")

            with patch.object(gate.shutil, "which", return_value=None), patch.object(
                gate.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([str(local_tsc)], 0, "", ""),
            ) as run_mock:
                results = gate.run_toolchain_probe(root, has_py=False, run_typecheck=True, required_tools=[])
            self.assertEqual(results[0]["status"], "PASS")
            self.assertEqual(run_mock.call_args.args[0], [str(local_tsc), "--noEmit"])

            # Case 3: Missing tool -> SKIP when optional, FAIL when required.
            local_tsc.unlink()
            with patch.object(gate.shutil, "which", return_value=None):
                skip_res = gate.run_toolchain_probe(root, has_py=False, run_typecheck=True, required_tools=[])
                fail_res = gate.run_toolchain_probe(root, has_py=False, run_typecheck=False, required_tools=["tsc"])
            self.assertEqual(skip_res[0]["status"], "SKIP")
            self.assertFalse(skip_res[0]["required"])
            self.assertEqual(fail_res[0]["status"], "FAIL")
            self.assertTrue(fail_res[0]["required"])
            self.assertEqual(fail_res[0]["exit_code"], 1)

    def test_riglock_repo_self_check_passes(self):
        report = gate.evaluate_repo(REPO_ROOT)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["cycles"], [])
        self.assertEqual(report["violations"], [])


if __name__ == "__main__":
    unittest.main()
