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
        py_count = len(gate.discover_python_files(REPO_ROOT))
        ts_count = len(gate.discover_ts_js_files(REPO_ROOT))
        self.assertGreater(ts_count, 0)
        self.assertEqual(report["files_scanned"], py_count + ts_count)

    def test_ts_js_circular_imports_esm_extensionless_and_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "src/a.ts": "import { b } from './b.js';\nexport const a = b;\n",
                    "src/b.ts": "import { c } from './sub';\nexport const b = c;\n",
                    "src/sub/index.ts": "import { a } from '../a';\nexport const c = a;\n",
                    "src/types.d.ts": "import './a';\n",
                    "dist/a.js": "import './b.js';\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["files_scanned"], 3)
            self.assertEqual(report["cycles"], ["src/a.ts -> src/b.ts -> src/sub/index.ts -> src/a.ts"])
            self.assertEqual(report["violations"][0]["rule_id"], "CIRCULAR_IMPORT")
            self.assertEqual(report["violations"][0]["file"], "src/a.ts")
            self.assertEqual(report["violations"][0]["line"], 1)

    def test_ts_js_type_only_imports_do_not_trigger_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "src/a.ts": (
                        "import { b } from './b';\n"
                        "import { c } from './c';\n"
                        "import { d } from './d';\n"
                        "export interface AType { id: string }\n"
                    ),
                    "src/b.ts": "import type { AType } from './a';\nexport const b = 1;\n",
                    "src/c.ts": "export type { AType } from './a';\nexport const c = 2;\n",
                    "src/d.ts": "import { type AType } from './a';\nexport const d = 3;\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertTrue(report["passed"], report)
            self.assertEqual(report["cycles"], [])
            self.assertEqual(report["violations"], [])

    def test_ts_js_ignores_comments_and_template_literals_with_exact_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    ".project/RISK_POLICY.json": json.dumps(
                        {
                            "architecture_boundaries": [
                                {
                                    "rule_id": "NO_REACT_IN_ENGINE",
                                    "from_glob": "src/engine/*.ts",
                                    "forbid_import": "react",
                                }
                            ]
                        }
                    ),
                    "src/engine/worker.ts": (
                        "// import { x } from '../ui/panel';\n"
                        "/*\n"
                        "  import { y } from 'react';\n"
                        "*/\n"
                        "const snippet = `\n"
                        "  import React from 'react';\n"
                        "  const url = 'http://example.com';\n"
                        "`;\n"
                        "const note = 'http://example.com // not a comment';\n"
                        "import { useState } from 'react';\n"
                    ),
                    "src/ui/panel.ts": "import '../engine/worker';\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["cycles"], [])
            self.assertEqual(len(report["violations"]), 1)
            self.assertEqual(report["violations"][0]["rule_id"], "NO_REACT_IN_ENGINE")
            self.assertEqual(report["violations"][0]["line"], 10)

    def test_ts_js_architecture_boundaries_internal_external_and_type_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    ".project/RISK_POLICY.json": json.dumps(
                        {
                            "architecture_boundaries": [
                                {
                                    "rule_id": "NO_UI_OR_REACT_IN_DOMAIN",
                                    "from_glob": "src/domain/**/*.ts",
                                    "forbid_imports": ["src/ui/**", "react"],
                                }
                            ]
                        }
                    ),
                    "src/ui/Button.ts": "export type ButtonProps = { label: string };\n",
                    "src/domain/service.ts": (
                        "import type { ButtonProps } from '../ui/Button.js';\n"
                        "import { useEffect } from 'react';\n"
                        "export type ServiceProps = ButtonProps;\n"
                    ),
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["cycles"], [])
            self.assertEqual(len(report["violations"]), 2)
            self.assertEqual([v["line"] for v in report["violations"]], [1, 2])
            self.assertTrue(all(v["rule_id"] == "NO_UI_OR_REACT_IN_DOMAIN" for v in report["violations"]))

    def test_ts_js_tsconfig_jsonc_paths_and_baseurl_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "tsconfig.json": (
                        "{\n"
                        "  // JSONC comment with trailing commas\n"
                        "  \"compilerOptions\": {\n"
                        "    \"baseUrl\": \".\",\n"
                        "    \"paths\": {\n"
                        "      \"@/*\": [\"src/*\"],\n"
                        "    },\n"
                        "  },\n"
                        "}\n"
                    ),
                    ".project/RISK_POLICY.json": json.dumps(
                        {
                            "architecture_boundaries": [
                                {
                                    "rule_id": "NO_UI_IN_CORE",
                                    "from_glob": "src/core/*.ts",
                                    "forbid_import": "src/ui/*",
                                }
                            ]
                        }
                    ),
                    "src/core/a.ts": "import { b } from '@/core/b';\nimport { btn } from '@/ui/btn';\nexport const a = b + btn;\n",
                    "src/core/b.ts": "import { a } from '@/core/a';\nexport const b = a;\n",
                    "src/ui/btn.ts": "export const btn = 1;\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["cycles"], ["src/core/a.ts -> src/core/b.ts -> src/core/a.ts"])
            rule_ids = {v["rule_id"] for v in report["violations"]}
            self.assertEqual(rule_ids, {"NO_UI_IN_CORE", "CIRCULAR_IMPORT"})

    def test_mixed_python_and_ts_repo_and_pure_ts_skips_python_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            mixed_root = _write_files(
                Path(tmp) / "mixed",
                {
                    "app.py": "import os\n",
                    "web/index.ts": "import { helper } from './helper';\nexport const x = helper;\n",
                    "web/helper.ts": "export const helper = 1;\n",
                },
            )
            mixed_report = gate.evaluate_repo(mixed_root)
            self.assertTrue(mixed_report["passed"], mixed_report)
            self.assertEqual(mixed_report["files_scanned"], 3)

            ts_only_root = _write_files(
                Path(tmp) / "ts_only",
                {
                    "tsconfig.json": "{}",
                    "src/index.ts": "export const ok = true;\n",
                },
            )
            with patch.object(gate.shutil, "which", return_value=None):
                ts_report = gate.evaluate_repo(ts_only_root, typecheck=True)
            self.assertTrue(ts_report["passed"], ts_report)
            self.assertEqual(ts_report["files_scanned"], 1)
            self.assertEqual([tc["tool"] for tc in ts_report["tool_checks"]], ["tsc"])

    def test_ts_js_ignores_imports_and_requires_inside_quoted_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    ".project/RISK_POLICY.json": json.dumps(
                        {
                            "architecture_boundaries": [
                                {
                                    "rule_id": "NO_REACT_OR_B",
                                    "from_glob": "src/*.ts",
                                    "forbid_imports": ["react", "src/b"],
                                }
                            ]
                        }
                    ),
                    "src/a.ts": (
                        "const example = \"import { x } from 'react'\";\n"
                        "const s = 'export { a } from \"./b\"';\n"
                        "const r = \"require('./b')\";\n"
                        "export const ok = example + s + r;\n"
                    ),
                    "src/b.ts": "import './a';\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertTrue(report["passed"], report)
            self.assertEqual(report["cycles"], [])
            self.assertEqual(report["violations"], [])

    def test_ts_js_mts_and_cts_supported_while_declarations_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "src/a.mts": "import { b } from './b.mjs';\nexport const a = b;\n",
                    "src/b.mts": "import { c } from './c.cjs';\nexport const b = c;\n",
                    "src/c.cts": "const a = require('./a.mjs');\nmodule.exports = { c: a };\n",
                    "src/types.d.mts": "import './a.mjs';\n",
                    "src/types.d.cts": "import './b.mjs';\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["files_scanned"], 3)
            self.assertEqual(report["cycles"], ["src/a.mts -> src/b.mts -> src/c.cts -> src/a.mts"])

    def test_walk_prunes_ignored_dirs_before_descending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    "src/index.ts": "export const ok = 1;\n",
                    "node_modules/pkg/index.ts": "import './index';\n",
                    "node_modules/pkg/mod.py": "import mod\n",
                    ".git/hooks/pre_commit.py": "import sys\n",
                    "dist/bundle.js": "import './bundle';\n",
                    ".project/03_EVIDENCE/sample.ts": "import './sample';\n",
                },
            )
            visited_dirs: list[str] = []
            real_walk = os.walk

            def tracking_walk(top, *args, **kwargs):
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
                    visited_dirs.append(Path(dirpath).resolve().relative_to(root.resolve()).as_posix())
                    yield dirpath, dirnames, filenames

            with patch.object(gate.os, "walk", side_effect=tracking_walk):
                report = gate.evaluate_repo(root)

            self.assertTrue(report["passed"], report)
            self.assertEqual(report["files_scanned"], 1)
            self.assertFalse(
                any("node_modules" in d or ".git" in d or "dist" in d or "03_EVIDENCE" in d for d in visited_dirs)
            )

    def test_ts_js_escaped_newline_string_and_nested_template_literals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _write_files(
                Path(tmp),
                {
                    ".project/RISK_POLICY.json": json.dumps(
                        {
                            "architecture_boundaries": [
                                {
                                    "rule_id": "NO_REACT",
                                    "from_glob": "src/*.ts",
                                    "forbid_import": "react",
                                }
                            ]
                        }
                    ),
                    "src/a.ts": (
                        "const s1 = \"foo\\\nimport { x } from 'react'\";\n"
                        "const s2 = `a ${`import x from 'react'`} b`;\n"
                        "const s3 = `${require('./b')}`;\n"
                        "export const ok = s1 + s2 + s3;\n"
                    ),
                    "src/b.ts": "import './a';\n",
                },
            )
            report = gate.evaluate_repo(root)
            self.assertFalse(report["passed"])
            self.assertEqual(report["cycles"], ["src/a.ts -> src/b.ts -> src/a.ts"])
            self.assertEqual([v["rule_id"] for v in report["violations"]], ["CIRCULAR_IMPORT"])


if __name__ == "__main__":
    unittest.main()
