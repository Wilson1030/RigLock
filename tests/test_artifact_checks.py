"""Unit tests for riglock.harnesses.artifact_checks."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from xml.sax.saxutils import escape

from riglock.harnesses import artifact_checks as ac

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _doc_xml(paragraphs: list[str]) -> bytes:
    body = "".join(f"<w:p><w:r><w:t>{escape(p)}</w:t></w:r></w:p>" for p in paragraphs)
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<w:document xmlns:w="{W_NS}"><w:body>{body}</w:body></w:document>'
    ).encode("utf-8")


def _write_docx(path: Path, paragraphs: list[str], extra_xml: dict[str, bytes] | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", _doc_xml(paragraphs))
        for name, data in (extra_xml or {}).items():
            zf.writestr(name, data)
    return path


class DocxCheckTests(unittest.TestCase):
    def test_missing_and_invalid_docx(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = ac.check_docx(root / "missing.docx")
            self.assertEqual(missing["status"], "fail")
            self.assertEqual([v["rule_id"] for v in missing["violations"]], ["DOCX_MISSING"])

            bad_zip = root / "bad.docx"
            bad_zip.write_bytes(b"not-a-zip")
            res_bad = ac.check_docx(bad_zip)
            self.assertEqual(res_bad["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_bad["violations"]], ["DOCX_INVALID"])

            no_doc = root / "no_doc.docx"
            with zipfile.ZipFile(no_doc, "w") as zf:
                zf.writestr("word/styles.xml", b"<styles/>")
            res_no_doc = ac.check_docx(no_doc)
            self.assertEqual(res_no_doc["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_no_doc["violations"]], ["DOCX_INVALID"])

    def test_no_cjk_checks_body_and_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean = _write_docx(root / "clean.docx", ["English report", "All checks passed."])
            res_ok = ac.check_docx(clean, no_cjk=True)
            self.assertEqual(res_ok["status"], "pass")
            self.assertEqual(res_ok["violations"], [])

            with_cjk = _write_docx(
                root / "cjk.docx",
                ["English body"],
                extra_xml={"word/header1.xml": _doc_xml(["页眉标题"])},
            )
            res_fail = ac.check_docx(with_cjk, no_cjk=True)
            self.assertEqual(res_fail["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_fail["violations"]], ["DOCX_CJK_FORBIDDEN"])

    def test_required_texts_and_require_text_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docx = _write_docx(root / "report.docx", ["Section 1", "Verified output: 42"])
            req_file = root / "required.txt"
            req_file.write_text("Section 1\n\nVerified output: 42\n", encoding="utf-8")

            res_ok = ac.check_docx(docx, require_texts=["Section 1"], require_text_file=req_file)
            self.assertEqual(res_ok["status"], "pass")

            res_missing_text = ac.check_docx(docx, require_texts=["Missing phrase"])
            self.assertEqual(res_missing_text["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_missing_text["violations"]], ["DOCX_MISSING_REQUIRED_TEXT"])

            res_missing_file = ac.check_docx(docx, require_text_file=root / "nope.txt")
            self.assertEqual(res_missing_file["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_missing_file["violations"]], ["DOCX_REQUIRE_FILE_MISSING"])

    def test_appendix_code_parity_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_lf = root / "sample_lf.py"
            src_lf.write_bytes(b"def add(a, b):\n    return a + b\n")

            src_crlf = root / "sample_crlf.py"
            src_crlf.write_bytes(b"x = 1\r\ny = 2\r\n")

            docx_lf = _write_docx(root / "lf.docx", ["Appendix", "```python", "def add(a, b):", "    return a + b", "```"])
            res_lf = ac.check_docx(docx_lf, appendix_code_file=src_lf)
            self.assertEqual(res_lf["status"], "pass")
            self.assertTrue(res_lf["appendix"]["exact_match"])

            docx_crlf = _write_docx(root / "crlf.docx", ["```python", "x = 1", "y = 2", "```"])
            res_crlf = ac.check_docx(docx_crlf, appendix_code_file=src_crlf)
            self.assertEqual(res_crlf["status"], "pass")
            self.assertTrue(res_crlf["appendix"]["exact_match"])

            docx_mismatch = _write_docx(root / "bad_app.docx", ["```python", "def add(a, b):", "    return a - b", "```"])
            res_mismatch = ac.check_docx(docx_mismatch, appendix_code_file=src_lf)
            self.assertEqual(res_mismatch["status"], "fail")
            self.assertFalse(res_mismatch["appendix"]["exact_match"])
            self.assertEqual([v["rule_id"] for v in res_mismatch["violations"]], ["DOCX_APPENDIX_PARITY_FAIL"])

            docx_no_fence = _write_docx(root / "no_fence.docx", ["def add(a, b):", "    return a + b"])
            res_no_fence = ac.check_docx(docx_no_fence, appendix_code_file=src_lf)
            self.assertEqual(res_no_fence["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_no_fence["violations"]], ["DOCX_APPENDIX_PARITY_FAIL"])

            res_missing_src = ac.check_docx(docx_lf, appendix_code_file=root / "missing.py")
            self.assertEqual(res_missing_src["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_missing_src["violations"]], ["DOCX_APPENDIX_SOURCE_MISSING"])

    def test_oversized_archive_and_member_bounds_fail_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docx = _write_docx(
                root / "big.docx", ["x" * 200],
                extra_xml={"word/header1.xml": _doc_xml(["h" * 200])},
            )
            with patch.object(ac, "MAX_DOCX_XML_BYTES", 64):
                res_xml = ac.check_docx(docx, no_cjk=True)
            self.assertEqual(res_xml["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_xml["violations"]], ["DOCX_INVALID"])
            self.assertIn("read limit", res_xml["violations"][0]["detail"])

            with patch.object(ac, "MAX_DOCX_UNCOMPRESSED_BYTES", 512):
                res_total = ac.check_docx(docx)
            self.assertEqual(res_total["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_total["violations"]], ["DOCX_INVALID"])

            with patch.object(ac, "MAX_DOCX_ARCHIVE_BYTES", 8):
                res_archive = ac.check_docx(docx)
            self.assertEqual(res_archive["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_archive["violations"]], ["DOCX_INVALID"])
            self.assertIn("size limit", res_archive["violations"][0]["detail"])


class CsvCheckTests(unittest.TestCase):
    def test_missing_and_empty_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = ac.check_csv(root / "missing.csv")
            self.assertEqual(missing["status"], "fail")
            self.assertEqual([v["rule_id"] for v in missing["violations"]], ["CSV_MISSING"])

            empty = root / "empty.csv"
            empty.write_text("", encoding="utf-8")
            res = ac.check_csv(empty, expected_headers=["id"], expected_rows=1)
            self.assertEqual(res["status"], "fail")
            self.assertEqual(
                [v["rule_id"] for v in res["violations"]],
                ["CSV_HEADER_MISMATCH", "CSV_ROW_COUNT_MISMATCH"],
            )

    def test_headers_rows_and_exact_baseline_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "out.csv"
            base = root / "base.csv"
            content = "name,score\r\nalice,1.0\r\nbob,2.0\r\n"
            target.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))
            base.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))

            res_ok = ac.check_csv(target, baseline_path=base, expected_headers=["name", "score"], expected_rows=2)
            self.assertEqual(res_ok["status"], "pass")
            self.assertEqual(res_ok["rows"], 2)

            # Different bytes (no BOM) with no tolerance -> SHA-256 mismatch
            base.write_bytes(content.encode("utf-8"))
            res_sha = ac.check_csv(target, baseline_path=base)
            self.assertEqual(res_sha["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_sha["violations"]], ["CSV_SHA256_MISMATCH"])

            res_missing_base = ac.check_csv(target, baseline_path=root / "absent.csv")
            self.assertEqual(res_missing_base["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_missing_base["violations"]], ["CSV_BASELINE_MISSING"])

    def test_baseline_schema_and_tolerance_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.csv"
            base = root / "base.csv"

            base.write_text("id,val\na,1.000\n", encoding="utf-8")
            target.write_text("id,val\na,1.005\n", encoding="utf-8")
            self.assertEqual(ac.check_csv(target, baseline_path=base, tolerance=0.01)["status"], "pass")

            res_tol = ac.check_csv(target, baseline_path=base, tolerance=0.001)
            self.assertEqual(res_tol["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_tol["violations"]], ["CSV_TOLERANCE_EXCEEDED"])

            target.write_text("id,val\na,nan\n", encoding="utf-8")
            res_nan = ac.check_csv(target, baseline_path=base, tolerance=0.1)
            self.assertEqual(res_nan["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_nan["violations"]], ["CSV_NON_FINITE_VALUE"])

            target.write_text("id,val\nb,1.000\n", encoding="utf-8")
            res_str = ac.check_csv(target, baseline_path=base, tolerance=0.1)
            self.assertEqual(res_str["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_str["violations"]], ["CSV_CELL_MISMATCH"])

            target.write_text("id,val\na,1.000,extra\n", encoding="utf-8")
            res_col = ac.check_csv(target, baseline_path=base, tolerance=0.1)
            self.assertEqual(res_col["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_col["violations"]], ["CSV_COLUMN_COUNT_MISMATCH"])

            target.write_text("id,other\na,1.000\n", encoding="utf-8")
            res_hdr = ac.check_csv(target, baseline_path=base, tolerance=0.1)
            self.assertEqual(res_hdr["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_hdr["violations"]], ["CSV_BASELINE_HEADER_MISMATCH"])

            target.write_text("id,val\na,1.000\nb,2.0\n", encoding="utf-8")
            res_rows = ac.check_csv(target, baseline_path=base, tolerance=0.1)
            self.assertEqual(res_rows["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_rows["violations"]], ["CSV_BASELINE_ROW_COUNT_MISMATCH"])


class UiTokensCheckTests(unittest.TestCase):
    def test_extract_colors_and_normalization(self):
        colors = ac._extract_colors(
            "color: #AbC; bg: rgb(255, 0, 128); border: rgba(100% 0% 50% / 50%); fill: rgb(none 128 255);"
        )
        self.assertEqual(colors, ["#aabbcc", "#ff0080", "#ff0080", "#0080ff"])
        self.assertFalse(ac._is_chromatic_hex("#222"))
        self.assertTrue(ac._is_chromatic_hex("#2563eb"))

    def test_missing_policy_and_missing_target_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res_pol = ac.check_ui_tokens([root / "a.css"], root / "missing.json")
            self.assertEqual(res_pol["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_pol["violations"]], ["UI_POLICY_MISSING"])

            policy = root / "policy.json"
            policy.write_text(json.dumps({"allowed_accent_hex": ["#2563eb"]}), encoding="utf-8")
            res_file = ac.check_ui_tokens([root / "missing.css"], policy)
            self.assertEqual(res_file["status"], "fail")
            self.assertEqual([v["rule_id"] for v in res_file["violations"]], ["UI_FILE_MISSING"])

    def test_css_and_html_policy_pass_and_violations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / "policy.json"
            policy.write_text(
                json.dumps(
                    {
                        "allowed_accent_hex": ["#2563eb"],
                        "allowed_neutral_hex": ["#f8fafc"],
                        "neutral_selectors": [".card", "body"],
                    }
                ),
                encoding="utf-8",
            )

            valid_css = root / "ok.css"
            valid_css.write_text(
                "body { color: #111111; background: #f8fafc; }\n"
                ".btn { background: rgb(37, 99, 235); }\n",
                encoding="utf-8",
            )
            valid_html = root / "ok.html"
            valid_html.write_text(
                "<html><style>.card { border-color: #e5e7eb; } .badge { color: #2563eb; }</style></html>",
                encoding="utf-8",
            )
            res_ok = ac.check_ui_tokens([valid_css, valid_html], policy)
            self.assertEqual(res_ok["status"], "pass")
            self.assertEqual(res_ok["violations"], [])

            bad_css = root / "bad.css"
            bad_css.write_text(
                ".card { color: #2563eb; }\n"
                ".cta { background: #ef4444; }\n",
                encoding="utf-8",
            )
            res_fail = ac.check_ui_tokens([bad_css], policy)
            self.assertEqual(res_fail["status"], "fail")
            self.assertEqual(
                [v["rule_id"] for v in res_fail["violations"]],
                ["UI_NEUTRAL_SELECTOR_ACCENT", "UI_DISALLOWED_ACCENT_HEX"],
            )


class CliMainTests(unittest.TestCase):
    def _run_main(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with patch.object(sys, "argv", ["artifact_checks.py", *argv]), contextlib.redirect_stdout(buf):
            code = ac.main()
        return code, json.loads(buf.getvalue())

    def test_cli_exit_codes_and_json_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docx = _write_docx(root / "ok.docx", ["Hello world"])
            code, payload = self._run_main(["docx", "--file", str(docx), "--no-cjk", "--require-text", "Hello"])
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "pass")

            csv_file = root / "data.csv"
            csv_file.write_text("a,b\n1,2\n", encoding="utf-8")
            code, payload = self._run_main(["csv", "--file", str(csv_file), "--expected-headers", "a,b", "--expected-rows", "1"])
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "pass")

            code, payload = self._run_main(["csv", "--file", str(csv_file), "--expected-rows", "5"])
            self.assertEqual(code, 1)
            self.assertEqual(payload["status"], "fail")

            policy = root / "policy.json"
            policy.write_text(json.dumps({"allowed_accent_hex": ["#2563eb"]}), encoding="utf-8")
            css = root / "ui.css"
            css.write_text(".btn { color: #2563eb; }", encoding="utf-8")
            code, payload = self._run_main(["ui-tokens", "--policy", str(policy), "--files", str(css)])
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "pass")


if __name__ == "__main__":
    unittest.main()
