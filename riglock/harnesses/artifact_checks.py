#!/usr/bin/env python3
"""0-Token deterministic artifact contract checks (docx, csv, ui-tokens).

Zero third-party dependencies: uses Python stdlib only.
Returns structured JSON report and exits 0 on PASS, 1 on FAIL.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

CJK_RE = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]")
HEX_RE = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
RGB_RE = re.compile(r"\brgba?\(([^()]*)\)", re.IGNORECASE)
CSS_CHANNEL_RE = re.compile(r"[+-]?(?:[0-9]*\.[0-9]+|[0-9]+)(?:e[+-]?[0-9]+)?%?", re.IGNORECASE)
CSS_RULE_RE = re.compile(r"([^{}]+)\{([^{}]*)\}", re.DOTALL)
STYLE_TAG_RE = re.compile(r"<style[^>]*>(.*?)</style>", re.IGNORECASE | re.DOTALL)
MAX_DOCX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_DOCX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_DOCX_XML_BYTES = 16 * 1024 * 1024


def _viol(rule_id: str, file_path: Path | str, detail: str, fix_hint: str) -> dict:
    return {
        "rule_id": rule_id,
        "file": str(file_path).replace("\\", "/"),
        "detail": detail,
        "fix_hint": fix_hint,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_docx_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Read one archive member, refusing to decompress past ``limit`` bytes."""
    with zf.open(info, "r") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f".docx member {info.filename} exceeds the {limit}-byte read limit")
    return data


def _extract_docx_text(docx_path: Path) -> tuple[str, str]:
    """Extract readable text from word/document.xml and headers/footers in a .docx archive."""
    if docx_path.stat().st_size > MAX_DOCX_ARCHIVE_BYTES:
        raise ValueError(f".docx archive exceeds the {MAX_DOCX_ARCHIVE_BYTES}-byte size limit")
    parts: dict[str, str] = {}
    w = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    inline_text = {w + "tab": "\t", w + "br": "\n", w + "cr": "\n"}
    budget = MAX_DOCX_UNCOMPRESSED_BYTES
    with zipfile.ZipFile(docx_path, "r") as zf:
        members = {info.filename: info for info in zf.infolist()}
        xml_names = sorted(
            n for n in members
            if n == "word/document.xml" or re.fullmatch(r"word/(header|footer|footnotes|endnotes)\d*\.xml", n)
        )
        if "word/document.xml" not in xml_names:
            raise ValueError("Missing word/document.xml inside .docx archive")
        for name in xml_names:
            if budget <= 0:
                raise ValueError(f".docx XML parts expand beyond the {MAX_DOCX_UNCOMPRESSED_BYTES}-byte limit")
            data = _read_docx_member(zf, members[name], min(MAX_DOCX_XML_BYTES, budget))
            budget -= len(data)
            root = ET.fromstring(data)
            parts[name] = "\n".join(
                "".join((elem.text or "") if elem.tag == w + "t" else inline_text.get(elem.tag, "")
                        for elem in paragraph.iter())
                for paragraph in root.iter(w + "p")
            )
    return "\n".join(parts.values()), parts["word/document.xml"]


def _appendix_code(body: str, source: bytes) -> tuple[bytes, int, int, bool]:
    """Use a single Python fence pair and preserve the source's physical line endings."""
    lines = body.split("\n")
    starts = [i for i, line in enumerate(lines) if line == "```python"]
    if len(starts) != 1:
        return b"", len(source.splitlines()), 0, False
    start = starts[0] + 1
    end = next((i for i in range(start, len(lines)) if lines[i] == "```"), None)
    if end is None:
        return b"", len(source.splitlines()), 0, False
    code = [line.encode("utf-8") for line in lines[start:end]]
    source_lines = source.splitlines(keepends=True)
    expected = [line.rstrip(b"\r\n") for line in source_lines]
    matched = sum(a == b for a, b in zip(expected, code))
    endings = [line[len(value):] for line, value in zip(source_lines, expected)]
    block = b"".join(line + ending for line, ending in zip(code, endings)) if len(code) == len(expected) else b"\n".join(code)
    return block, len(expected), matched, bool(expected) and code == expected


def check_docx(
    docx_path: Path,
    no_cjk: bool = False,
    require_texts: list[str] | None = None,
    require_text_file: Path | None = None,
    appendix_code_file: Path | None = None,
) -> dict:
    """Validate a .docx file for CJK absence, required substrings, and code-appendix parity."""
    violations: list[dict] = []
    if not docx_path.is_file():
        violations.append(_viol("DOCX_MISSING", docx_path, f"File not found: {docx_path}", "Generate the .docx file first."))
        return {"status": "fail", "check": "docx", "violations": violations}

    try:
        text, body = _extract_docx_text(docx_path)
    except (zipfile.BadZipFile, ET.ParseError, OSError, ValueError) as exc:
        violations.append(_viol("DOCX_INVALID", docx_path, f"Unreadable .docx: {exc}", "Rebuild a valid .docx archive."))
        return {"status": "fail", "check": "docx", "violations": violations}

    if no_cjk:
        matches = CJK_RE.findall(text)
        if matches:
            sample = "".join(matches[:10])
            violations.append(_viol(
                "DOCX_CJK_FORBIDDEN", docx_path,
                f"Found {len(matches)} CJK character(s), sample={sample!r}.",
                "Translate or remove all CJK characters from the .docx document.",
            ))

    required = list(require_texts or [])
    if require_text_file:
        if not require_text_file.is_file():
            violations.append(_viol("DOCX_REQUIRE_FILE_MISSING", require_text_file,
                                    f"Required text file not found: {require_text_file}",
                                    "Provide a valid --require-text-file path."))
        else:
            required.extend(ln for ln in require_text_file.read_text(encoding="utf-8").splitlines() if ln.strip())

    for needle in required:
        if needle not in text:
            violations.append(_viol(
                "DOCX_MISSING_REQUIRED_TEXT", docx_path,
                f"Required verbatim text not found: {needle[:80]!r}.",
                "Include the exact required text in the .docx document.",
            ))

    appendix_meta: dict[str, object] = {}
    if appendix_code_file:
        if not appendix_code_file.is_file():
            violations.append(_viol("DOCX_APPENDIX_SOURCE_MISSING", appendix_code_file,
                                    f"Appendix source file not found: {appendix_code_file}",
                                    "Provide a valid --appendix-code-file path."))
        else:
            source = appendix_code_file.read_bytes()
            doc_block, line_count, matched, lines_match = _appendix_code(body, source)
            src_sha, doc_sha = _sha256_bytes(source), _sha256_bytes(doc_block)
            exact_match = lines_match and doc_sha == src_sha
            appendix_meta = {
                "source_sha256": src_sha,
                "doc_appendix_sha256": doc_sha,
                "source_lines": line_count,
                "matched_lines": matched,
                "exact_match": exact_match,
            }
            if not exact_match:
                violations.append(_viol(
                    "DOCX_APPENDIX_PARITY_FAIL", docx_path,
                    f"Code appendix exact hash/line parity failed (matched {matched}/{line_count}, src_sha={src_sha[:12]}, doc_sha={doc_sha[:12]}).",
                    f"Put {appendix_code_file.name} verbatim between standalone Python fences in the document body.",
                ))

    return {
        "status": "fail" if violations else "pass",
        "check": "docx",
        "file": str(docx_path).replace("\\", "/"),
        "text_sha256": _sha256_bytes(text.encode("utf-8")),
        "appendix": appendix_meta,
        "violations": violations,
    }


def _read_csv_rows(csv_path: Path) -> tuple[list[str], list[list[str]]]:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh))
    if not rows:
        return [], []
    return rows[0], rows[1:]


def check_csv(
    csv_path: Path,
    baseline_path: Path | None = None,
    expected_headers: list[str] | None = None,
    expected_rows: int | None = None,
    tolerance: float | None = None,
) -> dict:
    """Validate CSV headers, row count, and SHA-256 or numeric tolerance parity."""
    violations: list[dict] = []
    if not csv_path.is_file():
        violations.append(_viol("CSV_MISSING", csv_path, f"CSV file not found: {csv_path}", "Generate the CSV file first."))
        return {"status": "fail", "check": "csv", "violations": violations}

    headers, data_rows = _read_csv_rows(csv_path)
    actual_sha = _sha256_bytes(csv_path.read_bytes())

    if expected_headers is not None and headers != expected_headers:
        violations.append(_viol(
            "CSV_HEADER_MISMATCH", csv_path,
            f"Expected headers {expected_headers}, got {headers}.",
            "Restore exact expected CSV header columns.",
        ))
    if expected_rows is not None and len(data_rows) != expected_rows:
        violations.append(_viol(
            "CSV_ROW_COUNT_MISMATCH", csv_path,
            f"Expected {expected_rows} data rows, got {len(data_rows)}.",
            "Ensure CSV contains the exact expected number of data rows.",
        ))

    baseline_sha = ""
    if baseline_path is not None:
        if not baseline_path.is_file():
            violations.append(_viol("CSV_BASELINE_MISSING", baseline_path, f"Baseline CSV missing: {baseline_path}",
                                    "Provide a valid --baseline CSV path."))
        else:
            baseline_sha = _sha256_bytes(baseline_path.read_bytes())
            b_headers, b_rows = _read_csv_rows(baseline_path)
            if headers != b_headers:
                violations.append(_viol(
                    "CSV_BASELINE_HEADER_MISMATCH", csv_path,
                    f"Headers {headers} do not match baseline {b_headers}.",
                    "Align CSV columns with the baseline CSV.",
                ))
            elif len(data_rows) != len(b_rows):
                violations.append(_viol(
                    "CSV_BASELINE_ROW_COUNT_MISMATCH", csv_path,
                    f"Row count {len(data_rows)} does not match baseline {len(b_rows)}.",
                    "Align CSV row count with the baseline CSV.",
                ))
            elif tolerance is None:
                if actual_sha != baseline_sha:
                    violations.append(_viol(
                        "CSV_SHA256_MISMATCH", csv_path,
                        f"CSV SHA-256 {actual_sha[:12]} differs from baseline {baseline_sha[:12]}.",
                        "Reproduce exact baseline CSV output or specify --tolerance for numeric comparison.",
                    ))
            else:
                for r_idx, (row, b_row) in enumerate(zip(data_rows, b_rows), start=1):
                    if len(row) != len(b_row):
                        violations.append(_viol("CSV_COLUMN_COUNT_MISMATCH", csv_path,
                                                f"Row {r_idx} column count {len(row)} != {len(b_row)}.",
                                                "Ensure each row has the same column count as baseline."))
                        break
                    for c_idx, (val, b_val) in enumerate(zip(row, b_row)):
                        if val == b_val:
                            continue
                        try:
                            fv, fb = float(val), float(b_val)
                            if not (math.isfinite(fv) and math.isfinite(fb)):
                                violations.append(_viol(
                                    "CSV_NON_FINITE_VALUE", csv_path,
                                    f"Row {r_idx} col {c_idx}: non-finite numeric value ({val!r} vs {b_val!r}).",
                                    "Replace NaN/Inf values with finite numbers.",
                                ))
                                break
                            diff = abs(fv - fb)
                            if diff > tolerance:
                                violations.append(_viol(
                                    "CSV_TOLERANCE_EXCEEDED", csv_path,
                                    f"Row {r_idx} col {c_idx}: |{val} - {b_val}| = {diff} > {tolerance}.",
                                    "Fix numerical drift exceeding tolerance.",
                                ))
                                break
                        except ValueError:
                            violations.append(_viol(
                                "CSV_CELL_MISMATCH", csv_path,
                                f"Row {r_idx} col {c_idx}: {val!r} != baseline {b_val!r}.",
                                "Match baseline string cell value.",
                            ))
                            break
                    if violations:
                        break

    return {
        "status": "fail" if violations else "pass",
        "check": "csv",
        "file": str(csv_path).replace("\\", "/"),
        "rows": len(data_rows),
        "sha256": actual_sha,
        "baseline_sha256": baseline_sha,
        "violations": violations,
    }


def _norm_hex(raw: str) -> str:
    h = raw.strip().lower()
    if not h.startswith("#"):
        h = "#" + h
    if len(h) == 4:
        h = "#" + "".join(c * 2 for c in h[1:])
    return h


def _is_chromatic_hex(hex_color: str, threshold: int = 24) -> bool:
    h = _norm_hex(hex_color)
    r, g, b = int(h[1:3], 16), int(h[3:5], 16), int(h[5:7], 16)
    return (max(r, g, b) - min(r, g, b)) > threshold


def _extract_colors(body: str) -> list[str]:
    colors = [_norm_hex("#" + m.group(1)) for m in HEX_RE.finditer(body)]
    for m in RGB_RE.finditer(body):
        value = m.group(1).lower()
        if "," in value:
            items = [item.strip() for item in value.split(",")]
            channels, alpha = items[:3], items[3:]
            if len({item.endswith("%") for item in channels}) > 1:
                continue
            allow_none = False
        else:
            channel_text, slash, alpha_text = value.partition("/")
            channels, alpha = channel_text.split(), [alpha_text.strip()] if slash else []
            allow_none = True
        if len(channels) != 3 or len(alpha) > 1 or not all(
            CSS_CHANNEL_RE.fullmatch(item) or (allow_none and item == "none") for item in channels + alpha
        ):
            continue
        values = [0 if item == "none" else float(item[:-1]) / 100 * 255 if item.endswith("%")
                  else float(item) for item in channels]
        r, g, b = (math.floor(min(255, max(0, value)) + 0.5) for value in values)
        colors.append(f"#{r:02x}{g:02x}{b:02x}")
    return colors


def check_ui_tokens(files: list[Path], policy_path: Path) -> dict:
    """Verify HTML/CSS files against allowed_accent_hex and neutral_selectors policy."""
    violations: list[dict] = []
    if not policy_path.is_file():
        violations.append(_viol("UI_POLICY_MISSING", policy_path, f"Policy file not found: {policy_path}",
                                "Provide a valid UI token policy JSON."))
        return {"status": "fail", "check": "ui-tokens", "violations": violations}

    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    allowed_accents = {_norm_hex(x) for x in policy.get("allowed_accent_hex", [])}
    allowed_neutrals = {_norm_hex(x) for x in policy.get("allowed_neutral_hex", [])}
    neutral_selectors = [str(s).strip() for s in policy.get("neutral_selectors", []) if str(s).strip()]

    for fpath in files:
        if not fpath.is_file():
            violations.append(_viol("UI_FILE_MISSING", fpath, f"UI file not found: {fpath}", "Check target file path."))
            continue
        content = fpath.read_text(encoding="utf-8", errors="replace")
        css_blocks = [content] if fpath.suffix.lower() == ".css" else STYLE_TAG_RE.findall(content)
        for css_text in css_blocks:
            for sel_raw, body in CSS_RULE_RE.findall(css_text):
                sel = " ".join(sel_raw.split())
                is_neutral_sel = any(ns in sel for ns in neutral_selectors)
                for hx in _extract_colors(body):
                    if is_neutral_sel and (hx in allowed_accents or (_is_chromatic_hex(hx) and hx not in allowed_neutrals)):
                        violations.append(_viol(
                            "UI_NEUTRAL_SELECTOR_ACCENT", fpath,
                            f"Neutral selector '{sel}' uses accent/chromatic color {hx}.",
                            "Use neutral grayscale tokens inside neutral_selectors.",
                        ))
                    elif allowed_accents and _is_chromatic_hex(hx) and hx not in allowed_accents and hx not in allowed_neutrals:
                        violations.append(_viol(
                            "UI_DISALLOWED_ACCENT_HEX", fpath,
                            f"Selector '{sel}' uses disallowed chromatic hex {hx} (allowed: {sorted(allowed_accents)}).",
                            "Unify accent color to allowed_accent_hex in the UI policy.",
                        ))

    return {
        "status": "fail" if violations else "pass",
        "check": "ui-tokens",
        "files_checked": [str(p).replace("\\", "/") for p in files],
        "violations": violations,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="PED v6.0 0-token artifact contract checker.")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_docx = sub.add_parser("docx", help="Check .docx document contracts.")
    p_docx.add_argument("--file", required=True, help="Target .docx path.")
    p_docx.add_argument("--no-cjk", action="store_true", help="Fail if any CJK character is present.")
    p_docx.add_argument("--require-text", action="append", default=[], help="Required verbatim substring.")
    p_docx.add_argument("--require-text-file", default="", help="File with one required verbatim line per row.")
    p_docx.add_argument("--appendix-code-file", default="", help="Source .py file for the body block delimited by standalone Python fences.")

    p_csv = sub.add_parser("csv", help="Check CSV schema, row count, and parity.")
    p_csv.add_argument("--file", required=True, help="Target CSV path.")
    p_csv.add_argument("--baseline", default="", help="Baseline CSV path.")
    p_csv.add_argument("--expected-headers", default="", help="Comma-separated expected header columns.")
    p_csv.add_argument("--expected-rows", type=int, default=None, help="Expected data row count.")
    p_csv.add_argument("--tolerance", type=float, default=None, help="Numeric tolerance for baseline comparison.")

    p_ui = sub.add_parser("ui-tokens", help="Check HTML/CSS files against UI token policy JSON.")
    p_ui.add_argument("--policy", required=True, help="Path to UI token policy JSON.")
    p_ui.add_argument("--files", nargs="+", required=True, help="Target HTML/CSS file(s).")

    args = ap.parse_args()
    if args.subcmd == "docx":
        res = check_docx(
            Path(args.file),
            no_cjk=args.no_cjk,
            require_texts=args.require_text,
            require_text_file=Path(args.require_text_file) if args.require_text_file else None,
            appendix_code_file=Path(args.appendix_code_file) if args.appendix_code_file else None,
        )
    elif args.subcmd == "csv":
        headers = [h.strip() for h in args.expected_headers.split(",") if h.strip()] if args.expected_headers else None
        res = check_csv(
            Path(args.file),
            baseline_path=Path(args.baseline) if args.baseline else None,
            expected_headers=headers,
            expected_rows=args.expected_rows,
            tolerance=args.tolerance,
        )
    else:
        res = check_ui_tokens([Path(p) for p in args.files], Path(args.policy))

    print(json.dumps(res, separators=(",", ":"), ensure_ascii=False), flush=True)
    return 0 if res["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
