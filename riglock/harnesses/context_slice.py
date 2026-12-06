#!/usr/bin/env python3
"""0-Token FEATURE_MAP validator, AST surgical slicer, and reverse caller scanner.

Usage:
    python context_slice.py --repo <dir> --validate-map
    python context_slice.py --repo <dir> --feature <id> [--max-lines 200] [--output <path>]
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

FEATURE_MAP_REL = ".project/FEATURE_MAP.json"
VALID_RISK_TIERS = frozenset({"fast", "standard", "high"})
SKIP_DIRS = frozenset({
    ".git", "target", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".mypy_cache", ".pytest_cache", "03_EVIDENCE",
})


def _norm(path: str) -> str:
    norm = re.sub(r"/+", "/", path.replace("\\", "/").strip())
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _violation(rule_id: str, file: str, line: int, reason: str, fix_hint: str) -> dict:
    return {
        "rule_id": rule_id,
        "file": _norm(file) or ".",
        "line": line,
        "reason": reason,
        "fix_hint": fix_hint,
    }


def load_feature_map(repo: Path) -> tuple[dict | None, list[dict]]:
    """Load .project/FEATURE_MAP.json and return (data, violations)."""
    fmap_path = repo / FEATURE_MAP_REL
    if not fmap_path.exists():
        return None, [_violation(
            "FEATURE_MAP_MISSING", FEATURE_MAP_REL, 0,
            f"{FEATURE_MAP_REL} does not exist.",
            f"Create {FEATURE_MAP_REL} with version=1 and a features object.",
        )]
    try:
        data = json.loads(fmap_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [_violation(
            "FEATURE_MAP_INVALID", FEATURE_MAP_REL, getattr(exc, "lineno", 0),
            f"Invalid JSON in {FEATURE_MAP_REL}: {exc}",
            f"Fix JSON syntax errors in {FEATURE_MAP_REL}.",
        )]
    if not isinstance(data, dict):
        return None, [_violation(
            "FEATURE_MAP_INVALID", FEATURE_MAP_REL, 1,
            f"{FEATURE_MAP_REL} must be a JSON object.",
            "Set the root of FEATURE_MAP.json to a JSON object.",
        )]
    return data, []


def _find_symbol_node(tree: ast.Module, symbol: str) -> ast.AST | None:
    """Locate 'func' or 'Class.method' AST node inside a parsed Python module."""
    target_nodes = tree.body
    found = None
    for part in symbol.split(".", 1):
        found = None
        for node in target_nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == part:
                found = node
                target_nodes = getattr(node, "body", [])
                break
        if found is None:
            return None
    return found


def _validate_feature_entrypoints(repo: Path, fid: str, entries: object) -> list[dict]:
    if not isinstance(entries, list) or not all(isinstance(e, str) and e.strip() for e in entries):
        return [_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                           f"Feature '{fid}' 'entrypoints' must be a list of 'path:symbol' strings.",
                           f"Fix 'entrypoints' in feature '{fid}'.")]
    violations: list[dict] = []
    for entry in entries:
        file_part, symbol = (entry.split(":", 1) + [""])[:2]
        norm = _norm(file_part)
        fpath = repo / norm
        if not fpath.exists():
            violations.append(_violation(
                "FEATURE_MAP_STALE_ENTRYPOINT", norm, 0,
                f"Entrypoint file '{norm}' in feature '{fid}' does not exist on disk.",
                f"Update entrypoints in {FEATURE_MAP_REL} or restore '{norm}'.",
            ))
            continue
        if symbol.strip() and norm.endswith(".py"):
            try:
                tree = ast.parse(fpath.read_text(encoding="utf-8", errors="replace"), filename=norm)
            except SyntaxError:
                continue
            if _find_symbol_node(tree, symbol.strip()) is None:
                violations.append(_violation(
                    "FEATURE_MAP_STALE_SYMBOL", norm, 1,
                    f"Entrypoint symbol '{symbol.strip()}' not found in '{norm}' for feature '{fid}'.",
                    f"Update entrypoints in {FEATURE_MAP_REL} or restore '{symbol.strip()}' in '{norm}'.",
                ))
    return violations


def _validate_feature_entry(repo: Path, fid: str, feat: object) -> list[dict]:
    if not isinstance(feat, dict):
        return [_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                           f"Feature '{fid}' must be an object.", f"Define feature '{fid}' as a JSON object.")]
    violations: list[dict] = []
    if not isinstance(feat.get("summary"), str) or not feat["summary"].strip():
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     f"Feature '{fid}' missing non-empty 'summary'.",
                                     f"Add a one-line 'summary' string to feature '{fid}'."))
    if feat.get("risk_tier") not in VALID_RISK_TIERS:
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     f"Feature '{fid}' has invalid risk_tier '{feat.get('risk_tier')}'.",
                                     "Set risk_tier to 'fast', 'standard', or 'high'."))
    owned = feat.get("owned_files")
    if not isinstance(owned, list) or not all(isinstance(p, str) and p.strip() for p in owned):
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     f"Feature '{fid}' must define 'owned_files' as a list of file paths.",
                                     f"Set 'owned_files' for '{fid}' to a list of relative file paths."))
        owned = []
    for rel in owned:
        norm = _norm(rel)
        if not (repo / norm).exists():
            violations.append(_violation("FEATURE_MAP_STALE_FILE", norm, 0,
                                         f"Owned file '{norm}' in feature '{fid}' does not exist on disk.",
                                         f"Update owned_files in {FEATURE_MAP_REL} or restore '{norm}'."))
    violations.extend(_validate_feature_entrypoints(repo, fid, feat.get("entrypoints", [])))
    for list_key in ("prerequisites", "invariants", "gotchas", "shared_locks"):
        if not isinstance(feat.get(list_key, []), list):
            violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                         f"Feature '{fid}' field '{list_key}' must be a list.",
                                         f"Set '{list_key}' to a JSON array in feature '{fid}'."))
    return violations


def validate_feature_map(repo: Path) -> list[dict]:
    """Validate FEATURE_MAP.json schema and verify owned_files and entrypoints exist on disk."""
    data, violations = load_feature_map(repo)
    if data is None:
        return violations
    if data.get("version") != 1:
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     f"Unsupported version '{data.get('version')}' (expected 1).",
                                     "Set \"version\": 1 in FEATURE_MAP.json."))
    features = data.get("features")
    if not isinstance(features, dict) or not features:
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     "'features' must be a non-empty object.",
                                     "Add at least one feature entry under 'features'."))
        return violations
    for fid, feat in features.items():
        violations.extend(_validate_feature_entry(repo, fid, feat))
    return violations


def _walk_python_files(repo: Path) -> list[tuple[str, Path]]:
    results: list[tuple[str, Path]] = []
    root_resolved = repo.resolve()
    for root, dirnames, filenames in os.walk(root_resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                fpath = Path(root) / fname
                results.append((fpath.relative_to(root_resolved).as_posix(), fpath))
    results.sort(key=lambda item: item[0])
    return results


def _extract_symbol_source(file_path: Path, symbol: str) -> str:
    """Extract exact AST source lines for 'func' or 'Class.method' from a Python file."""
    text = file_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=str(file_path))
    except SyntaxError:
        return "\n".join(lines[:30])
    found = _find_symbol_node(tree, symbol)
    if found is None:
        return f"# Symbol '{symbol}' not found via AST in {file_path.name}"
    start = max(1, found.lineno)
    end = getattr(found, "end_lineno", start)
    return "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, min(end, len(lines)) + 1))


def _collect_defined_symbols(repo: Path, owned_files: list[str]) -> tuple[set[str], set[str]]:
    """Collect top-level Python symbol names and module stems defined in owned_files."""
    symbols: set[str] = set()
    mod_stems: set[str] = set()
    for rel in owned_files:
        norm = _norm(rel)
        if not norm.endswith(".py"):
            continue
        p = repo / norm
        if not p.exists():
            continue
        mod_stems.add(p.stem)
        dotted = norm[:-3].replace("/", ".")
        mod_stems.add(dotted)
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=norm)
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                symbols.add(node.name)
                if isinstance(node, ast.ClassDef):
                    for sub in node.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            symbols.add(sub.name)
    return symbols, mod_stems


def find_reverse_callers(repo: Path, owned_files: list[str]) -> list[str]:
    """Scan repo .py files via AST for imports and call sites referencing owned_files symbols."""
    owned_set = {_norm(f) for f in owned_files}
    symbols, mod_stems = _collect_defined_symbols(repo, owned_files)
    if not symbols and not mod_stems:
        return []
    hits: list[str] = []
    for rel, fpath in _walk_python_files(repo):
        if rel in owned_set:
            continue
        try:
            tree = ast.parse(fpath.read_text(encoding="utf-8", errors="replace"), filename=rel)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in mod_stems or alias.name.rsplit(".", 1)[-1] in mod_stems:
                        hits.append(f"{rel}:{node.lineno} (import {alias.name})")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod in mod_stems or mod.rsplit(".", 1)[-1] in mod_stems:
                    names = ", ".join(a.name for a in node.names)
                    hits.append(f"{rel}:{node.lineno} (from {mod} import {names})")
            elif isinstance(node, ast.Call):
                cname = None
                if isinstance(node.func, ast.Name):
                    cname = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    cname = node.func.attr
                if cname and cname in symbols:
                    hits.append(f"{rel}:{node.lineno} (call {cname})")
    return sorted(set(hits))


def _render_bounded_slice(
    header_lines: list[str], body_lines: list[str], callers: list[str], max_lines: int
) -> str:
    """Assemble slice prioritizing header and reverse callers cleanly within max_lines."""
    if max_lines <= 0:
        raise ValueError(f"--max-lines must be a positive integer (got {max_lines}).")
    header = "\n".join(header_lines).splitlines()
    body = "\n".join(body_lines).splitlines()
    caller_section = ["", "## Reverse Callers (0-Token AST Scan)"] + (
        [f"- `{c}`" for c in callers] if callers else ["- (no external callers found)"]
    )
    if len(header) >= max_lines:
        if max_lines == 1:
            return header[0] + "\n"
        return "\n".join([*header[:max_lines - 1], f"... [truncated to max_lines={max_lines}]"]) + "\n"

    avail = max_lines - len(header)
    if len(body) + len(caller_section) <= avail:
        return "\n".join([*header, *body, *caller_section]) + "\n"

    def _fit(lines: list[str], budget: int, msg: str) -> list[str]:
        if budget <= 0:
            return []
        if len(lines) <= budget:
            return lines
        return [*lines[:budget - 1], msg] if budget >= 2 else lines[:budget]

    min_caller = min(len(caller_section), max(3, max_lines // 3))
    if len(body) <= avail - min_caller:
        kept_body = body
        kept_callers = _fit(
            caller_section, avail - len(body),
            f"... ({len(caller_section) - (avail - len(body)) + 1} more reverse caller lines)",
        )
    else:
        c_budget = min(avail, min_caller)
        kept_callers = _fit(
            caller_section, c_budget,
            f"... ({len(caller_section) - c_budget + 1} more reverse caller lines)",
        )
        kept_body = _fit(body, avail - len(kept_callers), f"... [truncated to max_lines={max_lines}]")
    return "\n".join([*header, *kept_body, *kept_callers]) + "\n"


def _git_changed_files(repo: Path) -> list[str]:
    """Detect modified/untracked files via git for degrade-open fallback."""
    found: list[str] = []
    for args in (["diff", "--name-only", "HEAD"], ["status", "--porcelain"]):
        try:
            proc = subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True,
                                  encoding="utf-8", errors="replace")
        except OSError:
            continue
        if proc.returncode != 0:
            continue
        for ln in proc.stdout.splitlines():
            if not ln.strip():
                continue
            path = ln[3:].strip() if args[0] == "status" else ln.strip()
            norm = _norm(path)
            if norm and norm not in found:
                found.append(norm)
    return found


def _extract_python_skeleton(fpath: Path) -> list[str]:
    """Extract top-level AST symbol signatures/bodies for degrade-open slicing."""
    text = fpath.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=str(fpath))
    except SyntaxError:
        return lines[:30]
    out: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start = max(1, node.lineno)
            end = min(len(lines), getattr(node, "end_lineno", start))
            for ln in range(start, min(end, start + 25) + 1):
                out.append(f"{ln}: {lines[ln - 1]}")
            if end > start + 25:
                out.append(f"... ({end - (start + 25)} more lines)")
    return out or lines[:30]


def build_fallback_slice(repo: Path, target_files: list[str], feature_id: str = "", max_lines: int = 200) -> str:
    """Degrade-open AST slice when .project/FEATURE_MAP.json is absent."""
    files = [_norm(f) for f in target_files if _norm(f)] or _git_changed_files(repo)
    if not files:
        raise ValueError(f"{FEATURE_MAP_REL} does not exist and no --files or git changed files were found.")
    title = feature_id or "degrade-open"
    header = [
        f"# Feature Slice: {title} (degrade-open fallback)",
        f"- **Target Files**: {', '.join(files)}",
    ]
    body: list[str] = []
    for norm in files:
        fpath = repo / norm
        body.append(f"### `{norm}`")
        if not fpath.is_file():
            body.append(f"(missing file: {norm})")
            continue
        if norm.endswith(".py"):
            body.append("```python")
            body.extend(_extract_python_skeleton(fpath))
            body.append("```")
        else:
            body.append("```")
            body.extend(fpath.read_text(encoding="utf-8", errors="replace").splitlines()[:30])
            body.append("```")
    callers = find_reverse_callers(repo, files)
    return _render_bounded_slice(header, body, callers, max_lines)


def build_feature_slice(
    repo: Path,
    feature_id: str,
    max_lines: int = 200,
    files: list[str] | None = None,
    auto_fallback: bool = True,
) -> str:
    """Build a bounded Markdown surgical context slice for a feature (with degrade-open fallback)."""
    data, violations = load_feature_map(repo)
    if data is None:
        if files or (auto_fallback and _git_changed_files(repo)):
            return build_fallback_slice(repo, files or [], feature_id=feature_id, max_lines=max_lines)
        raise ValueError(violations[0]["reason"])
    if not feature_id and files:
        return build_fallback_slice(repo, files, feature_id="files", max_lines=max_lines)
    feat = data.get("features", {}).get(feature_id)
    if not isinstance(feat, dict):
        if files:
            return build_fallback_slice(repo, files, feature_id=feature_id, max_lines=max_lines)
        raise ValueError(f"Feature '{feature_id}' not found in {FEATURE_MAP_REL}.")

    header: list[str] = [
        f"# Feature Slice: {feature_id}",
        f"- **Summary**: {feat.get('summary', '')}",
        f"- **Risk Tier**: {feat.get('risk_tier', 'standard')}",
        f"- **Owned Files**: {', '.join(feat.get('owned_files', [])) or 'none'}",
        f"- **Fast Test Cmd**: `{feat.get('fast_test_cmd', '')}`",
        f"- **Shared Locks**: {', '.join(feat.get('shared_locks', [])) or 'none'}",
    ]
    for label, key in (("Prerequisites", "prerequisites"), ("Invariants", "invariants"), ("Gotchas", "gotchas")):
        items = feat.get(key) or []
        if items:
            header.append(f"- **{label}**: " + "; ".join(str(x) for x in items))

    body: list[str] = ["", "## Target Entrypoints"]
    for entry in feat.get("entrypoints", []):
        if ":" in entry:
            raw_file, symbol = entry.split(":", 1)
        else:
            raw_file, symbol = entry, ""
        norm = _norm(raw_file)
        fpath = repo / norm
        body.append(f"### `{entry}`")
        if not fpath.exists():
            body.append(f"(missing file: {norm})")
            continue
        if norm.endswith(".py") and symbol:
            body.append("```python")
            body.extend(_extract_symbol_source(fpath, symbol).splitlines())
            body.append("```")
        else:
            body.append("```")
            body.extend(fpath.read_text(encoding="utf-8", errors="replace").splitlines()[:30])
            body.append("```")

    callers = find_reverse_callers(repo, feat.get("owned_files", []))
    return _render_bounded_slice(header, body, callers, max_lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="PED v4.0 FEATURE_MAP validator and AST surgical slicer.")
    ap.add_argument("--repo", required=True, help="Path to target repository.")
    ap.add_argument("--validate-map", action="store_true", help="Validate .project/FEATURE_MAP.json and file existence.")
    ap.add_argument("--feature", default="", help="Feature ID to slice.")
    ap.add_argument("--files", default="", help="Comma-separated target files for degrade-open slicing.")
    ap.add_argument("--auto-fallback", action="store_true", default=True,
                    help="Enable degrade-open AST fallback when FEATURE_MAP.json is missing (default: enabled).")
    ap.add_argument("--no-auto-fallback", action="store_false", dest="auto_fallback",
                    help="Disable degrade-open fallback when FEATURE_MAP.json is missing.")
    ap.add_argument("--max-lines", type=int, default=200, help="Maximum Markdown lines in output slice (default: 200).")
    ap.add_argument("--output", default="", help="Optional output file path.")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()

    if args.validate_map:
        violations = validate_feature_map(repo)
        payload = {"status": "fail" if violations else "pass", "violations": violations}
        print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False), flush=True)
        return 1 if violations else 0

    file_list = [f.strip() for f in args.files.split(",") if f.strip()]
    if not args.feature.strip() and not file_list:
        ap.error("Provide --validate-map, --feature <id>, or --files <paths>.")

    try:
        rendered = build_feature_slice(
            repo,
            args.feature.strip(),
            max_lines=args.max_lines,
            files=file_list or None,
            auto_fallback=args.auto_fallback,
        )
    except ValueError as exc:
        print(json.dumps({"status": "fail", "error": str(exc)}, separators=(",", ":"), ensure_ascii=False),
              file=sys.stderr)
        return 1

    if args.output:
        out_path = Path(args.output).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(json.dumps({"status": "ok", "feature": args.feature.strip() or "files", "output": str(out_path),
                          "lines": len(rendered.splitlines())}, separators=(",", ":"), ensure_ascii=False), flush=True)
    else:
        print(rendered, end="", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
