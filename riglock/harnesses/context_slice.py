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


def _find_symbol_node(tree: ast.Module, symbol: str) -> ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None:
    """Locate 'func' or 'Class.method' AST node inside a parsed Python module."""
    target_nodes: list[ast.stmt] = list(tree.body)
    found: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None = None
    for part in symbol.split(".", 1):
        found = None
        for node in target_nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == part:
                found = node
                target_nodes = list(node.body)
                break
        if found is None:
            return None
    return found


# Cache source lines and parse results only for the current validation/render call.
def _parsed_python(path: Path, cache: dict) -> tuple[list[str], ast.Module | SyntaxError]:
    key = path.resolve()
    if key not in cache:
        text = path.read_text(encoding="utf-8", errors="replace")
        tree: ast.Module | SyntaxError
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError as exc:
            tree = exc
        cache[key] = (text.splitlines(), tree)
    entry: tuple[list[str], ast.Module | SyntaxError] = cache[key]
    return entry


# Do not mistake an absolute Windows drive separator for a symbol separator.
def _entrypoint_file(entry: str) -> str:
    return entry if re.match(r"^[A-Za-z]:[/\\]", entry) else entry.split(":", 1)[0]


def _validate_feature_entrypoints(repo: Path, fid: str, entries: object, cache: dict | None = None) -> list[dict]:
    cache = {} if cache is None else cache
    if not isinstance(entries, list) or not all(isinstance(e, str) and e.strip() for e in entries):
        return [_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                           f"Feature '{fid}' 'entrypoints' must be a list of 'path:symbol' strings.",
                           f"Fix 'entrypoints' in feature '{fid}'.")]
    violations: list[dict] = []
    for entry in entries:
        file_part, symbol = (entry.split(":", 1) + [""])[:2]
        norm = _norm(_entrypoint_file(entry))
        try:
            fpath = _project_file(repo, norm)
        except ValueError as exc:
            violations.append(_violation("FEATURE_MAP_SCHEMA", norm, 0, str(exc), "Use a project-relative file."))
            continue
        if not fpath.exists():
            violations.append(_violation(
                "FEATURE_MAP_STALE_ENTRYPOINT", norm, 0,
                f"Entrypoint file '{norm}' in feature '{fid}' does not exist on disk.",
                f"Update entrypoints in {FEATURE_MAP_REL} or restore '{norm}'.",
            ))
            continue
        if symbol.strip() and norm.endswith(".py"):
            # Invalid mapped symbols must fail validation, including cached parse failures.
            _, tree = _parsed_python(fpath, cache)
            if isinstance(tree, SyntaxError):
                violations.append(_violation("FEATURE_MAP_SYNTAX_ERROR", norm, tree.lineno or 0,
                                             f"Cannot validate entrypoint '{entry}' in feature '{fid}': {tree.msg}.",
                                             f"Fix Python syntax in '{norm}' and re-run --validate-map."))
                continue
            if _find_symbol_node(tree, symbol.strip()) is None:
                violations.append(_violation(
                    "FEATURE_MAP_STALE_SYMBOL", norm, 1,
                    f"Entrypoint symbol '{symbol.strip()}' not found in '{norm}' for feature '{fid}'.",
                    f"Update entrypoints in {FEATURE_MAP_REL} or restore '{symbol.strip()}' in '{norm}'.",
                ))
    return violations


class FeatureMapError(ValueError):
    """Structured error raised by strict/closed-loop feature map enforcement."""

    def __init__(self, rule_id: str, message: str, file: str = FEATURE_MAP_REL) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.file = file

    def to_violation(self) -> dict:
        return _violation(self.rule_id, self.file, 0, str(self), f"Fix {self.rule_id} in {self.file}.")


def _is_valid_fast_test_cmd_shape(value: object) -> bool:
    """fast_test_cmd is either a string or an argv array of non-empty strings."""
    if isinstance(value, str):
        return True
    return isinstance(value, list) and all(isinstance(part, str) for part in value)


def _display_fast_test_cmd(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(str(part) for part in value)
    return ""


def _has_fast_test_cmd(value: object) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return bool(value) and all(isinstance(part, str) and part.strip() for part in value)
    return False


def _has_behavioral_requirements(feat: dict) -> bool:
    """Return True when a feature declares behavioral requirements requiring fast_test_cmd.

    A feature that declares acceptance artifacts (fast_test_cmd, acceptance test files, or locked
    public interfaces) is behavioral even when risk_tier is "fast" and "behavioral" is omitted.
    An explicit "behavioral": false still opts out.
    """
    if feat.get("behavioral") is False:
        return False
    if feat.get("behavioral") is True:
        return True
    if feat.get("risk_tier") in {"standard", "high"}:
        return True
    for key in ("invariants", "acceptance_criteria", "requirements"):
        val = feat.get(key)
        if isinstance(val, list) and any(str(x).strip() for x in val):
            return True
    if _has_fast_test_cmd(feat.get("fast_test_cmd")):
        return True
    for key in ("acceptance_tests", "acceptance_test"):
        val = feat.get(key)
        if isinstance(val, str) and val.strip():
            return True
        if isinstance(val, list) and any(isinstance(x, str) and x.strip() for x in val):
            return True
    interfaces = feat.get("public_interfaces")
    if isinstance(interfaces, list) and any(isinstance(x, str) and x.strip() for x in interfaces):
        return True
    return False


def _validate_feature_entry(repo: Path, fid: str, feat: object, cache: dict | None = None, *, strict: bool = False) -> list[dict]:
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
        try:
            path = _project_file(repo, norm)
        except ValueError as exc:
            violations.append(_violation("FEATURE_MAP_SCHEMA", norm, 0, str(exc), "Use a project-relative file."))
            continue
        if not path.exists():
            violations.append(_violation("FEATURE_MAP_STALE_FILE", norm, 0,
                                         f"Owned file '{norm}' in feature '{fid}' does not exist on disk.",
                                         f"Update owned_files in {FEATURE_MAP_REL} or restore '{norm}'."))
    violations.extend(_validate_feature_entrypoints(repo, fid, feat.get("entrypoints", []), cache))
    for list_key in ("prerequisites", "invariants", "gotchas", "shared_locks"):
        if not isinstance(feat.get(list_key, []), list):
            violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                         f"Feature '{fid}' field '{list_key}' must be a list.",
                                         f"Set '{list_key}' to a JSON array in feature '{fid}'."))
    if strict and "gotchas" in feat:
        violations.append(_violation(
            "FEATURE_MAP_GOTCHAS_FORBIDDEN", FEATURE_MAP_REL, 1,
            f"Feature '{fid}' declares 'gotchas', which must not enter the closed-loop contract.",
            "Move enforceable items into 'invariants' or acceptance commands and keep the rest in 'unmeasured'.",
        ))
    fast_test_cmd = feat.get("fast_test_cmd")
    if fast_test_cmd is not None and not _is_valid_fast_test_cmd_shape(fast_test_cmd):
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     f"Feature '{fid}' field 'fast_test_cmd' must be a string or an argv array of strings.",
                                     f"Set 'fast_test_cmd' to a non-empty test command string or argv array in feature '{fid}'."))
    elif strict and _has_behavioral_requirements(feat) and not _has_fast_test_cmd(fast_test_cmd):
        violations.append(_violation(
            "FEATURE_MAP_MISSING_FAST_TEST_CMD", FEATURE_MAP_REL, 1,
            f"Feature '{fid}' has behavioral requirements but is missing a non-empty 'fast_test_cmd'.",
            f"Add a non-empty 'fast_test_cmd' command to feature '{fid}' in {FEATURE_MAP_REL}.",
        ))
    return violations


def validate_feature_map(repo: Path, *, strict: bool = False) -> list[dict]:
    """Validate FEATURE_MAP.json schema and verify owned_files and entrypoints exist on disk."""
    data, violations = load_feature_map(repo)
    if data is None:
        return violations
    if data.get("version") != 1:
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     f"Unsupported version '{data.get('version')}' (expected 1).",
                                     "Set \"version\": 1 in FEATURE_MAP.json."))
    if strict and "gotchas" in data:
        violations.append(_violation(
            "FEATURE_MAP_GOTCHAS_FORBIDDEN", FEATURE_MAP_REL, 1,
            "Root 'gotchas' must not enter the closed-loop contract.",
            "Move enforceable items into 'invariants' or acceptance commands and keep the rest in 'unmeasured'.",
        ))
    features = data.get("features")
    if not isinstance(features, dict) or not features:
        violations.append(_violation("FEATURE_MAP_SCHEMA", FEATURE_MAP_REL, 1,
                                     "'features' must be a non-empty object.",
                                     "Add at least one feature entry under 'features'."))
        return violations
    cache: dict = {}  # Reused files across features are parsed once per validation call.
    for fid, feat in features.items():
        violations.extend(_validate_feature_entry(repo, fid, feat, cache, strict=strict))
    return violations


def _walk_python_files(repo: Path) -> list[tuple[str, Path]]:
    results: list[tuple[str, Path]] = []
    root_resolved = repo.resolve()
    for root, dirnames, filenames in os.walk(root_resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not getattr(os.path, "isjunction", lambda _: False)(Path(root) / d))
        for fname in sorted(filenames):
            if fname.endswith(".py") and not (Path(root) / fname).is_symlink():
                fpath = Path(root) / fname
                results.append((fpath.relative_to(root_resolved).as_posix(), fpath))
    results.sort(key=lambda item: item[0])
    return results


def _extract_symbol_source(file_path: Path, symbol: str, cache: dict | None = None) -> str:
    """Extract exact AST source lines for 'func' or 'Class.method' from a Python file."""
    # Symbol extraction and reverse-caller collection share this call's parse.
    lines, tree = _parsed_python(file_path, {} if cache is None else cache)
    if isinstance(tree, SyntaxError):
        return "\n".join(lines[:30])
    found = _find_symbol_node(tree, symbol)
    if found is None:
        return f"# Symbol '{symbol}' not found via AST in {file_path.name}"
    start = max(1, found.lineno)
    end = getattr(found, "end_lineno", start)
    return "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, min(end, len(lines)) + 1))


def _collect_defined_symbols(repo: Path, owned_files: list[str], cache: dict | None = None) -> tuple[set[str], set[str]]:
    """Collect top-level Python symbol names and module stems defined in owned_files."""
    symbols: set[str] = set()
    mod_stems: set[str] = set()
    cache = {} if cache is None else cache
    for rel in owned_files:
        norm = _norm(rel)
        if not norm.endswith(".py"):
            continue
        p = _project_file(repo, norm)
        if not p.exists():
            continue
        mod_stems.add(p.stem)
        dotted = norm[:-3].replace("/", ".")
        mod_stems.add(dotted)
        _, tree = _parsed_python(p, cache)
        if isinstance(tree, SyntaxError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                symbols.add(node.name)
                if isinstance(node, ast.ClassDef):
                    for sub in node.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            symbols.add(sub.name)
    return symbols, mod_stems


def find_reverse_callers(repo: Path, owned_files: list[str], cache: dict | None = None) -> list[str]:
    """Scan repo .py files via AST for imports and call sites referencing owned_files symbols."""
    owned_set = {_norm(f) for f in owned_files}
    cache = {} if cache is None else cache
    symbols, mod_stems = _collect_defined_symbols(repo, owned_files, cache)
    if not symbols and not mod_stems:
        return []
    hits: list[str] = []
    for rel, fpath in _walk_python_files(repo):
        if rel in owned_set:
            continue
        # each external file is visited once. Retain only reusable target ASTs.
        if fpath in cache:
            _, tree = cache[fpath]
        else:
            try:
                tree = ast.parse(fpath.read_text(encoding="utf-8", errors="replace"), filename=rel)
            except SyntaxError:
                continue
        if isinstance(tree, SyntaxError):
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


def _truncate_slice_lines(lines: list[str], max_lines: int) -> str:
    if max_lines <= 0:
        raise ValueError(f"--max-lines must be a positive integer (got {max_lines}).")
    flat = "\n".join(lines).splitlines()
    if len(flat) > max_lines:
        if max_lines == 1:
            flat = flat[:1]
        else:
            flat = flat[:max_lines - 1] + [f"... [truncated to max_lines={max_lines}]"]
    return "\n".join(flat) + "\n"


# one Git snapshot, including non-ASCII paths and rename destinations.
def _git_changed_files(repo: Path) -> list[str]:
    try:
        proc = subprocess.run(["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
                              cwd=repo, capture_output=True)
    except OSError:
        return []
    if proc.returncode:
        return []
    found = []
    entries = iter(proc.stdout.split(b"\0")[:-1])
    for entry in entries:
        if b"R" in entry[:2] or b"C" in entry[:2]:
            next(entries, None)
        rel = os.fsdecode(entry[3:])
        if rel and "03_EVIDENCE" not in Path(rel).parts:
            found.append(rel)
    return found


# confine file reads to project-relative paths, including symlink targets.
def _project_file(repo: Path, rel: str) -> Path:
    path = repo / rel
    if not rel or re.match(r"^[A-Za-z]:", rel) or Path(rel).anchor or ".." in Path(rel).parts or not path.resolve().is_relative_to(repo.resolve()):
        raise ValueError(f"Expected project-relative path: {rel!r}")
    return path


# Preflight every path before bounded rendering can skip unread sections.
def _checked_slice_paths(repo: Path, files: list[str]) -> dict[str, Path]:
    return {rel: _project_file(repo, rel) for rel in dict.fromkeys(_norm(f) for f in files)}


# Reaching the limit guarantees truncation when more sections must follow.
def _slice_full(lines: list[str], max_lines: int) -> bool:
    return len("\n".join(lines).splitlines()) >= max_lines


# short, line-addressable dispatch context. No new cache or stale index.
def _outline(path: Path, focus: tuple[str, ...] = ()) -> list[str]:
    if not path.is_file():
        return ["(new or missing file)"]
    if path.suffix != ".py":
        return [f"({path.stat().st_size} bytes, inspect the requested section locally)"]
    try:
        tree = ast.parse(path.read_bytes(), filename=str(path))
    except SyntaxError as exc:
        return [f"Syntax error at line {exc.lineno}. Inspect source."]
    # a mapped entry can fall beyond the first page of the module.
    if focus:
        selected = ["(mapped symbols only, inspect dependencies locally)"]
        for name in focus:
            node = _find_symbol_node(tree, name)
            if node is None:
                selected.append(f"{name} not found. Check the feature map and source.")
            else:
                start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                selected.append(f"{start}-{node.end_lineno} {name}")
        return selected
    definitions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    return [f"{min([n.lineno] + [d.lineno for d in n.decorator_list])}-{n.end_lineno} {n.name}"
            for n in tree.body if isinstance(n, definitions)] or ["(module body only)"]


def _dispatch_slice(repo: Path, files: list[str], feature_id: str, feat: dict, max_lines: int) -> str:
    checked = _checked_slice_paths(repo, files)
    paths = list(checked)
    lines = [f"# {feature_id or 'files'} | {feat.get('risk_tier', 'unmapped')} | outline only, callers not scanned",
             "Read relevant ranges and tests before editing. Expand with --files without --compact.",
             "Targets: " + ", ".join(paths)]
    for key in ("summary", "owned_files", "entrypoints", "shared_locks", "prerequisites", "invariants", "gotchas", "fast_test_cmd"):
        if feat.get(key):
            lines.append(f"{key}: {feat[key]}")
    contract = "\n".join(lines)
    if len(contract) > 4096 or len(contract.splitlines()) >= min(64, max_lines) - 1:
        raise ValueError("Contract exceeds compact budget. Use the full slice.")
    # route named entrypoints before unrelated top-level definitions.
    contract_size = len(contract) + 1
    focus: dict[str, dict[str, None]] = {}
    for entry in feat.get("entrypoints") or []:
        if isinstance(entry, str):
            name, _, symbol = entry.partition(":")
            if symbol:
                focus.setdefault(_norm(name), {})[symbol] = None
    for rel in paths:
        if _slice_full(lines, min(64, max_lines)):  # Remaining target sections cannot be visible.
            lines.append("...")
            break
        lines.append(f"## {rel}")
        lines.extend(_outline(checked[rel], tuple(focus.get(rel, ()))))
    rendered = _truncate_slice_lines(lines, min(64, max_lines))
    if len(rendered) > 4096:
        # only trim the outline. The complete contract must fit unchanged.
        note = "... [outline truncated, inspect the remaining targets locally]\n"
        prefix = rendered[:4096 - len(note)].rsplit("\n", 1)[0] + "\n"
        if len(prefix) < contract_size or len(prefix + note) > 4096:
            raise ValueError("Outline exceeds compact budget. Narrow --files or use a full slice.")
        return prefix + note
    return rendered


def _extract_python_skeleton(fpath: Path, cache: dict) -> list[str]:
    """Extract top-level AST symbol signatures/bodies for degrade-open slicing."""
    lines, tree = _parsed_python(fpath, cache)
    if isinstance(tree, SyntaxError):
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
    checked = _checked_slice_paths(repo, files)
    cache: dict = {}
    title = feature_id or "degrade-open"
    header = [
        f"# Feature Slice: {title} (degrade-open fallback)",
        f"- **Target Files**: {', '.join(files)}",
    ]
    body: list[str] = []
    if _slice_full(header, max_lines):
        return _render_bounded_slice(header, [], [], max_lines)
    for norm, fpath in checked.items():
        body.append(f"### `{norm}`")
        if not fpath.is_file():
            body.append(f"(missing file: {norm})")
            continue
        if norm.endswith(".py"):
            body.append("```python")
            body.extend(_extract_python_skeleton(fpath, cache))
            body.append("```")
        else:
            body.append("```")
            body.extend(fpath.read_text(encoding="utf-8", errors="replace").splitlines()[:30])
            body.append("```")
    callers = find_reverse_callers(repo, files, cache)
    return _render_bounded_slice(header, body, callers, max_lines)


def build_feature_slice(
    repo: Path,
    feature_id: str,
    max_lines: int = 200,
    files: list[str] | None = None,
    auto_fallback: bool = True,
    compact: bool = False,
    *,
    strict: bool = False,
    closed_loop: bool = False,
) -> str:
    """Build a bounded Markdown surgical context slice for a feature.

    When strict=True or closed_loop=True, missing FEATURE_MAP.json, missing feature entries,
    and behavioral features without a non-empty fast_test_cmd raise FeatureMapError.
    """
    enforce_strict = bool(strict or closed_loop)
    data, violations = load_feature_map(repo)
    if data is None:
        if enforce_strict:
            v = violations[0]
            raise FeatureMapError(v["rule_id"], v["reason"], v.get("file", FEATURE_MAP_REL))
        if violations[0]["rule_id"] != "FEATURE_MAP_MISSING":
            raise ValueError(violations[0]["reason"])
    features = (data or {}).get("features", {})
    if not isinstance(features, dict):
        if enforce_strict:
            raise FeatureMapError("FEATURE_MAP_SCHEMA", "Invalid feature map. Run --validate-map.")
        raise ValueError("Invalid feature map. Run --validate-map.")
    feat = features.get(feature_id)
    if feature_id in features and not isinstance(feat, dict):
        if enforce_strict:
            raise FeatureMapError("FEATURE_MAP_SCHEMA", f"Invalid mapped feature '{feature_id}'. Run --validate-map.")
        raise ValueError("Invalid mapped feature. Run --validate-map.")
    if enforce_strict:
        if not feature_id or not isinstance(feat, dict):
            raise FeatureMapError(
                "FEATURE_MAP_FEATURE_MISSING",
                f"Feature '{feature_id}' not found in {FEATURE_MAP_REL} (strict/closed-loop mode).",
            )
        fast_cmd = feat.get("fast_test_cmd")
        if _has_behavioral_requirements(feat) and not _has_fast_test_cmd(fast_cmd):
            raise FeatureMapError(
                "FEATURE_MAP_MISSING_FAST_TEST_CMD",
                f"Feature '{feature_id}' has behavioral requirements but is missing a non-empty 'fast_test_cmd'.",
            )
    if compact:  # never silently switch a compact request to a full scan.
        targets = files or (feat or {}).get("owned_files")
        if not targets:
            raise ValueError("Compact slicing needs --files or a mapped feature with owned files.")
        return _dispatch_slice(repo, targets, feature_id, feat or {}, max_lines)
    if data is None:
        targets = files or (_git_changed_files(repo) if auto_fallback else [])
        if targets:
            return build_fallback_slice(repo, targets, feature_id=feature_id, max_lines=max_lines)
        raise ValueError(violations[0]["reason"])
    if files:  # expanding an outline keeps the explicitly selected paths.
        return build_fallback_slice(repo, files, feature_id=feature_id or "files", max_lines=max_lines)
    if not isinstance(feat, dict):
        raise ValueError(f"Feature '{feature_id}' not found in {FEATURE_MAP_REL}.")
    return _render_feature(repo, feature_id, feat, max_lines)


def enforce_closed_loop_slice(repo: Path, feature_id: str, *, max_lines: int = 200, compact: bool = False) -> str:
    """Closed-loop entry point: strict feature map and fast_test_cmd enforcement."""
    return build_feature_slice(
        repo,
        feature_id,
        max_lines=max_lines,
        auto_fallback=False,
        compact=compact,
        strict=True,
        closed_loop=True,
    )


def _render_feature(repo: Path, feature_id: str, feat: dict, max_lines: int) -> str:
    # Validate even hidden owned files/entrypoints before truncation; cache is call-local.
    checked = _checked_slice_paths(repo, feat.get("owned_files", [])
                                   + [_entrypoint_file(e) for e in feat.get("entrypoints", [])])
    cache: dict = {}
    header: list[str] = [
        f"# Feature Slice: {feature_id}",
        f"- **Summary**: {feat.get('summary', '')}",
        f"- **Risk Tier**: {feat.get('risk_tier', 'standard')}",
        f"- **Owned Files**: {', '.join(feat.get('owned_files', [])) or 'none'}",
        f"- **Fast Test Cmd**: `{_display_fast_test_cmd(feat.get('fast_test_cmd'))}`",
        f"- **Shared Locks**: {', '.join(feat.get('shared_locks', [])) or 'none'}",
    ]
    for label, key in (("Prerequisites", "prerequisites"), ("Invariants", "invariants"), ("Gotchas", "gotchas")):
        items = feat.get(key) or []
        if items:
            header.append(f"- **{label}**: " + "; ".join(str(x) for x in items))

    if _slice_full(header, max_lines):
        return _render_bounded_slice(header, [], [], max_lines)
    body: list[str] = ["", "## Target Entrypoints"]
    for entry in feat.get("entrypoints", []):
        if ":" in entry:
            raw_file, symbol = entry.split(":", 1)
        else:
            raw_file, symbol = entry, ""
        norm = _norm(raw_file)
        fpath = checked[norm]
        body.append(f"### `{entry}`")
        if not fpath.exists():
            body.append(f"(missing file: {norm})")
            continue
        if norm.endswith(".py") and symbol:
            body.append("```python")
            body.extend(_extract_symbol_source(fpath, symbol, cache).splitlines())
            body.append("```")
        else:
            body.append("```")
            body.extend(fpath.read_text(encoding="utf-8", errors="replace").splitlines()[:30])
            body.append("```")

    callers = find_reverse_callers(repo, feat.get("owned_files", []), cache)
    return _render_bounded_slice(header, body, callers, max_lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="PED v6.0 FEATURE_MAP validator and AST surgical slicer.")
    ap.add_argument("--repo", required=True, help="Path to target repository.")
    ap.add_argument("--validate-map", action="store_true", help="Validate .project/FEATURE_MAP.json and file existence.")
    ap.add_argument("--feature", default="", help="Feature ID to slice.")
    ap.add_argument("--files", default="", help="Comma-separated target files for degrade-open slicing.")
    ap.add_argument("--auto-fallback", action="store_true", default=True,
                    help="Enable degrade-open AST fallback when FEATURE_MAP.json is missing (default: enabled).")
    ap.add_argument("--no-auto-fallback", action="store_false", dest="auto_fallback",
                    help="Disable degrade-open fallback when FEATURE_MAP.json is missing.")
    ap.add_argument("--strict", action="store_true",
                    help="Reject missing FEATURE_MAP.json, missing features, and behavioral features without fast_test_cmd.")
    ap.add_argument("--closed-loop", action="store_true",
                    help="Enable closed-loop strict enforcement (implies --strict and --no-auto-fallback).")
    ap.add_argument("--compact", action="store_true", help="Index target symbols and line ranges without scanning callers.")
    ap.add_argument("--max-lines", type=int, default=200, help="Maximum Markdown lines in output slice (default: 200).")
    ap.add_argument("--output", default="", help="Optional output file path.")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    strict_mode = bool(args.strict or args.closed_loop)

    if args.validate_map:
        violations = validate_feature_map(repo, strict=strict_mode)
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
            auto_fallback=(False if strict_mode else args.auto_fallback),
            compact=args.compact,
            strict=strict_mode,
            closed_loop=args.closed_loop,
        )
    except FeatureMapError as exc:
        print(json.dumps({"status": "fail", "code": exc.rule_id, "error": str(exc), "violations": [exc.to_violation()]},
                         separators=(",", ":"), ensure_ascii=False),
              file=sys.stderr)
        return 1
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
