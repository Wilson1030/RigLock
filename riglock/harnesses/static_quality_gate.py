#!/usr/bin/env python3
"""PED v6.0 Static Type & Architecture Boundary Gate (0-Token, pure Python).

Provides:
1. AST Circular Import & Layer Boundary Checker (zero external dependencies):
   - Scans Python files under --repo (ignoring .git, __pycache__, .venv,
     node_modules, and .project/03_EVIDENCE).
   - Builds a deterministic module import graph and detects circular import
     cycles (reporting exact cycle chains such as "pkg.a -> pkg.b -> pkg.a").
   - Enforces optional architecture_boundaries / forbidden_imports rules from
     --policy <json> or <repo>/.project/RISK_POLICY.json.
2. Type & Lint Toolchain Probe (--typecheck, --require-tool <name>):
   - Auto-detects applicable checkers (ruff, mypy, pyright, cargo, tsc).
   - Reports explicit "SKIP" when an optional tool is unavailable (never fakes PASS).
   - Fails closed (exit 1, "FAIL") if any --require-tool is missing or fails.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import textwrap
import time
import tokenize
from pathlib import Path, PurePosixPath
from typing import Any

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    "out",
    "coverage",
}

TS_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
TS_JS_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
TS_JS_IGNORED_DIRS = IGNORED_DIRS

_TS_JS_ESM_EXT_MAP: dict[str, tuple[str, ...]] = {
    ".js": (".ts", ".tsx", ".js", ".jsx"),
    ".jsx": (".tsx", ".ts", ".jsx", ".js"),
    ".mjs": (".mts", ".mjs"),
    ".cjs": (".cts", ".cjs"),
}

_TS_JS_TOKEN_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\""
)
_TS_JS_ATOM_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\"|[`{}]"
)
_TS_JS_TMPL_STOP_RE = re.compile(r"\\[\s\S]|`|\$\{")
_TS_STRING_RE = re.compile(r"'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\"")
_TS_IMPORT_FROM_RE = re.compile(
    r"(?:^|[;}\n])\s*(import)\s+(type\s+)?([^;{}'\"]*?(?:\{[^;{}'\"]*\}[^;{}'\"]*?)?)\s+from\s+(['\"])([^'\"\n]+)\4"
)
_TS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r"(?:^|[;}\n])\s*(import)\s+(['\"])([^'\"\n]+)\2"
)
_TS_EXPORT_FROM_RE = re.compile(
    r"(?:^|[;}\n])\s*(export)\s+(type\s+)?(\*(?:\s+as\s+[A-Za-z_$][\w$]*)?|\{[^;{}'\"]*\})\s+from\s+(['\"])([^'\"\n]+)\4"
)
_TS_REQUIRE_RE = re.compile(
    r"(?<![.\w$])require\s*\(\s*(['\"])([^'\"\n]+)\1\s*\)"
)
_JSONC_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/')
_JSONC_COMMA_RE = re.compile(r'"(?:\\.|[^"\\])*"|,(\s*[}\]])')

TOOL_DEFS: dict[str, dict[str, Any]] = {
    "ruff": {"cmd": ["ruff", "check", "."], "kind": "python"},
    "mypy": {"cmd": ["mypy", "."], "kind": "python"},
    "pyright": {"cmd": ["pyright"], "kind": "python"},
    "cargo": {"cmd": ["cargo", "check"], "kind": "rust"},
    "tsc": {"cmd": ["tsc", "--noEmit"], "kind": "ts"},
}

BOUNDARIES_REL = ".riglock/architecture_boundaries.json"
COMMENT_NOISE_FIX_HINT = "Delete narration/dead-code comment; keep only non-obvious WHY comments."
NARRATION_KEYWORDS = (
    "CHANGED", "FIXED", "UPDATED", "ADDED", "REMOVED", "DELETED",
    "MODIFIED", "EDITED", "REFACTORED", "RENAMED",
)
_NARRATION_WORDS = "|".join(NARRATION_KEYWORDS)
_PY_NARRATION_RE = re.compile(rf"^#+\s*(?:{_NARRATION_WORDS})\b\s*(?::|-|$)")
_JS_NARRATION_RE = re.compile(rf"^//+\s*(?:{_NARRATION_WORDS})\b\s*(?::|-|$)")
COMMENT_DIRECTIVE_RE = re.compile(
    r"(?:noqa|type:\s*ignore|pragma|pylint|mypy:|flake8|ruff:|fmt:|eslint|@ts-|ts-ignore|"
    r"ts-expect-error|ts-nocheck|copyright|spdx-license|license[:=]|coding[:=])",
    re.IGNORECASE,
)
_PY_CODE_SIGIL_RE = re.compile(
    r"^\s*(?:def|class|import|from|return|raise|yield|if|elif|else|for|while|try|except|"
    r"finally|with|assert|del|global|nonlocal|async|await|lambda|break|continue|pass|@|"
    r"[A-Za-z_]\w*[\w.\[\]'\"()]*\s*=(?!=)|[A-Za-z_]\w*[\w.]*\()"
)
_JS_CODE_SIGIL_RE = re.compile(
    r"^\s*(?:const|let|var|function|class|import|export|return|throw|if|else|for|while|"
    r"switch|case|try|catch|finally|new|await|async|console\.|interface|enum|@|"
    r"[A-Za-z_$][\w$.[\]]*\s*=(?!=)|[A-Za-z_$][\w$.[\]]*\()"
)
DEAD_CODE_MIN_LINES = 3


def load_boundary_rules(repo: Path, policy_path: Path | None) -> list[dict[str, Any]]:
    """Load architecture boundary rules from policy JSON and .riglock/architecture_boundaries.json."""
    rules: list[dict[str, Any]] = []
    if policy_path is not None:
        rules.extend(_rules_from_json_file(policy_path))
    else:
        rules.extend(_rules_from_json_file(repo / ".project" / "RISK_POLICY.json"))
        rules.extend(_rules_from_json_file(repo / BOUNDARIES_REL))
    seen: set[str] = set()
    merged: list[dict[str, Any]] = []
    for rule in rules:
        key = str(rule.get("rule_id") or json.dumps(rule, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        merged.append(rule)
    return merged


def _rules_from_json_file(target: Path) -> list[dict[str, Any]]:
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    raw = data.get("architecture_boundaries")
    if raw is None:
        raw = data.get("forbidden_imports", [])
    return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []


def _python_comment_entries(source: str) -> list[tuple[int, str, bool]]:
    """Return (line, comment_text, is_full_line) for every real Python comment token."""
    lines = source.splitlines()
    entries: list[tuple[int, str, bool]] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return entries
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        row, col = tok.start
        line = lines[row - 1] if 0 < row <= len(lines) else ""
        entries.append((row, tok.string, line[:col].strip() == ""))
    return entries


def _scan_line_comment(line: str, *, js: bool) -> tuple[int, str] | None:
    """Locate the first comment marker outside quotes; return (column, comment_text)."""
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(line):
        ch = line[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            index += 1
            continue
        if ch in "'\"`":
            quote = ch
            index += 1
            continue
        if ch == "#" and not js:
            return index, line[index:]
        if js and line.startswith("//", index):
            return index, line[index:]
        index += 1
    return None


def _is_narration(comment_text: str) -> bool:
    """True when a comment is an AI process-narration marker such as '# CHANGED: ...'."""
    text = comment_text.strip()
    return bool(_PY_NARRATION_RE.match(text) or _JS_NARRATION_RE.match(text))


def _decomment_lines(raw_lines: list[str]) -> list[str]:
    """Strip the common indent and the comment markers from a block of comment lines."""
    dedented = textwrap.dedent("\n".join(raw_lines)).splitlines()
    bodies: list[str] = []
    for line in dedented:
        stripped = line.lstrip()
        if stripped.startswith("//"):
            body = stripped[2:]
        elif stripped.startswith("#"):
            body = stripped[1:]
        else:
            body = line
        bodies.append(body[1:] if body.startswith(" ") else body)
    return bodies


def _is_commented_out_python(bodies: list[str], raw_lines: list[str]) -> bool:
    if any(COMMENT_DIRECTIVE_RE.search(line) for line in raw_lines):
        return False
    if not any(_PY_CODE_SIGIL_RE.match(line) for line in bodies):
        return False
    try:
        tree = ast.parse("\n".join(bodies))
    except SyntaxError:
        return False
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        return True
    return False


def _is_commented_out_js(bodies: list[str], raw_lines: list[str]) -> bool:
    if any(COMMENT_DIRECTIVE_RE.search(line) for line in raw_lines):
        return False
    if not any(_JS_CODE_SIGIL_RE.match(line) for line in bodies):
        return False
    return any(line.rstrip().endswith((";", "{", "}", ")")) or "=>" in line for line in bodies)


def _consecutive_runs(line_numbers: list[int]) -> list[list[int]]:
    runs: list[list[int]] = []
    current: list[int] = []
    for lineno in line_numbers:
        if current and lineno == current[-1] + 1:
            current.append(lineno)
        else:
            if current:
                runs.append(current)
            current = [lineno]
    if current:
        runs.append(current)
    return runs


def detect_comment_noise(
    rel_path: str,
    added_lines: list[tuple[int, str]],
    *,
    source: str | None = None,
) -> list[dict[str, Any]]:
    """Detect narration comments and commented-out dead code on added/modified lines.

    ``added_lines`` is [(line_number, line_text)] from the diff. When the full
    ``source`` is supplied for Python files, comments are located with the real
    tokenizer so strings, directives and docstrings never trigger a false positive.
    """
    violations: list[dict[str, Any]] = []
    added_set = {lineno for lineno, _ in added_lines}
    is_python = rel_path.endswith(".py")
    is_js = rel_path.endswith(TS_JS_EXTENSIONS)
    comment_entries: list[tuple[int, str, bool]] = []
    source_lines = source.splitlines() if source is not None else []
    if is_python and source is not None:
        comment_entries = _python_comment_entries(source)
    else:
        for lineno, text in added_lines:
            found = _scan_line_comment(text, js=is_js)
            if found is None:
                continue
            column, comment_text = found
            comment_entries.append((lineno, comment_text, text[:column].strip() == ""))

    narration_lines: set[int] = set()
    for lineno, comment_text, _full_line in comment_entries:
        if lineno not in added_set or lineno in narration_lines:
            continue
        if not _is_narration(comment_text):
            continue
        narration_lines.add(lineno)
        violations.append({
            "rule_id": "COMMENT_NOISE",
            "file": rel_path,
            "line": lineno,
            "detail": "Process-narration comment on an added line (e.g. '# CHANGED: ...'); it narrates the edit instead of explaining the code.",
            "fix_hint": COMMENT_NOISE_FIX_HINT,
        })

    full_line_comments = {lineno: text for lineno, text, full in comment_entries if full}
    if is_python and not full_line_comments:
        return violations
    if not (is_python or is_js):
        return violations
    raw_by_line = {lineno: text for lineno, text in added_lines}
    if is_python and source is not None:
        raw_by_line = {idx: line for idx, line in enumerate(source_lines, 1) if idx in full_line_comments}
    for run in _consecutive_runs(sorted(full_line_comments)):
        added_in_run = [lineno for lineno in run if lineno in added_set]
        if len(run) < DEAD_CODE_MIN_LINES or len(added_in_run) < DEAD_CODE_MIN_LINES:
            continue
        raw_lines = [raw_by_line.get(lineno, full_line_comments[lineno]) for lineno in run]
        bodies = _decomment_lines(raw_lines)
        is_dead = (
            _is_commented_out_python(bodies, raw_lines)
            if is_python
            else _is_commented_out_js(bodies, raw_lines)
        )
        if not is_dead:
            continue
        first = added_in_run[0]
        violations.append({
            "rule_id": "COMMENT_NOISE",
            "file": rel_path,
            "line": first,
            "detail": (
                f"Commented-out dead code block ({len(run)} lines, {run[0]}-{run[-1]}); "
                "delete it instead of keeping disabled code in comments."
            ),
            "fix_hint": COMMENT_NOISE_FIX_HINT,
        })
    return violations


def _walk_repo_files(
    repo: Path,
    *,
    include_py: bool = True,
    include_ts_js: bool = True,
) -> tuple[list[Path], list[Path]]:
    """Walk repo once with in-place directory pruning and return sorted (py_files, ts_js_files)."""
    py_files: list[Path] = []
    ts_js_files: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(repo):
        rel_dir = Path(dirpath).relative_to(repo)
        rel_parts = () if rel_dir == Path(".") else rel_dir.parts
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_DIRS and not (rel_parts == (".project",) and d == "03_EVIDENCE")
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if not path.is_file():
                continue
            if include_py and name.endswith(".py"):
                py_files.append(path)
            elif (
                include_ts_js
                and name.endswith(TS_JS_EXTENSIONS)
                and not name.endswith(TS_JS_DECLARATION_SUFFIXES)
            ):
                ts_js_files.append(path)

    py_files.sort()
    ts_js_files.sort()
    return py_files, ts_js_files


def discover_python_files(repo: Path) -> list[Path]:
    """Return sorted Python files under repo excluding ignored directories."""
    return _walk_repo_files(repo, include_py=True, include_ts_js=False)[0]


def discover_ts_js_files(repo: Path) -> list[Path]:
    """Return sorted TS/JS source files under repo excluding declarations and ignored dirs."""
    return _walk_repo_files(repo, include_py=False, include_ts_js=True)[1]


def _module_names_for_file(rel_posix: str, has_src_pkg: bool) -> tuple[str, list[str]]:
    """Return (canonical_module_name, all_alias_names) for a relative .py path."""
    parts = list(PurePosixPath(rel_posix).parts)
    if parts[-1] == "__init__.py":
        mod_parts = parts[:-1]
    else:
        mod_parts = parts[:-1] + [parts[-1][:-3]]
    canonical = ".".join(mod_parts) if mod_parts else "__init__"
    aliases = [canonical]
    if has_src_pkg and len(mod_parts) >= 2 and mod_parts[0] == "src":
        aliases.append(".".join(mod_parts[1:]))
    return canonical, aliases


def _resolve_relative_base(canonical_mod: str, is_pkg_init: bool, level: int, module: str | None) -> str:
    """Resolve a relative import's base module name."""
    parts = canonical_mod.split(".") if canonical_mod else []
    pkg_parts = parts if is_pkg_init else parts[:-1]
    up = level - 1
    if up > 0:
        pkg_parts = pkg_parts[:-up] if up <= len(pkg_parts) else []
    if module:
        pkg_parts = pkg_parts + module.split(".")
    return ".".join(pkg_parts)


def _match_glob(rel_posix: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob pattern."""
    if fnmatch.fnmatch(rel_posix, pattern):
        return True
    if "**/" in pattern:
        collapsed = pattern.replace("**/", "")
        if fnmatch.fnmatch(rel_posix, collapsed):
            return True
    return PurePosixPath(rel_posix).match(pattern)


def _match_forbidden(imported: str, forbid: str) -> bool:
    """Return True if imported module matches a forbidden import prefix/glob."""
    if not imported or not forbid:
        return False
    if "*" in forbid or "?" in forbid:
        return fnmatch.fnmatch(imported, forbid)
    return imported == forbid or imported.startswith(forbid + ".") or imported.startswith(forbid + "/")


def _canonicalize_cycle(cycle: list[str]) -> list[str]:
    """Rotate a cycle [a, b, ..., a] so the lexicographically smallest node is first."""
    core = cycle[:-1]
    if not core:
        return cycle
    min_idx = min(range(len(core)), key=lambda idx: core[idx])
    rotated = core[min_idx:] + core[:min_idx]
    return rotated + [rotated[0]]


def _find_cycles(graph: dict[str, list[tuple[str, int]]]) -> list[tuple[list[str], int]]:
    """Find deterministic elementary cycles in a directed import graph."""
    found: dict[tuple[str, ...], tuple[list[str], int]] = {}
    nodes = sorted(graph.keys())
    visited_global: set[str] = set()

    def dfs(node: str, stack: list[str], stack_set: set[str], edge_lines: list[int]) -> None:
        visited_global.add(node)
        for neighbor, lineno in sorted(graph.get(node, []), key=lambda item: (item[0], item[1])):
            if neighbor in stack_set:
                idx = stack.index(neighbor)
                raw_cycle = stack[idx:] + [neighbor]
                canon = _canonicalize_cycle(raw_cycle)
                key = tuple(canon)
                if key not in found:
                    start_node = canon[0]
                    start_line = lineno
                    for pos, s_node in enumerate(stack[idx:]):
                        if s_node == start_node:
                            if idx + pos < len(edge_lines):
                                start_line = edge_lines[idx + pos]
                            elif pos == len(stack[idx:]) - 1:
                                start_line = lineno
                            break
                    found[key] = (canon, start_line)
            elif neighbor not in visited_global and neighbor in graph:
                stack.append(neighbor)
                stack_set.add(neighbor)
                edge_lines.append(lineno)
                dfs(neighbor, stack, stack_set, edge_lines)
                edge_lines.pop()
                stack_set.remove(neighbor)
                stack.pop()

    for start in nodes:
        if start not in visited_global:
            dfs(start, [start], {start}, [])

    return [found[k] for k in sorted(found.keys())]


def _is_type_checking_guard(test: ast.expr) -> bool:
    """Return True if an `if` condition is `TYPE_CHECKING` or `<mod>.TYPE_CHECKING`."""
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


def _collect_imports(
    tree: ast.AST,
    canonical: str,
    is_init: bool,
) -> list[tuple[str, int, bool]]:
    """Collect (module_name, lineno, is_runtime) from AST, marking local/TYPE_CHECKING deferred."""
    entries: list[tuple[str, int, bool]] = []

    def visit(node: ast.AST, is_runtime: bool) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                entries.append((alias.name, node.lineno, is_runtime))
            return
        if isinstance(node, ast.ImportFrom):
            base = (
                _resolve_relative_base(canonical, is_init, node.level, node.module)
                if node.level > 0
                else (node.module or "")
            )
            if base:
                entries.append((base, node.lineno, is_runtime))
            for alias in node.names:
                if alias.name != "*":
                    candidate = f"{base}.{alias.name}" if base else alias.name
                    entries.append((candidate, node.lineno, is_runtime))
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.iter_child_nodes(node):
                visit(child, False)
            return
        if isinstance(node, ast.If) and _is_type_checking_guard(node.test):
            for child in node.body:
                visit(child, False)
            for child in node.orelse:
                visit(child, is_runtime)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, is_runtime)

    visit(tree, True)
    return entries


def _mask_non_newlines(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _strip_ts_js_comments(source: str) -> str:
    """Strip TS/JS comments and mask template text while preserving ${...} code and newlines."""
    if "`" not in source:
        return _TS_JS_TOKEN_RE.sub(
            lambda m: m.group(0) if m.group(0).startswith(("'", '"')) else _mask_non_newlines(m.group(0)),
            source,
        )

    out: list[str] = []
    mode_stack: list[str | int] = []
    i = 0
    n = len(source)
    while i < n:
        if mode_stack and mode_stack[-1] == "tmpl":
            m = _TS_JS_TMPL_STOP_RE.search(source, i)
            stop = m.start() if m else n
            out.append(_mask_non_newlines(source[i:stop]))
            if not m:
                break
            tok = m.group(0)
            if tok.startswith("\\"):
                out.append(_mask_non_newlines(tok))
            elif tok == "`":
                out.append("`")
                mode_stack.pop()
            else:
                out.append("  ")
                mode_stack.append(1)
            i = m.end()
            continue

        m = _TS_JS_ATOM_RE.search(source, i)
        stop = m.start() if m else n
        out.append(source[i:stop])
        if not m:
            break
        tok = m.group(0)
        if tok.startswith(("'", '"')):
            out.append(tok)
        elif tok.startswith("/"):
            out.append(_mask_non_newlines(tok))
        elif tok == "`":
            out.append("`")
            mode_stack.append("tmpl")
        elif tok == "{":
            out.append("{")
            if mode_stack:
                mode_stack[-1] = int(mode_stack[-1]) + 1
        elif mode_stack:
            depth = int(mode_stack[-1]) - 1
            if depth == 0:
                mode_stack.pop()
                out.append(" ")
            else:
                mode_stack[-1] = depth
                out.append("}")
        else:
            out.append("}")
        i = m.end()

    return "".join(out)


def _is_all_inline_type_clause(clause: str) -> bool:
    """Return True if a `{ type A, type B }` import/export clause only imports types."""
    stripped = clause.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return False
    inner = stripped[1:-1].strip()
    if not inner:
        return False
    items = [item.strip() for item in inner.split(",") if item.strip()]
    return bool(items) and all(re.match(r"^type\s+", item) is not None for item in items)


def _in_string_span(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


def _extract_ts_js_imports(source: str) -> list[tuple[str, int, bool]]:
    """Extract deterministic static TS/JS imports as (specifier, lineno, is_type_only)."""
    cleaned = _strip_ts_js_comments(source)
    string_spans = [m.span() for m in _TS_STRING_RE.finditer(cleaned)]
    matches: list[tuple[int, str, int, bool]] = []

    for match in _TS_IMPORT_FROM_RE.finditer(cleaned):
        pos = match.start(1)
        if _in_string_span(pos, string_spans):
            continue
        is_type = bool(match.group(2)) or _is_all_inline_type_clause(match.group(3))
        spec = match.group(5)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, is_type))

    for match in _TS_SIDE_EFFECT_IMPORT_RE.finditer(cleaned):
        pos = match.start(1)
        if _in_string_span(pos, string_spans):
            continue
        spec = match.group(3)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, False))

    for match in _TS_EXPORT_FROM_RE.finditer(cleaned):
        pos = match.start(1)
        if _in_string_span(pos, string_spans):
            continue
        is_type = bool(match.group(2)) or _is_all_inline_type_clause(match.group(3))
        spec = match.group(5)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, is_type))

    for match in _TS_REQUIRE_RE.finditer(cleaned):
        pos = match.start()
        if _in_string_span(pos, string_spans):
            continue
        spec = match.group(2)
        lineno = cleaned.count("\n", 0, pos) + 1
        matches.append((pos, spec, lineno, False))

    matches.sort(key=lambda item: (item[2], item[0]))
    return [(spec, lineno, is_type) for _, spec, lineno, is_type in matches]


def _strip_jsonc(text: str) -> str:
    """Strip JSONC comments and trailing commas outside string literals."""
    no_comments = _JSONC_COMMENT_RE.sub(
        lambda m: m.group(0) if m.group(0).startswith('"') else "",
        text,
    )
    return _JSONC_COMMA_RE.sub(
        lambda m: m.group(1) if m.group(1) is not None else m.group(0),
        no_comments,
    )


def _load_tsconfig_paths(repo: Path) -> tuple[str | None, dict[str, list[str]]]:
    """Read compilerOptions.baseUrl and compilerOptions.paths from tsconfig/jsconfig."""
    for name in ("tsconfig.json", "jsconfig.json"):
        cfg_path = repo / name
        if not cfg_path.is_file():
            continue
        try:
            data = json.loads(_strip_jsonc(cfg_path.read_text(encoding="utf-8", errors="replace")))
        except (OSError, json.JSONDecodeError):
            return None, {}
        if not isinstance(data, dict):
            return None, {}
        opts = data.get("compilerOptions")
        if not isinstance(opts, dict):
            return None, {}
        base_url = opts.get("baseUrl") if isinstance(opts.get("baseUrl"), str) else None
        raw_paths = opts.get("paths")
        paths: dict[str, list[str]] = {}
        if isinstance(raw_paths, dict):
            for pat, targets in raw_paths.items():
                if isinstance(pat, str) and isinstance(targets, list):
                    clean_targets = [t for t in targets if isinstance(t, str)]
                    if clean_targets:
                        paths[pat] = clean_targets
        return base_url, paths
    return None, {}


def _probe_ts_js_candidates(base_posix: str, ts_js_set: set[str]) -> str | None:
    """Resolve a normalized repo-relative POSIX path to an existing discovered TS/JS file."""
    cleaned = base_posix.strip("/")
    if cleaned not in ("", "."):
        if cleaned in ts_js_set:
            return cleaned

        for esm_ext, target_exts in _TS_JS_ESM_EXT_MAP.items():
            if cleaned.endswith(esm_ext):
                stem = cleaned[: -len(esm_ext)]
                for target_ext in target_exts:
                    candidate = f"{stem}{target_ext}"
                    if candidate in ts_js_set:
                        return candidate

        for ext in TS_JS_EXTENSIONS:
            candidate = f"{cleaned}{ext}"
            if candidate in ts_js_set:
                return candidate

    prefix = "" if cleaned in ("", ".") else f"{cleaned}/"
    for ext in TS_JS_EXTENSIONS:
        idx_candidate = f"{prefix}index{ext}"
        if idx_candidate in ts_js_set:
            return idx_candidate

    return None


def _normalize_repo_path(base_dir: str, target: str) -> str | None:
    """Normalize a POSIX path relative to base_dir; return None if it escapes repo root."""
    joined = f"{base_dir}/{target}" if base_dir and base_dir != "." else target
    norm = posixpath.normpath(joined)
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


def _resolve_ts_js_specifier(
    specifier: str,
    importer_rel_posix: str,
    ts_js_set: set[str],
    base_url: str | None,
    paths: dict[str, list[str]],
) -> str | None:
    """Resolve a TS/JS import specifier to a discovered repo-relative POSIX path, or None."""
    if not specifier:
        return None

    if specifier.startswith("./") or specifier.startswith("../") or specifier in (".", ".."):
        importer_dir = PurePosixPath(importer_rel_posix).parent.as_posix()
        norm = _normalize_repo_path(importer_dir, specifier)
        if norm is None:
            return None
        return _probe_ts_js_candidates(norm, ts_js_set)

    base_dir = base_url.strip("/") if base_url else ""
    if base_dir == ".":
        base_dir = ""

    matched_candidates: list[str] = []
    for pattern, targets in paths.items():
        if "*" in pattern:
            prefix, suffix = pattern.split("*", 1)
            if (
                specifier.startswith(prefix)
                and specifier.endswith(suffix)
                and len(specifier) >= len(prefix) + len(suffix)
            ):
                matched = specifier[len(prefix) : len(specifier) - len(suffix) if suffix else None]
                matched_candidates.extend(target_pat.replace("*", matched) for target_pat in targets)
        elif specifier == pattern:
            matched_candidates.extend(targets)

    for candidate in matched_candidates:
        norm = _normalize_repo_path(base_dir, candidate)
        if norm is not None:
            resolved = _probe_ts_js_candidates(norm, ts_js_set)
            if resolved is not None:
                return resolved

    if base_url is not None:
        norm = _normalize_repo_path(base_dir, specifier)
        if norm is not None:
            return _probe_ts_js_candidates(norm, ts_js_set)

    return None


def _check_boundary_rules(
    rel_posix: str,
    raw_import: str,
    match_candidates: list[str],
    lineno: int,
    rules: list[dict[str, Any]],
    violations: list[dict[str, Any]],
) -> None:
    """Append architecture boundary violations for a single import entry."""
    for rule in rules:
        from_globs: list[str] = []
        if isinstance(rule.get("from_globs"), list):
            from_globs.extend(str(g) for g in rule["from_globs"] if g)
        if rule.get("from_glob"):
            from_globs.append(str(rule["from_glob"]))
        matched_glob = next((g for g in from_globs if _match_glob(rel_posix, g)), "")
        if not matched_glob:
            continue
        forbid_list: list[str] = []
        if "forbid_import" in rule and rule["forbid_import"]:
            forbid_list.append(str(rule["forbid_import"]))
        if isinstance(rule.get("forbid_imports"), list):
            forbid_list.extend(str(x) for x in rule["forbid_imports"] if x)
        for forbid in forbid_list:
            if any(_match_forbidden(cand, forbid) for cand in match_candidates):
                violations.append(
                    {
                        "rule_id": str(rule.get("rule_id") or "ARCHITECTURE_BOUNDARY"),
                        "file": rel_posix,
                        "line": lineno,
                        "detail": (
                            f"Forbidden import {raw_import!r} in {rel_posix} "
                            f"(from_glob={matched_glob!r}, forbid_import={forbid!r})"
                        ),
                        "fix_hint": str(rule.get("fix_hint") or (
                            f"Remove dependency on {forbid!r} from {rel_posix}; "
                            "extract a shared interface or move logic to an allowed layer."
                        )),
                    }
                )


def check_ast_and_boundaries(
    repo: Path,
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Scan Python and TS/JS files, detect circular imports, and enforce boundary rules."""
    py_files, ts_js_files = _walk_repo_files(repo, include_py=True, include_ts_js=True)
    has_src_pkg = (repo / "src").is_dir() and not (repo / "src" / "__init__.py").exists()

    alias_to_canonical: dict[str, str] = {}
    canonical_to_rel: dict[str, str] = {}
    file_records: list[tuple[Path, str, str, bool]] = []

    for path in py_files:
        rel_posix = path.relative_to(repo).as_posix()
        canonical, aliases = _module_names_for_file(rel_posix, has_src_pkg)
        is_init = path.name == "__init__.py"
        canonical_to_rel[canonical] = rel_posix
        for alias in aliases:
            alias_to_canonical[alias] = canonical
        file_records.append((path, rel_posix, canonical, is_init))

    ts_js_records: list[tuple[Path, str]] = []
    ts_js_set: set[str] = set()
    for path in ts_js_files:
        rel_posix = path.relative_to(repo).as_posix()
        ts_js_set.add(rel_posix)
        canonical_to_rel[rel_posix] = rel_posix
        ts_js_records.append((path, rel_posix))

    graph: dict[str, list[tuple[str, int]]] = {canon: [] for _, _, canon, _ in file_records}
    for _, rel_posix in ts_js_records:
        graph[rel_posix] = []
    violations: list[dict[str, Any]] = []

    for path, rel_posix, canonical, is_init in file_records:
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=rel_posix)
        except SyntaxError as exc:
            violations.append(
                {
                    "rule_id": "SYNTAX_ERROR",
                    "file": rel_posix,
                    "line": exc.lineno or 1,
                    "detail": f"Python syntax error: {exc.msg}",
                    "fix_hint": "Fix syntax error before running static quality gate.",
                }
            )
            continue

        imported_entries = _collect_imports(tree, canonical, is_init)

        seen_edges: set[tuple[str, int]] = set()
        for mod_name, lineno, is_runtime in imported_entries:
            target = alias_to_canonical.get(mod_name)
            if is_runtime and target is not None and target != canonical and (target, lineno) not in seen_edges:
                seen_edges.add((target, lineno))
                graph[canonical].append((target, lineno))

            candidates = [mod_name] if target is None else [mod_name, target]
            _check_boundary_rules(rel_posix, mod_name, candidates, lineno, rules, violations)

    if ts_js_records:
        base_url, tsconfig_paths = _load_tsconfig_paths(repo)
        for path, rel_posix in ts_js_records:
            source = path.read_text(encoding="utf-8", errors="replace")
            seen_ts_edges: set[tuple[str, int]] = set()
            for spec, lineno, is_type_only in _extract_ts_js_imports(source):
                resolved = _resolve_ts_js_specifier(spec, rel_posix, ts_js_set, base_url, tsconfig_paths)
                if (
                    not is_type_only
                    and resolved is not None
                    and resolved != rel_posix
                    and (resolved, lineno) not in seen_ts_edges
                ):
                    seen_ts_edges.add((resolved, lineno))
                    graph[rel_posix].append((resolved, lineno))

                candidates = [spec]
                if resolved is not None:
                    candidates.append(resolved)
                    no_ext = os.path.splitext(resolved)[0]
                    if no_ext != resolved:
                        candidates.append(no_ext)
                _check_boundary_rules(rel_posix, spec, candidates, lineno, rules, violations)

    cycles = _find_cycles(graph)
    cycle_chains: list[str] = []
    for cycle_nodes, lineno in cycles:
        chain = " -> ".join(cycle_nodes)
        cycle_chains.append(chain)
        first_file = canonical_to_rel.get(cycle_nodes[0], cycle_nodes[0])
        violations.append(
            {
                "rule_id": "CIRCULAR_IMPORT",
                "file": first_file,
                "line": lineno,
                "cycle": chain,
                "detail": f"Circular import detected: {chain}",
                "fix_hint": (
                    "Break the circular dependency by extracting shared symbols into "
                    "a lower-layer module or using local imports."
                ),
            }
        )

    deduped: list[dict[str, Any]] = []
    seen_violations: set[tuple[Any, ...]] = set()
    for v in violations:
        key = (v.get("rule_id"), v.get("file"), v.get("line"))
        if key in seen_violations:
            continue
        seen_violations.add(key)
        deduped.append(v)
    return {
        "files_scanned": len(py_files) + len(ts_js_files),
        "has_py": len(py_files) > 0,
        "cycles": cycle_chains,
        "violations": deduped,
    }


def _detect_applicable_tools(repo: Path, has_py: bool) -> list[str]:
    tools: list[str] = []
    if has_py:
        tools.extend(["ruff", "mypy", "pyright"])
    if (repo / "Cargo.toml").exists():
        tools.append("cargo")
    if (repo / "tsconfig.json").exists():
        tools.append("tsc")
    return tools


def _resolve_tool_executable(tool: str, repo: Path) -> str | None:
    """Resolve a tool executable on PATH or in local node_modules/.bin for tsc."""
    exe = shutil.which(tool)
    if exe is not None:
        return exe
    if tool == "tsc":
        bin_dir = repo / "node_modules" / ".bin"
        candidates = ("tsc.cmd", "tsc") if os.name == "nt" else ("tsc",)
        for name in candidates:
            candidate = bin_dir / name
            if candidate.is_file():
                return str(candidate)
    return None


def run_toolchain_probe(
    repo: Path,
    has_py: bool,
    run_typecheck: bool,
    required_tools: list[str],
) -> list[dict[str, Any]]:
    """Probe installed lint/typecheck tools without ever faking PASS on missing tools."""
    if not run_typecheck and not required_tools:
        return []

    tools_to_check: list[str] = []
    if run_typecheck:
        for t in _detect_applicable_tools(repo, has_py):
            if t not in tools_to_check:
                tools_to_check.append(t)
    for req in required_tools:
        if req not in tools_to_check:
            tools_to_check.append(req)

    required_set = set(required_tools)
    results: list[dict[str, Any]] = []

    for tool in tools_to_check:
        exe = _resolve_tool_executable(tool, repo)
        if exe is None:
            is_req = tool in required_set
            results.append({
                "tool": tool, "required": is_req, "status": "FAIL" if is_req else "SKIP",
                "exit_code": 1 if is_req else None, "reason": f"Tool {tool!r} not found on PATH",
                "stdout": "", "stderr": "",
            })
            continue

        cmd = TOOL_DEFS.get(tool, {}).get("cmd", [tool])
        proc = subprocess.run([exe, *cmd[1:]], cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace")
        results.append({
            "tool": tool, "required": tool in required_set,
            "status": "PASS" if proc.returncode == 0 else "FAIL", "exit_code": proc.returncode,
            "reason": "" if proc.returncode == 0 else f"{tool} exited with code {proc.returncode}",
            "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:],
        })

    return results


def toolchain_settings(policy: dict[str, Any] | None) -> dict[str, Any]:
    """Resolve {typecheck, require_tools} from RISK_POLICY toolchain keys (opt-in, fail-closed)."""
    settings: dict[str, Any] = {"typecheck": False, "require_tools": []}
    if not isinstance(policy, dict):
        return settings
    raw_toolchain = policy.get("toolchain")
    if isinstance(raw_toolchain, bool):
        settings["typecheck"] = raw_toolchain
    elif isinstance(raw_toolchain, dict):
        enabled = raw_toolchain.get("enabled", True)
        settings["typecheck"] = bool(raw_toolchain.get("typecheck", enabled))
        if isinstance(raw_toolchain.get("require_tools"), list):
            settings["require_tools"].extend(str(t) for t in raw_toolchain["require_tools"] if t)
    if policy.get("typecheck") is True:
        settings["typecheck"] = True
    for key in ("required_tools", "require_tools"):
        if isinstance(policy.get(key), list):
            settings["require_tools"].extend(str(t) for t in policy[key] if t)
    settings["require_tools"] = list(dict.fromkeys(settings["require_tools"]))
    return settings


def toolchain_violations(tool_checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert failing toolchain probe results into structured violations."""
    violations: list[dict[str, Any]] = []
    for tc in tool_checks:
        if tc.get("status") != "FAIL":
            continue
        tool = str(tc.get("tool", ""))
        missing_required = tc.get("required") and "not found" in str(tc.get("reason", ""))
        rule_id = "REQUIRED_TOOL_MISSING" if missing_required else "TOOLCHAIN_PROBE_FAILED"
        detail = (
            f"Required toolchain {tool!r} is missing: {tc.get('reason', '')}" if missing_required
            else f"Toolchain {tool!r} failed: {tc.get('reason', '')}"
        )
        violations.append({
            "rule_id": rule_id,
            "file": ".",
            "line": 0,
            "detail": detail,
            "fix_hint": (
                f"Fix the findings reported by {tool!r} (or install/pin it in CI) instead of skipping the check."
            ),
        })
    return violations


def _read_policy_object(target: Path) -> dict[str, Any]:
    if not target.is_file():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def evaluate_repo(
    repo: Path,
    policy_path: Path | None = None,
    typecheck: bool | None = None,
    require_tools: list[str] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run all static quality checks on repo and return structured report.

    ``typecheck``/``require_tools`` default to None, meaning "use the policy
    settings"; explicit values are ORed in so a CLI opt-in always wins.
    """
    t0 = time.monotonic()
    repo = repo.resolve()
    rules = load_boundary_rules(repo, policy_path)
    ast_report = check_ast_and_boundaries(repo, rules)
    effective_policy = dict(policy) if isinstance(policy, dict) else _read_policy_object(
        policy_path if policy_path is not None else repo / ".project" / "RISK_POLICY.json"
    )
    settings = toolchain_settings(effective_policy)
    run_typecheck = settings["typecheck"] if typecheck is None else bool(typecheck or settings["typecheck"])
    required = list(dict.fromkeys([*settings["require_tools"], *(require_tools or [])]))
    tool_checks = run_toolchain_probe(
        repo=repo,
        has_py=bool(ast_report.get("has_py", False)),
        run_typecheck=run_typecheck,
        required_tools=required,
    )

    violations = [*ast_report["violations"], *toolchain_violations(tool_checks)]
    passed = not violations

    return {
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "repo": str(repo),
        "files_scanned": ast_report["files_scanned"],
        "cycles": ast_report["cycles"],
        "violations": violations,
        "tool_checks": tool_checks,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="PED v6.0 Static Type & Architecture Boundary Gate (0-Token)."
    )
    ap.add_argument("--repo", default=".", help="Target repository path (default: .)")
    ap.add_argument("--policy", default=None, help="Optional policy JSON path")
    ap.add_argument("--typecheck", action="store_true", help="Run type/lint toolchain probe")
    ap.add_argument(
        "--require-tool",
        action="append",
        default=[],
        help="Require named tool to be installed and pass (fail closed if missing)",
    )
    args = ap.parse_args(argv)

    repo = Path(args.repo)
    if not repo.is_dir():
        print(json.dumps({"status": "FAIL", "passed": False, "error": f"Repo not found: {repo}"}))
        return 1

    policy_path = Path(args.policy) if args.policy else None
    report = evaluate_repo(
        repo=repo,
        policy_path=policy_path,
        typecheck=args.typecheck,
        require_tools=args.require_tool,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
