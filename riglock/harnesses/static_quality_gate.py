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
import json
import os
import posixpath
import re
import shutil
import subprocess
import time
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
}

TS_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
TS_JS_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
TS_JS_IGNORED_DIRS = IGNORED_DIRS | {"dist", "build", ".next", "out", "coverage"}

_TS_JS_ESM_EXT_MAP: dict[str, tuple[str, ...]] = {
    ".js": (".ts", ".tsx", ".js", ".jsx"),
    ".jsx": (".tsx", ".ts", ".jsx", ".js"),
    ".mjs": (".mts", ".mjs"),
    ".cjs": (".cts", ".cjs"),
}

_TS_IMPORT_FROM_RE = re.compile(
    r"(?<![.\w$])import\s+(type\s+)?([^;{}'\"]*?(?:\{[^;{}'\"]*\}[^;{}'\"]*?)?)\s+from\s+(['\"])([^'\"\n]+)\3"
)
_TS_SIDE_EFFECT_IMPORT_RE = re.compile(
    r"(?<![.\w$])import\s+(['\"])([^'\"\n]+)\1"
)
_TS_EXPORT_FROM_RE = re.compile(
    r"(?<![.\w$])export\s+(type\s+)?(\*(?:\s+as\s+[A-Za-z_$][\w$]*)?|\{[^;{}'\"]*\})\s+from\s+(['\"])([^'\"\n]+)\3"
)
_TS_REQUIRE_RE = re.compile(
    r"(?<![.\w$])require\s*\(\s*(['\"])([^'\"\n]+)\1\s*\)"
)

TOOL_DEFS: dict[str, dict[str, Any]] = {
    "ruff": {"cmd": ["ruff", "check", "."], "kind": "python"},
    "mypy": {"cmd": ["mypy", "."], "kind": "python"},
    "pyright": {"cmd": ["pyright"], "kind": "python"},
    "cargo": {"cmd": ["cargo", "check"], "kind": "rust"},
    "tsc": {"cmd": ["tsc", "--noEmit"], "kind": "ts"},
}


def _is_ignored(rel_parts: tuple[str, ...], ignored_dirs: set[str] = IGNORED_DIRS) -> bool:
    if any(part in ignored_dirs for part in rel_parts):
        return True
    if len(rel_parts) >= 2 and rel_parts[0] == ".project" and rel_parts[1] == "03_EVIDENCE":
        return True
    return False


def discover_python_files(repo: Path) -> list[Path]:
    """Return sorted Python files under repo excluding ignored directories."""
    files: list[Path] = []
    for path in sorted(repo.rglob("*.py")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo).parts
        if _is_ignored(rel_parts):
            continue
        files.append(path)
    return files


def discover_ts_js_files(repo: Path) -> list[Path]:
    """Return sorted TS/JS source files under repo excluding declarations and ignored dirs."""
    files: list[Path] = []
    for path in sorted(repo.rglob("*")):
        if not path.is_file():
            continue
        name = path.name
        if not name.endswith(TS_JS_EXTENSIONS) or name.endswith(TS_JS_DECLARATION_SUFFIXES):
            continue
        rel_parts = path.relative_to(repo).parts
        if _is_ignored(rel_parts, TS_JS_IGNORED_DIRS):
            continue
        files.append(path)
    return files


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


def load_boundary_rules(repo: Path, policy_path: Path | None) -> list[dict[str, Any]]:
    """Load architecture_boundaries rules from policy JSON or .project/RISK_POLICY.json."""
    target = policy_path if policy_path is not None else (repo / ".project" / "RISK_POLICY.json")
    if not target.exists():
        return []
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return []
    rules = data.get("architecture_boundaries")
    if rules is None:
        rules = data.get("forbidden_imports", [])
    return [r for r in rules if isinstance(r, dict)] if isinstance(rules, list) else []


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


def _strip_ts_js_comments(source: str) -> str:
    """Strip TS/JS comments and mask template literal interiors while preserving newlines."""
    out: list[str] = []
    n = len(source)
    i = 0
    # Stack entries: "tmpl" for template literal text, or int brace depth inside ${...}.
    mode_stack: list[str | int] = []

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if mode_stack and mode_stack[-1] == "tmpl":
            if ch == "\\":
                out.append(" ")
                if i + 1 < n:
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                else:
                    i += 1
                continue
            if ch == "`":
                out.append("`")
                mode_stack.pop()
                i += 1
                continue
            if ch == "$" and nxt == "{":
                out.append("  ")
                mode_stack.append(1)
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    out.append(c)
                    if i + 1 < n:
                        out.append(source[i + 1])
                        i += 2
                    else:
                        i += 1
                    continue
                if c == quote:
                    out.append(c)
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(c)
                i += 1
            continue

        if ch == "`":
            out.append("`")
            mode_stack.append("tmpl")
            i += 1
            continue

        if mode_stack and isinstance(mode_stack[-1], int):
            if ch == "{":
                mode_stack[-1] += 1
            elif ch == "}":
                mode_stack[-1] -= 1
                if mode_stack[-1] == 0:
                    mode_stack.pop()
                    out.append(" ")
                    i += 1
                    continue

        out.append(ch)
        i += 1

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


def _extract_ts_js_imports(source: str) -> list[tuple[str, int, bool]]:
    """Extract deterministic static TS/JS imports as (specifier, lineno, is_type_only)."""
    cleaned = _strip_ts_js_comments(source)
    matches: list[tuple[int, str, int, bool]] = []

    for match in _TS_IMPORT_FROM_RE.finditer(cleaned):
        is_type = bool(match.group(1)) or _is_all_inline_type_clause(match.group(2))
        spec = match.group(4)
        lineno = cleaned.count("\n", 0, match.start()) + 1
        matches.append((match.start(), spec, lineno, is_type))

    for match in _TS_SIDE_EFFECT_IMPORT_RE.finditer(cleaned):
        spec = match.group(2)
        lineno = cleaned.count("\n", 0, match.start()) + 1
        matches.append((match.start(), spec, lineno, False))

    for match in _TS_EXPORT_FROM_RE.finditer(cleaned):
        is_type = bool(match.group(1)) or _is_all_inline_type_clause(match.group(2))
        spec = match.group(4)
        lineno = cleaned.count("\n", 0, match.start()) + 1
        matches.append((match.start(), spec, lineno, is_type))

    for match in _TS_REQUIRE_RE.finditer(cleaned):
        spec = match.group(2)
        lineno = cleaned.count("\n", 0, match.start()) + 1
        matches.append((match.start(), spec, lineno, False))

    matches.sort(key=lambda item: (item[2], item[0]))
    return [(spec, lineno, is_type) for _, spec, lineno, is_type in matches]


def _strip_jsonc(text: str) -> str:
    """Strip JSONC comments and trailing commas outside string literals."""
    no_comments: list[str] = []
    n = len(text)
    i = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str:
            no_comments.append(ch)
            if ch == "\\" and i + 1 < n:
                no_comments.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            no_comments.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                i += 1
            continue
        no_comments.append(ch)
        i += 1

    # Remove trailing commas before } or ] outside strings.
    raw = "".join(no_comments)
    out: list[str] = []
    in_str = False
    m = len(raw)
    j = 0
    while j < m:
        ch = raw[j]
        if in_str:
            out.append(ch)
            if ch == "\\" and j + 1 < m:
                out.append(raw[j + 1])
                j += 2
                continue
            if ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and raw[k] in " \t\r\n":
                k += 1
            if k < m and raw[k] in ("}", "]"):
                j += 1
                continue
        out.append(ch)
        j += 1
    return "".join(out)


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
    if cleaned in ("", "."):
        for ext in TS_JS_EXTENSIONS:
            idx_candidate = f"index{ext}"
            if idx_candidate in ts_js_set:
                return idx_candidate
        return None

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

    for ext in TS_JS_EXTENSIONS:
        idx_candidate = f"{cleaned}/index{ext}"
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

    for pattern, targets in paths.items():
        if "*" in pattern:
            prefix, suffix = pattern.split("*", 1)
            if (
                specifier.startswith(prefix)
                and specifier.endswith(suffix)
                and len(specifier) >= len(prefix) + len(suffix)
            ):
                matched = specifier[len(prefix) : len(specifier) - len(suffix) if suffix else None]
                for target_pat in targets:
                    candidate = target_pat.replace("*", matched)
                    norm = _normalize_repo_path(base_dir, candidate)
                    if norm is not None:
                        resolved = _probe_ts_js_candidates(norm, ts_js_set)
                        if resolved is not None:
                            return resolved
        elif specifier == pattern:
            for target_pat in targets:
                norm = _normalize_repo_path(base_dir, target_pat)
                if norm is not None:
                    resolved = _probe_ts_js_candidates(norm, ts_js_set)
                    if resolved is not None:
                        return resolved

    if base_url is not None:
        norm = _normalize_repo_path(base_dir, specifier)
        if norm is not None:
            return _probe_ts_js_candidates(norm, ts_js_set)

    return None


def _strip_ts_js_extension(rel_posix: str) -> str:
    for ext in TS_JS_EXTENSIONS:
        if rel_posix.endswith(ext):
            return rel_posix[: -len(ext)]
    return rel_posix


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
        from_glob = str(rule.get("from_glob", ""))
        if not from_glob or not _match_glob(rel_posix, from_glob):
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
                            f"(from_glob={from_glob!r}, forbid_import={forbid!r})"
                        ),
                        "fix_hint": (
                            f"Remove dependency on {forbid!r} from {rel_posix}; "
                            "extract a shared interface or move logic to an allowed layer."
                        ),
                    }
                )


def check_ast_and_boundaries(
    repo: Path,
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Scan Python and TS/JS files, detect circular imports, and enforce boundary rules."""
    py_files = discover_python_files(repo)
    ts_js_files = discover_ts_js_files(repo)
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
                    no_ext = _strip_ts_js_extension(resolved)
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

    return {
        "files_scanned": len(py_files) + len(ts_js_files),
        "has_py": len(py_files) > 0,
        "cycles": cycle_chains,
        "violations": violations,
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


def evaluate_repo(
    repo: Path,
    policy_path: Path | None = None,
    typecheck: bool = False,
    require_tools: list[str] | None = None,
) -> dict[str, Any]:
    """Run all static quality checks on repo and return structured report."""
    t0 = time.monotonic()
    repo = repo.resolve()
    rules = load_boundary_rules(repo, policy_path)
    ast_report = check_ast_and_boundaries(repo, rules)
    tool_checks = run_toolchain_probe(
        repo=repo,
        has_py=bool(ast_report.get("has_py", False)),
        run_typecheck=typecheck,
        required_tools=list(require_tools or []),
    )

    tools_failed = any(tc["status"] == "FAIL" for tc in tool_checks)
    passed = (len(ast_report["violations"]) == 0) and not tools_failed

    return {
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "repo": str(repo),
        "files_scanned": ast_report["files_scanned"],
        "cycles": ast_report["cycles"],
        "violations": ast_report["violations"],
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
