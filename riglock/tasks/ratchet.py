"""Monotonic architectural ratchet using zero external dependencies.

Baseline schema: riglock-ratchet-v1 stored at .riglock/baseline.json.
Tracks import cycles, public API signatures, and max cyclomatic complexity.
"""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any

from riglock.harnesses.git_gate import _cyclomatic_complexity, normalize_posix_path

SCHEMA = "riglock-ratchet-v1"
BASELINE_REL = ".riglock/baseline.json"
SKIP_DIRS = frozenset({
    ".git", ".riglock", ".project", "node_modules", ".venv", "venv",
    "__pycache__", "dist", "build", "target", ".mypy_cache", ".pytest_cache",
})
TS_JS_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
PY_EXTS = frozenset({".py"})
SCAN_EXTS = PY_EXTS | TS_JS_EXTS

_TS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?|export\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*)['"]([^'"]+)['"]"""
)
_TS_FUNC_EXPORT_RE = re.compile(
    r"""^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)""",
    re.MULTILINE,
)
_TS_CLASS_EXPORT_RE = re.compile(
    r"""^\s*export\s+(?:default\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$.<>]*))?""",
    re.MULTILINE,
)
_TS_CONST_FN_EXPORT_RE = re.compile(
    r"""^\s*export\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::\s*[^=]+)?=>""",
    re.MULTILINE,
)
_TS_FUNC_START_RE = re.compile(
    r"""\b(?:function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)|([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>)\s*\{"""
)
_TS_BRANCH_RE = re.compile(r"""\b(?:if|else\s+if|for|while|case|catch)\b|&&|\|\||\?(?!\?|:)""")
_TS_COMMENT_STR_RE = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?\*/|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"""
)


def _is_safe_regular_file(repo_root: Path, path: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        resolved = path.resolve()
        return resolved.is_relative_to(repo_root) and resolved.is_file()
    except (OSError, RuntimeError):
        return False


def _is_junction(path: Path) -> bool:
    fn = getattr(os.path, "isjunction", None)
    if callable(fn):
        try:
            return bool(fn(path))
        except OSError:
            return False
    return False


def iter_repo_source_files(repo: Path) -> list[tuple[str, Path]]:
    """Return sorted (posix_rel, abs_path) pairs for Python/TS/JS files inside repo."""
    root = repo.resolve()
    files: list[tuple[str, Path]] = []
    for cur, dirnames, filenames in os.walk(root):
        cur_path = Path(cur)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and not (cur_path / d).is_symlink()
            and not _is_junction(cur_path / d)
        )
        for fname in sorted(filenames):
            fpath = cur_path / fname
            if fpath.suffix.lower() not in SCAN_EXTS:
                continue
            if not _is_safe_regular_file(root, fpath):
                continue
            rel = normalize_posix_path(fpath.relative_to(root).as_posix())
            files.append((rel, fpath))
    files.sort(key=lambda item: item[0])
    return files


def _python_module_map(files: list[tuple[str, Path]]) -> dict[str, str]:
    """Map dotted Python module names to repo-relative file paths."""
    mod_map: dict[str, str] = {}
    for rel, _ in files:
        if not rel.endswith(".py"):
            continue
        stem = rel[:-3]
        if stem.endswith("/__init__"):
            mod = stem[: -len("/__init__")].replace("/", ".")
        elif stem == "__init__":
            mod = ""
        else:
            mod = stem.replace("/", ".")
        if mod:
            mod_map[mod] = rel
    return mod_map


def _resolve_python_import(rel: str, node: ast.AST, mod_map: dict[str, str]) -> list[str]:
    targets: list[str] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name in mod_map:
                targets.append(mod_map[alias.name])
    elif isinstance(node, ast.ImportFrom):
        base_parts = rel.split("/")[:-1]
        if node.level > 0:
            up = max(0, node.level - 1)
            pkg_parts = base_parts[: len(base_parts) - up] if up <= len(base_parts) else []
            if node.module:
                candidate = ".".join([*pkg_parts, *node.module.split(".")])
            else:
                candidate = ".".join(pkg_parts)
        else:
            candidate = node.module or ""
        if candidate and candidate in mod_map:
            targets.append(mod_map[candidate])
        for alias in node.names:
            if alias.name == "*":
                continue
            sub = f"{candidate}.{alias.name}" if candidate else alias.name
            if sub in mod_map:
                targets.append(mod_map[sub])
    return targets


def _resolve_ts_import(rel: str, spec: str, path_set: set[str]) -> str | None:
    if not spec.startswith("."):
        return None
    base_dir = Path(rel).parent
    raw = (base_dir / spec).as_posix()
    parts: list[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            else:
                return None
        else:
            parts.append(part)
    norm = "/".join(parts)
    candidates = [norm]
    if norm.endswith(".js"):
        candidates.extend([norm[:-3] + ".ts", norm[:-3] + ".tsx"])
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        candidates.append(norm + ext)
    for ext in (".ts", ".tsx", ".js", ".jsx"):
        candidates.append(f"{norm}/index{ext}")
    for cand in candidates:
        if cand in path_set:
            return cand
    return None


def _count_directed_cycles(graph: dict[str, set[str]], max_cycles: int = 200) -> int:
    """Count unique directed simple cycles using Tarjan SCC + canonical DFS."""
    nodes = sorted(graph)
    index_counter = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index_counter
        indices[v] = index_counter
        lowlinks[v] = index_counter
        index_counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph.get(v, ())):
            if w not in graph:
                continue
            if w not in indices:
                strongconnect(w)
                lowlinks[v] = min(lowlinks[v], lowlinks[w])
            elif w in on_stack:
                lowlinks[v] = min(lowlinks[v], indices[w])
        if lowlinks[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(sorted(comp))

    for node in nodes:
        if node not in indices:
            strongconnect(node)

    cycles = 0
    for comp in sccs:
        if len(comp) == 1:
            u = comp[0]
            if u in graph.get(u, ()):
                cycles += 1
            continue
        comp_set = set(comp)
        for i, start in enumerate(comp):
            if cycles >= max_cycles:
                return cycles
            allowed = set(comp[i:])
            visited = {start}

            def dfs(u: str) -> None:
                nonlocal cycles
                if cycles >= max_cycles:
                    return
                for w in sorted(graph.get(u, ())):
                    if w not in comp_set or w not in allowed:
                        continue
                    if w == start:
                        cycles += 1
                    elif w not in visited:
                        visited.add(w)
                        dfs(w)
                        visited.remove(w)

            dfs(start)
    return cycles


def _format_py_signature(node: ast.AST) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = ast.unparse(node.args) if hasattr(ast, "unparse") else ""
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        return f"{prefix}{node.name}({args})"
    if isinstance(node, ast.ClassDef):
        bases = ", ".join(ast.unparse(b) for b in node.bases) if hasattr(ast, "unparse") and node.bases else ""
        return f"class {node.name}({bases})" if bases else f"class {node.name}"
    return ""


def _extract_py_exports(tree: ast.Module) -> list[str]:
    explicit_all: set[str] | None = None
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple)):
                    vals = {
                        elt.value for elt in stmt.value.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    }
                    explicit_all = vals
    exports: list[str] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if stmt.name.startswith("_"):
                continue
            if explicit_all is not None and stmt.name not in explicit_all:
                continue
            sig = _format_py_signature(stmt)
            if sig:
                exports.append(sig)
    return sorted(exports)


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _extract_ts_exports(source: str) -> list[str]:
    exports: list[str] = []
    for m in _TS_FUNC_EXPORT_RE.finditer(source):
        exports.append(f"function {m.group(1)}({_norm_ws(m.group(2))})")
    for m in _TS_CLASS_EXPORT_RE.finditer(source):
        ext = f" extends {m.group(2)}" if m.group(2) else ""
        exports.append(f"class {m.group(1)}{ext}")
    for m in _TS_CONST_FN_EXPORT_RE.finditer(source):
        exports.append(f"const {m.group(1)} = ({_norm_ws(m.group(2))}) =>")
    return sorted(set(exports))


def _ts_max_cyclomatic(source: str) -> int:
    cleaned = _TS_COMMENT_STR_RE.sub(" ", source)
    best = 0
    for m in _TS_FUNC_START_RE.finditer(cleaned):
        start = m.end() - 1
        depth = 0
        end = start
        for idx in range(start, len(cleaned)):
            ch = cleaned[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        body = cleaned[start: end + 1] if end > start else cleaned[start:]
        cc = 1 + len(_TS_BRANCH_RE.findall(body))
        if cc > best:
            best = cc
    return best


def compute_metrics(repo: str | Path) -> dict[str, Any]:
    """Compute deterministic architectural metrics for a repository."""
    root = Path(repo).expanduser().resolve()
    files = iter_repo_source_files(root)
    mod_map = _python_module_map(files)
    path_set = {rel for rel, _ in files}
    graph: dict[str, set[str]] = {rel: set() for rel, _ in files}
    public_api: list[str] = []
    max_cc = 0
    max_cc_location = ""

    for rel, fpath in files:
        try:
            source = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if rel.endswith(".py"):
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for target in _resolve_python_import(rel, node, mod_map):
                        if target != rel:
                            graph[rel].add(target)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cc = _cyclomatic_complexity(node)
                    if cc > max_cc:
                        max_cc = cc
                        max_cc_location = f"{rel}:{node.name}"
            for sig in _extract_py_exports(tree):
                public_api.append(f"{rel}:{sig}")
        elif fpath.suffix.lower() in TS_JS_EXTS:
            for m in _TS_IMPORT_RE.finditer(source):
                ts_target = _resolve_ts_import(rel, m.group(1), path_set)
                if ts_target and ts_target != rel:
                    graph[rel].add(ts_target)
            for sig in _extract_ts_exports(source):
                public_api.append(f"{rel}:{sig}")
            cc = _ts_max_cyclomatic(source)
            if cc > max_cc:
                max_cc = cc
                max_cc_location = rel

    cycles = _count_directed_cycles(graph)
    return {
        "schema": SCHEMA,
        "import_cycles": cycles,
        "public_api": sorted(public_api),
        "max_cyclomatic_complexity": max_cc,
        "max_complexity_location": max_cc_location,
        "files_scanned": len(files),
    }


def _baseline_path(repo: Path, override: str | Path | None = None) -> Path:
    return Path(override).expanduser().resolve() if override else (repo / BASELINE_REL)


def init_baseline(repo: str | Path, *, out_path: str | Path | None = None) -> dict[str, Any]:
    """Compute metrics and write .riglock/baseline.json."""
    root = Path(repo).expanduser().resolve()
    metrics = compute_metrics(root)
    payload = {
        "schema": SCHEMA,
        "import_cycles": metrics["import_cycles"],
        "public_api": metrics["public_api"],
        "max_cyclomatic_complexity": metrics["max_cyclomatic_complexity"],
    }
    target = _baseline_path(root, out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"status": "ok", "baseline_path": str(target), **payload, "files_scanned": metrics["files_scanned"]}


def check_ratchet(repo: str | Path, *, baseline_path: str | Path | None = None) -> dict[str, Any]:
    """Check current metrics against .riglock/baseline.json (no-op PASS when absent)."""
    root = Path(repo).expanduser().resolve()
    target = _baseline_path(root, baseline_path)
    if not target.is_file():
        return {"status": "pass", "present": False, "violations": [], "metrics": {}}
    try:
        baseline = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "fail",
            "present": True,
            "violations": [{"rule_id": "RATCHET_BASELINE_INVALID", "detail": f"Invalid baseline JSON: {exc}"}],
            "metrics": {},
        }
    if not isinstance(baseline, dict) or baseline.get("schema") != SCHEMA:
        return {
            "status": "fail",
            "present": True,
            "violations": [{"rule_id": "RATCHET_BASELINE_INVALID", "detail": f"Expected schema {SCHEMA}."}],
            "metrics": {},
        }

    metrics = compute_metrics(root)
    violations: list[dict[str, Any]] = []

    base_cycles = int(baseline.get("import_cycles", 0))
    if metrics["import_cycles"] > base_cycles:
        violations.append({
            "rule_id": "RATCHET_IMPORT_CYCLES",
            "detail": f"Import cycles increased from {base_cycles} to {metrics['import_cycles']}.",
            "baseline": base_cycles,
            "current": metrics["import_cycles"],
        })

    base_api = sorted(str(x) for x in baseline.get("public_api", []))
    cur_api_set = set(metrics["public_api"])
    missing_api = [entry for entry in base_api if entry not in cur_api_set]
    if missing_api:
        violations.append({
            "rule_id": "RATCHET_PUBLIC_API_REGRESSION",
            "detail": f"Removed or changed public API signature(s): {missing_api[:10]}",
            "missing": missing_api,
        })

    base_cc = int(baseline.get("max_cyclomatic_complexity", 0))
    if metrics["max_cyclomatic_complexity"] > base_cc:
        violations.append({
            "rule_id": "RATCHET_COMPLEXITY_REGRESSION",
            "detail": (
                f"Max cyclomatic complexity increased from {base_cc} to "
                f"{metrics['max_cyclomatic_complexity']} ({metrics['max_complexity_location']})."
            ),
            "baseline": base_cc,
            "current": metrics["max_cyclomatic_complexity"],
            "location": metrics["max_complexity_location"],
        })

    return {
        "status": "fail" if violations else "pass",
        "present": True,
        "baseline_path": str(target),
        "baseline": {
            "import_cycles": base_cycles,
            "public_api_count": len(base_api),
            "max_cyclomatic_complexity": base_cc,
        },
        "metrics": {
            "import_cycles": metrics["import_cycles"],
            "public_api_count": len(metrics["public_api"]),
            "max_cyclomatic_complexity": metrics["max_cyclomatic_complexity"],
            "max_complexity_location": metrics["max_complexity_location"],
            "files_scanned": metrics["files_scanned"],
        },
        "violations": violations,
    }
