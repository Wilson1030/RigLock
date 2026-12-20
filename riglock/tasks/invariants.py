"""Self-compiling portable invariants stored under .riglock/invariants/<id>.json.

Schema: riglock-invariant-v1.
Every invariant must self-verify against its own red_example (must fail) and
green_example (must pass) before being accepted.
"""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any

from riglock.harnesses.git_gate import glob_match, normalize_posix_path

SCHEMA = "riglock-invariant-v1"
INVARIANTS_DIR_REL = ".riglock/invariants"
VALID_RULE_TYPES = frozenset({"forbidden_regex", "forbidden_import", "forbidden_call"})
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SKIP_DIRS = frozenset({
    ".git", ".riglock", "node_modules", ".venv", "venv",
    "__pycache__", "dist", "build", "target",
})


def _is_junction(path: Path) -> bool:
    fn = getattr(os.path, "isjunction", None)
    if callable(fn):
        try:
            return bool(fn(path))
        except OSError:
            return False
    return False


def _validate_schema(spec: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(spec, dict):
        return ["Invariant spec must be a JSON object."]
    if spec.get("schema") != SCHEMA:
        errors.append(f"Expected schema {SCHEMA!r}, got {spec.get('schema')!r}.")
    inv_id = spec.get("id")
    if not isinstance(inv_id, str) or not ID_RE.match(inv_id):
        errors.append("Field 'id' must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.")
    desc = spec.get("description")
    if not isinstance(desc, str) or not desc.strip():
        errors.append("Field 'description' must be a non-empty string.")
    rule_type = spec.get("rule_type")
    if rule_type not in VALID_RULE_TYPES:
        errors.append(f"Field 'rule_type' must be one of {sorted(VALID_RULE_TYPES)}.")
    pattern = spec.get("pattern")
    if not isinstance(pattern, str) or not pattern.strip():
        errors.append("Field 'pattern' must be a non-empty string.")
    elif rule_type == "forbidden_regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"Invalid regex in 'pattern': {exc}")
    path_globs = spec.get("path_globs")
    if not isinstance(path_globs, list) or not path_globs or not all(isinstance(g, str) and g.strip() for g in path_globs):
        errors.append("Field 'path_globs' must be a non-empty list of glob strings.")
    for field in ("red_example", "green_example"):
        if not isinstance(spec.get(field), str) or not spec.get(field):
            errors.append(f"Field '{field}' must be a non-empty string.")
    return errors


def _call_name(node: ast.expr) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _match_dotted(actual: str, target: str) -> bool:
    return actual == target or actual.startswith(target + ".") or actual.endswith("." + target)


def evaluate_source(spec: dict[str, Any], source: str, filename: str = "<snippet>") -> list[dict[str, Any]]:
    """Evaluate one validated invariant rule against source text; return hits."""
    rule_type = str(spec["rule_type"])
    pattern = str(spec["pattern"]).strip()
    inv_id = str(spec["id"])
    hits: list[dict[str, Any]] = []

    if rule_type == "forbidden_regex":
        rx = re.compile(pattern)
        for lineno, line in enumerate(source.splitlines(), 1):
            if rx.search(line):
                hits.append({"id": inv_id, "file": filename, "line": lineno,
                             "rule_type": rule_type, "detail": f"Matched forbidden regex '{pattern}'."})
        return hits

    is_py = filename.endswith(".py") or filename.startswith("<")
    parsed: ast.Module | None = None
    if is_py:
        try:
            parsed = ast.parse(source, filename=filename)
        except SyntaxError:
            parsed = None

    if rule_type == "forbidden_import":
        if parsed is not None:
            for node in ast.walk(parsed):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if _match_dotted(alias.name, pattern):
                            hits.append({"id": inv_id, "file": filename, "line": node.lineno,
                                         "rule_type": rule_type, "detail": f"Forbidden import '{alias.name}'."})
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod and _match_dotted(mod, pattern):
                        hits.append({"id": inv_id, "file": filename, "line": node.lineno,
                                     "rule_type": rule_type, "detail": f"Forbidden import from '{mod}'."})
                    else:
                        for alias in node.names:
                            full = f"{mod}.{alias.name}" if mod else alias.name
                            if _match_dotted(full, pattern):
                                hits.append({"id": inv_id, "file": filename, "line": node.lineno,
                                             "rule_type": rule_type, "detail": f"Forbidden import '{full}'."})
        if not hits and not filename.endswith(".py"):
            imp_rx = re.compile(
                rf"""(?:from\s+['"](?:{re.escape(pattern)})(?:/[^'"]*)?['"]|require\s*\(\s*['"](?:{re.escape(pattern)})(?:/[^'"]*)?['"]\s*\)|import\s+['"](?:{re.escape(pattern)})(?:/[^'"]*)?['"])"""
            )
            for lineno, line in enumerate(source.splitlines(), 1):
                if imp_rx.search(line):
                    hits.append({"id": inv_id, "file": filename, "line": lineno,
                                 "rule_type": rule_type, "detail": f"Forbidden import '{pattern}'."})
        return hits

    if rule_type == "forbidden_call":
        if parsed is not None:
            for node in ast.walk(parsed):
                if isinstance(node, ast.Call):
                    callee = _call_name(node.func)
                    if callee and (callee == pattern or callee.endswith("." + pattern)):
                        hits.append({"id": inv_id, "file": filename, "line": node.lineno,
                                     "rule_type": rule_type, "detail": f"Forbidden call '{callee}'."})
        if not hits and not filename.endswith(".py"):
            call_rx = re.compile(rf"""(?<![\w$]){re.escape(pattern)}\s*\(""")
            for lineno, line in enumerate(source.splitlines(), 1):
                if call_rx.search(line):
                    hits.append({"id": inv_id, "file": filename, "line": lineno,
                                 "rule_type": rule_type, "detail": f"Forbidden call '{pattern}'."})
        return hits

    return hits


def verify_invariant_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Self-verify an invariant against its red_example (must fail) and green_example (must pass)."""
    errors = _validate_schema(spec)
    inv_id = str(spec.get("id", "")) if isinstance(spec, dict) else ""
    if errors:
        return {"status": "fail", "id": inv_id, "red_triggered": False, "green_passed": False, "errors": errors}

    red_hits = evaluate_source(spec, spec["red_example"], "<red_example>")
    green_hits = evaluate_source(spec, spec["green_example"], "<green_example>")
    red_triggered = len(red_hits) > 0
    green_passed = len(green_hits) == 0
    if not red_triggered:
        errors.append("Self-verification failed: red_example did NOT trigger a violation.")
    if not green_passed:
        errors.append("Self-verification failed: green_example unexpectedly triggered a violation.")
    return {
        "status": "pass" if (red_triggered and green_passed and not errors) else "fail",
        "id": inv_id,
        "red_triggered": red_triggered,
        "green_passed": green_passed,
        "errors": errors,
    }


def _inv_dir(repo: Path) -> Path:
    return repo / INVARIANTS_DIR_REL


def add_invariant(repo: str | Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Self-verify and save an invariant spec to .riglock/invariants/<id>.json."""
    root = Path(repo).expanduser().resolve()
    result = verify_invariant_spec(spec)
    if result["status"] != "pass":
        return {"status": "fail", "code": "INVARIANT_SELF_VERIFY_FAILED", **result}
    inv_id = str(spec["id"])
    target_dir = _inv_dir(root)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{inv_id}.json"
    ordered = {
        "schema": SCHEMA,
        "id": inv_id,
        "description": spec["description"],
        "rule_type": spec["rule_type"],
        "pattern": spec["pattern"],
        "path_globs": list(spec["path_globs"]),
        "red_example": spec["red_example"],
        "green_example": spec["green_example"],
    }
    target.write_text(json.dumps(ordered, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"status": "pass", "path": str(target), **result}


def _load_invariant_files(repo: Path) -> tuple[list[tuple[Path, dict[str, Any]]], list[dict[str, Any]]]:
    inv_dir = _inv_dir(repo)
    if not inv_dir.is_dir():
        return [], []
    specs: list[tuple[Path, dict[str, Any]]] = []
    errors: list[dict[str, Any]] = []
    for path in sorted(inv_dir.glob("*.json")):
        if path.is_symlink():
            errors.append({"file": path.name, "detail": "Symlinked invariant file refused."})
            continue
        try:
            resolved = path.resolve()
            if not resolved.is_relative_to(repo.resolve()):
                errors.append({"file": path.name, "detail": "Invariant file escapes repository root."})
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append({"file": path.name, "detail": f"Invalid invariant JSON: {exc}"})
            continue
        specs.append((path, data))
    return specs, errors


def verify_invariants(repo: str | Path, *, inv_id: str | None = None, all_rules: bool = False) -> dict[str, Any]:
    """Self-verify one invariant by id or all invariants in .riglock/invariants/."""
    root = Path(repo).expanduser().resolve()
    specs, load_errors = _load_invariant_files(root)
    if inv_id and not all_rules:
        if not ID_RE.match(inv_id):
            return {"status": "fail", "results": [], "errors": [f"Invalid invariant id: {inv_id}"]}
        target = _inv_dir(root) / f"{inv_id}.json"
        if not target.is_file():
            return {"status": "fail", "results": [], "errors": [f"Invariant not found: {inv_id}"]}
        matched = [(p, s) for p, s in specs if p.stem == inv_id or (isinstance(s, dict) and s.get("id") == inv_id)]
        if not matched:
            return {"status": "fail", "results": [], "errors": [f"Could not load invariant: {inv_id}"]}
        specs = matched
    results = [verify_invariant_spec(spec) for _, spec in specs]
    ok = (not load_errors) and all(r["status"] == "pass" for r in results)
    return {
        "status": "pass" if ok else "fail",
        "verified": len(results),
        "results": results,
        "errors": load_errors,
    }


def _iter_repo_files(repo_root: Path) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for cur, dirnames, filenames in os.walk(repo_root):
        cur_path = Path(cur)
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and not (cur_path / d).is_symlink()
            and not _is_junction(cur_path / d)
        )
        for fname in sorted(filenames):
            fpath = cur_path / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve()
                if not resolved.is_relative_to(repo_root) or not resolved.is_file():
                    continue
            except (OSError, RuntimeError):
                continue
            rel = normalize_posix_path(fpath.relative_to(repo_root).as_posix())
            files.append((rel, fpath))
    files.sort(key=lambda item: item[0])
    return files


def check_invariants(repo: str | Path) -> dict[str, Any]:
    """Evaluate all .riglock/invariants/*.json against matching regular files in repo."""
    root = Path(repo).expanduser().resolve()
    inv_dir = _inv_dir(root)
    if not inv_dir.is_dir():
        return {"status": "pass", "present": False, "checked": 0, "violations": []}
    specs, load_errors = _load_invariant_files(root)
    if not specs and not load_errors:
        return {"status": "pass", "present": False, "checked": 0, "violations": []}

    violations: list[dict[str, Any]] = [
        {"id": err.get("file", ""), "file": err.get("file", ""), "line": 0,
         "rule_type": "load_error", "detail": err.get("detail", "Failed to load invariant.")}
        for err in load_errors
    ]
    valid_specs: list[dict[str, Any]] = []
    for path, spec in specs:
        ver = verify_invariant_spec(spec)
        if ver["status"] != "pass":
            violations.append({
                "id": str(spec.get("id", path.stem)) if isinstance(spec, dict) else path.stem,
                "file": normalize_posix_path(path.relative_to(root).as_posix()),
                "line": 0,
                "rule_type": "self_verify_failed",
                "detail": "; ".join(ver["errors"]),
            })
        else:
            valid_specs.append(spec)

    repo_files = _iter_repo_files(root) if valid_specs else []
    for rel, fpath in repo_files:
        matching = [
            spec for spec in valid_specs
            if any(glob_match(rel, g) for g in spec["path_globs"])
        ]
        if not matching:
            continue
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for spec in matching:
            violations.extend(evaluate_source(spec, content, rel))

    return {
        "status": "fail" if violations else "pass",
        "present": True,
        "checked": len(specs),
        "violations": violations,
    }
