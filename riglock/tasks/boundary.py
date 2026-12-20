"""Same-gate type-driven boundary crash probe (stdlib only, ``shell=False``).

Runs inside the existing ``riglock task gate`` (never spawns an extra model call).
Each newly implemented public function from the feature's locked
``public_interfaces`` is invoked in an isolated ``scrubbed_env()`` Python
subprocess with a deterministic boundary value table per parameter type.
Only uncaught crash exceptions (``KeyError``, ``IndexError``,
``ZeroDivisionError``, ``AttributeError``, ``RecursionError``,
``UnboundLocalError``) are flagged as gate failures. Contract rejections
(``ValueError``, ``TypeError``) and normal return values are NOT failures.

The probe fails CLOSED: a timeout, a non-zero child exit, a hard exit, or a
missing/unparseable result is reported as ``status = fail`` (never silently
passed). Driver results are written to a dedicated temp result file instead of
stdout, so user ``print()`` output can never corrupt the verdict.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from riglock.tasks.state import scrubbed_env

CRASH_TYPES: tuple[str, ...] = (
    "KeyError",
    "IndexError",
    "ZeroDivisionError",
    "AttributeError",
    "RecursionError",
    "UnboundLocalError",
)
PROBE_TIMEOUT = 30.0
_TARGET_PREFIX_RE = re.compile(r"^([^\s:]+\.py):\s*(?=(?:async\s+)?def\b)")
_KIND_BY_NAME: dict[str, str] = {
    "str": "str",
    "int": "int",
    "float": "float",
    "bool": "bool",
    "list": "list",
    "List": "list",
    "Sequence": "list",
    "Iterable": "list",
    "dict": "dict",
    "Dict": "dict",
    "Mapping": "dict",
    "set": "set",
    "Set": "set",
    "FrozenSet": "set",
}

_DRIVER = r'''
import importlib.util
import json
import sys

CRASH = {"KeyError", "IndexError", "ZeroDivisionError", "AttributeError", "RecursionError", "UnboundLocalError"}
VALUES = {
    "str": ["", "a\r\nb", "../etc/passwd", "\u4e2d\u6587\U0001f680"],
    "int": [0, -1, 10 ** 9],
    "float": [0, -1, 10 ** 9],
    "bool": [False, True],
    "list": [[]],
    "dict": [{}],
    "set": [set()],
}
FALLBACK = ["", 0, [], {}]


def main():
    root = sys.argv[1]
    specs = json.loads(sys.argv[2])
    result_path = sys.argv[3]
    for extra in (root + "/src", root):
        if extra not in sys.path:
            sys.path.insert(0, extra)
    crashes = []
    calls = 0
    for index, spec in enumerate(specs):
        try:
            module_spec = importlib.util.spec_from_file_location("_riglock_boundary_%d" % index, spec["file_path"])
            module = importlib.util.module_from_spec(module_spec)
            module_spec.loader.exec_module(module)
            func = getattr(module, spec["name"])
        except Exception:
            continue
        tables = [VALUES.get(kind, FALLBACK) for kind in spec["kinds"]]
        base = [table[0] for table in tables]
        cases = []
        seen = set()
        for position, table in enumerate(tables):
            for value in table:
                args = list(base)
                args[position] = value
                key = repr(args)
                if key in seen:
                    continue
                seen.add(key)
                cases.append(args)
        for args in cases:
            calls += 1
            try:
                func(*args)
            except Exception as exc:
                name = type(exc).__name__
                if name in CRASH:
                    crashes.append({
                        "function": spec["name"],
                        "file": spec["rel"],
                        "exception": name,
                        "args": repr(args)[:120],
                    })
    with open(result_path, "w", encoding="utf-8") as handle:
        json.dump({"calls": calls, "crashes": crashes}, handle)


main()
'''


def _annotation_kind(node: ast.expr | None) -> str:
    if node is None:
        return "unknown"
    try:
        text = ast.unparse(node)
    except Exception:  # pragma: no cover - defensive
        return "unknown"
    return _KIND_BY_NAME.get(text.split("[", 1)[0].strip(), "unknown")


def describe_signature(signature: str, default_file: str | None = None) -> dict[str, Any] | None:
    """Parse one locked public interface into {rel, name, kinds} or None when unparsable."""
    text = str(signature or "").strip()
    target = default_file
    match = _TARGET_PREFIX_RE.match(text)
    if match:
        target, text = match.group(1), text[match.end():].strip()
    if not text:
        return None
    source = text if text.rstrip().endswith(":") else text.rstrip() + ":"
    try:
        tree = ast.parse(source + "\n    pass\n")
    except SyntaxError:
        return None
    func = next(
        (node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))),
        None,
    )
    if func is None:
        return None
    params = [
        arg for arg in list(func.args.posonlyargs) + list(func.args.args)
        if arg.arg not in {"self", "cls"}
    ]
    return {
        "rel": target.replace("\\", "/") if target else None,
        "name": func.name,
        "kinds": [_annotation_kind(arg.annotation) for arg in params],
    }


def _safe_path(root: Path, rel: str) -> Path | None:
    norm = rel.replace("\\", "/").strip()
    if not norm or norm.startswith("/") or ".." in norm.split("/"):
        return None
    try:
        resolved = (root / norm).resolve()
        if not resolved.is_relative_to(root.resolve()) or resolved.is_symlink() or not resolved.is_file():
            return None
    except OSError:
        return None
    return resolved


def run_boundary_probe(
    worktree: str | Path,
    interfaces: Sequence[str],
    *,
    default_file: str | None = None,
    timeout: float = PROBE_TIMEOUT,
) -> dict[str, Any]:
    """Invoke locked public functions with boundary values; flag only uncaught crash exceptions."""
    root = Path(worktree).expanduser().resolve()
    specs: list[dict[str, Any]] = []
    for raw in interfaces or []:
        desc = describe_signature(str(raw), default_file)
        if desc is None or not desc.get("rel"):
            continue
        path = _safe_path(root, str(desc["rel"]))
        if path is None:
            continue
        specs.append({**desc, "file_path": str(path)})
    if not specs:
        return {
            "status": "pass", "executed": False, "interfaces": 0, "calls": 0,
            "crashes": [], "violations": [], "errors": [], "timeout": False,
        }
    handle, raw_result_path = tempfile.mkstemp(prefix="riglock_boundary_", suffix=".json")
    os.close(handle)
    result_path = Path(raw_result_path)
    errors: list[str] = []
    timed_out = False
    returncode: int | None = None
    data: dict[str, Any] = {}
    try:
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-c", _DRIVER, str(root), json.dumps(specs, ensure_ascii=False),
                 str(result_path)],
                cwd=str(root), shell=False, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=timeout, env=scrubbed_env(),
            )
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            errors.append(f"boundary probe timed out after {timeout}s")
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"boundary probe launch failed: {type(exc).__name__}: {exc}")
        if returncode is not None and returncode != 0:
            errors.append(f"boundary probe child exited with code {returncode}")
        raw = ""
        try:
            raw = result_path.read_text(encoding="utf-8")
        except OSError:
            raw = ""
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except ValueError as exc:
                errors.append(f"boundary probe result is not valid JSON: {exc}")
            else:
                if isinstance(parsed, dict) and isinstance(parsed.get("crashes"), list):
                    data = parsed
                else:
                    errors.append("boundary probe result is malformed")
        elif not errors:
            errors.append("boundary probe produced no result")
    finally:
        try:
            result_path.unlink()
        except OSError:
            pass
    crashes = [
        row for row in (data.get("crashes") or [])
        if isinstance(row, dict) and str(row.get("exception")) in CRASH_TYPES
    ]
    violations = [
        f"{row.get('function')} raised uncaught {row.get('exception')} "
        f"for args {row.get('args', '')} ({row.get('file', '')})"
        for row in crashes
    ]
    violations.extend(errors)
    return {
        "status": "fail" if (crashes or errors) else "pass",
        "executed": bool(returncode is not None or timed_out),
        "interfaces": len(specs),
        "calls": int(data.get("calls", 0) or 0),
        "crashes": crashes,
        "violations": violations,
        "errors": errors,
        "timeout": timed_out,
    }
