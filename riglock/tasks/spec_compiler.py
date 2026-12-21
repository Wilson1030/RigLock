"""0-Token closed-loop spec compiler: contract validation, assertion density, typed stub pre-compile.

No language model is consulted here. Every check is static (Python ``ast``) or a
deterministic subprocess invocation with ``shell=False``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from riglock.harnesses import context_slice
from riglock.tasks import proof
from riglock.tasks.state import parse_command_argv, scrubbed_env

FEATURE_MAP_REL = context_slice.FEATURE_MAP_REL
CASE_CATEGORIES = ("happy", "edge", "error")
ROOT_CONTRACT_FIELDS = ("goal", "non_goals", "io_contract", "skeleton_defaults", "skeleton_defaults_hash")

_CASE_NAME_RE = re.compile(r"^test_(?:[A-Za-z0-9_]*_)?(happy|edge|error)")
_SIGNATURE_RE = re.compile(
    r"^(?P<async>async\s+)?def\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>.*)\)\s*->\s*(?P<returns>.+)$",
    re.DOTALL,
)
_TARGET_PREFIX_RE = re.compile(r"^(?P<file>[A-Za-z0-9_./-]+\.py):(?P<rest>.+)$", re.DOTALL)
_COPY_IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".mypy_cache", ".pytest_cache", ".tox", ".idea", ".vscode",
})


# --- canonical hashing --------------------------------------------------

def canonical_json(obj: Any) -> str:
    """Deterministic canonical JSON (sorted keys, no whitespace, UTF-8 text)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(payload: str | bytes) -> str:
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    return hashlib.sha256(data).hexdigest()


def compute_skeleton_defaults_hash(skeleton_defaults: Any) -> str:
    """SHA-256 of the canonical skeleton defaults."""
    return sha256_hex(canonical_json(skeleton_defaults))


def _violation(rule_id: str, reason: str, *, file: str = FEATURE_MAP_REL, feature: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "rule_id": rule_id,
        "file": file,
        "line": 0,
        "reason": reason,
        "fix_hint": f"Fix {rule_id} in {file}.",
    }
    if feature is not None:
        out["feature"] = feature
    return out


def _norm_rel(raw: str) -> str | None:
    text = str(raw or "").replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    if not text or text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return None
    parts = [p for p in text.split("/") if p]
    if any(p in (".", "..") for p in parts):
        return None
    return "/".join(parts)


def is_behavioral(feat: Mapping[str, Any]) -> bool:
    return bool(context_slice._has_behavioral_requirements(dict(feat)))


# --- fast_test_cmd ------------------------------------------------------

def parse_fast_test_cmd(raw: Any) -> list[str]:
    """Parse a locked acceptance command into argv; never uses a shell."""
    if isinstance(raw, str):
        return parse_command_argv(raw)
    if isinstance(raw, (list, tuple)):
        if not raw or not all(isinstance(part, str) and part.strip() for part in raw):
            raise ValueError("fast_test_cmd argv must be a non-empty list of non-empty strings")
        return parse_command_argv([str(part) for part in raw])
    if raw is None:
        return []
    raise ValueError("fast_test_cmd must be a string or an argv array")


# --- assertion density --------------------------------------------------

class _AssertionCounter(ast.NodeVisitor):
    """Count non-trivial assertions inside one test function (nested defs excluded)."""

    def __init__(self) -> None:
        self.count = 0

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        return

    def visit_Assert(self, node: ast.Assert) -> None:  # noqa: N802
        if not proof._is_trivial_py_assert(node):
            self.count += 1

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        fn = node.func
        if isinstance(fn, ast.Attribute):
            attr = fn.attr
            if attr.startswith("assert") or attr == "raises":
                if not proof._is_trivial_unittest_assert(attr, node):
                    self.count += 1
        elif isinstance(fn, ast.Name) and fn.id == "raises":
            self.count += 1
        self.generic_visit(node)


def _count_function_assertions(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    counter = _AssertionCounter()
    for stmt in func.body:
        counter.visit(stmt)
    return counter.count


def _iter_test_functions(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    out: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append(node)
        elif isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out.append(sub)
    return out


def _declared_test_files(feat: Mapping[str, Any]) -> list[str]:
    declared: list[str] = []
    for key in ("acceptance_tests", "acceptance_test"):
        val = feat.get(key)
        items = val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
        for item in items:
            norm = _norm_rel(str(item)) if isinstance(item, str) else None
            if norm and norm.endswith(".py") and norm not in declared:
                declared.append(norm)
    return sorted(declared)


def _command_py_tokens(feat: Mapping[str, Any]) -> list[str]:
    raw = feat.get("fast_test_cmd")
    if isinstance(raw, str):
        try:
            tokens = parse_fast_test_cmd(raw)
        except ValueError:
            tokens = raw.split()
    elif isinstance(raw, (list, tuple)):
        tokens = [str(tok) for tok in raw]
    else:
        tokens = []
    out: list[str] = []
    for tok in tokens:
        cleaned = str(tok).strip().strip('"').strip("'")
        tokens_clean = cleaned.replace("\\", "/")
        if tokens_clean.endswith(".py"):
            out.append(tokens_clean)
    return out


def resolve_feature_test_files(repo: str | Path, feat: Mapping[str, Any]) -> list[str]:
    """Resolve existing acceptance test files for a feature (explicit first, then command tokens)."""
    root = Path(repo).expanduser().resolve()
    found: list[str] = []
    candidates = _declared_test_files(feat)
    if not candidates:
        candidates = _command_py_tokens(feat)
    for norm in candidates:
        if norm in found:
            continue
        cand = root / norm
        if cand.is_symlink() or not cand.is_file():
            continue
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved.is_relative_to(root):
            found.append(norm)
    return sorted(found)


def check_assertion_density(repo: str | Path, feature_id: str, feat: Mapping[str, Any]) -> dict[str, Any]:
    """Static 3-case (happy/edge/error) non-trivial assertion density check."""
    root = Path(repo).expanduser().resolve()
    issues: list[dict[str, Any]] = []

    declared = _declared_test_files(feat)
    files = resolve_feature_test_files(root, feat)
    for rel in declared:
        if rel not in files:
            issues.append(_violation(
                "ASSERTION_DENSITY_TEST_FILE_MISSING",
                f"Feature '{feature_id}' declares acceptance test file '{rel}' which is missing or unsafe.",
                feature=feature_id,
            ))
    if not files:
        issues.append(_violation(
            "ASSERTION_DENSITY_NO_TEST_FILE",
            f"Feature '{feature_id}' has no resolvable acceptance test file for the 3-case density check.",
            feature=feature_id,
        ))

    cases: dict[str, dict[str, Any]] = {
        category: {"present": False, "tests": [], "nontrivial_assertions": 0}
        for category in CASE_CATEGORIES
    }
    for rel in files:
        fpath = root / rel
        try:
            source = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            issues.append(_violation(
                "ASSERTION_DENSITY_READ_ERROR",
                f"Feature '{feature_id}' acceptance test file '{rel}' could not be read: {exc}",
                feature=feature_id,
            ))
            continue
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError as exc:
            issues.append(_violation(
                "ASSERTION_DENSITY_PARSE_ERROR",
                f"Feature '{feature_id}' acceptance test file '{rel}' has a syntax error at line {exc.lineno or 1}.",
                feature=feature_id,
            ))
            continue
        for func in _iter_test_functions(tree):
            match = _CASE_NAME_RE.match(func.name)
            if not match:
                continue
            category = match.group(1)
            nontrivial = _count_function_assertions(func)
            cases[category]["present"] = True
            cases[category]["tests"].append(f"{rel}::{func.name}")
            cases[category]["nontrivial_assertions"] += nontrivial

    for category in CASE_CATEGORIES:
        if not cases[category]["present"]:
            issues.append(_violation(
                "ASSERTION_DENSITY_MISSING_CASE",
                f"Feature '{feature_id}' is missing a fixed-shape 'test_*_{category}*' test case.",
                feature=feature_id,
            ))
        elif cases[category]["nontrivial_assertions"] < 1:
            issues.append(_violation(
                "ASSERTION_DENSITY_TRIVIAL_ONLY",
                f"Feature '{feature_id}' '{category}' test case has no non-trivial assertion "
                "(trivial/empty assertions are rejected).",
                feature=feature_id,
            ))

    return {
        "status": "fail" if issues else "pass",
        "feature": feature_id,
        "test_files": files,
        "cases": cases,
        "issues": issues,
    }


# --- typed stub pre-compile --------------------------------------------

def parse_public_interface(signature: str, *, default_file: str | None = None) -> dict[str, Any]:
    """Parse one locked public interface signature into a normalized typed stub descriptor."""
    text = str(signature or "").strip()
    if not text:
        raise ValueError("Public interface signature must be a non-empty string.")
    target = default_file
    prefix = _TARGET_PREFIX_RE.match(text)
    if prefix:
        target = _norm_rel(prefix.group("file"))
        if target is None:
            raise ValueError(f"Public interface target path is unsafe: {prefix.group('file')!r}")
        text = prefix.group("rest").strip()
    match = _SIGNATURE_RE.match(text)
    if not match:
        raise ValueError(f"Invalid public interface signature: {signature!r}")
    name = match.group("name")
    if name.startswith("_"):
        raise ValueError(f"Public interface symbol must not be private: {name!r}")
    is_async = bool(match.group("async"))
    params = match.group("params").strip()
    returns = match.group("returns").strip()
    if not returns:
        raise ValueError(f"Public interface '{name}' must declare a return annotation.")
    signature_text = f"{'async ' if is_async else ''}def {name}({params}) -> {returns}"
    stub_source = f"{signature_text}:\n    raise NotImplementedError({name!r})\n"
    try:
        tree = ast.parse(stub_source)
    except SyntaxError as exc:
        raise ValueError(f"Public interface '{signature!r}' is not valid Python: {exc.msg}") from exc
    func = tree.body[0]
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError(f"Public interface '{signature!r}' did not parse as a function definition.")
    if func.returns is None:
        raise ValueError(f"Public interface '{name}' must declare a return annotation.")
    args: list[ast.arg] = list(func.args.posonlyargs) + list(func.args.args) + list(func.args.kwonlyargs)
    if func.args.vararg is not None:
        args.append(func.args.vararg)
    if func.args.kwarg is not None:
        args.append(func.args.kwarg)
    for arg in args:
        if arg.arg in {"self", "cls"}:
            continue
        if arg.annotation is None:
            raise ValueError(f"Public interface '{name}' parameter '{arg.arg}' must be typed.")
    compile(stub_source, "<public_interface>", "exec")
    return {
        "file": target,
        "name": name,
        "is_async": is_async,
        "signature": signature_text,
        "stub_source": stub_source,
    }


def compile_python_stubs(
    signatures: Sequence[str],
    *,
    default_file: str | None = None,
    source_key: str = "<stub>",
) -> dict[str, Any]:
    """Compile typed NotImplementedError stubs from public interface signatures."""
    issues: list[dict[str, Any]] = []
    parsed: list[dict[str, Any]] = []
    seen: dict[str, dict[str, Any]] = {}
    for raw in signatures:
        try:
            item = parse_public_interface(str(raw), default_file=default_file)
        except ValueError as exc:
            issues.append(_violation("PUBLIC_INTERFACE_INVALID", str(exc)))
            continue
        existing = seen.get(item["name"])
        if existing is not None:
            if existing["signature"] != item["signature"]:
                issues.append(_violation(
                    "PUBLIC_INTERFACE_CONFLICT",
                    f"Conflicting signatures for public interface '{item['name']}': "
                    f"{existing['signature']!r} vs {item['signature']!r}.",
                ))
            continue
        seen[item["name"]] = item
        parsed.append(item)
    lines = [
        "# Generated by RigLock spec_compiler from locked public_interfaces.",
        "from __future__ import annotations",
        "",
    ]
    for item in parsed:
        lines.append(item["stub_source"].rstrip("\n"))
        lines.append("")
    source = "\n".join(lines).rstrip("\n") + "\n"
    if not issues:
        try:
            compile(source, source_key, "exec")
        except SyntaxError as exc:
            issues.append(_violation("SKELETON_SYNTAX_ERROR", f"Generated stub source failed to compile: {exc.msg}"))
    return {"sources": {source_key: source}, "interfaces": parsed, "issues": issues}


def _signature_fingerprint(func: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    """Structured AST fingerprint of a function signature (names, kinds, annotations, defaults, return)."""
    args = func.args

    def _annotation(node: ast.arg) -> str | None:
        return ast.unparse(node.annotation) if node.annotation is not None else None

    def _default(node: ast.expr | None) -> str | None:
        return ast.unparse(node) if node is not None else None

    positional = list(args.posonlyargs) + list(args.args)
    defaults = list(args.defaults)
    padded: list[ast.expr | None] = [None] * (len(positional) - len(defaults)) + defaults
    params: list[dict[str, Any]] = []
    posonly_count = len(args.posonlyargs)
    for index, arg in enumerate(positional):
        params.append({
            "kind": "posonly" if index < posonly_count else "arg",
            "name": arg.arg,
            "annotation": _annotation(arg),
            "default": _default(padded[index]) if padded else None,
        })
    if args.vararg is not None:
        params.append({
            "kind": "vararg", "name": args.vararg.arg,
            "annotation": _annotation(args.vararg), "default": None,
        })
    for arg, kw_default in zip(args.kwonlyargs, args.kw_defaults):
        params.append({
            "kind": "kwonly", "name": arg.arg,
            "annotation": _annotation(arg), "default": _default(kw_default),
        })
    if args.kwarg is not None:
        params.append({
            "kind": "kwarg", "name": args.kwarg.arg,
            "annotation": _annotation(args.kwarg), "default": None,
        })
    return {
        "name": func.name,
        "is_async": isinstance(func, ast.AsyncFunctionDef),
        "params": params,
        "returns": ast.unparse(func.returns) if func.returns is not None else None,
    }


def _describe_signature(fingerprint: Mapping[str, Any]) -> str:
    """Render a fingerprint back into a readable ``def name(...) -> type`` signature."""
    rendered: list[str] = []
    positional = [p for p in fingerprint["params"] if p["kind"] in {"posonly", "arg"}]
    posonly_count = sum(1 for p in fingerprint["params"] if p["kind"] == "posonly")
    for index, param in enumerate(positional):
        text = str(param["name"])
        if param["annotation"] is not None:
            text += f": {param['annotation']}"
        if param["default"] is not None:
            text += f" = {param['default']}"
        rendered.append(text)
        if posonly_count and index == posonly_count - 1:
            rendered.append("/")
    for param in fingerprint["params"]:
        kind = param["kind"]
        if kind == "vararg":
            text = "*" + str(param["name"])
            if param["annotation"] is not None:
                text += f": {param['annotation']}"
            rendered.append(text)
        elif kind == "kwonly":
            text = str(param["name"])
            if param["annotation"] is not None:
                text += f": {param['annotation']}"
            if param["default"] is not None:
                text += f" = {param['default']}"
            rendered.append(text)
        elif kind == "kwarg":
            text = "**" + str(param["name"])
            if param["annotation"] is not None:
                text += f": {param['annotation']}"
            rendered.append(text)
    prefix = "async def" if fingerprint["is_async"] else "def"
    returns = fingerprint["returns"] if fingerprint["returns"] is not None else "<untyped>"
    return f"{prefix} {fingerprint['name']}({', '.join(rendered)}) -> {returns}"


def _interface_fingerprint(item: Mapping[str, Any]) -> dict[str, Any]:
    tree = ast.parse(str(item["stub_source"]))
    node = tree.body[0]
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError(f"Locked interface {item.get('name')!r} did not parse as a function definition.")
    return _signature_fingerprint(node)


def _collect_module_bindings(tree: ast.Module) -> dict[str, list[str]]:
    """Collect all module-scope bindings (defs, assignments, imports, del, ...) in source order.

    Bindings inside function/class bodies are not module-scope and are ignored; bindings inside
    top-level control-flow blocks (if/for/with/try/match) do execute at module scope and are recorded.
    """
    bindings: dict[str, list[str]] = {}

    def record(name: str, kind: str) -> None:
        if name:
            bindings.setdefault(name, []).append(kind)

    def target_names(node: ast.AST | None) -> list[str]:
        if node is None:
            return []
        if isinstance(node, ast.Name):
            return [node.id]
        if isinstance(node, (ast.Tuple, ast.List)):
            names: list[str] = []
            for elt in node.elts:
                names.extend(target_names(elt))
            return names
        if isinstance(node, ast.Starred):
            return target_names(node.value)
        return []

    def scan_statement(stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            record(stmt.name, f"def@{stmt.lineno}")
            return
        if isinstance(stmt, ast.ClassDef):
            record(stmt.name, f"class@{stmt.lineno}")
            return
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                for name in target_names(target):
                    record(name, f"assign@{stmt.lineno}")
            return
        if isinstance(stmt, ast.AnnAssign):
            for name in target_names(stmt.target):
                record(name, f"annassign@{stmt.lineno}")
            return
        if isinstance(stmt, ast.AugAssign):
            for name in target_names(stmt.target):
                record(name, f"augassign@{stmt.lineno}")
            return
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                record(alias.asname or alias.name.split(".")[0], f"import@{stmt.lineno}")
            return
        if isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                record(alias.asname or alias.name, f"import@{stmt.lineno}")
            return
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in target_names(target):
                    record(name, f"delete@{stmt.lineno}")
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            for name in target_names(stmt.target):
                record(name, f"for@{stmt.lineno}")
            for sub in list(stmt.body) + list(stmt.orelse):
                scan_statement(sub)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                for name in target_names(item.optional_vars):
                    record(name, f"with@{stmt.lineno}")
            for sub in stmt.body:
                scan_statement(sub)
            return
        if isinstance(stmt, ast.If):
            for sub in list(stmt.body) + list(stmt.orelse):
                scan_statement(sub)
            return
        if isinstance(stmt, ast.While):
            for sub in list(stmt.body) + list(stmt.orelse):
                scan_statement(sub)
            return
        if isinstance(stmt, ast.Try):
            for sub in list(stmt.body) + list(stmt.orelse) + list(stmt.finalbody):
                scan_statement(sub)
            for handler in stmt.handlers:
                if handler.name:
                    record(handler.name, f"except@{stmt.lineno}")
                for sub in handler.body:
                    scan_statement(sub)
            return
        match_cls = getattr(ast, "Match", None)
        if match_cls is not None and isinstance(stmt, match_cls):
            for case in stmt.cases:
                for sub in case.body:
                    scan_statement(sub)
            return

    for statement in tree.body:
        scan_statement(statement)
    return bindings


def verify_public_signature_lock(repo: str | Path, snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Verify actual Python source AST signatures against confirmed snapshot public_interfaces.

    Runs against the implemented worktree: any drift (renamed/moved/added/removed parameters,
    including optional defaulted parameters, annotation or return type changes, async changes,
    or missing functions) fails with ``PUBLIC_SIGNATURE_*`` violations.
    """
    root = Path(repo).expanduser().resolve()
    violations: list[dict[str, Any]] = []
    checked = 0
    interfaces = snapshot.get("public_interfaces") if isinstance(snapshot, Mapping) else None
    features = snapshot.get("features") if isinstance(snapshot, Mapping) else None
    if not isinstance(interfaces, Mapping):
        interfaces = {}
    if not isinstance(features, Mapping):
        features = {}

    for fid in sorted(str(key) for key in interfaces):
        locked = interfaces.get(fid)
        if not isinstance(locked, list) or not locked:
            continue
        raw_feat = features.get(fid)
        feat: Mapping[str, Any] = raw_feat if isinstance(raw_feat, Mapping) else {}
        owned = [str(p) for p in (feat.get("owned_files") or []) if isinstance(p, str)]
        default_file = next((_norm_rel(p) for p in owned if _norm_rel(p) and str(_norm_rel(p)).endswith(".py")), None)
        for raw_sig in locked:
            sig_text = str(raw_sig).strip()
            if not sig_text:
                continue
            try:
                item = parse_public_interface(sig_text, default_file=default_file)
            except ValueError as exc:
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_UNPARSEABLE",
                    f"Locked public interface in feature '{fid}' cannot be parsed: {exc}",
                    feature=fid,
                ))
                continue
            target = item.get("file")
            rel = _norm_rel(str(target)) if target else None
            if rel is None or not rel.endswith(".py"):
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_TARGET_INVALID",
                    f"Locked public interface '{item['name']}' in feature '{fid}' has no safe Python target file.",
                    feature=fid,
                ))
                continue
            fpath = root / rel
            checked += 1
            if fpath.is_symlink() or not fpath.is_file():
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_TARGET_MISSING",
                    f"Locked public interface '{item['name']}' target file '{rel}' is missing or a symlink.",
                    feature=fid,
                ))
                continue
            try:
                if not fpath.resolve().is_relative_to(root):
                    violations.append(_violation(
                        "PUBLIC_SIGNATURE_TARGET_INVALID",
                        f"Locked public interface target '{rel}' escapes the repository.",
                        feature=fid,
                    ))
                    continue
                source = fpath.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=rel)
            except (OSError, SyntaxError) as exc:
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_PARSE_ERROR",
                    f"Could not parse '{rel}' for locked interface '{item['name']}': {exc}",
                    feature=fid,
                ))
                continue
            matching = [
                node for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == item["name"]
            ]
            module_bindings = _collect_module_bindings(tree).get(item["name"], [])
            def_bindings = [kind for kind in module_bindings if kind.startswith("def@")]
            other_bindings = [kind for kind in module_bindings if not kind.startswith("def@")]
            if other_bindings:
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_REBOUND",
                    f"Locked public symbol '{item['name']}' in '{rel}' is rebound at module scope "
                    f"({', '.join(other_bindings[:4])}); shadowing or reassignment is forbidden.",
                    feature=fid,
                ))
            if len(def_bindings) > 1 or len(matching) > 1:
                lines = ", ".join(kind.split("@", 1)[1] for kind in def_bindings)
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_DUPLICATE",
                    f"Locked public symbol '{item['name']}' in '{rel}' is defined {len(def_bindings)} times "
                    f"at module scope (lines {lines}); duplicate definitions are forbidden.",
                    feature=fid,
                ))
            if not matching:
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_MISSING",
                    f"Locked public interface '{item['name']}' is missing from '{rel}'.",
                    feature=fid,
                ))
                continue
            expected = _interface_fingerprint(item)
            # Python binds the last top-level definition at runtime; validate the effective binding.
            actual = _signature_fingerprint(matching[-1])
            if actual != expected:
                violations.append(_violation(
                    "PUBLIC_SIGNATURE_DRIFT",
                    f"Public interface '{item['name']}' in '{rel}' drifted from the confirmed snapshot: "
                    f"locked `{item['signature']}`, found `{_describe_signature(actual)}`.",
                    feature=fid,
                ))
    return {
        "status": "fail" if violations else "pass",
        "checked": checked,
        "violations": violations,
    }


def _top_level_functions(source: str) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    out: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out[node.name] = node
    return out


def _is_not_implemented_stub(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for stmt in func.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue  # docstring
        if isinstance(stmt, ast.Raise) and isinstance(stmt.exc, ast.Call):
            target = stmt.exc.func
            if isinstance(target, ast.Name) and target.id == "NotImplementedError":
                return True
        if isinstance(stmt, ast.Raise) and isinstance(stmt.exc, ast.Name) and stmt.exc.id == "NotImplementedError":
            return True
        return False
    return False


def compile_contract_skeleton(contract: Mapping[str, Any] | None = None, *,
                              data: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Generate typed Python stubs into the locked Python skeleton and compile-check them.

    Accepts either a normalized contract (with ``skeleton_defaults``) or a raw feature map
    via ``data=``. Returns ``files`` (compiled skeleton source), ``interfaces`` (normalized), ``issues``.
    """
    source_data: Mapping[str, Any] = contract if contract is not None else (data or {})
    issues: list[dict[str, Any]] = []
    raw_defaults = source_data.get("skeleton_defaults")
    files: dict[str, str] = {}
    if not isinstance(raw_defaults, Mapping) or not raw_defaults:
        issues.append(_violation(
            "CONTRACT_SKELETON_DEFAULTS_INVALID",
            "'skeleton_defaults' must be a non-empty object mapping skeleton file paths to Python source text.",
        ))
        raw_defaults = {}
    for raw_rel, source in sorted(raw_defaults.items()):
        rel = _norm_rel(str(raw_rel))
        if rel is None or not rel.endswith(".py"):
            issues.append(_violation(
                "SKELETON_NOT_PYTHON",
                f"Skeleton defaults entry '{raw_rel}' must be a safe relative Python (.py) path.",
            ))
            continue
        if not isinstance(source, str):
            issues.append(_violation(
                "CONTRACT_SKELETON_DEFAULTS_INVALID",
                f"Skeleton defaults source for '{rel}' must be a string.",
            ))
            continue
        try:
            compile(source, rel, "exec")
        except SyntaxError as exc:
            issues.append(_violation(
                "SKELETON_SYNTAX_ERROR",
                f"Skeleton defaults source for '{rel}' has a syntax error at line {exc.lineno or 1}: {exc.msg}",
            ))
            continue
        files[rel] = source

    features = source_data.get("features")
    if not isinstance(features, Mapping):
        features = {}

    interfaces_by_feature: dict[str, list[str]] = {}
    normalized: dict[str, list[dict[str, Any]]] = {}
    to_append: dict[str, list[dict[str, Any]]] = {}
    known_names: dict[str, dict[str, str]] = {rel: {} for rel in files}

    for fid in sorted(features):
        feat = features[fid]
        if not isinstance(feat, Mapping):
            continue
        owned = feat.get("owned_files")
        owned_py = [n for n in (_norm_rel(str(p)) for p in owned or []) if n and n.endswith(".py")]
        default_file = owned_py[0] if owned_py else None
        raw_interfaces = feat.get("public_interfaces")
        if not isinstance(raw_interfaces, list):
            raw_interfaces = []
        sigs: list[str] = []
        normalized[fid] = []
        for raw in raw_interfaces:
            sig_text = str(raw).strip()
            if not sig_text:
                continue
            sigs.append(sig_text)
            try:
                item = parse_public_interface(sig_text, default_file=default_file)
            except ValueError as exc:
                issues.append(_violation("PUBLIC_INTERFACE_INVALID", str(exc), feature=str(fid)))
                continue
            target = item["file"]
            if target is None:
                issues.append(_violation(
                    "PUBLIC_INTERFACE_TARGET_MISSING",
                    f"Public interface '{sig_text}' in feature '{fid}' has no Python target file.",
                    feature=str(fid),
                ))
                continue
            if target not in files:
                issues.append(_violation(
                    "PUBLIC_INTERFACE_UNKNOWN_FILE",
                    f"Public interface '{sig_text}' in feature '{fid}' targets '{target}', "
                    "which is not declared in skeleton_defaults.",
                    feature=str(fid),
                ))
                continue
            existing_sig = known_names[target].get(item["name"])
            if existing_sig is not None:
                if existing_sig != item["signature"]:
                    issues.append(_violation(
                        "PUBLIC_INTERFACE_CONFLICT",
                        f"Conflicting signatures for '{item['name']}' in '{target}': "
                        f"{existing_sig!r} vs {item['signature']!r}.",
                        feature=str(fid),
                    ))
                continue
            known_names[target][item["name"]] = item["signature"]
            normalized[fid].append(item)
            funcs = _top_level_functions(files[target])
            existing_func = funcs.get(item["name"])
            if existing_func is not None:
                skeleton_bindings = _collect_module_bindings(ast.parse(files[target])).get(item["name"], [])
                skeleton_other = [kind for kind in skeleton_bindings if not kind.startswith("def@")]
                skeleton_def_count = sum(1 for kind in skeleton_bindings if kind.startswith("def@"))
                if skeleton_other or skeleton_def_count > 1:
                    detail = (
                        f"rebound ({', '.join(skeleton_other[:4])})"
                        if skeleton_other else f"defined {skeleton_def_count} times"
                    )
                    issues.append(_violation(
                        "SKELETON_SIGNATURE_MISMATCH",
                        f"Skeleton symbol '{item['name']}' in '{target}' is {detail} at module scope; "
                        "duplicate definitions or rebindings are forbidden.",
                        feature=str(fid),
                    ))
                expected_fp = _interface_fingerprint(item)
                actual_fp = _signature_fingerprint(existing_func)
                if actual_fp != expected_fp:
                    issues.append(_violation(
                        "SKELETON_SIGNATURE_MISMATCH",
                        f"Skeleton function '{item['name']}' in '{target}' has signature "
                        f"`{_describe_signature(actual_fp)}` but the locked public interface is "
                        f"`{item['signature']}`.",
                        feature=str(fid),
                    ))
                if not _is_not_implemented_stub(existing_func):
                    issues.append(_violation(
                        "SKELETON_NOT_STUB",
                        f"Skeleton function '{item['name']}' in '{target}' must raise NotImplementedError "
                        "at confirmation time.",
                        feature=str(fid),
                    ))
                stub_args: list[ast.arg] = (
                    list(existing_func.args.posonlyargs) + list(existing_func.args.args)
                    + list(existing_func.args.kwonlyargs)
                )
                if existing_func.args.vararg is not None:
                    stub_args.append(existing_func.args.vararg)
                if existing_func.args.kwarg is not None:
                    stub_args.append(existing_func.args.kwarg)
                if existing_func.returns is None or any(
                    arg.annotation is None for arg in stub_args if arg.arg not in {"self", "cls"}
                ):
                    issues.append(_violation(
                        "PUBLIC_INTERFACE_UNTYPED",
                        f"Skeleton function '{item['name']}' in '{target}' is missing type annotations.",
                        feature=str(fid),
                    ))
                continue
            to_append.setdefault(target, []).append(item)
        interfaces_by_feature[str(fid)] = sigs

    compiled: dict[str, str] = {}
    for rel in sorted(files):
        source = files[rel]
        appended = to_append.get(rel) or []
        if appended:
            block = "\n\n\n" + "\n\n\n".join(item["stub_source"].rstrip("\n") for item in appended)
            source = source.rstrip("\n") + block + "\n"
        try:
            compile(source, rel, "exec")
        except SyntaxError as exc:
            issues.append(_violation(
                "SKELETON_SYNTAX_ERROR",
                f"Compiled skeleton for '{rel}' failed to compile: {exc.msg}",
            ))
            continue
        compiled[rel] = source

    return {
        "status": "fail" if issues else "pass",
        "files": compiled,
        "interfaces": interfaces_by_feature,
        "normalized_interfaces": {
            fid: [f"{item['file']}:{item['signature']}" for item in items]
            for fid, items in normalized.items()
        },
        "issues": issues,
    }


# --- closed-loop contract validation ------------------------------------

def _prerequisite_cycle(prereqs: Mapping[str, list[str]]) -> list[str] | None:
    state: dict[str, int] = {}

    def visit(node: str, stack: list[str]) -> list[str] | None:
        if state.get(node) == 1:
            return stack + [node]
        if state.get(node) == 2:
            return None
        state[node] = 1
        for dep in prereqs.get(node, []):
            if dep in prereqs:
                found = visit(dep, stack + [node])
                if found:
                    return found
        state[node] = 2
        return None

    for node in sorted(prereqs):
        found = visit(node, [])
        if found:
            return found
    return None


def _depends_on(prereqs: Mapping[str, list[str]], node: str, target: str) -> bool:
    seen: set[str] = set()
    stack = list(prereqs.get(node, []))
    while stack:
        current = stack.pop()
        if current == target:
            return True
        if current in seen:
            continue
        seen.add(current)
        stack.extend(prereqs.get(current, []))
    return False


def validate_closed_loop_contract(repo: str | Path) -> dict[str, Any]:
    """Validate the closed-loop FEATURE_MAP contract (root fields, gotchas absence, density, stubs)."""
    root = Path(repo).expanduser().resolve()
    violations: list[dict[str, Any]] = []
    data, load_violations = context_slice.load_feature_map(root)
    if data is None:
        violations.extend(load_violations or [_violation("FEATURE_MAP_MISSING", f"Missing {FEATURE_MAP_REL}.")])
        return {
            "status": "fail", "violations": violations, "contract": None,
            "density": {}, "skeleton": {}, "features": {},
        }

    # Schema/existence validation (strict closed-loop mode; rejects gotchas via context_slice too).
    violations.extend(context_slice.validate_feature_map(root, strict=True))

    if "gotchas" in data:
        violations.append(_violation(
            "FEATURE_MAP_GOTCHAS_FORBIDDEN",
            "Root 'gotchas' must not enter the closed-loop contract; move enforceable items into "
            "'invariants' or acceptance commands and keep the rest in 'unmeasured'.",
        ))

    goal = data.get("goal")
    if not isinstance(goal, str) or not goal.strip():
        violations.append(_violation(
            "CONTRACT_GOAL_MISSING", "Root contract field 'goal' must be a non-empty string."
        ))

    non_goals = data.get("non_goals")
    if not isinstance(non_goals, list) or not non_goals or not all(
        isinstance(item, str) and item.strip() for item in non_goals
    ):
        violations.append(_violation(
            "CONTRACT_NON_GOALS_INVALID", "Root contract field 'non_goals' must be a non-empty list of strings."
        ))
        non_goals = []

    io_contract = data.get("io_contract")
    io_ok = (isinstance(io_contract, str) and bool(io_contract.strip())) or (
        isinstance(io_contract, Mapping) and bool(io_contract)
    )
    if not io_ok:
        violations.append(_violation(
            "CONTRACT_IO_INVALID",
            "Root contract field 'io_contract' must be a non-empty string or a non-empty structured object.",
        ))

    skeleton_defaults = data.get("skeleton_defaults")
    sandbox_ok = isinstance(skeleton_defaults, Mapping) and bool(skeleton_defaults) and all(
        isinstance(k, str) and isinstance(v, str) for k, v in skeleton_defaults.items()
    )
    skeleton_hash = data.get("skeleton_defaults_hash")
    if not sandbox_ok:
        violations.append(_violation(
            "CONTRACT_SKELETON_DEFAULTS_INVALID",
            "Root contract field 'skeleton_defaults' must be a non-empty object mapping paths to source strings.",
        ))
        skeleton_defaults = {}
    if not isinstance(skeleton_hash, str) or not skeleton_hash.strip():
        violations.append(_violation(
            "CONTRACT_SKELETON_HASH_MISSING", "Root contract field 'skeleton_defaults_hash' is required."
        ))
    elif sandbox_ok:
        expected_hash = compute_skeleton_defaults_hash(skeleton_defaults)
        if skeleton_hash.strip().lower() != expected_hash:
            violations.append(_violation(
                "CONTRACT_SKELETON_HASH_MISMATCH",
                f"'skeleton_defaults_hash' does not match canonical skeleton defaults "
                f"(expected {expected_hash[:12]}).",
            ))

    unmeasured = data.get("unmeasured", [])
    if not isinstance(unmeasured, list) or not all(isinstance(item, str) for item in unmeasured):
        violations.append(_violation(
            "CONTRACT_UNMEASURED_INVALID", "Root contract field 'unmeasured' must be a list of strings."
        ))
        unmeasured = []

    features = data.get("features")
    if not isinstance(features, Mapping):
        features = {}
    density: dict[str, Any] = {}
    prereqs_map: dict[str, list[str]] = {}
    feature_ids = sorted(str(fid) for fid in features)

    for fid in feature_ids:
        feat = features.get(fid)
        if not isinstance(feat, Mapping):
            continue
        if "gotchas" in feat:
            violations.append(_violation(
                "FEATURE_MAP_GOTCHAS_FORBIDDEN",
                f"Feature '{fid}' declares 'gotchas', which must not enter the closed-loop contract; "
                "move enforceable items into 'invariants' or acceptance commands and keep the rest in 'unmeasured'.",
                feature=fid,
            ))
        owned = feat.get("owned_files")
        if not isinstance(owned, list) or not owned or not all(isinstance(p, str) and p.strip() for p in owned):
            violations.append(_violation(
                "FEATURE_OWNED_FILES_EMPTY",
                f"Feature '{fid}' must declare a non-empty 'owned_files' list.",
                feature=fid,
            ))
        prereq_val = feat.get("prerequisites")
        if "prerequisites" not in feat or not isinstance(prereq_val, list) or not all(
            isinstance(p, str) and p.strip() for p in prereq_val
        ):
            violations.append(_violation(
                "FEATURE_PREREQUISITES_INVALID",
                f"Feature '{fid}' must declare 'prerequisites' as a list of feature ids.",
                feature=fid,
            ))
            prereq_list: list[str] = []
        else:
            prereq_list = [str(p).strip() for p in prereq_val]
        prereqs_map[fid] = prereq_list
        for dep in prereq_list:
            if dep == fid or dep not in features:
                violations.append(_violation(
                    "FEATURE_PREREQUISITE_UNKNOWN",
                    f"Feature '{fid}' prerequisite '{dep}' is not a declared feature.",
                    feature=fid,
                ))

        interfaces = feat.get("public_interfaces")
        interfaces_ok = isinstance(interfaces, list) and all(
            isinstance(sig, str) and sig.strip() for sig in interfaces
        )
        if "public_interfaces" not in feat or not interfaces_ok:
            violations.append(_violation(
                "FEATURE_PUBLIC_INTERFACES_MISSING",
                f"Feature '{fid}' must declare 'public_interfaces' as a list of public symbol signatures.",
                feature=fid,
            ))
        elif is_behavioral(feat) and not interfaces:
            violations.append(_violation(
                "FEATURE_PUBLIC_INTERFACES_MISSING",
                f"Behavioral feature '{fid}' must declare at least one locked public interface signature.",
                feature=fid,
            ))

        behavioral = is_behavioral(feat)
        try:
            argv = parse_fast_test_cmd(feat.get("fast_test_cmd"))
        except ValueError as exc:
            violations.append(_violation(
                "FEATURE_FAST_TEST_CMD_INVALID",
                f"Feature '{fid}' has an invalid 'fast_test_cmd': {exc}",
                feature=fid,
            ))
            argv = []
        if behavioral and not argv:
            violations.append(_violation(
                "FEATURE_MAP_MISSING_FAST_TEST_CMD",
                f"Behavioral feature '{fid}' is missing a non-empty 'fast_test_cmd'.",
                feature=fid,
            ))
        if behavioral:
            report = check_assertion_density(root, fid, feat)
            density[fid] = report
            violations.extend(report["issues"])

    cycle = _prerequisite_cycle(prereqs_map)
    if cycle:
        violations.append(_violation(
            "FEATURE_PREREQUISITES_CYCLE",
            "Feature prerequisites contain a cycle: " + " -> ".join(cycle),
        ))

    # No two features may claim overlapping owned_files without an explicit prerequisites ordering.
    for index, left in enumerate(feature_ids):
        left_feat = features.get(left)
        if not isinstance(left_feat, Mapping):
            continue
        left_owned = [str(p) for p in (left_feat.get("owned_files") or []) if isinstance(p, str)]
        for right in feature_ids[index + 1:]:
            right_feat = features.get(right)
            if not isinstance(right_feat, Mapping):
                continue
            right_owned = [str(p) for p in (right_feat.get("owned_files") or []) if isinstance(p, str)]
            overlaps = sorted({
                f"{a} <-> {b}"
                for a in left_owned for b in right_owned
                if context_slice._norm(a) and context_slice._norm(b) and _paths_overlap(a, b)
            })
            if not overlaps:
                continue
            if _depends_on(prereqs_map, right, left) or _depends_on(prereqs_map, left, right):
                continue
            violations.append(_violation(
                "OWNED_FILES_OVERLAP_UNORDERED",
                f"Features '{left}' and '{right}' claim overlapping owned_files ({'; '.join(overlaps)}) "
                "without an explicit prerequisites ordering.",
                feature=left,
            ))

    skeleton = compile_contract_skeleton(
        {"skeleton_defaults": skeleton_defaults, "features": features}
    )
    violations.extend(skeleton["issues"])

    feature_map_bytes = (root / FEATURE_MAP_REL).read_bytes()
    contract: dict[str, Any] = {
        "schema": "riglock-contract-v1",
        "goal": goal.strip() if isinstance(goal, str) else "",
        "non_goals": [item.strip() for item in non_goals],
        "io_contract": io_contract if io_ok else "",
        "unmeasured": [str(item) for item in unmeasured],
        "skeleton_defaults": {str(k): str(v) for k, v in dict(skeleton_defaults or {}).items()},
        "skeleton_defaults_hash": str(skeleton_hash or ""),
        "skeleton": skeleton["files"],
        "feature_map_sha256": sha256_hex(feature_map_bytes),
        "features": {
            fid: {
                "summary": str((features.get(fid) or {}).get("summary") or ""),
                "risk_tier": str((features.get(fid) or {}).get("risk_tier") or "fast"),
                "behavioral": is_behavioral(features.get(fid) or {}),
                "owned_files": [str(p) for p in ((features.get(fid) or {}).get("owned_files") or [])],
                "prerequisites": prereqs_map.get(fid, []),
                "public_interfaces": skeleton["normalized_interfaces"].get(fid, []),
                "fast_test_cmd": _safe_argv(features.get(fid) or {}),
                "acceptance_tests": resolve_feature_test_files(root, features.get(fid) or {}),
            }
            for fid in feature_ids
            if isinstance(features.get(fid), Mapping)
        },
    }
    # `gotchas` is never part of the contract: strip defensively even when validation failed.
    contract.pop("gotchas", None)
    for feat_view in contract["features"].values():
        feat_view.pop("gotchas", None)

    return {
        "status": "fail" if violations else "pass",
        "violations": violations,
        "contract": contract,
        "density": density,
        "skeleton": skeleton,
        "features": features,
    }


def _paths_overlap(left: str, right: str) -> bool:
    from riglock.tasks.state import paths_overlap

    try:
        return bool(paths_overlap(left, right))
    except Exception:
        return context_slice._norm(left) == context_slice._norm(right)


def _safe_argv(feat: Mapping[str, Any]) -> list[str]:
    try:
        return parse_fast_test_cmd(feat.get("fast_test_cmd"))
    except ValueError:
        return []


# --- RED baseline verification against stubs ---------------------------

def _is_junction(path: Path) -> bool:
    checker = getattr(os.path, "isjunction", None)
    if callable(checker):
        try:
            return bool(checker(path))
        except OSError:
            return False
    return False


def _copy_repo_tree(src: Path, dst: Path) -> None:
    """Copy regular files only (no symlinks/junctions) into a temp workspace."""
    src_resolved = src.resolve()
    dst.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(src_resolved, followlinks=False):
        rel_dir = Path(dirpath).relative_to(src_resolved)
        kept: list[str] = []
        for name in sorted(dirnames):
            if name in _COPY_IGNORED_DIRS:
                continue
            cand = Path(dirpath) / name
            if cand.is_symlink() or _is_junction(cand):
                continue
            kept.append(name)
            (dst / rel_dir / name).mkdir(parents=True, exist_ok=True)
        dirnames[:] = kept
        for name in sorted(filenames):
            cand = Path(dirpath) / name
            if cand.is_symlink() or _is_junction(cand):
                continue
            try:
                st = os.lstat(cand)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                if not cand.resolve().is_relative_to(src_resolved):
                    continue
            except OSError:
                continue
            target = dst / rel_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copyfile(cand, target)
            except OSError:
                continue


def run_stub_red_check(
    repo: str | Path,
    contract: Mapping[str, Any],
    *,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Verify every behavioral acceptance command runs RED (non-zero) against the compiled stubs."""
    root = Path(repo).expanduser().resolve()
    violations: list[dict[str, Any]] = []
    results: dict[str, Any] = {}
    skeleton_files = contract.get("skeleton")
    if not isinstance(skeleton_files, Mapping):
        skeleton_files = {}
    features = contract.get("features")
    if not isinstance(features, Mapping):
        features = {}
    behavioral = [
        (str(fid), feat) for fid, feat in sorted(features.items())
        if isinstance(feat, Mapping) and bool(feat.get("behavioral"))
    ]
    if not behavioral:
        return {"status": "pass", "results": results, "violations": violations}

    with tempfile.TemporaryDirectory(prefix="riglock_red_") as tmp_dir:
        work = Path(tmp_dir) / "repo"
        _copy_repo_tree(root, work)
        for rel, source in sorted(skeleton_files.items()):
            norm = _norm_rel(str(rel))
            if norm is None:
                violations.append(_violation(
                    "SKELETON_INVALID_TARGET", f"Skeleton file path '{rel}' is unsafe for RED verification."
                ))
                continue
            dest = work / norm
            if dest.is_symlink():
                violations.append(_violation(
                    "SKELETON_INVALID_TARGET", f"Skeleton file '{norm}' is a symlink in the repository."
                ))
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(str(source), encoding="utf-8")

        for fid, feat in behavioral:
            try:
                argv = parse_fast_test_cmd(feat.get("fast_test_cmd"))
            except ValueError as exc:
                violations.append(_violation(
                    "FEATURE_FAST_TEST_CMD_INVALID", f"Feature '{fid}' has an invalid fast_test_cmd: {exc}", feature=fid
                ))
                continue
            if not argv:
                violations.append(_violation(
                    "FEATURE_MAP_MISSING_FAST_TEST_CMD",
                    f"Behavioral feature '{fid}' has no fast_test_cmd to verify RED.",
                    feature=fid,
                ))
                continue
            env = scrubbed_env(extra={"PED_REPO_ROOT": str(work)})
            harness_error = False
            try:
                proc = subprocess.run(
                    argv,
                    cwd=str(work),
                    shell=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    env=env,
                )
                rc = proc.returncode
                output = (proc.stdout or "") + (proc.stderr or "")
            except subprocess.TimeoutExpired:
                rc, output = 124, f"command timed out after {timeout}s"
                harness_error = True
            except OSError as exc:
                rc, output = 127, f"command execution failed: {exc}"
                harness_error = True
            if harness_error or rc in {124, 127}:
                # Exit 124 (timeout) and 127 (missing executable) are harness/command errors,
                # never a valid RED baseline for the acceptance command.
                results[fid] = {
                    "argv": argv,
                    "exit_code": rc,
                    "red": False,
                    "tail": "\n".join(output.strip().splitlines()[-10:])[-1000:],
                }
                violations.append(_violation(
                    "ACCEPTANCE_COMMAND_ERROR",
                    f"Acceptance command for feature '{fid}' could not execute cleanly (exit {rc}); "
                    "exit 124 (timeout) and 127 (missing executable) are command/harness errors, "
                    "not a valid RED baseline.",
                    feature=fid,
                ))
                continue
            red = rc != 0
            results[fid] = {
                "argv": argv,
                "exit_code": rc,
                "red": red,
                "tail": "\n".join(output.strip().splitlines()[-10:])[-1000:],
            }
            if not red:
                violations.append(_violation(
                    "ACCEPTANCE_NOT_RED",
                    f"Acceptance command for feature '{fid}' exited 0 against the locked stubs; "
                    "it must run RED before confirmation.",
                    feature=fid,
                ))
    return {"status": "fail" if violations else "pass", "results": results, "violations": violations}
