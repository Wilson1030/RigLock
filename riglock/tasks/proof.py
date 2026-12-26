"""Proof-carrying diffs, AST assertion preservation, spec test lock, and CI hard gate.

Proof envelope schema: riglock-proof-v1.
Contains no secrets and no source code.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from riglock.gate.contract import CheckOutcome
from riglock.gate.engine import (
    UnifiedGateEngine,
    run_invariants_outcome,
    run_public_signature_lock_outcome,
    run_ratchet_outcome,
)
from riglock.gate.envelope import build_envelope
from riglock.harnesses import git_gate
from riglock.policy.env import scrubbed_env
from riglock.policy.risk import (
    HARD_POLICY_FILES,
    RISK_RANK,
    classify_risk,
    numstat_totals,
)
import riglock.tasks.invariants as invariants
import riglock.tasks.ratchet as ratchet
from riglock.tasks.verdict_collection import (
    COLLISION_CODE,
    EMPTY_CODE,
    UNREADABLE_CODE,
    verify_verdict_collection,
)

PROOF_SCHEMA = "riglock-proof-v1"
TS_JS_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})

_TS_ASSERT_RE = re.compile(r"""(?<![\w$])(?:expect\s*\(|assert\s*\(|assert\.[A-Za-z_$][\w$]*\s*\()""")
_TS_SKIP_RE = re.compile(
    r"""(?<![\w$])(?:test\.skip|it\.skip|describe\.skip|test\.fixme|it\.todo|xit|xtest|xdescribe)\s*\("""
)
_TS_TRIVIAL_EXPECT_RE = re.compile(
    r"""expect\s*\(\s*(?:true|1)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*(?:true|1)\s*\)"""
)
_TS_COMMENT_OR_STR_RE = re.compile(
    r"""(//[^\n]*|/\*[\s\S]*?\*/)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"""
)
_PY_SKIP_DECORATOR_NAMES = frozenset({
    "skip", "skipIf", "skipUnless", "xfail", "expectedFailure",
})


def _run_git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args], cwd=str(repo), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False, env=scrubbed_env(),
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
    return proc


def _git_show_optional(repo: Path, rev: str, rel_path: str) -> str | None:
    proc = _run_git(repo, "show", f"{rev}:{rel_path}", check=False)
    return proc.stdout if proc.returncode == 0 else None


def _git_show_bytes(repo: Path, rev: str, rel_path: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "show", f"{rev}:{rel_path}"], cwd=str(repo),
        capture_output=True, check=False, env=scrubbed_env(),
    )
    return proc.stdout if proc.returncode == 0 else None


def _resolve_rev(repo: Path, rev: str) -> str:
    return _run_git(repo, "rev-parse", "--verify", rev).stdout.strip()


def _resolve_tree(repo: Path, rev: str) -> str:
    return _run_git(repo, "rev-parse", "--verify", f"{rev}^{{tree}}").stdout.strip()


def _safe_rel_path(raw: str) -> str:
    norm = git_gate.normalize_posix_path(str(raw))
    if not norm or norm.startswith("/") or ":" in norm or ".." in norm.split("/"):
        raise ValueError(f"Spec test path must be a relative repository path: {raw!r}")
    return norm


# --- High-Risk Clean-Room Spec Test Lock -------------------------------

def compute_spec_test_hashes(
    repo: str | Path,
    spec_tests: Sequence[str],
    *,
    revision: str | None = None,
) -> dict[str, str]:
    """Hash-lock designated spec/acceptance test files using SHA-256."""
    root = Path(repo).expanduser().resolve()
    hashes: dict[str, str] = {}
    for raw in spec_tests:
        rel = _safe_rel_path(raw)
        if revision:
            data = _git_show_bytes(root, revision, rel)
            if data is None:
                raise FileNotFoundError(f"Spec test file not found at {revision}: {rel}")
        else:
            fpath = root / rel
            if fpath.is_symlink():
                raise ValueError(f"Spec test file cannot be a symlink: {rel}")
            resolved = fpath.resolve()
            if not resolved.is_relative_to(root) or not resolved.is_file():
                raise FileNotFoundError(f"Spec test file not found inside repo: {rel}")
            data = resolved.read_bytes()
        hashes[rel] = hashlib.sha256(data).hexdigest()
    return hashes


def verify_spec_test_hashes(
    repo: str | Path,
    spec_test_hashes: Mapping[str, str] | None,
    *,
    head_sha: str | None = None,
) -> tuple[bool, list[dict[str, str]]]:
    """Verify hash-locked spec test files have not been modified or deleted."""
    if not spec_test_hashes:
        return True, []
    root = Path(repo).expanduser().resolve()
    violations: list[dict[str, str]] = []
    for raw_rel, expected in sorted(spec_test_hashes.items()):
        rel = _safe_rel_path(raw_rel)
        if head_sha:
            data = _git_show_bytes(root, head_sha, rel)
            if data is None:
                violations.append({"file": rel, "detail": "Hash-locked spec test file was deleted."})
                continue
        else:
            fpath = root / rel
            if fpath.is_symlink():
                violations.append({"file": rel, "detail": "Hash-locked spec test file was replaced with a symlink."})
                continue
            try:
                resolved = fpath.resolve()
            except (OSError, RuntimeError):
                violations.append({"file": rel, "detail": "Hash-locked spec test file could not be resolved."})
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                violations.append({"file": rel, "detail": "Hash-locked spec test file is missing or escapes repo."})
                continue
            data = resolved.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            violations.append({
                "file": rel,
                "detail": f"SHA-256 mismatch (expected {expected[:12]}, got {actual[:12]}).",
            })
    return (len(violations) == 0), violations


# --- AST Assertion Preservation Checker --------------------------------

def _is_broad_exception(exc_node: ast.expr | None) -> bool:
    if exc_node is None:
        return True
    if isinstance(exc_node, ast.Name):
        return exc_node.id in {"Exception", "BaseException"}
    if isinstance(exc_node, ast.Tuple):
        return any(isinstance(e, ast.Name) and e.id in {"Exception", "BaseException"} for e in exc_node.elts)
    return False


def _subtree_has_assert(stmts: Sequence[ast.stmt]) -> bool:
    for stmt in stmts:
        for ch in ast.walk(stmt):
            if isinstance(ch, ast.Assert):
                return True
            if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Attribute) and ch.func.attr.startswith("assert"):
                return True
    return False


def _constant_compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    try:
        if isinstance(op, ast.Eq):
            return bool(left == right)
        if isinstance(op, ast.NotEq):
            return bool(left != right)
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if isinstance(op, ast.In):
            return bool(left in right)
        if isinstance(op, ast.NotIn):
            return bool(left not in right)
    except Exception:
        return False
    return False


def _constant_fold(node: ast.expr) -> tuple[bool, Any]:
    """Fold a literal-only expression to its value. Returns (ok, value).

    Used to detect constant tautologies such as ``assert 1 == 1``, ``assert not False``,
    ``self.assertTrue(2 + 2 == 4)`` or ``self.assertIsNone(None)`` without executing code.
    """
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.UnaryOp):
        ok, value = _constant_fold(node.operand)
        if not ok:
            return False, None
        try:
            if isinstance(node.op, ast.Not):
                return True, not value
            if isinstance(node.op, ast.USub) and isinstance(value, (int, float, complex)) and not isinstance(value, bool):
                return True, -value
            if isinstance(node.op, ast.UAdd) and isinstance(value, (int, float, complex)) and not isinstance(value, bool):
                return True, +value
            if isinstance(node.op, ast.Invert) and isinstance(value, int) and not isinstance(value, bool):
                return True, ~value
        except Exception:
            return False, None
        return False, None
    if isinstance(node, ast.BinOp):
        left_ok, left = _constant_fold(node.left)
        right_ok, right = _constant_fold(node.right)
        if not (left_ok and right_ok):
            return False, None
        try:
            if isinstance(node.op, ast.Add):
                return True, left + right
            if isinstance(node.op, ast.Sub):
                return True, left - right
            if isinstance(node.op, ast.Mult):
                return True, left * right
            if isinstance(node.op, ast.Div):
                return True, left / right
            if isinstance(node.op, ast.FloorDiv):
                return True, left // right
            if isinstance(node.op, ast.Mod):
                return True, left % right
            if isinstance(node.op, ast.Pow):
                # Bound constant exponents/bases so static folding cannot be turned into a DoS.
                if isinstance(right, (int, float, complex)) and not isinstance(right, bool) and abs(right) > 64:
                    return False, None
                if isinstance(left, (int, float, complex)) and not isinstance(left, bool) and abs(left) > 10 ** 6:
                    return False, None
                return True, left ** right
            if isinstance(node.op, ast.BitOr):
                return True, left | right
            if isinstance(node.op, ast.BitAnd):
                return True, left & right
            if isinstance(node.op, ast.BitXor):
                return True, left ^ right
        except Exception:
            return False, None
        return False, None
    if isinstance(node, ast.BoolOp):
        values: list[Any] = []
        for item in node.values:
            ok, value = _constant_fold(item)
            if not ok:
                return False, None
            values.append(value)
        try:
            if isinstance(node.op, ast.And):
                result: Any = True
                for value in values:
                    result = value
                    if not value:
                        break
                return True, result
            result = False
            for value in values:
                result = value
                if value:
                    break
            return True, result
        except Exception:
            return False, None
    if isinstance(node, ast.Compare):
        current_ok, current = _constant_fold(node.left)
        if not current_ok:
            return False, None
        for op, comparator in zip(node.ops, node.comparators):
            right_ok, right = _constant_fold(comparator)
            if not right_ok:
                return False, None
            if not _constant_compare(op, current, right):
                return True, False
            current = right
        return True, True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        values = []
        for elt in node.elts:
            ok, value = _constant_fold(elt)
            if not ok:
                return False, None
            values.append(value)
        if isinstance(node, ast.Tuple):
            return True, tuple(values)
        if isinstance(node, ast.Set):
            try:
                return True, frozenset(values)
            except TypeError:
                return False, None
        return True, list(values)
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for key_node, value_node in zip(node.keys, node.values):
            if key_node is None:
                return False, None
            key_ok, key = _constant_fold(key_node)
            value_ok, value = _constant_fold(value_node)
            if not (key_ok and value_ok):
                return False, None
            try:
                out[key] = value
            except TypeError:
                return False, None
        return True, out
    return False, None


def _is_constant_truthy(node: ast.expr) -> bool:
    """True when the expression folds to a constant truthy value (a tautology)."""
    ok, value = _constant_fold(node)
    return ok and bool(value) is True


def _is_trivial_py_assert(node: ast.Assert) -> bool:
    return _is_constant_truthy(node.test)


def _is_trivial_unittest_assert(attr: str, node: ast.Call) -> bool:
    if attr == "assertTrue" and node.args:
        return _is_constant_truthy(node.args[0])
    if attr == "assertFalse" and node.args:
        ok, value = _constant_fold(node.args[0])
        return ok and bool(value) is False
    if attr == "assertIsNone" and node.args:
        ok, value = _constant_fold(node.args[0])
        return ok and value is None
    if attr == "assertIsNotNone" and node.args:
        ok, value = _constant_fold(node.args[0])
        return ok and value is not None
    if attr == "raises":
        return False
    if attr.startswith("assert"):
        exprs = list(node.args) + [kw.value for kw in node.keywords]
        if not exprs:
            return False
        if all(_constant_fold(expr)[0] for expr in exprs):
            # Exception/warning context managers take a type symbol as first arg; a literal-only
            # call to them is still a constant assertion, but keep real class args non-trivial.
            return True
    return False


def _strip_ts_comments(source: str) -> str:
    return _TS_COMMENT_OR_STR_RE.sub(
        lambda m: " " if m.group(1) else (m.group(2)[0] + m.group(2)[-1] if m.group(2) else ""),
        source,
    )


def _is_skip_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute):
        return target.attr in _PY_SKIP_DECORATOR_NAMES
    if isinstance(target, ast.Name):
        return target.id in _PY_SKIP_DECORATOR_NAMES
    return False


def _is_skip_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Attribute):
        if node.func.attr in {"skip", "xfail"}:
            return True
        if node.func.attr.startswith("skipTest"):
            return True
    return False


def _count_py_test_metrics(source: str) -> dict[str, int]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {"assertions": 0, "skips": 0, "trivial": 0, "broad_try": 0, "parse_error": 1}

    assertions = 0
    skips = 0
    trivial = 0
    broad_try = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            if _is_trivial_py_assert(node):
                trivial += 1
            else:
                assertions += 1
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr.startswith("assert") or attr == "raises":
                    if _is_trivial_unittest_assert(attr, node):
                        trivial += 1
                    else:
                        assertions += 1
                elif _is_skip_call(node):
                    skips += 1
            elif isinstance(node.func, ast.Name) and node.func.id in {"skip", "xfail"}:
                skips += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                if _is_skip_decorator(dec):
                    skips += 1
        elif isinstance(node, ast.Try):
            if any(_is_broad_exception(h.type) for h in node.handlers) and _subtree_has_assert(node.body):
                broad_try += 1
    return {"assertions": assertions, "skips": skips, "trivial": trivial, "broad_try": broad_try, "parse_error": 0}


def _count_ts_test_metrics(source: str) -> dict[str, int]:
    cleaned = _strip_ts_comments(source)
    return {
        "assertions": len(_TS_ASSERT_RE.findall(cleaned)),
        "skips": len(_TS_SKIP_RE.findall(cleaned)),
        "trivial": len(_TS_TRIVIAL_EXPECT_RE.findall(cleaned)),
        "broad_try": 0,
        "parse_error": 0,
    }


def check_assertion_preservation(
    repo: str | Path,
    base_sha: str,
    head_sha: str,
) -> dict[str, Any]:
    """Statically inspect modified test files between base_sha and head_sha."""
    root = Path(repo).expanduser().resolve()
    diff_rows = _run_git(root, "diff", "--name-status", "--no-renames", f"{base_sha}..{head_sha}").stdout.splitlines()
    files_checked: list[str] = []
    issues: list[dict[str, Any]] = []

    for line in diff_rows:
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0][0]
        if status == "A":
            # New test files are still checked for newly added skips / trivial assertions.
            rel_old = None
            rel_new = git_gate.normalize_posix_path(parts[-1])
        elif status == "D":
            rel_old = git_gate.normalize_posix_path(parts[1])
            rel_new = None
        elif status in {"R", "C"} and len(parts) >= 3:
            rel_old = git_gate.normalize_posix_path(parts[1])
            rel_new = git_gate.normalize_posix_path(parts[2])
        else:
            rel_old = rel_new = git_gate.normalize_posix_path(parts[-1])

        check_path = rel_new or rel_old
        if not check_path or not git_gate.is_anti_gaming_test_file(check_path):
            continue
        suffix = Path(check_path).suffix.lower()
        if suffix != ".py" and suffix not in TS_JS_EXTS:
            continue

        files_checked.append(check_path)
        counter = _count_py_test_metrics if suffix == ".py" else _count_ts_test_metrics

        base_src = _git_show_optional(root, base_sha, rel_old) if rel_old else None
        head_src = _git_show_optional(root, head_sha, rel_new) if rel_new else None

        if status == "D" and base_src is not None:
            bm = counter(base_src)
            if bm["assertions"] > 0:
                issues.append({
                    "file": check_path,
                    "kind": "test_file_deleted",
                    "detail": f"Deleted test file '{check_path}' containing {bm['assertions']} assertion(s).",
                })
            continue

        bm = counter(base_src) if base_src is not None else {
            "assertions": 0, "skips": 0, "trivial": 0, "broad_try": 0, "parse_error": 0,
        }
        hm = counter(head_src) if head_src is not None else {
            "assertions": 0, "skips": 0, "trivial": 0, "broad_try": 0, "parse_error": 0,
        }

        if base_src is not None and hm["assertions"] < bm["assertions"]:
            issues.append({
                "file": check_path,
                "kind": "assertion_deleted",
                "detail": f"Assertion count dropped in '{check_path}' ({bm['assertions']} -> {hm['assertions']}).",
            })
        if hm["skips"] > bm["skips"]:
            issues.append({
                "file": check_path,
                "kind": "skip_introduced",
                "detail": f"New skip/xfail marker introduced in '{check_path}' ({bm['skips']} -> {hm['skips']}).",
            })
        if hm["trivial"] > bm["trivial"]:
            issues.append({
                "file": check_path,
                "kind": "assertion_weakened",
                "detail": f"Trivial assertion added in '{check_path}' ({bm['trivial']} -> {hm['trivial']}).",
            })
        if hm["broad_try"] > bm["broad_try"]:
            issues.append({
                "file": check_path,
                "kind": "broad_try_wrapping_assert",
                "detail": f"Broad try/except wrapping assertion added in '{check_path}' ({bm['broad_try']} -> {hm['broad_try']}).",
            })

    return {
        "assertion_preserved": len(issues) == 0,
        "files_checked": sorted(set(files_checked)),
        "issues": issues,
    }


# --- Red -> Green Differential Proof -----------------------------------

def _run_test_cmd(cwd: Path, test_cmd: str | Sequence[str], *, timeout: float, allow_env: Sequence[str] = ()) -> tuple[int, str]:
    from riglock.tasks.state import parse_command_argv

    env = scrubbed_env(allow_env, extra={"PED_REPO_ROOT": str(cwd)})
    try:
        argv = parse_command_argv(test_cmd)
    except ValueError as exc:
        return 2, f"invalid command syntax: {exc}"
    if not argv:
        return 2, "empty test command"
    try:
        proc = subprocess.run(
            argv, cwd=str(cwd), shell=False, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, env=env,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode, output
    except subprocess.TimeoutExpired:
        return 124, f"command timed out after {timeout}s"
    except OSError as exc:
        return 127, f"command execution failed: {exc}"


def run_red_to_green_proof(
    repo: str | Path,
    base_sha: str,
    head_sha: str,
    test_cmd: str,
    *,
    timeout: float = 120.0,
    allow_env: Sequence[str] = (),
) -> dict[str, Any]:
    """Verify test_cmd fails on base_sha (red) and passes on head_sha (green)."""
    from riglock.tasks.state import compute_failure_fingerprint

    root = Path(repo).expanduser().resolve()
    base_rc = 0
    head_rc = 1
    fingerprint = ""
    with tempfile.TemporaryDirectory(prefix="riglock_r2g_") as tmp_dir:
        base_wt = Path(tmp_dir) / "base"
        head_wt = Path(tmp_dir) / "head"
        try:
            _run_git(root, "worktree", "add", "--detach", str(base_wt), base_sha)
            base_rc, base_out = _run_test_cmd(base_wt, test_cmd, timeout=timeout, allow_env=allow_env)
            tail = "\n".join(base_out.strip().splitlines()[-30:])[-3000:]
            if base_rc != 0:
                fingerprint = compute_failure_fingerprint(
                    [{"name": "red_to_green", "exit_code": base_rc, "tail": tail}]
                )
            _run_git(root, "worktree", "add", "--detach", str(head_wt), head_sha)
            head_rc, _head_out = _run_test_cmd(head_wt, test_cmd, timeout=timeout, allow_env=allow_env)
        finally:
            _run_git(root, "worktree", "remove", "--force", str(base_wt), check=False)
            _run_git(root, "worktree", "remove", "--force", str(head_wt), check=False)

    verified = (base_rc != 0) and (head_rc == 0)
    if base_rc == 0:
        reason = "Test command already passed on base_sha (no red failure reproduced)."
    elif head_rc != 0:
        reason = f"Test command failed on head_sha (exit_code={head_rc})."
    else:
        reason = "Red->Green differential proof verified."
    return {
        "verified": verified,
        "base_exit_code": base_rc,
        "head_exit_code": head_rc,
        "failure_fingerprint": fingerprint,
        "test_cmd": test_cmd,
        "reason": reason,
    }


# --- Proof Envelope (riglock-proof-v1) ---------------------------------

def compute_proof_sha256(envelope: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 over proof envelope fields excluding proof_sha256."""
    body = {k: v for k, v in envelope.items() if k != "proof_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _mutation_status(value: Any) -> str:
    """Normalize mutation field (string or mapping) to an uppercase status token."""
    if isinstance(value, Mapping):
        return str(value.get("status") or "").strip().upper()
    return str(value or "").strip().upper()


def build_proof_envelope(
    *,
    base_sha: str,
    head_sha: str,
    tree_sha: str,
    task_id: str,
    risk: str,
    author_dispatch_id: str,
    verifier_dispatch_id: str = "",
    verifier_provider: str = "",
    author_provider: str = "",
    assertion_preserved: bool = True,
    spec_tests_intact: bool = True,
    red_to_green: Mapping[str, Any] | None = None,
    mutation: str | Mapping[str, Any] = "SKIP",
    invariants_passed: bool = True,
    ratchet_passed: bool = True,
    oracle_direct: bool = False,
) -> dict[str, Any]:
    """Build a compact, portable JSON Proof Envelope with integrity SHA-256."""
    r2g_dict = dict(red_to_green) if red_to_green else {"verified": False, "failure_fingerprint": ""}
    mut_status = _mutation_status(mutation)
    mut_value: str | dict[str, Any] = dict(mutation) if isinstance(mutation, Mapping) else str(mutation)
    behavior_proven = (
        not bool(oracle_direct)
        and mut_status not in {"", "SKIP", "FAIL", "UNMEASURED"}
        and bool(r2g_dict.get("verified") is True)
        and bool(assertion_preserved)
        and bool(spec_tests_intact)
        and bool(invariants_passed)
        and bool(ratchet_passed)
    )
    envelope: dict[str, Any] = {
        "schema": PROOF_SCHEMA,
        "base_sha": str(base_sha),
        "head_sha": str(head_sha),
        "tree_sha": str(tree_sha),
        "task_id": str(task_id),
        "risk": str(risk),
        "author_dispatch_id": str(author_dispatch_id),
        "verifier_dispatch_id": str(verifier_dispatch_id),
        "verifier_provider": str(verifier_provider),
        "author_provider": str(author_provider),
        "assertion_preserved": bool(assertion_preserved),
        "spec_tests_intact": bool(spec_tests_intact),
        "red_to_green": r2g_dict,
        "mutation": mut_value,
        "invariants_passed": bool(invariants_passed),
        "ratchet_passed": bool(ratchet_passed),
        "oracle_direct": bool(oracle_direct),
        "proof_classification": "behavior_proven" if behavior_proven else "unmeasured",
    }
    envelope["proof_sha256"] = compute_proof_sha256(envelope)
    return envelope


def verify_proof_envelope(envelope: Any) -> tuple[bool, list[str]]:
    """Verify schema and SHA-256 integrity of a Proof Envelope."""
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return False, ["Proof envelope must be a JSON object."]
    if envelope.get("schema") != PROOF_SCHEMA:
        errors.append(f"Expected schema {PROOF_SCHEMA!r}, got {envelope.get('schema')!r}.")
    recorded = str(envelope.get("proof_sha256") or "")
    expected = compute_proof_sha256(envelope)
    if not recorded or recorded != expected:
        errors.append("Proof envelope SHA-256 mismatch (envelope may be tampered).")
    return (len(errors) == 0), errors


def prove_task(
    manager: Any,
    task_id: str,
    *,
    test_cmd: str | None = None,
    out_path: str | Path | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Generate a Proof Envelope for a task and optionally verify Red->Green."""
    state = manager.load(task_id)
    worktree = Path(state["worktree"]).resolve()
    base_sha = str(state.get("main_sha") or state.get("base_sha") or "")
    head_sha = str(state.get("head_sha") or _resolve_rev(worktree, "HEAD"))
    if not base_sha:
        base_sha = _resolve_rev(manager.repo, "main")
    tree_sha = _resolve_tree(worktree, head_sha)

    assert_res = check_assertion_preservation(worktree, base_sha, head_sha)
    spec_hashes = state.get("spec_test_hashes") or {}
    spec_intact, _spec_violations = verify_spec_test_hashes(worktree, spec_hashes, head_sha=head_sha)
    inv_res = invariants.check_invariants(worktree)
    rat_res = ratchet.check_ratchet(worktree)

    r2g: dict[str, Any]
    if test_cmd:
        r2g = run_red_to_green_proof(worktree, base_sha, head_sha, test_cmd, timeout=timeout)
    elif isinstance(state.get("red_to_green"), dict):
        r2g = dict(state["red_to_green"])
    else:
        r2g = {"verified": False, "failure_fingerprint": str(state.get("last_failure_fingerprint") or "")}

    risk = str(state.get("risk") or "fast")
    if not assert_res["assertion_preserved"]:
        risk = "high"

    envelope = build_proof_envelope(
        base_sha=base_sha,
        head_sha=head_sha,
        tree_sha=tree_sha,
        task_id=task_id,
        risk=risk,
        author_dispatch_id=str(state.get("author_dispatch_id") or ""),
        verifier_dispatch_id=str(state.get("verifier_dispatch_id") or ""),
        verifier_provider=str(state.get("verifier_provider") or ""),
        author_provider=str(state.get("provider") or ""),
        assertion_preserved=assert_res["assertion_preserved"],
        spec_tests_intact=spec_intact,
        red_to_green=r2g,
        mutation=str(state.get("mutation") or "SKIP"),
        invariants_passed=(inv_res["status"] == "pass"),
        ratchet_passed=(rat_res["status"] == "pass"),
        oracle_direct=bool(state.get("oracle_direct", False)),
    )
    if out_path:
        dest = Path(out_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return envelope


# --- Remote CI Hard Gate (riglock ci-verify) ---------------------------

def _load_repo_providers(repo: Path) -> list[str]:
    for cand in (repo / ".riglock" / "manifest.json", repo / "dept" / "manifest.json",
                 repo / ".project" / "manifest.json", repo / "manifest.json"):
        if not cand.is_file():
            continue
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        raw: list[Any] = []
        if isinstance(data.get("providers"), list):
            raw = list(data["providers"])
        elif isinstance(data.get("model_tiers"), dict):
            raw = [t.get("provider") for t in data["model_tiers"].values() if isinstance(t, dict)]
        out: list[str] = []
        for item in raw:
            if isinstance(item, str) and item.strip().lower() not in {"", "none"}:
                val = item.strip().lower()
                if val not in out:
                    out.append(val)
        return out
    return []


def _static_quality_section(
    snapshot: Path, policy: Mapping[str, Any], *, typecheck: bool = False,
    require_tools: Sequence[str] = (), local_root: Path | None = None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Run the static quality gate (cycles, architecture boundaries, toolchain) on a snapshot."""
    from riglock.harnesses import static_quality_gate

    settings = static_quality_gate.toolchain_settings(dict(policy))
    run_typecheck = bool(typecheck or settings["typecheck"])
    required = list(dict.fromkeys([*settings["require_tools"], *require_tools]))
    report = static_quality_gate.evaluate_repo(
        snapshot, typecheck=run_typecheck, require_tools=required, policy=dict(policy),
        local_root=local_root,
    )
    violations: list[dict[str, str]] = []
    for v in report.get("violations", []):
        violations.append({
            "code": str(v.get("rule_id", "STATIC_QUALITY_FAIL")),
            "file": str(v.get("file", ".")),
            "detail": str(v.get("detail", "Static quality gate violation.")),
        })
    summary = {
        "status": report.get("status", "FAIL"),
        "files_scanned": report.get("files_scanned", 0),
        "violations": len(violations),
        "tool_checks": [
            {k: tc.get(k) for k in ("tool", "status", "required")} for tc in report.get("tool_checks", [])
        ],
    }
    return violations, summary


def _diff_rule_violations(
    snapshot: Path, policy: Mapping[str, Any], diff_text: str,
) -> list[dict[str, str]]:
    """Apply the diff-scoped COMMENT_NOISE and custom_diff_rules checks to a base..head range."""
    violations: list[dict[str, str]] = []
    if policy.get("comment_noise", True):
        for v in git_gate.check_comment_noise(snapshot, diff_text=diff_text):
            violations.append({
                "code": str(v.get("rule_id", "COMMENT_NOISE")),
                "file": str(v.get("file", ".")),
                "detail": str(v.get("reason") or v.get("fix_hint") or "Comment noise detected."),
            })
    for v in git_gate.check_custom_diff_rules(snapshot, dict(policy), diff_text=diff_text):
        violations.append({
            "code": str(v.get("rule_id", "CUSTOM_DIFF_RULE")),
            "file": str(v.get("file", ".")),
            "detail": str(v.get("fix_hint") or "Custom diff rule matched."),
        })
    return violations


def _validated_base_policy(
    root: Path, resolved_base: str,
) -> tuple[dict[str, Any], list[dict[str, str]], bool]:
    """Strictly load the base policy; return (policy, violations, present).

    A genuinely absent policy is reported explicitly (``present=False``) and the
    documented default policy applies; malformed JSON, non-object roots and schema
    errors fail closed instead of silently falling back.
    """
    from riglock.harnesses import static_quality_gate

    violations: list[dict[str, str]] = []
    try:
        raw = git_gate.main_json(root, git_gate.POLICY, resolved_base)
    except git_gate.GateError as exc:
        records = exc.violations or []
        if records and all(v.get("rule_id") == "POLICY_MISSING_ON_MAIN" for v in records):
            return dict(git_gate.DEFAULT_POLICY), [], False
        for v in records:
            violations.append({
                "code": str(v.get("rule_id", "POLICY_INVALID")),
                "file": str(v.get("file", git_gate.POLICY)),
                "detail": str(v.get("reason", str(exc))),
            })
        if not records:
            violations.append({"code": "POLICY_INVALID", "file": git_gate.POLICY, "detail": str(exc)})
        return {}, violations, True
    schema_errors = static_quality_gate.policy_schema_errors(raw)
    if schema_errors:
        for err in schema_errors:
            violations.append({
                "code": "POLICY_INVALID",
                "file": git_gate.POLICY,
                "detail": f"Invalid policy schema: {err}",
            })
        return {}, violations, True
    return {**git_gate.DEFAULT_POLICY, **raw}, violations, True


def ci_verify(
    repo: str | Path,
    base_sha: str,
    head_sha: str,
    *,
    proof_path: str | Path | None = None,
    providers: Sequence[str] | None = None,
    typecheck: bool = False,
    require_tools: Sequence[str] = (),
    verifier_artifacts: Sequence[str | Path] = (),
    verifier_dispatch_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Independent remote CI hard gate verifying risk, assertions, invariants, ratchet, and proof.

    Every content check (invariants, ratchet, architecture boundaries, toolchain
    probes, diff comment/custom rules) runs against an exact snapshot of the
    ``head`` commit, never the live working directory.
    """
    root = Path(repo).expanduser().resolve()
    violations: list[dict[str, str]] = []

    artifact_entries: list[tuple[str, str, str | Path]] = []
    if verifier_artifacts:
        dispatch_ids = list(verifier_dispatch_ids or ())
        for idx, art_path in enumerate(verifier_artifacts):
            disp = dispatch_ids[idx] if idx < len(dispatch_ids) else ""
            artifact_entries.append((f"verifier_{idx + 1}", disp, art_path))
    collection = verify_verdict_collection(artifact_entries) if artifact_entries else None
    if collection is not None:
        violations.extend(collection["violations"])

    resolved_base = _resolve_rev(root, base_sha)
    resolved_head = _resolve_rev(root, head_sha)
    tree_sha = _resolve_tree(root, resolved_head)
    revision = f"{resolved_base}..{resolved_head}"

    policy, policy_violations, policy_present = _validated_base_policy(root, resolved_base)
    violations.extend(policy_violations)
    policy_ok = not policy_violations

    totals = numstat_totals(root, revision)
    decision = git_gate.classify(root, policy, totals, revision)
    assert_res = check_assertion_preservation(root, resolved_base, resolved_head)
    risk = classify_risk(
        decision,
        policy=policy if policy_ok else None,
        assertion_preserved=bool(assert_res["assertion_preserved"]),
    )
    if not assert_res["assertion_preserved"]:
        for issue in assert_res["issues"]:
            violations.append({
                "code": "ASSERTION_NOT_PRESERVED",
                "file": issue["file"],
                "detail": issue["detail"],
            })

    engine = UnifiedGateEngine()
    inv_summary: dict[str, Any] = {"status": "SKIP", "present": False, "checked": 0}
    ratchet_summary: dict[str, Any] = {"status": "SKIP", "present": False}
    sq_summary: dict[str, Any] = {"status": "SKIP", "files_scanned": 0, "violations": 0, "tool_checks": []}
    proof_checked = False
    proof_valid = False
    proof_classification = "oracle_direct" if risk == "fast" else "unmeasured"

    with tempfile.TemporaryDirectory(prefix="riglock-civerify-") as tmp:
        snapshot = Path(tmp) / "head"
        git_gate.snapshot_revision(root, resolved_head, snapshot)

        def _assert_outcome() -> CheckOutcome:
            passed = bool(assert_res["assertion_preserved"])
            viols = tuple(
                {"code": "ASSERTION_NOT_PRESERVED", "file": str(i["file"]), "detail": str(i["detail"])}
                for i in assert_res["issues"]
            )
            return CheckOutcome(id="assertion_preservation", status="pass" if passed else "fail",
                                violations=viols, evidence={"files_checked": assert_res.get("files_checked", [])})

        def _inv_outcome() -> CheckOutcome:
            nonlocal inv_summary
            outcome = run_invariants_outcome(snapshot)
            ev = outcome.evidence or {}
            inv_summary = {
                "status": "pass" if outcome.status in {"pass", "skipped"} else "fail",
                "present": bool(ev.get("present", False)),
                "checked": int(ev.get("checked", 0)),
            }
            return outcome

        def _ratchet_outcome() -> CheckOutcome:
            nonlocal ratchet_summary
            outcome = run_ratchet_outcome(snapshot)
            ev = outcome.evidence or {}
            ratchet_summary = {
                "status": "pass" if outcome.status in {"pass", "skipped"} else "fail",
                "present": bool(ev.get("present", False)),
            }
            return outcome

        def _sq_outcome() -> CheckOutcome:
            nonlocal sq_summary
            sq_policy = policy if policy_ok else {}
            sq_violations, sq_sum = _static_quality_section(
                snapshot, sq_policy, typecheck=typecheck, require_tools=require_tools, local_root=root,
            )
            sq_summary = sq_sum
            st = str(sq_sum.get("status", "PASS")).lower()
            st_cov = "skipped" if st == "skip" else ("pass" if st == "pass" else "fail")
            return CheckOutcome(
                id="static_quality_gate",
                status=st_cov,
                violations=tuple(sq_violations),
                evidence=dict(sq_sum),
            )

        diff_text = git_gate.git(root, "diff", "--unified=0", "--no-color", revision).stdout
        sq_policy = policy if policy_ok else {}
        violations.extend(_diff_rule_violations(snapshot, sq_policy, diff_text))

        def _proof_outcome() -> CheckOutcome:
            nonlocal proof_checked, proof_valid, proof_classification
            proof_viols: list[dict[str, str]] = []
            if risk not in {"standard", "high"}:
                return CheckOutcome(id="proof_envelope", status="skipped", evidence={"required": False})
            proof_checked = True
            if not proof_path:
                proof_viols.append({
                    "code": "PROOF_REQUIRED",
                    "file": "",
                    "detail": f"Risk tier '{risk}' requires a valid Proof Envelope (--proof <path>).",
                })
            else:
                p = Path(proof_path).expanduser().resolve()
                if not p.is_file():
                    proof_viols.append({
                        "code": "PROOF_MISSING",
                        "file": str(proof_path),
                        "detail": f"Proof Envelope file not found: {proof_path}",
                    })
                else:
                    try:
                        env_data = json.loads(p.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError) as exc:
                        proof_viols.append({
                            "code": "PROOF_INVALID_JSON",
                            "file": str(proof_path),
                            "detail": f"Invalid Proof Envelope JSON: {exc}",
                        })
                        env_data = None
                    if env_data is not None:
                        ok_hash, hash_errors = verify_proof_envelope(env_data)
                        if not ok_hash:
                            for err in hash_errors:
                                proof_viols.append({"code": "PROOF_TAMPERED", "file": str(proof_path), "detail": err})
                        env_base = str(env_data.get("base_sha") or "")
                        env_head = str(env_data.get("head_sha") or "")
                        env_tree = str(env_data.get("tree_sha") or "")
                        if env_base != resolved_base:
                            proof_viols.append({
                                "code": "PROOF_BASE_MISMATCH",
                                "file": str(proof_path),
                                "detail": f"Proof base_sha {env_base[:12]} != {resolved_base[:12]}.",
                            })
                        if env_head != resolved_head:
                            proof_viols.append({
                                "code": "PROOF_HEAD_MISMATCH",
                                "file": str(proof_path),
                                "detail": f"Proof head_sha {env_head[:12]} != {resolved_head[:12]}.",
                            })
                        if env_tree != tree_sha:
                            proof_viols.append({
                                "code": "PROOF_TREE_MISMATCH",
                                "file": str(proof_path),
                                "detail": f"Proof tree_sha {env_tree[:12]} != {tree_sha[:12]}.",
                            })
                        author = str(env_data.get("author_dispatch_id") or "").strip()
                        verifier = str(env_data.get("verifier_dispatch_id") or "").strip()
                        if not author or not verifier:
                            proof_viols.append({
                                "code": "PROOF_MISSING_DISPATCH_IDS",
                                "file": str(proof_path),
                                "detail": "Proof requires non-empty author_dispatch_id and verifier_dispatch_id.",
                            })
                        elif author == verifier:
                            proof_viols.append({
                                "code": "PROOF_SELF_APPROVAL",
                                "file": str(proof_path),
                                "detail": f"Self-approval rejected: author_dispatch_id == verifier_dispatch_id ({author}).",
                            })
                        known_providers = list(providers) if providers is not None else _load_repo_providers(root)
                        author_prov = str(env_data.get("author_provider") or "").strip().lower()
                        verifier_prov = str(env_data.get("verifier_provider") or "").strip().lower()
                        if len(known_providers) >= 2 and author_prov and verifier_prov and author_prov == verifier_prov:
                            proof_viols.append({
                                "code": "PROOF_PROVIDER_CONFLICT",
                                "file": str(proof_path),
                                "detail": f"Multi-provider repo requires distinct verifier_provider ({verifier_prov} == {author_prov}).",
                            })
                        if not env_data.get("assertion_preserved", False):
                            proof_viols.append({
                                "code": "PROOF_ASSERTION_FAILED",
                                "file": str(proof_path),
                                "detail": "Proof reports assertion_preserved is false.",
                            })
                        if not env_data.get("spec_tests_intact", False):
                            proof_viols.append({
                                "code": "SPEC_TEST_MODIFIED",
                                "file": str(proof_path),
                                "detail": "Proof reports spec_tests_intact is false.",
                            })
                        if env_data.get("oracle_direct", False):
                            proof_viols.append({
                                "code": "PROOF_ORACLE_DIRECT_FORBIDDEN",
                                "file": str(proof_path),
                                "detail": f"Oracle-Direct envelope cannot satisfy risk tier '{risk}'.",
                            })
                        mut_status = _mutation_status(env_data.get("mutation"))
                        if mut_status in {"", "SKIP", "FAIL", "UNMEASURED"}:
                            proof_viols.append({
                                "code": "PROOF_MUTATION_UNMEASURED",
                                "file": str(proof_path),
                                "detail": f"Behavior-proven envelope requires measured passing mutation status, got {mut_status or 'MISSING'!r} (classified as unmeasured).",
                            })
                        r2g = env_data.get("red_to_green")
                        r2g_verified = isinstance(r2g, Mapping) and (r2g.get("verified") is True)
                        if not r2g_verified:
                            proof_viols.append({
                                "code": "PROOF_RED_TO_GREEN_UNVERIFIED",
                                "file": str(proof_path),
                                "detail": "Behavior-proven envelope requires red_to_green.verified == true (classified as unmeasured).",
                            })
                        proof_valid = ok_hash and not any(
                            v["code"].startswith("PROOF_")
                            or v["code"] == "SPEC_TEST_MODIFIED"
                            or v["code"] in {COLLISION_CODE, EMPTY_CODE, UNREADABLE_CODE}
                            for v in [*violations, *proof_viols]
                        )
                        proof_classification = "behavior_proven" if proof_valid else "unmeasured"
            return CheckOutcome(
                id="proof_envelope",
                status="pass" if not proof_viols else "fail",
                violations=tuple(proof_viols),
                evidence={"required": True, "valid": proof_valid, "classification": proof_classification},
            )

        outcomes = engine.run(
            engine="ci_verify",
            risk_tier=risk,
            handlers={
                "assertion_preservation": _assert_outcome,
                "invariants": _inv_outcome,
                "ratchet": _ratchet_outcome,
                "static_quality_gate": _sq_outcome,
                "public_signature_lock": lambda: run_public_signature_lock_outcome(snapshot),
                "proof_envelope": _proof_outcome,
            },
        )
        coverage = engine.coverage_map(outcomes)
        for o in outcomes:
            if o.id == "assertion_preservation":
                continue
            for v in o.violations:
                violations.append({
                    "code": str(v.get("code", "CHECK_FAILED")),
                    "file": str(v.get("file", ".")),
                    "detail": str(v.get("detail", "")),
                })

    artifact_invalid = any(
        v["code"] in {COLLISION_CODE, EMPTY_CODE, UNREADABLE_CODE} for v in violations
    )
    status = "fail" if violations else "pass"
    env = build_envelope(
        status=status,
        head=resolved_head,
        coverage=coverage,
        data={"risk": risk, "checks": [o.to_dict() for o in outcomes]},
        violations=violations,
    )
    return {
        **env,
        "risk": risk,
        "base_sha": resolved_base,
        "head_sha": resolved_head,
        "tree_sha": tree_sha,
        "assertion_preserved": assert_res["assertion_preserved"],
        "assertion_issues": assert_res["issues"],
        "policy": {"present": policy_present, "valid": policy_ok},
        "invariants": inv_summary,
        "ratchet": ratchet_summary,
        "static_quality": sq_summary,
        "proof_required": proof_checked,
        "proof_valid": (proof_valid if proof_checked else True) and not artifact_invalid,
        "proof_classification": proof_classification,
        "verifier_collection": collection,
        "violations": violations,
    }
