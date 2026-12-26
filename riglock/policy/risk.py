"""Single canonical risk classifier and policy loading helpers."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from riglock.policy.env import scrubbed_env

POLICY_REL = ".project/RISK_POLICY.json"
VERIFY_REL = ".project/VERIFY_COMMANDS.json"
FEATURE_MAP_REL = ".project/FEATURE_MAP.json"

HARD_PROTECTED_POLICY_PATHS: tuple[str, ...] = (POLICY_REL, "RISK_POLICY.json", VERIFY_REL)
HARD_POLICY_FILES: frozenset[str] = frozenset(
    {POLICY_REL, VERIFY_REL, "RISK_POLICY.json", "VERIFY_COMMANDS.json"}
)

RISK_RANK: dict[str, int] = {"fast": 0, "standard": 1, "high": 2}
DEFAULT_RISK_TIER = "standard"

TESTS: list[str] = ["test_*.py", "tests/**", "scripts/verify_*.py", "verify_*.py"]

DEFAULT_POLICY: dict[str, Any] = {
    "max_files_changed": 5,
    "max_lines_changed": 150,
    "allow_new_tests_in_fast_path": True,
    "allow_existing_test_modification": False,
    "test_paths": TESTS,
    "protected_paths": ["db.py", "engine.py", "mcp_*.py", "tool_logic.py", POLICY_REL, VERIFY_REL],
    "custom_diff_rules": [],
}

DEFAULT_VERIFY: dict[str, Any] = {
    "commands": [
        {
            "name": "ast",
            "cmd": (
                '{PYTHON} -c "import ast,glob;'
                "[ast.parse(open(f,encoding='utf-8').read()) for f in glob.glob('*.py')];"
                "print('AST_OK')\""
            ),
        }
    ]
}


class PolicyLoadError(RuntimeError):
    """Structured error raised when pinned git policy JSON cannot be loaded or parsed."""

    def __init__(self, rule_id: str, file: str, line: int, message: str, fix_hint: str) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.file = file
        self.line = line
        self.fix_hint = fix_hint


def normalize_posix_path(path: str) -> str:
    """Normalize Windows/relative paths and globs to clean POSIX form."""
    norm = re.sub(r"/+", "/", path.replace("\\", "/").strip())
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting recursive '**' segments."""
    pat = normalize_posix_path(pattern)
    parts: list[str] = ["^"]
    i, n = 0, len(pat)
    while i < n:
        if pat[i:i + 3] == "**/":
            parts.append("(?:[^/]+/)*")
            i += 3
        elif pat[i:i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pat[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pat[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def glob_match(path: str, pattern: str) -> bool:
    """Match a path against a POSIX glob pattern with '**' recursion support."""
    return bool(glob_to_regex(pattern).match(normalize_posix_path(path)))


class _CyclomaticVisitor(ast.NodeVisitor):
    """AST visitor computing McCabe complexity for one function without descending into nested defs."""

    def __init__(self, root: ast.AST) -> None:
        self.root = root
        self.score = 1

    def _visit_def(self, node: ast.AST) -> None:
        if node is self.root:
            self.generic_visit(node)

    visit_FunctionDef = _visit_def
    visit_AsyncFunctionDef = _visit_def
    visit_ClassDef = _visit_def

    def _inc(self, node: ast.AST) -> None:
        self.score += 1
        self.generic_visit(node)

    visit_If = _inc
    visit_While = _inc
    visit_For = _inc
    visit_AsyncFor = _inc
    visit_ExceptHandler = _inc
    visit_With = _inc
    visit_AsyncWith = _inc
    visit_IfExp = _inc
    visit_Assert = _inc
    visit_match_case = _inc

    def visit_comprehension(self, node: ast.comprehension) -> None:
        self.score += 1 + len(node.ifs)
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        self.score += max(0, len(node.values) - 1)
        self.generic_visit(node)


def cyclomatic_complexity(func_node: ast.AST) -> int:
    """Compute McCabe cyclomatic complexity for a single function body."""
    visitor = _CyclomaticVisitor(func_node)
    visitor.visit(func_node)
    return visitor.score


def _segments_overlap(left: str, right: str) -> bool:
    """Return True when two /-separated glob patterns can match at least one common path."""
    literals = {c for c in left + right if c not in "*?"}
    other = "\0"
    while other in literals:
        other += "\0"
    alphabet = sorted(literals | {other})

    def closure(pattern: str, states: set[int]) -> frozenset[int]:
        out, stack = set(states), list(states)
        while stack:
            idx = stack.pop()
            if idx < len(pattern) and pattern[idx] == "*" and idx + 1 not in out:
                out.add(idx + 1)
                stack.append(idx + 1)
        return frozenset(out)

    def step(pattern: str, states: frozenset[int], char: str) -> frozenset[int]:
        nxt: set[int] = set()
        for idx in states:
            if idx >= len(pattern):
                continue
            token = pattern[idx]
            if token == "*":
                nxt.add(idx)
            elif token == "?" or token == char:
                nxt.add(idx + 1)
        return closure(pattern, nxt)

    start = (closure(left, {0}), closure(right, {0}))
    seen, stack = {start}, [start]
    while stack:
        a_states, b_states = stack.pop()
        if len(left) in a_states and len(right) in b_states:
            return True
        for char in alphabet:
            na, nb = step(left, a_states, char), step(right, b_states, char)
            if na and nb and (na, nb) not in seen:
                seen.add((na, nb))
                stack.append((na, nb))
    return False


def _glob_paths_overlap(left: str, right: str) -> bool:
    a_parts, b_parts = left.split("/"), right.split("/")
    memo: dict[tuple[int, int], bool] = {}

    def walk(i: int, j: int) -> bool:
        key = (i, j)
        if key in memo:
            return memo[key]
        if i == len(a_parts) and j == len(b_parts):
            result = True
        elif i < len(a_parts) and a_parts[i] == "**":
            result = walk(i + 1, j) or (j < len(b_parts) and walk(i, j + 1))
        elif j < len(b_parts) and b_parts[j] == "**":
            result = walk(i, j + 1) or (i < len(a_parts) and walk(i + 1, j))
        elif i < len(a_parts) and j < len(b_parts):
            result = _segments_overlap(a_parts[i], b_parts[j]) and walk(i + 1, j + 1)
        else:
            result = False
        memo[key] = result
        return result

    return walk(0, 0)


def paths_overlap(left: str, right: str) -> bool:
    """Return True if two repo-relative paths or glob patterns can match a common file."""
    a_norm = normalize_posix_path(str(left))
    b_norm = normalize_posix_path(str(right))
    a = a_norm.casefold() if os.name == "nt" else a_norm
    b = b_norm.casefold() if os.name == "nt" else b_norm
    if a == b:
        return True
    if a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/"):
        return True
    try:
        if glob_match(a, b) or glob_match(b, a):
            return True
    except Exception:
        pass
    return _glob_paths_overlap(a, b)


def _git_run(repo: Path, *args: str, env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    effective_env = dict(env) if env is not None else scrubbed_env()
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=effective_env,
    )


def numstat_totals(
    repo_or_wt: Path,
    diff_range: str,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[int, int]:
    """Compute (lines_added, lines_deleted) from ``git diff --numstat``."""
    proc = _git_run(repo_or_wt, "diff", "--numstat", diff_range, env=env)
    added = deleted = 0
    if proc.returncode == 0:
        for row in proc.stdout.splitlines():
            parts = row.split("\t")
            if len(parts) >= 2:
                if parts[0].isdigit():
                    added += int(parts[0])
                if parts[1].isdigit():
                    deleted += int(parts[1])
    return added, deleted


def read_git_json(
    repo: Path,
    rel: str,
    revision: str = "main",
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Load a JSON object strictly from a Git revision (never the working tree)."""
    proc = _git_run(repo, "show", f"{revision}:{rel}", env=env)
    if proc.returncode != 0:
        raise PolicyLoadError(
            "POLICY_MISSING_ON_MAIN",
            rel,
            0,
            f"{rel} not found on {revision} (policy must live on {revision})",
            f"Commit {rel} on {revision} before running the gate.",
        )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise PolicyLoadError(
            "POLICY_INVALID",
            rel,
            exc.lineno,
            f"{rel} on {revision} contains invalid JSON: {exc.msg}",
            f"Fix JSON syntax errors in {rel} on {revision}.",
        ) from exc
    if not isinstance(data, dict):
        raise PolicyLoadError(
            "POLICY_INVALID",
            rel,
            0,
            f"{rel} on {revision} must be a JSON object",
            f"Make {rel} a JSON object.",
        )
    return data


def load_policy_bundle(
    repo: Path,
    revision: str = "main",
    *,
    pinned_commands: Sequence[Mapping[str, Any]] | None = None,
    pinned_base_sha: str = "",
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Load merged risk policy and verification commands from a pinned revision or snapshot."""
    try:
        policy = {**DEFAULT_POLICY, **read_git_json(repo, POLICY_REL, revision, env=env)}
    except PolicyLoadError:
        policy = dict(DEFAULT_POLICY)
    if pinned_commands and pinned_base_sha == revision:
        return policy, [dict(item) for item in pinned_commands if isinstance(item, Mapping)]
    try:
        raw_commands = read_git_json(repo, VERIFY_REL, revision, env=env).get("commands", [])
    except PolicyLoadError:
        raw_commands = []
    if not isinstance(raw_commands, list) or not raw_commands:
        raw_commands = list(DEFAULT_VERIFY["commands"])
    return policy, [dict(item) for item in raw_commands if isinstance(item, Mapping)]


def main_feature_risk(
    repo: Path,
    feature_id: str,
    revision: str = "main",
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Read declared feature risk_tier from pinned FEATURE_MAP.json, or empty string."""
    if not feature_id:
        return ""
    proc = _git_run(repo, "show", f"{revision}:{FEATURE_MAP_REL}", env=env)
    if proc.returncode != 0:
        return ""
    try:
        fmap = json.loads(proc.stdout)
        return str(fmap.get("features", {}).get(feature_id, {}).get("risk_tier", "")).lower()
    except (ValueError, AttributeError):
        return ""


def is_protected_decision(decision: Mapping[str, Any] | None) -> bool:
    """Return True if a diff decision touches protected paths, policy files, or existing tests."""
    if not isinstance(decision, Mapping):
        return False
    files = {normalize_posix_path(str(f)) for f in (decision.get("changed_files") or ())}
    return bool(
        decision.get("protected_hits")
        or decision.get("policy_touched")
        or decision.get("tests_edited")
        or (files & HARD_POLICY_FILES)
    )


def classify_risk(
    decision: Mapping[str, Any] | None = None,
    *,
    policy: Mapping[str, Any] | None = None,
    mode: str = "",
    feature_risk: str = "",
    requested_risk: str = "",
    override_risk: str = "",
    assertion_preserved: bool = True,
) -> str:
    """Compute canonical risk tier without monotonic stickiness; defaults fail-closed to 'standard'."""
    candidates: list[str] = []
    if not assertion_preserved:
        candidates.append("high")
    elif isinstance(decision, Mapping):
        if is_protected_decision(decision):
            candidates.append("high")
        elif decision.get("reasons"):
            candidates.append("standard")
        else:
            candidates.append("fast")

    for raw in (
        mode,
        (policy or {}).get("risk_tier", "") if isinstance(policy, Mapping) else "",
        feature_risk,
        requested_risk,
        override_risk,
    ):
        norm = str(raw or "").strip().lower()
        if norm in RISK_RANK:
            candidates.append(norm)

    valid = [c for c in candidates if c in RISK_RANK]
    if not valid:
        return DEFAULT_RISK_TIER
    return max(valid, key=lambda c: RISK_RANK[c])
