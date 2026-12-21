"""Strike-to-rule promotion: turn a failure pattern into a ready-to-verify rule.

Two deterministic targets, both verified before anything is written:

- ``invariant``: writes ``.riglock/invariants/<id>.json`` whose red_example must
  trigger and whose green_example must pass (``riglock invariant verify``).
- ``custom-diff-rule``: appends a ``custom_diff_rules`` entry to
  ``.project/RISK_POLICY.json`` (``riglock promote`` / ``git_gate promote``).

Promotion is fail-closed: the regex/pattern is compiled before any example
derivation, globs must name concrete code/text files (never unbounded ``**/*``),
and the rule is self-verified against a real in-scope path AND a real
out-of-scope path using the same glob matcher the gates use.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

from riglock.harnesses import git_gate
from riglock.tasks import invariants

PROMOTE_SCHEMA = "riglock-promote-v1"
RULE_TYPE_BY_KIND = {"regex": "forbidden_regex", "import": "forbidden_import", "call": "forbidden_call"}
TARGETS = ("invariant", "custom-diff-rule")
CODE_GLOB_EXTENSIONS = (
    ".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".rs", ".go",
)
TEXT_GLOB_EXTENSIONS = CODE_GLOB_EXTENSIONS + (
    ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".sh", ".ps1",
)
OUT_OF_SCOPE_SAMPLES = (
    "docs/README.md", "README.md", "notes/out_of_scope.txt", "assets/out_of_scope.json",
)
_GREEN_CANDIDATES: dict[str, tuple[str, ...]] = {
    "forbidden_regex": ("value = 1\n", "# nothing forbidden here\n", "pass\n"),
    "forbidden_import": ("import os\n", "from pathlib import Path\n"),
    "forbidden_call": ("value = 1\n", "print('allowed')\n"),
}
_DOTTED_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


def _fail(code: str, error: str) -> dict[str, Any]:
    return {"status": "fail", "schema": PROMOTE_SCHEMA, "code": code, "error": error}


def _derive_red_example(rule_type: str, pattern: str, explicit: str, globs: list[str]) -> str:
    if explicit:
        return explicit
    if rule_type == "forbidden_import":
        js_only = not any(g.endswith((".py", ".pyi")) for g in globs) and any(
            g.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")) for g in globs
        )
        return f'import x from "{pattern}";\n' if js_only else f"import {pattern}\n"
    if rule_type == "forbidden_call":
        return f"{pattern}()\n"
    for candidate in (pattern, re.sub(r"\\(.)", r"\1", pattern)):
        if candidate and re.search(pattern, candidate):
            return candidate + "\n"
    return ""


def _derive_green_example(spec: dict[str, Any], explicit: str) -> str:
    if explicit:
        return explicit
    for candidate in _GREEN_CANDIDATES.get(str(spec["rule_type"]), ("value = 1\n",)):
        if not invariants.evaluate_source(spec, candidate, "<green_example>"):
            return candidate
    return ""


def _glob_suffix(glob: str) -> str:
    basename = glob.rsplit("/", 1)[-1]
    if "." not in basename:
        return ""
    tail = basename.rsplit(".", 1)[-1]
    if not tail or "*" in tail or "?" in tail:
        return ""
    return "." + tail.lower()


def _glob_validation_errors(globs: list[str], rule_kind: str) -> list[str]:
    """Reject unsafe or unbounded globs; AST rule kinds must target code files only."""
    code_only = rule_kind in ("import", "call")
    allowed = CODE_GLOB_EXTENSIONS if code_only else TEXT_GLOB_EXTENSIONS
    errors: list[str] = []
    for glob in globs:
        norm = glob.strip().replace("\\", "/")
        if norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm) or ".." in PurePosixPath(norm).parts:
            errors.append(f"glob {glob!r} must stay repository-relative without '..'")
            continue
        suffix = _glob_suffix(norm)
        if not suffix:
            errors.append(
                f"glob {glob!r} is unbounded: name a concrete file extension (e.g. src/**/*.py)"
            )
            continue
        if suffix not in allowed:
            scope = "code" if code_only else "code or text"
            errors.append(
                f"glob {glob!r} does not target {scope} files (allowed: {', '.join(allowed)})"
            )
    return errors


def _sample_path_for_glob(glob: str) -> str:
    """Derive a concrete repository path that matches ``glob``."""
    parts: list[str] = []
    for segment in glob.strip().replace("\\", "/").split("/"):
        if segment in ("", "."):
            continue
        if segment in ("**", "*"):
            continue
        parts.append(segment.replace("**", "sample").replace("*", "sample"))
    return "/".join(parts) or "sample"


def _verify_scope(spec: dict[str, Any], globs: list[str], red_example: str) -> dict[str, Any] | None:
    """Validate the rule against a real in-scope path and a real out-of-scope path."""
    in_scope_paths = [_sample_path_for_glob(glob) for glob in globs]
    in_scope = next(
        (path for path in in_scope_paths if any(git_gate.glob_match(path, g) for g in globs)), None,
    )
    if in_scope is None:
        return _fail("GLOB_SCOPE_UNVERIFIED", "Could not derive an in-scope sample path for the given globs.")
    if not invariants.evaluate_source(spec, red_example, in_scope):
        return _fail(
            "GLOB_SCOPE_UNVERIFIED",
            f"red_example did not trigger for the in-scope path {in_scope!r}.",
        )
    out_of_scope = next(
        (candidate for candidate in OUT_OF_SCOPE_SAMPLES
         if not any(git_gate.glob_match(candidate, g) for g in globs)),
        None,
    )
    if out_of_scope is None:
        return _fail(
            "GLOB_SCOPE_UNBOUNDED",
            "globs match every candidate path (including Markdown/text); narrow the scope to real code files.",
        )
    # The gates only evaluate a rule on files whose path matches its globs, so an
    # out-of-scope path must match none of them (checked above via glob_match).
    spec["scope_verified"] = {"in_scope": in_scope, "out_of_scope": out_of_scope}
    return None


def _validate_pattern(rule_kind: str, pattern: str) -> dict[str, Any] | None:
    if rule_kind == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            return _fail("INVALID_REGEX", f"Invalid regular expression: {exc}")
        return None
    if not _DOTTED_NAME_RE.match(pattern):
        return _fail(
            "INVALID_PATTERN",
            f"A {rule_kind} pattern must be a dotted identifier (e.g. os.system or requests.get).",
        )
    return None


def promote_failure_pattern(
    repo: str | Path,
    *,
    rule_id: str,
    pattern: str,
    path_globs: list[str],
    rule_kind: str = "regex",
    target: str = "invariant",
    description: str = "",
    reason: str = "",
    fix_hint: str = "",
    red_example: str = "",
    green_example: str = "",
    policy_path: str | Path | None = None,
) -> dict[str, Any]:
    """Promote one failure pattern into an invariant spec or a custom_diff_rules entry."""
    if rule_kind not in RULE_TYPE_BY_KIND:
        return _fail("RULE_KIND_INVALID", f"rule_kind must be one of {sorted(RULE_TYPE_BY_KIND)}.")
    if target not in TARGETS:
        return _fail("TARGET_INVALID", f"target must be one of {list(TARGETS)}.")
    if not pattern.strip():
        return _fail("INVALID_RULE", "pattern must be a non-empty string.")
    pattern_error = _validate_pattern(rule_kind, pattern)
    if pattern_error is not None:
        return pattern_error
    globs = [g.strip() for g in path_globs if isinstance(g, str) and g.strip()]
    if not globs:
        return _fail("INVALID_RULE", "At least one non-empty path glob is required.")
    glob_errors = _glob_validation_errors(globs, rule_kind)
    if glob_errors:
        return _fail("GLOB_INVALID", "; ".join(glob_errors))
    rule_type = RULE_TYPE_BY_KIND[rule_kind]
    description = description.strip() or f"Ban `{pattern}` promoted from a recorded failure pattern."
    fix_hint = fix_hint.strip() or f"Replace `{pattern}` usage with the approved alternative."
    reason = reason.strip() or description

    if target == "custom-diff-rule":
        if rule_type != "forbidden_regex":
            return _fail("RULE_KIND_INVALID", "custom_diff_rules only support regex patterns.")
        if len(globs) != 1:
            return _fail("INVALID_RULE", "custom_diff_rules promotion accepts exactly one path glob.")

    red = _derive_red_example(rule_type, pattern, red_example, globs)
    spec: dict[str, Any] = {
        "schema": invariants.SCHEMA,
        "id": rule_id,
        "description": description,
        "rule_type": rule_type,
        "pattern": pattern,
        "path_globs": globs,
        "red_example": red or "pattern-must-trigger-here\n",
        "green_example": green_example or "value = 1\n",
    }
    spec["green_example"] = _derive_green_example(spec, green_example)
    if not spec["green_example"]:
        return _fail("GREEN_EXAMPLE_REQUIRED", "Could not derive a non-triggering green_example; pass one explicitly.")
    scope_error = _verify_scope(spec, globs, spec["red_example"])
    if scope_error is not None:
        return scope_error
    spec.pop("scope_verified", None)

    if target == "invariant":
        result = invariants.add_invariant(repo, spec)
        if result.get("status") != "pass":
            return {
                **result,
                "schema": PROMOTE_SCHEMA,
                "target": target,
                "rule": spec,
                "self_verified": False,
            }
        return {
            "status": "pass",
            "schema": PROMOTE_SCHEMA,
            "target": target,
            "path": result["path"],
            "rule": spec,
            "self_verified": True,
        }

    root = Path(repo).expanduser().resolve()
    target_policy = Path(policy_path).expanduser().resolve() if policy_path else root / git_gate.POLICY
    try:
        if invariants.evaluate_source(spec, spec["red_example"], "<red_example>") == []:
            return _fail("RED_EXAMPLE_NOT_TRIGGERED", "red_example does not match the promoted regex.")
        if invariants.evaluate_source(spec, spec["green_example"], "<green_example>") != []:
            return _fail("GREEN_EXAMPLE_TRIGGERED", "green_example unexpectedly matches the promoted regex.")
        new_rule = git_gate.promote_custom_diff_rule(
            root, target_policy, rule_id=rule_id, glob=globs[0], regex=pattern, reason=reason, fix_hint=fix_hint,
        )
    except git_gate.GateError as exc:
        return {"status": "fail", "schema": PROMOTE_SCHEMA, "code": "PROMOTE_REJECTED", "error": str(exc)}
    return {
        "status": "pass",
        "schema": PROMOTE_SCHEMA,
        "target": target,
        "path": str(target_policy),
        "rule": new_rule,
        "self_verified": True,
    }


def render_promote_text(payload: dict[str, Any]) -> str:
    """Human-readable summary for the promote CLI."""
    lines = [f"promote: {payload.get('status')} ({payload.get('schema', PROMOTE_SCHEMA)})"]
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    if payload.get("target"):
        lines.append(f"target: {payload['target']}")
    if payload.get("path"):
        lines.append(f"rule: {payload['path']}")
    rule_id = (payload.get("rule") or {}).get("id")
    if rule_id:
        lines.append(f"id: {rule_id}")
    return "\n".join(lines) + "\n"
