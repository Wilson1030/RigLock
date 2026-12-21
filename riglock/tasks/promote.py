"""Strike-to-rule promotion: turn a failure pattern into a ready-to-verify rule.

Two deterministic targets, both verified before anything is written:

- ``invariant``: writes ``.riglock/invariants/<id>.json`` whose red_example must
  trigger and whose green_example must pass (``riglock invariant verify``).
- ``custom-diff-rule``: appends a ``custom_diff_rules`` entry to
  ``.project/RISK_POLICY.json`` (``riglock promote`` / ``git_gate promote``).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from riglock.harnesses import git_gate
from riglock.tasks import invariants

PROMOTE_SCHEMA = "riglock-promote-v1"
RULE_TYPE_BY_KIND = {"regex": "forbidden_regex", "import": "forbidden_import", "call": "forbidden_call"}
TARGETS = ("invariant", "custom-diff-rule")
_GREEN_CANDIDATES: dict[str, tuple[str, ...]] = {
    "forbidden_regex": ("value = 1\n", "# nothing forbidden here\n", "pass\n"),
    "forbidden_import": ("import os\n", "from pathlib import Path\n"),
    "forbidden_call": ("value = 1\n", "print('allowed')\n"),
}


def _derive_red_example(rule_type: str, pattern: str, explicit: str) -> str:
    if explicit:
        return explicit
    if rule_type == "forbidden_import":
        return f"import {pattern}\n"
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


def _fail(code: str, error: str) -> dict[str, Any]:
    return {"status": "fail", "schema": PROMOTE_SCHEMA, "code": code, "error": error}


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
    globs = [g.strip() for g in path_globs if isinstance(g, str) and g.strip()]
    if not globs:
        return _fail("INVALID_RULE", "At least one non-empty path glob is required.")
    rule_type = RULE_TYPE_BY_KIND[rule_kind]
    description = description.strip() or f"Ban `{pattern}` promoted from a recorded failure pattern."
    fix_hint = fix_hint.strip() or f"Replace `{pattern}` usage with the approved alternative."
    reason = reason.strip() or description

    if target == "custom-diff-rule":
        if rule_type != "forbidden_regex":
            return _fail("RULE_KIND_INVALID", "custom_diff_rules only support regex patterns.")
        if len(globs) != 1:
            return _fail("INVALID_RULE", "custom_diff_rules promotion accepts exactly one path glob.")

    red = _derive_red_example(rule_type, pattern, red_example)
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
