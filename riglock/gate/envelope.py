"""Canonical ``riglock-envelope-v1`` JSON envelope and standardized CLI exit codes."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from riglock.gate.contract import VALID_COVERAGE_STATUSES

ENVELOPE_SCHEMA = "riglock-envelope-v1"

EXIT_PASS = 0
EXIT_ERROR = 1
EXIT_FAIL = 2
EXIT_AUDIT_REQUIRED = 3

VALID_STATUSES: frozenset[str] = frozenset({"pass", "fail", "blocked", "audit_required", "error"})
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def normalize_status(status: str) -> str:
    """Normalize legacy status tokens (e.g., 'ok', 'PASS') into canonical envelope status values."""
    raw = str(status or "").strip().lower()
    if raw in {"ok", "pass", "passed", "green"}:
        return "pass"
    if raw in {"fail", "failed", "red"}:
        return "fail"
    if raw in {"blocked", "block", "halted"}:
        return "blocked"
    if raw in {"audit_required", "audit"}:
        return "audit_required"
    return "error"


def exit_code_for_status(status: str) -> int:
    """Map canonical status to standardized exit code: 0=pass, 1=error, 2=fail/blocked, 3=audit_required."""
    norm = normalize_status(status)
    if norm == "pass":
        return EXIT_PASS
    if norm in {"fail", "blocked"}:
        return EXIT_FAIL
    if norm == "audit_required":
        return EXIT_AUDIT_REQUIRED
    return EXIT_ERROR


def _normalize_head(head: str | None) -> str | None:
    if not head:
        return None
    candidate = str(head).strip().lower()
    if _SHA40_RE.match(candidate):
        return candidate
    return None


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_envelope(
    *,
    status: str,
    head: str | None = None,
    coverage: Mapping[str, str] | None = None,
    data: Mapping[str, Any] | None = None,
    violations: Sequence[Mapping[str, Any]] = (),
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Construct a canonical ``riglock-envelope-v1`` dictionary."""
    norm_coverage: dict[str, str] = {}
    for key, val in (coverage or {}).items():
        norm_val = str(val).strip().lower()
        norm_coverage[str(key)] = norm_val if norm_val in VALID_COVERAGE_STATUSES else "missing"
    return {
        "schema_version": ENVELOPE_SCHEMA,
        "status": normalize_status(status),
        "head": _normalize_head(head),
        "timestamp": str(timestamp) if timestamp else _utc_timestamp(),
        "coverage": norm_coverage,
        "data": dict(data or {}),
        "violations": [dict(v) for v in violations],
    }


def is_envelope(payload: object) -> bool:
    """Return True if ``payload`` declares ``schema_version == 'riglock-envelope-v1'``."""
    return isinstance(payload, dict) and payload.get("schema_version") == ENVELOPE_SCHEMA


def validate_envelope(payload: object) -> list[str]:
    """Return a list of schema errors for ``payload`` (empty list when valid)."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["Envelope must be a JSON object."]
    if payload.get("schema_version") != ENVELOPE_SCHEMA:
        errors.append(f"Expected schema_version {ENVELOPE_SCHEMA!r}, got {payload.get('schema_version')!r}.")
    status = payload.get("status")
    if status not in VALID_STATUSES:
        errors.append(f"Invalid status {status!r}; expected one of {sorted(VALID_STATUSES)}.")
    head = payload.get("head")
    if head is not None and (not isinstance(head, str) or not _SHA40_RE.match(head)):
        errors.append(f"Invalid head {head!r}; expected 40-char lowercase hex sha or null.")
    ts = payload.get("timestamp")
    if not isinstance(ts, str) or not ts.strip():
        errors.append("Field 'timestamp' must be a non-empty ISO-8601 UTC string.")
    cov = payload.get("coverage")
    if not isinstance(cov, dict):
        errors.append("Field 'coverage' must be a JSON object.")
    else:
        for k, v in cov.items():
            if v not in VALID_COVERAGE_STATUSES:
                errors.append(f"Invalid coverage status {v!r} for check {k!r}.")
    if not isinstance(payload.get("data"), dict):
        errors.append("Field 'data' must be a JSON object.")
    if not isinstance(payload.get("violations"), list):
        errors.append("Field 'violations' must be a JSON array.")
    return errors
