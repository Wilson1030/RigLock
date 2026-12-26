"""Unified gate contract, envelope schema, and cross-engine executor."""

from riglock.gate.contract import CHECKS, CheckOutcome, CheckSpec, checks_for_engine
from riglock.gate.engine import UnifiedGateEngine
from riglock.gate.envelope import (
    ENVELOPE_SCHEMA,
    EXIT_AUDIT_REQUIRED,
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_PASS,
    build_envelope,
    exit_code_for_status,
    is_envelope,
    normalize_status,
    validate_envelope,
)

__all__ = [
    "CHECKS",
    "ENVELOPE_SCHEMA",
    "EXIT_AUDIT_REQUIRED",
    "EXIT_ERROR",
    "EXIT_FAIL",
    "EXIT_PASS",
    "CheckOutcome",
    "CheckSpec",
    "UnifiedGateEngine",
    "build_envelope",
    "checks_for_engine",
    "exit_code_for_status",
    "is_envelope",
    "normalize_status",
    "validate_envelope",
]
