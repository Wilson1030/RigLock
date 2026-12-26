"""Canonical gate check contract and single registry across all RigLock engines."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

VALID_ENGINES: frozenset[str] = frozenset({"git_gate", "task_gate", "ci_verify"})
VALID_RISK_TIERS: frozenset[str] = frozenset({"fast", "standard", "high"})
VALID_COVERAGE_STATUSES: frozenset[str] = frozenset({"pass", "fail", "skipped", "missing"})


@dataclass(frozen=True)
class CheckSpec:
    """Immutable specification of a single verification check."""

    id: str
    engine_scope: frozenset[str]
    required_at: frozenset[str]
    cost_class: str
    evidence_kind: str


@dataclass(frozen=True)
class CheckOutcome:
    """Immutable execution result produced by running a CheckSpec."""

    id: str
    status: str
    violations: tuple[dict[str, Any], ...] = ()
    evidence: dict[str, Any] | None = None
    cost_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "violations": list(self.violations),
            "evidence": dict(self.evidence or {}),
            "cost_ms": round(float(self.cost_ms), 3),
        }


ALL_ENGINES: frozenset[str] = frozenset({"git_gate", "task_gate", "ci_verify"})
LOCAL_ENGINES: frozenset[str] = frozenset({"git_gate", "task_gate"})
ALL_TIERS: frozenset[str] = frozenset({"fast", "standard", "high"})
ELEVATED_TIERS: frozenset[str] = frozenset({"standard", "high"})

CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        id="assertion_preservation",
        engine_scope=ALL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_ast",
        evidence_kind="ast",
    ),
    CheckSpec(
        id="invariants",
        engine_scope=ALL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_ast",
        evidence_kind="ast",
    ),
    CheckSpec(
        id="ratchet",
        engine_scope=ALL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_ast",
        evidence_kind="ast",
    ),
    CheckSpec(
        id="static_quality_gate",
        engine_scope=ALL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_ast",
        evidence_kind="ast",
    ),
    CheckSpec(
        id="public_signature_lock",
        engine_scope=ALL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_ast",
        evidence_kind="signature",
    ),
    CheckSpec(
        id="tree_stability",
        engine_scope=LOCAL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_fast",
        evidence_kind="tree",
    ),
    CheckSpec(
        id="verify_commands",
        engine_scope=LOCAL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_exec",
        evidence_kind="command",
    ),
    CheckSpec(
        id="mutation_probe",
        engine_scope=LOCAL_ENGINES,
        required_at=ELEVATED_TIERS,
        cost_class="local_heavy",
        evidence_kind="mutation",
    ),
    CheckSpec(
        id="hmac_verification",
        engine_scope=LOCAL_ENGINES,
        required_at=ALL_TIERS,
        cost_class="local_fast",
        evidence_kind="hmac",
    ),
    CheckSpec(
        id="proof_envelope",
        engine_scope=frozenset({"ci_verify"}),
        required_at=ELEVATED_TIERS,
        cost_class="local_fast",
        evidence_kind="proof",
    ),
)


def checks_for_engine(engine: str, risk_tier: str | None = None) -> tuple[CheckSpec, ...]:
    """Return canonical CheckSpecs scoped to ``engine`` (optionally filtered by ``risk_tier``)."""
    specs = [spec for spec in CHECKS if engine in spec.engine_scope]
    if risk_tier is not None:
        tier = str(risk_tier).strip().lower()
        specs = [spec for spec in specs if tier in spec.required_at]
    return tuple(specs)
