"""Unified gate engine executing canonical CheckSpecs across all RigLock engines."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from riglock.gate.contract import CheckOutcome, checks_for_engine
from riglock.gate.envelope import build_envelope as _build_envelope

CheckHandler = Callable[[], CheckOutcome]


class UnifiedGateEngine:
    """Executes canonical CheckSpecs consistently for git_gate, task_gate, and ci_verify."""

    def run(
        self,
        *,
        engine: str,
        risk_tier: str,
        handlers: Mapping[str, CheckHandler],
    ) -> list[CheckOutcome]:
        """Run every CheckSpec declared for ``engine`` and ``risk_tier``.

        Any declared check without a handler or that raises during execution is
        recorded with status ``"missing"`` — never silently omitted.
        """
        outcomes: list[CheckOutcome] = []
        for spec in checks_for_engine(engine, risk_tier):
            handler = handlers.get(spec.id)
            if handler is None:
                outcomes.append(
                    CheckOutcome(
                        id=spec.id,
                        status="missing",
                        violations=(
                            {
                                "code": "CHECK_MISSING",
                                "file": ".",
                                "detail": f"Check '{spec.id}' is required for {engine} ({risk_tier}) but did not run.",
                            },
                        ),
                        evidence={"engine": engine, "risk_tier": risk_tier},
                        cost_ms=0.0,
                    )
                )
                continue
            t0 = time.perf_counter()
            try:
                outcome = handler()
            except Exception as exc:
                elapsed = (time.perf_counter() - t0) * 1000.0
                outcomes.append(
                    CheckOutcome(
                        id=spec.id,
                        status="missing",
                        violations=(
                            {
                                "code": "CHECK_ERROR",
                                "file": ".",
                                "detail": f"Check '{spec.id}' raised an error: {exc}",
                            },
                        ),
                        evidence={"engine": engine, "error": str(exc)},
                        cost_ms=elapsed,
                    )
                )
                continue
            elapsed = (time.perf_counter() - t0) * 1000.0
            if outcome.cost_ms <= 0.0:
                outcome = CheckOutcome(
                    id=outcome.id,
                    status=outcome.status,
                    violations=outcome.violations,
                    evidence=outcome.evidence,
                    cost_ms=elapsed,
                )
            outcomes.append(outcome)
        return outcomes

    @staticmethod
    def coverage_map(outcomes: Sequence[CheckOutcome]) -> dict[str, str]:
        """Build ``{check_id: status}`` coverage dictionary from outcomes."""
        return {outcome.id: outcome.status for outcome in outcomes}

    @staticmethod
    def all_violations(outcomes: Sequence[CheckOutcome]) -> list[dict[str, Any]]:
        """Flatten all violation dictionaries across outcomes."""
        violations: list[dict[str, Any]] = []
        for outcome in outcomes:
            violations.extend(dict(v) for v in outcome.violations)
        return violations

    @staticmethod
    def overall_status(outcomes: Sequence[CheckOutcome], *, audit_required: bool = False) -> str:
        """Compute canonical envelope status from outcomes."""
        statuses = {o.status for o in outcomes}
        if "fail" in statuses or "missing" in statuses:
            return "fail"
        if audit_required:
            return "audit_required"
        return "pass"

    def build_envelope(
        self,
        *,
        outcomes: Sequence[CheckOutcome],
        head: str | None = None,
        status: str | None = None,
        data: Mapping[str, Any] | None = None,
        extra_violations: Sequence[Mapping[str, Any]] = (),
        audit_required: bool = False,
    ) -> dict[str, Any]:
        """Wrap execution outcomes into a canonical ``riglock-envelope-v1`` payload."""
        cov = self.coverage_map(outcomes)
        violations = [*extra_violations, *self.all_violations(outcomes)]
        final_status = status if status is not None else self.overall_status(outcomes, audit_required=audit_required)
        if final_status == "pass" and violations:
            final_status = "fail"
        merged_data = dict(data or {})
        merged_data.setdefault("checks", [o.to_dict() for o in outcomes])
        return _build_envelope(
            status=final_status,
            head=head,
            coverage=cov,
            data=merged_data,
            violations=violations,
        )


def run_assertion_preservation_outcome(target_root: Path, base_sha: str, head_sha: str) -> CheckOutcome:
    """Shared assertion preservation check outcome across all 3 engines."""
    from riglock.tasks.proof import check_assertion_preservation

    t0 = time.perf_counter()
    res = check_assertion_preservation(target_root, base_sha, head_sha)
    elapsed = (time.perf_counter() - t0) * 1000.0
    passed = bool(res.get("assertion_preserved", True))
    violations = tuple(
        {
            "code": "ASSERTION_NOT_PRESERVED",
            "rule_id": "ASSERTION_NOT_PRESERVED",
            "file": str(i.get("file", ".")),
            "line": 0,
            "detail": str(i.get("detail", "")),
            "reason": str(i.get("detail", "")),
            "fix_hint": "Restore removed or weakened test assertions.",
        }
        for i in (res.get("issues") or ())
    )
    return CheckOutcome(
        id="assertion_preservation",
        status="pass" if passed else "fail",
        violations=violations,
        evidence={"files_checked": res.get("files_checked", []), "assertion_preserved": passed},
        cost_ms=elapsed,
    )


def run_invariants_outcome(target_root: Path) -> CheckOutcome:
    """Shared invariants check outcome for all 3 engines."""
    from riglock.tasks.invariants import check_invariants

    t0 = time.perf_counter()
    res = check_invariants(target_root)
    elapsed = (time.perf_counter() - t0) * 1000.0
    if not res.get("present", False) and res.get("status") == "pass":
        return CheckOutcome(id="invariants", status="skipped", evidence={"present": False, "checked": 0}, cost_ms=elapsed)
    passed = res.get("status") == "pass"
    violations = tuple(
        {
            "code": "INVARIANT_VIOLATION",
            "rule_id": "INVARIANT_VIOLATION",
            "file": str(v.get("file", ".")),
            "line": int(v.get("line", 0) or 0),
            "detail": str(v.get("detail", "Invariant violation.")),
            "reason": str(v.get("detail", "Invariant violation.")),
            "fix_hint": f"Fix invariant '{v.get('id', 'invariant')}' violation in {v.get('file', '.')}.",
        }
        for v in (res.get("violations") or ())
    )
    return CheckOutcome(
        id="invariants",
        status="pass" if passed else "fail",
        violations=violations,
        evidence={"status": res.get("status"), "present": bool(res.get("present")), "checked": res.get("checked", 0)},
        cost_ms=elapsed,
    )


def run_ratchet_outcome(target_root: Path) -> CheckOutcome:
    """Shared ratchet check outcome for all 3 engines."""
    from riglock.tasks.ratchet import check_ratchet

    t0 = time.perf_counter()
    res = check_ratchet(target_root)
    elapsed = (time.perf_counter() - t0) * 1000.0
    if not res.get("present", False) and res.get("status") == "pass":
        return CheckOutcome(id="ratchet", status="skipped", evidence={"present": False}, cost_ms=elapsed)
    passed = res.get("status") == "pass"
    violations = tuple(
        {
            "code": str(v.get("rule_id", "RATCHET_REGRESSION")),
            "rule_id": str(v.get("rule_id", "RATCHET_REGRESSION")),
            "file": str(v.get("location", ".")),
            "line": 0,
            "detail": str(v.get("detail", "Ratchet regression.")),
            "reason": str(v.get("detail", "Ratchet regression.")),
            "fix_hint": "Resolve the architectural ratchet regression or update the baseline intentionally.",
        }
        for v in (res.get("violations") or ())
    )
    return CheckOutcome(
        id="ratchet",
        status="pass" if passed else "fail",
        violations=violations,
        evidence={"status": res.get("status"), "present": bool(res.get("present"))},
        cost_ms=elapsed,
    )


def run_public_signature_lock_outcome(target_root: Path) -> CheckOutcome:
    """Shared public signature lock check outcome across all 3 engines."""
    t0 = time.perf_counter()
    snapshot_path = target_root / ".project" / "SNAPSHOT.json"
    if not snapshot_path.is_file():
        return CheckOutcome(
            id="public_signature_lock",
            status="skipped",
            evidence={"present": False},
            cost_ms=(time.perf_counter() - t0) * 1000.0,
        )
    from riglock.tasks.spec_compiler import verify_public_signature_lock

    try:
        snapshot_obj = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return CheckOutcome(
            id="public_signature_lock",
            status="fail",
            violations=(
                {
                    "code": "SNAPSHOT_INVALID",
                    "rule_id": "SNAPSHOT_INVALID",
                    "file": ".project/SNAPSHOT.json",
                    "line": 0,
                    "detail": f"Invalid SNAPSHOT.json: {exc}",
                    "reason": f"Invalid SNAPSHOT.json: {exc}",
                    "fix_hint": "Re-run `riglock confirm` to regenerate a valid SNAPSHOT.json.",
                },
            ),
            evidence={"present": True, "error": str(exc)},
            cost_ms=(time.perf_counter() - t0) * 1000.0,
        )
    sig_res = verify_public_signature_lock(
        target_root, snapshot_obj if isinstance(snapshot_obj, Mapping) else {}
    )
    passed = sig_res.get("status") == "pass"
    violations = tuple(
        {
            "code": str(v.get("rule_id", "PUBLIC_SIGNATURE_DRIFT")),
            "rule_id": str(v.get("rule_id", "PUBLIC_SIGNATURE_DRIFT")),
            "file": str(v.get("file", ".")),
            "line": 0,
            "detail": str(v.get("reason", "Public signature drift.")),
            "reason": str(v.get("reason", "Public signature drift.")),
            "fix_hint": "Restore the locked public interface signature or re-confirm the contract.",
        }
        for v in (sig_res.get("violations") or ())
    )
    return CheckOutcome(
        id="public_signature_lock",
        status="pass" if passed else "fail",
        violations=violations,
        evidence={"present": True, "status": sig_res.get("status")},
        cost_ms=(time.perf_counter() - t0) * 1000.0,
    )
