"""Empirical ledger calibration and deterministic routing recommendations.

Reads HMAC-verified ledger.jsonl records only. Never fabricates dollar costs or
benchmarks: cost_per_verified_pr stays None (JSON null) unless real cost data
is recorded on verified merge records.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from riglock.tasks import ledger

_FAIL_STATES = frozenset({"strike_1", "strike_2", "strike_3", "failed", "blocked"})
_PASS_STATES = frozenset({"gated", "ready_to_merge", "merged", "pass"})


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _as_real_cost(row: dict[str, Any]) -> float | None:
    for key in ("cost_usd", "actual_cost_usd", "cost"):
        val = row.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
            return float(val)
    return None


def _is_first_pass_clean(events: list[dict[str, Any]]) -> bool | None:
    gate_events = [r for r in events if str(r.get("event") or "gate") == "gate"]
    if not gate_events:
        return None
    first = gate_events[0]
    verdict = str(first.get("verdict") or "").strip().lower()
    state = str(first.get("state") or "").strip().lower()
    strike = first.get("strike_level", 0)
    strike_val = strike if isinstance(strike, int) and not isinstance(strike, bool) else 0
    if strike_val > 0 or verdict in {"fail", "failed", "blocked", "error"} or state in _FAIL_STATES:
        return False
    if verdict == "pass" or state in _PASS_STATES:
        return True
    return None


def _safe_rate(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def calibrate_from_ledger(
    repo: str | Path = ".",
    *,
    state_root: str | Path | None = None,
    key_file: str | Path | None = None,
    cutoff: datetime | None = None,
    verify_hmac: bool = True,
) -> dict[str, Any]:
    """Compute empirical metrics grouped by (provider, role, risk) from verified ledger records."""
    repo_path = Path(repo).expanduser().resolve()
    verified_records = 0
    rejected_hmac = 0

    # Group events by task_id first so per-task outcomes are accurate.
    tasks: dict[str, list[dict[str, Any]]] = {}
    for row in ledger.iter_ledger_records(repo_path, root=state_root):
        if verify_hmac:
            try:
                ok = ledger.verify_ledger_record(row, key_file=key_file, repo_root=repo_path)
            except Exception:
                ok = False
            if not ok:
                rejected_hmac += 1
                continue
        if cutoff is not None:
            dt = _parse_utc(row.get("ts") or row.get("timestamp"))
            if dt is None or dt < cutoff:
                continue
        task_id = str(row.get("task_id") or "").strip()
        if not task_id:
            continue
        verified_records += 1
        tasks.setdefault(task_id, []).append(row)

    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    for _task_id, events in sorted(tasks.items()):
        # Sort chronologically when timestamps exist.
        events.sort(key=lambda r: str(r.get("ts") or ""))
        latest = events[-1]
        provider = str(latest.get("provider") or "unknown").strip() or "unknown"
        role = str(latest.get("role") or "unknown").strip() or "unknown"
        risk = str(latest.get("risk") or "unknown").strip() or "unknown"
        key = (provider, role, risk)
        bucket = buckets.setdefault(key, {
            "provider": provider,
            "role": role,
            "risk": risk,
            "tasks_total": 0,
            "first_pass_eligible": 0,
            "first_pass_hits": 0,
            "loop_tasks": 0,
            "audit_rescue_tasks": 0,
            "prompt_tokens": [],
            "verified_merges": 0,
            "cost_sum": 0.0,
            "cost_complete": True,
            "has_any_cost": False,
        })
        bucket["tasks_total"] += 1

        fp_clean = _is_first_pass_clean(events)
        if fp_clean is not None:
            bucket["first_pass_eligible"] += 1
            if fp_clean:
                bucket["first_pass_hits"] += 1

        if any(bool(r.get("same_error_loop")) for r in events):
            bucket["loop_tasks"] += 1

        if any(
            str(r.get("role") or "").upper() == "TIER_AUDIT"
            or (isinstance(r.get("strike_level"), int) and r.get("strike_level", 0) >= 2)
            for r in events
        ):
            bucket["audit_rescue_tasks"] += 1

        for r in events:
            if str(r.get("event") or "") == "prompt":
                tok = r.get("estimated_tokens")
                if isinstance(tok, int) and not isinstance(tok, bool) and tok >= 0:
                    bucket["prompt_tokens"].append(tok)

        merge_events = [
            r for r in events
            if str(r.get("event") or "") == "merge" or str(r.get("state") or "").lower() == "merged"
        ]
        if merge_events:
            m_row = merge_events[-1]
            # Count verified merge when independent HMAC binding verified or fast oracle-direct.
            is_verified = bool(m_row.get("hmac_verified")) or bool(m_row.get("oracle_direct"))
            if is_verified:
                bucket["verified_merges"] += 1
                real_cost = None
                for r in events:
                    c = _as_real_cost(r)
                    if c is not None:
                        real_cost = (real_cost or 0.0) + c
                if real_cost is None:
                    bucket["cost_complete"] = False
                else:
                    bucket["has_any_cost"] = True
                    bucket["cost_sum"] += real_cost

    groups: list[dict[str, Any]] = []
    recommendations: list[dict[str, Any]] = []
    total_verified_merges = 0
    total_cost_sum = 0.0
    all_costs_present = True
    any_cost_recorded = False

    for key in sorted(buckets):
        b = buckets[key]
        tasks_total = b["tasks_total"]
        first_pass_yield = _safe_rate(b["first_pass_hits"], b["first_pass_eligible"])
        loop_rate = _safe_rate(b["loop_tasks"], tasks_total)
        rescue_rate = _safe_rate(b["audit_rescue_tasks"], tasks_total)
        toks = b["prompt_tokens"]
        avg_tokens = round(sum(toks) / len(toks), 1) if toks else None
        merges = b["verified_merges"]
        total_verified_merges += merges

        if merges > 0 and b["has_any_cost"] and b["cost_complete"]:
            cost_per_pr: float | None = round(b["cost_sum"] / merges, 6)
            total_cost_sum += b["cost_sum"]
            any_cost_recorded = True
        else:
            cost_per_pr = None
            if merges > 0:
                all_costs_present = False

        entry = {
            "provider": b["provider"],
            "role": b["role"],
            "risk": b["risk"],
            "tasks_total": tasks_total,
            "first_pass_yield": first_pass_yield,
            "same_error_loop_rate": loop_rate,
            "audit_rescue_rate": rescue_rate,
            "avg_prompt_tokens": avg_tokens,
            "verified_merges": merges,
            "cost_per_verified_pr": cost_per_pr,
        }
        groups.append(entry)

        if loop_rate is not None and tasks_total >= 2 and loop_rate >= 0.35:
            recommendations.append({
                "action": "promote_risk_or_audit",
                "provider": b["provider"],
                "role": b["role"],
                "risk": b["risk"],
                "reason": (
                    f"High same-error loop rate ({loop_rate * 100:.1f}% across {tasks_total} tasks); "
                    "consider promoting this path to standard/high risk or routing earlier to TIER_AUDIT."
                ),
            })
        elif (
            b["risk"] == "fast"
            and tasks_total >= 3
            and first_pass_yield is not None
            and first_pass_yield >= 0.85
            and (loop_rate or 0.0) == 0.0
        ):
            recommendations.append({
                "action": "keep_fast_path",
                "provider": b["provider"],
                "role": b["role"],
                "risk": b["risk"],
                "reason": (
                    f"High first-pass yield ({first_pass_yield * 100:.1f}% across {tasks_total} tasks) "
                    "with zero same-error loops; fast path is empirically reliable."
                ),
            })

    overall_cost_per_pr = (
        round(total_cost_sum / total_verified_merges, 6)
        if (total_verified_merges > 0 and any_cost_recorded and all_costs_present)
        else None
    )

    return {
        "has_calibration_data": len(groups) > 0,
        "verified_records": verified_records,
        "rejected_hmac_records": rejected_hmac,
        "tasks_total": len(tasks),
        "verified_merges": total_verified_merges,
        "cost_per_verified_pr": overall_cost_per_pr,
        "groups": groups,
        "recommendations": recommendations,
    }
