#!/usr/bin/env python3
"""PED v5.1 0-Token Real Usage Accountant (pure Python).

Parses real provider session logs (~/.pi/agent/sessions JSONL and ~/.codex
JSONL, plus --log-dir / --session-file overrides for deterministic offline
tests) and aggregates tokens_in, tokens_out, cache_read_tokens, turns,
provider, estimated_cost, and source_files_scanned.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone  # CHANGED: Compare parsed UTC timestamps.
from pathlib import Path
from typing import Any


def default_log_dirs() -> list[Path]:
    """Return existing default Pi and Codex session log directories."""
    home = Path.home()
    candidates = [
        home / ".pi" / "agent" / "sessions",
        home / ".codex" / "sessions",
    ]
    if not candidates[1].exists() and (home / ".codex").exists():
        candidates[1] = home / ".codex"
    return [p for p in candidates if p.exists()]


def _iter_jsonl_files(log_dirs: list[Path], session_files: list[Path]) -> list[Path]:
    seen: set[Path] = set()
    files: list[Path] = []
    for sf in session_files:
        resolved = sf.resolve()
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            files.append(resolved)
    for d in log_dirs:
        if not d.exists():
            continue
        if d.is_file():
            resolved = d.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(resolved)
            continue
        for p in sorted(d.rglob("*.jsonl")):
            if not p.is_file() or p.name == "ledger.jsonl":
                continue
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(resolved)
    return files


# CHANGED: Normalize offset timestamps and interpret offset-free values as UTC.
def _parse_utc_timestamp(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        return stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def _parse_session_file(path: Path, since: str | None = None) -> dict[str, Any]:
    cutoff = _parse_utc_timestamp(since) if since else None  # CHANGED
    tokens_in = 0
    tokens_out = 0
    cache_read = 0
    turns = 0
    cost_total = 0.0
    has_cost = False
    providers: set[str] = set()

    codex_assistant_turns = 0
    codex_turn_ids: set[str] = set()  # CHANGED: Deduplicate explicit turn markers.
    codex_task_starts = 0
    codex_turn_contexts = 0
    codex_unique_tc_turns = 0
    codex_seen_totals: set[tuple[int, int, int]] = set()
    codex_pre_since_total: dict[str, Any] | None = None
    codex_latest_total: dict[str, Any] | None = None
    codex_last_in = 0
    codex_last_out = 0
    codex_last_cache = 0
    codex_has_in_window = False
    is_codex = path.name.startswith("rollout-")

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        ev_type = obj.get("type")
        if ev_type in {"session_meta", "turn_context", "response_item", "event_msg"}:
            is_codex = True

        if cutoff is not None:
            ts = obj.get("timestamp")
            try:
                record_time = _parse_utc_timestamp(ts) if isinstance(ts, str) and ts else None
            except ValueError:
                record_time = None
            if record_time is not None and record_time < cutoff:
                if ev_type == "event_msg" and isinstance(obj.get("payload"), dict):
                    p_pre = obj["payload"]
                    if p_pre.get("type") == "token_count":
                        info_pre = p_pre.get("info") if isinstance(p_pre.get("info"), dict) else {}
                        tot_pre = info_pre.get("total_token_usage")
                        if isinstance(tot_pre, dict):
                            codex_pre_since_total = tot_pre
                continue

        # 1. Codex turn markers & token_count events
        # CHANGED: Turn IDs can appear on the record or its payload.
        if is_codex:
            turn_id = obj.get("turn_id")
            turn_payload = obj.get("payload")
            if not turn_id and isinstance(turn_payload, dict):
                turn_id = turn_payload.get("turn_id")
            if isinstance(turn_id, str) and turn_id:
                codex_turn_ids.add(turn_id)
        if ev_type == "response_item" and isinstance(obj.get("payload"), dict):
            rp = obj["payload"]
            if rp.get("type") == "message" and rp.get("role") == "assistant":
                codex_assistant_turns += 1
        elif ev_type == "turn_context":
            codex_turn_contexts += 1
        elif ev_type == "event_msg" and isinstance(obj.get("payload"), dict):
            payload = obj["payload"]
            if payload.get("type") == "task_started":
                codex_task_starts += 1
            if payload.get("type") == "token_count":
                providers.add("codex")
                codex_has_in_window = True
                info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
                total_u = info.get("total_token_usage")
                last_u = info.get("last_token_usage")
                if isinstance(total_u, dict):
                    codex_latest_total = total_u
                    sig = (
                        int(total_u.get("input_tokens", 0) or 0),
                        int(total_u.get("output_tokens", 0) or 0),
                        int(total_u.get("cached_input_tokens", total_u.get("cache_read_input_tokens", 0)) or 0),
                    )
                    if sig not in codex_seen_totals:
                        codex_seen_totals.add(sig)
                        codex_unique_tc_turns += 1
                else:
                    codex_unique_tc_turns += 1
                if isinstance(last_u, dict):
                    codex_last_in += int(last_u.get("input_tokens", 0) or 0)
                    codex_last_out += int(last_u.get("output_tokens", 0) or 0)
                    codex_last_cache += int(
                        last_u.get("cached_input_tokens", last_u.get("cache_read_input_tokens", 0)) or 0
                    )
                for c_key in ("estimated_cost", "cost"):
                    c_val = payload.get(c_key, info.get(c_key))
                    if isinstance(c_val, (int, float)):
                        cost_total += float(c_val)
                        has_cost = True
                continue

        # 2. Pi (or generic assistant message) usage objects
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
        usage = msg.get("usage") if isinstance(msg, dict) else None
        if isinstance(usage, dict) and any(
            k in usage for k in ("input", "output", "cacheRead", "input_tokens", "output_tokens")
        ):
            prov = msg.get("provider") or obj.get("provider") or ("codex" if is_codex else "pi")
            providers.add(str(prov))
            tokens_in += int(usage.get("input", usage.get("input_tokens", 0)) or 0)
            tokens_out += int(usage.get("output", usage.get("output_tokens", 0)) or 0)
            cache_read += int(
                usage.get("cacheRead", usage.get("cached_input_tokens", usage.get("cache_read_input_tokens", 0))) or 0
            )
            turns += 1
            cost_obj = usage.get("cost")
            if isinstance(cost_obj, dict) and cost_obj.get("total") is not None:
                cost_total += float(cost_obj["total"])
                has_cost = True
            elif isinstance(cost_obj, (int, float)):
                cost_total += float(cost_obj)
                has_cost = True

    if codex_has_in_window:
        if codex_latest_total is not None:
            base_in = int(codex_pre_since_total.get("input_tokens", 0) or 0) if codex_pre_since_total else 0
            base_out = int(codex_pre_since_total.get("output_tokens", 0) or 0) if codex_pre_since_total else 0
            base_cache = (
                int(
                    codex_pre_since_total.get(
                        "cached_input_tokens", codex_pre_since_total.get("cache_read_input_tokens", 0)
                    )
                    or 0
                )
                if codex_pre_since_total
                else 0
            )
            tokens_in += max(0, int(codex_latest_total.get("input_tokens", 0) or 0) - base_in)
            tokens_out += max(0, int(codex_latest_total.get("output_tokens", 0) or 0) - base_out)
            cache_read += max(
                0,
                int(
                    codex_latest_total.get(
                        "cached_input_tokens", codex_latest_total.get("cache_read_input_tokens", 0)
                    )
                    or 0
                )
                - base_cache,
            )
        else:
            tokens_in += codex_last_in
            tokens_out += codex_last_out
            cache_read += codex_last_cache
        # CHANGED: Prefer explicit markers when commentary adds assistant messages.
        turns += (
            len(codex_turn_ids)
            or codex_task_starts
            or codex_turn_contexts
            or codex_assistant_turns
            or codex_unique_tc_turns
        )

    return {
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cache_read_tokens": cache_read,
        "turns": turns,
        "providers": providers,
        "estimated_cost": cost_total if has_cost else None,
        "counted": turns > 0,
    }


def account_session_logs(
    log_dirs: list[Path] | None = None,
    session_files: list[Path] | None = None,
    provider: str = "all",
    since: str | None = None,
) -> dict[str, Any]:
    """Aggregate real token and cache usage across Pi and Codex JSONL session logs."""
    dirs = list(log_dirs) if log_dirs is not None else ([] if session_files else default_log_dirs())
    files = _iter_jsonl_files(dirs, list(session_files or []))

    total_in = 0
    total_out = 0
    total_cache = 0
    total_turns = 0
    total_cost = 0.0
    has_cost = False
    providers_seen: set[str] = set()
    scanned = 0

    want_prov = provider.strip().lower()
    for fpath in files:
        scanned += 1
        rec = _parse_session_file(fpath, since=since)
        if not rec["counted"]:
            continue
        file_provs = {p.lower() for p in rec["providers"]}
        if want_prov != "all":
            if want_prov == "pi" and "codex" in file_provs and len(file_provs) == 1:
                continue
            if want_prov == "codex" and "codex" not in file_provs:
                continue
            if want_prov not in {"pi", "codex"} and want_prov not in file_provs:
                continue
        total_in += rec["tokens_in"]
        total_out += rec["tokens_out"]
        total_cache += rec["cache_read_tokens"]
        total_turns += rec["turns"]
        providers_seen.update(rec["providers"])
        if rec["estimated_cost"] is not None:
            total_cost += float(rec["estimated_cost"])
            has_cost = True

    if not providers_seen:
        resolved_provider = "none"
    elif len(providers_seen) == 1:
        resolved_provider = next(iter(providers_seen))
    else:
        resolved_provider = "mixed"

    return {
        "status": "ok",
        "tokens_in": total_in,
        "tokens_out": total_out,
        "cache_read_tokens": total_cache,
        "turns": total_turns,
        "provider": resolved_provider,
        "providers": sorted(providers_seen),
        "estimated_cost": round(total_cost, 6) if has_cost else None,
        "source_files_scanned": scanned,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PED v5.1 0-token session log usage accountant.")
    ap.add_argument("--log-dir", action="append", default=[], help="Session log directory to scan.")
    ap.add_argument("--session-file", action="append", default=[], help="Specific JSONL session file to scan.")
    ap.add_argument("--provider", default="all", help="Filter provider (all, pi, codex, or provider name).")
    ap.add_argument("--since", default=None, help="Optional ISO timestamp lower bound.")
    ap.add_argument("--format", choices=["json", "text"], default="json", help="Output format.")
    args = ap.parse_args(argv)

    log_dirs = [Path(p) for p in args.log_dir] if args.log_dir else None
    session_files = [Path(p) for p in args.session_file] if args.session_file else None
    report = account_session_logs(
        log_dirs=log_dirs,
        session_files=session_files,
        provider=args.provider,
        since=args.since,
    )
    if args.format == "text":
        print(
            f"provider={report['provider']} turns={report['turns']} "
            f"in={report['tokens_in']} out={report['tokens_out']} "
            f"cache_read={report['cache_read_tokens']} files={report['source_files_scanned']}"
        )
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
