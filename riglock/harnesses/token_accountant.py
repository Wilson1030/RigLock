#!/usr/bin/env python3
"""PED v6.0 0-Token Real Usage Accountant (pure Python).

Parses real provider session logs (~/.pi/agent/sessions JSONL and ~/.codex
JSONL, plus --log-dir / --session-file overrides for deterministic offline
tests) and aggregates tokens_in, tokens_out, cache_read_tokens, turns,
provider, estimated_cost, and source_files_scanned.
"""

from __future__ import annotations

import argparse
import json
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


def _iter_jsonl_files(log_dirs: list[Path], session_files: list[Path], include_usage: bool = False) -> list[Path]:  # // CHANGED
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
        # // CHANGED: Dedicated Grok session totals are JSON; history supplies identity only.
        for p in sorted([*d.rglob("*.jsonl"), *(d.rglob("usage.json") if include_usage else [])]):
            if not p.is_file() or p.name == "ledger.jsonl":
                continue
            if include_usage and p.name == "chat_history.jsonl" and p.with_name("usage.json").is_file():  # // CHANGED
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


# // CHANGED: Completeness distinguishes observed subtotals from complete usage.
def _usage_completeness(usage: dict) -> dict[str, bool]:
    fields = {"tokens_in": ("input", "input_tokens"), "tokens_out": ("output", "output_tokens"),
              "cache_read_tokens": ("cacheRead", "cached_input_tokens", "cache_read_input_tokens")}
    return {key: any(type(usage.get(alias)) is int and usage[alias] >= 0 for alias in aliases)  # // CHANGED
            for key, aliases in fields.items()}


# // CHANGED: Stream explicit session records without loading entire transcripts.
def _session_records(path: Path):
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                row = None
            yield row if isinstance(row, dict) else None


# // CHANGED: Missing, negative, boolean and malformed counts remain unknown.
def _model_tokens(usage: dict) -> dict:
    aliases = {"uncached_input_tokens": ("input", "input_tokens", "inputTokens"),
               "output_tokens": ("output", "output_tokens", "outputTokens"),
               "cache_read_tokens": ("cacheRead", "cached_input_tokens", "cache_read_input_tokens", "cache_read_tokens", "cachedReadTokens")}
    values = {key: next((usage[name] for name in names if name in usage), None) for key, names in aliases.items()}
    return {key: value if type(value) is int and value >= 0 else None for key, value in values.items()}


# // CHANGED: Merge measured fields conservatively; an unknown term cannot become zero.
def _merge_model_usage(target: dict, source: dict) -> None:
    for model, values in source.items():
        if model not in target:
            target[model] = values.copy()
            continue
        for key, value in values.items():
            previous = target[model][key]
            target[model][key] = previous + value if previous is not None and value is not None else None


# // CHANGED: Input/cache conventions are explicit for each supported provider.
def _attribute_model(target: dict, model: Any, usage: dict, inclusive: bool = False) -> bool:
    if not isinstance(model, str) or not model.strip():
        return False
    values = _model_tokens(usage)
    if not any(value is not None for value in values.values()):
        return False
    if inclusive:
        tokens, cache = values["uncached_input_tokens"], values["cache_read_tokens"]
        values["uncached_input_tokens"] = tokens - cache if tokens is not None and cache is not None and tokens >= cache else None
    _merge_model_usage(target, {model: values})
    return all(value is not None for value in values.values())


# // CHANGED: New providers retain legacy aggregate fields and explicit completeness.
def _provider_record(provider: str, usage: dict, model: Any, inclusive: bool, turns: Any) -> dict:
    values = _model_tokens(usage)
    mapping = {"tokens_in": "uncached_input_tokens", "tokens_out": "output_tokens", "cache_read_tokens": "cache_read_tokens"}
    result = {key: values[name] or 0 for key, name in mapping.items()}
    result.update(turns=turns if type(turns) is int and turns >= 0 else 0,
                  providers={provider}, estimated_cost=None, counted=any(value is not None for value in values.values()),
                  completeness={key: values[name] is not None for key, name in mapping.items()}, per_model={})
    result["completeness"]["estimated_cost"] = False
    result["per_model_complete"] = _attribute_model(result["per_model"], model, usage, inclusive)
    return result


# // CHANGED: Grok identity comes only from its task-local sibling history.
def _grok_model(path: Path) -> str | None:
    history = path.with_name("chat_history.jsonl")
    if not history.is_file():
        return None
    models = set()
    for row in _session_records(history):
        if row is None or row.get("shared") is True:  # // CHANGED
            return None
        model = row.get("model_id")
        if "model_id" in row and (not isinstance(model, str) or not model.strip()):  # // CHANGED
            return None
        if isinstance(model, str) and model.strip():
            models.add(model)
        if len(models) > 1:
            return None
    return next(iter(models)) if models else None


# // CHANGED: Never attribute Grok's global or multi-model aggregate to a task model.
def _parse_grok_usage(path: Path, since: str | None) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    session = payload.get("session") if isinstance(payload, dict) else None
    if not isinstance(session, dict) or since:
        return _provider_record("grok", {}, None, True, None)
    try:  # // CHANGED: Unreadable model metadata cannot erase measured session totals.
        model = None if session.get("shared") is True or payload.get("shared") is True else _grok_model(path)
    except OSError:
        model = None
    return _provider_record("grok", session, model, True, session.get("turnCount"))


# // CHANGED: Antigravity event input excludes cache; each event supplies its model.
def _parse_antigravity(path: Path, since: str | None) -> dict:
    result = _provider_record("antigravity", {}, None, False, 0)
    result["completeness"] = dict.fromkeys(result["completeness"], True)
    result["per_model_complete"] = True
    cutoff = _parse_utc_timestamp(since) if since else None
    for row in _session_records(path):
        if row is None:
            result["per_model_complete"] = False
            result["completeness"] = dict.fromkeys(result["completeness"], False)
            continue
        if cutoff:
            try:
                stamp_value = row.get("created_at")  # // CHANGED
                if not isinstance(stamp_value, str):
                    raise ValueError("missing event timestamp")
                stamp = _parse_utc_timestamp(stamp_value)
            except (KeyError, TypeError, ValueError):
                if any(k in row for k in ("input_tokens", "output_tokens", "cache_read_tokens")):
                    result["per_model_complete"] = False
                    result["completeness"] = dict.fromkeys(result["completeness"], False)  # // CHANGED
                continue
            if stamp < cutoff:
                continue
        if not any(value is not None for value in _model_tokens(row).values()):
            # // CHANGED: Malformed usage is not a harmless transcript message.
            if any(key in row for key in ("input_tokens", "output_tokens", "cache_read_tokens")):
                result["per_model_complete"] = False
                result["completeness"] = dict.fromkeys(result["completeness"], False)
            continue
        model = None if row.get("shared") is True else row.get("model")
        record = _provider_record("antigravity", row, model, False, 1)
        for key in ("tokens_in", "tokens_out", "cache_read_tokens", "turns"):
            result[key] += record[key]
        for key in result["completeness"]:
            result["completeness"][key] &= record["completeness"][key]
        _merge_model_usage(result["per_model"], record["per_model"])
        result["per_model_complete"] &= record["per_model_complete"]
        result["counted"] = True
    result["per_model_complete"] &= result["counted"]
    return result


def _parse_session_file(path: Path, since: str | None = None) -> dict[str, Any]:
    # // CHANGED: Task-explicit provider formats use their actual on-disk schema.
    if path.name == "usage.json":
        return _parse_grok_usage(path, since)
    if path.name == "transcript_full.jsonl":
        return _parse_antigravity(path, since)
    cutoff = _parse_utc_timestamp(since) if since else None  # CHANGED
    tokens_in = 0
    tokens_out = 0
    cache_read = 0
    turns = 0
    cost_total = 0.0
    has_cost = False
    providers: set[str] = set()
    complete = dict.fromkeys(("tokens_in", "tokens_out", "cache_read_tokens", "estimated_cost"), True)  # // CHANGED
    codex_complete = complete.copy()  # // CHANGED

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
    # // CHANGED: Token-count usage is authoritative when messages repeat it.
    codex_cost_total = 0.0
    codex_has_cost = False
    is_codex = path.name.startswith("rollout-")
    # // CHANGED: Aggregate model attribution only when its ownership is explicit.
    per_model: dict = {}
    per_model_complete = True
    codex_models: set[str] = set()
    current_model = None
    codex_model_missing = False

    for obj in _session_records(path):  # // CHANGED
        if obj is None:
            per_model_complete = False  # // CHANGED
            continue

        ev_type = obj.get("type")
        if ev_type in {"session_meta", "turn_context", "response_item", "event_msg"}:
            is_codex = True
        # // CHANGED: Keep model context across --since boundaries, without splitting ambiguous totals.
        if ev_type == "turn_context":
            context = obj.get("payload")
            current_model = context.get("model") if isinstance(context, dict) else None
            if isinstance(current_model, str) and current_model.strip():
                codex_models.add(current_model)
            else:
                codex_model_missing = True

        if cutoff is not None:
            ts = obj.get("timestamp")
            try:
                record_time = _parse_utc_timestamp(ts) if isinstance(ts, str) and ts else None
            except ValueError:
                record_time = None
            # // CHANGED: Unplaced usage cannot establish a model's --since window.
            if record_time is None and ev_type == "event_msg" and isinstance(obj.get("payload"), dict):
                if obj["payload"].get("type") == "token_count":
                    codex_model_missing = True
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
                info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
                total_u = info.get("total_token_usage")
                last_u = info.get("last_token_usage")
                # // CHANGED: Empty metadata is not evidence of measured zero usage.
                total_u = total_u if isinstance(total_u, dict) and any(_usage_completeness(total_u).values()) else None
                last_u = last_u if isinstance(last_u, dict) and any(_usage_completeness(last_u).values()) else None
                if total_u is None and last_u is None:
                    continue
                if not current_model:  # // CHANGED
                    codex_model_missing = True
                if obj.get("shared") is True or payload.get("shared") is True:  # // CHANGED
                    codex_model_missing = True
                providers.add("codex")
                codex_has_in_window = True
                if isinstance(total_u, dict):
                    codex_latest_total = total_u
                    sig = (
                        int(total_u.get("input_tokens", 0) or 0),
                        int(total_u.get("output_tokens", 0) or 0),
                        int(total_u.get("cached_input_tokens", total_u.get("cache_read_input_tokens", 0)) or 0),
                    )
                    fresh_usage = sig not in codex_seen_totals  # // CHANGED
                    if fresh_usage:
                        codex_seen_totals.add(sig)
                        codex_unique_tc_turns += 1
                else:
                    fresh_usage = True  # // CHANGED
                    codex_unique_tc_turns += 1
                if isinstance(last_u, dict):
                    for key, known in _usage_completeness(last_u).items():  # // CHANGED
                        codex_complete[key] &= known  # // CHANGED
                    codex_last_in += int(last_u.get("input_tokens", 0) or 0)
                    codex_last_out += int(last_u.get("output_tokens", 0) or 0)
                    codex_last_cache += int(
                        last_u.get("cached_input_tokens", last_u.get("cache_read_input_tokens", 0)) or 0
                    )
                # // CHANGED: Alternate cost fields and repeated snapshots are not additive.
                event_has_cost = False  # // CHANGED
                for c_key in ("estimated_cost", "cost") if fresh_usage else ():
                    c_val = payload.get(c_key, info.get(c_key))
                    if isinstance(c_val, (int, float)):
                        codex_cost_total += float(c_val)  # // CHANGED
                        codex_has_cost = True  # // CHANGED
                        event_has_cost = True  # // CHANGED
                        break  # // CHANGED
                if fresh_usage:  # // CHANGED
                    codex_complete["estimated_cost"] &= event_has_cost  # // CHANGED
                continue

        # 2. Pi (or generic assistant message) usage objects
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else obj
        usage = msg.get("usage") if isinstance(msg, dict) else None
        if isinstance(usage, dict) and any(
            k in usage for k in ("input", "output", "cacheRead", "input_tokens", "output_tokens")
        ):
            prov = msg.get("provider") or obj.get("provider") or ("codex" if is_codex else "pi")
            providers.add(str(prov))
            if not is_codex:  # // CHANGED: Pi attributes per-message usage; Codex totals have one authority.
                model = None if obj.get("shared") is True or msg.get("shared") is True else msg.get("model")
                if cutoff is not None and record_time is None:  # // CHANGED
                    model = None
                per_model_complete &= _attribute_model(per_model, model, usage)
            for key, known in _usage_completeness(usage).items():  # // CHANGED
                complete[key] &= known  # // CHANGED
            tokens_in += int(usage.get("input", usage.get("input_tokens", 0)) or 0)
            tokens_out += int(usage.get("output", usage.get("output_tokens", 0)) or 0)
            cache_read += int(
                usage.get("cacheRead", usage.get("cached_input_tokens", usage.get("cache_read_input_tokens", 0))) or 0
            )
            turns += 1
            cost_obj = usage.get("cost")
            complete["estimated_cost"] &= isinstance(cost_obj, (int, float)) or (  # // CHANGED
                isinstance(cost_obj, dict) and isinstance(cost_obj.get("total"), (int, float)))  # // CHANGED
            if isinstance(cost_obj, dict) and cost_obj.get("total") is not None:
                cost_total += float(cost_obj["total"])
                has_cost = True
            elif isinstance(cost_obj, (int, float)):
                cost_total += float(cost_obj)
                has_cost = True

    if codex_has_in_window:
        if codex_latest_total is not None:
            # // CHANGED: A cumulative snapshot can restore previously absent fields.
            for key, known in _usage_completeness(codex_latest_total).items():
                codex_complete[key] = known and (codex_pre_since_total is None or _usage_completeness(codex_pre_since_total)[key])
            # // CHANGED: A reset cumulative counter is an unknown window, not measured zero.
            if codex_pre_since_total is not None:
                latest_fields = _model_tokens(codex_latest_total)
                baseline_fields = _model_tokens(codex_pre_since_total)
                for key, field in (("tokens_in", "uncached_input_tokens"), ("tokens_out", "output_tokens"),
                                   ("cache_read_tokens", "cache_read_tokens")):
                    current, previous = latest_fields[field], baseline_fields[field]
                    codex_complete[key] &= current is not None and previous is not None and current >= previous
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
            # // CHANGED: Do not add duplicate generic-message usage to Codex totals.
            tokens_in = max(0, int(codex_latest_total.get("input_tokens", 0) or 0) - base_in)
            tokens_out = max(0, int(codex_latest_total.get("output_tokens", 0) or 0) - base_out)
            cache_read = max(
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
            tokens_in = codex_last_in  # // CHANGED
            tokens_out = codex_last_out  # // CHANGED
            cache_read = codex_last_cache  # // CHANGED
        # CHANGED: Prefer explicit markers when commentary adds assistant messages.
        turns = (  # // CHANGED: Same authority rule for duplicate message turn counts.
            len(codex_turn_ids)
            or codex_task_starts
            or codex_turn_contexts
            or codex_assistant_turns
            or codex_unique_tc_turns
        )
        complete = codex_complete  # // CHANGED
        # // CHANGED: Multi-model cumulative totals cannot be divided reliably.
        per_model = {}
        model = next(iter(codex_models)) if len(codex_models) == 1 and not codex_model_missing else None
        measured = {"input_tokens": tokens_in if complete["tokens_in"] else None,
                    "output_tokens": tokens_out if complete["tokens_out"] else None,
                    "cached_input_tokens": cache_read if complete["cache_read_tokens"] else None}
        per_model_complete &= _attribute_model(per_model, model, measured, inclusive=True)

    return {
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cache_read_tokens": cache_read,
        "turns": turns,
        "providers": providers,
        "estimated_cost": codex_cost_total if codex_has_cost else (cost_total if has_cost else None),  # // CHANGED
        "counted": turns > 0,
        "completeness": complete,  # // CHANGED: Existing numeric values remain observed subtotals.
        "per_model": per_model,  # // CHANGED
        "per_model_complete": bool(per_model and per_model_complete and turns > 0),  # // CHANGED
    }


def account_session_logs(
    log_dirs: list[Path] | None = None,
    session_files: list[Path] | None = None,
    provider: str = "all",
    since: str | None = None,
) -> dict[str, Any]:
    """Aggregate real token and cache usage across Pi and Codex JSONL session logs."""
    dirs = list(log_dirs) if log_dirs is not None else ([] if session_files else default_log_dirs())
    files = _iter_jsonl_files(dirs, list(session_files or []), include_usage=log_dirs is not None)  # // CHANGED

    total_in = 0
    total_out = 0
    total_cache = 0
    total_turns = 0
    total_cost = 0.0
    has_cost = False
    providers_seen: set[str] = set()
    scanned = 0
    # // CHANGED: Missing sources and unmeasured fields invalidate only full-total claims.
    complete = dict.fromkeys(("tokens_in", "tokens_out", "cache_read_tokens", "estimated_cost"), True)
    missing = [str(path) for path in dirs if not path.exists()]
    missing.extend(str(path) for path in session_files or [] if not path.is_file())  # // CHANGED
    if missing:
        complete = dict.fromkeys(complete, False)
    # // CHANGED: Model attribution is available only for caller-declared task sources.
    per_model: dict = {}
    per_model_complete = (log_dirs is not None or bool(session_files)) and not missing

    want_prov = provider.strip().lower()
    for fpath in files:
        scanned += 1
        try:  # // CHANGED: Preserve observed files if another requested source is unreadable.
            rec = _parse_session_file(fpath, since=since)
        except (OSError, ValueError) as exc:
            missing.append(f"{fpath}: {type(exc).__name__}")  # // CHANGED: Never echo raw log values.
            complete = dict.fromkeys(complete, False)
            per_model_complete = False  # // CHANGED
            continue
        if not rec["counted"]:
            complete = dict.fromkeys(complete, False)  # // CHANGED
            per_model_complete = False  # // CHANGED
            continue
        file_provs = {p.lower() for p in rec["providers"]}
        if want_prov != "all":
            if want_prov == "pi" and file_provs <= {"antigravity", "grok"}:  # // CHANGED
                continue
            if want_prov == "pi" and "codex" in file_provs and len(file_provs) == 1:
                continue
            if want_prov == "codex" and "codex" not in file_provs:
                continue
            if want_prov not in {"pi", "codex"} and want_prov not in file_provs:
                continue
        for key in complete:  # // CHANGED
            complete[key] &= rec["completeness"][key]  # // CHANGED
        if log_dirs is not None or session_files:  # // CHANGED
            _merge_model_usage(per_model, rec["per_model"])
            per_model_complete &= rec["per_model_complete"]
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
        "completeness": {key: known and bool(providers_seen) for key, known in complete.items()},  # // CHANGED
        "source_errors": missing,  # // CHANGED
        "per_model": dict(sorted(per_model.items())),  # // CHANGED
        "per_model_complete": bool(per_model_complete and per_model),  # // CHANGED
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PED v6.0 0-token session log usage accountant.")
    ap.add_argument("--log-dir", action="append", default=[], help="Session log directory to scan.")
    ap.add_argument("--session-file", action="append", default=[], help="Task-only JSONL log or Grok session usage.json (repeatable).")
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
