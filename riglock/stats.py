"""Local ROI ledger for RigLock: 0-token guardrails, token/cache accounting, and context diet."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from riglock.harnesses.context_audit_monitor import _inventory
from riglock.harnesses.token_accountant import account_session_logs, default_log_dirs

_FAIL_VERDICTS = frozenset({"fail", "failed", "blocked", "rejected", "error"})
_SPARK_UTF8 = "▁▂▃▄▅▆▇█"
_SPARK_ASCII = "._-=+*#%"
_ANSI_ESC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")


def _sanitize_label(text: Any, ascii_mode: bool = False) -> str:
    cleaned = _ANSI_ESC_RE.sub("", str(text))
    if ascii_mode:
        cleaned = cleaned.encode("ascii", "replace").decode("ascii")
    return cleaned


def parse_since_window(since: str) -> tuple[str, int | None, datetime | None]:
    """Parse --since ('7d', '30d', 'all', or '<N>d') into (label, days, utc_cutoff)."""
    raw = (since or "7d").strip().lower()
    if raw == "all":
        return "all", None, None
    match = re.fullmatch(r"(\d+)d", raw)
    if not match:
        raise ValueError(f"Invalid --since window '{since}': expected '7d', '30d', 'all', or '<N>d'.")
    days = int(match.group(1))
    if days <= 0 or days > 36_500:
        raise ValueError(f"Invalid --since window '{since}': day count must be between 1 and 36500.")
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    except OverflowError as exc:
        raise ValueError(f"Invalid --since window '{since}': day count out of range.") from exc
    return f"{days}d", days, cutoff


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


def _archive_timestamp(path: Path, row: dict[str, Any]) -> datetime | None:
    for key in ("ts", "timestamp", "created_at", "verified_at"):
        if (dt := _parse_utc(row.get(key))) is not None:
            return dt
    for part in path.parts:
        m = re.match(r"^(\d{8})_(\d{6})_", part)
        if m:
            try:
                return datetime.strptime(f"{m.group(1)}{m.group(2)}", "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None


def _nonneg_int(val: Any) -> int:
    return val if type(val) is int and val >= 0 else 0


def _merge_record_dicts(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in incoming.items():
        if val is None or val == "":
            continue
        if key not in merged or merged[key] is None or merged[key] == "":
            merged[key] = val
        elif isinstance(merged[key], dict) and isinstance(val, dict):
            merged[key] = {**merged[key], **val}
        elif key in ("gate_retries", "gate_attempts", "violations_caught") and type(val) is int and type(merged[key]) is int:
            merged[key] = max(merged[key], val)
    return merged


def _record_ids(row: dict[str, Any]) -> tuple[str, str, str]:
    raw_spawn = row.get("spawn_binding")
    spawn_b: dict[str, Any] = raw_spawn if isinstance(raw_spawn, dict) else {}
    spawn_id = str(row.get("spawn_id") or spawn_b.get("spawn_id") or "").strip()
    task_id = str(row.get("task_id") or "").strip()
    head_sha = str(row.get("head_sha") or row.get("commit_sha") or "").strip()
    return spawn_id, task_id, head_sha


def _collect_guardrails(
    repo: Path,
    telemetry_path: Path | None,
    days: int | None,
    cutoff: datetime | None,
) -> dict[str, Any]:
    raw_records: list[tuple[dict[str, Any], datetime | None, str]] = []

    t_path = telemetry_path
    if t_path is None:
        for candidate in (repo / ".riglock" / "telemetry.jsonl", repo / "dept" / "telemetry.jsonl"):
            if candidate.is_file():
                t_path = candidate
                break
    if t_path is not None and t_path.is_file():
        try:
            with t_path.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row, dict):
                        dt = _parse_utc(row.get("ts") or row.get("timestamp") or row.get("created_at"))
                        raw_records.append((row, dt, "telemetry"))
        except OSError:
            pass

    archive_dir = repo / ".project" / "03_EVIDENCE" / "archive"
    if archive_dir.is_dir():
        dir_groups: dict[Path, list[Path]] = {}
        standalone_files: list[Path] = []
        for fpath in sorted(archive_dir.rglob("*.json")):
            if fpath.parent == archive_dir:
                standalone_files.append(fpath)
            else:
                dir_groups.setdefault(fpath.parent, []).append(fpath)

        for subdir, files in sorted(dir_groups.items()):
            combined: dict[str, Any] = {}
            group_dt: datetime | None = None
            for fpath in files:
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(data, dict):
                    combined = _merge_record_dicts(combined, data)
                    if group_dt is None:
                        group_dt = _archive_timestamp(fpath, data)
            if combined:
                if "gate_retries" not in combined and type(combined.get("gate_attempts")) is int and combined["gate_attempts"] > 0:
                    combined["gate_retries"] = max(0, combined["gate_attempts"] - 1)
                raw_records.append((combined, group_dt, "archive"))

        for fpath in standalone_files:
            try:
                data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                if "gate_retries" not in data and type(data.get("gate_attempts")) is int and data["gate_attempts"] > 0:
                    data["gate_retries"] = max(0, data["gate_attempts"] - 1)
                raw_records.append((data, _archive_timestamp(fpath, data), "archive"))

    prompt_events = 0
    prompt_bytes = 0
    try:  # Phase 2/3 task ledgers live outside the repo but remain attributable per repo.
        from riglock.tasks.ledger import iter_ledger_records

        for row in iter_ledger_records(repo):
            ev = str(row.get("event") or "")
            if ev == "prompt":
                dt = _parse_utc(row.get("ts") or row.get("timestamp"))
                if cutoff is None or (dt is not None and dt >= cutoff):
                    prompt_events += 1
                    prompt_bytes += _nonneg_int(row.get("prompt_bytes", 0))
                continue
            if ev not in {"", "gate"}:
                continue  # Only gate attempts carry authoritative per-run strike_level values.
            raw_records.append((row, _parse_utc(row.get("ts") or row.get("timestamp")), "task_ledger"))
    except Exception:
        pass

    records: list[tuple[dict[str, Any], datetime | None]] = []
    record_sources: list[set[str]] = []
    by_spawn: dict[str, int] = {}
    by_task_head: dict[tuple[str, str], int] = {}
    unpaired_by_task: dict[tuple[str, str], list[int]] = {}

    for row, dt, source in raw_records:
        if source == "task_ledger":  # Every ledger row is one task run; do not merge attempts by task/head.
            records.append((row, dt))
            record_sources.append({source})
            continue
        spawn_id, task_id, head_sha = _record_ids(row)
        idx = by_spawn.get(spawn_id) if spawn_id else None
        if idx is None and task_id and head_sha:
            idx = by_task_head.get((task_id, head_sha))
        if idx is None and task_id:
            other_src = "archive" if source == "telemetry" else "telemetry"
            candidates = unpaired_by_task.get((other_src, task_id), [])
            while candidates:
                cand_idx = candidates.pop(0)
                c_spawn, _, c_sha = _record_ids(records[cand_idx][0])
                if (spawn_id and c_spawn and spawn_id != c_spawn) or (head_sha and c_sha and head_sha != c_sha):
                    continue
                if source not in record_sources[cand_idx]:
                    idx = cand_idx
                    break

        if idx is not None:
            prev_row, prev_dt = records[idx]
            records[idx] = (_merge_record_dicts(prev_row, row), prev_dt or dt)
            record_sources[idx].add(source)
        else:
            idx = len(records)
            records.append((row, dt))
            record_sources.append({source})
            if task_id:
                unpaired_by_task.setdefault((source, task_id), []).append(idx)
        if spawn_id:
            by_spawn[spawn_id] = idx
        if task_id and head_sha:
            by_task_head[(task_id, head_sha)] = idx

    bucket_days = days if (days is not None and days <= 30) else 7
    now_utc = datetime.now(timezone.utc)
    today_utc = now_utc.date()
    day_counts = [0] * bucket_days

    gate_runs = blocked_runs = violations_caught = blind_verifications = blind_blocked = same_error_loops = 0
    strikes = {"strike_1": 0, "strike_2": 0, "strike_3": 0}

    for row, dt in records:
        if cutoff is not None and (dt is None or dt < cutoff):
            continue
        gate_runs += 1
        if dt is not None and dt <= now_utc:
            offset = (today_utc - dt.date()).days
            if 0 <= offset < bucket_days:
                day_counts[bucket_days - 1 - offset] += 1

        verdict = str(row.get("verdict") or row.get("status") or row.get("outcome") or "").strip().lower()
        retries = _nonneg_int(row.get("gate_retries", 0))
        row_strikes = row.get("strikes")
        v_caught = _nonneg_int(row.get("violations_caught", 0))
        if isinstance(row.get("violations"), list) and v_caught == 0:
            v_caught = len(row["violations"])

        is_blocked = (
            verdict in _FAIL_VERDICTS
            or retries > 0
            or row.get("first_pass_green") is False
            or row.get("blocked") is True
            or v_caught > 0
            or _nonneg_int(row.get("strike_level", 0)) > 0
            or (_nonneg_int(row_strikes) > 0 if not isinstance(row_strikes, dict) else any(_nonneg_int(v) > 0 for v in row_strikes.values()))
        )
        violations_caught += v_caught
        if is_blocked:
            blocked_runs += 1

        direct_level = _nonneg_int(row.get("strike_level", 0)) if type(row.get("strike_level")) is int else 0
        if isinstance(row_strikes, dict):
            for key in strikes:
                strikes[key] += _nonneg_int(row_strikes.get(key, 0))
        else:
            lvl = direct_level or _nonneg_int(row_strikes) or retries
            if lvl == 1:
                strikes["strike_1"] += 1
            elif lvl == 2:
                strikes["strike_2"] += 1
            elif lvl >= 3:
                strikes["strike_3"] += 1

        if row.get("same_error_loop") is True:
            same_error_loops += 1

        spawn_b = row.get("spawn_binding") if isinstance(row.get("spawn_binding"), dict) else {}
        verif_b = row.get("verifier_binding") if isinstance(row.get("verifier_binding"), dict) else {}
        author = str(row.get("author_dispatch_id") or spawn_b.get("author_dispatch_id") or "").strip()
        verifier = str(row.get("verifier_dispatch_id") or verif_b.get("verifier_dispatch_id") or "").strip()
        if author and verifier and author != verifier:
            blind_verifications += 1
            if verdict in _FAIL_VERDICTS or row.get("blocked") is True:
                blind_blocked += 1

    return {
        "has_guardrail_data": gate_runs > 0,
        "gate_runs": gate_runs,
        "blocked_runs": blocked_runs,
        "violations_caught": violations_caught,
        "strikes": strikes,
        "blind_verifications": blind_verifications,
        "blind_blocked": blind_blocked,
        "same_error_loops": same_error_loops,
        "prompt_events": prompt_events,
        "prompt_bytes": prompt_bytes,
        "daily_runs": day_counts,
        "telemetry_source": str(t_path) if (t_path and t_path.is_file()) else None,
    }


def _collect_tokens(log_dirs: list[Path] | None, cutoff: datetime | None) -> dict[str, Any]:
    dirs = log_dirs if log_dirs is not None else default_log_dirs()
    since_iso = cutoff.isoformat() if cutoff is not None else None
    report = account_session_logs(log_dirs=dirs, since=since_iso)

    turns = int(report["turns"])
    comp = report.get("completeness", {})
    providers = [str(p).lower() for p in report.get("providers", [])]
    has_data = turns > 0 or bool(providers)

    t_in: int | None = int(report["tokens_in"]) if (has_data and comp.get("tokens_in")) else None
    t_out: int | None = int(report["tokens_out"]) if (has_data and comp.get("tokens_out")) else None
    t_cache: int | None = int(report["cache_read_tokens"]) if (has_data and comp.get("cache_read_tokens")) else None

    per_model = report.get("per_model", {})
    cache_hit_rate: float | None = None
    if has_data and report.get("per_model_complete") and per_model:
        uncached_sum = sum(v["uncached_input_tokens"] for v in per_model.values())
        cache_sum = sum(v["cache_read_tokens"] for v in per_model.values())
        if uncached_sum + cache_sum > 0:
            cache_hit_rate = round(cache_sum / (uncached_sum + cache_sum), 4)
    elif has_data and t_in is not None and t_cache is not None:
        if providers == ["codex"] and t_in > 0 and t_in >= t_cache:
            cache_hit_rate = round(t_cache / t_in, 4)
        elif "codex" not in providers and "grok" not in providers and (t_in + t_cache) > 0:
            cache_hit_rate = round(t_cache / (t_in + t_cache), 4)

    models_raw: list[dict[str, Any]] = []
    grand_total = 0
    all_models_known = True
    for name, vals in per_model.items():
        m_in = vals.get("uncached_input_tokens")
        m_out = vals.get("output_tokens")
        m_cache = vals.get("cache_read_tokens")
        if isinstance(m_in, int) and isinstance(m_out, int) and isinstance(m_cache, int):
            known_total = m_in + m_out + m_cache
            m_total: int | None = known_total
            grand_total += known_total
        else:
            m_total = None
            all_models_known = False
        models_raw.append({
            "model": name,
            "tokens_in": m_in,
            "tokens_out": m_out,
            "cache_read_tokens": m_cache,
            "total_tokens": m_total,
        })
    models_raw.sort(key=lambda item: (-(item["total_tokens"] or 0), item["model"]))
    for item in models_raw:
        if all_models_known and item["total_tokens"] is not None and grand_total > 0:
            item["share_pct"] = round((item["total_tokens"] / grand_total) * 100, 1)
        else:
            item["share_pct"] = None

    return {
        "has_token_data": has_data,
        "tokens_in": t_in,
        "tokens_out": t_out,
        "cache_read_tokens": t_cache,
        "turns": turns,
        "cache_hit_rate": cache_hit_rate,
        "estimated_cost": report.get("estimated_cost"),
        "providers": report.get("providers", []),
        "source_files_scanned": report.get("source_files_scanned", 0),
        "models": models_raw,
    }


def _collect_context_diet(repo: Path, max_doc_bytes: int) -> dict[str, Any]:
    try:
        docs, loc = _inventory(repo)
        measured_bytes = sum(docs)
        pct: float | None = round((measured_bytes / max_doc_bytes) * 100, 1) if max_doc_bytes > 0 else None
        doc_bytes: int | None = measured_bytes
        source_loc: int | None = loc
    except (OSError, subprocess.SubprocessError):
        doc_bytes, source_loc, pct = None, None, None
    return {
        "agent_doc_bytes": doc_bytes,
        "max_doc_bytes": max_doc_bytes,
        "doc_budget_pct": pct,
        "source_loc": source_loc,
    }


def collect_stats(
    repo: Path | str = ".",
    since: str = "7d",
    telemetry: Path | str | None = None,
    log_dirs: list[Path | str] | None = None,
    max_doc_bytes: int = 45_000,
) -> dict[str, Any]:
    """Collect 100% measured local ROI metrics for a repository and local session logs."""
    repo_path = Path(repo).resolve()
    window_label, days, cutoff = parse_since_window(since)
    t_path = Path(telemetry).resolve() if telemetry is not None else None
    dirs = [Path(d).resolve() for d in log_dirs] if log_dirs else None

    from riglock.tasks.calibrate import calibrate_from_ledger

    return {
        "repo": repo_path.name or str(repo_path),
        "repo_path": str(repo_path),
        "window": window_label,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "guardrails": _collect_guardrails(repo_path, t_path, days, cutoff),
        "tokens": _collect_tokens(dirs, cutoff),
        "context_diet": _collect_context_diet(repo_path, max_doc_bytes),
        "calibration": calibrate_from_ledger(repo_path, cutoff=cutoff),
    }


def _fmt_num(n: int | None) -> str:
    if n is None:
        return "n/a"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.2f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}k"
    return str(n)


def _sparkline(counts: list[int], ascii_mode: bool) -> str:
    if not counts:
        return ""
    chars = _SPARK_ASCII if ascii_mode else _SPARK_UTF8
    hi = max(counts)
    if hi <= 0:
        return chars[0] * len(counts)
    return "".join(chars[min(len(chars) - 1, round((c / hi) * (len(chars) - 1)))] for c in counts)


def _bar(pct: float, width: int, ascii_mode: bool) -> str:
    clamped = max(0.0, min(100.0, pct))
    filled = round((clamped / 100.0) * width)
    fill_ch, empty_ch = ("#", ".") if ascii_mode else ("█", "░")
    return f"{fill_ch * filled}{empty_ch * (width - filled)}"


def render_terminal(stats: dict[str, Any], theme: str = "blue", no_color: bool = False) -> str:
    """Render a compact rounded-card terminal dashboard (with ASCII/no-color fallback)."""
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    ascii_mode = no_color or bool(os.environ.get("NO_COLOR")) or not enc.startswith("utf")
    use_color = not no_color and not os.environ.get("NO_COLOR")

    accent = ("\x1b[38;2;167;139;250m" if theme == "purple" else "\x1b[38;2;10;132;255m") if use_color else ""
    green = "\x1b[38;2;48;209;88m" if use_color else ""
    yellow = "\x1b[38;2;255;159;10m" if use_color else ""
    red = "\x1b[38;2;255;69;58m" if use_color else ""
    dim = "\x1b[90m" if use_color else ""
    bold = "\x1b[1m" if use_color else ""
    rst = "\x1b[0m" if use_color else ""

    w = 64
    tl, tr, bl, br, hz, vt = ("+", "+", "+", "+", "-", "|") if ascii_mode else ("╭", "╮", "╰", "╯", "─", "│")
    sep = "-" if ascii_mode else "·"
    repo_label = _sanitize_label(stats["repo"], ascii_mode)
    win_label = _sanitize_label(stats["window"], ascii_mode)
    title = f" RigLock Local ROI Ledger {sep} {repo_label} ({win_label}) "
    top_fill = max(2, w - 2 - len(title))
    lines = [f"{accent}{tl}{hz}{bold}{title}{rst}{accent}{hz * (top_fill - 1)}{tr}{rst}"]

    def row(text: str = "") -> None:
        lines.append(f"{accent}{vt}{rst} {text}")

    g = stats["guardrails"]
    row(f"{bold}0-TOKEN GUARDRAILS{rst}")
    if g["has_guardrail_data"]:
        s = g["strikes"]
        spark = _sparkline(g["daily_runs"], ascii_mode)
        row(f"  Gate runs: {bold}{g['gate_runs']}{rst}   Blocked/retried: {yellow}{g['blocked_runs']}{rst}   Violations: {g['violations_caught']}")
        row(f"  Strikes:   S1={s['strike_1']}  S2={s['strike_2']}  S3={s['strike_3']}   {dim}{len(g['daily_runs'])}d:{rst} {accent}{spark}{rst}")
        row(f"  Blind verifications: {green}{g['blind_verifications']}{rst}   Blind blocked: {g['blind_blocked']}")
    else:
        row(f"  {dim}n/a (no local gate receipts or telemetry.jsonl in window){rst}")

    row()
    t = stats["tokens"]
    row(f"{bold}TOKEN & CACHE ACCOUNTING{rst}")
    if t["has_token_data"]:
        cost_str = f"${t['estimated_cost']:.4f}" if t["estimated_cost"] is not None else "n/a"
        row(f"  Turns: {bold}{t['turns']}{rst}   In: {_fmt_num(t['tokens_in'])}   Out: {_fmt_num(t['tokens_out'])}   Cache: {_fmt_num(t['cache_read_tokens'])}   Cost: {cost_str}")
        if t["cache_hit_rate"] is not None:
            pct = t["cache_hit_rate"] * 100
            row(f"  Cache hit: {green}{_bar(pct, 18, ascii_mode)}{rst} {pct:5.1f}%")
        else:
            row(f"  Cache hit: {dim}n/a{rst}")
        for m in t["models"][:3]:
            m_name = _sanitize_label(m["model"], ascii_mode)[:24]
            share = m.get("share_pct")
            share_bar = _bar(share, 12, ascii_mode) if share is not None else ("." * 12 if ascii_mode else "░" * 12)
            share_str = f"{share:5.1f}%" if share is not None else "  n/a "
            row(f"  {dim}{m_name:<24}{rst} {accent}{share_bar}{rst} {share_str} ({_fmt_num(m['total_tokens'])})")
    else:
        row(f"  {dim}n/a (no local session logs found){rst}")

    row()
    c = stats["context_diet"]
    row(f"{bold}CONTEXT DIET{rst}")
    if c["agent_doc_bytes"] is not None and c["doc_budget_pct"] is not None:
        pct = c["doc_budget_pct"]
        color = green if pct < 70 else (yellow if pct <= 90 else red)
        row(f"  Docs: {_fmt_num(c['agent_doc_bytes'])} / {_fmt_num(c['max_doc_bytes'])} B  {color}{_bar(pct, 16, ascii_mode)}{rst} {pct:5.1f}%   LOC: {c['source_loc']}")
    else:
        row(f"  {dim}n/a (not a git repository or inventory unavailable){rst}")

    cal = stats.get("calibration")
    if isinstance(cal, dict):
        row()
        row(f"{bold}EMPIRICAL CALIBRATION{rst}")
        if cal.get("has_calibration_data"):
            cost_val = f"${cal['cost_per_verified_pr']:.4f}" if cal.get("cost_per_verified_pr") is not None else "n/a"
            row(
                f"  Tasks: {bold}{cal['tasks_total']}{rst}   Verified merges: {green}{cal['verified_merges']}{rst}   "
                f"Cost/PR: {cost_val}   Rejected HMAC: {cal.get('rejected_hmac_records', 0)}"
            )
            for grp in (cal.get("groups") or [])[:4]:
                fpy = f"{grp['first_pass_yield'] * 100:.0f}%" if grp.get("first_pass_yield") is not None else "n/a"
                loop = f"{grp['same_error_loop_rate'] * 100:.0f}%" if grp.get("same_error_loop_rate") is not None else "n/a"
                lbl = _sanitize_label(f"{grp['provider']}/{grp['role']}/{grp['risk']}", ascii_mode)[:30]
                row(f"  {dim}{lbl:<30}{rst} n={grp['tasks_total']} fpy={fpy} loop={loop}")
            for rec in (cal.get("recommendations") or [])[:2]:
                row(f"  {yellow}*{rst} {_sanitize_label(rec['reason'], ascii_mode)[:56]}")
        else:
            row(f"  {dim}n/a (no HMAC-verified task ledger records in window){rst}")

    lines.append(f"{accent}{bl}{hz * (w - 2)}{br}{rst}")
    return "\n".join(lines)


def render_html(stats: dict[str, Any]) -> str:
    """Render a self-contained, offline Apple/Linear-style single-file HTML report (<15 KB)."""
    e = html.escape
    g, t, c = stats["guardrails"], stats["tokens"], stats["context_diet"]

    daily = g["daily_runs"] or [0] * 7
    max_d = max(daily) or 1
    bw = 26
    gap = 10
    svg_w = len(daily) * (bw + gap)
    bars_svg = "".join(
        f'<rect x="{i * (bw + gap)}" y="{80 - round((v / max_d) * 68)}" width="{bw}" '
        f'height="{max(3, round((v / max_d) * 68))}" rx="4" fill="var(--accent)"/>'
        f'<text x="{i * (bw + gap) + bw // 2}" y="94" text-anchor="middle" class="lbl">{v}</text>'
        for i, v in enumerate(daily)
    )

    models_svg = ""
    if t["models"]:
        rows_svg = []
        for idx, m in enumerate(t["models"][:5]):
            y = idx * 26
            share = m.get("share_pct") or 0.0
            w_bar = max(4, round((share / 100.0) * 180)) if m.get("share_pct") is not None else 0
            share_lbl = f"{share:.1f}%" if m.get("share_pct") is not None else "n/a"
            rows_svg.append(
                f'<text x="0" y="{y + 14}" class="mlbl">{e(m["model"][:22])}</text>'
                f'<rect x="145" y="{y + 3}" width="180" height="12" rx="6" fill="var(--track)"/>'
                f'<rect x="145" y="{y + 3}" width="{w_bar}" height="12" rx="6" fill="var(--accent)"/>'
                f'<text x="334" y="{y + 14}" class="lbl">{share_lbl}</text>'
            )
        models_svg = f'<svg viewBox="0 0 390 {len(t["models"][:5]) * 26 + 4}" class="chart">{"".join(rows_svg)}</svg>'
    else:
        models_svg = '<p class="muted">No model attribution data in window.</p>'

    cache_val = f"{t['cache_hit_rate'] * 100:.1f}%" if t["cache_hit_rate"] is not None else "n/a"
    cost_val = f"${t['estimated_cost']:.4f}" if t["estimated_cost"] is not None else "n/a"
    doc_pct = c["doc_budget_pct"]
    doc_val = f"{doc_pct:.1f}%" if doc_pct is not None else "n/a"
    doc_sub = f"{_fmt_num(c['agent_doc_bytes'])} / {_fmt_num(c['max_doc_bytes'])} B · LOC {c['source_loc']}" if doc_pct is not None else "n/a"
    doc_color = "var(--ok)" if (doc_pct or 0) < 70 else ("var(--warn)" if (doc_pct or 0) <= 90 else "var(--err)")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RigLock ROI · {e(stats['repo'])}</title>
<style>
:root{{--bg:#f5f5f7;--card:#fff;--fg:#1d1d1f;--muted:#6e6e73;--bd:#e5e5ea;--track:#e9e9ee;--accent:#0a84ff;--ok:#30d158;--warn:#ff9f0a;--err:#ff453a}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0b0c10;--card:#16171d;--fg:#f5f5f7;--muted:#98989f;--bd:#2c2d36;--track:#252630;--accent:#0a84ff}}}}
*{{box-sizing:border-box}}body{{margin:0;padding:32px 20px;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",Roboto,sans-serif}}
.wrap{{max-width:860px;margin:0 auto}}.hdr{{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:20px}}
h1{{font-size:20px;font-weight:600;margin:0;letter-spacing:-.02em}}.muted{{color:var(--muted);font-size:12px;margin:0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}}
.card{{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px}}
.k{{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}}.v{{font-size:24px;font-weight:600;margin:4px 0}}
.panels{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}}
.chart{{width:100%;height:auto;display:block;margin-top:8px}}.lbl{{fill:var(--muted);font-size:10px}}.mlbl{{fill:var(--fg);font-size:11px}}
.gauge{{height:10px;background:var(--track);border-radius:99px;overflow:hidden;margin-top:10px}}.gauge>div{{height:100%;border-radius:99px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>RigLock Local ROI Ledger · {e(stats['repo'])}</h1>
    <p class="muted">Window: {e(stats['window'])} · {e(stats['generated_at'])}</p>
  </div>
  <div class="grid">
    <div class="card"><div class="k">Gate Runs / Blocked</div><div class="v">{g['gate_runs']} / {g['blocked_runs']}</div><p class="muted">Violations caught: {g['violations_caught']}</p></div>
    <div class="card"><div class="k">Blind Verifications</div><div class="v">{g['blind_verifications']}</div><p class="muted">Blind blocked: {g['blind_blocked']}</p></div>
    <div class="card"><div class="k">Cache Hit Rate</div><div class="v">{e(cache_val)}</div><p class="muted">{t['turns']} turns · Cost {e(cost_val)}</p></div>
    <div class="card"><div class="k">Context Budget</div><div class="v">{e(doc_val)}</div><p class="muted">{e(doc_sub)}</p><div class="gauge"><div style="width:{min(100.0, doc_pct or 0):.1f}%;background:{doc_color}"></div></div></div>
  </div>
  <div class="panels">
    <div class="card"><div class="k">Daily Gate Activity</div><svg viewBox="0 0 {svg_w} 100" class="chart">{bars_svg}</svg></div>
    <div class="card"><div class="k">Model Distribution</div>{models_svg}</div>
  </div>
</div>
</body>
</html>
"""


def add_stats_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach `riglock stats` flags to an argparse parser."""
    parser.add_argument("--repo", type=Path, default=Path("."), help="Target repository path (default: .)")
    parser.add_argument("--since", default="7d", help="Time window: 7d, 30d, all, or <N>d (default: 7d)")
    parser.add_argument("--telemetry", type=Path, default=None, help="Optional opt-in JSONL telemetry file")
    parser.add_argument("--log-dir", action="append", default=[], help="Session log directory override (repeatable)")
    parser.add_argument("--max-doc-bytes", type=int, default=45_000, help="Agent doc budget in bytes (default: 45000)")
    parser.add_argument("--theme", choices=("blue", "purple"), default="blue", help="Terminal accent theme")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors and use ASCII characters")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON to stdout")
    parser.add_argument("--html", type=Path, default=None, help="Write self-contained HTML report to path")


def run_stats(args: argparse.Namespace) -> int:
    """Execute `riglock stats` and return exit code."""
    try:
        stats = collect_stats(
            repo=args.repo,
            since=args.since,
            telemetry=args.telemetry,
            log_dirs=[Path(p) for p in args.log_dir] if args.log_dir else None,
            max_doc_bytes=args.max_doc_bytes,
        )
    except ValueError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}), file=sys.stderr)
        return 2

    if args.html is not None:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(render_html(stats), encoding="utf-8")

    if args.json:
        print(json.dumps(stats, indent=2, ensure_ascii=False))
    else:
        print(render_terminal(stats, theme=args.theme, no_color=args.no_color))
        if args.html is not None:
            print(f"HTML report written to {args.html}")
    return 0
