"""Measure local context growth, source LOC, and opt-in merge telemetry."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import subprocess
import sys
from collections import deque
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from riglock.detect import _sanitized_probe_env

ROOT_DOCS = {"AGENTS.md", "CLAUDE.md", "GEMINI.md", "SOUL.md", "CHARTER.md", "PROJECT.md"}
DOC_SUFFIXES = {".md", ".mdc", ".tmpl", ".txt"}
DOC_DIRS = (".agents/skills/", ".claude/skills/", ".cursor/rules/", ".project/",
            ".riglock/skills/", "dept/skills/", "riglock/templates/", "skills/")
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cs", ".css", ".go", ".h", ".hpp", ".java", ".js", ".jsx",
                   ".kt", ".php", ".ps1", ".py", ".rb", ".rs", ".sh", ".sql", ".swift", ".ts", ".tsx"}
SKIP_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "target", "03_EVIDENCE"}


def _inventory(root: Path) -> tuple[list[int], int]:
    docs = []
    loc = 0
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        env=_sanitized_probe_env(), stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=15,
    )
    paths = {Path(raw.decode("utf-8", errors="surrogateescape")) for raw in listed.stdout.split(b"\0") if raw}
    for path in paths:
        if SKIP_PARTS.intersection(path.parts):
            continue
        file = root / path
        if file.is_symlink() or not file.is_file() or not file.resolve().is_relative_to(root):
            continue
        is_doc = path.name in ROOT_DOCS or (
            path.suffix.lower() in DOC_SUFFIXES and path.as_posix().startswith(DOC_DIRS))
        try:
            if is_doc:
                docs.append(file.stat().st_size)
            elif path.suffix.lower() in SOURCE_SUFFIXES:
                with file.open("rb") as stream:
                    loc += sum(bool(line.strip()) for line in stream)
        except OSError:
            continue
    return docs, loc


def _number(value: object) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if 0 <= value <= 1e15 else None


def _latency(row: dict[str, object]) -> float | None:
    stage = row.get("stage_ms")
    if isinstance(stage, dict):
        stages = [_number(value) for value in stage.values()]
        if not stages or any(value is None for value in stages):
            return None
        return float(sum(value for value in stages if value is not None))
    if (value := _number(stage)) is not None:
        return float(value)
    duration = _number(row.get("duration_s"))
    return float(duration) * 1000 if duration else None


def _tokens(row: dict[str, object]) -> int | float | None:
    values = [_number(row.get(key)) for key in ("tokens_in", "tokens_out")]
    if all(value is None for value in values):
        return None
    return sum(value for value in values if value is not None)


def _recent_metrics(path: Path) -> dict[str, float]:
    rows: deque[dict] = deque(maxlen=8)
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(row, dict):
                rows.append(row)
    samples = {
        "strike_rate": [min(1, count) for row in rows
                        if (count := _number(row.get("gate_retries", row.get("strikes")))) is not None],
        "latency_ms": [value for row in rows if (value := _latency(row)) is not None],
        "tokens": [value for row in rows if (value := _tokens(row)) is not None],
    }
    return {name: statistics.mean(values) for name, values in samples.items() if len(values) >= 4}


def _add(recommendations: list[dict[str, object]], metric: str, observed: float, limit: float,
         skill: str, mode: str | None = None) -> None:
    if observed > limit:
        entry: dict[str, object] = {"metric": metric, "observed": round(observed, 3),
                                    "threshold": limit, "skill": skill}
        if mode:
            entry["mode"] = mode
        recommendations.append(entry)


def add_audit_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach shared context-budget audit flags to an argparse parser."""
    parser.add_argument("--repo", type=Path, default=Path("."), help="Target Git repository")
    parser.add_argument("--json", action="store_true", help="Emit compact JSON when a threshold is crossed")
    parser.add_argument("--baseline", type=Path, help="Local source LOC baseline JSON")
    parser.add_argument("--write-baseline", type=Path, help="Save current source LOC as a baseline")
    parser.add_argument("--telemetry", type=Path, help="Explicitly opt in to reading a local merge JSONL file")
    parser.add_argument("--max-doc-bytes", type=int, default=45_000)
    parser.add_argument("--max-single-doc-bytes", type=int, default=16_000)
    parser.add_argument("--max-loc-growth", type=float, default=0.25, help="Allowed fractional LOC growth")
    parser.add_argument("--max-strike-rate", type=float, default=0.35)
    parser.add_argument("--max-latency-ms", type=float, default=60_000)
    parser.add_argument("--max-tokens", type=int, default=50_000)


def run_audit(args: argparse.Namespace) -> int:
    recommendations: list[dict] = []
    try:
        limits = (args.max_doc_bytes, args.max_single_doc_bytes, args.max_loc_growth,
                  args.max_strike_rate, args.max_latency_ms, args.max_tokens)
        if any(not math.isfinite(limit) or limit < 0 for limit in limits) or args.max_strike_rate > 1:
            raise ValueError
        docs, loc = _inventory(args.repo.resolve())
        _add(recommendations, "agent_doc_bytes", sum(docs), args.max_doc_bytes, "context-ablation-audit")
        _add(recommendations, "largest_agent_doc_bytes", max(docs, default=0),
             args.max_single_doc_bytes, "context-ablation-audit")
        if args.baseline:
            payload = json.loads(args.baseline.read_text(encoding="utf-8"))
            baseline = payload.get("source_loc") if isinstance(payload, dict) else None
            if type(baseline) is not int or baseline < 0:
                raise ValueError
            _add(recommendations, "source_loc", loc, baseline * (1 + args.max_loc_growth),
                 "extreme-optimization", "delete-half")
        if args.telemetry:
            metrics = _recent_metrics(args.telemetry)
            for name, limit, mode in (("strike_rate", args.max_strike_rate, "cut-token-burn"),
                                      ("latency_ms", args.max_latency_ms, "100x-speed"),
                                      ("tokens", args.max_tokens, "cut-token-burn")):
                if name in metrics:
                    _add(recommendations, name, metrics[name], limit, "extreme-optimization", mode)
        if args.write_baseline:
            args.write_baseline.write_text(json.dumps({"source_loc": loc}) + "\n", encoding="utf-8")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print(json.dumps({"status": "error", "message": "Could Not Read Audit Inputs or Write the Baseline."}))
        return 1
    if recommendations:
        print(json.dumps({"status": "threshold_crossed", "recommendations": recommendations},
                         indent=None if args.json else 2))
        return 2
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Check Context Budgets and Local Telemetry")
    add_audit_arguments(parser)
    return run_audit(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
