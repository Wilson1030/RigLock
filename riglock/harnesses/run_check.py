#!/usr/bin/env python3
"""0-Token deterministic check runner with bounded output and machine-readable evidence.

Runs a shell command, preserves its exit code, and on failure prints ONLY a concise
window around the failing assertion/traceback (default: 25 lines) plus an actionable
hint, so multi-thousand-line logs never bloat an LLM context.

Evidence contract (``--evidence <path>``): one JSON report per run with exactly
``{cmd, cmd_sha256, cwd, exit_code, duration_ms, ts, git_head_sha, git_dirty, tail}``.
``tail`` keeps the last 40 meaningful lines, hard-capped at 4096 bytes of UTF-8.

Windows safety: with ``--timeout`` the whole process tree is killed via
``taskkill /PID <pid> /T /F`` so orphaned Python/Playwright children cannot keep
a worktree directory locked.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor  # // CHANGED
from datetime import datetime
from pathlib import Path

TAIL_MAX_LINES = 40
TAIL_MAX_BYTES = 4096
TIMEOUT_EXIT_CODE = 124

ERROR_PATTERNS = re.compile(
    r"(Traceback|AssertionError|FAILED|ERROR|Exception|SyntaxError|TypeError|ValueError|ModuleNotFoundError|error:|fatal:)",
    re.IGNORECASE,
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def build_tail(lines: list[str]) -> str:
    """Keep the last 40 meaningful lines, hard-capped at 4 KB of UTF-8."""
    tail = lines[-TAIL_MAX_LINES:]
    text = "\n".join(tail)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > TAIL_MAX_BYTES:
        # // CHANGED: count the marker and drop any partial UTF-8 character.
        marker = "... [tail truncated to last 4 KB] ...\n"
        text = marker + encoded[-(TAIL_MAX_BYTES - len(marker)):].decode("utf-8", errors="ignore")
    return text


def extract_bounded_snippet(lines: list[str], window: int) -> list[str]:
    # // CHANGED: bound even a single giant diagnostic. Keep the error and nearby text.
    window = max(1, window)
    hit = next((i for i, line in enumerate(lines) if ERROR_PATTERNS.search(line)), None)
    if hit is None:
        start = max(0, len(lines) - window)
    else:
        start = max(0, hit - min(window - 1, max(3, window // 4)))
    end = min(len(lines), start + window)
    rows = [f"... [truncated {start} leading lines] ..."] if start else []
    for line in lines[start:end]:
        if len(line) > 512:
            match = ERROR_PATTERNS.search(line)
            offset = min(max(0, match.start() - 96), len(line) - 484) if match else 0
            line = ("... " if offset else "") + line[offset:offset + 484] + " ... [truncated]"
        rows.append(line)
    if end < len(lines):
        rows.append(f"... [truncated {len(lines) - end} trailing lines] ...")
    return rows


def git_probe(cwd: Path) -> tuple[str | None, bool]:
    """Return (HEAD sha, dirty) for the git repo containing cwd; (None, False) if none."""
    # // CHANGED: one snapshot, including detached HEAD. Probe failures never grant cache hits.
    try:
        status = subprocess.run(
            ["git", "status", "--porcelain=v2", "--branch", "--no-ahead-behind", "-z"],
            cwd=cwd, capture_output=True,
        )
    except OSError:
        return None, False
    if status.returncode:
        return None, False
    rows = status.stdout.split(b"\0")
    oid = next((row[13:] for row in rows if row.startswith(b"# branch.oid ")), b"")
    if not re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", oid):
        return None, False
    return oid.decode("ascii"), any(row and not row.startswith(b"# ") for row in rows)


def kill_tree(pid: int) -> None:
    """Kill a whole process tree; orphans otherwise keep worktrees locked on Windows."""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True, check=False
        )
        return
    try:
        import os
        import signal

        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except Exception:  # noqa: BLE001 - best effort, never mask the timeout
        subprocess.run(["kill", "-9", str(pid)], capture_output=True, check=False)


def run_command(cmd: str, cwd: str, timeout_s: float | None) -> tuple[int, str, bool]:
    """Execute and return (exit_code, combined output, timed_out)."""
    kwargs: dict = dict(
        shell=True,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if sys.platform != "win32":
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)  # noqa: S602 - command is operator-supplied by design

    try:
        out, err = proc.communicate(timeout=timeout_s)
        timed_out = False
    except subprocess.TimeoutExpired:
        kill_tree(proc.pid)
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:  # pragma: no cover - hard-kill failure path
            out, err = "", ""
        timed_out = True
    return proc.returncode if proc.returncode is not None else -1, (out or "") + ("\n" + err if err else ""), timed_out


def compute_input_digest(cwd: Path, cmd_label: str, input_files: list[str] | None = None) -> str:
    """Compute a deterministic digest of command + git diff/status + untracked/declared input contents."""
    h = hashlib.sha256()
    h.update(cmd_label.encode("utf-8", errors="replace"))
    for rel in sorted(input_files or []):
        fpath = Path(rel) if Path(rel).is_absolute() else (cwd / rel)
        h.update(f"INPUT:{rel}\n".encode("utf-8", errors="replace"))
        if fpath.is_file():
            h.update(fpath.read_bytes())
    try:
        # // CHANGED: independent reads, with identical status, file and patch digest order.
        with ThreadPoolExecutor(max_workers=1) as pool:
            patch = pool.submit(subprocess.run, ["git", "diff", "--no-color", "--binary", "HEAD"],
                                cwd=str(cwd), capture_output=True)
            st = subprocess.run(["git", "-c", "core.quotepath=false", "status", "--porcelain", "-z",
                                 "--untracked-files=all"], cwd=str(cwd), capture_output=True)
        if st.returncode == 0:
            h.update(st.stdout)
            paths = iter(st.stdout.split(b"\0")[:-1])
            for entry in paths:
                status, raw_path = entry[:2], entry[3:]
                if b"R" in status or b"C" in status:
                    next(paths)  # Porcelain -z lists the rename/copy source after the destination.
                rel = os.fsdecode(raw_path)
                if ".project/03_EVIDENCE/" in rel.replace("\\", "/"):
                    continue
                path = cwd / rel
                if path.is_file():
                    h.update(len(raw_path).to_bytes(8, "big"))
                    h.update(raw_path)
                    h.update(hashlib.sha256(path.read_bytes()).digest())
        df = patch.result()
        if df.returncode == 0:
            h.update(df.stdout)
    except OSError:
        pass
    return h.hexdigest()


def is_skip_output(lines: list[str]) -> bool:
    """Return True when the last non-empty stripped line starts with SKIP:."""
    non_empty = [ln.strip() for ln in lines if ln.strip()]
    return bool(non_empty and non_empty[-1].startswith("SKIP:"))


def load_verify_ledger(ledger_path: Path) -> dict[str, dict]:
    if not ledger_path.is_file():
        return {}
    try:
        data = json.loads(ledger_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("records"), dict):
            return data["records"]
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if isinstance(v, dict)}
    except (OSError, UnicodeError, json.JSONDecodeError):
        pass
    return {}


def save_verify_ledger(ledger_path: Path, records: dict[str, dict]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"version": 1, "records": records}
    ledger_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_evidence(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# --- Lightweight deterministic evals (~44 lines) ---
PLACEHOLDERS = ("- TBD", "<replace_with_real_test_cmd>", "(Record all created or modified file paths here)",
                "(Record key implementation and scope decisions here)")
PROOF_LABELS = ("Claim", "Command", "Exit Code", "Observed", "Unverified")


def _violation(rule_id: str, file: Path | str, line: int, reason: str, fix_hint: str) -> dict:
    return {"rule_id": rule_id, "file": str(file).replace("\\", "/"), "line": line, "reason": reason, "fix_hint": fix_hint}


def eval_project_artifacts(target: Path) -> list[dict]:
    """Verify present .project/ artifacts have headings and no untouched placeholders."""
    names = ("00_PRD.md", "01_VERIFY_SPEC.md", "02_PROGRESS.md")
    root = target / ".project" if target.is_dir() and (target / ".project").is_dir() and not any(
        (target / n).exists() for n in names) else target
    present = [root / n for n in names if (root / n).is_file()]
    if not present:
        return [_violation("EVAL_PROJECT_MISSING", root, 0, "No .project/ spec or progress files found.",
                           "Create 00_PRD.md, 01_VERIFY_SPEC.md, or 02_PROGRESS.md.")]
    violations: list[dict] = []
    for p in present:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        if not any(ln.strip() for ln in lines):
            violations.append(_violation("EVAL_PROJECT_EMPTY", p, 0, f"{p.name} is empty.", f"Populate {p.name}."))
            continue
        if not any(re.match(r"^#\s+\S", ln) for ln in lines) or not any(re.match(r"^##\s+\S", ln) for ln in lines):
            violations.append(_violation("EVAL_PROJECT_HEADINGS", p, 1, f"{p.name} lacks '#' or '##' headings.",
                                         f"Add '# ' title and '## ' section headings to {p.name}."))
        for idx, ln in enumerate(lines, 1):
            for ph in PLACEHOLDERS:
                if ph in ln:
                    violations.append(_violation("EVAL_PROJECT_PLACEHOLDER", p, idx, f"Placeholder '{ph}' in {p.name}.",
                                                 f"Replace '{ph}' with concrete project details."))
    return violations


def eval_proof_reports(target: Path) -> list[dict]:
    """Verify verification reports contain valid [PROOF-OF-BITE] structured blocks."""
    files = sorted(target.glob("*.md")) if target.is_dir() else ([target] if target.is_file() else [])
    if not files:
        return [_violation("EVAL_PROOF_MISSING", target, 0, "Verification report file not found.",
                           "Provide a markdown report with [PROOF-OF-BITE] blocks.")]
    violations: list[dict] = []
    for p in files:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        starts = [i for i, ln in enumerate(lines) if ln.strip().startswith("[PROOF-OF-BITE]")]
        if not starts:
            violations.append(_violation("EVAL_PROOF_NO_BLOCKS", p, 1, "Zero [PROOF-OF-BITE] blocks found.",
                                         "Include at least one [PROOF-OF-BITE] block with all 5 required labels."))
            continue
        for pos, s_idx in enumerate(starts):
            vals: dict[str, str] = {}
            for ln in lines[s_idx + 1:(starts[pos + 1] if pos + 1 < len(starts) else len(lines))]:
                if ln.strip().startswith("```") or re.match(r"^#{1,6}\s", ln):
                    break
                if m := re.match(r"^(?:[-*]\s*)?(Claim|Command|Exit Code|Observed|Unverified)\s*:\s*(.*)$", ln.strip()):
                    vals[m.group(1)] = m.group(2).strip()
            for lbl in PROOF_LABELS:
                if not vals.get(lbl):
                    violations.append(_violation("EVAL_PROOF_MISSING_FIELD", p, s_idx + 1,
                                                 f"[PROOF-OF-BITE] missing non-empty '{lbl}:'.",
                                                 f"Provide a non-empty '{lbl}:' value in the [PROOF-OF-BITE] block."))
            if vals.get("Exit Code") and not re.fullmatch(r"-?\d+", vals["Exit Code"]):
                violations.append(_violation("EVAL_PROOF_BAD_EXIT_CODE", p, s_idx + 1,
                                             "Exit Code must parse as an integer.",
                                             "Set 'Exit Code:' to the exact integer exit code."))
    return violations


def emit_json_result(violations: list[dict]) -> None:
    payload = {"status": "fail" if violations else "pass", "violations": violations}
    print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a deterministic check with bounded output.")
    parser.add_argument("--cmd", default="", help="Command string to execute.")
    parser.add_argument("--cwd", default=".", help="Working directory.")
    parser.add_argument("--window", type=int, default=25, help="Max output lines on failure (default: 25).")
    parser.add_argument("--log-file", default="", help="Optional path to save full raw output.")
    parser.add_argument("--timeout", type=float, default=0.0, help="Seconds before the process tree is killed (0 = none).")
    parser.add_argument(
        "--evidence",
        default="",
        help=(
            "Optional path for the machine-readable JSON report "
            "(cmd, cmd_sha256, cwd, exit_code, duration_ms, ts, git_head_sha, git_dirty, tail). "
            "Relative paths resolve against --cwd; parent directories are created."
        ),
    )
    parser.add_argument("--hint", default="", help="Optional fix hint printed to stderr on failure.")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format: text (default) or json.")
    parser.add_argument("--eval-project", default="", help="Validate .project/ spec and progress artifacts at path.")
    parser.add_argument("--eval-proof", default="", help="Validate [PROOF-OF-BITE] blocks in report file or directory.")
    parser.add_argument("--ledger", default="", help="Optional verify_ledger.json path for incremental caching.")
    parser.add_argument("--assertion-id", default="", help="Optional assertion ID key in verify_ledger.json.")
    parser.add_argument("--input-digest", default="", help="Optional input digest override for verify_ledger.json.")
    parser.add_argument("--input-files", default="", help="Comma-separated declared input files to hash for cache safety.")
    parser.add_argument("--no-cache", action="store_true", help="Bypass verify_ledger.json cache and force execution.")
    args = parser.parse_args()

    if not args.cmd and not args.eval_project and not args.eval_proof:
        parser.error("at least one of --cmd, --eval-project, or --eval-proof is required")

    target_dir = Path(args.cwd)
    cmd_label = args.cmd or " ".join(
        part for part in (
            f"--eval-project {args.eval_project}" if args.eval_project else "",
            f"--eval-proof {args.eval_proof}" if args.eval_proof else "",
        ) if part
    )
    ledger_path: Path | None = None
    assertion_id = args.assertion_id or sha256_text(cmd_label)[:12]
    input_files = [f.strip() for f in args.input_files.split(",") if f.strip()]
    # // CHANGED: only a ledger or evidence uses an input digest.
    input_digest = args.input_digest
    if args.ledger and args.no_cache and not input_digest:
        # // CHANGED: no cache can be accepted here. Both inputs precede execution.
        with ThreadPoolExecutor(max_workers=1) as pool:
            probe = pool.submit(git_probe, target_dir)
            input_digest = compute_input_digest(target_dir, cmd_label, input_files=input_files)
            head_sha, dirty = probe.result()
    else:
        if args.ledger or args.evidence:
            input_digest = input_digest or compute_input_digest(target_dir, cmd_label, input_files=input_files)
        if args.ledger:
            head_sha, dirty = git_probe(target_dir)
    if args.ledger:
        ledger_path = Path(args.ledger)
        if not ledger_path.is_absolute():
            ledger_path = target_dir / ledger_path
        if not args.no_cache and head_sha:
            records = load_verify_ledger(ledger_path)
            cached = records.get(assertion_id)
            if (
                isinstance(cached, dict)
                and cached.get("verdict") == "PASS"
                and not cached.get("skipped")
                and cached.get("head_sha") == head_sha
                and cached.get("input_digest") == input_digest
            ):
                if args.evidence:
                    ev_path = Path(args.evidence)
                    if not ev_path.is_absolute():
                        ev_path = target_dir / ev_path
                    write_evidence(
                        ev_path,
                        {
                            "cmd": cmd_label,
                            "cmd_sha256": sha256_text(cmd_label),
                            "cwd": str(target_dir.resolve()),
                            "exit_code": 0,
                            "duration_ms": 0,
                            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                            "git_head_sha": head_sha,
                            "git_dirty": dirty,
                            "cached": True,
                            "status": "PASS",
                            "verdict": "PASS",
                            "input_digest": input_digest,
                            "tail": "[CACHED PASS] reused verify_ledger.json",
                        },
                    )
                if args.format == "json":
                    print(json.dumps({"status": "pass", "violations": [], "cached": True},
                                     separators=(",", ":"), ensure_ascii=False), flush=True)
                else:
                    print(f"[PASS] (cached) exit_code=0 | duration_ms=0 | cmd={cmd_label}")
                return 0

    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()

    exit_code = 0
    combined = ""
    timed_out = False
    violations: list[dict] = []

    if args.cmd:
        exit_code, combined, timed_out = run_command(args.cmd, args.cwd, args.timeout or None)
    if args.eval_project:
        violations.extend(eval_project_artifacts(Path(args.eval_project)))
    if args.eval_proof:
        violations.extend(eval_proof_reports(Path(args.eval_proof)))

    duration_ms = int((time.perf_counter() - started) * 1000)

    lines = [ln for ln in combined.splitlines() if ln.strip() != ""]
    if timed_out:
        exit_code = TIMEOUT_EXIT_CODE
        lines.append(f"[TIMEOUT] killed process tree after {args.timeout}s")

    if violations and exit_code == 0:
        exit_code = 1
    if violations:
        lines.extend(f"[{v['rule_id']}] {v['file']}:{v['line']} - {v['reason']}" for v in violations)

    if args.log_file:
        log_path = Path(args.log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(combined, encoding="utf-8")

    skipped_run = (exit_code == 0) and is_skip_output(lines)
    verdict_label = "SKIP" if skipped_run else ("PASS" if exit_code == 0 else "FAIL")
    if ledger_path is not None and head_sha:  # // CHANGED: one path for PASS, FAIL and SKIP.
        records = load_verify_ledger(ledger_path)
        records[assertion_id] = {
            "assertion_id": assertion_id,
            "cmd": cmd_label,
            "head_sha": head_sha,
            "input_digest": input_digest,
            "result_sha": sha256_text(combined),
            "verdict": verdict_label,
            "skipped": skipped_run,
            "duration_ms": duration_ms,
        }
        save_verify_ledger(ledger_path, records)
    evidence_path: Path | None = None
    if args.evidence:
        target_dir = Path(args.cwd)
        evidence_path = Path(args.evidence)
        if not evidence_path.is_absolute():
            evidence_path = target_dir / evidence_path
        head_sha, dirty = git_probe(target_dir)
        write_evidence(
            evidence_path,
            {
                "cmd": cmd_label,
                "cmd_sha256": sha256_text(cmd_label),
                "cwd": str(target_dir.resolve()),
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "ts": started_at,
                "git_head_sha": head_sha,
                "git_dirty": dirty,
                "tail": build_tail(lines),
                **({"cached": False, "status": verdict_label, "verdict": verdict_label, "input_digest": input_digest}
                   if ledger_path is not None or skipped_run else {}),
            },
        )

    if args.format == "json":
        if skipped_run:
            print(json.dumps({"status": "SKIP", "verdict": "SKIP", "violations": []}), flush=True)
            return 0
        if exit_code == 0:
            emit_json_result([])
            return 0
        out_violations = list(violations)
        if args.cmd and not any(v["rule_id"] == "CHECK_COMMAND_FAILED" for v in out_violations):
            # Keep JSON output compact and bounded; avoid echoing raw command logs if cmd failed alongside evals or alone.
            if not out_violations or (timed_out or (exit_code != 0 and not violations)):
                hint = args.hint or "Inspect the failing assertion/stack frame, fix the root cause, and re-run."
                out_violations.insert(0, _violation(
                    "CHECK_COMMAND_FAILED", ".", 0,
                    f"Command failed with exit_code={exit_code}",
                    hint,
                ))
        emit_json_result(out_violations)
        return exit_code

    if exit_code == 0:
        tail = extract_bounded_snippet(lines[-3:], 3) if lines else ["(no output)"]  # // CHANGED
        print(f"[{verdict_label}] exit_code=0 | duration_ms={duration_ms} | cmd={cmd_label}")
        for ln in tail:
            print(f"  {ln}")
        if evidence_path:
            print(f"[EVIDENCE] {evidence_path.resolve()}")
        return 0

    snippet = extract_bounded_snippet(lines, max(10, args.window))
    sys.stderr.write(f"[FAIL] exit_code={exit_code} | duration_ms={duration_ms} | cmd={cmd_label}\n")
    for ln in snippet:
        sys.stderr.write(f"{ln}\n")
    if args.hint:
        sys.stderr.write(f"[FIX HINT] {args.hint}\n")
    elif violations:
        sys.stderr.write(f"[FIX HINT] {violations[0]['fix_hint']}\n")
    else:
        sys.stderr.write(
            "[FIX HINT] Inspect the failing assertion/stack frame above, fix the root cause (do not weaken tests), and re-run.\n"
        )
    if args.log_file:
        sys.stderr.write(f"[FULL LOG] {args.log_file}\n")
    if evidence_path:
        sys.stderr.write(f"[EVIDENCE] {evidence_path.resolve()}\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
