#!/usr/bin/env python3
"""PED v5.1 Diff-Scoped 0-Token Mutation Probe (pure Python).

Features:
- Diff-scoped targeting via `git diff <base>..HEAD` (or explicit --files / --lines),
  capped at --max-mutants (default 8) for fast seconds-level feedback.
- Deterministic single-point AST + token mutations on changed executable logic:
  < <-> <=, > <-> >=, == <-> !=, and <-> or, True <-> False.
- Strict isolation: copies target repo into a temporary directory (never mutates
  the live working tree; safe for linked Git worktrees).
- Baseline sanity: runs --test-cmd on the unmutated isolated copy FIRST and
  aborts with status "BASELINE_FAILED" (exit 1) if baseline tests fail.
- Exits 0 only when baseline_passed is True and survivors is empty (or status is
  "NO_MUTANTS_IN_DIFF").
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tokenize
from codecs import escape_decode
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MUTATION_MAP: dict[str, str] = {
    "<": "<=",
    "<=": "<",
    ">": ">=",
    ">=": ">",
    "==": "!=",
    "!=": "==",
    "and": "or",
    "or": "and",
    "True": "False",
    "False": "True",
}

COMPARE_TOKENS = {"<", "<=", ">", ">=", "==", "!="}
BOOLOP_TOKENS = {"and", "or"}
BOOLCONST_TOKENS = {"True", "False"}

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
IGNORED_DIR_NAMES = {
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}
IGNORED_COPY_PATTERNS = shutil.ignore_patterns(*sorted(IGNORED_DIR_NAMES))


@dataclass(frozen=True)
class Mutant:
    file: str
    line: int
    col: int
    start_char: int
    end_char: int
    original: str
    mutated: str
    line_text: str


class GitDiffError(RuntimeError):
    """Raised when git diff fails (e.g., invalid base ref)."""


class TargetPathError(ValueError):
    """Raised when a target path escapes the repository or isolated workspace."""


class WorkspaceIsolationError(RuntimeError):
    """Raised when git ls-files fails inside a Git repository."""


def _run_cmd(
    cmd: str | list[str],
    cwd: Path,
    timeout: int = 60,
    shell: bool = False,
    truncate: bool = True,
) -> tuple[int, str, bool]:
    """Run a command and return (exit_code, combined_output, timed_out)."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=shell,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        if truncate:
            combined = combined[-4000:]
        return proc.returncode, combined, False
    except subprocess.TimeoutExpired:
        return 124, f"Command timed out after {timeout}s", True


def _format_test_cmd(test_cmd: str) -> str:
    return test_cmd.replace("{PYTHON}", f'"{sys.executable}"')


def _parse_git_diff_lines(repo: Path, base: str | None) -> dict[str, set[int]]:
    """Return {rel_posix_path: set_of_changed_line_numbers} from git diff."""
    if base is None:
        rc, _, _ = _run_cmd(["git", "rev-parse", "--verify", "HEAD~1"], cwd=repo)
        if rc == 0:
            diff_range = "HEAD~1..HEAD"
        else:
            # Single-commit repository: diff against Git's empty tree hash.
            diff_range = "4b825dc642cb6eb9a060e54bf8d69288fbee4904..HEAD"
    else:
        diff_range = f"{base}..HEAD"

    rc, out, _ = _run_cmd(
        ["git", "-c", "core.quotePath=false", "diff", "--unified=0", diff_range, "--", "*.py"],
        cwd=repo,
        truncate=False,
    )
    if rc != 0:
        raise GitDiffError(f"git diff {diff_range} failed (exit {rc}): {out[-1000:]}")

    changed: dict[str, set[int]] = {}
    current_file: str | None = None
    # CHANGED: Git uses LF separators and can quote paths even with core.quotePath=false.
    for raw_line in out.split("\n"):
        if raw_line.startswith(("+++ b/", '+++ "b/')):
            path = raw_line[4:].removesuffix("\t")
            if path.startswith('"') and path.endswith('"'):
                escaped_path = path[1:-1].encode("utf-8")
                path = escape_decode(escaped_path)[0].decode("utf-8", errors="replace")
            current_file = path[2:]
            changed.setdefault(current_file, set())
        elif raw_line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file and raw_line.startswith("@@ "):
            m = HUNK_RE.match(raw_line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            if count > 0:
                changed[current_file].update(range(start, start + count))

    return {k: v for k, v in changed.items() if v}


def _relativize_repo_path(repo_resolved: Path, raw_path: str) -> str:
    """Resolve raw_path against repo_resolved and fail closed if outside repo_resolved."""
    candidate = (repo_resolved / raw_path).resolve()
    if not candidate.is_relative_to(repo_resolved):
        raise TargetPathError(f"Target path escapes repository root: {raw_path!r}")
    return candidate.relative_to(repo_resolved).as_posix()


def _assert_contained_write_target(ws_resolved: Path, rel_posix: str) -> Path:
    """Verify target_path is inside ws_resolved and not a symlink escaping ws_resolved."""
    target = ws_resolved / rel_posix
    # Check each path component from ws_resolved down to target for symlinks.
    cur = ws_resolved
    for part in Path(rel_posix).parts:
        cur = cur / part
        if cur.is_symlink():
            raise TargetPathError(f"Symlink target blocked in isolated workspace: {rel_posix!r}")
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(ws_resolved):
        raise TargetPathError(f"Resolved target escapes isolated workspace: {rel_posix!r}")
    return resolved_target


def _parse_explicit_targets(
    repo: Path,
    files_arg: list[str],
    lines_arg: list[str],
) -> dict[str, set[int] | None]:
    """Build {rel_posix_path: set_of_lines_or_None_for_all} from --files / --lines."""
    repo_resolved = repo.resolve()
    targets: dict[str, set[int] | None] = {}
    flat_files: list[str] = []
    for item in files_arg:
        for part in item.split(","):
            p = part.strip()
            if p:
                flat_files.append(_relativize_repo_path(repo_resolved, p))
    for f in flat_files:
        targets[f] = None

    flat_lines: list[str] = []
    for item in lines_arg:
        for part in item.split(","):
            p = part.strip()
            if p:
                flat_lines.append(p)

    for spec in flat_lines:
        if ":" in spec:
            f_part, range_part = spec.rsplit(":", 1)
            rel = _relativize_repo_path(repo_resolved, f_part.strip())
        elif len(flat_files) == 1:
            rel = flat_files[0]
            range_part = spec
        else:
            continue

        line_set = targets.get(rel)
        if line_set is None:
            line_set = set()
            targets[rel] = line_set

        if "-" in range_part:
            a_str, b_str = range_part.split("-", 1)
            line_set.update(range(int(a_str), int(b_str) + 1))
        else:
            line_set.add(int(range_part))

    # Filter out nonexistent paths.
    return {rel: lines for rel, lines in targets.items() if (repo_resolved / rel).is_file()}


def _pos_in_span(line: int, col: int, span: tuple[int, int, int, int]) -> bool:
    s_line, s_col, e_line, e_col = span
    return (s_line, s_col) <= (line, col) <= (e_line, e_col)


def collect_mutants_in_file(
    rel_posix: str,
    source: str,
    target_lines: set[int] | None,
) -> list[Mutant]:
    """Find deterministic single-point AST/token mutants on targeted lines."""
    try:
        tree = ast.parse(source, filename=rel_posix)
    except SyntaxError:
        return []

    compare_spans: list[tuple[int, int, int, int]] = []
    boolop_spans: list[tuple[int, int, int, int]] = []
    boolconst_spans: list[tuple[int, int, int, int]] = []

    for node in ast.walk(tree):
        end_lineno = getattr(node, "end_lineno", None)
        end_col = getattr(node, "end_col_offset", None)
        if end_lineno is None or end_col is None:
            continue
        span = (node.lineno, node.col_offset, end_lineno, end_col)
        if isinstance(node, ast.Compare):
            compare_spans.append(span)
        elif isinstance(node, ast.BoolOp):
            boolop_spans.append(span)
        elif isinstance(node, ast.Constant) and type(node.value) is bool:
            boolconst_spans.append(span)

    raw_lines = source.splitlines(keepends=True)
    line_offsets: list[int] = [0]
    for ln in raw_lines:
        line_offsets.append(line_offsets[-1] + len(ln))

    mutants: list[Mutant] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except tokenize.TokenError:
        return []

    for tok in tokens:
        if tok.string not in MUTATION_MAP:
            continue
        s_line, s_col = tok.start
        e_line, e_col = tok.end
        if s_line != e_line:
            continue
        if target_lines is not None and s_line not in target_lines:
            continue

        allowed = False
        if tok.string in COMPARE_TOKENS:
            allowed = any(_pos_in_span(s_line, s_col, sp) for sp in compare_spans)
        elif tok.string in BOOLOP_TOKENS:
            allowed = any(_pos_in_span(s_line, s_col, sp) for sp in boolop_spans)
        elif tok.string in BOOLCONST_TOKENS:
            allowed = any(_pos_in_span(s_line, s_col, sp) for sp in boolconst_spans)

        if not allowed:
            continue

        start_char = line_offsets[s_line - 1] + s_col
        end_char = line_offsets[e_line - 1] + e_col
        line_text = raw_lines[s_line - 1].rstrip("\r\n")
        mutants.append(
            Mutant(
                file=rel_posix,
                line=s_line,
                col=s_col,
                start_char=start_char,
                end_char=end_char,
                original=tok.string,
                mutated=MUTATION_MAP[tok.string],
                line_text=line_text.strip(),
            )
        )

    mutants.sort(key=lambda m: (m.file, m.line, m.col))
    return mutants


def _copy_repo_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_symlink():
        shutil.copy2(src, dst, follow_symlinks=False)
    elif src.is_file():
        shutil.copy2(src, dst)


def _copy_fixture_path(repo: Path, ws: Path, raw_fixture: str) -> None:
    rel = _relativize_repo_path(repo.resolve(), raw_fixture)
    src = repo / rel
    if not src.exists():
        return
    if src.is_file() or src.is_symlink():
        _copy_repo_file(src, ws / rel)
        return
    if src.is_dir():
        for child in src.rglob("*"):
            rel_child = child.relative_to(repo)
            if any(part in IGNORED_DIR_NAMES for part in rel_child.parts):
                continue
            if child.is_file() or child.is_symlink():
                _copy_repo_file(child, ws / rel_child)


def _build_isolated_workspace(
    repo: Path,
    ws: Path,
    fixtures: list[str] | None = None,
    extra_targets: list[str] | None = None,
) -> None:
    """Populate isolated workspace from Git tracked files + explicit fixtures only."""
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        ws.mkdir(parents=True, exist_ok=True)
        for raw_entry in proc.stdout.split(b"\x00"):
            if not raw_entry:
                continue
            rel = raw_entry.decode("utf-8", errors="replace")
            if any(part in IGNORED_DIR_NAMES for part in Path(rel).parts):
                continue
            src = repo / rel
            if src.exists() or src.is_symlink():
                _copy_repo_file(src, ws / rel)
        for rel in extra_targets or []:
            src = repo / rel
            if (src.exists() or src.is_symlink()) and not (ws / rel).exists():
                _copy_repo_file(src, ws / rel)
        for fix in fixtures or []:
            _copy_fixture_path(repo, ws, fix)
    else:
        # CHANGED: A subdirectory can share a Git index with an ancestor.
        if any((parent / ".git").exists() for parent in (repo, *repo.parents)):
            err_tail = proc.stderr.decode("utf-8", errors="replace").strip()[-500:]
            raise WorkspaceIsolationError(
                f"git ls-files failed inside Git repository (exit {proc.returncode}): {err_tail}"
            )
        shutil.copytree(repo, ws, symlinks=True, ignore=IGNORED_COPY_PATTERNS)


def run_mutation_probe(
    repo: Path,
    test_cmd: str,
    base: str | None = None,
    files: list[str] | None = None,
    lines: list[str] | None = None,
    max_mutants: int = 8,
    timeout: int = 60,
    fixtures: list[str] | None = None,
) -> dict[str, Any]:
    """Run diff-scoped mutation probe in an isolated temporary copy of repo."""
    t0 = time.monotonic()
    repo = repo.resolve()
    formatted_cmd = _format_test_cmd(test_cmd)

    try:
        if files or lines:
            targets = _parse_explicit_targets(repo, list(files or []), list(lines or []))
        else:
            diff_targets = _parse_git_diff_lines(repo, base)
            targets = {k: v for k, v in diff_targets.items()}
    except GitDiffError as exc:
        return {
            "status": "GIT_DIFF_FAILED",
            "baseline_passed": False,
            "error": str(exc),
            "mutants_tested": 0,
            "killed": 0,
            "survived": 0,
            "kill_rate": 0.0,
            "survivors": [],
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }
    except TargetPathError as exc:
        return {
            "status": "INVALID_TARGET_PATH",
            "baseline_passed": False,
            "error": str(exc),
            "mutants_tested": 0,
            "killed": 0,
            "survived": 0,
            "kill_rate": 0.0,
            "survivors": [],
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }

    all_mutants: list[Mutant] = []
    for rel_posix in sorted(targets.keys()):
        file_path = repo / rel_posix
        if not file_path.is_file():
            continue
        source = file_path.read_text(encoding="utf-8", errors="replace")
        all_mutants.extend(collect_mutants_in_file(rel_posix, source, targets[rel_posix]))

    selected_mutants = all_mutants[: max(0, max_mutants)]

    with tempfile.TemporaryDirectory(prefix="ped_mut_") as td:
        ws = Path(td) / "repo"
        try:
            _build_isolated_workspace(
                repo,
                ws,
                fixtures=fixtures,
                extra_targets=list(targets.keys()),
            )
        except WorkspaceIsolationError as exc:
            return {
                "status": "WORKSPACE_ISOLATION_FAILED",
                "baseline_passed": False,
                "error": str(exc),
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "timeouts": 0,
                "inconclusive": 0,
                "kill_rate": 0.0,
                "survivors": [],
                "inconclusive_mutants": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
        except TargetPathError as exc:
            return {
                "status": "INVALID_TARGET_PATH",
                "baseline_passed": False,
                "error": str(exc),
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "timeouts": 0,
                "inconclusive": 0,
                "kill_rate": 0.0,
                "survivors": [],
                "inconclusive_mutants": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
        ws_resolved = ws.resolve()

        # Verify containment of all selected mutant targets before running or writing.
        try:
            for mutant in selected_mutants:
                _assert_contained_write_target(ws_resolved, mutant.file)
        except WorkspaceIsolationError as exc:
            return {
                "status": "WORKSPACE_ISOLATION_FAILED",
                "baseline_passed": False,
                "error": str(exc),
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "timeouts": 0,
                "inconclusive": 0,
                "kill_rate": 0.0,
                "survivors": [],
                "inconclusive_mutants": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
        except TargetPathError as exc:
            return {
                "status": "SYMLINK_ESCAPE_BLOCKED",
                "baseline_passed": False,
                "error": str(exc),
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "kill_rate": 0.0,
                "survivors": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }

        # 1. Baseline sanity check on unmutated isolated copy.
        base_rc, base_out, base_timed_out = _run_cmd(formatted_cmd, cwd=ws, timeout=timeout, shell=True)
        if base_timed_out:
            return {
                "status": "INCONCLUSIVE",
                "baseline_passed": False,
                "baseline_exit_code": base_rc,
                "baseline_output": base_out,
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "timeouts": 1,
                "inconclusive": 1,
                "kill_rate": 0.0,
                "survivors": [],
                "inconclusive_mutants": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
        if base_rc != 0:
            return {
                "status": "BASELINE_FAILED",
                "baseline_passed": False,
                "baseline_exit_code": base_rc,
                "baseline_output": base_out,
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "kill_rate": 0.0,
                "survivors": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }

        # 2. Explicit no-op if zero mutable operators exist in the targeted diff.
        if not selected_mutants:
            return {
                "status": "NO_MUTANTS_IN_DIFF",
                "baseline_passed": True,
                "mutants_tested": 0,
                "killed": 0,
                "survived": 0,
                "kill_rate": 1.0,
                "survivors": [],
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }

        # 3. Apply and test each mutant one at a time, restoring immediately after.
        killed = 0
        timeouts = 0
        survivors: list[dict[str, Any]] = []
        inconclusive: list[dict[str, Any]] = []
        original_cache: dict[str, str] = {}

        for mutant in selected_mutants:
            ws_file = _assert_contained_write_target(ws_resolved, mutant.file)
            if mutant.file not in original_cache:
                original_cache[mutant.file] = ws_file.read_text(encoding="utf-8")
            orig_src = original_cache[mutant.file]
            mutated_src = (
                orig_src[: mutant.start_char]
                + mutant.mutated
                + orig_src[mutant.end_char :]
            )
            infra_err = ""
            try:
                ws_file.write_text(mutated_src, encoding="utf-8")
                rc, out_txt, timed_out = _run_cmd(
                    formatted_cmd, cwd=ws, timeout=timeout, shell=True
                )
            except (OSError, subprocess.SubprocessError) as exc:
                rc, out_txt, timed_out = 1, str(exc), False
                infra_err = str(exc)
            finally:
                ws_file.write_text(orig_src, encoding="utf-8")

            if timed_out or infra_err:
                if timed_out:
                    timeouts += 1
                inconclusive.append(
                    {
                        "file": mutant.file,
                        "line": mutant.line,
                        "original": mutant.original,
                        "mutated": mutant.mutated,
                        "reason": "timeout" if timed_out else "infra_error",
                        "detail": out_txt,
                    }
                )
            elif rc != 0:
                killed += 1
            else:
                survivors.append(
                    {
                        "file": mutant.file,
                        "line": mutant.line,
                        "original": mutant.original,
                        "mutated": mutant.mutated,
                        "context": mutant.line_text,
                        "fix_hint": (
                            f"Add or strengthen a test covering {mutant.file}:{mutant.line} "
                            f"({mutant.original} vs {mutant.mutated})."
                        ),
                    }
                )

        tested = len(selected_mutants)
        survived_count = len(survivors)
        inconclusive_count = len(inconclusive)
        kill_rate = round(killed / tested, 4) if tested > 0 else 1.0
        if inconclusive_count > 0 or timeouts > 0:
            status = "INCONCLUSIVE"
        elif survived_count == 0:
            status = "PASS"
        else:
            status = "SURVIVORS_FOUND"

        return {
            "status": status,
            "baseline_passed": True,
            "mutants_tested": tested,
            "killed": killed,
            "survived": survived_count,
            "timeouts": timeouts,
            "inconclusive": inconclusive_count,
            "kill_rate": kill_rate,
            "survivors": survivors,
            "inconclusive_mutants": inconclusive,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="PED v5.1 Diff-Scoped 0-Token Mutation Probe."
    )
    ap.add_argument("--repo", default=".", help="Target repository path (default: .)")
    ap.add_argument("--base", default=None, help="Git base ref for diff (default: HEAD~1)")
    ap.add_argument("--files", action="append", default=[], help="Explicit target file(s)")
    ap.add_argument("--lines", action="append", default=[], help="Explicit file:start-end lines")
    ap.add_argument("--test-cmd", required=True, help="Test command to run in isolated copy")
    ap.add_argument("--max-mutants", type=int, default=8, help="Max mutants to test (default: 8)")
    ap.add_argument("--timeout", type=int, default=60, help="Per-run timeout in seconds")
    ap.add_argument("--fixture", action="append", default=[], help="Extra untracked fixture path to include in isolated copy")
    args = ap.parse_args(argv)

    repo = Path(args.repo)
    if not repo.is_dir():
        print(json.dumps({"status": "FAIL", "baseline_passed": False, "error": f"Repo not found: {repo}"}))
        return 1

    report = run_mutation_probe(
        repo=repo,
        test_cmd=args.test_cmd,
        base=args.base,
        files=args.files,
        lines=args.lines,
        max_mutants=args.max_mutants,
        timeout=args.timeout,
        fixtures=args.fixture,
    )
    # CHANGED: Preserve non-ASCII paths in JSON on legacy stdout encodings.
    print(json.dumps(report, indent=2))
    ok = (
        report["baseline_passed"]
        and len(report["survivors"]) == 0
        and report.get("timeouts", 0) == 0
        and report.get("inconclusive", 0) == 0
        and report.get("status") in {"PASS", "NO_MUTANTS_IN_DIFF"}
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
