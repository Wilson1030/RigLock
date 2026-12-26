#!/usr/bin/env python3
"""PED v6.0 control-plane git gate (local-only, offline-locked, policy-driven).

  init-repo | spawn | gate | merge | abort

Enforced here, never by prompt: no remote exists; pushInsteadOf maps every URL
scheme to a dead url; pre-push exits 1; policy is read from main; the gate runs
the commands; nothing merges unless evidence matches the exact commit.
Token discipline: success prints ONE compact JSON line; failure adds a 30-line tail.
"""

from __future__ import annotations

import argparse
import ast
import configparser  # // CHANGED
import fnmatch
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from riglock.adapters import chain_pre_commit_hook, resolve_git_hooks_dir
from riglock.dispatch import (
    DispatchError, apply_windows_key_acl, decode_hmac_key, record_mac, resolve_hmac_key_file,
    validate_hmac_key, validate_task_id,
)
from riglock.gate.contract import CheckOutcome
from riglock.gate.engine import (
    UnifiedGateEngine,
    run_assertion_preservation_outcome,
    run_invariants_outcome,
    run_public_signature_lock_outcome,
    run_ratchet_outcome,
)
from riglock.gate.envelope import EXIT_FAIL, build_envelope, exit_code_for_status
from riglock.policy.authorization import verify_authorization_ticket
from riglock.policy.env import scrubbed_env
from riglock.policy.risk import (
    DEFAULT_POLICY as DEFAULT_POLICY,
    DEFAULT_VERIFY as DEFAULT_VERIFY,
    FEATURE_MAP_REL,
    HARD_PROTECTED_POLICY_PATHS as HARD_PROTECTED_POLICY_PATHS,
    POLICY_REL,
    RISK_RANK as RISK_RANK,
    TESTS as TESTS,
    VERIFY_REL,
    classify_risk,
    cyclomatic_complexity as _cyclomatic_complexity,
    glob_match as glob_match,
    glob_to_regex as glob_to_regex,
    main_feature_risk,
    normalize_posix_path as normalize_posix_path,
)

POLICY: str = POLICY_REL
VERIFY: str = VERIFY_REL
FEATURE_MAP: str = FEATURE_MAP_REL
try:
    from riglock.harnesses.run_check import compute_input_digest, sha256_text
except ImportError:  # standalone script execution without the package on sys.path
    from run_check import compute_input_digest, sha256_text  # type: ignore[import-not-found, no-redef]

DEPT = Path(__file__).resolve().parent.parent
RUN_CHECK = Path(__file__).resolve().parent / "run_check.py"
WORKTREE_ROOT = Path(os.environ.get("RIGLOCK_WORKTREE_ROOT", os.environ.get("PED_WORKTREE_ROOT", str(Path.home() / ".riglock_worktrees"))))
DEFAULT_TELEMETRY_FILE = DEPT / "telemetry.jsonl"
SPAWN_FIELDS = ("task_id", "repo_root", "branch", "worktree", "author_dispatch_id", "base_sha", "warm_lane", "spawn_id")
ACTIVE, ARCHIVE = ".project/03_EVIDENCE/active", ".project/03_EVIDENCE/archive"
NOISE_DIFF_PATTERNS = (
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock",
    "poetry.lock", "uv.lock", "*.min.js", "*.min.css", "*.map", "*.lock",
)
PREFIXES = ("https://", "http://", "ssh://", "git@")
M_START, M_END = "# --- PED v3.0 managed block ---", "# --- end PED v3.0 managed block ---"
IGNORE = [M_START, "*.db", "*.sqlite", "*.sqlite3", ".env", ".env.*", "*.log", "__pycache__/", "*.pyc",
          ".venv/", "venv/", "tmp/", ".pytest_cache/", "*screenshot*.png", "*.tmp",
          f"{ACTIVE}/", f"{ARCHIVE}/", M_END]
BANNED = (r".*\.db$", r".*\.sqlite\d?$", r".*\.env.*", r".*\.log$")
ANTI_GAMING_SKIP_MARKERS = (
    "@pytest.mark.skip",
    "@pytest.mark.xfail",
    "pytest.skip(",
    "pytest.xfail(",
    "unittest.skip",
    "#[ignore]",
    "test.skip(",
    "it.skip(",
    "describe.skip(",
    "t.Skip(",
    "t.SkipNow(",
)
ANTI_GAMING_ASSERTION_RE = re.compile(
    r"\bassert(?:_eq|_ne)?!|\bassert[A-Z]\w*\b|\bassert\b|\bexpect\s*\(|\bpytest\.raises\b"
)


def resolve_venv_python(repo: Path) -> Path:
    """Resolve repo-local venv Python cross-platform, falling back to sys.executable."""
    if os.name == "nt":
        candidates = (
            repo / ".venv" / "Scripts" / "python.exe",
            repo / ".venv" / "bin" / "python",
        )
    else:
        candidates = (
            repo / ".venv" / "bin" / "python",
            repo / ".venv" / "Scripts" / "python.exe",
        )
    for cand in candidates:
        if cand.exists():
            return cand
    return Path(sys.executable)


def make_violation(rule_id: str, file: str, line: int, reason: str, fix_hint: str) -> dict:
    """Build a structured self-heal violation dictionary."""
    return {
        "rule_id": rule_id or "GATE_ERROR",
        "file": normalize_posix_path(file) if file else ".",
        "line": int(line),
        "reason": reason or "Gate check failed.",
        "fix_hint": fix_hint or "Inspect the reported violation and re-run git_gate.py.",
    }


class GateError(RuntimeError):
    """A condition that must stop the control plane cold."""

    def __init__(self, message: str, violations: list[dict] | None = None, exit_code: int = 1) -> None:
        super().__init__(message)
        self.violations = violations or []
        self.exit_code = exit_code


def sh(cmd: Sequence[str] | str, cwd: Path, env: dict[str, str] | None = None,
       check: bool = True) -> subprocess.CompletedProcess[str]:
    clean_env = scrubbed_env(extra=env)
    proc = subprocess.run(cmd, cwd=str(cwd), shell=isinstance(cmd, str), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=clean_env)
    if check and proc.returncode != 0:
        msg = f"command failed ({proc.returncode}): {cmd}\n{proc.stdout}{proc.stderr}"
        raise GateError(msg, [make_violation("SUBPROCESS_FAILED", ".", 0,
                                             f"Command failed with exit code {proc.returncode}: {cmd}",
                                             "Inspect the subprocess error and repository state before retrying.")])
    return proc


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return sh(["git", *args], repo, check=check)


def out(repo: Path, *args: str) -> str:
    return str(git(repo, *args).stdout).strip()


def clean(repo: Path) -> bool:
    return out(repo, "status", "--porcelain") == ""


def emit(status: str, task: str = "", head: str = "", mode: str = "", diff_stat: str = "",
         evidence: str = "", fmt: str = "text", audit: dict | None = None,
         coverage: dict[str, str] | None = None, violations: list[dict] | None = None) -> None:
    audit_data = dict(audit or {})
    if fmt == "json":
        data = {
            "task": task,
            "mode": mode,
            "computed_mode": mode,
            "diff_stat": diff_stat,
            "evidence": evidence,
            "evidence_path": evidence,
            **audit_data,
        }
        payload = build_envelope(
            status=status,
            head=head or None,
            coverage=coverage or {},
            data=data,
            violations=violations or [],
        )
        print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False), flush=True)
        return
    parts = [f"status={status}"]
    if task:
        parts.append(f"task={task}")
    if head:
        parts.append(f"head={head[:12]}")
    if mode:
        parts.append(f"mode={mode}")
    if diff_stat:
        parts.append(f"diff={diff_stat}")
    if evidence:
        parts.append(f"evidence={evidence}")
    for key, val in audit_data.items():
        parts.append(f"{key}={val}")
    if violations:
        parts.append(f"violations={len(violations)}")
    print(" ".join(parts), flush=True)


def lock_values(repo: Path) -> list[str]:
    return [ln.split(maxsplit=1)[-1] for ln in
            git(repo, "config", "--local", "--get-regexp", "pushInsteadOf", check=False).stdout.splitlines()
            if ln.strip()]


def require_locks(repo: Path) -> None:
    remotes, values = out(repo, "remote").split(), lock_values(repo)
    hook = (resolve_git_hooks_dir(repo) / "pre-push").exists()
    bad = ([f"remote: {remotes}"] if remotes else []) + \
          ([f"pushInsteadOf missing {[p for p in PREFIXES if p not in values]}"]
           if len([p for p in PREFIXES if p not in values]) else []) + \
          ([] if hook else ["pre-push hook missing"])
    if bad:
        msg = "offline locks incomplete -> " + "; ".join(bad)
        raise GateError(msg, [make_violation("OFFLINE_LOCKS_INCOMPLETE", ".git/config", 0, msg,
                                             "Run git_gate.py init-repo on the repository to restore offline locks.")])


def sync_hooks(repo: Path) -> bool:
    """Non-invasively ensure active hooks dir has a chained RigLock pre-commit hook."""
    hooks_dir = resolve_git_hooks_dir(repo)
    pre_commit = hooks_dir / "pre-commit"
    before = pre_commit.read_bytes() if pre_commit.is_file() else None
    result = chain_pre_commit_hook(repo)
    after = pre_commit.read_bytes() if pre_commit.is_file() else None
    return result.get("action") in {"created", "chained"} or before != after


def cmd_hook_sync(a: argparse.Namespace) -> int:
    repo = Path(a.repo).resolve()
    updated = sync_hooks(repo)
    pre_commit = resolve_git_hooks_dir(repo) / "pre-commit"
    emit("ok", "", "", "hook-sync", f"updated={updated}", str(pre_commit),
         fmt=getattr(a, "format", "text"))
    return 0


def apply_locks(repo: Path) -> None:
    if sorted(lock_values(repo)) != sorted(PREFIXES):
        git(repo, "config", "--local", "--unset-all", "url.disabled://.pushInsteadOf", check=False)
        for prefix in PREFIXES:  # --add keeps every earlier prefix intact
            git(repo, "config", "--local", "--add", "url.disabled://.pushInsteadOf", prefix)
    if out(repo, "remote"):
        msg = "a remote exists; the control plane forbids remotes entirely"
        raise GateError(msg, [make_violation("REMOTE_FORBIDDEN", ".git/config", 0, msg,
                                             "Remove all git remotes via 'git remote remove <name>'.")])
    hook = resolve_git_hooks_dir(repo) / "pre-push"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_bytes(b"#!/bin/sh\n# PED v4.0 offline lock: this repository must never push.\n"
                     b"echo 'PED: push is physically disabled by the local control plane' >&2\nexit 1\n")
    try:
        hook.chmod(0o755)
    except OSError:
        pass
    sync_hooks(repo)


def write_ignore(repo: Path, extra: list[str]) -> None:
    path, body = repo / ".gitignore", "\n".join(IGNORE + list(extra)) + "\n"
    old = path.read_text(encoding="utf-8") if path.exists() else ""
    if M_START in old:
        head, _, tail = old.partition(M_START)
        path.write_text(head + body + tail.partition(M_END)[2].lstrip("\n"), encoding="utf-8")
    else:
        path.write_text((old.rstrip("\n") + "\n\n" if old.strip() else "") + body, encoding="utf-8")


def seed(path: Path, payload: dict) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return True


def banned_tracked(repo: Path) -> list[str]:
    return [f for f in out(repo, "ls-files").splitlines() if any(re.fullmatch(p, f) for p in BANNED)]


def main_json(repo: Path, rel: str, revision: str = "main") -> dict:
    proc = git(repo, "show", f"{revision}:{rel}", check=False)
    if proc.returncode != 0:
        msg = f"{rel} not found on {revision} (policy must live on {revision})"
        raise GateError(msg, [make_violation("POLICY_MISSING_ON_MAIN", rel, 0, msg,
                                             f"Commit {rel} on {revision} before running the gate.")])
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        msg = f"{rel} on {revision} contains invalid JSON: {exc.msg}"
        raise GateError(msg, [make_violation("POLICY_INVALID", rel, exc.lineno, msg,
                                             f"Fix JSON syntax errors in {rel} on {revision}.")]) from exc
    if not isinstance(data, dict):
        msg = f"{rel} on {revision} must be a JSON object"
        raise GateError(msg, [make_violation("POLICY_INVALID", rel, 0, msg, f"Make {rel} a JSON object.")])
    return data


def require_task_id(task: str) -> str:
    try:
        return validate_task_id(task)
    except DispatchError as exc:
        raise GateError(str(exc), [make_violation("INVALID_TASK_ID", str(task), 0, str(exc),
                                                  "Use a task id matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.")]) from exc


def _inside_root(root: Path, path: Path, label: str) -> Path:
    """Resolve path and refuse anything that escapes root, symlinks included."""
    try:
        root_res, resolved = root.resolve(), path.resolve()
    except (OSError, RuntimeError) as exc:
        raise GateError(f"cannot resolve {label}: {path}") from exc
    if resolved == root_res or not resolved.is_relative_to(root_res):
        msg = f"{label} escapes its allowed root {root_res}: {path}"
        raise GateError(msg, [make_violation("PATH_ESCAPE", str(path), 0, msg,
                                             "Keep task paths confined to the control-plane root.")])
    return resolved


def _confine_worktree(repo: Path, task: str, worktree: Path) -> Path:
    """Confine a task worktree to WORKTREE_ROOT/<repo>/<task> without following symlinks."""
    repo_dir = WORKTREE_ROOT.resolve() / repo.name
    expected = repo_dir / require_task_id(task)
    try:
        resolved = worktree.resolve()
    except (OSError, RuntimeError):
        resolved = None
    if repo_dir.is_symlink() or worktree.is_symlink() or resolved != expected:
        msg = f"worktree escapes its allowed root: {worktree}"
        raise GateError(msg, [make_violation("PATH_ESCAPE", str(worktree), 0, msg,
                                             f"Use the worktree created by spawn: {expected}")])
    return expected


def task_paths(repo: Path, task: str) -> dict:
    task = require_task_id(task)
    base = repo / ACTIVE / task
    return {"active": base, "meta": base / "meta.json", "summary": base / "gate_summary.json",
            "verdict": base / "VERDICT.md", "receipt": base / "verified_receipt.json"}


def meta_task(repo: Path, task: str) -> dict:
    p = task_paths(repo, task)["meta"]
    if not p.exists():
        msg = f"no spawn metadata for task {task}; run spawn first"
        raise GateError(msg, [make_violation("MISSING_SPAWN_META", f"{ACTIVE}/{task}/meta.json", 0, msg,
                                             f"Run 'git_gate.py spawn --repo <repo> --task {task}' first.")])
    parsed = json.loads(p.read_text(encoding="utf-8"))
    return parsed if isinstance(parsed, dict) else {}


def cmd_init_repo(a: argparse.Namespace) -> int:
    repo = Path(a.repo).resolve()
    repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        if git(repo, "init", "-b", "main", check=False).returncode != 0:
            git(repo, "init")
            git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    if not git(repo, "config", "--local", "user.name", check=False).stdout.strip():
        git(repo, "config", "--local", "user.name", "PED Control Plane")
        git(repo, "config", "--local", "user.email", "ped@localhost")
    write_ignore(repo, a.extra_ignore or [])
    apply_locks(repo)
    made = [rel for rel, body in ((POLICY, DEFAULT_POLICY), (VERIFY, DEFAULT_VERIFY)) if seed(repo / rel, body)]
    require_locks(repo)
    if banned := banned_tracked(repo):
        msg = f"forbidden files already tracked: {banned[:10]}"
        raise GateError(msg, [make_violation("BANNED_TRACKED_FILES", b, 0, f"Forbidden file tracked: {b}",
                                             "Untrack the forbidden runtime/secret file and add it to .gitignore.")
                              for b in banned[:10]])
    emit("ok", "", "", "", f"prefixes={len(lock_values(repo))} remotes={len(out(repo, 'remote').split())} "
                           f"policy={','.join(made) or 'present'}", str(repo), fmt=getattr(a, "format", "text"))
    return 0


def cmd_spawn(a: argparse.Namespace) -> int:
    repo, task = Path(a.repo).resolve(), require_task_id(a.task)
    sync_hooks(repo)
    require_locks(repo)
    if not clean(repo):
        msg = "main worktree is dirty; commit or stash before spawning"
        raise GateError(msg, [make_violation("MAIN_DIRTY", ".", 0, msg,
                                             "Commit or stash uncommitted changes on main before spawning.")])
    if banned := banned_tracked(repo):
        msg = f"forbidden files tracked on main: {banned[:10]}"
        raise GateError(msg, [make_violation("BANNED_TRACKED_FILES", b, 0, f"Forbidden file tracked on main: {b}",
                                             "Untrack the forbidden file from main before spawning.")
                              for b in banned[:10]])
    worktree = WORKTREE_ROOT / repo.name / task
    key = coordinator_hmac_key(repo, getattr(a, "hmac_key_file", ""), create=True)
    base = out(repo, "rev-parse", "main")
    warm_lane = bool(getattr(a, "warm_lane", False))
    if worktree.exists():
        if warm_lane and (worktree / ".git").exists():
            wt_status = git(worktree, "status", "--porcelain", "--untracked-files=all", check=False).stdout.strip()
            if wt_status:
                msg = f"warm lane worktree is dirty (modified or untracked files exist): {worktree}"
                raise GateError(msg, [make_violation("WARM_LANE_DIRTY", str(worktree), 0, msg,
                                                     "Clean or commit changes in the warm lane before reusing it.")])
            git(worktree, "checkout", "-B", f"task/{task}", "main")
        else:
            msg = f"worktree already exists: {worktree}"
            raise GateError(msg, [make_violation("WORKTREE_EXISTS", str(worktree), 0, msg,
                                                 f"Abort or remove existing task '{task}' before spawning again.")])
    else:
        worktree.parent.mkdir(parents=True, exist_ok=True)
        git(repo, "worktree", "add", "-b", f"task/{task}", str(worktree), "main")
    if leaked := [str(p) for p in worktree.rglob("*") if p.is_file()
                  and any(re.fullmatch(pat, p.name) for pat in BANNED)]:
        msg = f"secret/runtime file leaked into worktree: {leaked[:5]}"
        raise GateError(msg, [make_violation("BANNED_FILE_LEAKED", lk, 0, f"Secret/runtime file leaked: {lk}",
                                             "Remove leaked secret/runtime files from the repository.")
                              for lk in leaked[:5]])
    p = task_paths(repo, task)
    p["active"].mkdir(parents=True, exist_ok=True)
    author_id = (getattr(a, "author_dispatch_id", "") or os.environ.get("PED_DISPATCH_ID", "")).strip()
    clear_gate_metadata(repo, task)
    binding = {
        "task_id": task, "repo_root": str(repo), "branch": f"task/{task}",
        "worktree": str(worktree.resolve()), "base_sha": base, "warm_lane": warm_lane,
        "author_dispatch_id": author_id, "spawn_id": secrets.token_hex(16),
    }
    write_signed_record(gate_metadata_path(repo, task, "spawn.json"), key, "spawn", binding)
    p["meta"].write_text(json.dumps({**binding, "task": task,
        "main_sha_at_spawn": base, "created_at": datetime.now().astimezone().isoformat(timespec="seconds")},
        indent=2) + "\n", encoding="utf-8")
    emit("ok", task, base, "", "worktree ready", str(worktree), fmt=getattr(a, "format", "text"))
    return 0


def compile_custom_diff_rules(policy: dict) -> list[tuple[dict, list[re.Pattern[str]], re.Pattern[str]]]:
    """Validate and compile optional custom_diff_rules from RISK_POLICY.json (supports legacy and v3.2 schemas)."""
    raw_rules = policy.get("custom_diff_rules", [])
    if raw_rules is None:
        return []
    if not isinstance(raw_rules, list):
        msg = "custom_diff_rules must be a list"
        raise GateError(msg, [make_violation("POLICY_INVALID", POLICY, 0, msg,
                                             "Set custom_diff_rules to a list of rule objects in .project/RISK_POLICY.json.")])
    compiled: list[tuple[dict, list[re.Pattern[str]], re.Pattern[str]]] = []
    for idx, rule in enumerate(raw_rules):
        if not isinstance(rule, dict):
            msg = f"custom_diff_rules[{idx}] must be an object"
            raise GateError(msg, [make_violation("POLICY_INVALID", POLICY, 0, msg,
                                                 "Define each rule with id, pattern/forbid_regex, and fix_hint.")])
        rid = rule.get("id")
        rx_src = rule.get("forbid_regex") if "forbid_regex" in rule else rule.get("pattern")
        hint = rule.get("fix_hint")
        reason = rule.get("reason") or f"Matched forbidden pattern for rule '{rid}'."
        raw_globs = rule.get("path_globs") if "path_globs" in rule else rule.get("paths", ["**"])
        if isinstance(raw_globs, str):
            globs = [raw_globs] if raw_globs.strip() else ["**"]
        elif raw_globs is None:
            globs = ["**"]
        else:
            globs = raw_globs
        severity = str(rule.get("severity", "error")).lower()
        if severity not in ("error", "warning", "warn"):
            severity = "error"
        if not isinstance(rid, str) or not rid.strip() or not isinstance(reason, str) or not reason.strip() \
                or not isinstance(hint, str) or not hint.strip() or not isinstance(rx_src, str) or not rx_src \
                or not isinstance(globs, list) or not globs or not all(isinstance(g, str) and g.strip() for g in globs):
            msg = f"custom_diff_rules[{idx}] has invalid or missing fields"
            raise GateError(msg, [make_violation("POLICY_INVALID", POLICY, 0, msg,
                                                 "Provide non-empty id, pattern/forbid_regex, and fix_hint.")])
        try:
            rx = re.compile(rx_src)
        except re.error as exc:
            msg = f"custom_diff_rules[{idx}] ({rid}) has invalid regex: {exc}"
            raise GateError(msg, [make_violation("POLICY_INVALID", POLICY, 0, msg,
                                                 "Fix the regular expression syntax in pattern/forbid_regex.")]) from exc
        norm_rule = {**rule, "reason": reason, "severity": severity}
        compiled.append((norm_rule, [glob_to_regex(g) for g in globs], rx))
    return compiled


def _strip_diff_path(raw: str, prefix: str) -> str | None:
    target = raw.rstrip("\r\n")
    if target == "/dev/null":
        return None
    if target.startswith('"') and target.endswith('"'):
        target = target[1:-1]
    if target.startswith(prefix):
        target = target[len(prefix):]
    return normalize_posix_path(target)


def iter_unified_diff_lines(
    worktree: Path, diff_ref: tuple[str, ...] = ("main..HEAD",), diff_text: str | None = None
) -> Iterator[tuple[str, str | None, str | None, int, str]]:
    """Yield (op, new_file, old_file, line_no, content) for '+' and '-' hunk lines."""
    if diff_text is None:
        diff_text = git(worktree, "diff", "--unified=0", "--no-color", *diff_ref).stdout
    old_file: str | None = None
    new_file: str | None = None
    old_line = 0
    new_line = 0
    old_rem = 0
    new_rem = 0
    hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    for raw_line in diff_text.splitlines():
        if old_rem > 0 or new_rem > 0:
            if raw_line.startswith("+"):
                yield "+", new_file, old_file, new_line, raw_line[1:]
                new_line += 1
                new_rem -= 1
            elif raw_line.startswith("-"):
                yield "-", new_file, old_file, old_line, raw_line[1:]
                old_line += 1
                old_rem -= 1
            elif raw_line.startswith(" "):
                old_line += 1
                new_line += 1
                old_rem -= 1
                new_rem -= 1
            continue
        if raw_line.startswith("diff --git "):
            old_file = None
            new_file = None
        elif raw_line.startswith("--- "):
            old_file = _strip_diff_path(raw_line[4:], "a/")
        elif raw_line.startswith("+++ "):
            new_file = _strip_diff_path(raw_line[4:], "b/")
        elif m := hunk_re.match(raw_line):
            old_line = int(m.group(1))
            old_rem = int(m.group(2)) if m.group(2) is not None else 1
            new_line = int(m.group(3))
            new_rem = int(m.group(4)) if m.group(4) is not None else 1


def collect_added_lines(
    worktree: Path, diff_ref: tuple[str, ...] = ("main..HEAD",), diff_text: str | None = None
) -> dict[str, set[int]]:
    """Map normalized file path -> set of added '+' line numbers."""
    added: dict[str, set[int]] = {}
    for op, new_file, _old, line_no, _content in iter_unified_diff_lines(worktree, diff_ref, diff_text=diff_text):
        if op == "+" and new_file:
            added.setdefault(new_file, set()).add(line_no)
    return added


def collect_added_line_details(
    worktree: Path, diff_ref: tuple[str, ...] = ("main..HEAD",), diff_text: str | None = None
) -> dict[str, list[tuple[int, str]]]:
    """Map normalized file path -> sorted [(line_number, content)] for added '+' lines."""
    details: dict[str, list[tuple[int, str]]] = {}
    for op, new_file, _old, line_no, content in iter_unified_diff_lines(worktree, diff_ref, diff_text=diff_text):
        if op == "+" and new_file:
            details.setdefault(new_file, []).append((line_no, content))
    for lines in details.values():
        lines.sort()
    return details


def snapshot_index(repo: Path, dest: Path) -> None:
    """Materialize the staged git index into dest (works on unborn branches; no worktree reads)."""
    dest.mkdir(parents=True, exist_ok=True)
    prefix = dest.resolve().as_posix().rstrip("/") + "/"
    proc = sh(["git", "checkout-index", "--all", f"--prefix={prefix}"], repo, check=False)
    if proc.returncode != 0:
        msg = f"failed to snapshot the git index: {(proc.stdout + proc.stderr).strip()[:300]}"
        raise GateError(msg, [make_violation("INDEX_SNAPSHOT_FAILED", ".", 0, msg,
                                             "Ensure the index is readable (no unmerged entries) and retry.")])


def snapshot_revision(repo: Path, revision: str, dest: Path) -> None:
    """Materialize raw Git blobs without checkout or archive transformations."""
    try:
        dest = dest.resolve()
        dest.mkdir(parents=True, exist_ok=True)
        entries = _snapshot_tree_entries(repo, revision, dest)
        objects = b"".join(oid + b"\n" for mode, oid, _ in entries if mode != b"160000")
        batch = subprocess.run(
            ["git", "cat-file", "--batch"], cwd=repo, input=objects, capture_output=True, check=True,
        )
        blobs = io.BytesIO(batch.stdout)
        links: list[tuple[Path, Path]] = []
        for mode, oid, target in entries:
            if mode == b"160000":
                # The tree records only a gitlink, not the submodule's files.
                target.mkdir(parents=True)
                continue
            content = _snapshot_blob(blobs, oid)
            target.parent.mkdir(parents=True, exist_ok=True)
            if mode == b"120000":
                links.append((target, Path(os.fsdecode(content))))
                continue
            with target.open("xb") as file:
                file.write(content)
            if mode == b"100755":
                target.chmod(target.stat().st_mode | 0o111)
        for target, link in links:
            resolved = (target.parent / link).resolve()
            if link.anchor or not resolved.is_relative_to(dest):
                raise ValueError(f"symlink leaves snapshot: {target.relative_to(dest)}")
            target.symlink_to(link, target_is_directory=resolved.is_dir())
        for target, _ in links:
            if not target.resolve().is_relative_to(dest):
                raise ValueError(f"symlink chain leaves snapshot: {target.relative_to(dest)}")
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        detail = (exc.stderr or b"").decode(errors="replace").strip() if isinstance(
            exc, subprocess.CalledProcessError
        ) else str(exc)
        msg = f"failed to materialize the tree of {revision}: {detail[:300]}"
        raise GateError(msg, [make_violation("REVISION_SNAPSHOT_FAILED", ".", 0, msg,
                                             "Verify the tree entries are readable before retrying.")]) from exc


def _snapshot_tree_entries(repo: Path, revision: str, dest: Path) -> list[tuple[bytes, bytes, Path]]:
    listing = subprocess.run(
        ["git", "ls-tree", "-r", "-z", "--full-tree", revision, "--"],
        cwd=repo, capture_output=True, check=True,
    )
    entries: list[tuple[bytes, bytes, Path]] = []
    for record in listing.stdout.split(b"\0"):
        if not record:
            continue
        header, raw_path = record.split(b"\t", 1)
        mode, kind, oid = header.split()
        path = Path(os.fsdecode(raw_path))
        target = dest / path
        windows_alias = os.name == "nt" and (b"\\" in raw_path or b":" in raw_path)
        if path.anchor or windows_alias or ".." in path.parts or not target.resolve().is_relative_to(dest):
            raise ValueError(f"invalid tree path: {path}")
        if (kind, mode) not in ((b"blob", b"100644"), (b"blob", b"100755"),
                               (b"blob", b"120000"), (b"commit", b"160000")):
            raise ValueError(f"unsupported tree entry: {path}")
        entries.append((mode, oid, target))
    return entries


def _snapshot_blob(blobs: io.BytesIO, oid: bytes) -> bytes:
    header = blobs.readline().split()
    if len(header) != 3 or header[:2] != [oid, b"blob"]:
        raise ValueError(f"missing blob {oid.decode()}")
    length = int(header[2])
    content = blobs.read(length)
    if len(content) != length or blobs.read(1) != b"\n":
        raise ValueError(f"incomplete blob {oid.decode()}")
    return content


def check_comment_noise(
    worktree: Path, diff_ref: tuple[str, ...] = ("main..HEAD",), diff_text: str | None = None,
    source_loader: Callable[[str], str] | None = None,
) -> list[dict]:
    """Flag COMMENT_NOISE (narration comments, commented-out dead code) on added diff lines."""
    try:
        from riglock.harnesses import static_quality_gate
    except ImportError:  # pragma: no cover - standalone script mode
        import static_quality_gate  # type: ignore[import-not-found, no-redef]
    violations: list[dict] = []
    added = collect_added_line_details(worktree, diff_ref, diff_text=diff_text)
    for rel, lines in sorted(added.items()):
        if not rel.endswith(static_quality_gate.COMMENT_SCAN_SUFFIXES):
            continue
        source = source_loader(rel) if source_loader is not None else None
        if source is None:
            target = worktree / rel
            if target.is_file():
                source = target.read_text(encoding="utf-8", errors="replace")
        for hit in static_quality_gate.detect_comment_noise(rel, lines, source=source):
            violations.append(make_violation(
                "COMMENT_NOISE", rel, int(hit["line"]), str(hit["detail"]), str(hit["fix_hint"]),
            ))
    return violations


def check_custom_diff_rules(
    worktree: Path, policy: dict, diff_ref: tuple[str, ...] = ("main..HEAD",),
    warnings_out: list[dict] | None = None, diff_text: str | None = None,
) -> list[dict]:
    """Scan added '+' lines against custom_diff_rules without leaking matched content."""
    compiled = compile_custom_diff_rules(policy)
    if not compiled:
        return []
    violations: list[dict] = []
    for op, new_file, _old_file, line_no, content in iter_unified_diff_lines(worktree, diff_ref, diff_text=diff_text):
        if op != "+" or new_file is None:
            continue
        for rule, path_regexes, forbid_rx in compiled:
            if any(pr.match(new_file) for pr in path_regexes) and forbid_rx.search(content):
                v = make_violation(rule["id"], new_file, line_no, rule["reason"], rule["fix_hint"])
                v.pop("reason", None)
                if rule.get("severity") in ("warning", "warn") and warnings_out is not None:
                    warnings_out.append(v)
                else:
                    violations.append(v)
    return violations


def is_anti_gaming_test_file(path: str) -> bool:
    """Match test files against immutable anti-gaming patterns using POSIX-normalized paths."""
    norm = normalize_posix_path(path)
    if not norm:
        return False
    if glob_match(norm, "tests/**") or glob_match(norm, "**/tests/**"):
        return True
    name = norm.rsplit("/", 1)[-1]
    return any(glob_match(name, pat) for pat in ("*_test.*", "*.test.*", "*.spec.*", "test_*.py"))


_CONFIG_BYPASS_FILES = (".pytest.ini", "pytest.ini", "tox.ini", "noxfile.py", "setup.cfg", "pyproject.toml")
_CONFIG_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pytest_collection_modifyitems", re.compile(r"\bpytest_collection_modifyitems\b")),
    ("collect_ignore_glob", re.compile(r"\bcollect_ignore_glob\b")),
    ("collect_ignore", re.compile(r"\bcollect_ignore\b")),
)
_PY_SKIP_MARK_ATTRS = frozenset({"skip", "skipif", "xfail"})
_PY_UNITTEST_SKIP_ATTRS = frozenset({"skip", "skipIf", "skipUnless", "expectedFailure"})


def _is_test_runner_config_file(path: str) -> bool:
    norm = normalize_posix_path(path)
    if not norm:
        return False
    name = norm.rsplit("/", 1)[-1].lower()
    if name == "conftest.py":
        return True
    return name in _CONFIG_BYPASS_FILES


def _pytest_options(source: str, name: str) -> list[str]:
    # // CHANGED: Parse only the effective pytest section without interpolation.
    section = "tool:pytest" if name == "setup.cfg" else "pytest"
    if name == "pyproject.toml":
        section = "tool.pytest.ini_options"
        try:
            import tomllib

            opts = tomllib.loads(source)["tool"]["pytest"]["ini_options"].get("addopts", "")
        except (KeyError, TypeError, AttributeError):
            return []
        except (ImportError, ValueError):
            pass  # Python 3.10 or malformed TOML: fall back to section parsing.
        else:
            if isinstance(opts, list):
                return [token for item in opts if isinstance(item, str) for token in _split_options(item)]
            return _split_options(opts) if isinstance(opts, str) else []
    parser = configparser.RawConfigParser(strict=False, default_section="", inline_comment_prefixes=("#", ";"))
    try:
        setattr(parser, "optionxform", str)  # // CHANGED: pytest keys are case-sensitive.
        parser.read_string(source)
    except configparser.Error:
        return []
    value = parser.get(section, "addopts", fallback="")
    return _split_options(value.strip("[]") if name == "pyproject.toml" else value)


def _split_options(value: str) -> list[str]:
    try:
        return shlex.split(value, posix=True)
    except ValueError:
        return value.replace('"', "").replace("'", "").split()


def _addopts_bypass(tokens: list[str]) -> str:
    for pos, token in enumerate(tokens):
        if token.split("=", 1)[0] in {"--ignore", "--ignore-glob", "--deselect"}:
            return token.split("=", 1)[0]
        if not re.match(r"^-[A-Za-z]", token):
            continue
        for offset, flag in enumerate(token[1:], 2):
            if flag in "km":
                return "-" + flag
            if flag == "p":
                arg = token[offset:] or (tokens[pos + 1] if pos + 1 < len(tokens) else "")
                if arg.startswith("no:"):
                    return "-p no:"
                break
            if not flag.isalpha():
                break
    return ""


def _collect_python_skip_violations(
    file_path: str, source: str, added_lines: set[int]
) -> list[dict]:
    """Detect newly added pytest/unittest skip constructs via Python AST (ignores comments/docstrings)."""
    if not added_lines:
        return []
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return []

    pytest_aliases: set[str] = {"pytest"}
    mark_aliases: set[str] = set()
    unittest_aliases: set[str] = {"unittest"}
    skip_func_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name == "pytest":
                    pytest_aliases.add(local)
                elif alias.name == "unittest":
                    unittest_aliases.add(local)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "pytest":
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "mark":
                        mark_aliases.add(local)
                    elif alias.name in {"skip", "xfail"}:
                        skip_func_aliases.add(local)
            elif mod in {"unittest", "unittest.case"}:
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name in _PY_UNITTEST_SKIP_ATTRS:
                        skip_func_aliases.add(local)

    def _dotted_name(expr: ast.expr) -> str:
        parts: list[str] = []
        cur: ast.expr = expr
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    # Propagate local/module alias assignments (e.g., `m = pytest.mark`, `s = m.skip`, `pt = pytest`).
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            rhs = _dotted_name(node.value)
            if not rhs:
                continue
            parts = rhs.split(".")
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    continue
                name = target.id
                if len(parts) == 1:
                    src = parts[0]
                    if src in pytest_aliases and name not in pytest_aliases:
                        pytest_aliases.add(name)
                        changed = True
                    elif src in mark_aliases and name not in mark_aliases:
                        mark_aliases.add(name)
                        changed = True
                    elif src in unittest_aliases and name not in unittest_aliases:
                        unittest_aliases.add(name)
                        changed = True
                    elif src in skip_func_aliases and name not in skip_func_aliases:
                        skip_func_aliases.add(name)
                        changed = True
                elif len(parts) == 2:
                    root, attr = parts
                    if root in pytest_aliases and attr == "mark" and name not in mark_aliases:
                        mark_aliases.add(name)
                        changed = True
                    elif root in pytest_aliases and attr in {"skip", "xfail"} and name not in skip_func_aliases:
                        skip_func_aliases.add(name)
                        changed = True
                    elif root in mark_aliases and attr in _PY_SKIP_MARK_ATTRS and name not in skip_func_aliases:
                        skip_func_aliases.add(name)
                        changed = True
                    elif root in unittest_aliases and attr in _PY_UNITTEST_SKIP_ATTRS and name not in skip_func_aliases:
                        skip_func_aliases.add(name)
                        changed = True
                elif len(parts) == 3:
                    root, mid, attr = parts
                    if root in pytest_aliases and mid == "mark" and attr in _PY_SKIP_MARK_ATTRS and name not in skip_func_aliases:
                        skip_func_aliases.add(name)
                        changed = True
                    elif root in unittest_aliases and mid == "case" and attr in _PY_UNITTEST_SKIP_ATTRS and name not in skip_func_aliases:
                        skip_func_aliases.add(name)
                        changed = True

    def _is_skip_expr(expr: ast.expr) -> str | None:
        target = expr.func if isinstance(expr, ast.Call) else expr
        dotted = _dotted_name(target)
        if not dotted:
            return None
        parts = dotted.split(".")
        if len(parts) == 1 and parts[0] in skip_func_aliases:
            return dotted
        if len(parts) == 2:
            root, attr = parts
            if root in pytest_aliases and attr in {"skip", "xfail"}:
                return dotted
            if root in mark_aliases and attr in _PY_SKIP_MARK_ATTRS:
                return dotted
            if root in unittest_aliases and attr in _PY_UNITTEST_SKIP_ATTRS:
                return dotted
            if attr.startswith("skipTest") and isinstance(expr, ast.Call):
                return dotted
        if len(parts) == 3:
            root, mid, attr = parts
            if root in pytest_aliases and mid == "mark" and attr in _PY_SKIP_MARK_ATTRS:
                return dotted
            if root in unittest_aliases and mid == "case" and attr in _PY_UNITTEST_SKIP_ATTRS:
                return dotted
        return None

    hits: list[dict] = []
    seen_lines: set[tuple[int, str]] = set()

    def _record(lineno: int, label: str) -> None:
        key = (lineno, label)
        if lineno in added_lines and key not in seen_lines:
            seen_lines.add(key)
            hits.append(make_violation(
                "anti_gaming_test_skip",
                file_path,
                lineno,
                f"Newly introduced test skip/xfail construct '{label}' is forbidden.",
                "Remove the skip/xfail construct and make the test pass deterministically.",
            ))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                label = _is_skip_expr(dec)
                if label:
                    _record(getattr(dec, "lineno", node.lineno), label)
        elif isinstance(node, ast.Call):
            label = _is_skip_expr(node)
            if label:
                _record(node.lineno, label)
        elif isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets):
                items = (
                    node.value.elts
                    if isinstance(node.value, (ast.List, ast.Tuple))
                    else [node.value]
                )
                for item in items:
                    label = _is_skip_expr(item)
                    if label:
                        _record(getattr(item, "lineno", node.lineno), f"pytestmark={label}")
    return hits


def _literal_argv(item: ast.expr) -> Iterator[tuple[ast.expr, str]]:
    # // CHANGED: Fold literal additions only, retaining the source span of each argument.
    if isinstance(item, ast.Constant) and isinstance(item.value, str):
        yield item, item.value
    elif isinstance(item, ast.Starred):
        yield from _literal_argv(item.value)
    elif isinstance(item, (ast.List, ast.Tuple)):
        for element in item.elts:
            yield from _literal_argv(element)
    elif isinstance(item, ast.BinOp) and isinstance(item.op, ast.Add):
        left = list(_literal_argv(item.left))
        right = list(_literal_argv(item.right))
        if left and right and left[0][0] is item.left and right[0][0] is item.right:
            yield item, left[0][1] + right[0][1]
        else:
            yield from left
            yield from right


# // CHANGED: Resolve simple parser bindings in statement order within each scope.
def _parser_name(expr: ast.expr, aliases: dict[str, str]) -> str:
    if isinstance(expr, ast.Name):
        return aliases.get(expr.id, expr.id)
    if isinstance(expr, ast.Attribute):
        return f"{_parser_name(expr.value, aliases)}.{expr.attr}"
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id == "getattr" and len(expr.args) >= 2:
            attr = expr.args[1]
            if isinstance(attr, ast.Constant) and attr.value == "_parser":
                return f"{_parser_name(expr.args[0], aliases)}._parser"
        # Constructor results, including argparse.ArgumentParser(), shadow parser aliases.
    return ""


def _runner_calls(node: ast.AST, aliases: dict[str, str]) -> Iterator[tuple[ast.Call, str]]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
        aliases = aliases.copy()
        if not isinstance(node, ast.ClassDef):
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                aliases[arg.arg] = arg.arg
    if isinstance(node, ast.Call):
        yield node, _parser_name(node.func, aliases)
    for child in ast.iter_child_nodes(node):
        yield from _runner_calls(child, aliases)
    if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        binding = _parser_name(node.value, aliases)
        for target in targets:
            if isinstance(target, ast.Name):
                aliases[target.id] = binding


def _option_writes(tree: ast.Module) -> dict[int, str]:
    filters = {"keyword": "-k", "markexpr": "-m", "ignore": "--ignore",
               "ignore_glob": "--ignore-glob", "deselect": "--deselect"}
    writes: dict[int, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            if node.attr in filters and ast.unparse(node.value) == "config.option":
                writes[node.lineno] = filters[node.attr]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "setattr":
            if len(node.args) == 3 and ast.unparse(node.args[0]) == "config.option":
                key = node.args[1]
                if isinstance(key, ast.Constant) and key.value in filters:
                    writes[node.lineno] = filters[key.value]
    return writes


def _runner_flags(source: str, conftest: bool) -> dict[int, str]:
    # // CHANGED: Python folds adjacent string literals before exposing Constant values.
    flags: dict[int, str] = {}
    try:
        tree = ast.parse(source)
    except SyntaxError:
        for number, line in enumerate(source.splitlines(), 1):
            args = re.findall(r"""["']([^"']+)["']""", line)
            if label := _addopts_bypass([token for arg in args for token in arg.split()]):
                flags[number] = label
        return flags
    if conftest:
        flags.update(_option_writes(tree))
    for node, parser_name in _runner_calls(tree, {}):
        func = ast.unparse(node.func)  # // CHANGED: Direct runners are independent of parser bindings.
        receiver, _, method = parser_name.rpartition(".")
        direct = func == "pytest.main" or (
            method in {"parse", "parse_args", "parse_known_and_unknown_args"}
            and any(part in {"_parser", "pytest", "_pytest"} for part in receiver.split("."))
        )
        if not direct and func not in {"session.run", "os.system"} and not func.startswith("subprocess."):
            continue
        # // CHANGED: Only argv contributes flags. Ignore metadata, env and other keywords.
        args = node.args or [kw.value for kw in node.keywords if kw.arg in {"args", "cmd", "command"}]
        if not args:
            continue
        first = args[0]
        elements = args if func == "session.run" else [first]
        started = direct
        pending_plugin = False
        for item, value in (pair for arg in elements for pair in _literal_argv(arg)):
            tokens = _split_options(value) if item is first and func != "session.run" else [value]
            if not started:
                if "pytest" not in tokens:
                    continue
                tokens = tokens[tokens.index("pytest") + 1:]
                started = True
            if pending_plugin:
                tokens.insert(0, "-p")
            pending_plugin = bool(tokens and re.fullmatch(r"-[A-Za-z]*p", tokens[-1]))
            if label := _addopts_bypass(tokens):
                for number in range(item.lineno, (item.end_lineno or item.lineno) + 1):
                    flags[number] = label
    return flags


def _previous_options(repo: Path, refs: tuple[str, ...], path: str | None) -> list[str]:
    # // CHANGED: Read the preimage from Git, including the original path on renames.
    if not path:
        return []
    revision = next((ref for ref in refs if not ref.startswith("-")), "")
    if "..." in revision:
        left, right = revision.split("...", 1)
        base = git(repo, "merge-base", left or "HEAD", right or "HEAD").stdout.strip()
    else:
        base = revision.split("..", 1)[0] or ("HEAD" if refs else "")
    old = git(repo, "show", f"{base}:{path}", check=False)
    return _pytest_options(old.stdout, Path(path).name.lower()) if old.returncode == 0 else []


def check_anti_gaming(
    worktree: Path,
    diff_ref: tuple[str, ...] = ("main..HEAD",),
    diff_text: str | None = None,
    *,
    source_loader: Callable[[str], str] | None = None,
    key_file: Path | str | None = None,
    already_consumed_nonces: set[str] | None = None,
) -> list[dict]:
    """3-layer anti-gaming guard: runner config bypasses, AST skip detection, signed assertion-drop auth."""
    violations: list[dict] = []
    counts: dict[str, dict[str, int]] = {}
    py_added_lines: dict[str, set[int]] = {}
    checked_configs: set[str] = set()  # // CHANGED
    runner_flags: dict[str, dict[int, str]] = {}
    loader = source_loader or (
        lambda rel: (worktree / rel).read_text(encoding="utf-8", errors="replace")
        if (worktree / rel).is_file()
        else ""
    )

    for op, new_file, old_file, line_no, content in iter_unified_diff_lines(worktree, diff_ref, diff_text=diff_text):
        file_path = new_file if op == "+" else (new_file or old_file)
        if not file_path:
            continue

        # Layer 1: Config Layer Guard (pytest / conftest / runner bypasses).
        runner_config = _is_test_runner_config_file(file_path)
        python_runner = file_path.endswith(".py") and (
            is_anti_gaming_test_file(file_path) or Path(file_path).stem in {"runner", "run_tests", "runtests"}
        )
        if op == "+" and (runner_config or python_runner):
            lower_name = file_path.rsplit("/", 1)[-1].lower()
            label = ""
            if lower_name.endswith(".py"):
                if runner_config and not content.lstrip().startswith("#"):
                    label = next((name for name, rx in _CONFIG_BYPASS_PATTERNS if rx.search(content)), "")
                if file_path not in runner_flags:
                    runner_flags[file_path] = _runner_flags(loader(file_path), lower_name == "conftest.py")
                label = label or runner_flags[file_path].get(line_no, "")
            elif file_path not in checked_configs:
                checked_configs.add(file_path)
                options = _pytest_options(loader(file_path), lower_name)
                if options and options != _previous_options(worktree, diff_ref, old_file):
                    label = _addopts_bypass(options)
            if label:
                violations.append(make_violation(
                    "ANTI_GAMING_CONFIG_BYPASS",
                    file_path,
                    line_no,
                    f"Test-runner config bypass '{label}' is forbidden in '{file_path}'.",
                    "Remove the test filtering/skipping hook or config flag.",
                ))

        if not is_anti_gaming_test_file(file_path):
            continue

        if op == "+":
            if file_path.endswith(".py"):
                py_added_lines.setdefault(file_path, set()).add(line_no)
            else:
                for marker in ANTI_GAMING_SKIP_MARKERS:
                    if marker in content:
                        violations.append(make_violation(
                            "anti_gaming_test_skip",
                            file_path,
                            line_no,
                            f"Newly introduced test skip/xfail marker '{marker}' is forbidden.",
                            "Remove the skip/xfail marker and make the test pass deterministically.",
                        ))
                        break
        if old_file is not None:
            entry = counts.setdefault(file_path, {"removed": 0, "added": 0, "first_drop_line": line_no})
            hits = len(ANTI_GAMING_ASSERTION_RE.findall(content))
            if hits:
                if op == "-":
                    if entry["removed"] == 0:
                        entry["first_drop_line"] = line_no
                    entry["removed"] += hits
                else:
                    entry["added"] += hits

    # Layer 3: Semantic AST Skip Detection for Python test files.
    for file_path, added_set in sorted(py_added_lines.items()):
        source = loader(file_path)
        if source:
            violations.extend(_collect_python_skip_violations(file_path, source, added_set))

    # Layer 2: Signed HMAC Authorization Ticket check for net assertion deletions.
    dropping_files = [fp for fp, entry in counts.items() if entry["removed"] > entry["added"]]
    if dropping_files:
        ok, reason = verify_authorization_ticket(
            worktree,
            dropping_files,
            scope="test_edit",
            key_file=key_file,
            consume=True,
            already_consumed_nonces=already_consumed_nonces,
        )
        if not ok:
            for file_path in dropping_files:
                entry = counts[file_path]
                violations.append(make_violation(
                    "anti_gaming_assertion_drop",
                    file_path,
                    entry["first_drop_line"],
                    f"Net assertion deletion in modified test '{file_path}' "
                    f"(removed={entry['removed']}, added={entry['added']}).",
                    f"Restore removed assertions or run `riglock policy authorize --edit --paths {file_path}` ({reason}).",
                ))
    return violations


def check_policy_self_protection(
    changed_files: list[str],
    *,
    repo: Path | None = None,
    key_file: Path | str | None = None,
    already_consumed_nonces: set[str] | None = None,
) -> list[dict]:
    """Block unauthorized edits to policy and gate config files unless authorized by a signed HMAC ticket."""
    touched = [
        normalize_posix_path(raw)
        for raw in changed_files
        if normalize_posix_path(raw) in HARD_PROTECTED_POLICY_PATHS
    ]
    if not touched:
        return []
    auth_reason = "No repository context for signed authorization ticket."
    if repo is not None:
        ok, auth_reason = verify_authorization_ticket(
            repo,
            touched,
            scope="policy_edit",
            key_file=key_file,
            consume=True,
            already_consumed_nonces=already_consumed_nonces,
        )
        if ok:
            return []
    return [
        make_violation(
            "policy_self_protection",
            norm,
            0,
            f"Protected policy/gate config '{norm}' cannot be modified without authorization.",
            f"Run `riglock policy authorize --edit --paths {norm}` to mint a signed HMAC ticket ({auth_reason}).",
        )
        for norm in touched
    ]


def resolve_allowed_paths(repo: Path, policy: dict, allowed_paths_csv: str = "", feature_id: str = "", revision: str = "main") -> list[str] | None:
    """Resolve allowed_paths from CLI flag, FEATURE_MAP.json (--feature), or RISK_POLICY.json."""
    if allowed_paths_csv.strip():
        return [normalize_posix_path(p) for p in allowed_paths_csv.split(",") if p.strip()]
    if feature_id.strip():
        proc = git(repo, "show", f"{revision}:{FEATURE_MAP}", check=False)
        if proc.returncode == 0:
            raw_text = proc.stdout
        elif (repo / FEATURE_MAP).exists():
            raw_text = (repo / FEATURE_MAP).read_text(encoding="utf-8")
        else:
            msg = f"{FEATURE_MAP} not found for --feature {feature_id}"
            raise GateError(msg, [make_violation("FEATURE_MAP_MISSING", FEATURE_MAP, 0, msg,
                                                 f"Create {FEATURE_MAP} before using --feature.")])
        try:
            fmap = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            msg = f"{FEATURE_MAP} contains invalid JSON: {exc.msg}"
            raise GateError(msg, [make_violation("FEATURE_MAP_INVALID", FEATURE_MAP, exc.lineno, msg,
                                                 f"Fix JSON syntax in {FEATURE_MAP}.")]) from exc
        feat = fmap.get("features", {}).get(feature_id) if isinstance(fmap, dict) else None
        if not isinstance(feat, dict) or not isinstance(feat.get("owned_files"), list):
            msg = f"feature '{feature_id}' not found or missing owned_files in {FEATURE_MAP}"
            raise GateError(msg, [make_violation("FEATURE_NOT_FOUND", FEATURE_MAP, 0, msg,
                                                 f"Define feature '{feature_id}' with owned_files in {FEATURE_MAP}.")])
        return [normalize_posix_path(p) for p in feat["owned_files"] if isinstance(p, str) and p.strip()]
    pol_paths = policy.get("allowed_paths")
    if isinstance(pol_paths, list):
        return [normalize_posix_path(p) for p in pol_paths if isinstance(p, str) and p.strip()]
    return None


def check_allowed_paths(changed_files: list[str], allowed_paths: list[str] | None) -> list[dict]:
    """Enforce scope fence against declared allowed_paths (excluding .project/02_PROGRESS.md)."""
    if allowed_paths is None:
        return []
    violations: list[dict] = []
    for raw in changed_files:
        norm = normalize_posix_path(raw)
        if norm == ".project/02_PROGRESS.md":
            continue
        if not any(norm == pat or glob_match(norm, pat) for pat in allowed_paths):
            violations.append(make_violation(
                "SCOPE_OUT_OF_BOUNDS",
                norm,
                1,
                f"File '{norm}' is outside allowed_paths scope.",
                f"Revert edits to '{norm}' or add it to allowed_paths / feature owned_files.",
            ))
    return violations


def _is_broad_exception_type(exc_node: ast.expr | None) -> bool:
    if exc_node is None:
        return True
    if isinstance(exc_node, ast.Name):
        return exc_node.id in ("Exception", "BaseException")
    if isinstance(exc_node, ast.Tuple):
        return any(isinstance(e, ast.Name) and e.id in ("Exception", "BaseException") for e in exc_node.elts)
    return False


def _body_has_assert(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Assert):
                return True
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr.startswith("assert"):
                return True
    return False


def check_ast_anti_watering(
    worktree: Path,
    added_lines: dict[str, set[int]],
    changed_files: list[str],
    source_loader: Callable[[str], str] | None = None,
) -> list[dict]:
    """AST guard blocking trivial 'assert True' and broad try/except wrapping assertions in test files."""
    violations: list[dict] = []
    loader = source_loader or (lambda rel: (worktree / rel).read_text(encoding="utf-8", errors="replace"))
    for raw in changed_files:
        norm = normalize_posix_path(raw)
        if not norm.endswith(".py") or not is_anti_gaming_test_file(norm):
            continue
        added = added_lines.get(norm, set())
        if not added:
            continue
        try:
            src = loader(norm)
            tree = ast.parse(src, filename=norm)
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert) and node.lineno in added:
                if isinstance(node.test, ast.Constant) and node.test.value is True:
                    violations.append(make_violation(
                        "ANTI_WATERING", norm, node.lineno,
                        "Trivial 'assert True' statement in test file.",
                        "Replace 'assert True' with a meaningful behavioral assertion.",
                    ))
            elif isinstance(node, ast.Try):
                touches_added = node.lineno in added or any(
                    getattr(ch, "lineno", 0) in added for ch in ast.walk(node)
                )
                if touches_added and any(_is_broad_exception_type(h.type) for h in node.handlers) and _body_has_assert(node.body):
                    violations.append(make_violation(
                        "ANTI_WATERING", norm, node.lineno,
                        "Broad try/except wrapping test assertions is forbidden.",
                        "Remove the broad try/except or use pytest.raises / assertRaises for expected exceptions.",
                    ))
    return violations


def _max_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    """Compute maximum control-flow nesting depth inside a function."""
    nesting_types = (ast.If, ast.While, ast.For, ast.AsyncFor, ast.Try, ast.With, ast.AsyncWith)
    best = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(child, nesting_types):
            # Do not double-count 'elif' chains (an If that is the sole orelse of an If).
            is_elif = isinstance(node, ast.If) and child in node.orelse and len(node.orelse) == 1 and isinstance(child, ast.If)
            next_depth = depth if is_elif else depth + 1
            best = max(best, _max_nesting_depth(child, next_depth))
        else:
            best = max(best, _max_nesting_depth(child, depth))
    return best


def _find_unused_imports(tree: ast.Module) -> list[tuple[int, str]]:
    """Return [(lineno, bound_name)] for unused top-level imports in a Python module."""
    imported: list[tuple[int, str]] = []
    used: set[str] = set()
    all_exports: set[str] = set()

    def _is_type_checking_if(stmt: ast.stmt) -> bool:
        if not isinstance(stmt, ast.If):
            return False
        t = stmt.test
        return (isinstance(t, ast.Name) and t.id == "TYPE_CHECKING") or (
            isinstance(t, ast.Attribute) and t.attr == "TYPE_CHECKING"
        )

    for stmt in tree.body:
        if _is_type_checking_if(stmt):
            continue
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound != "_":
                    imported.append((stmt.lineno, bound))
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.module == "__future__":
                continue
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                if bound != "_":
                    imported.append((stmt.lineno, bound))
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple)):
                    for elt in stmt.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            all_exports.add(elt.value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)

    return [(ln, name) for ln, name in imported if name not in used and name not in all_exports]


def _check_file_simplicity(
    norm: str, tree: ast.Module, added: set[int], limits: tuple[int, int, int], stats: dict
) -> list[dict]:
    """Evaluate unused imports and modified/added function thresholds for one Python file."""
    max_lines, max_nesting, max_cc = limits
    violations: list[dict] = []
    for ln, imp_name in _find_unused_imports(tree):
        stats["unused_imports"] += 1
        violations.append(make_violation(
            "SIMPLICITY_UNUSED_IMPORT", norm, ln,
            f"Unused import '{imp_name}' in '{norm}'.", f"Remove unused import '{imp_name}'.",
        ))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        end_ln = getattr(node, "end_lineno", node.lineno)
        if not any(node.lineno <= ln <= end_ln for ln in added):
            continue
        stats["functions_checked"] += 1
        fn_lines, nesting, cc = end_ln - node.lineno + 1, _max_nesting_depth(node, 0), _cyclomatic_complexity(node)
        stats["max_lines"] = max(stats["max_lines"], fn_lines)
        stats["max_nesting"] = max(stats["max_nesting"], nesting)
        stats["max_complexity"] = max(stats["max_complexity"], cc)
        checks = (
            (fn_lines > max_lines, "SIMPLICITY_FUNCTION_TOO_LONG",
             f"Function '{node.name}' is {fn_lines} lines (max {max_lines}).",
             f"Split '{node.name}' into smaller single-purpose helper functions."),
            (nesting > max_nesting, "SIMPLICITY_NESTING_TOO_DEEP",
             f"Function '{node.name}' has nesting depth {nesting} (max {max_nesting}).",
             f"Flatten '{node.name}' using early returns or helper functions."),
            (cc > max_cc, "SIMPLICITY_COMPLEXITY_TOO_HIGH",
             f"Function '{node.name}' has cyclomatic complexity {cc} (max {max_cc}).",
             f"Simplify branching in '{node.name}' or extract helper functions."),
        )
        for triggered, rid, reason, hint in checks:
            if triggered:
                violations.append(make_violation(rid, norm, node.lineno, reason, hint))
    return violations


def check_ast_simplicity(
    worktree: Path,
    policy: dict,
    added_lines: dict[str, set[int]],
    changed_files: list[str],
    net_loc_added: int = 0,
    source_loader: Callable[[str], str] | None = None,
) -> tuple[list[dict], list[dict], dict]:
    """Check modified/added Python functions for length, nesting, complexity, unused imports, and LOC budget."""
    cfg = policy.get("simplicity", {}) if isinstance(policy.get("simplicity"), dict) else {}
    limits = (
        int(cfg.get("max_function_lines", policy.get("max_function_lines", 60))),
        int(cfg.get("max_nesting_depth", policy.get("max_nesting_depth", 4))),
        int(cfg.get("max_cyclomatic_complexity", policy.get("max_cyclomatic_complexity", 10))),
    )
    loc_budget = int(cfg.get("loc_budget", policy.get("loc_budget", 400)))
    violations: list[dict] = []
    warnings: list[dict] = []
    stats = {"functions_checked": 0, "max_lines": 0, "max_nesting": 0, "max_complexity": 0,
             "unused_imports": 0, "net_loc_added": net_loc_added}
    loader = source_loader or (lambda rel: (worktree / rel).read_text(encoding="utf-8", errors="replace"))
    for raw in changed_files:
        norm = normalize_posix_path(raw)
        added = added_lines.get(norm, set())
        if not norm.endswith(".py") or not added:
            continue
        try:
            tree = ast.parse(loader(norm), filename=norm)
        except (OSError, SyntaxError):
            continue
        violations.extend(_check_file_simplicity(norm, tree, added, limits, stats))
    if net_loc_added > loc_budget:
        warnings.append(make_violation(
            "LOC_BUDGET_WARN", ".", 1,
            f"Net added lines ({net_loc_added}) exceeds LOC budget ({loc_budget}).",
            "Consider splitting large changes into smaller focused commits.",
        ))
    return violations, warnings, stats


def _is_noise_file(rel_path: str) -> bool:
    norm = normalize_posix_path(rel_path)
    name = norm.rsplit("/", 1)[-1]
    return any(glob_match(norm, pat) or glob_match(name, pat) for pat in NOISE_DIFF_PATTERNS)


def filter_noise_diff(diff_text: str) -> tuple[str, list[str]]:
    """Strip lockfiles, minified assets, and source maps from a unified git diff."""
    kept: list[str] = []
    excluded: list[str] = []
    skip_current = False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            path = normalize_posix_path(m.group(2)) if m else ""
            skip_current = bool(path and _is_noise_file(path))
            if skip_current:
                excluded.append(path)
                continue
        if not skip_current:
            kept.append(line)
    return "\n".join(kept).strip(), sorted(set(excluded))


# Review immutable commits even if main or the task branch moves after gate.
def _audit_range(worktree: Path, summary: dict) -> str:
    pins = [str(summary.get(key, "")) for key in ("main_sha", "head_sha")]
    valid = [bool(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", pin)) for pin in pins]
    if not all(valid):
        missing = [ref for ref, trusted in zip(("main", "HEAD"), valid) if not trusted]
        current = iter(out(worktree, "rev-parse", *missing).splitlines())
        pins = [pin if trusted else next(current) for pin, trusted in zip(pins, valid)]
    return "..".join(pins)


# Bound extreme source/contract lines and total included text without hiding omissions.
def _bounded_audit_text(text: str, max_lines: int, max_chars: int = 24576, label: str = "diff") -> tuple[str, dict]:
    lines = text.splitlines()
    selected = lines[:max_lines] if max_lines > 0 else lines
    preview, used, clipped = [], 0, 0
    for line in selected:
        if len(line) > 512:
            marker = f"... [truncated {len(line)}-char line; expand pinned source]"
            line, clipped = line[:512 - len(marker)] + marker, clipped + 1
        if used + len(line) + 1 > max_chars - 256:
            break
        preview.append(line)
        used += len(line) + 1
    truncated = len(preview) < len(lines) or bool(clipped)
    if truncated:
        preview.append(f"... [truncated: showing {len(preview)} of {len(lines)} {label} lines "
                       f"({clipped} long lines clipped); expand the pinned source before verdict]")
    rendered = "\n".join(preview)
    return rendered, {"total_lines": len(lines), "truncated": truncated, "clipped_lines": clipped,
                      "preview_chars": len(rendered), "char_limit": max_chars, "line_char_limit": 512}


# Preserve existing semantic fields while separating bounded previews from complete evidence.
def _audit_brief_summary(task: str, worktree: Path, summary_payload: dict, violations: list,
                         patch_info: dict, excluded_noise: list[str], revision: str) -> dict:
    return {
        "task": task,
        "head_sha": revision.split("..", 1)[1],
        "main_sha": revision.split("..", 1)[0], "diff_range": revision,
        "computed_mode": summary_payload.get("computed_mode", ""),
        "risk_tier": summary_payload.get("risk_tier", ""),
        "oracle_passed": summary_payload.get("oracle_passed", False),
        "all_passed": summary_payload.get("all_passed", False),
        "git_dirty": not clean(worktree),
        "diff_total_lines": patch_info["total_lines"],
        "diff_truncated": patch_info["truncated"], "diff_preview": patch_info,
        "evidence_exit_codes": {
            item.get("name", "check"): item.get("exit_code", 0)
            for item in summary_payload.get("evidence_files", [])
        },
        "simplicity_stats": summary_payload.get("simplicity_stats", {}),
        "warnings": summary_payload.get("warnings", []),
        "violations": violations,
        "excluded_noise_files": excluded_noise,
    }


# Deterministic first-context navigation; full evidence and independent review remain mandatory.
def _write_audit_index(active: Path, task: str, summary: dict) -> None:
    revision = summary["diff_range"]
    text = (
        f"# AUDIT_INDEX: {task[:100]}\n\n"
        "Navigation only: this unsigned index is not a verdict or authenticated evidence.\n"
        f"Pinned Git range: {revision}\n"
        f"Risk: {str(summary['risk_tier'])[:32]}; gate passed: {bool(summary['all_passed'])}; "
        f"Oracle passed: {bool(summary['oracle_passed'])}; violations: {len(summary['violations'])}; "
        f"preview truncated: {summary['diff_truncated']}\n\n"
        "Match meta.json and gate_summary.json to the coordinator-authenticated verified_receipt.json. "
        "No signed receipt means incomplete. Read the original contract, tests, warnings and all required reports. "
        "Use AUDIT_BRIEF.md for failure details. Review every changed path, including renames, deletions and noise.\n"
        f"git diff --no-ext-diff --no-textconv --no-color {revision} --\n"
        "Read omitted source at the pinned SHAs. Require independent VERDICT.md for high risk or a non-passing oracle. "
        "Only the coordinator may authenticate and merge.\n"
    )
    (active / "AUDIT_INDEX.md").write_text(text, encoding="utf-8")


def write_audit_brief(
    repo: Path, worktree: Path, task: str, summary_payload: dict,
    violations: list[dict] | None = None, max_diff_lines: int = 400,
) -> Path:
    """Write the compatible human brief and a compact, pinned AUDIT_INDEX.md handoff."""
    # One ordinary-context pinned diff supplies both artifacts; zero-context gate checks stay unchanged.
    p = task_paths(repo, task)
    p["active"].mkdir(parents=True, exist_ok=True)
    revision = _audit_range(worktree, summary_payload)
    raw_diff = git(worktree, "-c", "core.quotePath=false", "diff", "--no-ext-diff", "--no-textconv",
                   "--no-color", revision, "--").stdout
    filtered_diff, excluded_noise = filter_noise_diff(raw_diff)
    filtered_diff, patch_info = _bounded_audit_text(filtered_diff, max_diff_lines)
    brief_summary = _audit_brief_summary(task, worktree, summary_payload, violations or [],
                                        patch_info, excluded_noise, revision)
    sections = [
        f"# AUDIT_BRIEF: {task}\n",
        "## Gate Summary\n```json\n" + json.dumps(brief_summary, indent=2, ensure_ascii=False) + "\n```\n",
    ]
    verify_spec = repo / ".project" / "01_VERIFY_SPEC.md"
    if verify_spec.exists():
        # Huge contract lines also require an explicit expansion rather than unbounded ingestion.
        contract, _ = _bounded_audit_text(verify_spec.read_text(encoding="utf-8", errors="replace"), 60, 8192, "contract")
        sections.append("## Task Boundary Contract (.project/01_VERIFY_SPEC.md)\n" + contract + "\n")
    sections.append(
        "## Noise-Filtered Diff (main..HEAD)\n```diff\n"
        + (filtered_diff or "(empty diff after noise filtering)")
        + "\n```\n"
    )
    brief_path: Path = p["active"] / "AUDIT_BRIEF.md"
    sections.append(f"## Complete Pinned Review\nRead AUDIT_INDEX.md. Full range: `{revision}`. "
                    "Expand all omitted paths and lines before issuing a verdict.\n")
    brief_path.write_text("\n".join(sections), encoding="utf-8")
    _write_audit_index(p["active"], task, brief_summary)
    return brief_path


def _task_usage(a: argparse.Namespace) -> dict:  # parse only explicit task files, never global history.
    paths = getattr(a, "session_file", None)
    if not paths:
        return {}
    if not (getattr(a, "telemetry", False) or os.environ.get("RIGLOCK_TELEMETRY") == "1"):
        raise GateError("--session-file requires --telemetry or RIGLOCK_TELEMETRY=1.")
    from riglock.harnesses.token_accountant import account_session_logs

    usage = account_session_logs(session_files=[Path(p) for p in paths])
    result = {k: usage[k] for k in ("per_model", "per_model_complete")}
    for field in ("tokens_in", "tokens_out", "cache_read_tokens"):
        if usage["completeness"][field]:
            result[field] = usage[field]
    return result


def append_telemetry(
    telemetry_path: Path,
    repo: Path,
    task: str,
    meta: dict,
    summary: dict,
    loc_added: int,
    loc_deleted: int,
    usage: dict | None = None,
) -> None:
    """Append 1 compact JSON telemetry record on successful merge."""
    gate_attempts = int(meta.get("gate_attempts", 1))
    gate_retries = max(0, gate_attempts - 1)
    duration_s = 0.0
    if created_at := meta.get("created_at"):
        try:
            started = datetime.fromisoformat(created_at)
            duration_s = round(max(0.0, (datetime.now().astimezone() - started).total_seconds()), 3)
        except ValueError:
            duration_s = 0.0
    record = {
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "task_id": task,
        "project": repo.name,
        "risk_tier": str(summary.get("risk_tier") or meta.get("risk_tier") or summary.get("computed_mode", "standard")),
        "antigravity_runs": int(meta.get("antigravity_runs", 0)),
        "codex_runs": int(meta.get("codex_runs", 0)),
        "gate_retries": gate_retries,
        "first_pass_green": gate_retries == 0,
        "duration_s": duration_s,
        "loc_added": loc_added,
        "loc_deleted": loc_deleted,
    }
    for opt_key in (
        "stage_ms", "tokens_in", "tokens_out", "cache_read_tokens", "prefix_sha",
        "spine_backend", "author_dispatch_id", "verifier_dispatch_id",
    ):
        val = meta.get(opt_key) if meta.get(opt_key) is not None else summary.get(opt_key)
        if val is not None and val != "":
            record[opt_key] = val
    if usage:  # keep session paths and raw logs out of the receipt.
        record.update(usage)
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)
    with telemetry_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")


def compute_tree_fingerprint(target: Path) -> dict[str, str]:
    """Compute deterministic HEAD + diff/status SHA-256 fingerprint for anti-tamper receipts."""
    head = out(target, "rev-parse", "HEAD")
    branch = git(target, "rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip()
    has_main = git(target, "rev-parse", "--verify", "main", check=False).returncode == 0
    if has_main and branch != "main":
        base_diff = git(target, "diff", "--no-color", "main..HEAD").stdout
        wt_diff = git(target, "diff", "--no-color").stdout
    else:
        base_diff = git(target, "diff", "--no-color", "HEAD").stdout
        wt_diff = ""
    staged_diff = git(target, "diff", "--cached", "--no-color").stdout
    status = git(target, "status", "--porcelain").stdout
    digest = hashlib.sha256()
    for label, part in (
        ("HEAD", head),
        ("BASE_DIFF", base_diff),
        ("WT_DIFF", wt_diff),
        ("STAGED_DIFF", staged_diff),
        ("STATUS", status),
    ):
        digest.update(f"==={label}===\n".encode("utf-8"))
        digest.update(part.encode("utf-8", errors="replace"))
        digest.update(b"\n")
    return {"head": head, "diff_sha256": digest.hexdigest()}


def gate_metadata_path(repo: Path, task: str, field: str) -> Path:
    """Anchor trusted task state to the supervisor's repository, outside task evidence."""
    git_dir = Path(out(repo, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    return git_dir / f"ped-{sha256_text(task)}-{field}"


def _create_coordinator_key(path: Path) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ped-key-", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        if os.name == "nt":
            problem = apply_windows_key_acl(temporary)
            if problem:
                raise GateError(f"Could not restrict the coordinator HMAC key ACL: {problem}")
        temporary.write_text(secrets.token_hex(32), encoding="ascii")
        try:
            os.link(temporary, path)
        except FileExistsError:
            pass  # A concurrent spawn has already published the key.
    finally:
        temporary.unlink(missing_ok=True)


def coordinator_hmac_key(repo: Path, override: str = "", *, create: bool = False) -> bytes:
    location = resolve_hmac_key_file(override or None)
    try:
        encoded_key = validate_hmac_key(location, repo)
        if create and encoded_key is None:
            _create_coordinator_key(location.resolve())
            encoded_key = validate_hmac_key(location, repo)
    except DispatchError as exc:
        raise GateError(str(exc)) from exc
    except OSError as exc:
        raise GateError("Could not provision or read the external coordinator HMAC key.") from exc
    if encoded_key is None:
        raise GateError("External coordinator HMAC key is unavailable. Restore it or re-spawn the task.")
    return decode_hmac_key(encoded_key)


def _signed_record(key: bytes, kind: str, payload: dict) -> dict:
    return {**payload, "hmac_sha256": record_mac(key, kind, payload)}


def _verify_record(key: bytes, kind: str, record: object, path: Path, rule: str) -> dict:
    payload = dict(record) if isinstance(record, dict) else {}
    signature = payload.pop("hmac_sha256", None)
    if isinstance(record, dict) and isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{64}", signature):
        try:
            if hmac.compare_digest(signature, record_mac(key, kind, payload)):
                return payload | {"hmac_sha256": signature}
        except (ValueError, UnicodeError):
            pass
    msg = f"{kind} record has a missing or invalid coordinator HMAC signature"
    raise GateError(msg, [make_violation(rule, str(path), 0, msg, "Obtain a fresh coordinator-signed record.")])


def write_signed_record(path: Path, key: bytes, kind: str, payload: dict) -> None:
    raw = (json.dumps(_signed_record(key, kind, payload), indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd, filename = tempfile.mkstemp(dir=path.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _read_signed_record(path: Path, key: bytes, kind: str, rule: str) -> dict:
    try:
        record = json.loads(path.read_bytes())
    except (OSError, ValueError):
        record = None
    return _verify_record(key, kind, record, path, rule)


def _verified_spawn(repo: Path, task: str, meta: dict, key: bytes) -> dict:
    path = gate_metadata_path(repo, task, "spawn.json")
    binding = _read_signed_record(path, key, "spawn", "SPAWN_HMAC_INVALID")
    if ((binding["task_id"], binding["repo_root"], binding["branch"]) != (task, str(repo), f"task/{task}")
            or any(meta.get(field) != binding[field] for field in SPAWN_FIELDS)):
        raise GateError("Signed spawn binding does not match the repository, task, branch, or spawn metadata.")
    return binding


def verify_receipt_state(target: Path, receipt_path: Path, expected_receipt_sha256: str | None = None,
                         *, repo: Path | None = None, task: str = "", key: bytes) -> tuple[dict[str, str], dict]:
    """Verify verified_receipt.json exists, is untampered, and matches live tree fingerprint."""
    if not target.exists():
        msg = f"target repository/worktree missing for receipt verification: {target}"
        raise GateError(msg, [make_violation("receipt_mismatch", str(target), 0, msg,
                                             "Ensure the repository or worktree exists and re-run git_gate.py gate.")])
    if not receipt_path.exists():
        msg = f"verified receipt missing: {receipt_path}"
        raise GateError(msg, [make_violation("receipt_mismatch", str(receipt_path), 0, msg,
                                             "Re-run git_gate.py gate to mint verified_receipt.json.")])
    raw_bytes = receipt_path.read_bytes()
    actual_receipt_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if expected_receipt_sha256 and actual_receipt_sha256 != expected_receipt_sha256:
        msg = f"verified_receipt.json sha256 mismatch (expected {expected_receipt_sha256[:12]}, got {actual_receipt_sha256[:12]})"
        raise GateError(msg, [make_violation("receipt_mismatch", str(receipt_path), 0, msg,
                                             "Receipt was altered after gate passed; re-run git_gate.py gate.")])
    try:
        receipt = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"verified_receipt.json is unreadable or invalid JSON: {exc}"
        raise GateError(msg, [make_violation("receipt_mismatch", str(receipt_path), 0, msg,
                                             "Re-run git_gate.py gate to mint a valid verified_receipt.json.")]) from exc
    if not isinstance(receipt, dict) or not isinstance(receipt.get("task"), str) or not receipt["task"]:
        msg = "verified_receipt.json must contain a named task"
        raise GateError(msg, [make_violation("receipt_mismatch", str(receipt_path), 0, msg,
                                             "Re-run git_gate.py gate to mint a valid verified_receipt.json.")])
    seal = gate_metadata_path(repo or target, task or receipt["task"], "receipt.sha256")
    if not seal.is_file() or seal.read_bytes().strip() != actual_receipt_sha256.encode("ascii"):
        msg = "verified receipt does not match the control-plane digest"
        raise GateError(msg, [make_violation("receipt_mismatch", str(receipt_path), 0, msg,
                                             "Re-run git_gate.py gate to authenticate the receipt.")])
    _verify_record(key, "gate", receipt, receipt_path, "RECEIPT_HMAC_INVALID")
    if (receipt.get("repo_root"), receipt.get("tree_sha")) != (
        str((repo or target).resolve()), out(target, "rev-parse", "HEAD^{tree}")
    ):
        raise GateError("Authenticated receipt does not match the repository or Git tree.")
    fp = compute_tree_fingerprint(target)
    if (fp["head"], fp["diff_sha256"], str(target.resolve())) != (
        receipt.get("head"), receipt.get("diff_sha256"), receipt.get("worktree")
    ):
        msg = (f"tree/commit changed since gate passed "
               f"(expected head={str(receipt.get('head', ''))[:12]} diff={str(receipt.get('diff_sha256', ''))[:12]}, "
               f"got head={fp['head'][:12]} diff={fp['diff_sha256'][:12]})")
        raise GateError(msg, [make_violation("receipt_mismatch", str(receipt_path), 0, msg,
                                             "Commit or revert post-gate edits and re-run git_gate.py gate.")])
    return fp, receipt


def classify(worktree: Path, policy: dict, totals: tuple[int, int] | None = None, revision: str = "main..HEAD") -> dict:
    """Mechanical decision from name-status: M/D/R/C of tests escalates, pure A does not."""
    rows = [ln.split("\t") for ln in out(worktree, "diff", "--name-status", revision).splitlines() if ln]
    statuses: dict[str, set[str]] = {}
    for row in rows:
        st = row[0][0]
        paths = (row[1], row[2]) if st in ("R", "C") and len(row) >= 3 else (row[-1],)
        for path in paths:
            statuses.setdefault(normalize_posix_path(path), set()).add(st)
    files = list(statuses)
    lines = sum(totals if totals is not None else _numstat_totals(worktree, revision))
    test_pats = [normalize_posix_path(p) for p in policy.get("test_paths", TESTS)]
    prot_pats = [normalize_posix_path(p) for p in policy.get("protected_paths", [])]
    def tests(f: str) -> bool:
        return any(fnmatch.fnmatch(f, pat) for pat in test_pats)

    new_tests = [f for f in files if tests(f) and statuses[f] == {"A"}]
    edit_tests = [f for f in files if tests(f) and bool(statuses[f] & set("MDRC"))]
    hits = sorted({f for f in files for pat in prot_pats
                   if (fnmatch.fnmatch(f, pat) or f.startswith(pat.rstrip("*"))) and f not in new_tests})
    policy_touch = [f for f in files if f in (POLICY, VERIFY)]
    max_files = int(policy.get("max_files_changed", 5))
    max_lines = int(policy.get("max_lines_changed", 150))
    reasons = []
    if len(files) > max_files:
        reasons.append(f"files={len(files)}>{max_files}")
    if lines > max_lines:
        reasons.append(f"lines={lines}>{max_lines}")
    if hits:
        reasons.append(f"protected:{hits}")
    if policy_touch:
        reasons.append("POLICY_OR_TEST_MODIFIED:policy")
    if edit_tests and not policy.get("allow_existing_test_modification", False):
        reasons.append(f"POLICY_OR_TEST_MODIFIED:test_edit:{edit_tests}")
    if new_tests and not policy.get("allow_new_tests_in_fast_path", True):
        reasons.append("POLICY_OR_TEST_MODIFIED:new_test")
    return {"changed_files": files, "files_changed": len(files), "lines_changed": lines,
            "max_files_changed": max_files, "max_lines_changed": max_lines,
            "protected_hits": hits, "policy_touched": policy_touch,
            "tests_added": new_tests, "tests_edited": edit_tests,
            "policy_or_test_modified": any(r.startswith("POLICY_OR_TEST_MODIFIED") for r in reasons),
            "reasons": reasons, "diff_stat": f"{len(files)} files, +{lines} lines"}


def classify_violations(d: dict) -> list[dict]:
    """Convert fast-path policy escalation reasons into structured violations."""
    violations: list[dict] = []
    files = d["changed_files"]
    if d["files_changed"] > d["max_files_changed"]:
        violations.append(make_violation(
            "MAX_FILES_EXCEEDED", files[0] if files else ".", 0,
            f"Changed files count ({d['files_changed']}) exceeds fast-path limit ({d['max_files_changed']}).",
            "Split the change into smaller tasks or run the gate in standard mode with VERDICT.md.",
        ))
    if d["lines_changed"] > d["max_lines_changed"]:
        violations.append(make_violation(
            "MAX_LINES_EXCEEDED", files[0] if files else ".", 0,
            f"Changed lines count ({d['lines_changed']}) exceeds fast-path limit ({d['max_lines_changed']}).",
            "Reduce diff size or run the gate in standard mode with independent verification.",
        ))
    for hit in d["protected_hits"]:
        violations.append(make_violation(
            "PROTECTED_PATH_MODIFIED", hit, 0,
            f"Protected path modified in fast mode: {hit}",
            "Run the gate in standard mode with full verification and VERDICT.md, or revert edits to this path.",
        ))
    for pf in d["policy_touched"]:
        violations.append(make_violation(
            "POLICY_FILE_MODIFIED", pf, 0,
            f"Policy/verification definition modified: {pf}",
            "Policy edits require standard mode and independent verification before merge.",
        ))
    for tf in d["tests_edited"]:
        if any(r.startswith("POLICY_OR_TEST_MODIFIED:test_edit") for r in d["reasons"]):
            violations.append(make_violation(
                "EXISTING_TEST_MODIFIED", tf, 0,
                f"Existing test modified or deleted without fast-path permission: {tf}",
                "Restore existing tests or run in standard mode with protected-test review.",
            ))
    if any(r == "POLICY_OR_TEST_MODIFIED:new_test" for r in d["reasons"]):
        for tf in d["tests_added"]:
            violations.append(make_violation(
                "NEW_TEST_IN_FAST_PATH", tf, 0,
                f"New test file added while allow_new_tests_in_fast_path is false: {tf}",
                "Run the gate in standard mode or enable allow_new_tests_in_fast_path.",
            ))
    return violations


def report_skipped(rec: dict) -> bool:
    """Return True when the last non-empty stripped line of a report's tail starts with SKIP:."""
    lines = [ln.strip() for ln in str(rec.get("tail", "")).splitlines() if ln.strip()]
    return rec.get("verdict") == "SKIP" or bool(lines and lines[-1].startswith("SKIP:"))


def write_summary(p: dict, task: str, head: str, main: str, mode: str, d: dict, ev: list, ok: bool,
                  skipped: list[str] | None = None, diff_sha256: str = "", receipt_sha256: str = "",
                  warnings: list[dict] | None = None, simplicity_stats: dict | None = None,
                  oracle_passed: bool = False, risk_tier: str = "",
                  static_quality: dict | None = None, mutation_status: dict | None = None) -> Path:
    payload = {
        "task": task, "head_sha": head, "main_sha": main, "computed_mode": mode,
        "risk_tier": risk_tier or mode, "oracle_passed": bool(oracle_passed),
        "policy_or_test_modified": d["policy_or_test_modified"], "diff_stat": d["diff_stat"],
        "files_changed": d["files_changed"], "lines_changed": d["lines_changed"],
        "changed_files": d["changed_files"], "tests_added": d["tests_added"], "tests_edited": d["tests_edited"],
        "protected_hits": d["protected_hits"], "escalation_reasons": d["reasons"],
        "skipped_commands": skipped or [], "evidence_files": ev,
        "warnings": warnings or [], "simplicity_stats": simplicity_stats or {},
        "all_passed": ok, "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    if static_quality is not None:
        payload["static_quality"] = static_quality
    if mutation_status is not None:
        payload["mutation_probe"] = mutation_status
    if diff_sha256:
        payload["diff_sha256"] = diff_sha256
    if receipt_sha256:
        payload["receipt_sha256"] = receipt_sha256
    summary_path: Path = p["summary"]
    summary_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return summary_path


def _numstat_totals(repo_or_wt: Path, diff_range: str) -> tuple[int, int]:
    added = deleted = 0
    for row in out(repo_or_wt, "diff", "--numstat", diff_range).splitlines():
        parts = row.split("\t")
        if len(parts) >= 2:
            if parts[0].isdigit():
                added += int(parts[0])
            if parts[1].isdigit():
                deleted += int(parts[1])
    return added, deleted


def _prepare_gate_worktree(repo: Path, task: str, meta: dict) -> tuple[Path, str, str]:
    """Validate task worktree cleanliness, commits, and rebase onto main if needed."""
    worktree = Path(meta["worktree"])
    if not worktree.exists():
        msg = f"worktree missing: {worktree}"
        raise GateError(msg, [make_violation("WORKTREE_MISSING", str(worktree), 0, msg,
                                             f"Re-spawn task '{task}' or verify PED_WORKTREE_ROOT.")])
    if out(worktree, "rev-parse", "--abbrev-ref", "HEAD") != meta["branch"]:
        raise GateError("Task worktree is not on the branch recorded in the signed spawn binding.")
    require_locks(repo)
    if not clean(worktree):
        msg = "task worktree is dirty; commit first (the gate measures commits, not edits)"
        raise GateError(msg, [make_violation("WORKTREE_DIRTY", ".", 0, msg,
                                             "Commit or discard uncommitted edits inside the task worktree.")])
    head, main_sha = out(worktree, "rev-parse", "HEAD"), out(repo, "rev-parse", "main")
    if head == main_sha:
        msg = "task branch has no commits; zero-commit merge is refused"
        raise GateError(msg, [make_violation("NO_COMMITS", ".", 0, msg,
                                             "Commit task changes to the task branch before running gate.")])
    if main_sha != meta["base_sha"]:
        rebase = git(worktree, "rebase", "main", check=False)
        if rebase.returncode != 0:
            git(worktree, "rebase", "--abort", check=False)
            msg = f"rebase onto main failed; main untouched\n{rebase.stderr[-600:]}"
            raise GateError(msg, [make_violation("REBASE_FAILED", ".", 0,
                                                 "Rebase of task branch onto main failed due to conflicts.",
                                                 "Resolve merge conflicts against main in the task worktree and commit.")])
        head, main_sha = out(worktree, "rev-parse", "HEAD"), out(repo, "rev-parse", "main")
        if not clean(worktree):
            msg = "worktree dirty after rebase"
            raise GateError(msg, [make_violation("WORKTREE_DIRTY_AFTER_REBASE", ".", 0, msg,
                                                 "Clean or commit remaining rebase state in the task worktree.")])
    return worktree, head, main_sha


def _pinned_boundary_rules(repo: Path, main_sha: str) -> list[dict]:
    """Read .riglock/architecture_boundaries.json from the pinned main revision (never the worktree)."""
    proc = git(repo, "show", f"{main_sha}:.riglock/architecture_boundaries.json", check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    raw = data.get("architecture_boundaries") if isinstance(data, dict) else None
    return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []


def _run_static_quality_check(
    worktree: Path, policy: dict, changed_files: list[str], *,
    main_rules: list[dict] | None = None, typecheck: bool = False,
    require_tools: list[str] | None = None, local_root: Path | None = None,
) -> tuple[list[dict], dict]:
    """Run AST cycles, architecture boundaries, and the opt-in toolchain probe on the change."""
    try:
        from riglock.harnesses import static_quality_gate
    except ImportError:  # pragma: no cover - standalone script mode
        import static_quality_gate  # type: ignore[no-redef]
    changed_py = [normalize_posix_path(f) for f in changed_files if f.endswith(".py") and (worktree / f).is_file()]
    changed_any = {normalize_posix_path(f) for f in changed_files if (worktree / f).is_file()}
    ts_like = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
    scans_sources = bool(changed_py) or any(f.endswith(ts_like) for f in changed_files)
    has_py = bool(changed_py) or any(f.endswith(".py") for f in changed_files)
    rules: list[dict] = []
    for key_name in ("architecture_boundaries", "forbidden_imports"):
        if isinstance(policy.get(key_name), list):
            rules.extend(r for r in policy[key_name] if isinstance(r, dict))
    rules.extend(main_rules or [])
    sq_violations: list[dict] = []
    policy_errors = static_quality_gate.policy_schema_errors(policy)
    if policy_errors:
        for err in policy_errors:
            sq_violations.append(make_violation(
                "POLICY_INVALID", ".", 0, f"Invalid policy: {err}",
                "Fix RISK_POLICY.json so gates fail closed on a valid policy.",
            ))
        return sq_violations, {"status": "FAIL", "files_scanned": 0, "policy_errors": policy_errors}
    settings = static_quality_gate.toolchain_settings(policy)
    tool_settings: dict[str, Any] = {
        "typecheck": bool(typecheck or settings["typecheck"]),
        "require_tools": list(dict.fromkeys([*settings["require_tools"], *(require_tools or [])])),
    }
    changed_mods: set[str] = set()
    if changed_py:
        has_src_pkg = (worktree / "src").is_dir()
        for rel in changed_py:
            _canon, aliases = static_quality_gate._module_names_for_file(rel, has_src_pkg)
            changed_mods.update(aliases)
    ast_rep = static_quality_gate.check_ast_and_boundaries(worktree, rules) if scans_sources else {
        "files_scanned": 0, "has_py": False, "cycles": [], "violations": [],
    }
    for v in ast_rep.get("violations", []):
        rule_id = str(v.get("rule_id", "STATIC_QUALITY_FAIL"))
        v_file = normalize_posix_path(str(v.get("file", ".")))
        if rule_id == "CIRCULAR_IMPORT":
            cycle_nodes = {n.strip() for n in str(v.get("cycle", "")).split("->") if n.strip()}
            if v_file not in changed_any and not (cycle_nodes & changed_mods):
                continue
        elif v_file not in changed_any:
            continue
        sq_violations.append(make_violation(
            rule_id, v_file, int(v.get("line", 0)),
            str(v.get("detail", "Static quality gate violation.")),
            str(v.get("fix_hint", "Resolve circular import or architecture boundary violation.")),
        ))
    tool_checks = static_quality_gate.run_toolchain_probe(
        repo=worktree,
        has_py=has_py or bool(ast_rep.get("has_py", False)),
        run_typecheck=tool_settings["typecheck"],
        required_tools=tool_settings["require_tools"],
        local_root=local_root,
    )
    for v in static_quality_gate.toolchain_violations(tool_checks):
        sq_violations.append(make_violation(
            str(v["rule_id"]), ".", int(v.get("line", 0)), str(v["detail"]), str(v["fix_hint"]),
        ))
    tool_status = (
        "SKIP" if not tool_checks or all(tc["status"] == "SKIP" for tc in tool_checks)
        else ("FAIL" if any(tc["status"] == "FAIL" for tc in tool_checks) else "PASS")
    )
    status: dict = {
        "status": "FAIL" if sq_violations else "PASS",
        "files_scanned": ast_rep.get("files_scanned", 0),
        "toolchain": {
            "status": tool_status,
            "tools": [{k: tc[k] for k in ("tool", "status", "required")} for tc in tool_checks],
        },
    }
    if not scans_sources and tool_status == "SKIP":
        status["status"] = "SKIP"
        status["reason"] = "no Python files changed and no toolchain probe configured"
    return sq_violations, status


def _find_python_test_command(policy: dict, commands: list[dict]) -> str | None:
    """Return a Python test command from policy or VERIFY_COMMANDS.json, or None for non-Python repos."""
    if policy.get("mutation_test_cmd"):
        return str(policy["mutation_test_cmd"])
    for item in commands:
        name = str(item.get("name", "")).lower()
        cmd = str(item.get("cmd", ""))
        cmd_l = cmd.lower()
        if any(tok in cmd_l for tok in ("cargo ", "rustc ", "npm ", "pnpm ", "yarn ")):
            continue
        is_py = "{python}" in cmd_l or "python" in cmd_l or "pytest" in cmd_l or "unittest" in cmd_l
        is_test = "unittest" in cmd_l or "pytest" in cmd_l or "test" in name
        if is_py and is_test:
            return cmd
    return None


# Keep unchanged failure details while keeping command-snapshot orchestration small.
def _mutation_violations(mut_rep: dict) -> list[dict]:
    violations: list[dict] = []
    for surv in mut_rep.get("survivors", []):
        violations.append(make_violation(
            "MUTATION_SURVIVOR", str(surv.get("file", ".")), int(surv.get("line", 0)),
            f"Mutant survived ({surv.get('original')} -> {surv.get('mutated')}): {surv.get('context', '')}",
            str(surv.get("fix_hint", "Strengthen tests to kill surviving mutant.")),
        ))
    for inc in mut_rep.get("inconclusive_mutants", []):
        violations.append(make_violation(
            "MUTATION_INCONCLUSIVE", str(inc.get("file", ".")), int(inc.get("line", 0)),
            f"Mutant {inc.get('reason', 'inconclusive')}: {inc.get('detail', '')}",
            "Ensure mutation test command completes deterministically within timeout.",
        ))
    if not violations:
        violations.append(make_violation(
            f"MUTATION_{mut_rep.get('status', 'FAILED')}", ".", 0,
            str(mut_rep.get("error") or mut_rep.get("baseline_output") or f"Mutation probe status: {mut_rep.get('status')}"),
            "Fix failing baseline or mutation probe configuration.",
        ))
    return violations


def _run_mutation_gate(
    a: argparse.Namespace, repo: Path, worktree: Path, p: dict, head: str, main_sha: str, mode: str,
    decision: dict, evidence: list, skipped: list[str], policy: dict, risk_tier: str,
    static_quality: dict, commands: list[dict] | None = None,
) -> dict:
    """Run diff-scoped mutation_probe on standard/high Python changes, or return explicit SKIP."""
    if risk_tier not in {"standard", "high"}:
        return {"status": "SKIP", "reason": f"risk_tier is {risk_tier}"}
    changed_py = [normalize_posix_path(f) for f in decision["changed_files"] if f.endswith(".py") and (worktree / f).is_file()]
    if not changed_py:
        return {"status": "SKIP", "reason": "no Python files changed"}
    if commands is None:  # Reuse the same pinned command definitions as ordinary verification.
        commands = main_json(repo, VERIFY, main_sha).get("commands", [])
    py_test_cmd = _find_python_test_command(policy, commands)
    if not py_test_cmd:
        return {"status": "SKIP", "reason": "no Python test command in VERIFY_COMMANDS.json"}
    venv = resolve_venv_python(repo)
    if venv != Path(sys.executable):
        py_test_cmd = py_test_cmd.replace("{PYTHON}", f'"{venv}"')
    try:
        from riglock.harnesses import mutation_probe
    except ImportError:  # pragma: no cover - standalone script mode
        import mutation_probe  # type: ignore[import-not-found, no-redef]
    mut_timeout = min(60, max(5, int(float(getattr(a, "timeout", 60)))))
    mut_rep = mutation_probe.run_mutation_probe(
        repo=worktree,
        test_cmd=py_test_cmd,
        base=main_sha,
        max_mutants=int(policy.get("max_mutants", 8)),
        timeout=mut_timeout,
    )
    if mut_rep["status"] in {"PASS", "NO_MUTANTS_IN_DIFF"}:
        return {
            "status": mut_rep["status"],
            "mutants_tested": mut_rep.get("mutants_tested", 0),
            "killed": mut_rep.get("killed", 0),
            "survived": mut_rep.get("survived", 0),
        }
    violations = _mutation_violations(mut_rep)
    mut_status = {"status": mut_rep.get("status", "FAIL"), "mutants_tested": mut_rep.get("mutants_tested", 0)}
    sp = write_summary(p, a.task, head, main_sha, mode, decision, evidence, False, skipped,
                       risk_tier=risk_tier, static_quality=static_quality, mutation_status=mut_status)
    write_audit_brief(repo, worktree, a.task, json.loads(sp.read_text(encoding="utf-8")),
                      violations=violations, max_diff_lines=int(getattr(a, "max_diff_lines", 400)))
    raise GateError(f"mutation_probe failed ({mut_rep.get('status')}): {len(violations)} issue(s)", violations)


def _run_static_gate_checks(
    a: argparse.Namespace, repo: Path, worktree: Path, p: dict, head: str, main_sha: str, policy: dict, decision: dict,
    totals: tuple[int, int] | None = None, diff_text: str | None = None,
) -> tuple[str, list[dict], dict, dict]:
    """Run scope, policy, anti-gaming, simplicity, custom diff, and static quality rules before verify commands."""
    if diff_text is None:  # Only the same pinned zero-context snapshot is reused.
        diff_text = git(worktree, "diff", "--unified=0", "--no-color", f"{main_sha}..{head}").stdout
    added_lines = collect_added_lines(worktree, diff_text=diff_text)
    loc_added, loc_deleted = totals if totals is not None else _numstat_totals(worktree, f"{main_sha}..{head}")
    allowed_paths = resolve_allowed_paths(repo, policy, getattr(a, "allowed_paths", ""), getattr(a, "feature", ""), main_sha)
    warnings: list[dict] = []
    consumed_nonces: set[str] = set()
    groups: tuple[tuple[str, list[dict]], ...] = (
        ("allowed_paths", check_allowed_paths(decision["changed_files"], allowed_paths)),
        ("policy_self_protection", check_policy_self_protection(
            decision["changed_files"], repo=worktree, already_consumed_nonces=consumed_nonces
        )),
        ("anti_gaming", check_anti_gaming(
            worktree, (f"{main_sha}..{head}",), diff_text=diff_text, already_consumed_nonces=consumed_nonces
        ) + check_ast_anti_watering(worktree, added_lines, decision["changed_files"])),
    )
    simp_v, simp_w, simplicity_stats = check_ast_simplicity(
        worktree, policy, added_lines, decision["changed_files"], net_loc_added=max(0, loc_added - loc_deleted)
    )
    warnings.extend(simp_w)
    sq_v, static_quality = _run_static_quality_check(
        worktree, policy, decision["changed_files"],
        main_rules=_pinned_boundary_rules(repo, main_sha),
        typecheck=bool(getattr(a, "typecheck", False)),
        require_tools=list(getattr(a, "require_tool", None) or []),
        local_root=repo,
    )
    comment_noise = check_comment_noise(worktree, diff_text=diff_text) if policy.get("comment_noise", True) else []
    groups = groups + (
        ("simplicity", simp_v),
        ("custom_diff_rules", check_custom_diff_rules(worktree, policy, warnings_out=warnings, diff_text=diff_text)),
        ("comment_noise", comment_noise),
        ("static_quality_gate", sq_v),
    )
    mode = "standard" if decision["reasons"] else a.requested_mode
    fast_violations = classify_violations(decision) if (mode == "standard" and a.requested_mode == "fast") else []
    hard_violations = [v for _label, grp in groups for v in grp]
    if fast_violations or hard_violations:
        if hard_violations:
            sp = write_summary(p, a.task, head, main_sha, mode, decision, [], False, [],
                               warnings=warnings, simplicity_stats=simplicity_stats, static_quality=static_quality)
            write_audit_brief(repo, worktree, a.task, json.loads(sp.read_text(encoding="utf-8")),
                              violations=fast_violations + hard_violations,
                              max_diff_lines=int(getattr(a, "max_diff_lines", 400)))
        parts = (["requested fast but policy forces standard: " + "; ".join(decision["reasons"])] if fast_violations else [])
        for label, grp in groups:
            if grp:
                parts.append(f"{label} failed: " + "; ".join(f"{v['rule_id']}@{v['file']}:{v['line']}" for v in grp))
        raise GateError(" | ".join(parts), fast_violations + hard_violations)
    return mode, warnings, simplicity_stats, static_quality


def _run_verify_commands(
    a: argparse.Namespace, repo: Path, worktree: Path, p: dict, head: str, main_sha: str, mode: str, decision: dict,
    prior_passes: dict, commands: list[dict] | None = None,
) -> tuple[list, list[str], str]:
    """Execute VERIFY_COMMANDS.json checks via run_check.py and record evidence."""
    evidence: list = []
    skipped: list[str] = []
    py = str(resolve_venv_python(repo))
    ledger_path = p["active"] / "verify_ledger.json"
    env = {"PED_TEST_DB_DIR": tempfile.mkdtemp(prefix=f"ped_{a.task}_", dir=str(p["active"])),
           "PED_REPO_ROOT": str(worktree)}
    if commands is None:
        commands = main_json(repo, VERIFY, main_sha).get("commands", [])
    names = [item.get("name", "check") for item in commands]
    filenames = [f"gate_{re.sub(r'[^A-Za-z0-9_.-]+', '-', name)}.json" for name in names]
    if len(set(filenames)) != len(names):
        raise GateError("Verification commands must have distinct evidence filenames.")
    # Compute the worktree digest once per gate cycle and reuse it across all verify commands.
    shared_tree_digest = compute_input_digest(worktree, "__riglock_gate_tree__")
    for item, raw_name, filename in zip(commands, names, filenames):
        ev, command = p["active"] / filename, item["cmd"].replace("{PYTHON}", py)
        cmd_digest = sha256_text(f"{shared_tree_digest}:{command}")
        prior = prior_passes.get(raw_name)
        raw = ev.read_bytes() if prior and ev.is_file() else b""
        cached = bool(prior and prior["sha256"] == hashlib.sha256(raw).hexdigest()
                      and prior["input_digest"] in {cmd_digest, compute_input_digest(worktree, command) if not shared_tree_digest else cmd_digest})
        if not cached:
            try:
                _execute_verify_command(a, repo, worktree, raw_name, command, ev, py, ledger_path, env,
                                        input_digest=cmd_digest)
            except GateError:
                write_summary(p, a.task, head, main_sha, mode, decision, evidence, False, skipped)
                raise
            raw = ev.read_bytes() if ev.is_file() else b"null"
        report = json.loads(raw)
        if not isinstance(report, dict) or not _matches_execution(report, command, worktree, head,
                                                                   allow_cached=not getattr(a, "no_cache", False)):
            raise GateError(f"Invalid fresh execution evidence for '{raw_name}' in {ev}.")
        if report_skipped(report):
            skipped.append(raw_name)
            decision["reasons"].append(f"GATE_COMMAND_SKIPPED:{raw_name}")
        evidence.append({
            "name": raw_name, "path": str(ev), "exit_code": 0, "cached": cached or bool(report.get("cached")),
            "verdict": report["verdict"], "input_digest": report["input_digest"],
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
    if skipped:
        mode = "standard"
    if skipped and a.requested_mode == "fast":
        sp = write_summary(p, a.task, head, main_sha, mode, decision, evidence, True, skipped)
        msg = "requested fast but skipped gate command forces standard: " + "; ".join(decision["reasons"])
        raise GateError(msg, [make_violation("GATE_COMMAND_SKIPPED", str(sp), 0, msg,
                                             "Re-run gate in standard mode with VERDICT.md or remove SKIP output.")])
    return evidence, skipped, mode


def _execute_verify_command(a: argparse.Namespace, repo: Path, worktree: Path, name: str, command: str, ev: Path,
                            py: str, ledger_path: Path, env: dict, *, input_digest: str = "") -> None:
    ev.unlink(missing_ok=True)
    cmd = [py, str(RUN_CHECK), "--cmd", command, "--cwd", str(worktree), "--evidence", str(ev),
           "--timeout", str(a.timeout), "--ledger", str(ledger_path), "--assertion-id", name]
    if input_digest:
        cmd.extend(["--input-digest", input_digest])
    if getattr(a, "no_cache", False):
        cmd.append("--no-cache")
    proc = sh(cmd, repo, env=env, check=False)
    if proc.returncode != 0:
        msg = f"gate command '{name}' failed; evidence={ev}\n{(proc.stdout + proc.stderr).strip()}"
        raise GateError(msg, [make_violation("GATE_COMMAND_FAILED", str(ev), 0,
                                             f"Verification command '{name}' failed (exit {proc.returncode}).",
                                             f"Inspect {ev} and fix the failing check '{name}'.")])


def _matches_execution(report: dict, command: str, worktree: Path, head: str, *, allow_cached: bool = True) -> bool:
    cached_ok = allow_cached or report.get("cached") is False
    return (report.get("cmd_sha256") == sha256_text(command) and report.get("cwd") == str(worktree.resolve())
            and report.get("git_head_sha") == head and report.get("git_dirty") is False
            and cached_ok and report.get("exit_code") == 0
            and report.get("verdict") == ("SKIP" if report_skipped(report) else "PASS")
            and bool(report.get("input_digest")))


def _prior_gate_passes(repo: Path, worktree: Path, receipt_path: Path, task: str, main_sha: str,
                       spawn: dict, key: bytes) -> dict:
    if not receipt_path.is_file():
        return {}
    try:
        _, receipt = verify_receipt_state(worktree, receipt_path, repo=repo, task=task, key=key)
    except GateError:
        return {}
    if (receipt["task"], receipt["main_sha"], receipt["spawn_id"]) != (task, main_sha, spawn["spawn_id"]):
        return {}
    return {check["name"]: check for check in receipt["executed_commands"] if check["verdict"] == "PASS"}


def _require_stable_gate_tree(worktree: Path, fp: dict[str, str], head: str) -> None:
    if fp["head"] != head or fp != compute_tree_fingerprint(worktree) or not clean(worktree):
        raise GateError("Task HEAD or tree changed during gate verification.")


def _main_feature_risk(repo: Path, feature_id: str, revision: str = "main") -> str:
    return main_feature_risk(repo, feature_id, revision)


def _resolve_risk_tier(
    repo: Path,
    a: argparse.Namespace,
    meta: dict,
    policy: dict,
    mode: str,
    feature_id: str = "",
    revision: str = "main",
    decision: dict | None = None,
) -> str:
    """Derive maximal risk_tier via canonical classify_risk; CLI cannot downgrade."""
    feat = feature_id or getattr(a, "feature", "") or meta.get("feature", "")
    return classify_risk(
        decision,
        policy=policy,
        mode=str(mode or "standard"),
        feature_risk=main_feature_risk(repo, str(feat), revision),
        requested_risk=str(meta.get("risk_tier", "")),
        override_risk=str(getattr(a, "risk_tier", "") or ""),
    )


# A call-local snapshot eliminates duplicate reads without caching mutable worktrees or executions.
def _gate_read_inputs(repo: Path, worktree: Path, main_sha: str, head: str) -> tuple:
    revision = f"{main_sha}..{head}"
    policy = main_json(repo, POLICY, main_sha)
    commands = main_json(repo, VERIFY, main_sha).get("commands", [])
    totals = _numstat_totals(worktree, revision)
    diff_text = git(worktree, "diff", "--unified=0", "--no-color", revision).stdout
    return policy, commands, totals, diff_text, classify(worktree, policy, totals, revision)


def cmd_gate(a: argparse.Namespace) -> int:
    repo, task = Path(a.repo).resolve(), require_task_id(a.task)
    sync_hooks(repo)
    fmt = getattr(a, "format", "text")
    p, meta = task_paths(repo, task), meta_task(repo, task)
    key = coordinator_hmac_key(repo, getattr(a, "hmac_key_file", ""))
    spawn = _verified_spawn(repo, task, meta, key)
    meta["gate_attempts"] = int(meta.get("gate_attempts", 0)) + 1
    if getattr(a, "feature", ""):
        meta["feature"] = a.feature
    p["meta"].write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    worktree, head, main_sha = _prepare_gate_worktree(repo, task, meta)
    seal = gate_metadata_path(repo, task, "receipt.sha256")
    prior_passes = {} if getattr(a, "no_cache", False) else _prior_gate_passes(
        repo, worktree, p["receipt"], task, main_sha, spawn, key)
    seal.unlink(missing_ok=True)
    p["receipt"].unlink(missing_ok=True)
    policy, commands, totals, diff_text, decision = _gate_read_inputs(repo, worktree, main_sha, head)
    mode, warnings, simplicity_stats, static_quality = _run_static_gate_checks(
        a, repo, worktree, p, head, main_sha, policy, decision, totals, diff_text
    )
    fp = compute_tree_fingerprint(worktree)
    evidence, skipped, mode = _run_verify_commands(a, repo, worktree, p, head, main_sha, mode, decision, prior_passes, commands)
    _require_stable_gate_tree(worktree, fp, head)
    oracle_passed = (not skipped) and (len(evidence) >= 1)
    risk_tier = _resolve_risk_tier(repo, a, meta, policy, mode, revision=main_sha, decision=decision)
    mutation_status = _run_mutation_gate(
        a, repo, worktree, p, head, main_sha, mode, decision, evidence, skipped, policy, risk_tier, static_quality, commands
    )
    engine = UnifiedGateEngine()
    assert_outcome = run_assertion_preservation_outcome(worktree, main_sha, head)
    if assert_outcome.status == "fail":
        risk_tier = "high"

    sq_status = str(static_quality.get("status", "PASS")).lower()
    sq_cov = "skipped" if sq_status == "skip" else ("pass" if sq_status == "pass" else "fail")
    mut_s = str(mutation_status.get("status", "SKIP")).upper()
    mut_cov = "skipped" if mut_s == "SKIP" else ("pass" if mut_s in {"PASS", "NO_MUTANTS_IN_DIFF"} else "fail")

    receipt_payload = {
        "task": task, "head": fp["head"], "tree_sha": out(worktree, "rev-parse", "HEAD^{tree}"),
        "repo_root": str(repo), "spawn_id": spawn["spawn_id"], "main_sha": main_sha, "diff_sha256": fp["diff_sha256"],
        "worktree": str(worktree.resolve()),
        "feature": getattr(a, "feature", "") or meta.get("feature", ""),
        "computed_mode": mode, "risk_tier": risk_tier, "oracle_passed": oracle_passed,
        "static_quality": static_quality, "mutation_probe": mutation_status,
        "executed_commands": [{k: v for k, v in e.items() if k != "path"} for e in evidence],
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
    }

    def _hmac_outcome() -> CheckOutcome:
        write_signed_record(p["receipt"], key, "gate", receipt_payload)
        receipt_sha_local = hashlib.sha256(p["receipt"].read_bytes()).hexdigest()
        seal.write_text(receipt_sha_local + "\n", encoding="ascii")
        _read_signed_record(p["receipt"], key, "gate", "RECEIPT_HMAC_INVALID")
        return CheckOutcome(id="hmac_verification", status="pass",
                            evidence={"receipt_sha256": receipt_sha_local})

    outcomes = engine.run(
        engine="git_gate",
        risk_tier=risk_tier,
        handlers={
            "assertion_preservation": lambda: assert_outcome,
            "invariants": lambda: run_invariants_outcome(worktree),
            "ratchet": lambda: run_ratchet_outcome(worktree),
            "static_quality_gate": lambda: CheckOutcome(
                id="static_quality_gate", status=sq_cov, evidence=dict(static_quality)
            ),
            "public_signature_lock": lambda: run_public_signature_lock_outcome(worktree),
            "tree_stability": lambda: CheckOutcome(
                id="tree_stability", status="pass", evidence={"head": fp["head"], "diff_sha256": fp["diff_sha256"]}
            ),
            "verify_commands": lambda: CheckOutcome(
                id="verify_commands", status="pass", evidence={"commands": len(evidence), "skipped": skipped}
            ),
            "mutation_probe": lambda: CheckOutcome(
                id="mutation_probe", status=mut_cov, evidence=dict(mutation_status)
            ),
            "hmac_verification": _hmac_outcome,
        },
    )
    coverage = engine.coverage_map(outcomes)
    all_viols = engine.all_violations(outcomes)
    if all_viols:
        seal.unlink(missing_ok=True)
        p["receipt"].unlink(missing_ok=True)
        sp = write_summary(p, task, head, main_sha, mode, decision, evidence, False, skipped,
                           warnings=warnings, simplicity_stats=simplicity_stats,
                           oracle_passed=False, risk_tier=risk_tier,
                           static_quality=static_quality, mutation_status=mutation_status)
        write_audit_brief(repo, worktree, task, json.loads(sp.read_text(encoding="utf-8")),
                          violations=all_viols, max_diff_lines=int(getattr(a, "max_diff_lines", 400)))
        raise GateError(f"Unified gate checks failed: {len(all_viols)} violation(s)", all_viols, exit_code=EXIT_FAIL)

    receipt_sha = hashlib.sha256(p["receipt"].read_bytes()).hexdigest()
    sp = write_summary(p, task, head, main_sha, mode, decision, evidence, True, skipped,
                       diff_sha256=fp["diff_sha256"], receipt_sha256=receipt_sha,
                       warnings=warnings, simplicity_stats=simplicity_stats,
                       oracle_passed=oracle_passed, risk_tier=risk_tier,
                       static_quality=static_quality, mutation_status=mutation_status)
    _maybe_write_audit_brief(a, repo, worktree, task, sp, risk_tier, oracle_passed, mode)
    emit("pass", task, head, mode, decision["diff_stat"], str(p["active"] if evidence else sp), fmt=fmt,
         coverage=coverage, audit={"risk_tier": risk_tier, "checks": [o.to_dict() for o in outcomes]})
    return 0


def _maybe_write_audit_brief(a: argparse.Namespace, repo: Path, worktree: Path, task: str, sp: Path,
                             risk_tier: str, oracle_passed: bool, mode: str) -> None:
    if risk_tier == "high" or not oracle_passed or mode != "fast":
        max_diff = int(getattr(a, "max_diff_lines", 400))
        write_audit_brief(repo, worktree, task, json.loads(sp.read_text(encoding="utf-8")), max_diff_lines=max_diff)


def remove_worktree(repo: Path, worktree: Path, task: str) -> None:
    """Drop the worktree, the branch, and anything git refused to delete (Windows locks)."""
    worktree = _confine_worktree(repo, task, worktree)
    git(repo, "worktree", "remove", "--force", str(worktree), check=False)
    last_exc: OSError | None = None
    if worktree.exists():
        for delay in (0.3, 0.6, 1.2, 0.0):
            try:
                shutil.rmtree(worktree)
                last_exc = None
                break
            except OSError as exc:
                last_exc = exc
                if delay:
                    time.sleep(delay)
    if worktree.exists():
        detail = f" ({last_exc})" if last_exc else ""
        print(f"[WARN] worktree directory still exists after retries: {worktree}{detail}", file=sys.stderr)
    git(repo, "worktree", "prune", check=False)
    git(repo, "branch", "-D", f"task/{task}", check=False)


def _validate_verdict_doc(p: dict, s: dict, trusted_author: str, trusted_verifier: str,
                          strict_dispatch: bool = True) -> str:
    """Validate VERDICT.md head_sha, verdict: PASS, and anti-self-approval guard."""
    if not p["verdict"].exists():
        msg = "VERDICT.md is required in the task evidence directory"
        raise GateError(msg, [make_violation("VERDICT_MISSING", str(p["verdict"]), 0, msg,
                                             f"Create {p['verdict']} with head_sha: {s['head_sha']} and verdict: PASS.")])
    raw = p["verdict"].read_bytes()
    header = "\n".join(raw.decode("utf-8", errors="replace").splitlines()[:30])
    sha = re.search(r"head_sha\s*:\s*([0-9a-f]{40})", header, re.I)
    verdict = re.search(r"verdict\s*:\s*(PASS|FAIL)", header, re.I)
    if not sha or sha.group(1) != s["head_sha"]:
        msg = f"VERDICT.md head_sha missing or stale (expected {s['head_sha']})"
        raise GateError(msg, [make_violation("VERDICT_STALE_SHA", str(p["verdict"]), 1, msg,
                                             f"Update VERDICT.md header with head_sha: {s['head_sha']}.")])
    if not verdict or verdict.group(1).upper() != "PASS":
        msg = "VERDICT.md verdict is not PASS"
        raise GateError(msg, [make_violation("VERDICT_NOT_PASS", str(p["verdict"]), 2, msg,
                                             "Resolve audit defects and obtain verdict: PASS before merging.")])
    claims = {
        field: re.findall(rf"^[ \t]*(?:[-*][ \t]+)?{field}[ \t]*:[ \t]*(.*)$", header, re.I | re.M)
        for field in ("author_dispatch_id", "verifier_dispatch_id")
    }
    if (strict_dispatch or any(claims.values())) and not (trusted_author and trusted_verifier):
        msg = "VERDICT.md requires non-empty trusted author and verifier dispatch IDs"
        raise GateError(msg, [make_violation("VERDICT_MISSING_DISPATCH_IDS", str(p["verdict"]), 1, msg,
                                             "Supply the author at spawn and the independent verifier at merge.")])
    for field, trusted in zip(claims, (trusted_author, trusted_verifier)):
        values = claims[field]
        if values and (len(values) != 1 or values[0].strip() != trusted):
            msg = f"VERDICT.md {field} does not match trusted dispatch metadata"
            raise GateError(msg, [make_violation("VERDICT_DISPATCH_MISMATCH", str(p["verdict"]), 1, msg,
                                                 f"Set {field} to the trusted dispatch ID.")])
    if trusted_author and trusted_author == trusted_verifier:
        msg = f"anti-self-approval violation: author_dispatch_id == verifier_dispatch_id ({trusted_author})"
        raise GateError(msg, [make_violation("VERDICT_SELF_APPROVAL", str(p["verdict"]), 1, msg,
                                             "Dispatch an independent cold-start verifier with a distinct verifier_dispatch_id.")])
    return hashlib.sha256(raw).hexdigest()


def _verifier_binding(a: argparse.Namespace, p: dict, spawn: dict, receipt: dict) -> dict:
    author = spawn["author_dispatch_id"]
    verifier = (getattr(a, "verifier_dispatch_id", "") or os.environ.get("PED_VERIFIER_DISPATCH_ID", "")).strip()
    digest = _validate_verdict_doc(p, {"head_sha": receipt["head"]}, author, verifier)
    return {"task_id": spawn["task_id"], "repo_root": spawn["repo_root"], "spawn_id": spawn["spawn_id"],
            "author_dispatch_id": author, "verifier_dispatch_id": verifier, "head_sha": receipt["head"],
            "verdict_sha256": digest}


def cmd_bind_verifier(a: argparse.Namespace) -> int:
    repo, task = Path(a.repo).resolve(), a.task
    p, meta = task_paths(repo, task), meta_task(repo, task)
    key = coordinator_hmac_key(repo, getattr(a, "hmac_key_file", ""))
    spawn = _verified_spawn(repo, task, meta, key)
    _, receipt = verify_receipt_state(Path(spawn["worktree"]), p["receipt"], repo=repo, task=task, key=key)
    if (receipt["task"], receipt["spawn_id"]) != (task, spawn["spawn_id"]):
        raise GateError("Authenticated receipt does not match the task spawn.")
    binding = _verifier_binding(a, p, spawn, receipt)
    path = gate_metadata_path(repo, task, "verifier.json")
    write_signed_record(path, key, "verifier", binding)
    emit("ok", task, receipt["head"], evidence=str(path), fmt=getattr(a, "format", "text"))
    return 0


def verify_orca_dispatch_provenance(
    dispatch_id: str, provenance_cmd: str = "", orca: str | None = None, *, opt_in: bool = False,
) -> bool:
    provenance_cmd = provenance_cmd or os.environ.get("PED_PROVENANCE_CMD", "")
    explicit_opt_in = opt_in or os.environ.get("RIGLOCK_ORCA_PROVENANCE") == "1" or bool(provenance_cmd)
    if not explicit_opt_in:
        return False
    if orca is None:
        orca = os.environ.get("ORCA_CLI_COMMAND") or shutil.which("orca") or ""
    if not dispatch_id.strip() or not (provenance_cmd or orca):
        return False
    try:
        if provenance_cmd:
            lexer = shlex.shlex(provenance_cmd, posix=True)
            lexer.whitespace_split, lexer.commenters = True, ""
            if os.name == "nt":
                lexer.escape = ""
            command = list(lexer)
            if not command:
                return False
        else:
            command = [orca, "orchestration", "worker-show"]
        result = subprocess.run([*command, "--dispatch", dispatch_id, "--json"], cwd=DEPT, timeout=15,
                                capture_output=True, encoding="utf-8", check=False, env=scrubbed_env())
        if result.returncode != 0:
            return False
        envelope = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False
    record = envelope.get("result") if isinstance(envelope, dict) and envelope.get("ok") is True else None
    return isinstance(record, dict) and record.get("dispatchId") == dispatch_id


def _verify_merge_binding(a: argparse.Namespace, repo: Path, p: dict, spawn: dict, receipt: dict, key: bytes,
                          needs_verdict: bool) -> dict | None:
    required = getattr(a, "verify_provenance", False) or os.environ.get("PED_VERIFY_PROVENANCE") == "1"
    if not (needs_verdict or p["verdict"].exists() or required):
        return None
    verifier = getattr(a, "verifier_dispatch_id", "") or os.environ.get("PED_VERIFIER_DISPATCH_ID", "")
    if not (needs_verdict or required or spawn["author_dispatch_id"] or verifier.strip()):
        # Legacy Oracle-Direct runs can archive an anonymous, informational verdict note.
        _validate_verdict_doc(p, {"head_sha": receipt["head"]}, "", "", strict_dispatch=False)
        return None
    expected = _verifier_binding(a, p, spawn, receipt)
    path = gate_metadata_path(repo, spawn["task_id"], "verifier.json")
    binding = _read_signed_record(path, key, "verifier", "VERIFIER_HMAC_INVALID")
    if any(binding.get(field) != value for field, value in expected.items()):
        raise GateError("Signed verifier binding does not match the task, commit, dispatch IDs, or verdict.")
    a.merge_audit["hmac_verified"] = True
    provenance_cmd = getattr(a, "provenance_cmd", "") or os.environ.get("PED_PROVENANCE_CMD", "")
    orca_opt_in = (
        bool(getattr(a, "orca_provenance", False))
        or os.environ.get("RIGLOCK_ORCA_PROVENANCE") == "1"
        or required
        or bool(provenance_cmd)
    )
    if orca_opt_in:
        orca = os.environ.get("ORCA_CLI_COMMAND") or shutil.which("orca") or ""
        for field in ("author_dispatch_id", "verifier_dispatch_id"):
            if not verify_orca_dispatch_provenance(binding[field], provenance_cmd, orca, opt_in=True):
                msg = f"Orca dispatch provenance could not verify {field}: {binding[field]}"
                raise GateError(msg, [make_violation("DISPATCH_PROVENANCE_UNVERIFIED", str(path), 0, msg,
                                                     "Configure Orca lookup and use dispatches it recognizes.")])
        a.merge_audit["provenance_verified"] = True
    return binding


def _reset_warm_lane(worktree: Path, task: str) -> None:
    """Reset a reusable --warm-lane worktree onto updated main without tearing it down."""
    git(worktree, "checkout", "-B", f"task/{task}", "main")
    git(worktree, "clean", "-fd")
def _require_destination(repo: Path, expected: str) -> None:
    """Revalidate the pinned tip, checkout and worktree immediately before merge."""
    rows = out(repo, "status", "--porcelain=v2", "--branch", "--no-ahead-behind",
               "--untracked-files=normal", "-z").split("\0")
    if (f"# branch.oid {expected}" not in rows or "# branch.head main" not in rows
            or any(row and not row.startswith("# ") for row in rows)):
        raise GateError("Merge requires a clean verified main branch at the pinned commit.")


def cmd_merge(a: argparse.Namespace) -> int:
    repo, task = Path(a.repo).resolve(), require_task_id(a.task)
    fmt = getattr(a, "format", "text")
    a.merge_audit = {"hmac_verified": False, "provenance_verified": False}
    p, meta = task_paths(repo, task), meta_task(repo, task)
    key = coordinator_hmac_key(repo, getattr(a, "hmac_key_file", ""))
    spawn = _verified_spawn(repo, task, meta, key)
    def _fail_merge(rule: str, file_path: Path | str, msg: str, hint: str) -> None:
        raise GateError(msg, [make_violation(rule, str(file_path), 0, msg, hint)])

    if not p["summary"].exists():
        _fail_merge("MISSING_GATE_SUMMARY", p["summary"], "no gate_summary.json; run gate first",
                    f"Run 'git_gate.py gate --repo <repo> --task {task}' before merging.")
    s = json.loads(p["summary"].read_text(encoding="utf-8"))
    worktree = _confine_worktree(repo, task, Path(meta["worktree"]))
    active = _inside_root(repo, p["active"], "task evidence")
    require_locks(repo)
    skipped_cmds = s.get("skipped_commands") or []
    if s.get("skip_commands") or (skipped_cmds and s.get("computed_mode") != "standard"):
        _fail_merge("SKIP_COMMANDS_FORBIDDEN", p["summary"],
                    "gate summary recorded skipped_commands without standard mode; refusing merge",
                    "Re-run gate without skipped_commands or use standard mode with VERDICT.md.")
    if not s.get("all_passed"):
        _fail_merge("GATE_NOT_GREEN", p["summary"], "gate summary is not green",
                    "Fix failing checks and re-run gate until all_passed is true.")
    if not clean(repo):
        _fail_merge("MAIN_DIRTY", ".", "main worktree is dirty; refusing to merge",
                    "Commit or clean uncommitted changes on main before merging.")
    if (now := out(repo, "rev-parse", "main")) != s["main_sha"]:
        _fail_merge("MAIN_MOVED", ".", f"main moved since gate ({s['main_sha'][:12]} -> {now[:12]}); re-run gate",
                    "Re-run git_gate.py gate to rebase onto latest main.")
    if not worktree.exists():
        _fail_merge("WORKTREE_MISSING", worktree, f"worktree missing: {worktree}",
                    "Ensure the task worktree exists before merging.")
    _fp, receipt = verify_receipt_state(worktree, p["receipt"], s.get("receipt_sha256"), repo=repo, task=task, key=key)
    if (receipt["task"], receipt["head"], receipt["main_sha"], receipt["computed_mode"], receipt["spawn_id"]) != (
        task, s["head_sha"], now, s["computed_mode"], spawn["spawn_id"]
    ):
        raise GateError("Authenticated receipt does not match the task, commit, base, or gate mode.")
    if not clean(worktree):
        _fail_merge("WORKTREE_DIRTY", ".", "worktree dirty after gate; evidence no longer matches",
                    "Commit changes in the worktree and re-run gate.")
    if (now := out(worktree, "rev-parse", "HEAD")) != s["head_sha"]:
        _fail_merge("HEAD_MOVED", ".", f"HEAD moved since gate ({s['head_sha'][:12]} -> {now[:12]}); re-run gate",
                    "Re-run git_gate.py gate for the new HEAD commit.")
    expected_cmds = [c["name"] for c in main_json(repo, VERIFY)["commands"]]
    evidence_files = s.get("evidence_files") or []
    if expected_cmds and not evidence_files:
        _fail_merge("MISSING_EVIDENCE", p["summary"], "no command evidence recorded; refusing 0-check merge",
                    "Re-run git_gate.py gate to generate command evidence.")
    actual_cmds = [item.get("name") for item in evidence_files]
    if len(actual_cmds) != len(expected_cmds) or set(actual_cmds) != set(expected_cmds):
        missing = sorted(set(expected_cmds) - set(actual_cmds))
        extra = sorted(set(actual_cmds) - set(expected_cmds))
        _fail_merge("EVIDENCE_COMMANDS_MISMATCH", p["summary"],
                    f"evidence commands mismatch: missing={missing}, extra={extra}",
                    "Re-run git_gate.py gate to refresh evidence for current VERIFY_COMMANDS.json.")
    skipped_reports: list[str] = []
    executed_map = {c["name"]: c for c in receipt["executed_commands"]}
    if len(executed_map) != len(expected_cmds) or set(executed_map) != set(expected_cmds):
        raise GateError("Authenticated receipt does not cover every required verification command.")
    for item in evidence_files:
        ev = Path(item["path"])
        raw = ev.read_bytes() if ev.exists() else b""
        if not raw:
            _fail_merge("EVIDENCE_FILE_MISSING", ev, f"evidence missing: {ev}", "Re-run git_gate.py gate.")
        attestation = executed_map[item["name"]]
        if attestation["sha256"] != hashlib.sha256(raw).hexdigest():
            _fail_merge("RECEIPT_EVIDENCE_MISMATCH", ev,
                        f"evidence {ev.name} sha256 does not match receipt executed_commands", "Re-run git_gate.py gate.")
        rec = json.loads(raw)
        if rec.get("exit_code") != 0:
            _fail_merge("EVIDENCE_NONZERO_EXIT", ev, f"evidence {ev.name} exit_code={rec.get('exit_code')}",
                        "Fix the failing check and re-run git_gate.py gate.")
        if rec.get("git_head_sha") != s["head_sha"]:
            _fail_merge("EVIDENCE_STALE_SHA", ev, f"evidence {ev.name} measured {rec.get('git_head_sha')}, not {s['head_sha']}",
                        "Re-run git_gate.py gate.")
        if rec.get("git_dirty") is not False:
            _fail_merge("EVIDENCE_DIRTY_WORKTREE", ev, f"evidence {ev.name} measured a dirty worktree",
                        "Commit changes and re-run git_gate.py gate.")
        if report_skipped(rec):
            skipped_reports.append(item.get("name", ev.name))
    if skipped_reports and s.get("computed_mode") != "standard":
        _fail_merge("SKIPPED_REQUIRES_STANDARD", p["summary"],
                    f"skipped command(s) {skipped_reports} require standard mode and VERDICT.md",
                    "Re-run gate in standard mode and provide VERDICT.md.")
    main_policy = main_json(repo, POLICY)
    risk_tier = _resolve_risk_tier(
        repo, a, meta, main_policy, str(s.get("computed_mode", "standard")),
        feature_id=str(receipt.get("feature") or meta.get("feature") or ""),
    )
    if str(receipt.get("risk_tier", "")).lower() == "high":
        risk_tier = "high"
    oracle_passed = (receipt["oracle_passed"] is True and bool(expected_cmds) and not skipped_reports
                     and all(c["verdict"] == "PASS" and c["exit_code"] == 0 for c in executed_map.values()))
    touched = classify(worktree, main_policy, None, f"{receipt['main_sha']}..{receipt['head']}")
    needs_verdict = (risk_tier == "high") or (not oracle_passed) or bool(touched["protected_hits"]) \
        or touched["policy_or_test_modified"]
    binding = _verify_merge_binding(a, repo, p, spawn, receipt, key, needs_verdict)
    usage = _task_usage(a)
    loc_added, loc_deleted = _numstat_totals(worktree, f"{receipt['main_sha']}..{receipt['head']}")
    _require_destination(repo, receipt["main_sha"])
    merged = git(repo, "merge", "--no-ff", receipt["head"], "-m",
                 f"merge: task/{task} ({s['head_sha'][:7]})", check=False)
    if merged.returncode != 0:
        msg = f"merge failed; inspect main manually\n{merged.stderr[-600:]}"
        raise GateError(msg, [make_violation("MERGE_FAILED", ".", 0, "git merge --no-ff failed.",
                                             "Inspect main repository state and resolve merge failure.")])
    merged_sha = out(repo, "rev-parse", "main")
    archive_dir = repo / ARCHIVE / f"{datetime.now():%Y%m%d_%H%M%S}_{s['head_sha'][:7]}_{task}"
    archive = _inside_root(repo, archive_dir, "archive")
    archive.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(active, archive, ignore=shutil.ignore_patterns("ped_*"))
    write_signed_record(archive / "merge_audit.json", key, "merge-audit", {
        **a.merge_audit, "task_id": task, "repo_root": str(repo), "head_sha": receipt["head"],
        "merged_sha": merged_sha, "gate_hmac_sha256": receipt["hmac_sha256"],
        "spawn_binding": spawn, "verifier_binding": binding,
    })
    shutil.rmtree(active, ignore_errors=True)
    if getattr(a, "warm_lane", False) or meta.get("warm_lane"):
        _reset_warm_lane(worktree, task)
    else:
        remove_worktree(repo, worktree, task)
    clear_gate_metadata(repo, task)
    if getattr(a, "telemetry", False) or os.environ.get("RIGLOCK_TELEMETRY") == "1":
        telemetry_path = Path(a.telemetry_file).resolve() if getattr(a, "telemetry_file", "") else DEFAULT_TELEMETRY_FILE
        append_telemetry(telemetry_path, repo, task, meta, s, loc_added, loc_deleted, usage)
    emit("ok", task, merged_sha, s["computed_mode"], s["diff_stat"], str(archive), fmt=fmt, audit=a.merge_audit)
    return 0


def cmd_abort(a: argparse.Namespace) -> int:
    repo, task = Path(a.repo).resolve(), require_task_id(a.task)
    p = task_paths(repo, task)
    worktree = WORKTREE_ROOT / repo.name / task
    if p["meta"].exists():
        try:
            worktree = Path(json.loads(p["meta"].read_text(encoding="utf-8"))["worktree"])
        except (json.JSONDecodeError, KeyError, TypeError):
            pass
    worktree = _confine_worktree(repo, task, worktree)
    remove_worktree(repo, worktree, task)
    clear_gate_metadata(repo, task)
    active = _inside_root(repo, p["active"], "task evidence")
    archived = ""
    if active.exists():
        archive = _inside_root(repo, repo / ARCHIVE / f"{datetime.now():%Y%m%d_%H%M%S}_aborted_{task}", "archive")
        archive.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(active, archive, ignore=shutil.ignore_patterns("ped_*"))
        shutil.rmtree(active, ignore_errors=True)
        archived = str(archive)
    emit("ok", task, "", "aborted", f"worktree_removed={not worktree.exists()} main_clean={clean(repo)}", archived,
         fmt=getattr(a, "format", "text"))
    return 0


def clear_gate_metadata(repo: Path, task: str) -> None:
    for field in ("receipt.sha256", "author-id", "spawn.json", "verifier.json"):
        gate_metadata_path(repo, task, field).unlink(missing_ok=True)


def cmd_verify_receipt(a: argparse.Namespace) -> int:
    """Verify a minted verified_receipt.json against the live repository or task worktree."""
    repo = Path(a.repo).resolve()
    fmt = getattr(a, "format", "text")
    task = getattr(a, "task", "") or ""
    expected_receipt_sha256: str | None = None
    if task:
        p, meta = task_paths(repo, task), meta_task(repo, task)
        target = Path(meta["worktree"])
        receipt_path = Path(a.receipt).resolve() if a.receipt else p["receipt"]
        if not a.receipt and p["summary"].exists():
            try:
                expected_receipt_sha256 = json.loads(p["summary"].read_text(encoding="utf-8")).get("receipt_sha256")
            except (json.JSONDecodeError, OSError):
                expected_receipt_sha256 = None
    else:
        target = repo
        receipt_path = Path(a.receipt).resolve() if a.receipt else (repo / ACTIVE / "verified_receipt.json")
    key = coordinator_hmac_key(repo, getattr(a, "hmac_key_file", ""))
    fp, receipt = verify_receipt_state(target, receipt_path, expected_receipt_sha256, repo=repo, task=task, key=key)
    emit("ok", task or str(receipt.get("task", "")), fp["head"], str(receipt.get("computed_mode", "")),
         f"diff_sha256={fp['diff_sha256'][:12]}", str(receipt_path), fmt=fmt)
    return 0


def promote_custom_diff_rule(
    repo: Path, policy_path: Path, *, rule_id: str, glob: str, regex: str, reason: str, fix_hint: str,
) -> dict:
    """Validate and atomically append a custom_diff_rules entry into the RISK_POLICY JSON."""
    def _bad_rule(rule: str, msg: str, hint: str) -> None:
        raise GateError(msg, [make_violation(rule, str(policy_path), 0, msg, hint)], exit_code=2)

    if not rule_id.strip() or not glob.strip() or not regex or not reason.strip() or not fix_hint.strip():
        _bad_rule("INVALID_RULE", "rule id, glob, regex, reason, and fix_hint must all be non-empty",
                  "Provide non-empty values for all rule promotion fields.")
    try:
        re.compile(regex)
    except re.error as exc:
        raise GateError(f"invalid --regex '{regex}': {exc}", [
            make_violation("INVALID_REGEX", str(policy_path), 0, f"invalid --regex '{regex}': {exc}",
                           "Fix the Python regular expression syntax in --regex.")
        ], exit_code=2) from exc
    if policy_path.exists():
        try:
            policy = json.loads(policy_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise GateError(f"failed to parse policy JSON at {policy_path}: {exc}", [
                make_violation("POLICY_INVALID", str(policy_path), 0, f"failed to parse policy JSON at {policy_path}: {exc}",
                               "Fix JSON syntax in the policy file before promoting rules.")
            ], exit_code=2) from exc
        if not isinstance(policy, dict):
            _bad_rule("POLICY_INVALID", f"policy file must contain a JSON object: {policy_path}",
                      "Make the policy file a JSON object.")
    else:
        policy = {"custom_diff_rules": []}
    rules = policy.setdefault("custom_diff_rules", [])
    if not isinstance(rules, list):
        _bad_rule("POLICY_INVALID", f"custom_diff_rules must be a list in {policy_path}",
                  "Set custom_diff_rules to a list in RISK_POLICY.json.")
    if any(isinstance(r, dict) and r.get("id") == rule_id for r in rules):
        _bad_rule("DUPLICATE_RULE_ID", f"duplicate rule id '{rule_id}' already exists in {policy_path}",
                  "Choose a unique --id for the promoted rule.")
    new_rule = {
        "id": rule_id,
        "path_globs": [glob],
        "forbid_regex": regex,
        "reason": reason,
        "fix_hint": fix_hint,
    }
    rules.append(new_rule)
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    payload_text = json.dumps(policy, indent=2, ensure_ascii=False) + "\n"
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=str(policy_path.parent),
                                         prefix=".policy_", suffix=".tmp", delete=False) as tf:
            tmp_path = tf.name
            tf.write(payload_text)
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp_path, policy_path)
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return new_rule


def cmd_promote(a: argparse.Namespace) -> int:
    """Promote a deterministic custom_diff_rules entry into RISK_POLICY.json atomically."""
    repo = Path(a.repo).resolve()
    policy_path = Path(a.policy).resolve() if a.policy else (repo / POLICY)
    fmt = getattr(a, "format", "text")
    new_rule = promote_custom_diff_rule(
        repo, policy_path, rule_id=a.id, glob=a.glob, regex=a.regex, reason=a.reason, fix_hint=a.fix_hint,
    )
    if fmt == "json":
        print(json.dumps({"status": "pass", "violations": [], "rule": new_rule, "policy": str(policy_path)},
                         separators=(",", ":"), ensure_ascii=False), flush=True)
    else:
        print(json.dumps({"status": "ok", "action": "promote", "rule_id": a.id, "policy": str(policy_path)},
                         separators=(",", ":"), ensure_ascii=False), flush=True)
    return 0


def _staged_policy(repo: Path) -> dict:
    """Load policy from the git index (staged view), falling back to an untracked disk file."""
    staged = git(repo, "show", f":{POLICY}", check=False)
    if staged.returncode == 0:
        raw = staged.stdout
        label = f"{POLICY} (staged)"
    elif (repo / POLICY).is_file():
        raw = (repo / POLICY).read_text(encoding="utf-8", errors="replace")
        label = POLICY
    else:
        return {}
    try:
        policy = json.loads(raw)
    except (ValueError, json.JSONDecodeError) as exc:
        raise GateError(
            f"{label} is invalid JSON: {exc}",
            [make_violation("POLICY_INVALID", POLICY, getattr(exc, "lineno", 0),
                            f"Invalid JSON in {label}: {exc}", f"Fix JSON syntax errors in {POLICY}.")],
        ) from exc
    if not isinstance(policy, dict):
        raise GateError(
            f"{label} must be a JSON object",
            [make_violation("POLICY_INVALID", POLICY, 1, f"{label} must be a JSON object.",
                            f"Set root of {POLICY} to a JSON object.")],
        )
    try:
        from riglock.harnesses import static_quality_gate
    except ImportError:  # pragma: no cover - standalone script mode
        import static_quality_gate  # type: ignore[no-redef]
    schema_errors = static_quality_gate.policy_schema_errors(policy)
    if schema_errors:
        raise GateError(
            f"{label} failed schema validation: {schema_errors[0]}",
            [make_violation("POLICY_INVALID", POLICY, 0, f"Invalid policy in {label}: {err}",
                            f"Fix the {POLICY} schema so staged checks fail closed.")
             for err in schema_errors],
        )
    return policy


def _staged_toolchain_violations(
    repo: Path, staged_files: list[str], policy: dict, *, typecheck: bool = False,
    require_tools: Sequence[str] = (),
) -> list[dict]:
    """Run required/typecheck probes against a checkout-index snapshot of the staged tree."""
    try:
        from riglock.harnesses import static_quality_gate
    except ImportError:  # pragma: no cover - standalone script mode
        import static_quality_gate  # type: ignore[no-redef]
    settings = static_quality_gate.toolchain_settings(policy)
    run_typecheck = bool(typecheck or settings["typecheck"])
    required = list(dict.fromkeys([*settings["require_tools"], *require_tools]))
    if not run_typecheck and not required:
        return []
    with tempfile.TemporaryDirectory(prefix="riglock-precommit-") as tmp:
        snapshot = Path(tmp) / "index"
        snapshot_index(repo, snapshot)
        has_py = bool(staged_files) and (
            any(name.endswith((".py", ".pyi")) for name in staged_files)
            or bool(static_quality_gate.discover_python_files(snapshot))
        )
        checks = static_quality_gate.run_toolchain_probe(
            repo=snapshot,
            has_py=has_py,
            run_typecheck=run_typecheck,
            required_tools=required,
            local_root=repo,
        )
    return [
        make_violation(str(v["rule_id"]), ".", int(v.get("line", 0)), str(v["detail"]), str(v["fix_hint"]))
        for v in static_quality_gate.toolchain_violations(checks)
    ]


def _staged_source_loader(repo: Path) -> Callable[[str], str]:
    staged_cache: dict[str, str] = {}

    def _staged_loader(rel: str) -> str:
        norm = normalize_posix_path(rel)
        if norm in staged_cache:
            return staged_cache[norm]
        proc = git(repo, "show", f":{norm}", check=False)
        if proc.returncode == 0:
            content = proc.stdout
        else:
            disk_path = repo / norm
            content = disk_path.read_text(encoding="utf-8", errors="replace") if disk_path.is_file() else ""
        staged_cache[norm] = content
        return content
    return _staged_loader


def _staged_syntax_errors(staged_files: list[str], _staged_loader: Callable[[str], str]) -> list[dict]:
    violations: list[dict] = []
    for f in staged_files:
        if f.endswith(".py"):
            try:
                ast.parse(_staged_loader(f), filename=f)
            except SyntaxError as exc:
                violations.append(make_violation(
                    "SYNTAX_ERROR", f, exc.lineno or 1,
                    f"Python syntax error: {exc.msg}",
                    f"Fix syntax error in '{f}' at line {exc.lineno or 1}.",
                ))
    return violations


def _emit_staged_errors(violations: list[dict], fmt: str) -> int:
    if fmt == "json":
        print(json.dumps({"status": "fail", "violations": violations}, separators=(",", ":"),
                         ensure_ascii=False), flush=True)
    else:
        for v in violations:
            print(f"[{v['rule_id']}] {v['file']}:{v['line']} - {v['fix_hint']}", file=sys.stderr)
    return exit_code_for_status("fail")


def cmd_pre_commit_check(a: argparse.Namespace) -> int:
    """Fast staged-files pre-commit check (syntax, anti-watering, simplicity, comments, rules, tools)."""
    repo = Path(a.repo).resolve()
    fmt = getattr(a, "format", "text")
    rows = [ln.split("\t") for ln in out(repo, "diff", "--cached", "--name-status").splitlines() if ln]
    if not rows:
        emit("ok", "", "", "pre-commit", "0 staged files", str(repo), fmt=fmt)
        return 0
    staged_files: list[str] = []
    for row in rows:
        if row[0][0] != "D":
            staged_files.append(normalize_posix_path(row[-1]))
    staged_files = sorted(set(staged_files))
    policy = _staged_policy(repo)

    _staged_loader = _staged_source_loader(repo)
    violations = _staged_syntax_errors(staged_files, _staged_loader)
    cached_diff = git(repo, "diff", "--unified=0", "--no-color", "--cached").stdout
    added_lines = collect_added_lines(repo, ("--cached",), diff_text=cached_diff)
    violations.extend(check_anti_gaming(repo, ("--cached",), diff_text=cached_diff, source_loader=_staged_loader))
    violations.extend(check_ast_anti_watering(repo, added_lines, staged_files, source_loader=_staged_loader))
    simp_v, _simp_w, _stats = check_ast_simplicity(
        repo, policy, added_lines, staged_files, source_loader=_staged_loader
    )
    violations.extend(simp_v)
    if policy.get("comment_noise", True):
        violations.extend(check_comment_noise(
            repo, ("--cached",), diff_text=cached_diff, source_loader=_staged_loader,
        ))
    violations.extend(check_custom_diff_rules(repo, policy, ("--cached",), diff_text=cached_diff))
    violations.extend(_staged_toolchain_violations(
        repo, staged_files, policy,
        typecheck=bool(getattr(a, "typecheck", False)),
        require_tools=list(getattr(a, "require_tool", None) or []),
    ))
    if violations:
        return _emit_staged_errors(violations, fmt)
    emit("ok", "", "", "pre-commit", f"{len(staged_files)} staged files", str(repo), fmt=fmt)
    return 0


def cmd_audit_brief(a: argparse.Namespace) -> int:
    """Generate or refresh active/<task_id>/AUDIT_BRIEF.md."""
    repo, task = Path(a.repo).resolve(), a.task
    fmt = getattr(a, "format", "text")
    p, meta = task_paths(repo, task), meta_task(repo, task)
    worktree = Path(meta["worktree"])
    if not worktree.exists():
        msg = f"worktree missing: {worktree}"
        raise GateError(msg, [make_violation("WORKTREE_MISSING", str(worktree), 0, msg,
                                             f"Re-spawn task '{task}' or verify PED_WORKTREE_ROOT.")])
    summary = json.loads(p["summary"].read_text(encoding="utf-8")) if p["summary"].exists() else {
        "task": task, "head_sha": out(worktree, "rev-parse", "HEAD"), "computed_mode": "standard", "all_passed": False
    }
    brief_path = write_audit_brief(
        repo, worktree, task, summary, max_diff_lines=int(getattr(a, "max_diff_lines", 400))
    )
    emit("ok", task, summary.get("head_sha", ""), summary.get("computed_mode", ""), "audit_brief", str(brief_path), fmt=fmt)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PED v6.0 control-plane git gate (local-only).")
    ap.add_argument("--format", choices=["text", "json"], default=argparse.SUPPRESS,
                    help="Output format: text (default) or json.")
    ap.add_argument("--hmac-key-file", default=argparse.SUPPRESS, help="External coordinator HMAC key file.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, func, extra in (("init-repo", cmd_init_repo, ["extra_ignore"]), ("spawn", cmd_spawn, ["warm_lane"]),
                              ("gate", cmd_gate, ["mode", "timeout", "scope", "brief", "toolchain"]),
                              ("merge", cmd_merge, ["telemetry", "warm_lane"]),
                              ("bind-verifier", cmd_bind_verifier, []),
                              ("abort", cmd_abort, []), ("verify-receipt", cmd_verify_receipt, ["receipt"]),
                              ("promote", cmd_promote, ["promote"]),
                              ("pre-commit-check", cmd_pre_commit_check, ["toolchain"]),
                              ("hook-sync", cmd_hook_sync, []),
                              ("audit-brief", cmd_audit_brief, ["brief"])):
        p = sub.add_parser(name)
        p.add_argument("--format", choices=["text", "json"], default=argparse.SUPPRESS,
                       help="Output format: text (default) or json.")
        p.add_argument("--repo", required=True)
        if name in ("spawn", "gate", "bind-verifier", "merge", "verify-receipt"):
            p.add_argument("--hmac-key-file", default=argparse.SUPPRESS, help="External coordinator HMAC key file.")
        if name in ("spawn", "gate", "bind-verifier", "merge", "abort", "audit-brief"):
            p.add_argument("--task", required=True)
        if name == "spawn":
            p.add_argument("--author-dispatch-id", default="", help="Author ID supplied by the dispatch coordinator.")
        if name in ("merge", "bind-verifier"):
            p.add_argument("--verifier-dispatch-id", default="", help="Independent verifier ID supplied by the dispatch coordinator.")
        if name == "merge":
            p.add_argument("--verify-provenance", action="store_true", help="Require two recognized Orca dispatches.")
            p.add_argument("--orca-provenance", action="store_true", help="Explicitly opt in to Orca dispatch provenance lookup.")
            p.add_argument("--provenance-cmd", default="", help="Trusted worker-show command prefix for offline tests.")
        if "warm_lane" in extra:
            p.add_argument("--warm-lane", action="store_true", help="Reuse persistent worktree lane without teardown.")
        if "brief" in extra:
            p.add_argument("--max-diff-lines", type=int, default=400,
                           help="Max diff lines in AUDIT_BRIEF.md (default: 400).")
        if "receipt" in extra:
            p.add_argument("--task", default="")
            p.add_argument("--receipt", default="")
        if "promote" in extra:
            p.add_argument("--id", required=True)
            p.add_argument("--glob", required=True)
            p.add_argument("--regex", required=True)
            p.add_argument("--reason", required=True)
            p.add_argument("--fix-hint", required=True)
            p.add_argument("--policy", default="")
        if "extra_ignore" in extra:
            p.add_argument("--extra-ignore", nargs="*", default=[])
        if "mode" in extra:
            p.add_argument("--requested-mode", choices=["fast", "standard"], default="standard")
            p.add_argument("--risk-tier", choices=["fast", "standard", "high"], default="")
            p.add_argument("--timeout", type=float, default=1800.0)
            p.add_argument("--no-cache", action="store_true", help="Bypass verify_ledger.json cache.")
        if "scope" in extra:
            p.add_argument("--allowed-paths", default="", help="Comma-separated allowed file/glob paths.")
            p.add_argument("--feature", default="", help="Feature ID in .project/FEATURE_MAP.json for owned_files scope.")
        if "toolchain" in extra:
            p.add_argument("--typecheck", action="store_true",
                           help="Run the auto-detected lint/typecheck toolchain probe inside the gate.")
            p.add_argument("--require-tool", action="append", default=[],
                           help="Require named tool to be installed and pass (fail closed if missing).")
        if "telemetry" in extra:
            p.add_argument("--telemetry", action="store_true", help="Opt in to writing local merge telemetry.")
            p.add_argument("--session-file", action="append", type=Path, help="Task-only usage log for opt-in telemetry (repeatable).")
            p.add_argument("--telemetry-file", default="", help="Override telemetry.jsonl path.")
        p.set_defaults(func=func)
    args = ap.parse_args(argv)
    fmt = getattr(args, "format", "text")
    try:
        return int(args.func(args))
    except GateError as exc:
        text = str(exc)
        audit = getattr(args, "merge_audit", {})
        if fmt == "json":
            violations = exc.violations or [
                make_violation("GATE_ERROR", ".", 0, text.splitlines()[0] if text else "Gate check failed.",
                               "Inspect the reported failure and re-run git_gate.py.")
            ]
            payload = build_envelope(
                status="fail",
                head=None,
                coverage={},
                data=audit,
                violations=violations,
            )
            print(json.dumps(payload, separators=(",", ":"), ensure_ascii=False), flush=True)
            return exit_code_for_status("fail")
        else:
            print(json.dumps({"status": "FAIL", "error": text.splitlines()[0],
                              "tail": "\n".join(text.splitlines()[-30:]), **audit}, ensure_ascii=False), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
