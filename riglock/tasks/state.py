"""Phase 2 task state machine: strike ladder, risk/verifier rules, write locks."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from riglock import dispatch
from riglock.adapters import file_lock
from riglock.gate.contract import CheckOutcome
from riglock.gate.engine import (
    UnifiedGateEngine,
    run_invariants_outcome,
    run_public_signature_lock_outcome,
    run_ratchet_outcome,
)
from riglock.gate.envelope import build_envelope
from riglock.harnesses import git_gate
from riglock.policy.env import scrubbed_env as scrubbed_env
from riglock.policy.risk import (
    HARD_POLICY_FILES,
    RISK_RANK,
    classify_risk,
    is_protected_decision,
    load_policy_bundle,
    main_feature_risk,
    numstat_totals,
)
from riglock.solver import solve_tiers
import riglock.tasks.ledger as ledger

SCHEMA = "riglock-task-v1"
ACTIVE_STATES = {"approved", "strike_1", "strike_2", "gated", "ready_to_merge"}
DEFAULT_PROVIDER = "local"
_GUARD_RLOCK = threading.RLock()
_GUARD_DEPTH: dict[str, int] = {}


@contextmanager
def _repo_guard(repo: Path, root: Path) -> Iterator[None]:
    """Serialize lock/state transactions across threads and processes for one repo."""
    lock_path = ledger.repo_state_dir(repo, root) / ".tasks.lock"
    key = str(lock_path)
    with _GUARD_RLOCK:
        depth = _GUARD_DEPTH.get(key, 0)
        if depth:
            _GUARD_DEPTH[key] = depth + 1
            try:
                yield
            finally:
                _GUARD_DEPTH[key] -= 1
            return
        _GUARD_DEPTH[key] = 1
        try:
            with file_lock(lock_path):
                yield
        finally:
            _GUARD_DEPTH.pop(key, None)


class TaskError(RuntimeError):
    """Actionable task state machine failure."""

    def __init__(self, code: str, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.code = code
        self.extra = extra


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_FP_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_FP_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b")
_FP_DUR_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|sec|secs|seconds|min|mins)\b", re.IGNORECASE)
_FP_WIN_TMP_RE = re.compile(r"[A-Za-z]:\\[^\s\"']*\\(?:Temp|tmp)\\[^\s\"']*", re.IGNORECASE)
_FP_POSIX_TMP_RE = re.compile(r"(?:/private)?(?:/tmp|/var/folders)/[^\s\"']*")
_FP_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_FP_ERROR_HINT_RE = re.compile(
    r"(?:FAIL|ERROR|Error|Exception|Assertion|Assert|Traceback|SyntaxError|TypeError|ValueError|ModuleNotFoundError|ImportError|KeyError|AttributeError|exit[= ]+[1-9])"
)


def parse_command_argv(cmd: str | Sequence[str], *, python_exe: str | None = None) -> list[str]:
    """Parse a command string or sequence into an argv list for shell=False execution."""
    exe = python_exe or sys.executable
    if isinstance(cmd, (list, tuple)):
        argv = [str(part).replace("{PYTHON}", exe) for part in cmd if str(part)]
    else:
        raw = str(cmd or "").strip()
        if not raw:
            return []
        placeholder = "__RIGLOCK_PYTHON_EXE__"
        raw_sub = raw.replace("{PYTHON}", placeholder)
        is_posix = os.name != "nt"
        parts = shlex.split(raw_sub, posix=is_posix)
        argv = []
        for part in parts:
            if not is_posix and len(part) >= 2 and part[0] == part[-1] and part[0] in {'"', "'"}:
                part = part[1:-1]
            if placeholder in part:
                part = part.replace(placeholder, exe)
            argv.append(part)
    if argv and os.name == "nt":
        resolved = shutil.which(argv[0])
        if resolved:
            argv[0] = resolved
    return argv


def _format_cmd_display(cmd: str | Sequence[str]) -> str:
    if isinstance(cmd, (list, tuple)):
        return " ".join(str(p) for p in cmd)
    return str(cmd)


def _extract_check_command(item: Mapping[str, Any]) -> str | list[str]:
    """Extract argv list or command string from a verify command entry."""
    if isinstance(item.get("argv"), list) and item["argv"]:
        return [str(part) for part in item["argv"]]
    raw = item.get("cmd", "")
    if isinstance(raw, list):
        return [str(part) for part in raw]
    return str(raw)


def _normalize_failure_text(text: str) -> str:
    value = text.replace("\r\n", "\n").replace("\r", "\n")
    value = _FP_ISO_TS_RE.sub("<TS>", value)
    value = _FP_TIME_RE.sub("<TIME>", value)
    value = _FP_DUR_RE.sub("<DUR>", value)
    value = _FP_WIN_TMP_RE.sub("<TMP>", value)
    value = _FP_POSIX_TMP_RE.sub("<TMP>", value)
    value = _FP_ADDR_RE.sub("<ADDR>", value)
    value = re.sub(r"[ \t]+", " ", value).strip()
    return value


def compute_failure_fingerprint(
    checks: Sequence[Mapping[str, Any]],
    *,
    mutation: str = "",
    mutation_reason: str = "",
) -> str:
    """Compute a deterministic SHA-256 fingerprint for a failed gate run."""
    parts: list[str] = []
    failing = [c for c in checks if int(c.get("exit_code", 0) or 0) != 0]
    target_checks = failing if failing else list(checks)
    for chk in target_checks:
        name = _normalize_failure_text(str(chk.get("name", "check")))
        rc = int(chk.get("exit_code", 0) or 0)
        tail = str(chk.get("tail", "") or "")
        lines = [line.strip() for line in tail.splitlines() if line.strip()]
        error_lines = [line for line in lines if _FP_ERROR_HINT_RE.search(line)]
        picked = error_lines[-10:] if error_lines else lines[-5:]
        norm_lines = [_normalize_failure_text(line) for line in picked]
        parts.append(f"check={name}|rc={rc}|lines=" + "\n".join(norm_lines))
    if str(mutation).upper() == "FAIL":
        parts.append("mutation=FAIL|" + _normalize_failure_text(str(mutation_reason or "")))
    payload = "\n---\n".join(parts) if parts else "unknown-failure"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args], cwd=str(repo), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False, env=scrubbed_env(),
    )
    if check and proc.returncode != 0:
        raise TaskError("GIT_FAILED", f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
    return proc


def _out(repo: Path, *args: str) -> str:
    return _git(repo, *args).stdout.strip()


def _main_sha(repo: Path) -> str:
    proc = _git(repo, "rev-parse", "--verify", "main", check=False)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return _out(repo, "rev-parse", "HEAD")


def _pid_alive(pid: Any) -> bool:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _default_pid() -> int:
    raw = (os.environ.get("RIGLOCK_PARENT_PID") or "").strip()
    if raw:
        try:
            parent_pid = int(raw)
            if parent_pid > 0:
                return parent_pid
        except ValueError:
            pass
    ppid = os.getppid()
    return ppid if ppid > 0 else os.getpid()


def _norm_path(raw: str) -> str:
    path = git_gate.normalize_posix_path(str(raw))
    if not path or path.startswith("/") or ":" in path or ".." in path.split("/"):
        raise TaskError("INVALID_PATH", f"Task write lock paths must be relative repository paths: {raw!r}")
    return path


def _canonical_path(raw: str) -> str:
    path = _norm_path(raw)
    return path.casefold() if os.name == "nt" else path


def _segments_overlap(left: str, right: str) -> bool:
    """Return True when two /-separated glob patterns can match at least one common path."""
    literals = {c for c in left + right if c not in "*?"}
    other = "\0"
    while other in literals:
        other += "\0"
    alphabet = sorted(literals | {other})

    def closure(pattern: str, states: set[int]) -> frozenset[int]:
        out, stack = set(states), list(states)
        while stack:
            idx = stack.pop()
            if idx < len(pattern) and pattern[idx] == "*" and idx + 1 not in out:
                out.add(idx + 1)
                stack.append(idx + 1)
        return frozenset(out)

    def step(pattern: str, states: frozenset[int], char: str) -> frozenset[int]:
        nxt: set[int] = set()
        for idx in states:
            if idx >= len(pattern):
                continue
            token = pattern[idx]
            if token == "*":
                nxt.add(idx)
            elif token == "?" or token == char:
                nxt.add(idx + 1)
        return closure(pattern, nxt)

    start = (closure(left, {0}), closure(right, {0}))
    seen, stack = {start}, [start]
    while stack:
        a_states, b_states = stack.pop()
        if len(left) in a_states and len(right) in b_states:
            return True
        for char in alphabet:
            na, nb = step(left, a_states, char), step(right, b_states, char)
            if na and nb and (na, nb) not in seen:
                seen.add((na, nb))
                stack.append((na, nb))
    return False


def _glob_paths_overlap(left: str, right: str) -> bool:
    a_parts, b_parts = left.split("/"), right.split("/")
    memo: dict[tuple[int, int], bool] = {}

    def walk(i: int, j: int) -> bool:
        key = (i, j)
        if key in memo:
            return memo[key]
        if i == len(a_parts) and j == len(b_parts):
            result = True
        elif i < len(a_parts) and a_parts[i] == "**":
            result = walk(i + 1, j) or (j < len(b_parts) and walk(i, j + 1))
        elif j < len(b_parts) and b_parts[j] == "**":
            result = walk(i, j + 1) or (i < len(a_parts) and walk(i + 1, j))
        elif i < len(a_parts) and j < len(b_parts):
            result = _segments_overlap(a_parts[i], b_parts[j]) and walk(i + 1, j + 1)
        else:
            result = False
        memo[key] = result
        return result

    return walk(0, 0)


def paths_overlap(left: str, right: str) -> bool:
    a, b = _canonical_path(left), _canonical_path(right)
    if a == b:
        return True
    if a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/"):
        return True
    try:
        if git_gate.glob_match(a, b) or git_gate.glob_match(b, a):
            return True
    except Exception:
        pass
    return _glob_paths_overlap(a, b)


def _clean(repo: Path) -> bool:
    return _out(repo, "status", "--porcelain") == ""


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


class TaskManager:
    """Own one repository's task state directory; every mutation is ledged and HMAC-signed."""

    def __init__(
        self,
        repo: str | Path,
        *,
        state_root: str | Path | None = None,
        hmac_key_file: str | Path | None = None,
        manifest: str | Path | None = None,
        pid: int | None = None,
    ) -> None:
        self.repo = Path(repo).expanduser().resolve()
        self.root = ledger.state_root(state_root)
        self.key_file = hmac_key_file
        self.manifest = Path(manifest).expanduser().resolve() if manifest else None
        self.pid = pid

    # --- storage -------------------------------------------------------
    def _dir(self, task_id: str) -> Path:
        return ledger.task_dir(self.repo, task_id, self.root)

    def _state_path(self, task_id: str) -> Path:
        return self._dir(task_id) / "state.json"

    def load(self, task_id: str) -> dict[str, Any]:
        dispatch.validate_task_id(task_id)
        path = self._state_path(task_id)
        if not path.is_file():
            raise TaskError("TASK_NOT_FOUND", f"No task state for {task_id} in {self.repo}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TaskError("STATE_CORRUPT", f"Could not read task state {path}: {exc}") from exc
        if not isinstance(data, dict) or data.get("task_id") != task_id:
            raise TaskError("STATE_CORRUPT", f"Task state does not match task id {task_id}")
        return data

    def save(self, state: dict[str, Any]) -> None:
        state["updated_at"] = _now()
        _write_json(self._state_path(state["task_id"]), state)

    def _append_ledger(self, state: dict[str, Any], **record: Any) -> Path:
        record.setdefault("task_id", state["task_id"])
        record.setdefault("event", "gate")
        record.setdefault("state", state.get("state", ""))
        for field in ("risk", "strike_level", "role", "provider", "author_dispatch_id",
                      "verifier_dispatch_id", "hmac_verified", "mutation", "mutation_reason",
                      "failure_fingerprint", "same_error_loop"):
            if field == "failure_fingerprint":
                record.setdefault(field, state.get("last_failure_fingerprint", ledger.DEFAULT_FIELDS[field]))
            else:
                record.setdefault(field, state.get(field, ledger.DEFAULT_FIELDS[field]))
        return ledger.append_ledger_record(
            self.repo, state["task_id"], record, root=self.root, key_file=self.key_file
        )

    def _all_states(self) -> list[dict[str, Any]]:
        base = ledger.repo_state_dir(self.repo, self.root)
        if not base.is_dir():
            return []
        states: list[dict[str, Any]] = []
        for path in sorted(base.glob("*/state.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and data.get("task_id"):
                states.append(data)
        return states

    def _guard(self) -> AbstractContextManager[None]:
        return _repo_guard(self.repo, self.root)

    # --- locks ---------------------------------------------------------
    def _release_lock(self, state: dict[str, Any]) -> None:
        lock = state.get("lock")
        if isinstance(lock, dict):
            state["last_released_lock"] = {**lock, "released_at": _now()}
        state["lock"] = None

    def _scan_conflicts(self, task_id: str, paths: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        conflicts: list[dict[str, Any]] = []
        stale: list[dict[str, Any]] = []
        for other in self._all_states():
            if other.get("task_id") == task_id:
                continue
            lock = other.get("lock")
            if not isinstance(lock, dict):
                continue
            if not _pid_alive(lock.get("pid")):
                if not lock.get("stale"):
                    lock["stale"] = True
                    lock["stale_marked_at"] = _now()
                    other["lock"] = lock
                    self.save(other)
                info = {"task_id": other["task_id"], "pid": lock.get("pid"),
                        "paths": lock.get("paths", []), "acquired_at": lock.get("acquired_at", ""),
                        "stale": True}
                stale.append(info)
            overlaps = [p for p in paths if any(paths_overlap(p, q) for q in lock.get("paths", []))]
            if overlaps:
                conflicts.append({"task_id": other["task_id"], "paths": overlaps,
                                  "stale": bool(lock.get("stale")), "pid": lock.get("pid")})
        return conflicts, stale

    def _acquire_lock(self, state: dict[str, Any], pid: int | None = None) -> bool:
        conflicts, stale = self._scan_conflicts(state["task_id"], state.get("paths", []))
        if conflicts:
            state["lock_waiting_on"] = [c["task_id"] for c in conflicts]
            state["lock"] = None
            return False
        owner_pid = pid if pid is not None else (self.pid if self.pid is not None else _default_pid())
        state["lock"] = {
            "paths": list(state.get("paths", [])), "pid": owner_pid,
            "acquired_at": _now(), "stale": not _pid_alive(owner_pid),
        }
        state["lock_waiting_on"] = []
        return True

    def _ensure_lock(self, state: dict[str, Any]) -> None:
        with self._guard():
            self._ensure_lock_locked(state)

    def _ensure_lock_locked(self, state: dict[str, Any]) -> None:
        lock = state.get("lock")
        if isinstance(lock, dict):
            if not _pid_alive(lock.get("pid")):
                lock["stale"] = True
                state["lock"] = lock
                self.save(state)
                raise TaskError(
                    "STALE_LOCK",
                    f"Task lock owned by dead pid {lock.get('pid')} is stale; release explicitly with "
                    f"`riglock task approve --task {state['task_id']} --release-stale`.",
                    stale_locks=[self._lock_info(state)],
                )
            return
        conflicts, stale = self._scan_conflicts(state["task_id"], state.get("paths", []))
        if conflicts:
            state["lock_waiting_on"] = [c["task_id"] for c in conflicts]
            self.save(state)
            detail = "stale lock" if any(c["stale"] for c in conflicts) else "write lock"
            raise TaskError(
                "PATH_LOCK_HELD",
                f"Task {state['task_id']} waits at approved: {detail} held by "
                f"{', '.join(c['task_id'] for c in conflicts)} for overlapping path(s).",
                conflicts=conflicts, stale_locks=stale,
            )
        if not self._acquire_lock(state):
            self.save(state)
            raise TaskError("PATH_LOCK_HELD", f"Task {state['task_id']} is waiting for a write lock.")
        self.save(state)

    @staticmethod
    def _lock_info(state: dict[str, Any]) -> dict[str, Any]:
        lock = state.get("lock") or {}
        return {"task_id": state.get("task_id"), "pid": lock.get("pid"),
                "paths": lock.get("paths", []), "acquired_at": lock.get("acquired_at", ""),
                "stale": bool(lock.get("stale"))}

    def stale_locks(self) -> list[dict[str, Any]]:
        with self._guard():
            return self._stale_locks_locked()

    def _stale_locks_locked(self) -> list[dict[str, Any]]:
        stale: list[dict[str, Any]] = []
        for state in self._all_states():
            lock = state.get("lock")
            if isinstance(lock, dict) and not _pid_alive(lock.get("pid")):
                if not lock.get("stale"):
                    lock["stale"] = True
                    lock["stale_marked_at"] = _now()
                    state["lock"] = lock
                    self.save(state)
                stale.append(self._lock_info(state))
        return stale

    # --- manifest / policy / risk -------------------------------------
    def _manifest_path(self) -> Path | None:
        if self.manifest is not None:
            return self.manifest
        for cand in (self.repo / ".riglock" / "manifest.json", self.repo / "dept" / "manifest.json",
                     self.repo / ".project" / "manifest.json", self.repo / "manifest.json"):
            if cand.is_file():
                return cand
        return None

    def providers(self) -> list[str]:
        path = self._manifest_path()
        if path is None or not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        raw: list[Any] = []
        if isinstance(data.get("providers"), list):
            raw = list(data["providers"])
        elif isinstance(data.get("model_tiers"), dict):
            raw = [tier.get("provider") for tier in data["model_tiers"].values() if isinstance(tier, dict)]
        seen: set[str] = set()
        out: list[str] = []
        for item in raw:
            if not isinstance(item, str):
                continue
            name = item.strip().lower()
            if name and name != "none" and name not in seen:
                seen.add(name)
                out.append(name)
        return out

    def _role_provider(self, providers: list[str], role: str, explicit: str | None = None) -> str:
        if explicit and str(explicit).strip():
            return str(explicit).strip().lower()
        if providers:
            try:
                tier = (solve_tiers(providers).get("tiers", {}).get(role) or {}).get("provider")
                if tier:
                    return str(tier).lower()
            except Exception:
                pass
            return providers[-1] if role == "TIER_AUDIT" else providers[0]
        return DEFAULT_PROVIDER

    def _load_policy(self, main_sha: str, state: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Load risk policy and verification commands strictly from pinned baseline snapshot or git object."""
        pinned = state.get("pinned_verify_commands") if isinstance(state, Mapping) else None
        pinned_base = str(state.get("pinned_verify_base_sha") or "") if isinstance(state, Mapping) else ""
        return load_policy_bundle(
            self.repo,
            main_sha,
            pinned_commands=pinned if isinstance(pinned, list) else None,
            pinned_base_sha=pinned_base,
        )

    def _risk_from_decision(self, state: dict[str, Any], decision: dict[str, Any],
                            policy: dict[str, Any] | None = None, override: str | None = None,
                            main_sha: str | None = None, *, assertion_preserved: bool = True) -> tuple[str, bool]:
        protected = is_protected_decision(decision) or (not assertion_preserved)
        feature_risk = ""
        if main_sha:
            try:
                feature_risk = main_feature_risk(self.repo, str(state.get("feature") or ""), main_sha)
            except Exception:
                feature_risk = ""
        # Deliberately omit previous state["risk"] so fixing a risky diff unsticks risk tier.
        risk = classify_risk(
            decision,
            policy=policy,
            feature_risk=feature_risk,
            requested_risk=str(state.get("requested_risk") or ""),
            override_risk=str(override or ""),
            assertion_preserved=assertion_preserved,
        )
        return risk, protected

    # --- worktree ------------------------------------------------------
    def _worktree_path(self, task_id: str) -> Path:
        return (git_gate.WORKTREE_ROOT.resolve() / self.repo.name / task_id).resolve()

    def _confined_worktree(self, task_id: str, raw: str | Path) -> Path:
        try:
            return git_gate._confine_worktree(self.repo, task_id, Path(raw))
        except git_gate.GateError as exc:
            raise TaskError("PATH_ESCAPE", str(exc)) from exc

    def _verify_snapshot_locks(self, worktree: Path) -> list[dict[str, Any]]:
        """Return hard-failure check rows for confirmed snapshot locks (empty when absent/clean)."""
        snapshot_path = worktree / ".project" / "SNAPSHOT.json"
        if not snapshot_path.is_file():
            return []
        from riglock.tasks import renderer as _renderer
        from riglock.tasks import snapshot as _snapshot_mod
        from riglock.tasks import spec_compiler as _spec_compiler

        failures: list[dict[str, Any]] = []
        snapshot_obj: Mapping[str, Any] | None = None
        snap_check = _snapshot_mod.verify_snapshot_file(snapshot_path)
        if snap_check.get("status") != "pass":
            failures.append({
                "name": "snapshot_integrity",
                "cmd": "riglock confirm (verify snapshot)",
                "exit_code": 1,
                "tail": str(snap_check.get("error") or "snapshot integrity check failed")[-3000:],
            })
        else:
            snapshot_obj = snap_check.get("snapshot")
            recorded_map_sha = str(
                ((snapshot_obj or {}).get("feature_map") or {}).get("sha256") or ""
            )
            fmap_path = worktree / ".project" / "FEATURE_MAP.json"
            try:
                raw_map = (
                    fmap_path.read_bytes()
                    if fmap_path.is_file() and not fmap_path.is_symlink() else b""
                )
            except OSError:
                raw_map = b""
            if recorded_map_sha:
                candidates = {hashlib.sha256(raw_map).hexdigest() if raw_map else ""}
                if b"\r\n" in raw_map:
                    # Git on Windows may check LF text out as CRLF (core.autocrlf=true).
                    candidates.add(hashlib.sha256(raw_map.replace(b"\r\n", b"\n")).hexdigest())
                if recorded_map_sha not in candidates:
                    failures.append({
                        "name": "snapshot_contract_lock",
                        "cmd": "riglock confirm (lock FEATURE_MAP.json)",
                        "exit_code": 1,
                        "tail": (
                            "FEATURE_MAP.json changed after confirmation: "
                            f"expected {recorded_map_sha[:12]}, got "
                            f"{hashlib.sha256(raw_map).hexdigest()[:12] if raw_map else '(missing)'}."
                        ),
                    })
            sig_res = _spec_compiler.verify_public_signature_lock(worktree, snapshot_obj or {})
            if sig_res.get("status") != "pass":
                details = [
                    f"[{v.get('rule_id')}] {v.get('reason')}" for v in (sig_res.get("violations") or [])
                ]
                failures.append({
                    "name": "public_signature_lock",
                    "cmd": "riglock confirm (lock public_interfaces)",
                    "exit_code": 1,
                    "tail": "\n".join(details[:10])[-3000:] or "public signature drift",
                })
        render_res = _renderer.check_docs(worktree)
        if render_res.get("status") != "pass":
            drift_rows = [
                f"{item.get('file')} [{item.get('reason')}] {item.get('detail', '')}".strip()
                for item in (render_res.get("drift") or [])
            ]
            failures.append({
                "name": "rendered_docs",
                "cmd": "riglock render --check",
                "exit_code": 1,
                "tail": "\n".join(drift_rows[:10])[-3000:] or "rendered docs byte drift",
            })
        return failures

    def _boundary_probe_failures(self, worktree: Path, state: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Same-gate type-driven boundary crash probe over the feature's locked public interfaces."""
        from riglock.tasks import boundary as _boundary

        feature = str(state.get("feature") or "").strip()
        interfaces: list[str] = []
        default_file: str | None = None
        public: Any = None
        snapshot_path = worktree / ".project" / "SNAPSHOT.json"
        if snapshot_path.is_file():
            try:
                snapshot_data = json.loads(snapshot_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                snapshot_data = {}
            if isinstance(snapshot_data, dict):
                public = snapshot_data.get("public_interfaces")
        if not isinstance(public, dict):
            fmap_path = worktree / ".project" / "FEATURE_MAP.json"
            try:
                fmap = json.loads(fmap_path.read_text(encoding="utf-8")) if fmap_path.is_file() else {}
            except (OSError, json.JSONDecodeError):
                fmap = {}
            raw_features = fmap.get("features") if isinstance(fmap, dict) else {}
            public = {
                str(fid): list(feat.get("public_interfaces") or [])
                for fid, feat in (raw_features.items() if isinstance(raw_features, Mapping) else [])
                if isinstance(feat, Mapping) and isinstance(feat.get("public_interfaces"), list)
            }
            if feature and isinstance(raw_features, Mapping) and isinstance(raw_features.get(feature), Mapping):
                owned = [str(p) for p in (raw_features[feature].get("owned_files") or []) if str(p).endswith(".py")]
                default_file = owned[0] if owned else None
        if feature:
            interfaces = [str(x) for x in (public.get(feature) or []) if str(x).strip()]
        else:
            for fid in sorted(public):
                interfaces.extend(str(x) for x in (public.get(fid) or []) if str(x).strip())
        if not interfaces:
            return []
        result = _boundary.run_boundary_probe(worktree, interfaces, default_file=default_file)
        if result.get("status") == "pass":
            return []
        return [{
            "name": "boundary_probe",
            "cmd": "riglock task gate (boundary crash probe)",
            "exit_code": 1,
            "tail": "\n".join(result.get("violations") or [])[-3000:],
        }]

    def _prepare_worktree(self, state: dict[str, Any]) -> tuple[Path, str, str]:
        task_id = state["task_id"]
        worktree = self._confined_worktree(task_id, state.get("worktree", ""))
        if not worktree.is_dir():
            raise TaskError("WORKTREE_MISSING", f"Task worktree is missing: {worktree}")
        if _out(worktree, "rev-parse", "--abbrev-ref", "HEAD") != state.get("branch"):
            raise TaskError("WORKTREE_BRANCH", "Task worktree is not on the recorded task branch.")
        if not _clean(worktree):
            raise TaskError("WORKTREE_DIRTY", "Task worktree is dirty; commit before running the gate.")
        main_sha = _main_sha(self.repo)
        head = _out(worktree, "rev-parse", "HEAD")
        if head == main_sha:
            raise TaskError("NO_COMMITS", "Task branch has no commits; zero-commit merge is refused.")
        if main_sha != state.get("base_sha"):
            rebase = _git(worktree, "rebase", "main", check=False)
            if rebase.returncode != 0:
                _git(worktree, "rebase", "--abort", check=False)
                raise TaskError("REBASE_FAILED", f"Rebase onto main failed: {(rebase.stderr or rebase.stdout)[-600:]}")
            state["base_sha"] = main_sha
            head, main_sha = _out(worktree, "rev-parse", "HEAD"), _main_sha(self.repo)
            if not _clean(worktree):
                raise TaskError("WORKTREE_DIRTY", "Worktree is dirty after rebase.")
        return worktree, head, main_sha

    # --- commands ------------------------------------------------------
    def init(
        self, task_id: str, *, risk: str | None = None, paths: list[str] | None = None,
        provider: str | None = None, author_dispatch_id: str | None = None,
        feature: str = "", offline: bool = False, spec_tests: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        task_id = dispatch.validate_task_id(task_id)
        if not _git(self.repo, "rev-parse", "--git-dir", check=False).returncode == 0:
            raise TaskError("NOT_A_REPO", f"Not a git repository: {self.repo}")
        clean_paths: list[str] = []
        seen_paths: set[str] = set()
        for raw in paths or []:
            norm = _norm_path(raw)
            key = _canonical_path(norm)
            if key not in seen_paths:
                seen_paths.add(key)
                clean_paths.append(norm)
        spec_test_hashes: dict[str, str] = {}
        if spec_tests:
            from riglock.tasks import proof

            base_rev = _main_sha(self.repo)
            try:
                spec_test_hashes = proof.compute_spec_test_hashes(self.repo, spec_tests, revision=base_rev)
            except FileNotFoundError:
                try:
                    spec_test_hashes = proof.compute_spec_test_hashes(self.repo, spec_tests)
                except (ValueError, FileNotFoundError) as exc:
                    raise TaskError("INVALID_SPEC_TEST", str(exc)) from exc
            except ValueError as exc:
                raise TaskError("INVALID_SPEC_TEST", str(exc)) from exc
        with self._guard():
            return self._init_locked(
                task_id, risk=risk, clean_paths=clean_paths, provider=provider,
                author_dispatch_id=author_dispatch_id, feature=str(feature or "").strip(), offline=offline,
                spec_test_hashes=spec_test_hashes,
            )

    def _init_locked(
        self, task_id: str, *, risk: str | None, clean_paths: list[str],
        provider: str | None, author_dispatch_id: str | None, feature: str, offline: bool,
        spec_test_hashes: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if self._state_path(task_id).exists():
            raise TaskError("TASK_EXISTS", f"Task {task_id} already exists; abort it before re-initializing.")
        worktree = self._worktree_path(task_id)
        if worktree.exists():
            raise TaskError("WORKTREE_EXISTS", f"Worktree already exists: {worktree}")
        branch = f"task/{task_id}"
        branch_existed = _git(self.repo, "rev-parse", "--verify", f"refs/heads/{branch}", check=False).returncode == 0
        created = False
        try:
            if offline:
                self._apply_offline_push_disable()
            base = _main_sha(self.repo)
            _pinned_policy, pinned_commands = self._load_policy(base)
            worktree.parent.mkdir(parents=True, exist_ok=True)
            _git(self.repo, "worktree", "add", "-b", branch, str(worktree), base)
            created = True
            providers = self.providers()
            author = (author_dispatch_id or os.environ.get("PED_DISPATCH_ID") or "").strip() or f"disp_{secrets.token_hex(4)}"
            initial_risk = str(risk or "fast").lower()
            state: dict[str, Any] = {
                "schema": SCHEMA, "task_id": task_id, "repo_root": str(self.repo),
                "branch": branch, "worktree": str(worktree), "base_sha": base,
                "pinned_verify_base_sha": base,
                "pinned_verify_commands": pinned_commands,
                "state": "approved", "risk": initial_risk,
                "requested_risk": str(risk).lower() if risk else "",
                "strike_level": 0, "role": "TIER_BUILD",
                "provider": self._role_provider(providers, "TIER_BUILD", provider),
                "author_dispatch_id": author, "verifier_dispatch_id": "",
                "verifier_provider": "", "verifier_worktree": "", "verifier_binding": None,
                "hmac_verified": False, "mutation": "SKIP", "mutation_reason": "gate not yet run",
                "oracle_direct": False, "paths": clean_paths, "lock": None,
                "lock_waiting_on": [], "gate_attempts": 0, "prev_dispatch_ids": [],
                "providers": providers, "checks": [], "head_sha": "", "main_sha": "",
                "feature": feature,
                "spec_test_hashes": dict(spec_test_hashes or {}),
                "assertion_preserved": True,
                "assertion_issues": [],
                "last_failure_fingerprint": "", "failure_fingerprints": [],
                "same_error_loop": False,
                "offline": bool(offline), "created_at": _now(), "updated_at": _now(),
            }
            if not self._acquire_lock(state):
                state["state"] = "approved"
            self.save(state)
            self._append_ledger(state, event="init", verdict="", mutation="SKIP",
                                mutation_reason="gate not yet run")
            return self.summary(state)
        except Exception:
            if created:
                _git(self.repo, "worktree", "remove", "--force", str(worktree), check=False)
            if not branch_existed:
                _git(self.repo, "branch", "-D", branch, check=False)
            shutil.rmtree(self._dir(task_id), ignore_errors=True)
            raise

    def _apply_offline_push_disable(self) -> None:
        existing = {line.split(maxsplit=1)[-1] for line in
                    _git(self.repo, "config", "--local", "--get-regexp", "pushInsteadOf", check=False)
                    .stdout.splitlines() if line.strip()}
        for prefix in git_gate.PREFIXES:
            if prefix not in existing:
                _git(self.repo, "config", "--local", "--add", "url.disabled://.pushInsteadOf", prefix)
        hook = Path(_out(self.repo, "rev-parse", "--git-path", "hooks/pre-push"))
        if not hook.is_absolute():
            hook = self.repo / hook
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_bytes(
            b"#!/bin/sh\n# RigLock task offline lock: push disabled.\necho 'push disabled' >&2\nexit 1\n"
        )
        try:
            hook.chmod(0o755)
        except OSError:
            pass

    def gate(
        self, task_id: str, *, dispatch_id: str | None = None, provider: str | None = None,
        risk: str | None = None, timeout: float = 120.0,
        verifier_dispatch_id: str = "", verifier_provider: str = "",
        verifier_worktree: str = "", verdict: str = "PASS",
        allow_env: Sequence[str] = (),
    ) -> dict[str, Any]:
        state = self.load(task_id)
        current_state = state.get("state")
        if current_state == "halted":
            raise TaskError("HALTED", f"Task {task_id} is halted after 3 strikes; run `riglock task approve` first.")
        if current_state in {"merged", "aborted"}:
            raise TaskError("TASK_CLOSED", f"Task {task_id} is already {current_state}.")
        if current_state not in ACTIVE_STATES:
            raise TaskError("INVALID_STATE", f"Task {task_id} cannot run the gate from state {current_state}.")

        supplied = (dispatch_id or os.environ.get("PED_DISPATCH_ID") or "").strip()
        if current_state == "strike_1":
            original = str(state.get("author_dispatch_id") or "")
            if supplied and original and supplied != original:
                raise TaskError("STRIKE1_AUTHOR_ONLY",
                                f"Strike-1: only original author dispatch id {original} may re-run the gate.")
            current_dispatch = original or supplied
            if not current_dispatch:
                raise TaskError("MISSING_DISPATCH_ID", "Strike-1 requires the original author dispatch id.")
        elif current_state == "strike_2":
            if not supplied:
                raise TaskError("NEW_DISPATCH_REQUIRED",
                                "Strike-2 switched role to TIER_AUDIT; a new dispatch id is required.")
            used = {str(state.get("author_dispatch_id") or ""), *[str(x) for x in state.get("prev_dispatch_ids", [])]}
            if supplied in used:
                raise TaskError("NEW_DISPATCH_REQUIRED",
                                f"Strike-2 switched role to TIER_AUDIT; dispatch id {supplied} was already used.")
            state.setdefault("prev_dispatch_ids", []).append(state.get("author_dispatch_id", ""))
            state["author_dispatch_id"] = supplied
            current_dispatch = supplied
        else:
            current_dispatch = supplied or str(state.get("author_dispatch_id") or "")
            if not current_dispatch:
                current_dispatch = f"disp_{secrets.token_hex(4)}"
            state["author_dispatch_id"] = current_dispatch

        self._ensure_lock(state)
        providers = self.providers() or list(state.get("providers") or [])
        state["providers"] = providers
        state_provider = provider or state.get("provider") or self._role_provider(providers, state.get("role") or "TIER_BUILD")
        state["provider"] = str(state_provider).strip().lower()

        worktree, head, main_sha = self._prepare_worktree(state)
        from riglock.tasks import invariants, proof, ratchet

        spec_hashes = state.get("spec_test_hashes") or {}
        if spec_hashes:
            spec_intact, spec_violations = proof.verify_spec_test_hashes(worktree, spec_hashes, head_sha=head)
            if not spec_intact:
                raise TaskError(
                    "SPEC_TEST_MODIFIED",
                    f"Hash-locked spec test file(s) modified: {[v['file'] for v in spec_violations]}",
                    violations=spec_violations,
                )

        policy, commands = self._load_policy(main_sha, state)
        state["pinned_verify_base_sha"] = main_sha
        state["pinned_verify_commands"] = [dict(item) for item in commands]
        revision = f"{main_sha}..{head}"
        totals = numstat_totals(worktree, revision)
        decision = git_gate.classify(worktree, policy, totals, revision)

        assert_res = proof.check_assertion_preservation(worktree, main_sha, head)
        state["assertion_preserved"] = assert_res["assertion_preserved"]
        state["assertion_issues"] = assert_res["issues"]
        computed_risk, protected = self._risk_from_decision(
            state, decision, policy, risk, main_sha,
            assertion_preserved=bool(assert_res["assertion_preserved"]),
        )

        state["risk"] = computed_risk
        state["head_sha"], state["main_sha"] = head, main_sha
        state["gate_attempts"] = int(state.get("gate_attempts", 0)) + 1
        attempt = state["gate_attempts"]

        # Capture tree fingerprint before executing checks for tree_stability verification.
        pre_fp = git_gate.compute_tree_fingerprint(worktree)

        ok, checks, log_path = self._run_checks(worktree, commands, timeout, attempt, allow_env=allow_env)
        engine = UnifiedGateEngine()

        def _assert_outcome() -> CheckOutcome:
            passed = bool(assert_res.get("assertion_preserved", True))
            viols = tuple(
                {"code": "ASSERTION_NOT_PRESERVED", "file": str(i.get("file", ".")), "detail": str(i.get("detail", ""))}
                for i in (assert_res.get("issues") or ())
            )
            return CheckOutcome(id="assertion_preservation", status="pass" if passed else "fail",
                                violations=viols, evidence={"files_checked": assert_res.get("files_checked", [])})

        def _static_quality_outcome() -> CheckOutcome:
            sq_viols, sq_status = git_gate._run_static_quality_check(
                worktree, policy, decision.get("changed_files", []),
                main_rules=git_gate._pinned_boundary_rules(self.repo, main_sha),
                local_root=self.repo,
            )
            st_raw = str(sq_status.get("status", "PASS")).lower()
            st_cov = "skipped" if st_raw == "skip" else ("pass" if st_raw == "pass" else "fail")
            viols = tuple(
                {"code": str(v.get("rule_id", "STATIC_QUALITY_FAIL")), "file": str(v.get("file", ".")),
                 "detail": str(v.get("reason", "Static quality gate violation."))}
                for v in sq_viols
            )
            return CheckOutcome(id="static_quality_gate", status=st_cov, violations=viols, evidence=dict(sq_status))

        def _tree_stability_outcome() -> CheckOutcome:
            post_fp = git_gate.compute_tree_fingerprint(worktree)
            is_clean = _clean(worktree)
            stable = (pre_fp["head"] == head and post_fp == pre_fp and is_clean)
            viols = () if stable else (
                {"code": "TREE_UNSTABLE", "file": ".", "detail": "Task HEAD or worktree changed during gate verification."},
            )
            return CheckOutcome(
                id="tree_stability",
                status="pass" if stable else "fail",
                violations=viols,
                evidence={"head": post_fp["head"], "diff_sha256": post_fp["diff_sha256"], "clean": is_clean},
            )

        def _verify_cmd_outcome() -> CheckOutcome:
            failing = [c for c in checks if int(c.get("exit_code", 0) or 0) != 0]
            viols = tuple(
                {"code": "GATE_COMMAND_FAILED", "file": ".", "detail": f"{c.get('name')}: exit={c.get('exit_code')}"}
                for c in failing
            )
            return CheckOutcome(id="verify_commands", status="pass" if ok else "fail",
                                violations=viols, evidence={"commands": len(checks)})

        def _hmac_gate_outcome() -> CheckOutcome:
            if not ok:
                return CheckOutcome(id="hmac_verification", status="skipped", evidence={"reason": "checks failed"})
            signed_payload = {
                "task_id": task_id,
                "head_sha": head,
                "main_sha": main_sha,
                "diff_sha256": pre_fp["diff_sha256"],
                "risk": computed_risk,
                "author_dispatch_id": current_dispatch,
            }
            sig = dispatch.sign_record(
                signed_payload, key_file=self.key_file, repo_root=self.repo, kind="gate"
            )
            verified = dispatch.verify_record(
                signed_payload, sig, key_file=self.key_file, repo_root=self.repo, kind="gate"
            )
            receipt_file = self._dir(task_id) / "gate_receipt.json"
            receipt_file.parent.mkdir(parents=True, exist_ok=True)
            receipt_record = {**signed_payload, "hmac_sha256": sig}
            receipt_file.write_text(json.dumps(receipt_record, indent=2) + "\n", encoding="utf-8")
            state["gate_hmac_sha256"] = sig if verified else ""
            state["gate_hmac_verified"] = bool(verified)
            return CheckOutcome(
                id="hmac_verification",
                status="pass" if verified else "fail",
                violations=() if verified else ({"code": "GATE_HMAC_INVALID", "file": ".", "detail": "Gate receipt HMAC verification failed."},),
                evidence={"hmac_sha256": sig[:16] if verified else "", "verified": bool(verified)},
            )

        changed_py_files = [
            f for f in decision.get("changed_files", [])
            if str(f).endswith(".py") and (worktree / str(f)).is_file()
        ]
        if not ok:
            mutation, mutation_reason = ("SKIP", "gate checks failed")
        elif not changed_py_files:
            mutation, mutation_reason = ("SKIP", "no Python files changed")
        else:
            mutation, mutation_reason = ("SKIP", f"risk_tier is {computed_risk}")

        def _mutation_outcome() -> CheckOutcome:
            nonlocal mutation, mutation_reason
            if not ok:
                return CheckOutcome(id="mutation_probe", status="skipped", evidence={"reason": mutation_reason})
            mutation, mutation_reason = self._run_mutation(
                worktree, decision.get("changed_files", []), computed_risk, policy, commands, main_sha, timeout,
                allow_env=allow_env,
            )
            if mutation == "FAIL":
                return CheckOutcome(
                    id="mutation_probe",
                    status="fail",
                    violations=({"code": "MUTATION_FAILED", "file": ".", "detail": mutation_reason},),
                    evidence={"status": mutation, "reason": mutation_reason},
                )
            st = "skipped" if mutation == "SKIP" else "pass"
            return CheckOutcome(id="mutation_probe", status=st, evidence={"status": mutation, "reason": mutation_reason})

        # Run core unified checks via UnifiedGateEngine.
        outcomes = engine.run(
            engine="task_gate",
            risk_tier=computed_risk,
            handlers={
                "assertion_preservation": _assert_outcome,
                "invariants": lambda: run_invariants_outcome(worktree),
                "ratchet": lambda: run_ratchet_outcome(worktree),
                "static_quality_gate": _static_quality_outcome,
                "public_signature_lock": lambda: run_public_signature_lock_outcome(worktree),
                "tree_stability": _tree_stability_outcome,
                "verify_commands": _verify_cmd_outcome,
                "mutation_probe": _mutation_outcome,
                "hmac_verification": _hmac_gate_outcome,
            },
        )
        outcome_map = {o.id: o for o in outcomes}
        inv_outcome = outcome_map.get("invariants")
        state["invariants_passed"] = (inv_outcome is None or inv_outcome.status in {"pass", "skipped"})
        if inv_outcome and inv_outcome.status == "fail":
            ok = False
            checks.append({
                "name": "invariants",
                "cmd": "riglock invariant check",
                "exit_code": 1,
                "tail": "\n".join(str(v.get("detail", "")) for v in inv_outcome.violations[:10])[-3000:],
            })
        rat_outcome = outcome_map.get("ratchet")
        state["ratchet_passed"] = (rat_outcome is None or rat_outcome.status in {"pass", "skipped"})
        if rat_outcome and rat_outcome.status == "fail":
            ok = False
            checks.append({
                "name": "ratchet",
                "cmd": "riglock ratchet check",
                "exit_code": 1,
                "tail": "\n".join(str(v.get("detail", "")) for v in rat_outcome.violations[:10])[-3000:],
            })
        sq_outcome = outcome_map.get("static_quality_gate")
        state["static_quality_passed"] = (sq_outcome is None or sq_outcome.status in {"pass", "skipped"})
        if sq_outcome and sq_outcome.status == "fail":
            ok = False
            checks.append({
                "name": "static_quality_gate",
                "cmd": "riglock static_quality_gate",
                "exit_code": 1,
                "tail": "\n".join(str(v.get("detail", "")) for v in sq_outcome.violations[:10])[-3000:],
            })
        tree_outcome = outcome_map.get("tree_stability")
        if tree_outcome and tree_outcome.status == "fail":
            ok = False
            checks.append({
                "name": "tree_stability",
                "cmd": "riglock tree stability check",
                "exit_code": 1,
                "tail": "\n".join(str(v.get("detail", "")) for v in tree_outcome.violations[:10])[-3000:],
            })
        mut_outcome = outcome_map.get("mutation_probe")
        if mut_outcome and mut_outcome.status == "fail":
            ok = False
        hmac_outcome = outcome_map.get("hmac_verification")
        if hmac_outcome and hmac_outcome.status == "fail":
            ok = False
            state["gate_hmac_verified"] = False

        boundary_failures = self._boundary_probe_failures(worktree, state)
        state["boundary_probe_passed"] = not boundary_failures
        if boundary_failures:
            ok = False
            checks.extend(boundary_failures)
        # Confirmed closed-loop snapshots hard-lock the contract, source signatures, and rendered docs.
        snapshot_path = worktree / ".project" / "SNAPSHOT.json"
        if snapshot_path.is_file():
            try:
                snapshot_failures = self._verify_snapshot_locks(worktree)
            except Exception as exc:  # pragma: no cover - defensive hard-fail
                snapshot_failures = [{
                    "name": "snapshot_locks",
                    "cmd": "riglock snapshot lock check",
                    "exit_code": 1,
                    "tail": str(exc)[-3000:],
                }]
            failed_names = {row["name"] for row in snapshot_failures}
            state["snapshot_locks_checked"] = True
            state["rendered_docs_checked"] = True
            state["rendered_docs_passed"] = "rendered_docs" not in failed_names
            state["snapshot_integrity_passed"] = "snapshot_integrity" not in failed_names
            state["public_signatures_passed"] = "public_signature_lock" not in failed_names
            if snapshot_failures:
                ok = False
                checks.extend(snapshot_failures)
        state["checks"] = checks
        state["mutation"], state["mutation_reason"] = mutation, mutation_reason
        coverage = engine.coverage_map(outcomes)
        all_viols = engine.all_violations(outcomes)

        if not ok:
            fingerprint = compute_failure_fingerprint(checks, mutation=mutation, mutation_reason=mutation_reason)
            prev_fingerprint = str(state.get("last_failure_fingerprint") or "")
            same_error_loop = bool(current_state == "strike_1" and prev_fingerprint and fingerprint == prev_fingerprint)
            state["last_failure_fingerprint"] = fingerprint
            history = state.get("failure_fingerprints")
            if not isinstance(history, list):
                history = []
            history.append(fingerprint)
            state["failure_fingerprints"] = history
            state["same_error_loop"] = same_error_loop
            if same_error_loop:
                level = 2
                state["strike_level"] = 2
                state["state"] = "strike_2"
                state["role"] = "TIER_AUDIT"
                state["provider"] = self._role_provider(providers, "TIER_AUDIT", provider)
            else:
                level = min(3, int(state.get("strike_level", 0)) + 1)
                state["strike_level"] = level
                if level == 1:
                    state["state"] = "strike_1"
                elif level == 2:
                    state["state"] = "strike_2"
                    state["role"] = "TIER_AUDIT"
                    state["provider"] = self._role_provider(providers, "TIER_AUDIT", provider)
                else:
                    state["state"] = "halted"
                    state["role"] = "TIER_AUDIT"
                    self._release_lock(state)
            state["provider_used"] = str(state_provider).strip().lower()
            state["hmac_verified"] = False
            state["gate_hmac_verified"] = False
            if same_error_loop:
                error = f"Same-error loop detected (fingerprint {fingerprint[:12]}); escalated to strike_2 (TIER_AUDIT)."
            else:
                error = "Gate checks failed." if mutation != "FAIL" else f"Mutation probe failed: {mutation_reason}"
            self.save(state)
            self._append_ledger(state, event="gate", verdict="FAIL", risk=computed_risk,
                                strike_level=level, role=state["role"], provider=state["provider"],
                                author_dispatch_id=current_dispatch, verifier_dispatch_id="",
                                hmac_verified=False, mutation=mutation, mutation_reason=mutation_reason,
                                failure_fingerprint=fingerprint, same_error_loop=same_error_loop,
                                head_sha=head, main_sha=main_sha, error=error)
            env = build_envelope(
                status="fail",
                head=head,
                coverage=coverage,
                data={"task": task_id, "risk": computed_risk, "checks": [o.to_dict() for o in outcomes]},
                violations=all_viols,
            )
            payload = self.summary(state)
            payload.update({**env, "code": "GATE_FAILED", "error": error,
                            "mutation": mutation, "mutation_reason": mutation_reason,
                            "failure_fingerprint": fingerprint, "same_error_loop": same_error_loop,
                            "checks": checks, "log_path": str(log_path)})
            return payload

        state["same_error_loop"] = False
        state["state"] = "ready_to_merge" if computed_risk == "fast" else "gated"
        state["oracle_direct"] = computed_risk == "fast" and not protected
        gate_hmac_ok = bool(state.get("gate_hmac_verified", False))
        state["hmac_verified"] = gate_hmac_ok
        state["verifier_dispatch_id"] = ""
        state["verifier_provider"] = ""
        state["verifier_worktree"] = ""
        state["verifier_binding"] = None
        self.save(state)
        self._append_ledger(state, event="gate", verdict="PASS", risk=computed_risk,
                            strike_level=state.get("strike_level", 0), role=state["role"],
                            provider=state["provider"], author_dispatch_id=current_dispatch,
                            verifier_dispatch_id="", hmac_verified=gate_hmac_ok, mutation=mutation,
                            mutation_reason=mutation_reason, failure_fingerprint="",
                            same_error_loop=False,
                            head_sha=head, main_sha=main_sha,
                            oracle_direct=state["oracle_direct"])
        if verifier_dispatch_id and computed_risk in {"standard", "high"}:
            return self.verify(
                task_id, verifier_dispatch_id=verifier_dispatch_id, verifier_provider=verifier_provider,
                verifier_worktree=verifier_worktree, verdict=verdict,
            )
        env = build_envelope(
            status="pass",
            head=head,
            coverage=coverage,
            data={"task": task_id, "risk": computed_risk, "checks": [o.to_dict() for o in outcomes]},
            violations=[],
        )
        payload = self.summary(state)
        payload.update({**env, "status": "ok", "checks": checks, "log_path": str(log_path),
                        "gate_hmac_verified": gate_hmac_ok})
        return payload

    def _run_checks(self, worktree: Path, commands: list[dict[str, Any]], timeout: float,
                    attempt: int, allow_env: Sequence[str] = (), *,
                    log_task_id: str | None = None, log_prefix: str = "gate") -> tuple[bool, list[dict[str, Any]], Path]:
        env = scrubbed_env(allow_env, extra={"PED_REPO_ROOT": str(worktree)})
        checks: list[dict[str, Any]] = []
        log_lines: list[str] = []
        ok = True
        for item in commands:
            name = str(item.get("name", "check"))
            raw_cmd = _extract_check_command(item)
            cmd_display = _format_cmd_display(raw_cmd)
            if not raw_cmd:
                continue
            try:
                argv = parse_command_argv(raw_cmd)
            except ValueError as exc:
                rc, output = 2, f"invalid command syntax: {exc}"
                tail = output[-3000:]
                checks.append({"name": name, "cmd": cmd_display, "exit_code": rc, "tail": tail})
                log_lines.append(f"$ {cmd_display}\nexit={rc}\n{output}")
                ok = False
                break
            if not argv:
                continue
            try:
                proc = subprocess.run(argv, cwd=str(worktree), shell=False, capture_output=True,
                                      text=True, encoding="utf-8", errors="replace",
                                      timeout=timeout, env=env)
                rc, output = proc.returncode, (proc.stdout or "") + (proc.stderr or "")
            except subprocess.TimeoutExpired:
                rc, output = 124, f"command timed out after {timeout}s"
            except OSError as exc:
                rc, output = 127, f"command execution failed: {exc}"
            tail = "\n".join(output.strip().splitlines()[-30:])[-3000:]
            checks.append({"name": name, "cmd": cmd_display, "exit_code": rc, "tail": tail})
            log_lines.append(f"$ {cmd_display}\nexit={rc}\n{output}")
            if rc != 0:
                ok = False
                break
        log_owner = log_task_id or worktree.name
        log_path = self._dir(log_owner) / "logs" / f"{log_prefix}-{attempt}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("\n\n".join(log_lines) + "\n", encoding="utf-8")
        return ok, checks, log_path

    def _run_mutation(self, worktree: Path, changed_files: list[str], risk: str, policy: dict[str, Any],
                      commands: list[dict[str, Any]], main_sha: str, timeout: float,
                      allow_env: Sequence[str] = ()) -> tuple[str, str]:
        changed_py = [git_gate.normalize_posix_path(f) for f in changed_files
                      if str(f).endswith(".py") and (worktree / str(f)).is_file()]
        if not changed_py:
            return "SKIP", "no Python files changed"
        if risk not in {"standard", "high"}:
            return "SKIP", f"risk_tier is {risk}"
        test_cmd = git_gate._find_python_test_command(policy, commands)
        if not test_cmd:
            return "SKIP", "no Python test command in VERIFY_COMMANDS.json"
        try:
            from riglock.harnesses import mutation_probe
        except ImportError:
            import mutation_probe  # type: ignore
        report = mutation_probe.run_mutation_probe(
            repo=worktree, test_cmd=test_cmd, base=main_sha,
            max_mutants=int(policy.get("max_mutants", 8)),
            timeout=min(60, max(5, int(timeout))),
            env=scrubbed_env(allow_env, extra={"PED_REPO_ROOT": str(worktree)}),
        )
        status = str(report.get("status", "FAIL"))
        if status in {"PASS", "NO_MUTANTS_IN_DIFF"}:
            return status, ""
        return "FAIL", (f"mutation_probe {status}: survived={report.get('survived')} "
                        f"tested={report.get('mutants_tested')}")

    def verify(
        self, task_id: str, *, verifier_dispatch_id: str, verifier_provider: str = "",
        verifier_worktree: str = "", verdict: str = "PASS",
        timeout: float = 120.0, allow_env: Sequence[str] = (),
        verifier_artifacts: Sequence[str | Path] = (),
        verifier_dispatch_ids: Sequence[str] = (),
    ) -> dict[str, Any]:
        state = self.load(task_id)
        if state.get("state") not in {"gated", "ready_to_merge"}:
            raise TaskError("NOT_GATED", f"Task {task_id} must pass the gate before verification.")
        author = str(state.get("author_dispatch_id") or "")
        verifier = (verifier_dispatch_id or "").strip()
        if not verifier:
            raise TaskError("MISSING_VERIFIER", "Independent verifier dispatch id is required.")
        if verifier == author:
            raise TaskError("SELF_APPROVAL",
                            f"Anti-self-approval: verifier dispatch id equals author dispatch id ({author}).")
        provenance = str(state.get("provider") or DEFAULT_PROVIDER).lower()
        state.setdefault("provider", provenance)
        providers = self.providers() or list(state.get("providers") or [])
        provider_in = (verifier_provider or "").strip().lower()
        if len(providers) >= 2:
            effective = provider_in or self._role_provider(providers, "TIER_VERIFY", None)
            if effective == provenance:
                raise TaskError("VERIFIER_PROVIDER_CONFLICT",
                                f"Verifier provider {effective} must differ from author provider {provenance}.")
            verifier_provider = effective
        else:
            verifier_provider = provider_in or provenance
            vw = (verifier_worktree or "").strip()
            if not vw:
                raise TaskError("VERIFIER_WORKTREE_REQUIRED",
                                "Single-provider tasks require a separate verifier worktree.")
            task_wt = Path(state.get("worktree", "")).resolve()
            verifier_wt = Path(vw).expanduser().resolve()
            if verifier_wt == task_wt or verifier_wt.is_relative_to(task_wt):
                raise TaskError("VERIFIER_WORKTREE_NOT_SEPARATE",
                                "Single-provider verifier must use a separate worktree from the author.")
        caller_verdict = (verdict or "").strip().upper()
        if caller_verdict and caller_verdict not in {"PASS", "FAIL"}:
            raise TaskError("INVALID_VERDICT", f"Verdict must be PASS or FAIL, got {verdict!r}.")

        # Re-run locked baseline acceptance commands and all static/ratchet/invariant
        # checks inside a clean disposable detached worktree of head_sha.
        from riglock.tasks import invariants, proof, ratchet

        head_sha = str(state.get("head_sha") or "")
        main_sha = str(state.get("main_sha") or state.get("base_sha") or "")
        if not head_sha:
            raise TaskError("MISSING_HEAD_SHA", f"Task {task_id} has no recorded head_sha from gate.")
        if not main_sha:
            main_sha = _main_sha(self.repo)
        _policy, commands = self._load_policy(main_sha, state)
        attempt = int(state.get("gate_attempts", 0)) or 1
        spec_hashes = state.get("spec_test_hashes") or {}

        failure_reasons: list[str] = []
        verify_checks: list[dict[str, Any]] = []
        checks_ok = False
        spec_intact = True
        spec_violations: list[dict[str, str]] = []
        assert_res: dict[str, Any] = {"assertion_preserved": False, "issues": []}
        inv_res: dict[str, Any] = {"status": "fail", "violations": []}
        rat_res: dict[str, Any] = {"status": "fail", "violations": []}
        verify_log_path: Path | None = None

        with tempfile.TemporaryDirectory(prefix="riglock_verify_") as tmp_dir:
            clean_wt = Path(tmp_dir) / "head"
            try:
                _git(self.repo, "worktree", "add", "--detach", str(clean_wt), head_sha)
                checks_ok, verify_checks, verify_log_path = self._run_checks(
                    clean_wt, commands, timeout, attempt, allow_env=allow_env,
                    log_task_id=task_id, log_prefix="verify",
                )
                if not checks_ok:
                    failure_reasons.append("clean_checks_failed")
                spec_intact, spec_violations = proof.verify_spec_test_hashes(
                    clean_wt, spec_hashes, head_sha=head_sha
                )
                if not spec_intact:
                    failure_reasons.append("spec_test_modified")
                assert_res = proof.check_assertion_preservation(clean_wt, main_sha, head_sha)
                if not assert_res["assertion_preserved"]:
                    failure_reasons.append("assertion_not_preserved")
                inv_res = invariants.check_invariants(clean_wt)
                if inv_res["status"] != "pass":
                    failure_reasons.append("invariants_failed")
                rat_res = ratchet.check_ratchet(clean_wt)
                if rat_res["status"] != "pass":
                    failure_reasons.append("ratchet_failed")
            finally:
                _git(self.repo, "worktree", "remove", "--force", str(clean_wt), check=False)

        machine_passed = (
            checks_ok
            and spec_intact
            and bool(assert_res.get("assertion_preserved", False))
            and inv_res.get("status") == "pass"
            and rat_res.get("status") == "pass"
        )
        # Caller --verdict can NEVER override a failing machine check to PASS.
        # A verifier may still explicitly reject with FAIL.
        caller_verdict_ignored = bool(caller_verdict == "PASS" and not machine_passed)
        derived_verdict = "PASS" if (machine_passed and caller_verdict != "FAIL") else "FAIL"

        # Fail closed on pairwise raw-byte collisions across verifier verdict artifacts
        # before authorizing any verification binding.
        if verifier_artifacts:
            from riglock.tasks.verdict_collection import verify_verdict_collection

            disp_ids = list(verifier_dispatch_ids or ())
            entries = [
                (f"verifier_{idx + 1}", disp_ids[idx] if idx < len(disp_ids) else "", art_path)
                for idx, art_path in enumerate(verifier_artifacts)
            ]
            collection = verify_verdict_collection(entries)
            if collection["violations"]:
                first = collection["violations"][0]
                raise TaskError(first["code"], first["detail"])

        try:
            binding = dispatch.authorize_verification(
                task_id, author, verifier, derived_verdict, head_sha,
                key_file=self.key_file, repo_root=self.repo,
            )
        except dispatch.DispatchError as exc:
            raise TaskError(exc.code, str(exc)) from exc
        if not dispatch.verify_authorization_binding(binding, key_file=self.key_file, repo_root=self.repo):
            raise TaskError("VERIFIER_HMAC_INVALID", "Signed verifier binding failed HMAC verification.")
        state["verifier_binding"] = binding
        state["verifier_dispatch_id"] = verifier
        state["verifier_provider"] = verifier_provider
        state["verifier_worktree"] = (verifier_worktree or "").strip()
        state["verify_checks"] = verify_checks
        state["spec_tests_intact"] = spec_intact
        state["assertion_preserved"] = bool(assert_res.get("assertion_preserved", False))
        state["assertion_issues"] = list(assert_res.get("issues") or [])
        state["invariants_passed"] = (inv_res.get("status") == "pass")
        state["ratchet_passed"] = (rat_res.get("status") == "pass")
        state["machine_verdict"] = "PASS" if machine_passed else "FAIL"
        state["hmac_verified"] = (derived_verdict == "PASS")
        state["state"] = "ready_to_merge" if derived_verdict == "PASS" else "gated"
        self.save(state)
        self._append_ledger(state, event="verify", verdict=derived_verdict, risk=state.get("risk", ""),
                            strike_level=state.get("strike_level", 0), role=state.get("role", ""),
                            provider=state.get("provider", ""), author_dispatch_id=author,
                            verifier_dispatch_id=verifier, hmac_verified=state["hmac_verified"],
                            mutation=state.get("mutation", "SKIP"),
                            mutation_reason=state.get("mutation_reason", ""),
                            head_sha=head_sha, main_sha=main_sha,
                            machine_verdict=state["machine_verdict"],
                            caller_verdict_ignored=caller_verdict_ignored,
                            failure_reasons=failure_reasons)
        payload = self.summary(state)
        payload.update({
            "verdict": derived_verdict,
            "machine_verdict": state["machine_verdict"],
            "caller_verdict_ignored": caller_verdict_ignored,
            "checks_ok": checks_ok,
            "verify_checks": verify_checks,
            "spec_tests_intact": spec_intact,
            "spec_violations": spec_violations,
            "failure_reasons": failure_reasons,
        })
        if verify_log_path is not None:
            payload["verify_log_path"] = str(verify_log_path)
        if derived_verdict != "PASS":
            detail = f" ({', '.join(failure_reasons)})" if failure_reasons else ""
            payload.update({"status": "fail", "code": "VERDICT_FAIL",
                            "error": f"Machine verification derived FAIL{detail}."})
        return payload

    def merge(
        self, task_id: str, *, verifier_dispatch_id: str = "", verifier_provider: str = "",
        verifier_worktree: str = "", verdict: str = "PASS", risk: str | None = None,
    ) -> dict[str, Any]:
        state = self.load(task_id)
        if state.get("state") == "halted":
            raise TaskError("HALTED", f"Task {task_id} is halted; approve before merging.")
        if state.get("state") in {"merged", "aborted"}:
            raise TaskError("TASK_CLOSED", f"Task {task_id} is already {state.get('state')}.")
        if state.get("state") == "gated":
            if not verifier_dispatch_id:
                raise TaskError("VERIFIER_REQUIRED",
                                "standard/high tasks cannot enter ready_to_merge or merge without an "
                                "independent verifier signature.")
            self.verify(task_id, verifier_dispatch_id=verifier_dispatch_id,
                        verifier_provider=verifier_provider,
                        verifier_worktree=verifier_worktree, verdict=verdict)
            state = self.load(task_id)
        if state.get("state") != "ready_to_merge":
            raise TaskError("NOT_READY", f"Task {task_id} is {state.get('state')}, not ready_to_merge.")

        worktree, head, main_sha = self._prepare_worktree(state)
        spec_hashes = state.get("spec_test_hashes") or {}
        if spec_hashes:
            from riglock.tasks import proof

            spec_intact, spec_violations = proof.verify_spec_test_hashes(worktree, spec_hashes, head_sha=head)
            if not spec_intact:
                raise TaskError(
                    "SPEC_TEST_MODIFIED",
                    f"Hash-locked spec test file(s) modified: {[v['file'] for v in spec_violations]}",
                    violations=spec_violations,
                )
        if state.get("head_sha") and head != state["head_sha"]:
            raise TaskError("HEAD_MOVED", "HEAD moved since the gate; re-run the gate.")
        if state.get("main_sha") and main_sha != state["main_sha"]:
            raise TaskError("MAIN_MOVED", "Main moved since the gate; re-run the gate.")
        snapshot_failures = self._verify_snapshot_locks(worktree)
        if snapshot_failures:
            raise TaskError(
                "SNAPSHOT_LOCK_VIOLATION",
                "Confirmed snapshot locks failed: " + ", ".join(f["name"] for f in snapshot_failures),
                checks=snapshot_failures,
            )
        if not _clean(self.repo):
            raise TaskError("MAIN_DIRTY", "Main worktree is dirty; refusing to merge.")

        policy, commands = self._load_policy(main_sha, state)
        revision = f"{main_sha}..{head}"
        decision = git_gate.classify(worktree, policy, numstat_totals(worktree, revision), revision)
        computed_risk, _protected = self._risk_from_decision(state, decision, policy, risk, main_sha)
        if RISK_RANK.get(computed_risk, 2) > RISK_RANK.get(str(state.get("risk") or "fast"), 0):
            with self._guard():
                state["risk"] = computed_risk
                self.save(state)
            raise TaskError("RISK_ESCALATED", f"Risk escalated to {computed_risk}; re-run the gate.")

        binding = state.get("verifier_binding")
        verifier_ok = bool(
            isinstance(binding, dict)
            and dispatch.verify_authorization_binding(binding, key_file=self.key_file, repo_root=self.repo)
            and binding.get("task_id") == task_id
            and binding.get("author_dispatch_id") == state.get("author_dispatch_id")
            and binding.get("verifier_dispatch_id") == state.get("verifier_dispatch_id")
            and binding.get("commit_sha") == state.get("head_sha")
            and binding.get("verdict") == "PASS"
        )
        task_risk = str(state.get("risk") or "fast")
        if task_risk in {"standard", "high"}:
            if not verifier_ok:
                raise TaskError("VERIFIER_REQUIRED",
                                f"{task_risk} risk task lacks a valid independent verifier signature.")
        elif not state.get("oracle_direct"):
            raise TaskError("ORACLE_DIRECT_FORBIDDEN",
                            "Oracle-Direct requires fast risk, all checks passing, and no protected edits.")
        hmac_verified = task_risk in {"standard", "high"} and verifier_ok

        merged = _git(self.repo, "merge", "--no-ff", head, "-m",
                      f"merge: task/{task_id} ({head[:7]})", check=False)
        if merged.returncode != 0:
            raise TaskError("MERGE_FAILED", f"Local merge failed; main untouched.\n{(merged.stderr or merged.stdout)[-600:]}")
        merged_sha = _out(self.repo, "rev-parse", "HEAD")
        with self._guard():
            state["state"] = "merged"
            state["hmac_verified"] = hmac_verified
            state["merged_sha"] = merged_sha
            state["merged_at"] = _now()
            self._release_lock(state)
            self.save(state)
            self._append_ledger(state, event="merge", verdict="PASS", risk=task_risk,
                                strike_level=state.get("strike_level", 0), role=state.get("role", ""),
                                provider=state.get("provider", ""),
                                author_dispatch_id=state.get("author_dispatch_id", ""),
                                verifier_dispatch_id=state.get("verifier_dispatch_id", ""),
                                hmac_verified=hmac_verified, mutation=state.get("mutation", "SKIP"),
                                mutation_reason=state.get("mutation_reason", ""),
                                head_sha=head, main_sha=main_sha, merged_sha=merged_sha,
                                oracle_direct=bool(state.get("oracle_direct") and not hmac_verified))
        payload = self.summary(state)
        payload.update({"merged_sha": merged_sha, "hmac_verified": hmac_verified,
                        "oracle_direct": bool(state.get("oracle_direct") and not hmac_verified)})
        return payload

    def approve(self, task_id: str, *, release_stale: bool = False, release_task: str = "",
                pid: int | None = None) -> dict[str, Any]:
        with self._guard():
            return self._approve_locked(task_id, release_stale=release_stale,
                                        release_task=release_task, pid=pid)

    def _approve_locked(self, task_id: str, *, release_stale: bool = False, release_task: str = "",
                        pid: int | None = None) -> dict[str, Any]:
        state = self.load(task_id)
        released: list[str] = []
        released_own = False
        if release_stale:
            targets: list[str] = []
            if release_task:
                targets = [release_task]
            else:
                own_lock = state.get("lock") or {}
                if isinstance(own_lock, dict) and not _pid_alive(own_lock.get("pid")):
                    targets = [task_id]
                else:
                    targets = list(state.get("lock_waiting_on") or [])
            for target in targets:
                try:
                    other = self.load(target)
                except TaskError:
                    continue
                lock = other.get("lock")
                if isinstance(lock, dict) and not _pid_alive(lock.get("pid")):
                    self._release_lock(other)
                    self.save(other)
                    self._append_ledger(other, event="lock_release", verdict="",
                                        mutation=other.get("mutation", "SKIP"),
                                        mutation_reason="stale lock released by human approval")
                    released.append(target)
                    if target == task_id:
                        released_own = True
            if targets and not released:
                raise TaskError("STALE_LOCK_NOT_RELEASED",
                                "No stale lock was found for explicit release.")
            state = self.load(task_id)
        if state.get("state") == "halted":
            state["state"] = "approved"
            state["strike_level"] = 0
            state["role"] = "TIER_BUILD"
            state["hmac_verified"] = False
            state["same_error_loop"] = False
            state["last_failure_fingerprint"] = ""
            providers = self.providers() or list(state.get("providers") or [])
            state["provider"] = self._role_provider(providers, "TIER_BUILD", None)
        if own_lock := state.get("lock"):
            if isinstance(own_lock, dict) and not _pid_alive(own_lock.get("pid")):
                if not release_stale:
                    raise TaskError("STALE_LOCK", "Task lock is stale; pass --release-stale for explicit release.")
                self._release_lock(state)
                released.append(task_id)
        if state.get("state") == "approved" and not state.get("lock") and not released_own:
            self._acquire_lock(state, pid=pid)
            state["state"] = "approved"
        self.save(state)
        self._append_ledger(state, event="approve", verdict="", mutation=state.get("mutation", "SKIP"),
                            mutation_reason=state.get("mutation_reason", ""))
        payload = self.summary(state)
        payload["released_stale"] = released
        return payload

    def abort(self, task_id: str) -> dict[str, Any]:
        with self._guard():
            return self._abort_locked(task_id)

    def _abort_locked(self, task_id: str) -> dict[str, Any]:
        state = self.load(task_id)
        if state.get("state") == "merged":
            raise TaskError("TASK_CLOSED", f"Task {task_id} is already merged.")
        worktree: Path | None = None
        try:
            worktree = self._confined_worktree(task_id, state.get("worktree", ""))
        except git_gate.GateError as exc:
            raise TaskError("PATH_ESCAPE", str(exc)) from exc
        if worktree is not None and worktree.exists():
            _git(self.repo, "worktree", "remove", "--force", str(worktree), check=False)
        _git(self.repo, "branch", "-D", str(state.get("branch") or f"task/{task_id}"), check=False)
        self._release_lock(state)
        state["state"] = "aborted"
        state["aborted_at"] = _now()
        self.save(state)
        self._append_ledger(state, event="abort", verdict="abort", mutation=state.get("mutation", "SKIP"),
                            mutation_reason=state.get("mutation_reason", ""))
        return self.summary(state)

    def status(self, task_id: str | None = None) -> dict[str, Any]:
        stale = self.stale_locks()
        payload: dict[str, Any] = {"status": "ok", "stale_locks": stale}
        if task_id:
            state = self.load(task_id)
            payload.update(self.summary(state))
        else:
            payload["tasks"] = [self.summary(s) for s in self._all_states()]
        return payload

    def list_tasks(self) -> dict[str, Any]:
        return self.status(None)

    def summary(self, state: dict[str, Any]) -> dict[str, Any]:
        lock = state.get("lock") if isinstance(state.get("lock"), dict) else None
        task_id = str(state.get("task_id") or "")
        try:
            state_path, ledger_path = str(self._state_path(task_id)), str(self._dir(task_id) / "ledger.jsonl")
        except Exception:
            state_path = ledger_path = ""
        return {
            "status": "ok", "task_id": state.get("task_id"), "state": state.get("state"),
            "risk": state.get("risk"), "strike_level": state.get("strike_level", 0),
            "role": state.get("role"), "provider": state.get("provider"),
            "author_dispatch_id": state.get("author_dispatch_id", ""),
            "verifier_dispatch_id": state.get("verifier_dispatch_id", ""),
            "verifier_provider": state.get("verifier_provider", ""),
            "verifier_worktree": state.get("verifier_worktree", ""),
            "hmac_verified": bool(state.get("hmac_verified", False)),
            "mutation": state.get("mutation", "SKIP"),
            "mutation_reason": state.get("mutation_reason", ""),
            "oracle_direct": bool(state.get("oracle_direct", False)),
            "paths": state.get("paths", []),
            "lock": ({**lock, "stale": bool(lock.get("stale")) or not _pid_alive(lock.get("pid"))} if lock else None),
            "lock_waiting_on": state.get("lock_waiting_on", []),
            "worktree": state.get("worktree", ""), "branch": state.get("branch", ""),
            "head_sha": state.get("head_sha", ""), "main_sha": state.get("main_sha", ""),
            "gate_attempts": state.get("gate_attempts", 0),
            "feature": state.get("feature", ""),
            "spec_test_hashes": dict(state.get("spec_test_hashes") or {}),
            "assertion_preserved": bool(state.get("assertion_preserved", True)),
            "assertion_issues": list(state.get("assertion_issues") or []),
            "invariants_passed": bool(state.get("invariants_passed", True)),
            "ratchet_passed": bool(state.get("ratchet_passed", True)),
            "last_failure_fingerprint": state.get("last_failure_fingerprint", ""),
            "failure_fingerprints": list(state.get("failure_fingerprints") or []),
            "same_error_loop": bool(state.get("same_error_loop", False)),
            "state_path": state_path,
            "ledger_path": ledger_path,
            "provider_list": state.get("providers", []),
        }


def stale_locks_report(repo: str | Path, root: str | Path | None = None) -> list[dict[str, Any]]:
    """Report (and mark) stale task locks for a repository without releasing them."""
    return TaskManager(repo, state_root=root).stale_locks()
