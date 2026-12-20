"""Standalone non-Orca dispatch isolation (git worktree) and Coordinator HMAC-SHA256 signing."""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import re  # CHANGED
import secrets
import subprocess
import warnings
from pathlib import Path
from typing import Any

DEFAULT_HMAC_KEY_FILE = Path.home() / ".riglock_secrets" / "coordinator_hmac.key"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Windows principals that can always take ownership of a file regardless of its ACL.
_WINDOWS_PRIVILEGED_PRINCIPALS = {
    "builtin\\administrators", "nt authority\\system", "nt authority\\administrators",
    "owner rights", "creator owner",
}


class DispatchError(RuntimeError):
    """Raised when dispatch isolation or anti-self-approval verification fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def validate_task_id(task_id: str) -> str:
    """Reject task ids that could escape or alias task-scoped paths."""
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id) or ".." in task_id:
        raise DispatchError(
            "INVALID_TASK_ID",
            f"Task id must match {TASK_ID_RE.pattern} and contain no '..': {task_id!r}",
        )
    return task_id


def _canonical_json(kind: str, payload: dict[str, Any]) -> bytes:
    envelope = {"kind": kind, "payload": payload}
    return json.dumps(
        envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def record_mac(key: bytes, kind: str, payload: dict[str, Any]) -> str:
    """Sign a kind-tagged canonical JSON payload with raw 32-byte HMAC key material."""
    return hmac.new(key, _canonical_json(kind, payload), hashlib.sha256).hexdigest()


def decode_hmac_key(encoded_key: bytes) -> bytes:
    """Turn the stored 64-char hex key file content into 32-byte key material."""
    return bytes.fromhex(encoded_key.decode("ascii"))


def resolve_hmac_key_file(key_file: Path | str | None = None) -> Path:
    """Resolve the Coordinator HMAC key path outside repositories."""
    if key_file is not None:
        return Path(key_file).expanduser().absolute()  # CHANGED
    env_override = os.environ.get("RIGLOCK_HMAC_KEY_FILE") or os.environ.get("PED_HMAC_KEY_FILE")
    if env_override:
        return Path(env_override).expanduser().absolute()
    return DEFAULT_HMAC_KEY_FILE.expanduser().absolute()


def _existing_ancestor(path: Path) -> Path | None:
    cur = path
    while not cur.exists():
        if cur.parent == cur:
            return None
        cur = cur.parent
    return cur if cur.is_dir() else cur.parent


def _is_inside_any_git_repo(path: Path) -> Path | None:
    """Return enclosing git toplevel/gitdir if path lies inside any Git repo or worktree."""
    for candidate in (path, *path.parents):
        if (candidate.name.lower() == ".git" or (candidate / ".git").exists()
                or ((candidate / "HEAD").is_file() and (candidate / "objects").is_dir()
                    and (candidate / "refs").is_dir())):  # CHANGED
            return candidate
    anc = _existing_ancestor(path)
    if anc is not None:
        proc = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            cwd=str(anc),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={k: v for k, v in os.environ.items() if k not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"}},
            check=False,
        )
        if proc.returncode == 0:
            return anc
    return None


def assert_key_outside_repo(key_path: Path, repo_root: Path | None = None) -> None:
    """Enforce mandatory containment: HMAC keys must never live inside any Git repo or worktree."""
    raw_abs = Path(key_path).expanduser().absolute()
    resolved_key = raw_abs.resolve()

    for candidate in (raw_abs, resolved_key):
        if ".git" in [p.lower() for p in candidate.parts]:
            raise DispatchError("UNSAFE_KEY_LOCATION", f"HMAC key must never live inside .git: {resolved_key}")
        if any(p.name.lower() == "03_evidence" and p.parent.name.lower() == ".project" for p in candidate.parents):
            raise DispatchError("UNSAFE_KEY_LOCATION", f"HMAC key must never live inside task evidence: {resolved_key}")

    if repo_root is not None:
        raw_repo = Path(repo_root).expanduser().absolute()
        resolved_repo = Path(repo_root).expanduser().resolve()
        for candidate in (raw_abs, resolved_key):
            for repo_cand in (raw_repo, resolved_repo):
                if candidate == repo_cand or candidate.is_relative_to(repo_cand):
                    raise DispatchError(
                        "UNSAFE_KEY_LOCATION",
                        f"HMAC key must live outside repository working tree ({resolved_repo}): {resolved_key}",
                    )
        if resolved_repo.exists():
            for git_arg in ("--git-dir", "--git-common-dir"):
                proc = subprocess.run(
                    ["git", "rev-parse", "--path-format=absolute", git_arg],
                    cwd=str(resolved_repo),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    gdir = Path(proc.stdout.strip()).resolve()
                    for candidate in (raw_abs, resolved_key):
                        if candidate == gdir or candidate.is_relative_to(gdir):
                            raise DispatchError(
                                "UNSAFE_KEY_LOCATION",
                                f"HMAC key must live outside git directory ({gdir}): {resolved_key}",
                            )

    enclosing = _is_inside_any_git_repo(resolved_key) or _is_inside_any_git_repo(raw_abs)
    if enclosing is not None:
        raise DispatchError(
            "UNSAFE_KEY_LOCATION",
            f"HMAC key must live outside any Git repository/worktree ({enclosing}): {resolved_key}",
        )


@functools.lru_cache(maxsize=1)
def _windows_account() -> tuple[str, str] | None:
    """Return the current Windows account as (SID, DOMAIN\\user), if identifiable."""
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    proc = subprocess.run(
        [str(system32 / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    sid = re.search(r"S-1-(?:\d+-)+\d+", proc.stdout)
    account = re.search(r'"([^"]+)"', proc.stdout)
    if proc.returncode != 0 or not sid:
        return None
    return sid.group(), account.group(1) if account else ""


def apply_windows_key_acl(key_path: Path) -> str | None:
    """Restrict a Windows file ACL to the current account only; return a failure reason."""
    account = _windows_account()
    if account is None:
        return "could not identify the current Windows account"
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    proc = subprocess.run(
        [str(system32 / "icacls.exe"), str(key_path), "/inheritance:r", "/grant:r", f"*{account[0]}:F"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if proc.returncode != 0:
        return (proc.stderr or proc.stdout).strip() or "icacls.exe failed"
    return None


def _windows_acl_principals(key_path: Path) -> set[str] | None:
    """Return the principals cited in a Windows file's ACL, or None if unreadable."""
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    proc = subprocess.run(
        [str(system32 / "icacls.exe"), str(key_path)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if proc.returncode != 0:
        return None
    prefix = re.compile(r"^" + re.escape(str(key_path)) + r"\s+", re.IGNORECASE)
    principals = set()
    for line in proc.stdout.splitlines():
        match = re.match(r"(.+?):((?:\([^)]*\))+)$", prefix.sub("", line.strip()))
        if match:
            principals.add(match.group(1).strip().lower())
    return principals or None


def _warn_on_weak_windows_acl(key_path: Path) -> None:
    """Warn when a reused Windows key file is readable by anyone but its owner."""
    principals = _windows_acl_principals(key_path)
    account = _windows_account()
    if principals is None or account is None:
        warnings.warn(
            f"Could not verify the Windows ACL on the Coordinator HMAC key {key_path}. "
            "Restrict it to your account with: icacls <path> /inheritance:r /grant:r <account>:F",
            RuntimeWarning, stacklevel=3,
        )
        return
    allowed = {account[0].lower(), account[1].lower()} | _WINDOWS_PRIVILEGED_PRINCIPALS
    unexpected = sorted(p for p in principals if p not in allowed)
    if unexpected:
        warnings.warn(
            f"Windows ACL on the Coordinator HMAC key {key_path} also grants access to {unexpected}. "
            "Restrict it to your account with: icacls <path> /inheritance:r /grant:r <account>:F",
            RuntimeWarning, stacklevel=3,
        )


def validate_hmac_key(key_path: Path, repo_root: Path | None = None) -> bytes | None:  # CHANGED
    """Validate the key boundary and return its ASCII hex bytes if it exists."""
    assert_key_outside_repo(key_path, repo_root=repo_root)
    try:
        if key_path.exists() and not key_path.is_file():
            raise DispatchError("UNREADABLE_HMAC_KEY", f"External HMAC key must be a regular file: {key_path}")
        encoded = key_path.read_bytes().removesuffix(b"\n").removesuffix(b"\r")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise DispatchError("UNREADABLE_HMAC_KEY", f"Could not read external HMAC key: {key_path}") from exc
    if not re.fullmatch(rb"[0-9a-fA-F]{64}", encoded):
        raise DispatchError("INVALID_HMAC_KEY", f"Invalid format for the external HMAC key at {key_path}. Expected 32 hex-encoded bytes.")
    if os.name == "nt":
        _warn_on_weak_windows_acl(key_path)
    return encoded


def ensure_hmac_key(key_file: Path | str | None = None, repo_root: Path | str | None = None) -> Path:
    """Atomically create the Coordinator HMAC-SHA256 key (0o600 on POSIX, owner-only ACL on Windows) outside any repo."""
    location = resolve_hmac_key_file(key_file)
    repo = Path(repo_root) if repo_root is not None else None
    key_path = location.resolve()
    if validate_hmac_key(location, repo) is None:  # CHANGED
        key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        token_bytes = (secrets.token_hex(32) + "\n").encode("utf-8")
        tmp_path = key_path.parent / f".riglock-key-{os.getpid()}-{secrets.token_hex(6)}.tmp"
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                if os.name == "nt":
                    problem = apply_windows_key_acl(tmp_path)
                    if problem:
                        raise DispatchError(
                            "INSECURE_HMAC_KEY",
                            f"Could not restrict the Windows ACL on {key_path}: {problem}",
                        )
                handle.write(token_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            try:
                os.link(tmp_path, key_path)
            except FileExistsError:
                pass
            except OSError:
                if not key_path.exists():
                    os.replace(tmp_path, key_path)
        finally:
            tmp_path.unlink(missing_ok=True)
        validate_hmac_key(location, repo)
    return key_path


def load_hmac_key(key_file: Path | str | None = None, repo_root: Path | str | None = None) -> bytes:
    """Return the raw 32-byte Coordinator HMAC key, creating the key file if absent."""
    key_path = resolve_hmac_key_file(key_file)
    repo = Path(repo_root) if repo_root is not None else None
    encoded = validate_hmac_key(key_path, repo)  # CHANGED
    if encoded is None:
        ensure_hmac_key(key_path, repo_root=repo)
        encoded = validate_hmac_key(key_path, repo)
    if encoded is None:
        raise DispatchError("UNREADABLE_HMAC_KEY", f"External HMAC key is unavailable: {key_path}")
    return decode_hmac_key(encoded)


def sign_record(
    payload: dict[str, Any],
    key_file: Path | str | None = None,
    repo_root: Path | str | None = None,
    *,
    kind: str = "dispatch",
) -> str:
    """Sign a kind-tagged canonical JSON payload with the Coordinator HMAC-SHA256 key."""
    return record_mac(load_hmac_key(key_file, repo_root=repo_root), kind, payload)


def verify_record(
    payload: dict[str, Any],
    signature: str,
    key_file: Path | str | None = None,
    repo_root: Path | str | None = None,
    *,
    kind: str = "dispatch",
) -> bool:
    """Verify a Coordinator HMAC-SHA256 signature in constant time."""
    if not isinstance(signature, str) or not signature:
        return False
    expected = sign_record(payload, key_file=key_file, repo_root=repo_root, kind=kind)
    return hmac.compare_digest(expected, signature)


def _git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise DispatchError("GIT_FAILED", f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
    return proc


def create_worktree(
    repo_root: Path | str,
    task_id: str,
    branch: str | None = None,
    worktree_dir: Path | str | None = None,
    dispatch_id: str | None = None,
    key_file: Path | str | None = None,
) -> dict[str, Any]:
    """Create an isolated native git worktree and signed dispatch record."""
    task_id = validate_task_id(task_id)
    root = Path(repo_root).resolve()
    base_sha = _git(root, "rev-parse", "HEAD").stdout.strip()
    branch_name = branch or f"riglock/{task_id}"
    wt_path = Path(worktree_dir).resolve() if worktree_dir else (root / ".riglock_worktrees" / task_id).resolve()
    wt_path.parent.mkdir(parents=True, exist_ok=True)
    _git(root, "worktree", "add", "-b", branch_name, str(wt_path), base_sha)

    author_dispatch_id = dispatch_id or f"disp_{secrets.token_hex(6)}"
    record = {
        "task_id": task_id,
        "repo_root": str(root),
        "branch": branch_name,
        "worktree": str(wt_path),
        "base_sha": base_sha,
        "author_dispatch_id": author_dispatch_id,
    }
    record["hmac"] = sign_record(record, key_file=key_file, repo_root=root)
    return record


def remove_worktree(
    repo_root: Path | str,
    worktree_dir: Path | str,
    branch: str | None = None,
) -> None:
    """Remove an isolated git worktree and optionally delete its branch."""
    root = Path(repo_root).resolve()
    wt_path = Path(worktree_dir).resolve()
    if wt_path.exists():
        _git(root, "worktree", "remove", "--force", str(wt_path))
    if branch:
        subprocess.run(
            ["git", "branch", "-D", branch],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )


def authorize_verification(
    task_id: str,
    author_dispatch_id: str,
    verifier_dispatch_id: str,
    verdict: str,
    commit_sha: str,
    key_file: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> dict[str, Any]:
    """Enforce author != verifier anti-self-approval and emit a Coordinator-signed binding."""
    author = (author_dispatch_id or "").strip()
    verifier = (verifier_dispatch_id or "").strip()
    if not author or not verifier:
        raise DispatchError("MISSING_DISPATCH_ID", "Both author_dispatch_id and verifier_dispatch_id are required.")
    if author == verifier:
        raise DispatchError(
            "VERDICT_SELF_APPROVAL",
            f"Self-approval rejected: author_dispatch_id ({author}) == verifier_dispatch_id ({verifier}).",
        )
    norm_verdict = (verdict or "").strip().upper()
    if norm_verdict not in ("PASS", "FAIL"):
        raise DispatchError("INVALID_VERDICT", f"Verdict must be PASS or FAIL, got {verdict!r}.")

    payload = {
        "task_id": task_id,
        "author_dispatch_id": author,
        "verifier_dispatch_id": verifier,
        "commit_sha": commit_sha,
        "verdict": norm_verdict,
    }
    sig = sign_record(payload, key_file=key_file, repo_root=repo_root, kind="verification")
    return {
        **payload,
        "approved": norm_verdict == "PASS",
        "hmac": sig,
    }


def verify_authorization_binding(
    binding: dict[str, Any],
    key_file: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> bool:
    """Verify both anti-self-approval and the Coordinator HMAC-SHA256 signature."""
    if not isinstance(binding, dict):
        return False
    raw_author = binding.get("author_dispatch_id")
    raw_verifier = binding.get("verifier_dispatch_id")
    if not isinstance(raw_author, str) or not isinstance(raw_verifier, str):
        return False
    author = raw_author.strip()
    verifier = raw_verifier.strip()
    verdict = binding.get("verdict")
    if not author or not verifier or author == verifier or verdict not in ("PASS", "FAIL"):
        return False
    if "approved" in binding and binding.get("approved") is not (verdict == "PASS"):
        return False
    payload = {
        "task_id": binding.get("task_id"),
        "author_dispatch_id": author,
        "verifier_dispatch_id": verifier,
        "commit_sha": binding.get("commit_sha"),
        "verdict": verdict,
    }
    return verify_record(
        payload, str(binding.get("hmac", "")), key_file=key_file, repo_root=repo_root, kind="verification"
    )
