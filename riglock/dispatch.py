"""Standalone non-Orca dispatch isolation (git worktree) and Coordinator HMAC-SHA256 signing."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import subprocess
from pathlib import Path
from typing import Any

DEFAULT_HMAC_KEY_FILE = Path.home() / ".riglock_secrets" / "coordinator_hmac.key"


class DispatchError(RuntimeError):
    """Raised when dispatch isolation or anti-self-approval verification fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def resolve_hmac_key_file(key_file: Path | str | None = None) -> Path:
    """Resolve the Coordinator HMAC key path outside repositories."""
    if key_file is not None:
        return Path(key_file).expanduser().resolve()
    env_override = os.environ.get("RIGLOCK_HMAC_KEY_FILE")
    if env_override:
        return Path(env_override).expanduser().resolve()
    return DEFAULT_HMAC_KEY_FILE.expanduser().resolve()


def _assert_key_outside_repo(key_path: Path, repo_root: Path | None = None) -> None:
    parts_lower = [p.lower() for p in key_path.parts]
    if ".git" in parts_lower:
        raise DispatchError("UNSAFE_KEY_LOCATION", f"HMAC key must never live inside .git: {key_path}")
    if repo_root is not None:
        resolved_repo = Path(repo_root).resolve()
        try:
            key_path.relative_to(resolved_repo)
        except ValueError:
            return
        raise DispatchError(
            "UNSAFE_KEY_LOCATION",
            f"HMAC key must live outside repository working tree ({resolved_repo}): {key_path}",
        )


def ensure_hmac_key(key_file: Path | str | None = None, repo_root: Path | str | None = None) -> Path:
    """Create the Coordinator HMAC-SHA256 key if missing and return its path."""
    key_path = resolve_hmac_key_file(key_file)
    _assert_key_outside_repo(key_path, Path(repo_root) if repo_root is not None else None)
    if not key_path.is_file():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
    return key_path


def _load_hmac_secret(key_file: Path | str | None = None, repo_root: Path | str | None = None) -> bytes:
    key_path = ensure_hmac_key(key_file, repo_root=repo_root)
    secret = key_path.read_text(encoding="utf-8").strip()
    if not secret:
        raise DispatchError("EMPTY_HMAC_KEY", f"HMAC key file is empty: {key_path}")
    return secret.encode("utf-8")


def sign_record(
    payload: dict[str, Any],
    key_file: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> str:
    """Sign a canonical JSON payload with the Coordinator HMAC-SHA256 key."""
    secret = _load_hmac_secret(key_file, repo_root=repo_root)
    return hmac.new(secret, _canonical_json(payload), hashlib.sha256).hexdigest()


def verify_record(
    payload: dict[str, Any],
    signature: str,
    key_file: Path | str | None = None,
    repo_root: Path | str | None = None,
) -> bool:
    """Verify a Coordinator HMAC-SHA256 signature in constant time."""
    if not signature:
        return False
    expected = sign_record(payload, key_file=key_file, repo_root=repo_root)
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
    sig = sign_record(payload, key_file=key_file, repo_root=repo_root)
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
    author = str(binding.get("author_dispatch_id", "")).strip()
    verifier = str(binding.get("verifier_dispatch_id", "")).strip()
    if not author or not verifier or author == verifier:
        return False
    payload = {
        "task_id": binding.get("task_id"),
        "author_dispatch_id": author,
        "verifier_dispatch_id": verifier,
        "commit_sha": binding.get("commit_sha"),
        "verdict": binding.get("verdict"),
    }
    return verify_record(payload, str(binding.get("hmac", "")), key_file=key_file, repo_root=repo_root)
