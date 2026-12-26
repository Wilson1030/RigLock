"""Signed single-use HMAC authorization tickets replacing unsigned PED_ALLOW_* env bypasses."""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import tempfile
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from riglock import dispatch
from riglock.policy.env import scrubbed_env
from riglock.policy.risk import glob_match, normalize_posix_path

AUTH_TICKET_REL = ".riglock/authorization.json"
VALID_SCOPES: frozenset[str] = frozenset({"policy_edit", "test_edit", "both"})
_TTL_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhSMH]?)\s*$")


def parse_ttl_seconds(ttl: str | float | int) -> float:
    """Parse a TTL specification like '10m', '30s', '2h', or numeric seconds."""
    if isinstance(ttl, (int, float)) and not isinstance(ttl, bool):
        secs = float(ttl)
    else:
        match = _TTL_RE.match(str(ttl))
        if not match:
            raise ValueError(f"Invalid TTL specification: {ttl!r} (expected e.g. '10m', '60s', '1h').")
        value = float(match.group(1))
        unit = match.group(2).lower()
        mult = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]
        secs = value * mult
    if secs <= 0:
        raise ValueError("TTL must be positive.")
    return secs


def _current_head(repo: Path) -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=scrubbed_env(),
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise ValueError(f"Cannot resolve HEAD commit in {repo}: {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout.strip().lower()


def _parse_iso_utc(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".auth_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def issue_authorization_ticket(
    repo: str | Path,
    *,
    paths: Sequence[str],
    scope: str = "both",
    ttl: str | float | int = "10m",
    expires_at: str | None = None,
    key_file: Path | str | None = None,
) -> dict[str, Any]:
    """Mint and atomically write a signed HMAC authorization ticket bound to current HEAD."""
    root = Path(repo).expanduser().resolve()
    norm_paths = [normalize_posix_path(p) for p in paths if str(p).strip()]
    if not norm_paths:
        raise ValueError("At least one path or glob must be provided for authorization.")
    norm_scope = str(scope or "both").strip().lower()
    if norm_scope not in VALID_SCOPES:
        raise ValueError(f"Invalid scope {scope!r}; expected one of {sorted(VALID_SCOPES)}.")

    head_sha = _current_head(root)
    if expires_at is not None:
        expiry_str = str(expires_at)
        if _parse_iso_utc(expiry_str) is None:
            raise ValueError(f"Invalid ISO-8601 expires_at timestamp: {expires_at!r}")
    else:
        ttl_sec = parse_ttl_seconds(ttl)
        expiry_dt = datetime.now(timezone.utc) + timedelta(seconds=ttl_sec)
        expiry_str = expiry_dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    body: dict[str, Any] = {
        "head_sha": head_sha,
        "paths": sorted(set(norm_paths)),
        "expires_at": expiry_str,
        "nonce": secrets.token_hex(16),
        "scope": norm_scope,
    }
    sig = dispatch.sign_record(body, key_file=key_file, repo_root=root, kind="authorization")
    ticket = {**body, "hmac_sha256": sig}
    ticket_path = root / AUTH_TICKET_REL
    _atomic_write_json(ticket_path, ticket)
    return ticket


def _path_authorized(target: str, patterns: Sequence[str]) -> bool:
    norm = normalize_posix_path(target)
    return any(norm == pat or glob_match(norm, pat) for pat in patterns)


def verify_authorization_ticket(
    repo: str | Path,
    edited_paths: Sequence[str],
    *,
    scope: str = "policy_edit",
    head_sha: str | None = None,
    key_file: Path | str | None = None,
    consume: bool = True,
    already_consumed_nonces: set[str] | None = None,
) -> tuple[bool, str]:
    """Verify signed `.riglock/authorization.json` for exact HEAD, expiry, scope, paths, and single-use nonce."""
    root = Path(repo).expanduser().resolve()
    ticket_path = root / AUTH_TICKET_REL
    if not ticket_path.is_file() or ticket_path.is_symlink():
        return False, "No signed authorization ticket found at .riglock/authorization.json."
    try:
        raw = json.loads(ticket_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"Authorization ticket is unreadable or invalid JSON: {exc}"
    if not isinstance(raw, dict):
        return False, "Authorization ticket must be a JSON object."

    sig = raw.get("hmac_sha256")
    if not isinstance(sig, str) or not sig:
        return False, "Authorization ticket is missing hmac_sha256 signature."

    body = {k: v for k, v in raw.items() if k != "hmac_sha256"}
    for field in ("head_sha", "paths", "expires_at", "nonce", "scope"):
        if field not in body:
            return False, f"Authorization ticket missing required field '{field}'."

    try:
        if not dispatch.verify_record(body, sig, key_file=key_file, repo_root=root, kind="authorization"):
            return False, "Authorization ticket HMAC signature verification failed."
    except dispatch.DispatchError as exc:
        return False, f"Authorization ticket key error: {exc}"

    ticket_scope = str(body.get("scope") or "").strip().lower()
    if ticket_scope not in VALID_SCOPES:
        return False, f"Invalid authorization ticket scope: {ticket_scope!r}."
    if ticket_scope != "both" and ticket_scope != scope:
        return False, f"Authorization ticket scope '{ticket_scope}' does not cover '{scope}'."

    nonce = str(body.get("nonce") or "").strip()
    if not nonce:
        return False, "Authorization ticket nonce must be non-empty."

    try:
        actual_head = (head_sha or _current_head(root)).strip().lower()
    except ValueError as exc:
        return False, str(exc)
    if str(body.get("head_sha") or "").strip().lower() != actual_head:
        return False, (
            f"Authorization ticket head_sha {str(body.get('head_sha'))[:12]} "
            f"does not match current HEAD {actual_head[:12]}."
        )

    expiry_dt = _parse_iso_utc(str(body.get("expires_at") or ""))
    if expiry_dt is None:
        return False, "Authorization ticket has invalid expires_at timestamp."
    if datetime.now(timezone.utc) > expiry_dt:
        return False, f"Authorization ticket expired at {body.get('expires_at')}."

    allowed = body.get("paths")
    if not isinstance(allowed, list) or not allowed or not all(isinstance(p, str) and p.strip() for p in allowed):
        return False, "Authorization ticket paths must be a non-empty list of strings."
    norm_allowed = [normalize_posix_path(p) for p in allowed]
    unauthorized = [p for p in edited_paths if not _path_authorized(p, norm_allowed)]
    if unauthorized:
        return False, f"Authorization ticket does not cover path(s): {unauthorized}"

    # Allow multiple checks within the same gate invocation to share one ticket before replay protection blocks reuse.
    if already_consumed_nonces is not None and nonce in already_consumed_nonces:
        return True, "ok"

    # // CHANGED: Linked worktrees share a single atomic nonce ledger.
    common = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"], cwd=root, env=scrubbed_env(),
        capture_output=True, text=True, encoding="utf-8",
    )
    if common.returncode == 0 and common.stdout.strip():
        db_path = (root / common.stdout.strip()).resolve() / "riglock" / "nonces.db"
    elif (root / ".git").exists() or "not a git repository" not in common.stderr.lower():
        return False, "Cannot resolve Git common directory for authorization."
    else:
        db_path = root / ".riglock" / "state.db"
    if consume or db_path.is_file():
        from riglock.storage.store import LeaseContentionError, StateStore

        try:
            store = StateStore(db_path)
            if consume:
                if not store.consume_nonce(nonce):
                    return False, "Authorization ticket nonce has already been consumed."
                if already_consumed_nonces is not None:
                    already_consumed_nonces.add(nonce)
            elif store.is_nonce_consumed(nonce):
                return False, "Authorization ticket nonce has already been consumed."
        except LeaseContentionError as exc:
            return False, f"Authorization ticket nonce store busy: {exc}"

    return True, "ok"
