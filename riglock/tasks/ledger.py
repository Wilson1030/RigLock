"""Task state layout and HMAC-signed direct ledger records."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from riglock import dispatch

LEDGER_KIND = "task-ledger"
DEFAULT_FIELDS: dict[str, Any] = {
    "event": "gate",
    "state": "",
    "risk": "",
    "strike_level": 0,
    "role": "",
    "provider": "",
    "author_dispatch_id": "",
    "verifier_dispatch_id": "",
    "hmac_verified": False,
    "mutation": "SKIP",
    "mutation_reason": "",
    "verdict": "",
    "oracle_direct": False,
    "failure_fingerprint": "",
    "same_error_loop": False,
}
NON_RUN_EVENTS = {"init", "approve", "abort", "lock_release", "stale_lock", "prompt"}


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


def state_root(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env = os.environ.get("RIGLOCK_TASK_STATE_ROOT") or os.environ.get("PED_TASK_STATE_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".riglock_tasks").resolve()


def repo_state_dir(repo: Path | str, root: str | Path | None = None) -> Path:
    resolved = Path(repo).expanduser().resolve()
    digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:10]
    safe_name = "".join(c if c.isalnum() or c in "-_." else "_" for c in resolved.name) or "repo"
    return state_root(root) / f"{safe_name}-{digest}"


def task_dir(repo: Path | str, task_id: str, root: str | Path | None = None) -> Path:
    task_id = dispatch.validate_task_id(task_id)
    return repo_state_dir(repo, root) / task_id


def _record_path(repo: Path | str, task_id: str, root: str | Path | None = None) -> Path:
    return task_dir(repo, task_id, root) / "ledger.jsonl"


def append_ledger_record(
    repo: Path | str,
    task_id: str,
    record: dict[str, Any],
    *,
    root: str | Path | None = None,
    key_file: str | Path | None = None,
) -> Path:
    """Append one HMAC-signed ledger record containing the direct task fields."""
    resolved = Path(repo).expanduser().resolve()
    payload: dict[str, Any] = {
        **DEFAULT_FIELDS,
        "task_id": task_id,
        "repo_root": str(resolved),
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **{k: v for k, v in record.items() if v is not None},
    }
    key = dispatch.load_hmac_key(key_file, repo_root=resolved)
    encoded = {**payload, "hmac": dispatch.record_mac(key, LEDGER_KIND, payload), "hmac_kind": LEDGER_KIND}
    path = _record_path(resolved, task_id, root)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(encoded, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    return path


def verify_ledger_record(
    record: dict[str, Any],
    *,
    key_file: str | Path | None = None,
    repo_root: str | Path | None = None,
) -> bool:
    """Verify the HMAC on a previously appended task ledger record."""
    body = {k: v for k, v in record.items() if k not in {"hmac", "hmac_kind"}}
    key = dispatch.load_hmac_key(key_file, repo_root=repo_root)
    return dispatch.record_mac(key, LEDGER_KIND, body) == str(record.get("hmac", ""))


def iter_ledger_records(repo: Path | str, root: str | Path | None = None) -> Iterator[dict[str, Any]]:
    """Yield all task ledger records for a repository."""
    base = repo_state_dir(repo, root)
    if not base.is_dir():
        return
    for path in sorted(base.glob("*/ledger.jsonl")):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                yield row
