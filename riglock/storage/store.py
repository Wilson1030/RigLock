"""Single-file SQLite WAL state store with atomic TTL lease locks and legacy migration.

Zero external dependencies (stdlib ``sqlite3`` only). Designed so Stage 1+ tables
(``tree_index``, ``symbol_graph``, ``provider_cooldown``) can live in the same DB.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_TTL_SEC = 60.0
BUSY_TIMEOUT_MS = 5000


class LeaseContentionError(RuntimeError):
    """Structured error raised when an active, unexpired lease blocks acquisition."""

    def __init__(
        self,
        scope: str,
        *,
        owner_id: str,
        host_pid: int,
        expires_at: float,
    ) -> None:
        super().__init__(
            f"Lease '{scope}' is currently held by owner '{owner_id}' (pid {host_pid}) "
            f"until {expires_at:.3f}."
        )
        self.scope = scope
        self.owner_id = owner_id
        self.host_pid = host_pid
        self.expires_at = expires_at


class StateStore:
    """Atomic WAL-mode SQLite persistence for task state, TTL leases, and auth nonces."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=BUSY_TIMEOUT_MS / 1000.0,
                isolation_level=None,
            )
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            return conn
        except sqlite3.OperationalError as exc:
            raise LeaseContentionError(
                str(self.db_path),
                owner_id="sqlite-busy",
                host_pid=0,
                expires_at=0.0,
            ) from exc

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS leases (
                    scope TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    host_pid INTEGER NOT NULL,
                    acquired_at REAL NOT NULL,
                    ttl_sec REAL NOT NULL,
                    heartbeat_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    repo_path TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS migrations (
                    source_path TEXT PRIMARY KEY,
                    imported_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS used_nonces (
                    nonce TEXT PRIMARY KEY,
                    consumed_at REAL NOT NULL
                );
                """
            )
        except sqlite3.OperationalError as exc:
            raise LeaseContentionError(
                str(self.db_path),
                owner_id="sqlite-busy",
                host_pid=0,
                expires_at=0.0,
            ) from exc
        finally:
            conn.close()

    # --- TTL leases ----------------------------------------------------
    def acquire_lease(
        self,
        scope: str,
        owner_id: str,
        *,
        host_pid: int | None = None,
        ttl_sec: float = DEFAULT_TTL_SEC,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically acquire a lease, reclaiming expired leases automatically."""
        ts = time.time() if now is None else float(now)
        ttl = max(0.001, float(ttl_sec))
        pid = int(host_pid) if host_pid is not None else os.getpid()
        conn: sqlite3.Connection | None = None
        try:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT scope, owner_id, host_pid, acquired_at, ttl_sec, heartbeat_at "
                "FROM leases WHERE scope = ?",
                (scope,),
            ).fetchone()
            if row is not None:
                existing_owner = str(row["owner_id"])
                expires_at = float(row["heartbeat_at"]) + float(row["ttl_sec"])
                if existing_owner != owner_id and ts <= expires_at:
                    conn.execute("ROLLBACK")
                    raise LeaseContentionError(
                        scope,
                        owner_id=existing_owner,
                        host_pid=int(row["host_pid"]),
                        expires_at=expires_at,
                    )
            conn.execute(
                "INSERT OR REPLACE INTO leases "
                "(scope, owner_id, host_pid, acquired_at, ttl_sec, heartbeat_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scope, owner_id, pid, ts, ttl, ts),
            )
            conn.execute("COMMIT")
        except sqlite3.OperationalError as exc:
            if conn is not None and conn.in_transaction:
                conn.execute("ROLLBACK")
            raise LeaseContentionError(
                scope,
                owner_id="sqlite-busy",
                host_pid=0,
                expires_at=0.0,
            ) from exc
        except Exception:
            if conn is not None and conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            if conn is not None:
                conn.close()
        return {
            "scope": scope,
            "owner_id": owner_id,
            "host_pid": pid,
            "acquired_at": ts,
            "ttl_sec": ttl,
            "heartbeat_at": ts,
        }

    def renew_lease(
        self,
        scope: str,
        owner_id: str,
        *,
        ttl_sec: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Renew heartbeat (and optionally TTL) for an actively owned lease."""
        ts = time.time() if now is None else float(now)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT scope, owner_id, host_pid, acquired_at, ttl_sec, heartbeat_at "
                "FROM leases WHERE scope = ?",
                (scope,),
            ).fetchone()
            if row is None or str(row["owner_id"]) != owner_id:
                conn.execute("ROLLBACK")
                raise LeaseContentionError(
                    scope,
                    owner_id=str(row["owner_id"]) if row is not None else "",
                    host_pid=int(row["host_pid"]) if row is not None else 0,
                    expires_at=(float(row["heartbeat_at"]) + float(row["ttl_sec"])) if row is not None else 0.0,
                )
            new_ttl = max(0.001, float(ttl_sec)) if ttl_sec is not None else float(row["ttl_sec"])
            conn.execute(
                "UPDATE leases SET heartbeat_at = ?, ttl_sec = ? WHERE scope = ? AND owner_id = ?",
                (ts, new_ttl, scope, owner_id),
            )
            conn.execute("COMMIT")
            result = {
                "scope": scope,
                "owner_id": owner_id,
                "host_pid": int(row["host_pid"]),
                "acquired_at": float(row["acquired_at"]),
                "ttl_sec": new_ttl,
                "heartbeat_at": ts,
            }
        except sqlite3.OperationalError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise LeaseContentionError(
                scope,
                owner_id="sqlite-busy",
                host_pid=0,
                expires_at=0.0,
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return result

    def release_lease(self, scope: str, owner_id: str) -> bool:
        """Release a lease owned by ``owner_id``; returns True if a row was deleted."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "DELETE FROM leases WHERE scope = ? AND owner_id = ?",
                (scope, owner_id),
            )
            conn.execute("COMMIT")
            return cur.rowcount > 0
        except sqlite3.OperationalError as exc:  # // CHANGED
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            raise LeaseContentionError(
                scope, owner_id="sqlite-busy", host_pid=0, expires_at=0.0,
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_lease(self, scope: str, *, now: float | None = None) -> dict[str, Any] | None:
        """Return active lease row for ``scope``, or None if absent/expired."""
        ts = time.time() if now is None else float(now)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT scope, owner_id, host_pid, acquired_at, ttl_sec, heartbeat_at "
                "FROM leases WHERE scope = ?",
                (scope,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        expires_at = float(row["heartbeat_at"]) + float(row["ttl_sec"])
        if ts > expires_at:
            return None
        return {
            "scope": str(row["scope"]),
            "owner_id": str(row["owner_id"]),
            "host_pid": int(row["host_pid"]),
            "acquired_at": float(row["acquired_at"]),
            "ttl_sec": float(row["ttl_sec"]),
            "heartbeat_at": float(row["heartbeat_at"]),
        }

    # --- task state persistence ----------------------------------------
    @staticmethod
    def _check_fence(conn: sqlite3.Connection, scope: str | None, owner: str | None, now: float | None) -> None:
        # // CHANGED: Read the lease only after acquiring the SQLite writer lock.
        if scope is None and owner is None:
            return
        row = conn.execute(
            "SELECT owner_id, host_pid, heartbeat_at + ttl_sec FROM leases WHERE scope = ?", (scope,),
        ).fetchone()
        if not row or row[0] != owner or (time.time() if now is None else now) > row[2]:
            raise LeaseContentionError(
                scope or "", owner_id=row[0] if row else "", host_pid=row[1] if row else 0,
                expires_at=row[2] if row else 0.0,
            )

    def put_task(
        self, task_id: str, repo_path: str | Path, state: Mapping[str, Any], *,
        fence_scope: str | None = None, fence_owner_id: str | None = None, now: float | None = None,
    ) -> None:
        """Upsert serialized task state atomically."""
        payload = json.dumps(dict(state), ensure_ascii=False, separators=(",", ":"))
        ts = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._check_fence(conn, fence_scope, fence_owner_id, now)  # // CHANGED
            conn.execute(
                "INSERT OR REPLACE INTO tasks (task_id, repo_path, state_json, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (task_id, str(Path(repo_path).resolve()), payload, ts),
            )
            conn.execute("COMMIT")
        except sqlite3.OperationalError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise LeaseContentionError(
                "tasks",
                owner_id="sqlite-busy",
                host_pid=0,
                expires_at=0.0,
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Load task state dict by ``task_id``, or None if absent."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT state_json FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        data = json.loads(str(row["state_json"]))
        return data if isinstance(data, dict) else None

    def list_tasks(self, *, repo_path: str | Path | None = None) -> list[dict[str, Any]]:
        """List all persisted task state dicts, optionally scoped to ``repo_path``."""
        conn = self._connect()
        try:
            if repo_path is not None:
                rows = conn.execute(
                    "SELECT state_json FROM tasks WHERE repo_path = ? ORDER BY task_id",
                    (str(Path(repo_path).resolve()),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT state_json FROM tasks ORDER BY task_id"
                ).fetchall()
        finally:
            conn.close()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                data = json.loads(str(row["state_json"]))
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict) and data.get("task_id"):
                results.append(data)
        return results

    def migrate_legacy_state_dir(
        self, legacy_dir: Path, *, repo_path: str | Path | None = None,
        fence_scope: str | None = None, fence_owner_id: str | None = None, now: float | None = None,
    ) -> int:
        """One-time read-only import of legacy ``*/state.json`` files (never deletes sources)."""
        if not legacy_dir.is_dir():
            return 0
        imported = 0
        ts = time.time()
        conn = self._connect()
        try:
            for src in sorted(legacy_dir.glob("*/state.json")):
                src_key = str(src.resolve())
                already = conn.execute(
                    "SELECT 1 FROM migrations WHERE source_path = ?",
                    (src_key,),
                ).fetchone()
                if already is not None:
                    continue
                try:
                    raw = json.loads(src.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(raw, dict) or not raw.get("task_id"):
                    continue
                task_id = str(raw["task_id"])
                repo_str = str(Path(repo_path).resolve()) if repo_path is not None else str(raw.get("repo_root") or "")
                conn.execute("BEGIN IMMEDIATE")
                self._check_fence(conn, fence_scope, fence_owner_id, now)  # // CHANGED
                existing = conn.execute(
                    "SELECT 1 FROM tasks WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if existing is None:
                    conn.execute(
                        "INSERT INTO tasks (task_id, repo_path, state_json, updated_at) "
                        "VALUES (?, ?, ?, ?)",
                        (task_id, repo_str, json.dumps(raw, ensure_ascii=False, separators=(",", ":")), ts),
                    )
                    imported += 1
                conn.execute(
                    "INSERT OR REPLACE INTO migrations (source_path, imported_at) VALUES (?, ?)",
                    (src_key, ts),
                )
                conn.execute("COMMIT")
        except sqlite3.OperationalError as exc:  # // CHANGED
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            raise LeaseContentionError(
                str(self.db_path), owner_id="sqlite-busy", host_pid=0, expires_at=0.0,
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return imported

    # --- single-use authorization nonces -------------------------------
    def is_nonce_consumed(self, nonce: str) -> bool:
        """Return True if ``nonce`` was already consumed."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM used_nonces WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    def consume_nonce(self, nonce: str) -> bool:
        """Atomically mark ``nonce`` as consumed; returns False if already consumed."""
        ts = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "INSERT OR IGNORE INTO used_nonces (nonce, consumed_at) VALUES (?, ?)",
                (nonce, ts),
            )
            conn.execute("COMMIT")
            return cur.rowcount > 0
        except sqlite3.OperationalError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise LeaseContentionError(
                "used_nonces",
                owner_id="sqlite-busy",
                host_pid=0,
                expires_at=0.0,
            ) from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
