#!/usr/bin/env python3
"""Detached stdlib-only background self-updater for RigLock.

IMPORTANT: This module MUST remain strictly stdlib-only (no `from riglock import ...`).
It is copied to `<RIGLOCK_HOME>/run/selfupdate-<ver>.py` before execution so it can
safely replace the RigLock install directory after the parent CLI exits.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.error import URLError
from urllib.request import Request, urlopen

CACHE_TTL_SECONDS = 24 * 3600
CHECK_TIMEOUT_SECONDS = 1.5
DOWNLOAD_TIMEOUT_SECONDS = 30.0
PARENT_WAIT_TIMEOUT_SECONDS = 600.0
NPM_PACKAGE = "@wilson1030/riglock"
NPM_LATEST_URL = "https://registry.npmjs.org/@wilson1030/riglock/latest"
GITHUB_LATEST_URL = "https://api.github.com/repos/Wilson1030/RigLock/releases/latest"
GITHUB_RELEASE_BASE = "https://github.com/Wilson1030/RigLock/releases/download"
MANAGED_MARKER = ".riglock-managed-install"
MANAGED_MARKER_VALUE = "riglock-installer-v1"
_SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def _riglock_home() -> Path:
    override = os.environ.get("RIGLOCK_HOME", "").strip()
    return Path(override).expanduser() if override else (Path.home() / ".riglock")


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


_REPLACE_RETRY_ATTEMPTS = 5
_REPLACE_RETRY_BASE_DELAY_SECONDS = 0.05


def _replace_with_retry(src: str, dst: Path) -> None:
    """os.replace with a brief backoff retry for transient Windows AV/handle contention."""
    for attempt in range(_REPLACE_RETRY_ATTEMPTS):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= _REPLACE_RETRY_ATTEMPTS:
                raise
            time.sleep(_REPLACE_RETRY_BASE_DELAY_SECONDS * (attempt + 1))


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        _replace_with_retry(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    if not isinstance(version, str):
        return None
    m = _SEMVER_RE.match(version.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _classify_tier(current: str, latest: str) -> str:
    cur = _parse_semver(current)
    lat = _parse_semver(latest)
    if cur is None or lat is None or lat <= cur:
        return "none"
    if cur[0] == 0 and lat[0] == 0:
        return "minor" if lat[1] == cur[1] else "major"
    return "minor" if lat[0] == cur[0] else "major"


def is_process_alive(pid: int) -> bool:
    """Safely check if PID is alive. NEVER uses os.kill(pid, 0) on Windows!"""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x00100000, False, int(pid))
        if not handle:
            return int(kernel32.GetLastError()) == 5
        try:
            return int(kernel32.WaitForSingleObject(handle, 0)) == 0x00000102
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


def wait_for_parent_exit(pid: int, timeout: float = PARENT_WAIT_TIMEOUT_SECONDS) -> bool:
    """Wait until parent process exits or timeout elapses. Returns True if exited."""
    if pid <= 0:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not is_process_alive(pid):
            return True
        time.sleep(0.1)
    return not is_process_alive(pid)


def _try_os_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _release_os_lock(fd: int) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


@contextmanager
def acquire_lock(lock_path: Path) -> Iterator[bool]:
    """Acquire non-blocking OS advisory lock (msvcrt.locking / fcntl.flock)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    acquired = False
    try:
        fh.seek(0)
        if fh.tell() == 0:
            fh.write(b"0")
            fh.flush()
        fh.seek(0)
        acquired = _try_os_lock(fh.fileno())
        yield acquired
    finally:
        if acquired:
            fh.seek(0)
            _release_os_lock(fh.fileno())
        fh.close()


def _http_get_bytes(url: str, timeout: float = CHECK_TIMEOUT_SECONDS, user_agent: str = "riglock/selfupdate") -> bytes:
    req = Request(url, headers={"Accept": "application/json", "User-Agent": user_agent}, method="GET")
    with urlopen(req, timeout=timeout) as resp:
        return bytes(resp.read())


def _fetch_latest_version(current_version: str) -> tuple[str | None, str, str]:
    """Return (latest_version, source, headline)."""
    ua = f"riglock/{current_version}"
    try:
        data = json.loads(_http_get_bytes(NPM_LATEST_URL, timeout=CHECK_TIMEOUT_SECONDS, user_agent=ua).decode("utf-8"))
        ver = str(data.get("version") or "").strip().lstrip("vV")
        if _parse_semver(ver) is not None:
            return (ver, "npm", "")
    except (OSError, URLError, ValueError, json.JSONDecodeError, TimeoutError):
        pass
    try:
        data = json.loads(_http_get_bytes(GITHUB_LATEST_URL, timeout=CHECK_TIMEOUT_SECONDS, user_agent=ua).decode("utf-8"))
        ver = str(data.get("tag_name") or "").strip().lstrip("vV")
        if _parse_semver(ver) is not None:
            return (ver, "github", str(data.get("name") or "").strip())
    except (OSError, URLError, ValueError, json.JSONDecodeError, TimeoutError):
        pass
    return (None, "none", "")


def _parse_sha256sums(sums_text: str, archive_name: str) -> str | None:
    for raw_line in sums_text.splitlines():
        parts = raw_line.strip().split()
        if len(parts) >= 2 and parts[1].lstrip("*") == archive_name:
            digest = parts[0].strip().lower()
            if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                return digest
    return None


def _verify_sha256(file_path: Path, expected_hex: str) -> bool:
    h = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return hmac.compare_digest(h.hexdigest().lower(), expected_hex.strip().lower())


def _validate_archive_entry(name: str) -> bool:
    if not name:
        return True
    if name.startswith(("/", "\\")) or ":" in name:
        return False
    return all(part != ".." for part in re.split(r"[\\/]", name))


def _extract_zip_safe(archive_path: Path, dest_dir: Path) -> None:
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            if not _validate_archive_entry(info.filename):
                raise ValueError(f"Unsafe zip entry path: {info.filename}")
        zf.extractall(dest_dir)


def _extract_tar_safe(archive_path: Path, dest_dir: Path) -> None:
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not _validate_archive_entry(member.name):
                raise ValueError(f"Unsafe tar entry path: {member.name}")
            if member.issym() or member.islnk():
                raise ValueError(f"Refusing symlink/hardlink in release archive: {member.name}")
        tf.extractall(dest_dir)


def _extract_archive_safe(archive_path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if archive_path.name.endswith(".zip"):
        _extract_zip_safe(archive_path, dest_dir)
    else:
        _extract_tar_safe(archive_path, dest_dir)
    children = [c for c in dest_dir.iterdir() if c.is_dir()]
    if len(children) == 1 and (children[0] / "init.py").is_file() and (children[0] / "riglock").is_dir():
        return children[0]
    return dest_dir


def _swap_dir_with_backup(payload_dir: Path, install_dir: Path, home: Path) -> str | None:
    """Swap payload_dir into install_dir, rotating old dir to home/app.prev. Returns error or None."""
    backup_dir = home / "app.prev"
    temp_backup = home / ".app.prev.tmp"
    if temp_backup.exists():
        shutil.rmtree(temp_backup, ignore_errors=True)
    if install_dir.exists():
        shutil.move(str(install_dir), str(temp_backup))
    try:
        install_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(payload_dir), str(install_dir))
    except Exception as exc:
        if install_dir.exists():
            shutil.rmtree(install_dir, ignore_errors=True)
        if temp_backup.exists():
            shutil.move(str(temp_backup), str(install_dir))
        return f"Swap failed: {exc}"
    if backup_dir.exists():
        shutil.rmtree(backup_dir, ignore_errors=True)
    if temp_backup.exists():
        shutil.move(str(temp_backup), str(backup_dir))
    return None


def _install_archive_exact(target_version: str, install_dir: Path, home: Path) -> dict[str, Any]:
    ver = target_version.strip().lstrip("vV")
    tag = f"v{ver}"
    ext = "zip" if sys.platform == "win32" else "tar.gz"
    archive_name = f"riglock-{tag}.{ext}"
    with tempfile.TemporaryDirectory(prefix="riglock-bg-") as tmp:
        stage_root = Path(tmp)
        archive_path = stage_root / archive_name
        archive_bytes = _http_get_bytes(f"{GITHUB_RELEASE_BASE}/{tag}/{archive_name}", timeout=DOWNLOAD_TIMEOUT_SECONDS)
        sums_bytes = _http_get_bytes(f"{GITHUB_RELEASE_BASE}/{tag}/SHA256SUMS.txt", timeout=DOWNLOAD_TIMEOUT_SECONDS)
        expected_sha = _parse_sha256sums(sums_bytes.decode("utf-8", errors="replace"), archive_name)
        if not expected_sha:
            return {"status": "error", "error": f"SHA256SUMS.txt missing entry for {archive_name}"}
        archive_path.write_bytes(archive_bytes)
        if not _verify_sha256(archive_path, expected_sha):
            return {"status": "error", "error": f"SHA-256 verification failed for {archive_name}"}
        payload_dir = _extract_archive_safe(archive_path, stage_root / "extract")
        if not (payload_dir / "init.py").is_file() or not (payload_dir / "riglock").is_dir():
            return {"status": "error", "error": "Verified archive missing init.py or riglock/"}
        (payload_dir / MANAGED_MARKER).write_text(MANAGED_MARKER_VALUE, encoding="utf-8")
        err = _swap_dir_with_backup(payload_dir, install_dir, home)
        if err:
            return {"status": "error", "error": err}
    return {"status": "upgraded", "install_method": "archive", "latest": ver, "backup_dir": str(home / "app.prev")}


def _install_npm_exact(target_version: str) -> dict[str, Any]:
    ver = target_version.strip().lstrip("vV")
    if _parse_semver(ver) is None:
        return {"status": "error", "error": f"Refusing non-semver npm version: {target_version}"}
    npm_bin = shutil.which("npm")
    if not npm_bin:
        return {"status": "error", "error": "npm executable not found on PATH"}
    proc = subprocess.run([npm_bin, "install", "-g", f"{NPM_PACKAGE}@{ver}"], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return {"status": "error", "error": f"npm install failed: {(proc.stderr or proc.stdout).strip()}"}
    return {"status": "upgraded", "install_method": "npm-global", "latest": ver}


def _backup_is_valid(backup_dir: Path, expected_version: str) -> bool:
    marker = backup_dir / MANAGED_MARKER
    init_py = backup_dir / "riglock" / "__init__.py"
    if not backup_dir.is_dir() or not marker.is_file() or not init_py.is_file():
        return False
    if marker.read_text(encoding="utf-8", errors="replace").strip() != MANAGED_MARKER_VALUE:
        return False
    return not expected_version or expected_version in init_py.read_text(encoding="utf-8", errors="replace")


def _restore_backup(install_dir: Path, backup_dir: Path, expected_version: str) -> bool:
    if not _backup_is_valid(backup_dir, expected_version):
        return False
    tmp_old = install_dir.parent / ".riglock-rollback-old"
    if tmp_old.exists():
        shutil.rmtree(tmp_old, ignore_errors=True)
    if install_dir.exists():
        shutil.move(str(install_dir), str(tmp_old))
    try:
        shutil.move(str(backup_dir), str(install_dir))
    except Exception:
        if tmp_old.exists() and not install_dir.exists():
            shutil.move(str(tmp_old), str(install_dir))
        return False
    if tmp_old.exists():
        shutil.rmtree(tmp_old, ignore_errors=True)
    return True


def _dispatch_notification_after_unlock(
    install_dir: Path,
    kind: str,
    *,
    current_version: str,
    latest_version: str = "",
    headline: str = "",
    reason: str = "",
    language: str = "auto",
) -> None:
    """Invoke notifier outside the advisory lock so blocking actions never hold lock."""
    try:
        env = {**os.environ, "PYTHONPATH": str(install_dir)}
        payload = json.dumps({
            "kind": kind, "current_version": current_version, "latest_version": latest_version,
            "headline": headline, "reason": reason, "language": language,
        })
        code = "import json, sys; from riglock.notifier import send_notification; send_notification(**json.loads(sys.stdin.read()))"
        subprocess.run([sys.executable, "-B", "-c", code], input=payload, env=env, capture_output=True, text=True, timeout=20, check=False)
    except Exception:
        pass


def _handle_swap_mode(args: argparse.Namespace, home: Path, install_dir: Path, journal: dict[str, Any]) -> dict[str, str] | None:
    target = args.target_version.strip().lstrip("vV")
    if not target:
        return None
    if args.method == "archive":
        restored = _restore_backup(install_dir, home / "app.prev", target)
        res = {"status": "upgraded", "install_method": "archive", "latest": target} if restored else _install_archive_exact(target, install_dir, home)
    elif args.method == "npm-global":
        res = _install_npm_exact(target)
    else:
        res = {"status": "error", "error": f"Unsupported method for swap: {args.method}"}
    journal["pending_swap"] = None
    if res.get("status") == "upgraded":
        journal.update({
            "previous_version": args.current_version, "installed_version": target,
            "last_auto_update_at": time.time(), "last_result": "swapped",
            "pending_notice": f"RigLock updated: {args.current_version} -> {target} ({args.method}).",
            "agent_notice": f"riglock_updated: {args.current_version} -> {target}",
            "major_offer": None, "failed_notice": None,
        })
        return {"kind": "major_installed", "current_version": args.current_version, "latest_version": target}
    err = str(res.get("error", "Swap failed"))
    journal["last_result"] = "error"
    journal["failed_notice"] = f"RigLock update failed; still on {args.current_version}: {err}"
    return {"kind": "update_failed", "current_version": args.current_version, "latest_version": target, "reason": err}


def _record_pin_check(journal: dict[str, Any], pinned: Any, latest: str) -> bool:
    if not isinstance(pinned, str) or not pinned.strip():
        return False
    p_tup, l_tup = _parse_semver(pinned), _parse_semver(latest)
    if p_tup is not None and l_tup is not None and l_tup > p_tup:
        journal["last_result"] = "pinned"
        return True
    return False


def _record_minor_result(journal: dict[str, Any], res: dict[str, Any], args: argparse.Namespace, latest: str, headline: str, now_ts: float) -> dict[str, str]:
    if res.get("status") == "upgraded":
        journal.update({
            "previous_version": args.current_version, "installed_version": latest,
            "last_auto_update_at": now_ts, "rollback_available": True, "last_result": "upgraded",
            "pending_notice": f"RigLock auto-updated: {args.current_version} -> {latest} ({args.method}).",
            "agent_notice": f"riglock_updated: {args.current_version} -> {latest}", "failed_notice": None,
        })
        if res.get("backup_dir"):
            journal["rollback_dir"] = res["backup_dir"]
        return {"kind": "minor_installed", "current_version": args.current_version, "latest_version": latest, "headline": headline}
    err = str(res.get("error", "Update failed"))
    journal["last_result"] = "error"
    journal["failed_notice"] = f"RigLock update failed; still on {args.current_version}: {err}"
    return {"kind": "update_failed", "current_version": args.current_version, "latest_version": latest, "reason": err}


def _handle_auto_mode(args: argparse.Namespace, home: Path, install_dir: Path, state_path: Path, state: dict[str, Any], journal: dict[str, Any]) -> dict[str, str] | None:
    if not state.get("update_check", True) or args.method in ("git-clone", "ephemeral", "unknown"):
        return None
    latest, source, headline = _fetch_latest_version(args.current_version)
    if not latest:
        return None
    now_ts = time.time()
    state_fresh = _read_json(state_path)
    state_fresh.update({"last_checked_at": now_ts, "latest_version": latest, "source": source})
    _write_json_atomic(state_path, state_fresh)

    tier = _classify_tier(args.current_version, latest)
    if tier == "none" or _record_pin_check(journal, state_fresh.get("pinned_version"), latest):
        return None
    if tier == "major" or not bool(state_fresh.get("auto_update", True)):
        journal["major_offer"] = {"version": latest, "current": args.current_version, "headline": headline, "offered_at": now_ts}
        journal["last_result"] = "offered"
        return {"kind": "major_available", "current_version": args.current_version, "latest_version": latest, "headline": headline} if tier == "major" else None
    res = _install_npm_exact(latest) if args.method == "npm-global" else _install_archive_exact(latest, install_dir, home)
    return _record_minor_result(journal, res, args, latest, headline, now_ts)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="RigLock detached background self-updater")
    parser.add_argument("--current-version", required=True)
    parser.add_argument("--install-dir", required=True)
    parser.add_argument("--method", required=True)
    parser.add_argument("--spawner-pid", type=int, default=0)
    parser.add_argument("--mode", choices=("auto", "swap"), default="auto")
    parser.add_argument("--target-version", default="")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    home = _riglock_home()
    state_path = home / "update_state.json"
    journal_path = home / "updater_journal.json"
    install_dir = Path(args.install_dir).resolve()
    pending_notif: dict[str, str] | None = None
    notify_enabled = True
    notify_lang = "auto"

    try:
        if args.spawner_pid > 0 and not wait_for_parent_exit(args.spawner_pid):
            j = _read_json(journal_path)
            j["last_result"] = "deferred"
            _write_json_atomic(journal_path, j)
            return 0
        with acquire_lock(home / "updater.lock") as locked:
            if not locked:
                return 0
            state = _read_json(state_path)
            journal = _read_json(journal_path)
            notify_enabled = bool(state.get("update_notify", True))
            notify_lang = str(state.get("notify_language", "auto"))
            pending_notif = (
                _handle_swap_mode(args, home, install_dir, journal)
                if args.mode == "swap"
                else _handle_auto_mode(args, home, install_dir, state_path, state, journal)
            )
            _write_json_atomic(journal_path, journal)
        if pending_notif and notify_enabled:
            _dispatch_notification_after_unlock(
                install_dir,
                pending_notif["kind"],
                current_version=pending_notif.get("current_version", args.current_version),
                latest_version=pending_notif.get("latest_version", ""),
                headline=pending_notif.get("headline", ""),
                reason=pending_notif.get("reason", ""),
                language=notify_lang,
            )
    except Exception as exc:
        try:
            j = _read_json(journal_path)
            j["last_result"] = "error"
            j["failed_notice"] = f"RigLock update failed; still on {args.current_version}: {exc}"
            _write_json_atomic(journal_path, j)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
