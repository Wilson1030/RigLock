"""Zero-dependency update check, tiered auto-update, rollback, and config subsystem."""

from __future__ import annotations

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
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from riglock import __version__
from riglock.notifier import parse_duration_seconds

CACHE_TTL_SECONDS = 24 * 3600
CHECK_TIMEOUT_SECONDS = 1.5
DOWNLOAD_TIMEOUT_SECONDS = 30.0
NPM_PACKAGE = "@wilson1030/riglock"
NPM_LATEST_URL = "https://registry.npmjs.org/@wilson1030/riglock/latest"
GITHUB_LATEST_URL = "https://api.github.com/repos/Wilson1030/RigLock/releases/latest"
GITHUB_RELEASE_BASE = "https://github.com/Wilson1030/RigLock/releases/download"
MANAGED_MARKER = ".riglock-managed-install"
MANAGED_MARKER_VALUE = "riglock-installer-v1"

CONFIG_KEYS: tuple[str, ...] = (
    "update_check",
    "auto_update",
    "update_notify",
    "remind_interval",
    "pinned_version",
    "notify_language",
)
DEFAULT_CONFIG: dict[str, Any] = {
    "update_check": True,
    "auto_update": True,
    "update_notify": True,
    "remind_interval": "24h",
    "pinned_version": None,
    "notify_language": "auto",
}
_NOTIFY_LANGUAGES = frozenset({"auto", "en", "zh"})
_BOOL_CONFIG_KEYS = frozenset({"update_check", "auto_update", "update_notify"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})
_NULLISH = frozenset({"", "none", "null", "nil"})
_SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")

_JOURNAL_KEYS = (
    "last_attempt_at",
    "last_auto_update_at",
    "previous_version",
    "installed_version",
    "pending_notice",
    "agent_notice",
    "major_offer",
    "failed_notice",
    "rollback_available",
    "rollback_dir",
    "last_result",
    "last_remind_at",
    "pending_swap",
)


def _riglock_home() -> Path:
    home_override = os.environ.get("RIGLOCK_HOME", "").strip()
    return Path(home_override).expanduser() if home_override else (Path.home() / ".riglock")


def update_state_path() -> Path:
    """Return path to update_state.json, honoring RIGLOCK_HOME for isolation."""
    return _riglock_home() / "update_state.json"


def updater_journal_path() -> Path:
    """Return path to updater_journal.json, honoring RIGLOCK_HOME for isolation."""
    return _riglock_home() / "updater_journal.json"


def updater_lock_path() -> Path:
    """Return path to updater.lock, honoring RIGLOCK_HOME for isolation."""
    return _riglock_home() / "updater.lock"


def parse_semver(version: str) -> tuple[int, int, int] | None:
    """Parse MAJOR.MINOR.PATCH (optional leading 'v' and trailing prerelease/build)."""
    if not isinstance(version, str):
        return None
    m = _SEMVER_RE.match(version.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_newer_version(latest: str, current: str) -> bool:
    """Return True iff both versions parse as semver and latest > current."""
    lat = parse_semver(latest)
    cur = parse_semver(current)
    if lat is None or cur is None:
        return False
    return lat > cur


def classify_update_tier(current: str, latest: str) -> str:
    """Classify update tier: 'none', 'minor' (silent eligible), or 'major' (consent required).

    Pre-1.0 rule: patch within same 0.N.* line is 'minor'; cross-0.N is 'major'.
    Post-1.0 rule: minor/patch within same M.* line is 'minor'; cross-M is 'major'.
    """
    cur = parse_semver(current)
    lat = parse_semver(latest)
    if cur is None or lat is None or lat <= cur:
        return "none"
    if cur[0] == 0 and lat[0] == 0:
        return "minor" if lat[1] == cur[1] else "major"
    return "minor" if lat[0] == cur[0] else "major"


def is_pinned_blocking(latest: str, pinned_version: str | None) -> bool:
    """Return True iff pinned_version is valid semver and latest > pinned_version."""
    if not isinstance(pinned_version, str) or not pinned_version.strip():
        return False
    p_tup = parse_semver(pinned_version)
    l_tup = parse_semver(latest)
    if p_tup is None or l_tup is None:
        return False
    return l_tup > p_tup


def _env_truthy(env: Mapping[str, str], key: str) -> bool:
    return env.get(key, "").strip().lower() in _TRUTHY


def is_ci_env(env: Mapping[str, str] | None = None) -> bool:
    """Return True when running inside CI, GitHub Actions, or pytest."""
    e = os.environ if env is None else env
    return (
        _env_truthy(e, "CI")
        or _env_truthy(e, "GITHUB_ACTIONS")
        or bool(e.get("PYTEST_CURRENT_TEST", "").strip())
    )


def is_network_blocked(*, offline: bool = False, env: Mapping[str, str] | None = None) -> bool:
    """Enforce zero-network overrides for offline flags, env vars, and CI."""
    e = os.environ if env is None else env
    return offline or _env_truthy(e, "RIGLOCK_NO_UPDATE_CHECK") or is_ci_env(e)


def parse_bool_value(value: bool | str) -> bool:
    """Parse a boolean configuration value strictly."""
    if isinstance(value, bool):
        return value
    norm = str(value).strip().lower()
    if norm in _TRUTHY:
        return True
    if norm in _FALSY:
        return False
    raise ValueError(f"Invalid boolean value '{value}' (expected true or false)")


def parse_config_value(key: str, value: Any) -> Any:
    """Validate and normalize a typed config value."""
    if key not in CONFIG_KEYS:
        raise ValueError(f"Unknown config key '{key}' (expected one of: {', '.join(CONFIG_KEYS)})")
    if key in _BOOL_CONFIG_KEYS:
        return parse_bool_value(value)
    if key == "remind_interval":
        # Validate positive duration string (preserve canonical trimmed lowercase form)
        parse_duration_seconds(value)
        raw = str(value).strip().lower()
        return f"{raw}s" if raw.isdigit() else raw
    if key == "pinned_version":
        if value is None or str(value).strip().lower() in _NULLISH:
            return None
        ver = str(value).strip().lstrip("vV")
        if parse_semver(ver) is None:
            raise ValueError(f"Invalid pinned_version '{value}' (expected semver like '0.3.0' or null)")
        return ver
    if key == "notify_language":
        norm = str(value).strip().lower()
        if norm not in _NOTIFY_LANGUAGES:
            raise ValueError(
                f"Invalid notify_language '{value}' (expected one of: auto, en, zh)"
            )
        return norm
    raise ValueError(f"Unknown config key '{key}'")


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


def _write_json_atomic(path: Path, payload: dict[str, Any], prefix: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(path.parent))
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
    return path


def load_update_state() -> dict[str, Any]:
    """Load update_state.json safely, filling in defaults for missing keys."""
    state: dict[str, Any] = dict(DEFAULT_CONFIG)
    path = update_state_path()
    if not path.is_file():
        return state
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return state
    if not isinstance(raw, dict):
        return state
    for key in CONFIG_KEYS:
        if key in raw:
            try:
                state[key] = parse_config_value(key, raw[key])
            except ValueError:
                pass
    for opt in ("last_checked_at", "latest_version", "source"):
        if opt in raw:
            state[opt] = raw[opt]
    return state


def save_update_state(state: dict[str, Any]) -> Path:
    """Atomically write update_state.json."""
    return _write_json_atomic(update_state_path(), state, prefix=".update_state.")


def load_journal() -> dict[str, Any]:
    """Load updater_journal.json safely (machine state only)."""
    path = updater_journal_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {k: raw[k] for k in _JOURNAL_KEYS if k in raw}


def save_journal(journal: dict[str, Any]) -> Path:
    """Atomically write updater_journal.json."""
    return _write_json_atomic(updater_journal_path(), journal, prefix=".updater_journal.")


def get_config() -> dict[str, Any]:
    """Return the persisted typed updater configuration."""
    state = load_update_state()
    return {k: state.get(k, DEFAULT_CONFIG[k]) for k in CONFIG_KEYS}


def set_config(key: str, value: Any) -> dict[str, Any]:
    """Validate, update, and persist a single typed config key."""
    parsed = parse_config_value(key, value)
    state = load_update_state()
    state[key] = parsed
    save_update_state(state)
    return {k: state.get(k, DEFAULT_CONFIG[k]) for k in CONFIG_KEYS}


def format_config_value(value: Any) -> str:
    """Format a config value for plain-text CLI display."""
    if isinstance(value, bool):
        return str(value).lower()
    if value is None:
        return "null"
    return str(value)


def get_last_auto_update_display() -> str | None:
    """Return formatted UTC timestamp string for last auto-update, or None."""
    journal = load_journal()
    ts = journal.get("last_auto_update_at")
    if not isinstance(ts, (int, float)):
        return None
    try:
        dt = datetime.fromtimestamp(float(ts), tz=timezone.utc)
        prev = journal.get("previous_version")
        inst = journal.get("installed_version")
        if prev and inst:
            return f"last updated {dt.strftime('%Y-%m-%d %H:%M UTC')} ({prev} -> {inst})"
        return f"last updated {dt.strftime('%Y-%m-%d %H:%M UTC')}"
    except (OSError, OverflowError, ValueError):
        return None


def is_auto_update_blocked(
    *,
    offline: bool = False,
    json_output: bool = False,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when auto-update must NOT execute."""
    e = os.environ if env is None else env
    if offline or json_output or dry_run or is_ci_env(e):
        return True
    if _env_truthy(e, "RIGLOCK_NO_AUTO_UPDATE"):
        return True
    return not bool(get_config()["auto_update"])


@contextmanager
def acquire_updater_lock(lock_path: Path | None = None) -> Iterator[bool]:
    """Acquire non-blocking OS advisory lock (msvcrt.locking on Windows, fcntl.flock on POSIX)."""
    target = lock_path or updater_lock_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    fh = open(target, "a+b")
    acquired = False
    try:
        fh.seek(0)
        if fh.tell() == 0:
            fh.write(b"0")
            fh.flush()
        fh.seek(0)
        if sys.platform == "win32":
            import msvcrt

            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                acquired = True
            except OSError:
                acquired = False
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except (BlockingIOError, OSError):
                acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                fh.seek(0)
                if sys.platform == "win32":
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def _http_get_bytes(url: str, timeout: float = CHECK_TIMEOUT_SECONDS) -> bytes:
    req = Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": f"riglock/{__version__}",
        },
        method="GET",
    )
    with urlopen(req, timeout=timeout) as resp:
        data: bytes = resp.read()
        return data


def fetch_latest_version(*, timeout: float = CHECK_TIMEOUT_SECONDS) -> tuple[str | None, str]:
    """Read-only latest version lookup (npm first, GitHub Release API fallback). Zero telemetry."""
    try:
        data = json.loads(_http_get_bytes(NPM_LATEST_URL, timeout=timeout).decode("utf-8"))
        ver = str(data.get("version") or "").strip().lstrip("vV")
        if parse_semver(ver) is not None:
            return (ver, "npm")
    except (OSError, URLError, ValueError, json.JSONDecodeError, TimeoutError):
        pass
    try:
        data = json.loads(_http_get_bytes(GITHUB_LATEST_URL, timeout=timeout).decode("utf-8"))
        ver = str(data.get("tag_name") or "").strip().lstrip("vV")
        if parse_semver(ver) is not None:
            return (ver, "github")
    except (OSError, URLError, ValueError, json.JSONDecodeError, TimeoutError):
        pass
    return (None, "none")


def check_for_update(
    *,
    current_version: str = __version__,
    offline: bool = False,
    force: bool = False,
    timeout: float = CHECK_TIMEOUT_SECONDS,
    now: float | None = None,
) -> dict[str, Any]:
    """Check whether a newer RigLock release is available (24h cache, strict offline/CI guards)."""
    state = load_update_state()
    if not state.get("update_check", True) and not force:
        return {
            "status": "disabled",
            "current": current_version,
            "latest": None,
            "update_available": False,
            "tier": "none",
            "source": "disabled",
            "cached": False,
        }

    now_ts = time.time() if now is None else now
    last_checked = state.get("last_checked_at")
    cached_latest = state.get("latest_version")
    cached_source = str(state.get("source") or "cache")

    if (
        not force
        and isinstance(cached_latest, str)
        and parse_semver(cached_latest) is not None
        and isinstance(last_checked, (int, float))
        and 0 <= (now_ts - float(last_checked)) < CACHE_TTL_SECONDS
    ):
        avail = is_newer_version(cached_latest, current_version)
        return {
            "status": "ok",
            "current": current_version,
            "latest": cached_latest,
            "update_available": avail,
            "tier": classify_update_tier(current_version, cached_latest) if avail else "none",
            "source": cached_source,
            "cached": True,
        }

    if is_network_blocked(offline=offline):
        if isinstance(cached_latest, str) and parse_semver(cached_latest) is not None and not offline:
            avail = is_newer_version(cached_latest, current_version)
            return {
                "status": "skipped",
                "current": current_version,
                "latest": cached_latest,
                "update_available": avail,
                "tier": classify_update_tier(current_version, cached_latest) if avail else "none",
                "source": cached_source,
                "cached": True,
            }
        return {
            "status": "skipped",
            "current": current_version,
            "latest": None,
            "update_available": False,
            "tier": "none",
            "source": "offline",
            "cached": False,
        }

    latest, source = fetch_latest_version(timeout=timeout)
    if latest is None:
        avail = bool(isinstance(cached_latest, str) and is_newer_version(cached_latest, current_version))
        return {
            "status": "error",
            "current": current_version,
            "latest": cached_latest if isinstance(cached_latest, str) else None,
            "update_available": avail,
            "tier": classify_update_tier(current_version, cached_latest) if (avail and isinstance(cached_latest, str)) else "none",
            "source": "none",
            "cached": bool(cached_latest),
        }

    state["last_checked_at"] = now_ts
    state["latest_version"] = latest
    state["source"] = source
    try:
        save_update_state(state)
    except OSError:
        pass

    avail = is_newer_version(latest, current_version)
    return {
        "status": "ok",
        "current": current_version,
        "latest": latest,
        "update_available": avail,
        "tier": classify_update_tier(current_version, latest) if avail else "none",
        "source": source,
        "cached": False,
    }


def detect_install_method(package_root: Path | None = None) -> str:
    """Detect how RigLock is installed: 'git-clone', 'ephemeral', 'npm-global', or 'archive'."""
    root = (package_root or Path(__file__).resolve().parent.parent).resolve()
    if (root / ".git").exists():
        return "git-clone"
    if (root / MANAGED_MARKER).is_file():
        return "archive"
    parts = [p.lower() for p in root.parts]
    # MUST check ephemeral npx caches BEFORE npm-global!
    if any(tok in parts for tok in ("_npx", "npm-cache", "_cacache")):
        return "ephemeral"
    if "node_modules" in parts and ("@wilson1030" in parts or root.name.lower() == "riglock"):
        return "npm-global"
    if (root / "init.py").is_file() and (root / "riglock").is_dir():
        return "archive"
    return "unknown"


def parse_sha256sums(sums_text: str, archive_name: str) -> str | None:
    """Extract the expected lowercase SHA-256 hex digest for archive_name from SHA256SUMS.txt."""
    for raw_line in sums_text.splitlines():
        parts = raw_line.strip().split()
        if len(parts) >= 2 and parts[1].lstrip("*") == archive_name:
            digest = parts[0].strip().lower()
            if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                return digest
    return None


def verify_sha256(file_path: Path, expected_hex: str) -> bool:
    """Verify file_path SHA-256 digest using constant-time comparison."""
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
    parts = re.split(r"[\\/]", name)
    return all(part != ".." for part in parts)


def _extract_archive_safe(archive_path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if archive_path.name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if not _validate_archive_entry(info.filename):
                    raise ValueError(f"Unsafe zip entry path: {info.filename}")
            zf.extractall(dest_dir)
    else:
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not _validate_archive_entry(member.name):
                    raise ValueError(f"Unsafe tar entry path: {member.name}")
                if member.issym() or member.islnk():
                    raise ValueError(f"Refusing symlink/hardlink in release archive: {member.name}")
            tf.extractall(dest_dir)
    children = [c for c in dest_dir.iterdir() if c.is_dir()]
    if len(children) == 1 and (children[0] / "init.py").is_file() and (children[0] / "riglock").is_dir():
        return children[0]
    return dest_dir


def upgrade_from_archive(
    latest_version: str,
    install_dir: Path,
    *,
    timeout: float = DOWNLOAD_TIMEOUT_SECONDS,
    fetcher: Callable[[str, float], bytes] | None = None,
    previous_version: str = __version__,
) -> dict[str, Any]:
    """Download exact tag archive + SHA256SUMS.txt, verify strictly, swap atomically, keep app.prev."""
    ver = latest_version.strip().lstrip("vV")
    tag = f"v{ver}"
    ext = "zip" if sys.platform == "win32" else "tar.gz"
    archive_name = f"riglock-{tag}.{ext}"
    archive_url = f"{GITHUB_RELEASE_BASE}/{tag}/{archive_name}"
    sums_url = f"{GITHUB_RELEASE_BASE}/{tag}/SHA256SUMS.txt"
    get_bytes = fetcher or _http_get_bytes

    target = install_dir.resolve()
    home = _riglock_home()
    backup_dir = home / "app.prev"

    with tempfile.TemporaryDirectory(prefix="riglock-upgrade-") as tmp:
        stage_root = Path(tmp)
        archive_path = stage_root / archive_name
        try:
            archive_bytes = get_bytes(archive_url, timeout)
            sums_bytes = get_bytes(sums_url, timeout)
        except Exception as exc:
            return {"status": "error", "error": f"Failed to download release archive or checksums: {exc}"}

        expected_sha = parse_sha256sums(sums_bytes.decode("utf-8", errors="replace"), archive_name)
        if not expected_sha:
            return {"status": "error", "error": f"SHA256SUMS.txt missing valid SHA-256 entry for {archive_name}"}

        archive_path.write_bytes(archive_bytes)
        if not verify_sha256(archive_path, expected_sha):
            return {"status": "error", "error": f"SHA-256 verification failed for {archive_name}"}

        try:
            payload_dir = _extract_archive_safe(archive_path, stage_root / "extract")
        except Exception as exc:
            return {"status": "error", "error": f"Failed to extract verified archive: {exc}"}

        if not (payload_dir / "init.py").is_file() or not (payload_dir / "riglock").is_dir():
            return {"status": "error", "error": "Verified release archive is missing init.py or riglock/"}

        (payload_dir / MANAGED_MARKER).write_text(MANAGED_MARKER_VALUE, encoding="utf-8")

        home.mkdir(parents=True, exist_ok=True)
        temp_backup = home / ".app.prev.tmp"
        if temp_backup.exists():
            shutil.rmtree(temp_backup, ignore_errors=True)
        try:
            if target.exists():
                shutil.move(str(target), str(temp_backup))
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(payload_dir), str(target))
        except Exception as exc:
            try:
                if target.exists():
                    shutil.rmtree(target, ignore_errors=True)
                if temp_backup.exists():
                    shutil.move(str(temp_backup), str(target))
            except Exception:
                pass
            return {"status": "error", "error": f"Failed to replace install directory atomically: {exc}"}

        try:
            if backup_dir.exists():
                shutil.rmtree(backup_dir, ignore_errors=True)
            if temp_backup.exists():
                shutil.move(str(temp_backup), str(backup_dir))
        except OSError:
            pass

    try:
        journal = load_journal()
        journal["previous_version"] = previous_version
        journal["installed_version"] = ver
        journal["last_auto_update_at"] = time.time()
        journal["rollback_available"] = backup_dir.is_dir()
        journal["rollback_dir"] = str(backup_dir)
        journal["last_result"] = "upgraded"
        journal["failed_notice"] = None
        save_journal(journal)
    except OSError:
        pass

    return {
        "status": "upgraded",
        "install_method": "archive",
        "latest": ver,
        "sha256": expected_sha,
        "install_dir": str(target),
        "backup_dir": str(backup_dir),
    }


def upgrade_via_npm(version: str) -> dict[str, Any]:
    """Upgrade globally installed @wilson1030/riglock to an EXACT semver (never 'latest')."""
    ver = version.strip().lstrip("vV")
    if parse_semver(ver) is None:
        return {
            "status": "error",
            "error": f"Refusing non-exact npm version '{version}' (exact semver required)",
        }
    npm_bin = shutil.which("npm")
    if not npm_bin:
        return {"status": "error", "error": "npm executable not found on PATH"}
    proc = subprocess.run(
        [npm_bin, "install", "-g", f"{NPM_PACKAGE}@{ver}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return {"status": "error", "error": f"npm upgrade failed: {detail}"}
    return {
        "status": "upgraded",
        "install_method": "npm-global",
        "latest": ver,
        "package": f"{NPM_PACKAGE}@{ver}",
    }


def install_version(
    version: str,
    *,
    package_root: Path | None = None,
    install_method: str | None = None,
    previous_version: str = __version__,
) -> dict[str, Any]:
    """Unified exact-version install primitive for both archive and npm-global installs."""
    ver = version.strip().lstrip("vV")
    if parse_semver(ver) is None:
        return {"status": "error", "error": f"Invalid target version '{version}'"}
    root = (package_root or Path(__file__).resolve().parent.parent).resolve()
    method = install_method or detect_install_method(root)
    if method == "git-clone":
        return {
            "status": "git_clone",
            "install_method": method,
            "message": f"Detected git-clone install. Refusing to mutate working tree. Run: git pull",
        }
    if method == "ephemeral":
        return {
            "status": "ephemeral",
            "install_method": method,
            "message": f"Detected ephemeral npx install. Install globally or run: npx {NPM_PACKAGE}@{ver}",
        }
    if method == "npm-global":
        return upgrade_via_npm(ver)
    if method == "archive":
        return upgrade_from_archive(ver, root, previous_version=previous_version)
    return {
        "status": "error",
        "install_method": method,
        "error": f"Unknown install method '{method}'. Upgrade manually via npm or GitHub Releases.",
    }


def _copy_selfupdate_runner(current_version: str) -> Path:
    src = Path(__file__).resolve().parent / "selfupdate.py"
    run_dir = _riglock_home() / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    dst = run_dir / f"selfupdate-{current_version.lstrip('vV')}.py"
    shutil.copy2(src, dst)
    return dst


def spawn_background_updater(
    *,
    current_version: str = __version__,
    install_dir: Path | None = None,
    method: str | None = None,
    mode: str = "auto",
    target_version: str = "",
) -> bool:
    """Spawn detached stdlib-only selfupdate.py outside the install dir (zero pipe inheritance)."""
    root = (install_dir or Path(__file__).resolve().parent.parent).resolve()
    inst_method = method or detect_install_method(root)
    if inst_method in ("git-clone", "ephemeral", "unknown"):
        return False

    try:
        runner = _copy_selfupdate_runner(current_version)
    except OSError:
        return False

    run_dir = runner.parent
    cmd = [
        sys.executable,
        "-B",
        "-E",
        "-s",
        str(runner),
        "--current-version",
        current_version,
        "--install-dir",
        str(root),
        "--method",
        inst_method,
        "--spawner-pid",
        str(os.getpid()),
        "--mode",
        mode,
    ]
    if target_version:
        cmd.extend(["--target-version", target_version])

    child_env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("PYTHON")
    }
    child_env["RIGLOCK_HOME"] = str(_riglock_home())

    popen_kwargs: dict[str, Any] = {
        "cwd": str(run_dir),
        "env": child_env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform == "win32":
        DETACHED_PROCESS = 0x00000008
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        CREATE_NO_WINDOW = 0x08000000
        CREATE_BREAKAWAY_FROM_JOB = 0x01000000
        base_flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        try:
            subprocess.Popen(cmd, creationflags=base_flags | CREATE_BREAKAWAY_FROM_JOB, **popen_kwargs)
            return True
        except OSError:
            try:
                subprocess.Popen(cmd, creationflags=base_flags, **popen_kwargs)
                return True
            except OSError:
                return False
    else:
        try:
            subprocess.Popen(cmd, start_new_session=True, **popen_kwargs)
            return True
        except OSError:
            return False


def schedule_rollback(
    target_version: str | None = None,
    *,
    current_version: str = __version__,
    package_root: Path | None = None,
    install_method: str | None = None,
    spawn: bool = True,
) -> dict[str, Any]:
    """Schedule rollback to previous_version (or explicit target_version) and prevent auto-re-upgrade."""
    root = (package_root or Path(__file__).resolve().parent.parent).resolve()
    method = install_method or detect_install_method(root)
    journal = load_journal()
    target = (target_version or str(journal.get("previous_version") or "")).strip().lstrip("vV")

    if not target or parse_semver(target) is None:
        return {
            "status": "error",
            "error": "No previous version recorded. Specify one explicitly, e.g. `riglock upgrade --self --rollback 0.2.3`.",
        }
    if parse_semver(target) == parse_semver(current_version):
        return {
            "status": "error",
            "error": f"Already running version {current_version}.",
        }
    if method in ("git-clone", "ephemeral", "unknown"):
        return {
            "status": "error",
            "error": f"Rollback is not supported for install method '{method}'.",
        }

    # Prevent auto-updater from silently re-upgrading past the rolled-back version
    t_tup = parse_semver(target)
    if t_tup is not None and t_tup <= (0, 2, 3):
        # Legacy <=0.2.3 clients ignore pinned_version; must disable auto_update
        set_config("auto_update", False)
    else:
        set_config("pinned_version", target)

    journal["pending_swap"] = {"from": current_version, "to": target, "requested_at": time.time()}
    journal["last_result"] = "rollback_scheduled"
    save_journal(journal)

    spawned = False
    if spawn:
        spawned = spawn_background_updater(
            current_version=current_version,
            install_dir=root,
            method=method,
            mode="swap",
            target_version=target,
        )

    pin_note = (
        "auto_update set to false (legacy target <= 0.2.3)"
        if (t_tup is not None and t_tup <= (0, 2, 3))
        else f"pinned_version set to {target} (clear with: riglock config set pinned_version null)"
    )
    return {
        "status": "rollback_scheduled",
        "from": current_version,
        "to": target,
        "install_method": method,
        "spawned": spawned,
        "message": f"Rollback {current_version} -> {target} scheduled; takes effect on next invocation ({pin_note}).",
    }


def run_self_upgrade(
    *,
    check_only: bool = False,
    yes: bool = False,
    offline: bool = False,
    cached: bool = False,
    accept_major: str | None = None,
    from_protocol: str | None = None,
    current_version: str = __version__,
    package_root: Path | None = None,
    install_method: str | None = None,
) -> dict[str, Any]:
    """Check for updates and upgrade safely according to tier rules and install method."""
    root = (package_root or Path(__file__).resolve().parent.parent).resolve()
    method = install_method or detect_install_method(root)
    journal = load_journal()

    # Protocol handler MUST NEVER trust URI version args; only honors journal major_offer!
    if from_protocol is not None:
        offer = journal.get("major_offer")
        offered_ver = str(offer.get("version") or "").strip().lstrip("vV") if isinstance(offer, dict) else ""
        if not offered_ver or parse_semver(offered_ver) is None:
            return {
                "status": "error",
                "install_method": method,
                "error": "No valid major update offer found in updater journal.",
            }
        accept_major = offered_ver

    info = check_for_update(current_version=current_version, offline=offline, force=not (offline or cached))
    info["install_method"] = method

    if check_only:
        return info

    latest = info.get("latest")
    if not info.get("update_available") or not latest:
        return {**info, "status": "up_to_date" if info.get("status") == "ok" else info.get("status", "skipped")}

    if method == "git-clone":
        return {
            **info,
            "status": "git_clone",
            "message": f"Detected git-clone install ({current_version} -> {latest}). Refusing to mutate working tree. Run: git pull",
        }
    if method == "ephemeral":
        return {
            **info,
            "status": "ephemeral",
            "message": f"Detected ephemeral npx install ({current_version} -> {latest}). Run: npx {NPM_PACKAGE}@{latest}",
        }

    # Tier gate: major / cross-0.N NEVER installs silently or with generic --yes
    tier = classify_update_tier(current_version, str(latest))
    if tier == "major":
        accepted = (accept_major or "").strip().lstrip("vV")
        if not accepted or parse_semver(accepted) != parse_semver(str(latest)):
            return {
                **info,
                "status": "major_consent_required",
                "tier": "major",
                "message": (
                    f"Major update available: {current_version} -> {latest}. "
                    f"Pass --accept-major {latest} to install."
                ),
            }

    res = install_version(str(latest), package_root=root, install_method=method, previous_version=current_version)
    if res.get("status") == "upgraded":
        journal = load_journal()
        journal["previous_version"] = current_version
        journal["installed_version"] = str(latest)
        journal["last_auto_update_at"] = time.time()
        journal["major_offer"] = None
        journal["failed_notice"] = None
        journal["pending_notice"] = None
        journal["agent_notice"] = f"riglock_updated: {current_version} -> {latest}"
        save_journal(journal)
    return {**info, **res}


def format_update_box(current: str, latest: str, method: str) -> str:
    """Format a restrained stderr update notice box."""
    if method == "git-clone":
        action = "Run: git pull"
    elif method == "ephemeral":
        action = f"Run: npx {NPM_PACKAGE}@{latest}"
    else:
        action = "Run: riglock upgrade --self"
    lines = [
        f"Update available: {current} -> {latest} ({method})",
        f"{action}  |  Disable auto-update: riglock config set auto_update false",
    ]
    width = max(len(line) for line in lines)
    top = "+" + "-" * (width + 2) + "+"
    body = [f"| {line.ljust(width)} |" for line in lines]
    return "\n".join([top, *body, top])


def maybe_notify_update(
    *,
    current_version: str = __version__,
    offline: bool = False,
    json_output: bool = False,
    interactive_tty: bool | None = None,
    stream: Any = None,
    dry_run: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Emit stderr-only pending/agent notices and optionally spawn detached updater.

    STRICT INVARIANTS:
    - ZERO inline network calls on ANY path (especially non-TTY agent calls).
    - ZERO writes to stdout or JSON payloads.
    - Never crashes parent CLI.
    """
    out_stream = sys.stderr if stream is None else stream
    is_tty = bool(out_stream.isatty()) if interactive_tty is None else interactive_tty
    now_ts = time.time() if now is None else now
    notified = False
    update_available = False

    try:
        journal = load_journal()
        journal_dirty = False
        cfg = get_config()
        state = load_update_state()

        # 1. Surface pending / failed / agent notices (stderr only!)
        if not json_output:
            if is_tty:
                if journal.get("pending_notice"):
                    out_stream.write(f"{journal['pending_notice']}\n")
                    out_stream.flush()
                    journal["pending_notice"] = None
                    journal_dirty = True
                    notified = True
                if journal.get("failed_notice"):
                    out_stream.write(f"{journal['failed_notice']}\n")
                    out_stream.flush()
                    journal["failed_notice"] = None
                    journal_dirty = True
                    notified = True
            else:
                # Non-TTY agent path: emit riglock_updated once to stderr (NEVER stdout/JSON)
                if journal.get("agent_notice"):
                    out_stream.write(f"{journal['agent_notice']}\n")
                    out_stream.flush()
                    journal["agent_notice"] = None
                    journal_dirty = True
                    notified = True

        if journal_dirty:
            save_journal(journal)

        # 2. On TTY, show persistent one-line reminder if cached update is newer
        cached_latest = state.get("latest_version")
        if (
            is_tty
            and not json_output
            and not offline
            and not dry_run
            and cfg.get("update_notify", True)
            and isinstance(cached_latest, str)
            and is_newer_version(cached_latest, current_version)
        ):
            update_available = True
            method = detect_install_method()
            out_stream.write(format_update_box(current_version, cached_latest, method) + "\n")
            out_stream.flush()
            notified = True

        # 3. Claim 24h window and spawn detached background updater (ZERO inline network!)
        spawned = False
        if (
            not offline
            and not dry_run
            and not is_ci_env()
            and not _env_truthy(os.environ, "RIGLOCK_NO_UPDATE_CHECK")
            and cfg.get("update_check", True)
        ):
            method = detect_install_method()
            if method in ("npm-global", "archive"):
                last_attempt = journal.get("last_attempt_at")
                window_fresh = (
                    isinstance(last_attempt, (int, float))
                    and 0 <= (now_ts - float(last_attempt)) < CACHE_TTL_SECONDS
                )
                if not window_fresh:
                    with acquire_updater_lock() as locked:
                        if locked:
                            j_fresh = load_journal()
                            j_last = j_fresh.get("last_attempt_at")
                            still_fresh = (
                                isinstance(j_last, (int, float))
                                and 0 <= (now_ts - float(j_last)) < CACHE_TTL_SECONDS
                            )
                            if not still_fresh:
                                j_fresh["last_attempt_at"] = now_ts
                                save_journal(j_fresh)
                                should_spawn = True
                            else:
                                should_spawn = False
                        else:
                            should_spawn = False
                    if should_spawn:
                        spawned = spawn_background_updater(
                            current_version=current_version,
                            method=method,
                            mode="auto",
                        )

        return {
            "notified": notified,
            "auto_updated": False,
            "update_available": update_available,
            "spawned": spawned,
        }
    except Exception:
        return {"notified": False, "auto_updated": False, "update_available": False, "spawned": False}
