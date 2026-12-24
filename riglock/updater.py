"""Zero-dependency update check, persistent reminder, config, and self-upgrade subsystem."""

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
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from riglock import __version__

CACHE_TTL_SECONDS = 24 * 3600
CHECK_TIMEOUT_SECONDS = 1.5
DOWNLOAD_TIMEOUT_SECONDS = 30.0
NPM_PACKAGE = "@wilson1030/riglock"
NPM_LATEST_URL = "https://registry.npmjs.org/@wilson1030/riglock/latest"
GITHUB_LATEST_URL = "https://api.github.com/repos/Wilson1030/RigLock/releases/latest"
GITHUB_RELEASE_BASE = "https://github.com/Wilson1030/RigLock/releases/download"
MANAGED_MARKER = ".riglock-managed-install"
MANAGED_MARKER_VALUE = "riglock-installer-v1"

CONFIG_KEYS: tuple[str, ...] = ("update_check", "auto_update")
DEFAULT_CONFIG: dict[str, bool] = {
    "update_check": True,
    "auto_update": True,
}
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})
_SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def update_state_path() -> Path:
    """Return path to update_state.json, honoring RIGLOCK_HOME for isolation."""
    home_override = os.environ.get("RIGLOCK_HOME", "").strip()
    base = Path(home_override).expanduser() if home_override else (Path.home() / ".riglock")
    return base / "update_state.json"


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
        if isinstance(raw.get(key), bool):
            state[key] = raw[key]
    for opt in ("last_checked_at", "latest_version", "source"):
        if opt in raw:
            state[opt] = raw[opt]
    return state


def save_update_state(state: dict[str, Any]) -> Path:
    """Atomically write update_state.json."""
    path = update_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".update_state.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def get_config() -> dict[str, bool]:
    """Return the persisted boolean updater configuration."""
    state = load_update_state()
    return {k: bool(state.get(k, DEFAULT_CONFIG[k])) for k in CONFIG_KEYS}


def set_config(key: str, value: bool | str) -> dict[str, bool]:
    """Validate, update, and persist a single config key."""
    if key not in CONFIG_KEYS:
        raise ValueError(f"Unknown config key '{key}' (expected one of: {', '.join(CONFIG_KEYS)})")
    parsed = parse_bool_value(value)
    state = load_update_state()
    state[key] = parsed
    save_update_state(state)
    return {k: bool(state.get(k, DEFAULT_CONFIG[k])) for k in CONFIG_KEYS}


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
    return not get_config()["auto_update"]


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
        return {
            "status": "ok",
            "current": current_version,
            "latest": cached_latest,
            "update_available": is_newer_version(cached_latest, current_version),
            "source": cached_source,
            "cached": True,
        }

    if is_network_blocked(offline=offline):
        if isinstance(cached_latest, str) and parse_semver(cached_latest) is not None and not offline:
            return {
                "status": "skipped",
                "current": current_version,
                "latest": cached_latest,
                "update_available": is_newer_version(cached_latest, current_version),
                "source": cached_source,
                "cached": True,
            }
        return {
            "status": "skipped",
            "current": current_version,
            "latest": None,
            "update_available": False,
            "source": "offline",
            "cached": False,
        }

    latest, source = fetch_latest_version(timeout=timeout)
    if latest is None:
        return {
            "status": "error",
            "current": current_version,
            "latest": cached_latest if isinstance(cached_latest, str) else None,
            "update_available": bool(isinstance(cached_latest, str) and is_newer_version(cached_latest, current_version)),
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

    return {
        "status": "ok",
        "current": current_version,
        "latest": latest,
        "update_available": is_newer_version(latest, current_version),
        "source": source,
        "cached": False,
    }


def detect_install_method(package_root: Path | None = None) -> str:
    """Detect how RigLock is installed: 'git-clone', 'npm-global', or 'archive'."""
    root = (package_root or Path(__file__).resolve().parent.parent).resolve()
    if (root / ".git").exists():
        return "git-clone"
    if (root / MANAGED_MARKER).is_file():
        return "archive"
    parts = [p.lower() for p in root.parts]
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
) -> dict[str, Any]:
    """Download latest release archive + SHA256SUMS.txt, verify strictly, and atomically swap."""
    tag = f"v{latest_version.lstrip('vV')}"
    ext = "zip" if sys.platform == "win32" else "tar.gz"
    archive_name = f"riglock-{tag}.{ext}"
    archive_url = f"{GITHUB_RELEASE_BASE}/{tag}/{archive_name}"
    sums_url = f"{GITHUB_RELEASE_BASE}/{tag}/SHA256SUMS.txt"
    get_bytes = fetcher or _http_get_bytes

    target = install_dir.resolve()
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

        backup_dir = stage_root / "backup-prev"
        if target.exists():
            shutil.move(str(target), str(backup_dir))
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(payload_dir), str(target))
        except Exception as exc:
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)
            if backup_dir.exists():
                shutil.move(str(backup_dir), str(target))
            return {"status": "error", "error": f"Failed to replace install directory atomically: {exc}"}

    return {
        "status": "upgraded",
        "install_method": "archive",
        "latest": latest_version.lstrip("vV"),
        "sha256": expected_sha,
        "install_dir": str(target),
    }


def upgrade_via_npm(tag: str = "latest") -> dict[str, Any]:
    """Upgrade globally installed @wilson1030/riglock via npm."""
    npm_bin = shutil.which("npm")
    if not npm_bin:
        return {"status": "error", "error": "npm executable not found on PATH"}
    proc = subprocess.run(
        [npm_bin, "install", "-g", f"{NPM_PACKAGE}@{tag}"],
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
        "package": f"{NPM_PACKAGE}@{tag}",
    }


def run_self_upgrade(
    *,
    check_only: bool = False,
    yes: bool = False,
    offline: bool = False,
    cached: bool = False,
    current_version: str = __version__,
    package_root: Path | None = None,
    install_method: str | None = None,
) -> dict[str, Any]:
    """Check for updates and upgrade safely according to install method."""
    root = (package_root or Path(__file__).resolve().parent.parent).resolve()
    method = install_method or detect_install_method(root)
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
    if method == "npm-global":
        res = upgrade_via_npm("latest")
        return {**info, **res}
    if method == "archive":
        res = upgrade_from_archive(latest, root)
        return {**info, **res}
    return {
        **info,
        "status": "error",
        "error": f"Unknown install method '{method}'. Upgrade manually via npm or GitHub Releases.",
    }


def format_update_box(current: str, latest: str, method: str) -> str:
    """Format a restrained stderr update notice box."""
    action = "Run: git pull" if method == "git-clone" else "Run: riglock upgrade"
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
) -> dict[str, Any]:
    """Emit a stderr-only update reminder (or run safe auto-update) on interactive CLI runs."""
    out_stream = sys.stderr if stream is None else stream
    is_tty = bool(out_stream.isatty()) if interactive_tty is None else interactive_tty
    if not is_tty or json_output or offline or dry_run or is_ci_env():
        return {"notified": False, "auto_updated": False, "update_available": False}

    info = check_for_update(current_version=current_version, offline=offline)
    if not info.get("update_available") or not info.get("latest"):
        return {"notified": False, "auto_updated": False, "update_available": False, **info}

    method = detect_install_method()
    latest = str(info["latest"])
    if not is_auto_update_blocked(offline=offline, json_output=json_output, dry_run=dry_run) and method in ("npm-global", "archive"):
        res = run_self_upgrade(current_version=current_version, install_method=method)
        if res.get("status") == "upgraded":
            out_stream.write(f"RigLock auto-updated: {current_version} -> {latest} ({method}).\n")
            out_stream.flush()
            return {"notified": True, "auto_updated": True, "update_available": False, **res}

    out_stream.write(format_update_box(current_version, latest, method) + "\n")
    out_stream.flush()
    return {"notified": True, "auto_updated": False, "update_available": True, "install_method": method, **info}
