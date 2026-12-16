"""Local environment detector for RigLock (stdlib-only, zero telemetry, presence-only keys)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

PROBE_ENV_NAMES = {  # CHANGED
    "PATH", "PATHEXT", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME",
    "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL", "LC_CTYPE", "TERM",
    "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE",
}

API_KEY_ENV_VARS: tuple[str, ...] = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
)

AGENT_CLIS: tuple[str, ...] = (
    "orca",
    "claude",
    "codex",
    "cursor",
    "antigravity",
    "gemini",
    "grok",
    "pi",
    "opencode",
    "aider",
)

PROVIDER_BY_KEY: dict[str, str] = {
    "ANTHROPIC_API_KEY": "anthropic",
    "OPENAI_API_KEY": "openai",
    "GEMINI_API_KEY": "gemini",
    "XAI_API_KEY": "xai",
    "DEEPSEEK_API_KEY": "deepseek",
    "OPENROUTER_API_KEY": "openrouter",
}


def _sanitized_probe_env() -> dict[str, str]:
    """Forward only the environment needed for executable discovery and output."""
    return {key: value for key in PROBE_ENV_NAMES if (value := os.environ.get(key)) is not None}  # CHANGED


def _safe_version(executable: str, args: tuple[str, ...] = ("--version",)) -> str | None:
    """Run a quick version probe with a short timeout and sanitized env; return first line or None."""
    try:
        proc = subprocess.run(
            [executable, *args],
            env=_sanitized_probe_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            check=False,
        )
        if proc.returncode != 0:
            return None
        output = (proc.stdout or proc.stderr or "").strip()
        return output.splitlines()[0].strip() if output else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _candidate_cli_paths(name: str) -> list[Path]:
    """Return safe, user-relative candidate paths for CLI binaries when not on PATH."""
    home = Path.home()
    candidates: list[Path] = []
    if sys.platform == "win32":
        exts = (".exe", ".cmd", ".bat", "")
        local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        app_data = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        dirs = [
            home / ".local" / "bin",
            home / ".cargo" / "bin",
            app_data / "npm",
            local_app / "Programs" / name,
        ]
        for d in dirs:
            for ext in exts:
                candidates.append(d / f"{name}{ext}")
    else:
        dirs = [
            home / ".local" / "bin",
            home / ".cargo" / "bin",
            home / ".npm-global" / "bin",
            Path("/usr/local/bin"),
            Path("/opt/homebrew/bin"),
        ]
        for d in dirs:
            candidates.append(d / name)
    return candidates


_PATH_SCAN_CACHE: ContextVar[list[dict[str, str]] | None] = ContextVar("_PATH_SCAN_CACHE", default=None)


def _scan_path_dirs() -> list[dict[str, str]]:
    """Scan PATH directories once using os.scandir to avoid repeated stat() storms."""
    indexed: list[dict[str, str]] = []
    seen: set[str] = set()
    is_win = sys.platform == "win32"
    for raw_dir in filter(None, os.environ.get("PATH", "").split(os.pathsep)):
        norm_dir = os.path.normcase(raw_dir) if is_win else raw_dir
        if norm_dir in seen:
            continue
        seen.add(norm_dir)
        entries: dict[str, str] = {}
        try:
            with os.scandir(raw_dir) as it:
                for entry in it:
                    try:
                        if entry.is_file():
                            entries.setdefault(entry.name.lower() if is_win else entry.name, entry.path)
                    except OSError:
                        pass
        except OSError:
            continue
        if entries:
            indexed.append(entries)
    return indexed


@contextmanager
def _path_scan_cache() -> Iterator[None]:
    if _PATH_SCAN_CACHE.get() is not None:
        yield
        return
    token = _PATH_SCAN_CACHE.set(_scan_path_dirs())
    try:
        yield
    finally:
        _PATH_SCAN_CACHE.reset(token)


def _which_fast(name: str) -> str | None:
    indexed = _PATH_SCAN_CACHE.get()
    if indexed is None or os.sep in name or (os.altsep and os.altsep in name):
        return shutil.which(name)
    if sys.platform == "win32":
        pathext = tuple(ext.lower() for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if ext)
        low = name.lower()
        cands = (low,) if os.path.splitext(low)[1] in pathext else tuple(f"{low}{e}" for e in pathext)
        return next((hit for entries in indexed for c in cands if (hit := entries.get(c))), None)
    return next((hit for entries in indexed if (hit := entries.get(name)) and os.access(hit, os.X_OK)), None)


def _find_cli(name: str) -> str | None:
    """Locate a CLI via shutil.which (or scoped PATH index) and safe fallback candidate paths."""
    found = _which_fast(name)
    if found:
        return str(Path(found))
    for candidate in _candidate_cli_paths(name):
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return None


def _probe_tool(name: str, version_args: tuple[str, ...] = ("--version",)) -> dict[str, Any]:
    path = _find_cli(name)
    if not path:
        return {"available": False, "path": None, "version": None}
    return {"available": True, "path": path, "version": _safe_version(path, version_args)}


def detect_api_keys(env: Mapping[str, str] | None = None) -> dict[str, bool]:
    """Return presence-only booleans for known API key environment variables.

    Iterates environment names only; never reads, inspects, logs,
    stores, or returns actual secret values.
    """
    source = os.environ if env is None else env
    present_names = set(iter(source))  # CHANGED
    return {key: key in present_names for key in API_KEY_ENV_VARS}


def detect_clis() -> dict[str, dict[str, Any]]:
    """Detect supported host platforms and agent CLIs."""
    results: dict[str, dict[str, Any]] = {}
    with _path_scan_cache():
        for name in AGENT_CLIS:
            path = _find_cli(name)
            results[name] = {"available": bool(path), "path": path}
    return results


def detect_hosts(clis: dict[str, dict[str, Any]], cwd: Path | None = None) -> list[str]:
    """Infer available host adapters from detected CLIs and workspace markers."""
    hosts: list[str] = []
    if clis.get("orca", {}).get("available") or (Path.home() / ".orca").is_dir():
        hosts.append("orca")
    if clis.get("claude", {}).get("available") or (Path.home() / ".claude").is_dir():
        hosts.append("claude-code")
    if clis.get("codex", {}).get("available") or (Path.home() / ".codex").is_dir():
        hosts.append("codex")
    if clis.get("cursor", {}).get("available") or (cwd is not None and (cwd / ".cursor").is_dir()):
        hosts.append("cursor")
    if clis.get("grok", {}).get("available"):
        hosts.append("grok")
    if clis.get("gemini", {}).get("available") or clis.get("antigravity", {}).get("available"):
        hosts.append("gemini")
    if clis.get("deepseek", {}).get("available") or clis.get("pi", {}).get("available"):
        hosts.append("deepseek")
    hosts.append("generic")
    return hosts


def detect_environment(
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Return a structured, secret-free JSON snapshot of the local environment."""
    target_cwd = Path(cwd).resolve() if cwd is not None else Path.cwd().resolve()
    with _path_scan_cache():
        bitelock_path = _find_cli("bitelock")  # CHANGED: Locate without running wrappers that can download a binary.
        tools = {
            "git": _probe_tool("git"),
            "node": _probe_tool("node"),
            "bitelock": {"available": bool(bitelock_path), "path": bitelock_path, "version": None},  # CHANGED
        }
        clis = detect_clis()
    api_keys = detect_api_keys(env=env)
    hosts = detect_hosts(clis, cwd=target_cwd)
    inferred_providers = [
        PROVIDER_BY_KEY[k]
        for k, present in api_keys.items()
        if present and k in PROVIDER_BY_KEY
    ]
    return {
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "python": {
            "version": platform.python_version(),
            "executable": sys.executable,
            "supported": sys.version_info >= (3, 10),
        },
        "tools": tools,
        "clis": clis,
        "api_keys": api_keys,
        "hosts": hosts,
        "inferred_providers": inferred_providers,
    }
