"""Unified strict whitelist environment builder for all RigLock subprocesses."""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from collections.abc import Mapping, Sequence

SAFE_ENV_KEYS: frozenset[str] = frozenset({
    "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
    "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR", "LANG", "PYTHONPATH",
    "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV", "NODE_PATH",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
    "PROGRAMFILES(X86)", "COMMONPROGRAMFILES", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "TERM", "COLORTERM", "USER", "USERNAME",
    "LOGNAME", "SHELL", "PWD", "SHLVL",
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
    "GIT_TERMINAL_PROMPT",  # // CHANGED
    "RIGLOCK_HOME", "RIGLOCK_WORKTREE_ROOT", "RIGLOCK_TASK_STATE_ROOT",
    "RIGLOCK_NO_UPDATE_CHECK", "RIGLOCK_NO_UPDATE", "RIGLOCK_NO_AUTO_UPDATE",
    "RIGLOCK_DISABLE_AUTO_UPDATE", "RIGLOCK_ORCA_PROVENANCE", "RIGLOCK_TELEMETRY",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "NO_COLOR", "CI",
})
SAFE_ENV_PREFIXES: tuple[str, ...] = ("LC_",)
SECRET_ENV_SUFFIXES: tuple[str, ...] = (
    "_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD",
    "_CREDENTIAL", "_CREDENTIALS",
)
SECRET_ENV_PREFIXES: tuple[str, ...] = (
    "AWS_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "DEEPSEEK_", "XAI_", "GROK_",
    "AZURE_OPENAI_", "GOOGLE_API_", "RIGLOCK_HMAC_", "HF_TOKEN",
    "GITHUB_TOKEN", "GH_TOKEN", "NPM_TOKEN", "GIT_ASKPASS",
    "GIT_CONFIG_", "GIT_HTTP_EXTRAHEADER", "GIT_SSH_", "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
)


def is_secret_env_name(name: str) -> bool:
    """Return True if an environment variable name resembles a credential or token."""
    upper = name.upper()
    if upper in {"GITHUB_TOKEN", "GH_TOKEN", "NPM_TOKEN"}:
        return True
    if any(upper.startswith(prefix) for prefix in SECRET_ENV_PREFIXES):
        return True
    if any(upper.endswith(suffix) for suffix in SECRET_ENV_SUFFIXES):
        return True
    return False


def scrubbed_env(
    allow_env: Sequence[str] = (),
    *,
    extra: Mapping[str, str] | None = None,
    base: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a clean-room environment dict with only safe OS/runtime/git vars plus allow_env."""
    source = os.environ if base is None else base
    allow_upper = {str(k).strip().upper() for k in allow_env if str(k).strip()}
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        if value is None:
            continue
        upper = key.upper()
        if upper in allow_upper:
            cleaned[key] = str(value)
            continue
        if is_secret_env_name(upper):
            continue
        if upper in SAFE_ENV_KEYS or any(upper.startswith(p) for p in SAFE_ENV_PREFIXES):
            cleaned[key] = str(value)
    if extra:
        for key, value in extra.items():
            cleaned[key] = str(value)
    return cleaned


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
