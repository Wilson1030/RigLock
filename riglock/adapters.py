"""Universal Runtime Adapters and Non-Invasive Git Hook Chaining for RigLock."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from riglock import PED_VERSION, __version__  #

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
HARNESSES_DIR = Path(__file__).resolve().parent / "harnesses"

HOOK_START = "# >>> RIGLOCK HOOK START >>>"
HOOK_END = "# <<< RIGLOCK HOOK END <<<"
HOOK_ORIG_NAME = "pre-commit.riglock.orig"
HOOK_META_NAME = "pre-commit.riglock.meta.json"
EXCLUDE_META_NAME = "riglock-exclude.meta.json"
EVIDENCE_EXCLUDE_ENTRY = ".project/03_EVIDENCE/"

SUPPORTED_HOSTS: tuple[str, ...] = ("orca", "claude-code", "codex", "cursor", "grok", "gemini", "deepseek", "generic")


def render_template(template_text: str, variables: dict[str, str]) -> str:
    """Substitute ``{{KEY}}`` placeholders deterministically."""
    result = template_text
    for key, value in variables.items():
        result = result.replace(f"{{{{{key}}}}}", value)
    return result


def _run_git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def is_git_repo(path: Path | str) -> bool:
    """Return True if path is inside a Git working tree (standard repo or linked worktree)."""
    root = Path(path).resolve()
    if not root.exists():
        return False
    proc = _run_git(root, "rev-parse", "--is-inside-work-tree")
    if proc.returncode == 0 and proc.stdout.strip().lower() == "true":
        return True
    return (root / ".git").exists()


def resolve_git_toplevel(repo_root: Path | str) -> Path:
    """Resolve the Git repository toplevel via ``git rev-parse --show-toplevel``."""
    root = Path(repo_root).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Not a git repository: {root}")
    proc = _run_git(root, "rev-parse", "--show-toplevel")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise FileNotFoundError(f"Not a git repository: {root}")
    return Path(proc.stdout.strip()).resolve()


def resolve_git_path(repo_root: Path | str, git_rel: str) -> Path:
    """Resolve a Git path (handling core.hooksPath and linked worktrees) via ``git rev-parse --git-path``."""
    root = Path(repo_root).resolve()
    proc = _run_git(root, "rev-parse", "--git-path", git_rel)
    if proc.returncode != 0 or not proc.stdout.strip():
        return (root / ".git" / git_rel).resolve()
    raw = Path(proc.stdout.strip())
    return raw.resolve() if raw.is_absolute() else (root / raw).resolve()


def resolve_git_hooks_dir(repo_root: Path | str) -> Path:
    """Resolve the active Git hooks directory (respecting ``core.hooksPath`` and worktrees)."""
    return resolve_git_path(repo_root, "hooks")


def resolve_git_exclude_path(repo_root: Path | str) -> Path:
    """Resolve the active ``info/exclude`` path (respecting linked worktrees)."""
    return resolve_git_path(repo_root, "info/exclude")


def build_template_variables(
    solved: dict[str, Any],
    *,
    host: str = "generic",
    bot_name: str = "RigLock Coordinator",
    bot_slug: str = "riglock-coordinator",
    bot_dir: Path | str | None = None,
    dept_dir: Path | str | None = None,
    user_language: str = "English",
    manifest_file: Path | str | None = None,
) -> dict[str, str]:
    """Build template substitution variables from a solved tier configuration."""
    resolved_bot_dir = Path(bot_dir).as_posix() if bot_dir else (Path.home() / ".riglock").as_posix()
    resolved_dept_dir = Path(dept_dir).as_posix() if dept_dir else (Path.home() / ".riglock" / "dept").as_posix()
    resolved_manifest = (
        Path(manifest_file).as_posix()
        if manifest_file
        else f"{resolved_dept_dir}/manifest.json"
    )
    return {
        "HOST": host,
        "BOT_NAME": bot_name,
        "BOT_SLUG": bot_slug,
        "BOT_DIR": resolved_bot_dir,
        "DEPT_DIR": resolved_dept_dir,
        "HARNESS_DIR": HARNESSES_DIR.as_posix(),
        "USER_LANGUAGE": user_language,
        "MANIFEST_FILE": resolved_manifest,
        "SOLVER_MODE": str(solved.get("mode", "gate-only")),
        "COST_PROFILE": str(solved.get("cost_profile", "balanced")),
        "MODEL_TIERS_JSON": json.dumps(solved.get("tiers", {}), indent=2, ensure_ascii=False),
        "PED_VERSION": PED_VERSION,  #
        "PACKAGE_VERSION": __version__,
    }


def build_manifest_payload(
    solved: dict[str, Any],
    *,
    host: str,
    bot_name: str,
    bot_slug: str,
    bot_dir: str,
    dept_dir: str,
    user_language: str,
) -> dict[str, Any]:
    """Build a valid JSON-serializable manifest dictionary."""
    return {
        "version": __version__,
        "ped_version": PED_VERSION,  #
        "schema": "riglock-manifest-v1",
        "host": host,
        "bot_name": bot_name,
        "bot_slug": bot_slug,
        "bot_dir": bot_dir,
        "dept_dir": dept_dir,
        "language_mandate": {
            "internal": "English",
            "user_facing": user_language,
        },
        "solver_mode": str(solved.get("mode", "gate-only")),
        "cost_profile": str(solved.get("cost_profile", "balanced")),
        "model_tiers": solved.get("tiers", {}),
    }


def contained_owned_path(raw: str | Path, root_res: Path) -> Path | None:
    """Resolve an owned path, refusing symlinks and anything outside the resolved root."""
    try:
        candidate = Path(raw)
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if resolved == root_res or not resolved.is_relative_to(root_res):
        return None
    return resolved


def load_owned_install_state(state_path: Path, root: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        saved_root = data.get("target_root") if isinstance(data, dict) else None
        root_res = root.resolve()
        if (isinstance(data, dict) and data.get("version") == 1 and data.get("host") in SUPPORTED_HOSTS
                and isinstance(saved_root, str) and bool(saved_root)
                and Path(saved_root).expanduser().resolve() == root_res
                and isinstance(data.get("owned_files"), list)):
            owned = [str(resolved) for raw in data["owned_files"] if isinstance(raw, str)
                     and (resolved := contained_owned_path(raw, root_res)) is not None]
            return {**data, "owned_files": owned}
        return {}
    except (OSError, json.JSONDecodeError):
        return {}


def _render_cursor_mdc(soul_text: str) -> str:
    return (
        "---\n"
        "description: RigLock engineering governance and 0-token verification rules\n"
        "globs:\n"
        "alwaysApply: true\n"
        "---\n\n"
        + soul_text
    )


def install_host_adapter(
    host: str,
    target_root: Path | str,
    solved: dict[str, Any],
    *,
    bot_name: str = "RigLock Coordinator",
    bot_slug: str = "riglock-coordinator",
    dept_dir: Path | str | None = None,
    user_language: str = "English",
    preserve_manifest: bool = True,
    force: bool = False,
) -> dict[str, Any]:
    """Render parameterized RigLock templates to the specified host target with ownership tracking."""
    if host not in SUPPORTED_HOSTS:
        raise ValueError(f"Unsupported host {host!r}; expected one of {SUPPORTED_HOSTS}")

    root = Path(target_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    effective_dept = Path(dept_dir).resolve() if dept_dir else (root / "dept" if host == "orca" else root / ".riglock")
    effective_dept.mkdir(parents=True, exist_ok=True)
    manifest_path = effective_dept / "manifest.json"
    state_path = effective_dept / "install-state.json"

    prev_state = load_owned_install_state(state_path, root)
    prev_owned = {str(resolved) for raw in prev_state.get("owned_files", []) if isinstance(raw, str)
                  and (resolved := contained_owned_path(raw, root)) is not None}

    variables = build_template_variables(
        solved,
        host=host,
        bot_name=bot_name,
        bot_slug=bot_slug,
        bot_dir=root,
        dept_dir=effective_dept,
        user_language=user_language,
        manifest_file=manifest_path,
    )

    soul_tmpl = (TEMPLATES_DIR / "SOUL.md.tmpl").read_text(encoding="utf-8")
    charter_tmpl = (TEMPLATES_DIR / "CHARTER.md.tmpl").read_text(encoding="utf-8")
    soul_rendered = render_template(soul_tmpl, variables)
    charter_rendered = render_template(charter_tmpl, variables)

    manifest_payload = build_manifest_payload(
        solved,
        host=host,
        bot_name=bot_name,
        bot_slug=bot_slug,
        bot_dir=variables["BOT_DIR"],
        dept_dir=variables["DEPT_DIR"],
        user_language=user_language,
    )
    manifest_rendered = json.dumps(manifest_payload, indent=2, ensure_ascii=False) + "\n"

    written_files: list[str] = []
    preserved_files: list[str] = []
    preserved_user_files: list[str] = []
    owned_files: set[str] = set(prev_owned)
    raw_prev_hashes = prev_state.get("owned_file_hashes")
    prev_hashes: dict[str, Any] = dict(raw_prev_hashes) if isinstance(raw_prev_hashes, dict) else {}
    owned_file_hashes: dict[str, str] = {str(k): v for k, v in prev_hashes.items() if isinstance(v, str)}

    def _file_sha256(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _write_managed(dest: Path, content: str) -> None:
        resolved_path = contained_owned_path(dest, root)
        if resolved_path is None:
            raise ValueError(f"Refusing to write outside target root: {dest}")
        resolved = str(resolved_path)
        if dest.exists() and not force and resolved not in prev_owned:
            preserved_files.append(str(dest))
            preserved_user_files.append(str(dest))
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = content.encode("utf-8")
        dest.write_bytes(raw_bytes)
        written_files.append(str(dest))
        owned_files.add(resolved)
        owned_file_hashes[resolved] = hashlib.sha256(raw_bytes).hexdigest()

    def _write_skills(skills_dest_dir: Path) -> None:
        skills_src = TEMPLATES_DIR / "skills"
        if not skills_src.is_dir():
            return
        for skill_dir in sorted(skills_src.iterdir()):
            tmpl = skill_dir / "SKILL.md.tmpl"
            if not skill_dir.is_dir() or not tmpl.is_file():
                continue
            dest = skills_dest_dir / skill_dir.name / "SKILL.md"
            _write_managed(dest, render_template(tmpl.read_text(encoding="utf-8"), variables))

    user_manifest = manifest_path.exists() and str(manifest_path.resolve()) not in prev_owned
    if manifest_path.exists() and (preserve_manifest or (user_manifest and not force)):
        preserved_files.append(str(manifest_path))
    else:
        _write_managed(manifest_path, manifest_rendered)
    if user_manifest:
        owned_files.discard(str(manifest_path.resolve()))
        if preserve_manifest or not force:
            preserved_user_files.append(str(manifest_path))

    if host == "orca":
        _write_managed(root / "SOUL.md", soul_rendered)
        _write_managed(effective_dept / "CHARTER.md", charter_rendered)
        for example_name in ("PROJECTS.md.example", "VAULTS.md.example"):
            target_ex = effective_dept / example_name.replace(".example", "")
            if not target_ex.exists():
                _write_managed(target_ex, (TEMPLATES_DIR / example_name).read_text(encoding="utf-8"))
        _write_skills(effective_dept / "skills")

    elif host == "claude-code":
        _write_managed(root / "CLAUDE.md", soul_rendered)
        _write_skills(root / ".claude" / "skills")

    elif host in ("codex", "grok", "gemini", "deepseek"):
        _write_managed(root / "AGENTS.md", soul_rendered)
        _write_skills(root / ".agents" / "skills")

    elif host == "cursor":
        _write_managed(root / ".cursor" / "rules" / "riglock.mdc", _render_cursor_mdc(soul_rendered))

    elif host == "generic":
        _write_managed(root / "AGENTS.md", soul_rendered)

    state_payload = {
        "version": 1,
        "riglock_version": __version__,
        "host": host,
        "target_root": str(root),
        "dept_dir": str(effective_dept),
        "manifest_path": str(manifest_path),
        "owned_files": sorted(owned_files),
        "owned_file_hashes": {k: owned_file_hashes[k] for k in sorted(owned_file_hashes) if k in owned_files},
        "preserved_user_files": sorted(set(preserved_user_files)),
    }
    raw_state = (json.dumps(state_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=effective_dept, prefix=".install-state-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw_state)
        os.replace(tmp_path, state_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {
        "host": host,
        "target_root": str(root),
        "dept_dir": str(effective_dept),
        "manifest_path": str(manifest_path),
        "install_state_path": str(state_path),
        "written_files": written_files,
        "preserved_files": preserved_files,
        "preserved_user_files": preserved_user_files,
        "owned_files": sorted(owned_files),
    }


def _double_quote_escape(value: str) -> str:
    """Escape a value for a POSIX double-quoted string that also expands variables."""
    return re.sub(r'([\\"$`])', r"\\\1", value)


def build_riglock_hook_block(*, with_orig: bool = False) -> str:
    """Build the fenced POSIX shell wrapper snippet for RigLock pre-commit checks."""
    pkg_posix = PACKAGE_ROOT.as_posix()
    py_posix = Path(sys.executable).as_posix()
    sep = os.pathsep

    lines = [HOOK_START]
    if with_orig:
        lines.extend([
            'HOOK_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"',
            f'ORIG_HOOK="$HOOK_DIR/{HOOK_ORIG_NAME}"',
            'if [ -f "$ORIG_HOOK" ] && [ -x "$ORIG_HOOK" ]; then',
            '  "$ORIG_HOOK" "$@"',
            '  ORIG_RC=$?',
            '  if [ "$ORIG_RC" -ne 0 ]; then',
            '    exit "$ORIG_RC"',
            '  fi',
            'fi',
        ])
    lines.extend([
        'REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"',
        'if [ -n "${PYTHONPATH:-}" ]; then',
        f'  PYTHONPATH="{_double_quote_escape(pkg_posix)}{sep}$PYTHONPATH"',
        'else',
        f'  PYTHONPATH="{_double_quote_escape(pkg_posix)}"',
        'fi',
        'export PYTHONPATH',
        f'{shlex.quote(py_posix)} -B -m riglock pre-commit --repo "$REPO_ROOT" || exit $?',
        HOOK_END,
    ])
    return "\n".join(lines)


def chain_pre_commit_hook(repo_root: Path | str) -> dict[str, Any]:
    """Non-invasively wrap an existing pre-commit hook or install a fresh RigLock pre-commit hook."""
    resolve_git_toplevel(repo_root)
    hooks_dir = resolve_git_hooks_dir(repo_root)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    orig_path = hooks_dir / HOOK_ORIG_NAME
    meta_path = hooks_dir / HOOK_META_NAME

    if hook_path.is_file():
        existing_bytes = hook_path.read_bytes()
        if HOOK_START.encode("utf-8") in existing_bytes:
            has_orig = orig_path.is_file()
            action = "updated"
        else:
            orig_mode = stat.S_IMODE(hook_path.stat().st_mode)
            orig_path.write_bytes(existing_bytes)
            try:
                os.chmod(orig_path, orig_mode)
            except OSError:
                pass
            meta_payload = {
                "version": 1,
                "hook_path": str(hook_path),
                "orig_path": str(orig_path),
                "orig_mode": orig_mode,
                "orig_sha256": hashlib.sha256(existing_bytes).hexdigest(),
                "existed_before": True,
            }
            meta_path.write_text(json.dumps(meta_payload, indent=2) + "\n", encoding="utf-8")
            has_orig = True
            action = "chained"
    else:
        has_orig = False
        action = "created"
        meta_payload = {
            "version": 1,
            "hook_path": str(hook_path),
            "orig_path": None,
            "existed_before": False,
        }
        meta_path.write_text(json.dumps(meta_payload, indent=2) + "\n", encoding="utf-8")

    wrapper = f"#!/bin/sh\n\n{build_riglock_hook_block(with_orig=has_orig)}\n"
    hook_path.write_bytes(wrapper.encode("utf-8"))
    try:
        os.chmod(hook_path, 0o755)
    except OSError:
        pass
    return {
        "hook_path": str(hook_path),
        "hooks_dir": str(hooks_dir),
        "orig_backup": str(orig_path) if has_orig else None,
        "action": action,
    }


def _restore_orig_hook(hook_path: Path, orig_path: Path, meta_path: Path) -> dict[str, Any]:
    orig_bytes = orig_path.read_bytes()
    orig_mode = _read_orig_mode(meta_path, orig_path)
    hook_path.write_bytes(orig_bytes)
    try:
        os.chmod(hook_path, orig_mode)
    except OSError:
        pass
    orig_path.unlink(missing_ok=True)
    meta_path.unlink(missing_ok=True)
    return {
        "hook_path": str(hook_path),
        "action": "restored_original",
        "restored_bytes": len(orig_bytes),
        "restored_mode": oct(orig_mode),
    }


def unchain_pre_commit_hook(repo_root: Path | str) -> dict[str, Any]:
    """Restore any pre-existing pre-commit hook byte-for-byte (with mode) or remove RigLock's hook."""
    root = Path(repo_root).resolve()
    hooks_dir = resolve_git_hooks_dir(root) if is_git_repo(root) else (root / ".git" / "hooks")
    hook_path = hooks_dir / "pre-commit"
    orig_path = hooks_dir / HOOK_ORIG_NAME
    meta_path = hooks_dir / HOOK_META_NAME

    if not hook_path.is_file():
        if orig_path.is_file():
            return _restore_orig_hook(hook_path, orig_path, meta_path)
        meta_path.unlink(missing_ok=True)
        return {"hook_path": str(hook_path), "action": "not_present"}

    existing = hook_path.read_text(encoding="utf-8", errors="replace")
    if HOOK_START not in existing or HOOK_END not in existing:
        return {"hook_path": str(hook_path), "action": "no_riglock_block"}

    if orig_path.is_file():
        return _restore_orig_hook(hook_path, orig_path, meta_path)

    pattern = re.compile(
        r"\n?" + re.escape(HOOK_START) + r".*?" + re.escape(HOOK_END) + r"\n?",
        re.DOTALL,
    )
    stripped = pattern.sub("\n", existing).strip()
    meta_path.unlink(missing_ok=True)
    if not stripped or stripped == "#!/bin/sh":
        hook_path.unlink()
        return {"hook_path": str(hook_path), "action": "deleted_empty_hook"}

    hook_path.write_bytes((stripped + "\n").encode("utf-8"))
    return {"hook_path": str(hook_path), "action": "unchained"}


def _read_orig_mode(meta_path: Path, orig_path: Path) -> int:
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            mode = meta.get("orig_mode") if isinstance(meta, dict) else None
            if isinstance(mode, int) and not isinstance(mode, bool):
                return int(mode)
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return stat.S_IMODE(orig_path.stat().st_mode)


def _exclude_meta_path(exclude_path: Path) -> Path:
    return exclude_path.parent.parent / EXCLUDE_META_NAME


def _load_exclude_meta(meta_path: Path) -> dict[str, Any]:
    if not meta_path.is_file():
        return {"entries": {}}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("entries"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"entries": {}}


def ensure_git_info_exclude(repo_root: Path | str, entry: str = EVIDENCE_EXCLUDE_ENTRY) -> dict[str, Any]:
    """Add ``.project/03_EVIDENCE/`` to ``info/exclude`` and record ownership without mutating ``.gitignore``."""
    resolve_git_toplevel(repo_root)
    exclude_path = resolve_git_exclude_path(repo_root)
    exclude_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path = _exclude_meta_path(exclude_path)
    meta = _load_exclude_meta(meta_path)

    existing = exclude_path.read_bytes() if exclude_path.is_file() else b""
    encoded_entry = entry.encode("utf-8")
    lines = [ln.strip() for ln in existing.splitlines()]
    if encoded_entry in lines:
        prior_owned = bool(meta["entries"].get(entry, {}).get("owned", False))
        meta["entries"].setdefault(entry, {"owned": False})
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        return {"exclude_path": str(exclude_path), "action": "already_present", "owned": prior_owned}

    sep = b"\n" if existing and not existing.endswith(b"\n") else b""
    exclude_path.write_bytes(existing + sep + encoded_entry + b"\n")
    meta["entries"][entry] = {"owned": True, "added_separator": bool(sep)}
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return {"exclude_path": str(exclude_path), "action": "added", "owned": True}


def _save_or_prune_exclude_meta(meta_path: Path, meta: dict[str, Any], entry: str) -> None:
    if entry in meta.get("entries", {}):
        del meta["entries"][entry]
        if meta["entries"]:
            meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        else:
            meta_path.unlink(missing_ok=True)


def remove_git_info_exclude(repo_root: Path | str, entry: str = EVIDENCE_EXCLUDE_ENTRY) -> dict[str, Any]:
    """Remove RigLock's entry from ``info/exclude`` ONLY if RigLock created it."""
    root = Path(repo_root).resolve()
    exclude_path = resolve_git_exclude_path(root) if is_git_repo(root) else (root / ".git" / "info" / "exclude")
    meta_path = _exclude_meta_path(exclude_path)
    meta = _load_exclude_meta(meta_path)
    entry_meta = meta.get("entries", {}).get(entry)
    _save_or_prune_exclude_meta(meta_path, meta, entry)

    if not exclude_path.is_file():
        return {"exclude_path": str(exclude_path), "action": "not_present", "owned": False}

    owned = bool(entry_meta.get("owned", False)) if isinstance(entry_meta, dict) else False

    if not owned:
        return {"exclude_path": str(exclude_path), "action": "preserved_preexisting", "owned": False}

    encoded_entry = entry.encode("utf-8")
    lines = exclude_path.read_bytes().splitlines(keepends=True)
    kept = [ln for ln in lines if ln.strip() != encoded_entry]
    if len(kept) == len(lines):
        return {"exclude_path": str(exclude_path), "action": "not_present", "owned": True}
    restored = b"".join(kept)
    if entry_meta.get("added_separator") and lines[-1].strip() == encoded_entry:
        restored = restored.removesuffix(b"\n")
    exclude_path.write_bytes(restored)
    return {"exclude_path": str(exclude_path), "action": "removed", "owned": True}


@contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive cross-platform advisory lock on lock_path."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock:
        if sys.platform == "win32":
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


@contextmanager
def _locked_git_owners(root: Path) -> Iterator[Path]:
    common_dir = subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=root, encoding="utf-8"
    ).strip()
    registry = Path(common_dir) / "riglock-shared-owners.json"
    # A stable lock file keeps concurrent installers and uninstallers serialized across worktrees.
    with file_lock(registry.with_suffix(".lock")):
        yield registry


def install_git_resources(repo_root: Path | str, *, install_hook: bool = True) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    root = resolve_git_toplevel(repo_root)
    with _locked_git_owners(root) as registry:
        owners = _read_git_owners(registry, root)
        hook_owner = str(resolve_git_hooks_dir(root)) if install_hook else ""
        owners[str(root)] = [hook_owner, str(resolve_git_exclude_path(root))]
        _write_git_owners(registry, owners)
        hook_res = chain_pre_commit_hook(root) if install_hook else None
        return hook_res, ensure_git_info_exclude(root)


def uninstall_git_resources(repo_root: Path | str) -> tuple[dict[str, Any], dict[str, Any]]:
    root = resolve_git_toplevel(repo_root)
    with _locked_git_owners(root) as registry:
        owners = _read_git_owners(registry, root)
        owners.pop(str(root), None)
        hooks = str(resolve_git_hooks_dir(root))
        exclude = str(resolve_git_exclude_path(root))
        hook_result = {"hook_path": str(Path(hooks) / "pre-commit"), "action": "retained_shared"}
        exclude_result = {"exclude_path": exclude, "action": "retained_shared"}
        if not any(hooks == owner_hooks for owner_hooks, _ in owners.values()):
            hook_result = unchain_pre_commit_hook(root)
        if not any(exclude == owner_exclude for _, owner_exclude in owners.values()):
            exclude_result = remove_git_info_exclude(root)
        _write_git_owners(registry, owners)
        return hook_result, exclude_result


def _read_git_owners(registry: Path, root: Path) -> dict[str, list[str]]:
    if registry.exists():
        try:
            data = json.loads(registry.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    k: v for k, v in data.items()
                    if isinstance(k, str) and isinstance(v, list) and len(v) == 2 and all(isinstance(x, str) for x in v)
                }
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass
    # Read the v0.1 install state of each registered Git worktree on first use or corrupted registry recovery.
    output = subprocess.check_output(["git", "worktree", "list", "--porcelain", "-z"], cwd=root, encoding="utf-8")
    owners: dict[str, list[str]] = {}
    for field in output.split("\0"):
        if field.startswith("worktree "):
            worktree = Path(field.removeprefix("worktree ")).resolve()
            if any(load_owned_install_state(worktree / dept / "install-state.json", worktree) for dept in (".riglock", "dept")):
                owners[str(worktree)] = [str(resolve_git_hooks_dir(worktree)), str(resolve_git_exclude_path(worktree))]
    return owners


def _write_git_owners(registry: Path, owners: dict[str, list[str]]) -> None:
    if not owners:
        registry.unlink(missing_ok=True)
        return
    temp = registry.with_suffix(".tmp")
    temp.write_text(json.dumps(owners, indent=2) + "\n", encoding="utf-8")
    temp.replace(registry)
