"""Headless JSON lifecycle engines for RigLock: doctor, upgrade, uninstall, demo."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from riglock import __version__
from riglock.adapters import (
    HOOK_END,
    HOOK_START,
    SUPPORTED_HOSTS,
    TEMPLATES_DIR,
    chain_pre_commit_hook,
    contained_owned_path,
    ensure_git_info_exclude,
    install_host_adapter,
    is_git_repo,
    load_owned_install_state,
    resolve_git_hooks_dir,
    resolve_git_toplevel,
    uninstall_git_resources,
)
from riglock.detect import detect_environment
from riglock.dispatch import DispatchError, resolve_hmac_key_file, validate_hmac_key
from riglock.solver import TIERS, solve_tiers


def _check_entry(name: str, status: str, detail: str, fix_hint: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": name, "status": status, "detail": detail}
    if fix_hint:
        entry["fix_hint"] = fix_hint
    return entry


def _validate_manifest(manifest_path: Path) -> tuple[str, str, str | None]:
    if not manifest_path.is_file():
        return ("warn", f"Manifest not found at {manifest_path}", "Run install/init to generate manifest.json.")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ("fail", f"Invalid JSON in {manifest_path}: {exc}", "Repair or regenerate manifest.json.")
    if not isinstance(data, dict) or not isinstance(data.get("model_tiers"), dict):
        return ("fail", f"Manifest missing 'model_tiers' object: {manifest_path}", "Ensure manifest follows riglock-manifest-v1.")
    missing = [t for t in TIERS if t not in data["model_tiers"]]
    if missing:
        return ("warn", f"Manifest missing tiers: {', '.join(missing)}", "Run `riglock solve` to preview tier assignments, then update the manifest.")
    return ("ok", f"Valid manifest schema at {manifest_path}", None)


def _read_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def infer_install_context(
    *,
    target_root: Path | str | None = None,
    repo_root: Path | str | None = None,
    host: str | None = None,
    dept_dir: Path | str | None = None,
    manifest_path: Path | str | None = None,
) -> dict[str, Any]:
    """Infer target_root, host, dept_dir, manifest_path, install_state, and repo_root."""
    resolved_target = Path(target_root or repo_root or Path.cwd()).expanduser().resolve()
    git_candidate = Path(repo_root).expanduser().resolve() if repo_root is not None else resolved_target
    resolved_repo = resolve_git_toplevel(git_candidate) if is_git_repo(git_candidate) else None
    if target_root is None and repo_root is None and dept_dir is None and resolved_repo is not None:
        if not any(load_owned_install_state(resolved_target / name / "install-state.json", resolved_target)
                   for name in (".riglock", "dept")):
            resolved_target = resolved_repo

    candidate_depts: list[Path] = []
    if dept_dir is not None:
        candidate_depts.append(Path(dept_dir).expanduser().resolve())
    if host == "orca":
        candidate_depts.extend([resolved_target / "dept", resolved_target / ".riglock"])
    else:
        candidate_depts.extend([resolved_target / ".riglock", resolved_target / "dept"])

    state: dict[str, Any] = {}
    state_path: Path | None = None
    manifest: dict[str, Any] = {}
    resolved_manifest: Path | None = Path(manifest_path).expanduser().resolve() if manifest_path else None
    effective_dept: Path | None = Path(dept_dir).expanduser().resolve() if dept_dir else None

    for cand in candidate_depts:
        sp = cand / "install-state.json"
        mp = cand / "manifest.json"
        candidate_state = load_owned_install_state(sp, resolved_target)
        if candidate_state and not state:
            state = candidate_state
            state_path = sp
            effective_dept = cand
            if manifest_path is None:
                resolved_manifest = mp
                manifest = _read_json_dict(mp)
        if mp.is_file() and not manifest:
            manifest = _read_json_dict(mp)
            if resolved_manifest is None:
                resolved_manifest = mp
            if effective_dept is None:
                effective_dept = cand

    if resolved_manifest is not None and resolved_manifest.is_file() and not manifest:
        manifest = _read_json_dict(resolved_manifest)

    inferred_host = host
    if not inferred_host:
        for cand_host in (state.get("host"), manifest.get("host")):
            if isinstance(cand_host, str) and cand_host in SUPPORTED_HOSTS:
                inferred_host = cand_host
                break
    if not inferred_host:
        if (resolved_target / "dept" / "manifest.json").is_file() or (resolved_target / "SOUL.md").is_file():
            inferred_host = "orca"
        elif (resolved_target / "CLAUDE.md").is_file():
            inferred_host = "claude-code"
        elif (resolved_target / ".cursor" / "rules" / "riglock.mdc").is_file():
            inferred_host = "cursor"
        elif (resolved_target / "AGENTS.md").is_file():
            inferred_host = "codex" if (resolved_target / ".agents" / "skills").is_dir() else "generic"

    if effective_dept is None and inferred_host:
        effective_dept = resolved_target / ("dept" if inferred_host == "orca" else ".riglock")
    if resolved_manifest is None and effective_dept is not None:
        resolved_manifest = effective_dept / "manifest.json"

    return {
        "target_root": resolved_target,
        "repo_root": resolved_repo,
        "host": inferred_host,
        "dept_dir": effective_dept,
        "manifest_path": resolved_manifest,
        "manifest": manifest,
        "state_path": state_path,
        "state": state,
    }


def run_doctor(
    repo_root: Path | str | None = None,
    manifest_path: Path | str | None = None,
    key_file: Path | str | None = None,
) -> dict[str, Any]:
    """Run deterministic environment, hook, manifest, HMAC key, and spine checks."""
    env_info = detect_environment(cwd=repo_root)
    checks: list[dict[str, Any]] = []

    py_ok = env_info["python"]["supported"]
    checks.append(
        _check_entry(
            "python",
            "ok" if py_ok else "fail",
            f"Python {env_info['python']['version']}",
            None if py_ok else "Install Python 3.10 or newer.",
        )
    )

    git_ok = env_info["tools"]["git"]["available"]
    checks.append(
        _check_entry(
            "git",
            "ok" if git_ok else "fail",
            env_info["tools"]["git"]["version"] or "git not found",
            None if git_ok else "Install Git and ensure `git` is on PATH.",
        )
    )

    from riglock.harnesses import spine_adapter

    bitelock_bin = spine_adapter.detect_bitelock_binary()
    spine_backend = "python"
    checks.append(
        _check_entry(
            "spine",
            "ok",
            "Default staged guard: python" + (f" (optional BiteLock: {bitelock_bin})" if bitelock_bin else ""),
        )
    )

    resolved_key = resolve_hmac_key_file(key_file)
    try:
        key_present = validate_hmac_key(resolved_key, Path(repo_root).resolve() if repo_root is not None else None) is not None
        key_status = (
            "ok" if key_present else "warn",
            f"HMAC key {'present' if key_present else 'not yet initialized'} at {resolved_key}",
            None if key_present else "Key is auto-created on first coordinator dispatch/sign.",
        )
    except DispatchError as exc:
        key_status = ("fail", str(exc), "Use a file with 64 hexadecimal characters outside repositories and evidence.")
    checks.append(_check_entry("hmac_key", *key_status))

    if repo_root is not None:
        root = Path(repo_root).resolve()
        if not is_git_repo(root):
            checks.append(_check_entry("git_hook", "warn", f"Not a git repository: {root}", "Run `git init` first."))
        else:
            hook_path = resolve_git_hooks_dir(root) / "pre-commit"
            if hook_path.is_file():
                txt = hook_path.read_text(encoding="utf-8", errors="replace")
                has_block = HOOK_START in txt and HOOK_END in txt
                checks.append(
                    _check_entry(
                        "git_hook",
                        "ok" if has_block else "warn",
                        f"pre-commit hook {'chained with RigLock' if has_block else 'exists without RigLock block'} ({hook_path})",
                        None if has_block else "Run hook chaining to install the RigLock pre-commit wrapper.",
                    )
                )
            else:
                checks.append(
                    _check_entry(
                        "git_hook",
                        "ok",
                        "Hook-free mode (manual/CI via 'riglock check'; pass --with-hook to opt in)",
                    )
                )
        try:
            from riglock.tasks.state import stale_locks_report

            stale = stale_locks_report(root)
            if stale:
                summary = ", ".join(f"{s['task_id']} (pid {s.get('pid')})" for s in stale)
                checks.append(_check_entry(
                    "task_locks",
                    "warn",
                    f"Stale task write lock(s): {summary}",
                    "Inspect with `riglock task status` and release explicitly with "
                    "`riglock task approve --task <id> --release-stale`.",
                ))
        except Exception:
            pass

    if manifest_path is not None:
        m_status, m_detail, m_hint = _validate_manifest(Path(manifest_path))
        checks.append(_check_entry("manifest", m_status, m_detail, m_hint))

    available_clis = [k for k, v in env_info["clis"].items() if v.get("available")]
    checks.append(_check_entry("clis", "ok", f"Detected CLIs: {', '.join(available_clis) if available_clis else 'none'}"))

    statuses = {c["status"] for c in checks}
    overall = "fail" if "fail" in statuses else ("warn" if "warn" in statuses else "ok")
    fix_hints = [c["fix_hint"] for c in checks if c.get("fix_hint")]
    return {
        "status": overall,
        "spine_backend": spine_backend,
        "checks": checks,
        "fix_hints": fix_hints,
    }


def run_upgrade(
    host: str | None = None,
    target_root: Path | str | None = None,
    *,
    dept_dir: Path | str | None = None,
    manifest_path: Path | str | None = None,
    user_language: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Update RigLock templates/skills while strictly preserving user manifest.json."""
    ctx = infer_install_context(
        target_root=target_root,
        host=host,
        dept_dir=dept_dir,
        manifest_path=manifest_path,
    )
    resolved_host = ctx["host"]
    root: Path = ctx["target_root"]
    if not resolved_host or (host is None and not ctx["state"]):
        return {
            "status": "error",
            "error": f"No existing RigLock installation found in {root}; pass --host explicitly or run `riglock init` first.",
        }

    effective_dept: Path = ctx["dept_dir"] or (root / "dept" if resolved_host == "orca" else root / ".riglock")
    resolved_manifest: Path = ctx["manifest_path"] or (effective_dept / "manifest.json")

    solved = solve_tiers([])
    bot_name = "RigLock Coordinator"
    bot_slug = "riglock-coordinator"
    lang = user_language or "English"

    if resolved_manifest.is_file():
        data = _read_json_dict(resolved_manifest)
        bot_name = str(data.get("bot_name", bot_name))
        bot_slug = str(data.get("bot_slug", bot_slug))
        lang = user_language or str(data.get("language_mandate", {}).get("user_facing", lang))
        if isinstance(data.get("model_tiers"), dict):
            solved = {
                "mode": data.get("solver_mode", "custom"),
                "cost_profile": data.get("cost_profile", "balanced"),
                "tiers": data["model_tiers"],
            }

    result = install_host_adapter(
        resolved_host,
        root,
        solved,
        bot_name=bot_name,
        bot_slug=bot_slug,
        dept_dir=effective_dept,
        user_language=lang,
        preserve_manifest=True,
        force=force,
    )
    return {
        "status": "upgraded",
        "manifest_preserved": resolved_manifest.is_file(),
        **result,
    }


def maybe_lazy_refresh_repo(
    cwd: Path | str | None = None,
    *,
    interactive_tty: bool | None = None,
    offline: bool = False,
    dry_run: bool = False,
    stream: Any = None,
) -> dict[str, Any]:
    """Lazily refresh unmodified RigLock-owned entrypoint files on interactive TTY runs.

    STRICT SAFETY INVARIANTS (Audit B7):
    - NEVER writes repo files on non-TTY / agent / CI / dry-run calls.
    - Checks recorded per-file SHA-256 against current file bytes before overwriting.
    - Skips and warns on user-modified files or legacy installs without recorded hashes.
    """
    import hashlib

    from riglock.updater import is_ci_env, is_newer_version

    out_stream = sys.stderr if stream is None else stream
    is_tty = bool(out_stream.isatty()) if interactive_tty is None else interactive_tty
    if not is_tty or dry_run or is_ci_env():
        return {"refreshed": False, "reason": "non-interactive"}

    try:
        ctx = infer_install_context(target_root=cwd or Path.cwd())
        state = ctx.get("state") or {}
        state_path = ctx.get("state_path")
        if not state or not state_path or not Path(state_path).is_file():
            return {"refreshed": False, "reason": "no-install-state"}

        recorded_ver = str(state.get("riglock_version") or "").strip()
        if recorded_ver and not is_newer_version(__version__, recorded_ver):
            return {"refreshed": False, "reason": "up-to-date"}

        owned_list = [str(p) for p in state.get("owned_files", [])]
        recorded_hashes = state.get("owned_file_hashes") if isinstance(state.get("owned_file_hashes"), dict) else {}

        # If legacy install (no hashes recorded), do NOT silently overwrite — warn once!
        if not recorded_hashes:
            out_stream.write(
                f"RigLock templates may be outdated (installed {recorded_ver or 'pre-0.3.0'} -> {__version__}). "
                "Run `riglock upgrade --templates` to review/refresh.\n"
            )
            out_stream.flush()
            return {"refreshed": False, "reason": "legacy-no-hashes", "skipped": owned_list}

        # Check every owned file: preserve any file modified by the user
        user_modified: list[str] = []
        refreshed_candidates: list[str] = []
        manifest_resolved = str(Path(ctx["manifest_path"]).resolve()) if ctx.get("manifest_path") else ""
        for raw_p in owned_list:
            p = Path(raw_p)
            resolved = str(p.resolve())
            if resolved == manifest_resolved or not p.is_file():
                continue
            expected_sha = recorded_hashes.get(resolved) or recorded_hashes.get(raw_p)
            if not expected_sha:
                user_modified.append(raw_p)
                continue
            current_sha = hashlib.sha256(p.read_bytes()).hexdigest()
            if current_sha != expected_sha:
                user_modified.append(raw_p)
            else:
                refreshed_candidates.append(resolved)

        if user_modified:
            names = ", ".join(Path(p).name for p in user_modified)
            out_stream.write(
                f"Skipped refreshing user-modified RigLock file(s): {names} (run `riglock upgrade --templates` to review).\n"
            )
            out_stream.flush()

        # Backup user-modified bytes so install_host_adapter refresh never clobbers them
        saved_user_bytes: dict[str, bytes] = {}
        for mod_p in user_modified:
            mp = Path(mod_p)
            if mp.is_file():
                saved_user_bytes[str(mp.resolve())] = mp.read_bytes()

        res = run_upgrade(
            ctx.get("host"),
            ctx.get("target_root"),
            dept_dir=ctx.get("dept_dir"),
            manifest_path=ctx.get("manifest_path"),
            force=False,
        )

        # Restore any user-modified files byte-for-byte
        for mod_resolved, orig_bytes in saved_user_bytes.items():
            Path(mod_resolved).write_bytes(orig_bytes)

        if refreshed_candidates and res.get("status") == "upgraded":
            out_stream.write(
                f"RigLock refreshed {len(refreshed_candidates)} unmodified managed file(s) ({recorded_ver or 'unknown'} -> {__version__}).\n"
            )
            out_stream.flush()
            return {
                "refreshed": True,
                "from": recorded_ver,
                "to": __version__,
                "refreshed_files": refreshed_candidates,
                "skipped_user_modified": user_modified,
            }
        return {
            "refreshed": False,
            "reason": "no-unmodified-files",
            "skipped_user_modified": user_modified,
        }
    except Exception:
        return {"refreshed": False, "reason": "error"}


def _riglock_skill_names() -> list[str]:
    skills_dir = TEMPLATES_DIR / "skills"
    if not skills_dir.is_dir():
        return []
    return [d.name for d in skills_dir.iterdir() if d.is_dir()]


def _looks_like_riglock_file(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    markers = ("RigLock Runtime", "RigLock Engineering Charter", "riglock-manifest-v1", "RigLock engineering governance")
    return any(m in text for m in markers)


def _prune_empty_dirs(start_dir: Path, stop_at: Path) -> None:
    stop_resolved = stop_at.resolve()
    cur = start_dir
    while cur.is_dir():
        resolved = cur.resolve()
        if resolved == stop_resolved or not resolved.is_relative_to(stop_resolved):
            return
        try:
            if any(cur.iterdir()):
                return
            cur.rmdir()
        except OSError:
            return
        cur = cur.parent


def run_uninstall(
    repo_root: Path | str | None = None,
    host: str | None = None,
    target_root: Path | str | None = None,
    dept_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Cleanly remove RigLock hooks, owned excludes, and RigLock-owned files without touching user files."""
    ctx = infer_install_context(
        target_root=target_root,
        repo_root=repo_root,
        host=host,
        dept_dir=dept_dir,
    )
    root: Path = ctx["target_root"]
    resolved_repo: Path | None = ctx["repo_root"]
    resolved_host: str | None = ctx["host"]
    effective_dept: Path | None = ctx["dept_dir"]
    state: dict[str, Any] = ctx["state"]
    state_path: Path | None = ctx["state_path"]

    removed_files: list[str] = []
    preserved_files: list[str] = []
    hook_result: dict[str, Any] | None = None
    exclude_result: dict[str, Any] | None = None

    if state and resolved_repo is not None and is_git_repo(root) and resolve_git_toplevel(root) == resolved_repo:
        hook_result, exclude_result = uninstall_git_resources(resolved_repo)

    root_res = root.resolve()

    def _unlink_owned(path: Path) -> None:
        safe = contained_owned_path(path, root_res)
        if safe is None or not safe.is_file():
            return
        safe.unlink()
        removed_files.append(str(safe))
        _prune_empty_dirs(safe.parent, root_res)

    if state:
        for raw in state.get("owned_files", []):
            if isinstance(raw, str):
                _unlink_owned(Path(raw))
        for raw_p in state.get("preserved_user_files", []):
            if isinstance(raw_p, str) and Path(raw_p).exists():
                preserved_files.append(raw_p)
        if state_path:
            _unlink_owned(state_path)
    elif resolved_host and (target_root is not None or state_path is not None or (effective_dept and effective_dept.is_dir())):
        skill_names = _riglock_skill_names()
        eff_dept = effective_dept or (root / "dept" if resolved_host == "orca" else root / ".riglock")
        agents_layout = ([root / "AGENTS.md"], root / ".agents" / "skills")
        host_files = {
            "orca": ([root / "SOUL.md", eff_dept / "CHARTER.md"], eff_dept / "skills"),
            "claude-code": ([root / "CLAUDE.md"], root / ".claude" / "skills"),
            "codex": agents_layout,
            "cursor": ([root / ".cursor" / "rules" / "riglock.mdc"], None),
            "grok": agents_layout,
            "gemini": agents_layout,
            "deepseek": agents_layout,
            "generic": ([root / "AGENTS.md"], None),
        }
        base_files, skills_root = host_files.get(resolved_host, ([], None))
        candidates = list(base_files)
        if skills_root is not None:
            candidates.extend(skills_root / s / "SKILL.md" for s in skill_names)

        for path in candidates:
            if not path.is_file():
                continue
            if _looks_like_riglock_file(path):
                _unlink_owned(path)
            else:
                preserved_files.append(str(path))

    return {
        "status": "uninstalled",
        "target_root": str(root),
        "host": resolved_host,
        "hook": hook_result,
        "exclude": exclude_result,
        "removed_files": removed_files,
        "preserved_files": preserved_files,
    }


def _git_cmd(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def run_demo() -> dict[str, Any]:
    """Run an isolated end-to-end 0-token gate demo: violation -> block -> Strike-1 fix -> pass."""
    steps: list[dict[str, Any]] = []
    gate_script = Path(__file__).resolve().parent / "harnesses" / "git_gate.py"

    with tempfile.TemporaryDirectory(prefix="riglock_demo_") as tmp:
        repo = Path(tmp) / "demo_repo"
        repo.mkdir(parents=True, exist_ok=True)
        _git_cmd(repo, "init")
        _git_cmd(repo, "config", "user.name", "RigLock Demo")
        _git_cmd(repo, "config", "user.email", "demo@riglock.local")

        app_file = repo / "app.py"
        app_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        _git_cmd(repo, "add", "app.py")
        _git_cmd(repo, "commit", "-m", "chore: initial commit")
        steps.append({"step": "init_repo", "status": "ok", "detail": "Initialized isolated temporary Git repo."})

        chain_info = chain_pre_commit_hook(repo)
        exclude_info = ensure_git_info_exclude(repo)
        steps.append({"step": "install_hook", "status": "ok", "detail": chain_info["action"], "exclude": exclude_info["action"]})

        # Stage a policy-violating change (banned .env file + unused import in app.py).
        env_file = repo / ".env"
        env_file.write_text("SECRET_TOKEN=demo_only_not_real\n", encoding="utf-8")
        app_file.write_text("import os\n\ndef add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        _git_cmd(repo, "add", ".env", "app.py")

        env_vars = {
            **os.environ,
            "RIGLOCK_WORKTREE_ROOT": str(Path(tmp) / "wt"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        def _run_pre_commit() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-B", str(gate_script), "pre-commit-check", "--repo", str(repo), "--format", "json"],
                cwd=str(repo),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env_vars,
                check=False,
            )

        blocked = _run_pre_commit()
        steps.append({
            "step": "violating_gate_check",
            "exit_code": blocked.returncode,
            "blocked": blocked.returncode != 0,
            "output": (blocked.stdout or blocked.stderr).strip(),
        })
        if blocked.returncode == 0:
            return {"status": "fail", "reason": "Expected 0-token gate to block violating change.", "steps": steps}

        # Apply Strike-1 fix: unstage/remove .env and remove unused import.
        _git_cmd(repo, "reset", "HEAD", ".env")
        env_file.unlink()
        app_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        _git_cmd(repo, "add", "app.py")

        passed = _run_pre_commit()
        steps.append({
            "step": "strike_1_fix_gate_check",
            "exit_code": passed.returncode,
            "passed": passed.returncode == 0,
            "output": (passed.stdout or passed.stderr).strip(),
        })
        if passed.returncode != 0:
            return {"status": "fail", "reason": "Expected 0-token gate to pass after Strike-1 fix.", "steps": steps}

    return {"status": "pass", "cleaned_up": True, "steps": steps}
