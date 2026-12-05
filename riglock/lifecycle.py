"""Headless JSON lifecycle engines for RigLock: doctor, upgrade, uninstall, demo."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from riglock.adapters import (
    HOOK_END,
    HOOK_START,
    TEMPLATES_DIR,
    chain_pre_commit_hook,
    ensure_git_info_exclude,
    install_host_adapter,
    remove_git_info_exclude,
    unchain_pre_commit_hook,
)
from riglock.detect import detect_environment
from riglock.dispatch import resolve_hmac_key_file
from riglock.harnesses import spine_adapter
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
        return ("warn", f"Manifest missing tiers: {', '.join(missing)}", "Run `riglock solve` to populate all 8 tiers.")
    return ("ok", f"Valid manifest schema at {manifest_path}", None)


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

    bitelock_bin = spine_adapter.detect_bitelock_binary()
    spine_backend = "bitelock" if bitelock_bin else "python"
    checks.append(
        _check_entry(
            "spine",
            "ok",
            f"Active spine: {spine_backend}" + (f" ({bitelock_bin})" if bitelock_bin else " (0-dep fallback)"),
        )
    )

    resolved_key = resolve_hmac_key_file(key_file)
    if repo_root is not None:
        try:
            resolved_key.relative_to(Path(repo_root).resolve())
            key_status = ("fail", f"HMAC key is inside repository: {resolved_key}", "Move key outside repo (~/.riglock_secrets/).")
        except ValueError:
            key_status = (
                "ok" if resolved_key.is_file() else "warn",
                f"HMAC key {'present' if resolved_key.is_file() else 'not yet initialized'} at {resolved_key}",
                None if resolved_key.is_file() else "Key is auto-created on first coordinator dispatch/sign.",
            )
    else:
        key_status = (
            "ok" if resolved_key.is_file() else "warn",
            f"HMAC key {'present' if resolved_key.is_file() else 'not yet initialized'} at {resolved_key}",
            None if resolved_key.is_file() else "Key is auto-created on first coordinator dispatch/sign.",
        )
    checks.append(_check_entry("hmac_key", *key_status))

    if repo_root is not None:
        root = Path(repo_root).resolve()
        hook_path = root / ".git" / "hooks" / "pre-commit"
        if not (root / ".git").exists():
            checks.append(_check_entry("git_hook", "warn", f"Not a git repository: {root}", "Run `git init` first."))
        elif hook_path.is_file():
            txt = hook_path.read_text(encoding="utf-8", errors="replace")
            has_block = HOOK_START in txt and HOOK_END in txt
            checks.append(
                _check_entry(
                    "git_hook",
                    "ok" if has_block else "warn",
                    f"pre-commit hook {'chained with RigLock' if has_block else 'exists without RigLock block'}",
                    None if has_block else "Run hook chaining to append the fenced RigLock block.",
                )
            )
        else:
            checks.append(_check_entry("git_hook", "warn", "No .git/hooks/pre-commit installed", "Run hook chaining to install."))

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
    host: str,
    target_root: Path | str,
    *,
    dept_dir: Path | str | None = None,
    manifest_path: Path | str | None = None,
    user_language: str | None = None,
) -> dict[str, Any]:
    """Update RigLock templates/skills while strictly preserving user manifest.json."""
    root = Path(target_root).resolve()
    effective_dept = Path(dept_dir).resolve() if dept_dir else (root / "dept" if host == "orca" else root / ".riglock")
    resolved_manifest = Path(manifest_path).resolve() if manifest_path else (effective_dept / "manifest.json")

    solved = solve_tiers([])
    bot_name = "RigLock Coordinator"
    bot_slug = "riglock-coordinator"
    lang = user_language or "English"

    if resolved_manifest.is_file():
        data = json.loads(resolved_manifest.read_text(encoding="utf-8"))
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
        host,
        root,
        solved,
        bot_name=bot_name,
        bot_slug=bot_slug,
        dept_dir=effective_dept,
        user_language=lang,
        preserve_manifest=True,
    )
    return {
        "status": "upgraded",
        "manifest_preserved": resolved_manifest.is_file(),
        **result,
    }


def _riglock_skill_names() -> list[str]:
    skills_dir = TEMPLATES_DIR / "skills"
    if not skills_dir.is_dir():
        return []
    return [d.name for d in skills_dir.iterdir() if d.is_dir()]


def run_uninstall(
    repo_root: Path | str | None = None,
    host: str | None = None,
    target_root: Path | str | None = None,
    dept_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Cleanly remove fenced hook blocks and RigLock-managed files without touching user code."""
    removed_files: list[str] = []
    hook_result: dict[str, Any] | None = None
    exclude_result: dict[str, Any] | None = None

    if repo_root is not None:
        hook_result = unchain_pre_commit_hook(repo_root)
        exclude_result = remove_git_info_exclude(repo_root)

    if host and target_root:
        root = Path(target_root).resolve()
        skill_names = _riglock_skill_names()
        candidates: list[Path] = []
        if host == "orca":
            eff_dept = Path(dept_dir).resolve() if dept_dir else (root / "dept")
            candidates.extend([root / "SOUL.md", eff_dept / "CHARTER.md", eff_dept / "manifest.json"])
            for s in skill_names:
                candidates.append(eff_dept / "skills" / s / "SKILL.md")
        elif host == "claude-code":
            candidates.append(root / "CLAUDE.md")
            for s in skill_names:
                candidates.append(root / ".claude" / "skills" / s / "SKILL.md")
        elif host == "codex":
            candidates.append(root / "AGENTS.md")
            for s in skill_names:
                candidates.append(root / ".agents" / "skills" / s / "SKILL.md")
        elif host == "cursor":
            candidates.append(root / ".cursor" / "rules" / "riglock.mdc")
        elif host == "generic":
            candidates.append(root / "AGENTS.md")

        for path in candidates:
            if path.is_file():
                path.unlink()
                removed_files.append(str(path))
                # Prune empty skill subdirectories created by RigLock.
                parent = path.parent
                if parent.name in skill_names and not any(parent.iterdir()):
                    parent.rmdir()

    return {
        "status": "uninstalled",
        "hook": hook_result,
        "exclude": exclude_result,
        "removed_files": removed_files,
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

        env_vars = {**os.environ, "RIGLOCK_WORKTREE_ROOT": str(Path(tmp) / "wt")}
        blocked = subprocess.run(
            [sys.executable, str(gate_script), "pre-commit-check", "--repo", str(repo), "--format", "json"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env_vars,
            check=False,
        )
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

        passed = subprocess.run(
            [sys.executable, str(gate_script), "pre-commit-check", "--repo", str(repo), "--format", "json"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env_vars,
            check=False,
        )
        steps.append({
            "step": "strike_1_fix_gate_check",
            "exit_code": passed.returncode,
            "passed": passed.returncode == 0,
            "output": (passed.stdout or passed.stderr).strip(),
        })
        if passed.returncode != 0:
            return {"status": "fail", "reason": "Expected 0-token gate to pass after Strike-1 fix.", "steps": steps}

    return {"status": "pass", "cleaned_up": True, "steps": steps}
