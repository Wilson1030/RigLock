"""Universal Runtime Adapters and Non-Invasive Git Hook Chaining for RigLock."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
HARNESSES_DIR = Path(__file__).resolve().parent / "harnesses"

HOOK_START = "# >>> RIGLOCK HOOK START >>>"
HOOK_END = "# <<< RIGLOCK HOOK END <<<"
EVIDENCE_EXCLUDE_ENTRY = ".project/03_EVIDENCE/"

SUPPORTED_HOSTS: tuple[str, ...] = ("orca", "claude-code", "codex", "cursor", "generic")


def render_template(template_text: str, variables: dict[str, str]) -> str:
    """Substitute ``{{KEY}}`` placeholders deterministically."""
    result = template_text
    for key, value in variables.items():
        result = result.replace(f"{{{{{key}}}}}", value)
    return result


def _format_tier_summary(solved: dict[str, Any]) -> str:
    lines: list[str] = []
    for tier_name, spec in solved.get("tiers", {}).items():
        if not spec.get("enabled"):
            lines.append(f"- `{tier_name}`: disabled (0-token gate only)")
        else:
            lines.append(
                f"- `{tier_name}`: `{spec.get('agent')}` / `{spec.get('model')}` ({spec.get('effort')})"
            )
    return "\n".join(lines)


def build_template_variables(
    solved: dict[str, Any],
    *,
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
        "TIER_SUMMARY": _format_tier_summary(solved),
    }


def _render_skills(target_skills_dir: Path, variables: dict[str, str]) -> list[str]:
    written: list[str] = []
    skills_src = TEMPLATES_DIR / "skills"
    if not skills_src.is_dir():
        return written
    for skill_dir in sorted(skills_src.iterdir()):
        tmpl = skill_dir / "SKILL.md.tmpl"
        if not skill_dir.is_dir() or not tmpl.is_file():
            continue
        dest = target_skills_dir / skill_dir.name / "SKILL.md"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(render_template(tmpl.read_text(encoding="utf-8"), variables), encoding="utf-8")
        written.append(str(dest))
    return written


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
) -> dict[str, Any]:
    """Render parameterized RigLock templates to the specified host target."""
    if host not in SUPPORTED_HOSTS:
        raise ValueError(f"Unsupported host {host!r}; expected one of {SUPPORTED_HOSTS}")

    root = Path(target_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    effective_dept = Path(dept_dir).resolve() if dept_dir else (root / "dept" if host == "orca" else root / ".riglock")
    manifest_path = effective_dept / "manifest.json"

    variables = build_template_variables(
        solved,
        bot_name=bot_name,
        bot_slug=bot_slug,
        bot_dir=root,
        dept_dir=effective_dept,
        user_language=user_language,
        manifest_file=manifest_path,
    )

    soul_tmpl = (TEMPLATES_DIR / "SOUL.md.tmpl").read_text(encoding="utf-8")
    charter_tmpl = (TEMPLATES_DIR / "CHARTER.md.tmpl").read_text(encoding="utf-8")
    manifest_tmpl = (TEMPLATES_DIR / "MANIFEST.json.tmpl").read_text(encoding="utf-8")

    soul_rendered = render_template(soul_tmpl, variables)
    charter_rendered = render_template(charter_tmpl, variables)
    manifest_rendered = render_template(manifest_tmpl, variables)

    written_files: list[str] = []
    preserved_files: list[str] = []

    if host == "orca":
        effective_dept.mkdir(parents=True, exist_ok=True)
        soul_path = root / "SOUL.md"
        soul_path.write_text(soul_rendered, encoding="utf-8")
        written_files.append(str(soul_path))

        charter_path = effective_dept / "CHARTER.md"
        charter_path.write_text(charter_rendered, encoding="utf-8")
        written_files.append(str(charter_path))

        if manifest_path.exists() and preserve_manifest:
            preserved_files.append(str(manifest_path))
        else:
            manifest_path.write_text(manifest_rendered, encoding="utf-8")
            written_files.append(str(manifest_path))

        for example_name in ("PROJECTS.md.example", "VAULTS.md.example"):
            target_ex = effective_dept / example_name.replace(".example", "")
            if not target_ex.exists():
                target_ex.write_text((TEMPLATES_DIR / example_name).read_text(encoding="utf-8"), encoding="utf-8")
                written_files.append(str(target_ex))

        written_files.extend(_render_skills(effective_dept / "skills", variables))

    elif host == "claude-code":
        claude_md = root / "CLAUDE.md"
        claude_md.write_text(soul_rendered, encoding="utf-8")
        written_files.append(str(claude_md))
        written_files.extend(_render_skills(root / ".claude" / "skills", variables))

    elif host == "codex":
        agents_md = root / "AGENTS.md"
        agents_md.write_text(soul_rendered, encoding="utf-8")
        written_files.append(str(agents_md))
        written_files.extend(_render_skills(root / ".agents" / "skills", variables))

    elif host == "cursor":
        mdc_path = root / ".cursor" / "rules" / "riglock.mdc"
        mdc_path.parent.mkdir(parents=True, exist_ok=True)
        mdc_path.write_text(_render_cursor_mdc(soul_rendered), encoding="utf-8")
        written_files.append(str(mdc_path))

    elif host == "generic":
        agents_md = root / "AGENTS.md"
        agents_md.write_text(soul_rendered, encoding="utf-8")
        written_files.append(str(agents_md))

    return {
        "host": host,
        "target_root": str(root),
        "written_files": written_files,
        "preserved_files": preserved_files,
    }


def build_riglock_hook_block() -> str:
    """Build the fenced shell snippet for RigLock pre-commit checks."""
    py_posix = Path(sys.executable).as_posix()
    gate_posix = (HARNESSES_DIR / "git_gate.py").as_posix()
    return "\n".join([
        HOOK_START,
        f'"{py_posix}" "{gate_posix}" pre-commit-check || exit $?',
        HOOK_END,
    ])


def chain_pre_commit_hook(repo_root: Path | str) -> dict[str, Any]:
    """Non-invasively append or update the fenced RigLock block in ``.git/hooks/pre-commit``."""
    root = Path(repo_root).resolve()
    hooks_dir = root / ".git" / "hooks"
    if not (root / ".git").exists():
        raise FileNotFoundError(f"Not a git repository: {root}")
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    block = build_riglock_hook_block()

    if hook_path.is_file():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        pattern = re.compile(
            re.escape(HOOK_START) + r".*?" + re.escape(HOOK_END),
            re.DOTALL,
        )
        if pattern.search(existing):
            updated = pattern.sub(block, existing)
            action = "updated"
        else:
            sep = "" if existing.endswith("\n") or not existing else "\n"
            updated = f"{existing}{sep}\n{block}\n"
            action = "chained"
    else:
        updated = f"#!/bin/sh\n\n{block}\n"
        action = "created"

    hook_path.write_text(updated, encoding="utf-8")
    try:
        os.chmod(hook_path, 0o755)
    except OSError:
        pass
    return {"hook_path": str(hook_path), "action": action}


def unchain_pre_commit_hook(repo_root: Path | str) -> dict[str, Any]:
    """Remove only the fenced RigLock block from ``.git/hooks/pre-commit``, preserving user hooks."""
    root = Path(repo_root).resolve()
    hook_path = root / ".git" / "hooks" / "pre-commit"
    if not hook_path.is_file():
        return {"hook_path": str(hook_path), "action": "not_present"}

    existing = hook_path.read_text(encoding="utf-8", errors="replace")
    pattern = re.compile(
        r"\n?" + re.escape(HOOK_START) + r".*?" + re.escape(HOOK_END) + r"\n?",
        re.DOTALL,
    )
    if not pattern.search(existing):
        return {"hook_path": str(hook_path), "action": "no_riglock_block"}

    stripped = pattern.sub("\n", existing).strip()
    if not stripped or stripped == "#!/bin/sh":
        hook_path.unlink()
        return {"hook_path": str(hook_path), "action": "deleted_empty_hook"}

    hook_path.write_text(stripped + "\n", encoding="utf-8")
    return {"hook_path": str(hook_path), "action": "unchained"}


def ensure_git_info_exclude(repo_root: Path | str, entry: str = EVIDENCE_EXCLUDE_ENTRY) -> dict[str, Any]:
    """Add ``.project/03_EVIDENCE/`` to ``.git/info/exclude`` without mutating ``.gitignore``."""
    root = Path(repo_root).resolve()
    info_dir = root / ".git" / "info"
    if not (root / ".git").exists():
        raise FileNotFoundError(f"Not a git repository: {root}")
    info_dir.mkdir(parents=True, exist_ok=True)
    exclude_path = info_dir / "exclude"

    existing = exclude_path.read_text(encoding="utf-8", errors="replace") if exclude_path.is_file() else ""
    lines = [ln.strip() for ln in existing.splitlines()]
    if entry in lines:
        return {"exclude_path": str(exclude_path), "action": "already_present"}

    sep = "" if not existing or existing.endswith("\n") else "\n"
    exclude_path.write_text(f"{existing}{sep}{entry}\n", encoding="utf-8")
    return {"exclude_path": str(exclude_path), "action": "added"}


def remove_git_info_exclude(repo_root: Path | str, entry: str = EVIDENCE_EXCLUDE_ENTRY) -> dict[str, Any]:
    """Remove RigLock's entry from ``.git/info/exclude``."""
    root = Path(repo_root).resolve()
    exclude_path = root / ".git" / "info" / "exclude"
    if not exclude_path.is_file():
        return {"exclude_path": str(exclude_path), "action": "not_present"}
    lines = exclude_path.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [ln for ln in lines if ln.strip() != entry]
    if len(kept) == len(lines):
        return {"exclude_path": str(exclude_path), "action": "not_present"}
    exclude_path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    return {"exclude_path": str(exclude_path), "action": "removed"}
