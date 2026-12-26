"""Single Python library skeleton scaffolder (``riglock skeleton init``)."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

SKELETON_SCHEMA = "riglock-skeleton-v1"
SKELETON_ID = "python-lib"
SKELETONS: tuple[str, ...] = ("python-lib",)
SKELETON_FILES = frozenset({
    ".project/FEATURE_MAP.json",
    ".project/RISK_POLICY.json",
    ".riglock/architecture_boundaries.json",
    ".riglock/baseline.json",
    ".riglock/invariants/no-bare-except.json",
    ".riglock/invariants/no-eval.json",
    ".riglock/invariants/no-print-in-lib.json",
    "README.md",
    "pyproject.toml",
    "skeleton_tests/test_smoke.py",
    "src/python_lib/__init__.py",
})
SKELETONS_DIR = Path(__file__).resolve().parent.parent / "skeletons"
# The skeleton source stores its test layout under a non-"tests" path so release
# archives (which forbid shipped test directories) stay clean; init materializes it.
PATH_REMAP: tuple[tuple[str, str], ...] = (("skeleton_tests/", "tests/"),)


def _remap(rel: str) -> str:
    for prefix, replacement in PATH_REMAP:
        if rel.startswith(prefix):
            return replacement + rel[len(prefix):]
    return rel


def _is_link(path: Path) -> bool:
    """True for symlinks and Windows junctions (never write through either)."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    checker = getattr(os.path, "isjunction", None)
    if callable(checker):
        try:
            return bool(checker(path))
        except OSError:
            return True
    return False


def _unsafe_link_paths(dest_root: Path, rels: Sequence[str]) -> list[str]:
    """Return any symlink/junction component (or escaping parent) blocking a target path."""
    unsafe: list[str] = []
    try:
        root_resolved = dest_root.resolve()
    except OSError:
        root_resolved = dest_root
    for rel in rels:
        current = dest_root
        parts = PurePosixPath(rel).parts
        for part in parts:
            current = current / part
            if _is_link(current):
                try:
                    label = current.relative_to(dest_root).as_posix()
                except ValueError:
                    label = str(current)
                unsafe.append(label)
                break
        else:
            parent = dest_root / PurePosixPath(rel).parent
            try:
                if parent.exists() and not parent.resolve().is_relative_to(root_resolved):
                    unsafe.append(PurePosixPath(rel).parent.as_posix())
            except OSError:
                unsafe.append(PurePosixPath(rel).as_posix())
    return sorted({item for item in unsafe if item and item != "."})


def list_skeletons() -> list[str]:
    root = SKELETONS_DIR
    if not root.is_dir():
        return []
    return sorted(entry.name for entry in root.iterdir() if entry.is_dir() and entry.name in SKELETONS)


def _skeleton_root(skeleton: str) -> Path:
    if skeleton not in SKELETONS:
        raise ValueError(f"Unknown skeleton '{skeleton}'. Available: {', '.join(SKELETONS)}")
    root = (SKELETONS_DIR / skeleton).resolve()
    if not root.is_dir() or not root.is_relative_to(SKELETONS_DIR.resolve()):
        raise ValueError(f"Skeleton directory is missing: {root}")
    return root


SKELETON_IGNORE_DIRS = frozenset({"__pycache__", ".ruff_cache", ".mypy_cache", ".pytest_cache"})
SKELETON_IGNORE_SUFFIXES = (".pyc", ".pyo")


def _is_skeleton_cache_artifact(rel: Path) -> bool:
    """True for transient tool caches that a developer checkout may leave inside the skeleton."""
    if rel.suffix.lower() in SKELETON_IGNORE_SUFFIXES:
        return True
    return any(part in SKELETON_IGNORE_DIRS for part in rel.parts)


def _iter_skeleton_files(root: Path) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for path in sorted(root.rglob("*")):
        if path.is_dir() or path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root)
        if _is_skeleton_cache_artifact(rel):
            continue
        files.append((_remap(rel.as_posix()), path))
    return files


def _write_skeleton(dest_root: Path, skeleton: str, files: list[tuple[str, Path]], conflicts: list[str]) -> dict[str, Any]:
    written: list[str] = []
    try:
        dest_root.mkdir(parents=True, exist_ok=True)
        for rel, src in files:
            dest = dest_root / rel
            parent = dest.parent
            while True:
                if _is_link(dest) or _is_link(parent):
                    return {
                        "status": "fail", "schema": SKELETON_SCHEMA, "code": "TARGET_SYMLINK_UNSAFE",
                        "error": f"Refusing to write through symlink/junction path: {rel}",
                        "target": str(dest_root), "unsafe": [rel], "files": written,
                    }
                if parent == dest_root or parent.parent == parent:
                    break
                parent = parent.parent
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(src.read_bytes())
            written.append(rel)
    except OSError as exc:
        return {"status": "fail", "schema": SKELETON_SCHEMA, "code": "WRITE_FAILED",
                "error": str(exc), "target": str(dest_root), "files": written}
    return {
        "status": "ok",
        "schema": SKELETON_SCHEMA,
        "skeleton": skeleton,
        "target": str(dest_root),
        "files": sorted(written),
        "conflicts_overwritten": sorted(conflicts),
    }


def _conflicts(dest_root: Path, files: list[tuple[str, Path]], unsafe: list[str]) -> list[str]:
    if unsafe:
        return []
    conflicts: list[str] = []
    for rel, src in files:
        dest = dest_root / rel
        if _is_link(dest):
            unsafe.append(rel)
            continue
        if dest.is_file():
            try:
                if dest.read_bytes() != src.read_bytes():
                    conflicts.append(rel)
            except OSError:
                conflicts.append(rel)
    return conflicts


def init_skeleton(
    target: str | Path,
    *,
    skeleton: str = SKELETON_ID,
    force: bool = False,
) -> dict[str, Any]:
    """Copy the stdlib-only Python library skeleton into ``target``."""
    try:
        source_root = _skeleton_root(skeleton)
    except ValueError as exc:
        return {"status": "fail", "schema": SKELETON_SCHEMA, "code": "SKELETON_UNKNOWN", "error": str(exc)}
    dest_root = Path(target).expanduser().resolve()
    if dest_root.exists() and not dest_root.is_dir():
        return {"status": "fail", "schema": SKELETON_SCHEMA, "code": "TARGET_NOT_DIRECTORY",
                "error": f"Target exists and is not a directory: {dest_root}"}
    files = _iter_skeleton_files(source_root)
    missing = SKELETON_FILES.difference(src.relative_to(source_root).as_posix() for _, src in files)
    if missing:
        return {"status": "fail", "schema": SKELETON_SCHEMA, "code": "SKELETON_INCOMPLETE",
                "error": "Missing skeleton files: " + ", ".join(sorted(missing))}
    unsafe = _unsafe_link_paths(dest_root, [rel for rel, _ in files])
    conflicts = _conflicts(dest_root, files, unsafe)
    if unsafe:
        return {
            "status": "fail", "schema": SKELETON_SCHEMA, "code": "TARGET_SYMLINK_UNSAFE",
            "error": "Refusing to write through symlink/junction path(s): " + ", ".join(unsafe[:5]),
            "target": str(dest_root), "unsafe": sorted(set(unsafe)), "files": [],
        }
    if conflicts and not force:
        return {
            "status": "fail", "schema": SKELETON_SCHEMA, "code": "TARGET_NOT_EMPTY",
            "error": f"{len(conflicts)} skeleton file(s) already exist in {dest_root} with different content.",
            "target": str(dest_root), "conflicts": conflicts, "files": [],
        }
    return _write_skeleton(dest_root, skeleton, files, conflicts)


def render_skeleton_text(payload: Mapping[str, Any]) -> str:
    lines = [f"skeleton: {payload.get('status')} ({payload.get('schema', SKELETON_SCHEMA)})"]
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    if payload.get("target"):
        lines.append(f"target: {payload['target']}")
    for rel in payload.get("files") or []:
        lines.append(f"  + {rel}")
    return "\n".join(lines) + "\n"
