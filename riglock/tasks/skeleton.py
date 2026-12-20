"""Single Python library skeleton scaffolder (``riglock skeleton init``)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

SKELETON_SCHEMA = "riglock-skeleton-v1"
SKELETON_ID = "python-lib"
SKELETONS: tuple[str, ...] = ("python-lib",)
SKELETONS_DIR = Path(__file__).resolve().parent.parent / "skeletons"
# The skeleton source stores its test layout under a non-"tests" path so release
# archives (which forbid shipped test directories) stay clean; init materializes it.
PATH_REMAP: tuple[tuple[str, str], ...] = (("skeleton_tests/", "tests/"),)


def _remap(rel: str) -> str:
    for prefix, replacement in PATH_REMAP:
        if rel.startswith(prefix):
            return replacement + rel[len(prefix):]
    return rel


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


def _iter_skeleton_files(root: Path) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for path in sorted(root.rglob("*")):
        if path.is_dir() or path.is_symlink() or not path.is_file():
            continue
        files.append((_remap(path.relative_to(root).as_posix()), path))
    return files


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
    conflicts: list[str] = []
    for rel, src in files:
        dest = dest_root / rel
        if dest.is_symlink():
            conflicts.append(rel)
            continue
        if dest.is_file():
            try:
                if dest.read_bytes() != src.read_bytes():
                    conflicts.append(rel)
            except OSError:
                conflicts.append(rel)
    if conflicts and not force:
        return {
            "status": "fail", "schema": SKELETON_SCHEMA, "code": "TARGET_NOT_EMPTY",
            "error": f"{len(conflicts)} skeleton file(s) already exist in {dest_root} with different content.",
            "target": str(dest_root), "conflicts": conflicts, "files": [],
        }
    written: list[str] = []
    try:
        dest_root.mkdir(parents=True, exist_ok=True)
        for rel, src in files:
            dest = dest_root / rel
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


def render_skeleton_text(payload: Mapping[str, Any]) -> str:
    lines = [f"skeleton: {payload.get('status')} ({payload.get('schema', SKELETON_SCHEMA)})"]
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    if payload.get("target"):
        lines.append(f"target: {payload['target']}")
    for rel in payload.get("files") or []:
        lines.append(f"  + {rel}")
    return "\n".join(lines) + "\n"
