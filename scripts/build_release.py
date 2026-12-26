#!/usr/bin/env python3
"""Build clean RigLock release archives (.zip and .tar.gz) and SHA256SUMS.txt using strict allowlists."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from riglock import __version__  # noqa: E402

from riglock.tasks.skeleton import SKELETON_FILES, SKELETON_ID  # noqa: E402

ARCHIVE_STEM = f"riglock-v{__version__}"
ALLOWED_ROOT_FILES: tuple[str, ...] = (
    "LICENSE",
    "README.md",
    "README.zh-CN.md",
    "init.py",
    "install.sh",
    "install.ps1",
    "package.json",
    "package-lock.json",
    "tsconfig.json",
)
ALLOWED_TREE_SUFFIXES: dict[str, set[str]] = {
    "riglock": {".py", ".tmpl", ".example"},
    "src": {".ts"},
    "bin": {".js"},
    "scripts": {".py"},
}
ALLOWED_EXACT_ASSETS: set[str] = {
    "riglock/assets/riglock-icon.png",
    "riglock/templates/riglock-ci-verify.yml",
    *(f"riglock/skeletons/{SKELETON_ID}/{rel}" for rel in SKELETON_FILES),
}
BUILT_DIST_FILES = ("dist/index.js", "dist/python.js", "dist/theme.js", "dist/wizard.js")
EXECUTABLE_REL_PATHS: set[str] = {"install.sh", "bin/riglock.js", "init.py"}
EXCLUDED_NAMES: set[str] = {".DS_Store", "Thumbs.db", "telemetry.jsonl"}


def _is_clean_rel_path(rel: Path) -> bool:
    for part in rel.parts:
        if part == "__pycache__" or part.startswith("."):
            return False
    if rel.name in EXCLUDED_NAMES or rel.suffix.lower() in {".pyc", ".pyo"}:
        return False
    return True


def collect_release_files(repo_root: Path = REPO_ROOT) -> list[Path]:
    """Return sorted relative paths of allowlisted files to include in release archives."""
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=repo_root).decode("utf-8")
    selected = {Path(name) for name in BUILT_DIST_FILES}
    for name in filter(None, tracked.split("\0")):
        rel = Path(name)
        if (
            name in ALLOWED_ROOT_FILES
            or name in ALLOWED_EXACT_ASSETS
            or (_is_clean_rel_path(rel) and rel.suffix.lower() in ALLOWED_TREE_SUFFIXES.get(rel.parts[0], ()))
        ):
            selected.add(rel)
    return sorted((p for p in selected if (repo_root / p).is_file()), key=lambda p: p.as_posix())


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release(output_dir: Path | None = None, repo_root: Path = REPO_ROOT) -> dict[str, Path]:
    """Build .zip, .tar.gz, and SHA256SUMS.txt in output_dir with deterministic POSIX modes."""
    out_dir = (output_dir or (repo_root / "dist-release")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    zip_path = out_dir / f"{ARCHIVE_STEM}.zip"
    tgz_path = out_dir / f"{ARCHIVE_STEM}.tar.gz"
    sums_path = out_dir / "SHA256SUMS.txt"

    rel_files = collect_release_files(repo_root)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in rel_files:
            rel_posix = rel.as_posix()
            zinfo = zipfile.ZipInfo(f"{ARCHIVE_STEM}/{rel_posix}")
            zinfo.create_system = 3
            zinfo.external_attr = (0o100755 if rel_posix in EXECUTABLE_REL_PATHS else 0o100644) << 16
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zinfo, (repo_root / rel).read_bytes())

    with tarfile.open(tgz_path, "w:gz") as tf:
        for rel in rel_files:
            rel_posix = rel.as_posix()
            src_path = repo_root / rel
            tinfo = tf.gettarinfo(str(src_path), arcname=f"{ARCHIVE_STEM}/{rel_posix}")
            tinfo.mode = 0o755 if rel_posix in EXECUTABLE_REL_PATHS else 0o644
            tinfo.uid = 0
            tinfo.gid = 0
            tinfo.uname = "root"
            tinfo.gname = "root"
            with src_path.open("rb") as fh:
                tf.addfile(tinfo, fh)

    sums_lines = [
        f"{_sha256_file(zip_path)}  {zip_path.name}",
        f"{_sha256_file(tgz_path)}  {tgz_path.name}",
    ]
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    return {"zip": zip_path, "tar_gz": tgz_path, "sha256sums": sums_path}


def verify_release(artifacts: dict[str, Path]) -> None:
    """Verify allowlisted files, POSIX executable bits, and absence of secrets/junk in both archives."""
    required_suffixes = (
        "/init.py",
        "/install.sh",
        "/install.ps1",
        "/riglock/__init__.py",
        "/LICENSE",
        "/bin/riglock.js",
        *("/" + path for path in sorted(ALLOWED_EXACT_ASSETS)),
    )
    forbidden_parts = (
        "/.git/",
        "/node_modules/",
        "/__pycache__/",
        "/tests/",
        "/.riglock_secrets/",
        "/.env",
        ".pyc",
        ".pyo",
        "telemetry.jsonl",
    )

    def _has_top_level_assets(entry_names: list[str]) -> bool:
        return any(n.split("/", 2)[1:2] == ["assets"] for n in entry_names)

    with zipfile.ZipFile(artifacts["zip"], "r") as zf:
        names = zf.namelist()
    for req in required_suffixes:
        if not any(n.endswith(req) for n in names):
            raise AssertionError(f"Zip missing required entry ending with {req}")
    if _has_top_level_assets(names):
        raise AssertionError("Zip contains forbidden top-level /assets/ path")
    for bad in forbidden_parts:
        if any(bad in n for n in names):
            raise AssertionError(f"Zip contains forbidden path {bad}")

    with tarfile.open(artifacts["tar_gz"], "r:gz") as tf:
        members = tf.getmembers()
        tnames = [m.name for m in members]
    for req in required_suffixes:
        if not any(n.endswith(req) for n in tnames):
            raise AssertionError(f"Tarball missing required entry ending with {req}")
    if _has_top_level_assets(tnames):
        raise AssertionError("Tarball contains forbidden top-level /assets/ path")
    for bad in forbidden_parts:
        if any(bad in n for n in tnames):
            raise AssertionError(f"Tarball contains forbidden path {bad}")

    for exec_rel in sorted(EXECUTABLE_REL_PATHS):
        matched = [m for m in members if m.name.endswith(f"/{exec_rel}")]
        if not matched:
            raise AssertionError(f"Tarball missing executable entry {exec_rel}")
        for m in matched:
            if (m.mode & 0o777) != 0o755:
                raise AssertionError(f"Tarball member {m.name} has mode {oct(m.mode & 0o777)}, expected 0o755")

    sums_text = artifacts["sha256sums"].read_text(encoding="utf-8")
    if artifacts["zip"].name not in sums_text or artifacts["tar_gz"].name not in sums_text:
        raise AssertionError("SHA256SUMS.txt missing archive entries")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build RigLock release archives")
    parser.add_argument("--output-dir", default=None, help="Output directory (default: dist-release)")
    parser.add_argument("--check", action="store_true", help="Verify archive contents and checksums")
    args = parser.parse_args(argv)

    out_dir = Path(args.output_dir) if args.output_dir else None
    artifacts = build_release(output_dir=out_dir)
    if args.check:
        verify_release(artifacts)
    print(f"Built {artifacts['zip']}")
    print(f"Built {artifacts['tar_gz']}")
    print(f"Wrote {artifacts['sha256sums']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
