#!/usr/bin/env python3
"""Build clean RigLock release archives (.zip and .tar.gz) and SHA256SUMS.txt."""

from __future__ import annotations

import argparse
import hashlib
import sys
import tarfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from riglock import __version__  # noqa: E402

ARCHIVE_STEM = f"riglock-v{__version__}"
EXCLUDED_TOP_DIRS = {
    ".git",
    ".github",
    "node_modules",
    "__pycache__",
    "tests",
    "dist-release",
    ".riglock_secrets",
    ".project",
}
EXCLUDED_NAMES = {".DS_Store", "Thumbs.db", "telemetry.jsonl"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}


def _should_exclude(rel_path: Path) -> bool:
    parts = rel_path.parts
    if any(part in EXCLUDED_TOP_DIRS for part in parts):
        return True
    if rel_path.name in EXCLUDED_NAMES:
        return True
    if rel_path.suffix.lower() in EXCLUDED_SUFFIXES:
        return True
    return False


def collect_release_files(repo_root: Path = REPO_ROOT) -> list[Path]:
    """Return sorted relative paths of files to include in release archives."""
    files: list[Path] = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if _should_exclude(rel):
            continue
        files.append(rel)
    return files


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release(output_dir: Path | None = None, repo_root: Path = REPO_ROOT) -> dict[str, Path]:
    """Build .zip, .tar.gz, and SHA256SUMS.txt in output_dir."""
    out_dir = (output_dir or (repo_root / "dist-release")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    zip_path = out_dir / f"{ARCHIVE_STEM}.zip"
    tgz_path = out_dir / f"{ARCHIVE_STEM}.tar.gz"
    sums_path = out_dir / "SHA256SUMS.txt"

    rel_files = collect_release_files(repo_root)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in rel_files:
            zf.write(repo_root / rel, arcname=f"{ARCHIVE_STEM}/{rel.as_posix()}")

    with tarfile.open(tgz_path, "w:gz") as tf:
        for rel in rel_files:
            tf.add(repo_root / rel, arcname=f"{ARCHIVE_STEM}/{rel.as_posix()}")

    sums_lines = [
        f"{_sha256_file(zip_path)}  {zip_path.name}",
        f"{_sha256_file(tgz_path)}  {tgz_path.name}",
    ]
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    return {"zip": zip_path, "tar_gz": tgz_path, "sha256sums": sums_path}


def verify_release(artifacts: dict[str, Path]) -> None:
    """Verify required files are present and excluded dirs are absent in both archives."""
    required_suffixes = ("/init.py", "/install.sh", "/install.ps1", "/riglock/__init__.py", "/LICENSE")
    forbidden_parts = ("/.git/", "/node_modules/", "/__pycache__/", "/tests/", "/.riglock_secrets/")

    with zipfile.ZipFile(artifacts["zip"], "r") as zf:
        names = zf.namelist()
    for req in required_suffixes:
        if not any(n.endswith(req) for n in names):
            raise AssertionError(f"Zip missing required entry ending with {req}")
    for bad in forbidden_parts:
        if any(bad in n for n in names):
            raise AssertionError(f"Zip contains forbidden path {bad}")

    with tarfile.open(artifacts["tar_gz"], "r:gz") as tf:
        tnames = tf.getnames()
    for req in required_suffixes:
        if not any(n.endswith(req) for n in tnames):
            raise AssertionError(f"Tarball missing required entry ending with {req}")
    for bad in forbidden_parts:
        if any(bad in n for n in tnames):
            raise AssertionError(f"Tarball contains forbidden path {bad}")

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
