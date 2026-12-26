"""Pairwise raw-byte collision detection for verifier verdict artifacts.

This guard detects session collisions and copied verdict artifacts where two
separate serialized artifacts are byte-for-byte identical. Comparison is
strictly performed on exact raw bytes read in binary mode — never decoded,
stripped, normalized, or re-serialized.
"""

from __future__ import annotations

import hashlib
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

COLLISION_CODE = "VERIFIER_COLLISION_IDENTICAL_BYTES"
EMPTY_CODE = "VERIFIER_ARTIFACT_EMPTY"
UNREADABLE_CODE = "VERIFIER_ARTIFACT_UNREADABLE"
DEFAULT_MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class VerifierArtifact:
    label: str
    dispatch_id: str
    raw: bytes
    path: str


def meaningful_bytes(raw: bytes) -> bool:
    """Non-empty guard: empty or whitespace-only artifacts do not collision-fire.

    Note: ``.strip()`` is used solely as a boolean emptiness predicate; raw bytes
    are never modified or stripped for equality comparison.
    """
    return len(raw) > 0 and raw.strip() != b""


def load_verifier_artifact(
    path: str | Path,
    *,
    label: str = "",
    dispatch_id: str = "",
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> VerifierArtifact:
    """Read exact raw bytes (binary). Never decode, normalize, or re-serialize."""
    p = Path(path).expanduser().resolve()
    raw = p.read_bytes()
    if len(raw) > max_bytes:
        raise ValueError(f"verifier artifact exceeds {max_bytes} bytes: {p}")
    return VerifierArtifact(
        label=label or p.name,
        dispatch_id=(dispatch_id or "").strip(),
        raw=raw,
        path=str(p),
    )


def detect_identical_byte_collisions(
    artifacts: Sequence[VerifierArtifact],
) -> list[dict[str, str]]:
    """Return violations for every pairwise byte-identical, meaningful, distinct artifact pair."""
    return _collisions([(a, _digest(a.raw)) for a in artifacts if meaningful_bytes(a.raw)])


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:12]


def _collisions(valid: list[tuple[VerifierArtifact, str]]) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    groups: dict[bytes, deque[VerifierArtifact]] = {}
    for artifact, _ in valid:
        groups.setdefault(artifact.raw, deque()).append(artifact)
    for a, digest in valid:
        later = groups[a.raw]
        later.popleft()
        for b in later:
            if a.path == b.path:
                continue
            violations.append({
                "code": COLLISION_CODE,
                "file": f"{a.path} == {b.path}",
                "detail": (
                    f"Identical non-empty serialized verdict artifacts detected "
                    f"(labels {a.label!r}/{b.label!r}, dispatch_ids {a.dispatch_id!r}/{b.dispatch_id!r}, "
                    f"raw_sha256_prefix={digest}); independent verification cannot be assumed."
                ),
            })
    return violations


def verify_verdict_collection(
    entries: Sequence[tuple[str, str, str | Path]],
    *,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> dict[str, Any]:
    """Load a verifier artifact collection and run pairwise collision detection (fail-closed)."""
    artifacts: list[tuple[VerifierArtifact, str]] = []
    valid: list[tuple[VerifierArtifact, str]] = []
    violations: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for label, dispatch_id, path in entries:
        try:
            art = load_verifier_artifact(
                path, label=label, dispatch_id=dispatch_id, max_bytes=max_bytes
            )
        except (OSError, ValueError) as exc:
            violations.append({
                "code": UNREADABLE_CODE,
                "file": str(path),
                "detail": f"Cannot read verifier artifact: {exc}",
            })
            continue
        if art.path in seen_paths:
            continue
        seen_paths.add(art.path)
        row = (art, _digest(art.raw))
        artifacts.append(row)
        if meaningful_bytes(art.raw):
            valid.append(row)
        else:
            violations.append({
                "code": EMPTY_CODE,
                "file": art.path,
                "detail": (
                    f"Verifier artifact is empty or whitespace-only "
                    f"(label {art.label!r}, dispatch_id {art.dispatch_id!r})."
                ),
            })
    violations.extend(_collisions(valid))
    return {
        "status": "fail" if violations else "pass",
        "artifacts": [
            {
                "label": a.label,
                "dispatch_id": a.dispatch_id,
                "path": a.path,
                "bytes": len(a.raw),
                "raw_sha256_prefix": digest,
            }
            for a, digest in artifacts
        ],
        "collisions": [v for v in violations if v["code"] == COLLISION_CODE],
        "violations": violations,
    }
