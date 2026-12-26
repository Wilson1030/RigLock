"""Immutable confirmation snapshot: closure validation gate + snapshot writer.

Schema: riglock-snapshot-v1. Confirmation is refused unless every closure
condition passes (contract fields, gotchas absence, 3-case assertion density,
stub compilation, RED baseline, rendered 6-doc byte match).
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from riglock.harnesses import context_slice
from riglock.tasks import renderer, spec_compiler

SNAPSHOT_SCHEMA = "riglock-snapshot-v1"
DEFAULT_SNAPSHOT_REL = ".project/SNAPSHOT.json"
FEATURE_MAP_REL = context_slice.FEATURE_MAP_REL


def snapshot_sha256(snapshot: Mapping[str, Any]) -> str:
    """Canonical SHA-256 over the snapshot excluding its own hash field."""
    payload = {key: value for key, value in snapshot.items() if key != "snapshot_sha256"}
    return spec_compiler.sha256_hex(spec_compiler.canonical_json(payload))


def _violation(rule_id: str, reason: str, *, file: str = FEATURE_MAP_REL, feature: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "rule_id": rule_id,
        "file": file,
        "line": 0,
        "reason": reason,
        "fix_hint": f"Fix {rule_id} and re-run `riglock confirm`.",
    }
    if feature is not None:
        out["feature"] = feature
    return out


def _resolve_out(root: Path, out_path: str | Path | None) -> Path:
    if out_path is None or str(out_path).strip() == "":
        return root / DEFAULT_SNAPSHOT_REL
    candidate = Path(out_path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    return candidate.parent.resolve() / candidate.name


def verify_snapshot_file(path: str | Path) -> dict[str, Any]:
    """Load and integrity-check an existing confirmation snapshot JSON."""
    raw_target = Path(path).expanduser()
    if raw_target.is_symlink():
        return {"status": "fail", "code": "SNAPSHOT_PATH_UNSAFE", "error": f"Snapshot path is a symlink: {raw_target}"}
    target = raw_target.resolve()
    if not target.is_file():
        return {"status": "fail", "code": "SNAPSHOT_MISSING", "error": f"Snapshot not found: {target}"}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {"status": "fail", "code": "SNAPSHOT_CORRUPT", "error": str(exc)}
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        return {"status": "fail", "code": "SNAPSHOT_SCHEMA", "error": f"Expected schema {SNAPSHOT_SCHEMA!r}."}
    recorded = str(data.get("snapshot_sha256") or "")
    expected = snapshot_sha256(data)
    if not recorded or recorded != expected:
        return {
            "status": "fail", "code": "SNAPSHOT_TAMPERED",
            "error": "snapshot_sha256 mismatch (snapshot may have been edited).",
        }
    return {"status": "pass", "snapshot": data, "snapshot_sha256": recorded, "path": str(target)}


def _confirmation_view(
    contract: Mapping[str, Any],
    red_baseline: Mapping[str, Any],
    rendered_docs: Mapping[str, Any],
    proof_envelopes: list[dict[str, Any]],
) -> dict[str, list[str]]:
    raw_features = contract.get("features")
    features: Mapping[str, Any] = raw_features if isinstance(raw_features, Mapping) else {}
    proven_behaviors: list[str] = []
    automatic_defaults: list[str] = []
    questions_closed: list[str] = []

    for fid in sorted(features):
        feat = features[fid]
        if not isinstance(feat, Mapping) or not feat.get("behavioral"):
            continue
        result = red_baseline.get(fid) or {}
        tests = feat.get("acceptance_tests") or []
        proven_behaviors.append(
            f"{fid}: 3-case density (happy/edge/error) locked; acceptance hashes locked for "
            f"{', '.join(tests) or '(none)'}; baseline red verified (exit {result.get('exit_code')})"
        )
    for env in proof_envelopes:
        if env.get("valid") and env.get("classification") == "behavior_proven":
            proven_behaviors.append(
                f"task {env.get('task_id')}: behavior_proven ({str(env.get('base_sha'))[:12]}..{str(env.get('head_sha'))[:12]})"
            )

    automatic_defaults.append(f"skeleton_defaults_hash locked: {contract.get('skeleton_defaults_hash')}")
    for fid in sorted(features):
        feat = features[fid]
        if isinstance(feat, Mapping):
            automatic_defaults.append(
                f"{fid}: public interfaces locked ({len(feat.get('public_interfaces') or [])})"
            )
    automatic_defaults.append(
        f"6 rendered docs byte-locked: {', '.join(sorted(rendered_docs))}"
    )

    non_goals = contract.get("non_goals") or []
    unmeasured = contract.get("unmeasured") or []
    io_contract = contract.get("io_contract")
    questions_closed.append(f"gotchas absent from contract for {len(features)} feature(s)")
    questions_closed.append(f"non_goals declared: {len(non_goals)}")
    questions_closed.append(
        "io_contract declared: " + ("structured object" if isinstance(io_contract, Mapping) else "text")
    )
    questions_closed.append(f"unmeasured explicitly deferred: {len(unmeasured)}")

    return {
        "proven_behaviors": proven_behaviors,
        "automatic_defaults": automatic_defaults,
        "questions_closed_after_confirmation": questions_closed,
    }


def _publish_snapshot(target: Path, snapshot: Mapping[str, Any]) -> bool:
    """Publish only complete bytes. A competing writer owns an existing name."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=target.parent, suffix=".tmp", mode="w", encoding="utf-8", delete=False)
    try:
        with tmp:
            json.dump(snapshot, tmp, indent=2, sort_keys=True, ensure_ascii=False)
            tmp.write("\n")
        try:
            os.link(tmp.name, target)
        except FileExistsError:
            return False
        return True
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def _confirm(target: Path, snapshot: dict[str, Any], checks: dict[str, Any]) -> dict[str, Any]:
    if target.is_symlink():
        return {
            "status": "fail", "code": "SNAPSHOT_PATH_UNSAFE",
            "error": f"Refusing to write a snapshot through a symlink: {target}",
            "violations": [_violation("SNAPSHOT_PATH_UNSAFE", f"Snapshot path is a symlink: {target}")],
        }
    try:
        published = _publish_snapshot(target, snapshot)
    except OSError as exc:
        return {
            "status": "fail", "code": "SNAPSHOT_WRITE_FAILED", "error": str(exc),
            "violations": [_violation("SNAPSHOT_WRITE_FAILED", str(exc))],
        }

    if not published:
        existing = verify_snapshot_file(target)
        existing_sha = existing.get("snapshot_sha256", "")
        if existing_sha != snapshot["snapshot_sha256"]:
            return {
                "status": "fail",
                "code": "SNAPSHOT_IMMUTABLE",
                "error": (
                    "An existing confirmation snapshot differs from this contract; snapshots are immutable. "
                    f"Remove {target} explicitly before re-confirming."
                ),
                "snapshot_path": str(target),
                "existing_sha256": existing_sha,
                "new_sha256": snapshot["snapshot_sha256"],
                "violations": [_violation(
                    "SNAPSHOT_IMMUTABLE",
                    f"Existing snapshot {existing_sha[:12]} cannot be replaced by {snapshot['snapshot_sha256'][:12]}.",
                    file=renderer.DEFAULT_OUT_DIR_REL,
                )],
            }

    return {
        "status": "pass",
        "code": "CONFIRMED" if published else "SNAPSHOT_UNCHANGED",
        "snapshot_path": str(target),
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "snapshot": snapshot,
        "checks": checks,
    }


def _acceptance_hashes(root: Path, features: Mapping[str, Any]) -> dict[str, Any]:
    acceptance: dict[str, Any] = {}
    for fid in sorted(features):
        feat = features[fid]
        files: dict[str, str] = {}
        for rel in feat.get("acceptance_tests") or []:
            fpath = root / rel
            if fpath.is_file() and not fpath.is_symlink():
                files[rel] = spec_compiler.sha256_hex(fpath.read_bytes())
        acceptance[fid] = {
            "fast_test_cmd": list(feat.get("fast_test_cmd") or []),
            "files": files,
        }
    return acceptance


def _red_results(red_res: dict[str, Any]) -> dict[str, Any]:
    red_baseline = {
        fid: {
            "argv": list(result.get("argv") or []),
            "exit_code": int(result.get("exit_code", 0) or 0),
            "red": bool(result.get("red")),
        }
        for fid, result in sorted((red_res.get("results") or {}).items())
    }
    return red_baseline


def _snapshot_features(features: Mapping[str, Any]) -> dict[str, Any]:
    return {
        fid: {
            "summary": feat.get("summary") or "",
            "risk_tier": feat.get("risk_tier") or "fast",
            "behavioral": bool(feat.get("behavioral")),
            "owned_files": list(feat.get("owned_files") or []),
            "prerequisites": list(feat.get("prerequisites") or []),
        }
        for fid, feat in sorted(features.items())
    }


def _snapshot_record(root: Path, contract: Mapping[str, Any], red_res: dict[str, Any]) -> dict[str, Any]:
    # All closure conditions passed: build the immutable snapshot record.
    feature_map_bytes = (root / FEATURE_MAP_REL).read_bytes()
    docs = renderer.render_docs(root)
    rendered_docs = {
        name: {"sha256": spec_compiler.sha256_hex(docs[name]), "bytes": len(docs[name])}
        for name in renderer.RENDERED_DOC_NAMES
    }
    features = contract.get("features") or {}
    acceptance = _acceptance_hashes(root, features)
    red_baseline = _red_results(red_res)
    envelopes = renderer._load_proof_envelopes(root)
    snapshot: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "contract": {
            "goal": contract.get("goal") or "",
            "non_goals": list(contract.get("non_goals") or []),
            "io_contract": contract.get("io_contract"),
            "unmeasured": list(contract.get("unmeasured") or []),
        },
        "feature_map": {
            "path": FEATURE_MAP_REL,
            "sha256": spec_compiler.sha256_hex(feature_map_bytes),
        },
        "skeleton_defaults": dict(contract.get("skeleton_defaults") or {}),
        "skeleton_defaults_hash": contract.get("skeleton_defaults_hash") or "",
        "public_interfaces": {
            fid: list(feat.get("public_interfaces") or [])
            for fid, feat in sorted(features.items())
        },
        "features": _snapshot_features(features),
        "acceptance": acceptance,
        "red_baseline": red_baseline,
        "rendered_docs": rendered_docs,
        "confirmation_view": _confirmation_view(contract, red_baseline, rendered_docs, envelopes),
    }
    snapshot["snapshot_sha256"] = snapshot_sha256(snapshot)
    return snapshot


def _check_drift(render_check: dict[str, Any], violations: list[dict[str, Any]]) -> None:
    if render_check["status"] != "pass":
        drift_detail = "; ".join(
            f"{item.get('file')} [{item.get('reason')}] {item.get('detail', '')}".strip()
            for item in (render_check.get("drift") or [])
        ) or "rendered docs do not match the contract"
        violations.append(_violation(
            "RENDERED_DOCS_DRIFT",
            f"Rendered 6-doc check failed: {drift_detail}",
            file=renderer.DEFAULT_OUT_DIR_REL,
        ))


def build_confirmation_snapshot(
    repo: str | Path,
    *,
    out_path: str | Path | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Validate every closure condition and write the immutable confirmation snapshot."""
    root = Path(repo).expanduser().resolve()
    violations: list[dict[str, Any]] = []

    contract_res = spec_compiler.validate_closed_loop_contract(root)
    violations.extend(contract_res["violations"])
    contract = contract_res.get("contract")

    red_res: dict[str, Any] = {"status": "fail", "results": {}, "violations": []}
    if isinstance(contract, Mapping):
        red_res = spec_compiler.run_stub_red_check(root, contract, timeout=timeout)
        violations.extend(red_res["violations"])

    render_check = renderer.check_docs(root)
    _check_drift(render_check, violations)
    if violations or not isinstance(contract, Mapping):
        if not violations:
            violations.append(_violation("CONTRACT_INVALID", "Closed-loop contract could not be built."))
        return {
            "status": "fail",
            "code": "CLOSURE_INCOMPLETE",
            "error": f"{len(violations)} closure condition(s) failed; confirmation refused.",
            "violations": violations,
            "checks": {
                "contract": contract_res["status"],
                "assertion_density": {
                    fid: report["status"] for fid, report in sorted((contract_res.get("density") or {}).items())
                },
                "red_baseline": red_res["status"],
                "rendered_docs": render_check["status"],
            },
        }

    snapshot = _snapshot_record(root, contract, red_res)
    return _confirm(_resolve_out(root, out_path), snapshot, {
        "contract": contract_res["status"], "red_baseline": red_res["status"], "rendered_docs": render_check["status"],
    })


def render_confirmation_text(payload: Mapping[str, Any]) -> str:
    """Human-readable confirmation summary."""
    lines = [f"confirm: {payload.get('status')} ({payload.get('code', '')})"]
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    if payload.get("snapshot_path"):
        lines.append(f"snapshot: {payload['snapshot_path']}")
    if payload.get("snapshot_sha256"):
        lines.append(f"snapshot_sha256: {payload['snapshot_sha256']}")
    for item in payload.get("violations") or []:
        lines.append(f"- [{item.get('rule_id')}] {item.get('reason')}")
    snapshot = payload.get("snapshot")
    if isinstance(snapshot, Mapping):
        view = snapshot.get("confirmation_view")
        if isinstance(view, Mapping):
            for column in ("proven_behaviors", "automatic_defaults", "questions_closed_after_confirmation"):
                lines.append(f"{column}:")
                for entry in view.get(column) or []:
                    lines.append(f"  - {entry}")
    return "\n".join(lines) + "\n"
