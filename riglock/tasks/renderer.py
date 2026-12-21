"""Deterministic 6-file single-source renderer for the closed-loop contract.

Renders exactly six read-only derived documents strictly from contract inputs:
FEATURE_MAP.json, acceptance test hashes, skeleton structure, locked public
interface signatures, ``.riglock/invariants/*.json``, and proof/status artifacts.
No timestamps, no random ids: the same inputs always render the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from riglock.harnesses import context_slice
from riglock.tasks import invariants as invariants_mod
from riglock.tasks import proof as proof_mod
from riglock.tasks import spec_compiler

RENDERED_DOC_NAMES: tuple[str, ...] = (
    "PROJECT.md",
    "ACCEPTANCE.md",
    "STRUCTURE.md",
    "INTERFACES.md",
    "INVARIANTS.md",
    "PROOF.md",
)
RENDER_SCHEMA = "riglock-render-v1"
DEFAULT_OUT_DIR_REL = ".project"
INVARIANTS_DIR_REL = invariants_mod.INVARIANTS_DIR_REL
PROOF_DIR_REL = ".riglock/proofs"
STATUS_FILE_REL = ".riglock/acceptance_status.json"
FEATURE_MAP_REL = context_slice.FEATURE_MAP_REL


class RendererError(ValueError):
    """Structured renderer failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _clean_text(value: Any) -> str:
    return str(value).strip() if isinstance(value, str) else ""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm_rel(raw: str) -> str:
    text = str(raw or "").replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text


def _load_feature_map_raw(root: Path) -> dict[str, Any]:
    data, violations = context_slice.load_feature_map(root)
    if data is None:
        code = violations[0]["rule_id"] if violations else "FEATURE_MAP_MISSING"
        reason = violations[0].get("reason", f"Missing {FEATURE_MAP_REL}.") if violations else f"Missing {FEATURE_MAP_REL}."
        raise RendererError(code, reason)
    if not isinstance(data.get("features"), Mapping):
        raise RendererError("FEATURE_MAP_SCHEMA", "'features' must be an object in FEATURE_MAP.json.")
    return data


def _fast_cmd_display(raw: Any) -> str:
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, (list, tuple)):
        return " ".join(str(part) for part in raw)
    return ""


def _argv(raw: Any) -> list[str]:
    try:
        return spec_compiler.parse_fast_test_cmd(raw)
    except ValueError:
        return [str(x) for x in raw] if isinstance(raw, (list, tuple)) else []


def _acceptance_files(root: Path, fade: Mapping[str, Any]) -> dict[str, str | None]:
    """Return accepted test file path -> SHA-256 (None when a declared file is missing)."""
    declared = spec_compiler._declared_test_files(fade)
    resolved = spec_compiler.resolve_feature_test_files(root, fade)
    out: dict[str, str | None] = {}
    for rel in sorted(set(declared) | set(resolved)):
        fpath = root / rel
        if fpath.is_symlink() or not fpath.is_file():
            out[rel] = None
            continue
        try:
            if not fpath.resolve().is_relative_to(root):
                out[rel] = None
                continue
            out[rel] = _sha(fpath.read_bytes())
        except OSError:
            out[rel] = None
    return out


def _load_status(root: Path) -> dict[str, Any]:
    path = root / STATUS_FILE_REL
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        if not path.resolve().is_relative_to(root):
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or data.get("schema") != "riglock-acceptance-status-v1":
        return {}
    features = data.get("features")
    return dict(features) if isinstance(features, Mapping) else {}


def _feature_status(fid: str, test_hashes: Mapping[str, str | None], status_data: Mapping[str, Any],
                    has_stub_baseline: bool) -> str:
    entry = status_data.get(fid)
    if isinstance(entry, Mapping):
        recorded = entry.get("test_hashes")
        if isinstance(recorded, Mapping) and dict(recorded) == dict(test_hashes):
            value = str(entry.get("status") or "").strip().lower()
            return value if value in {"red", "green"} else "unknown"
        return "stale"
    return "red (stub baseline)" if has_stub_baseline else "unknown"


def _load_invariants(root: Path) -> list[dict[str, Any]]:
    inv_dir = root / INVARIANTS_DIR_REL
    if not inv_dir.is_dir():
        return []
    specs, load_errors = invariants_mod._load_invariant_files(root)
    items: list[dict[str, Any]] = []
    for path, spec in specs:
        if not isinstance(spec, Mapping):
            continue
        items.append({
            "id": str(spec.get("id") or path.stem),
            "description": _clean_text(spec.get("description")),
            "rule_type": str(spec.get("rule_type") or ""),
            "pattern": str(spec.get("pattern") or ""),
            "path_globs": [str(g) for g in (spec.get("path_globs") or [])],
        })
    for err in load_errors:
        items.append({
            "id": str(err.get("file") or "invalid-invariant"),
            "description": f"(invalid invariant: {err.get('detail', 'load error')})",
            "rule_type": "",
            "pattern": "",
            "path_globs": [],
        })
    items.sort(key=lambda item: (item["id"], item["description"], item["pattern"]))
    return items


def _load_proof_envelopes(root: Path) -> list[dict[str, Any]]:
    proof_dir = root / PROOF_DIR_REL
    if not proof_dir.is_dir():
        return []
    envelopes: list[dict[str, Any]] = []
    for path in sorted(proof_dir.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            if not path.resolve().is_relative_to(root):
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        valid, _errors = proof_mod.verify_proof_envelope(data)
        envelopes.append({
            "valid": bool(valid),
            "task_id": str(data.get("task_id") or path.stem),
            "classification": str(data.get("proof_classification") or "unmeasured"),
            "oracle_direct": bool(data.get("oracle_direct", False)),
            "base_sha": str(data.get("base_sha") or ""),
            "head_sha": str(data.get("head_sha") or ""),
        })
    envelopes.sort(key=lambda env: (env["task_id"], env["head_sha"], env["base_sha"]))
    return envelopes


def _render_project(data: Mapping[str, Any]) -> str:
    goal = _clean_text(data.get("goal")) or "(未声明 goal)"
    non_goals = data.get("non_goals")
    non_goals = [str(x).strip() for x in non_goals if isinstance(x, str) and x.strip()] \
        if isinstance(non_goals, list) else []
    io_contract = data.get("io_contract")
    features = data.get("features") if isinstance(data.get("features"), Mapping) else {}

    lines: list[str] = ["# Project Contract", "", "## 目标", "", goal, "", "## 不做的事", ""]
    if non_goals:
        lines.extend(f"- {item}" for item in non_goals)
    else:
        lines.append("- (未声明 non_goals)")
    lines.extend(["", "## 输入输出", ""])
    if isinstance(io_contract, str) and io_contract.strip():
        lines.append(io_contract.strip())
    elif isinstance(io_contract, Mapping) and io_contract:
        lines.append("```json")
        lines.append(json.dumps(io_contract, indent=2, sort_keys=True, ensure_ascii=False))
        lines.append("```")
    else:
        lines.append("(未声明 io_contract)")
    lines.extend(["", "## 验收跑法", ""])
    if features:
        for fid in sorted(features):
            feat = features[fid] if isinstance(features[fid], Mapping) else {}
            cmd = _fast_cmd_display(feat.get("fast_test_cmd")) or "(未声明 fast_test_cmd)"
            summary = _clean_text(feat.get("summary"))
            suffix = f" — {summary}" if summary else ""
            lines.append(f"- `{fid}`: `{cmd}`{suffix}")
    else:
        lines.append("- (未声明 features)")
    return "\n".join(lines) + "\n"


def _render_acceptance(root: Path, data: Mapping[str, Any]) -> str:
    raw_features = data.get("features")
    features: Mapping[str, Any] = raw_features if isinstance(raw_features, Mapping) else {}
    status_data = _load_status(root)
    skeleton_defaults = data.get("skeleton_defaults")
    has_stub_baseline = isinstance(skeleton_defaults, Mapping) and bool(skeleton_defaults)

    lines: list[str] = [
        "# Acceptance Commands",
        "",
        "Expected: every locked command runs RED against the locked skeleton stubs before implementation "
        "and GREEN (exit 0) after implementation.",
        "",
        "## Locked Commands",
        "",
        "| Feature | Locked command | Expected | Status | Acceptance test hashes |",
        "| --- | --- | --- | --- | --- |",
    ]
    hash_lines: list[str] = []
    seen_hashes: set[str] = set()
    for fid in sorted(features):
        raw_feat = features[fid]
        feat: Mapping[str, Any] = raw_feat if isinstance(raw_feat, Mapping) else {}
        cmd = _fast_cmd_display(feat.get("fast_test_cmd")) or "(unlocked)"
        files = _acceptance_files(root, feat)
        hashes = {rel: value for rel, value in sorted(files.items())}
        status = _feature_status(str(fid), hashes, status_data, has_stub_baseline)
        hash_cell = ", ".join(
            f"`{rel}`: `{value}`" if value else f"`{rel}`: (missing)"
            for rel, value in sorted(hashes.items())
        ) or "(none)"
        lines.append(f"| `{fid}` | `{cmd}` | exit 0 (green) | {status} | {hash_cell} |")
        for rel, value in sorted(files.items()):
            if rel in seen_hashes:
                continue
            seen_hashes.add(rel)
            hash_lines.append(f"- `{rel}`: `{value}`" if value else f"- `{rel}`: (missing)")

    lines.extend(["", "## Acceptance Test File Hashes", ""])
    if hash_lines:
        lines.extend(sorted(hash_lines))
    else:
        lines.append("- (no acceptance test files declared)")
    return "\n".join(lines) + "\n"


def _render_structure(root: Path, data: Mapping[str, Any]) -> str:
    raw_defaults = data.get("skeleton_defaults")
    defaults = {str(k): str(v) for k, v in raw_defaults.items()} \
        if isinstance(raw_defaults, Mapping) and all(isinstance(k, str) and isinstance(v, str)
                                                     for k, v in raw_defaults.items()) else {}
    features = data.get("features") if isinstance(data.get("features"), Mapping) else {}
    compiled = spec_compiler.compile_contract_skeleton(
        {"skeleton_defaults": defaults, "features": features}
    )
    files = compiled["files"] if compiled["files"] else defaults
    skeleton_hash = _clean_text(data.get("skeleton_defaults_hash")) or (
        spec_compiler.compute_skeleton_defaults_hash(defaults) if defaults else ""
    )
    lines: list[str] = [
        "# Skeleton Structure",
        "",
        "Locked skeleton source text (任务期间不可改 / must not be modified during the task).",
        "",
        f"Skeleton defaults hash: `{skeleton_hash or '(unlocked)'}`",
        "",
    ]
    if files:
        for rel in sorted(files):
            lines.extend([f"## `{rel}`", "", "```python", files[rel].rstrip("\n"), "```", ""])
    else:
        lines.append("- (no skeleton defaults declared)")
    return "\n".join(lines) + "\n"


def _render_interfaces(data: Mapping[str, Any]) -> str:
    raw_features = data.get("features")
    features: Mapping[str, Any] = raw_features if isinstance(raw_features, Mapping) else {}
    grouped: dict[str, set[str]] = {}
    for fid in sorted(features):
        raw_feat = features[fid]
        feat: Mapping[str, Any] = raw_feat if isinstance(raw_feat, Mapping) else {}
        owned = [str(p) for p in (feat.get("owned_files") or []) if isinstance(p, str)]
        default_file = next((_norm_rel(p) for p in owned if p.endswith(".py")), "(unresolved)")
        raw_interfaces = feat.get("public_interfaces")
        if not isinstance(raw_interfaces, list):
            continue
        for raw in raw_interfaces:
            text = str(raw).strip()
            if not text:
                continue
            try:
                item = spec_compiler.parse_public_interface(text, default_file=default_file)
                target = item["file"] or default_file
                signature = item["signature"]
            except ValueError:
                target = default_file
                signature = text
            grouped.setdefault(target, set()).add(signature)

    lines: list[str] = ["# Public Interfaces", "", "Signatures only (locked by the confirmation snapshot).", ""]
    if grouped:
        for target in sorted(grouped):
            lines.extend([f"## `{target}`", "", "```text"])
            lines.extend(sorted(grouped[target]))
            lines.extend(["```", ""])
    else:
        lines.append("- (no public interfaces declared)")
    return "\n".join(lines) + "\n"


def _render_invariants(root: Path) -> str:
    items = _load_invariants(root)
    lines: list[str] = [
        "# Invariants",
        "",
        "One line per portable invariant from `.riglock/invariants/*.json`.",
        "",
    ]
    if items:
        for item in items:
            if item["rule_type"]:
                lines.append(
                    f"- `{item['id']}`: {item['description']} — rule `{item['rule_type']}` "
                    f"pattern `{item['pattern']}` on {', '.join(f'`{g}`' for g in item['path_globs']) or '(none)'}"
                )
            else:
                lines.append(f"- `{item['id']}`: {item['description']}")
    else:
        lines.append("- (no invariants declared)")
    return "\n".join(lines) + "\n"


def _render_proof(root: Path, data: Mapping[str, Any]) -> str:
    features = data.get("features") if isinstance(data.get("features"), Mapping) else {}
    envelopes = _load_proof_envelopes(root)
    status_data = _load_status(root)
    skeleton_defaults = data.get("skeleton_defaults")
    has_stub_baseline = isinstance(skeleton_defaults, Mapping) and bool(skeleton_defaults)

    proven = [env for env in envelopes if env["valid"] and env["classification"] == "behavior_proven"]
    unfinished = [env for env in envelopes if not (env["valid"] and env["classification"] == "behavior_proven")]

    lines: list[str] = ["# Proof Status", "", "## 已证明", ""]
    if proven:
        for env in proven:
            lines.append(
                f"- `{env['task_id']}`: {env['base_sha'][:12]}..{env['head_sha'][:12]} — behavior_proven"
            )
    else:
        lines.append("- (no behavior_proven proof envelope yet)")
    if features:
        for fid in sorted(features):
            feat = features[fid] if isinstance(features[fid], Mapping) else {}
            files = _acceptance_files(root, feat)
            hashes = {rel: value for rel, value in sorted(files.items())}
            status = _feature_status(str(fid), hashes, status_data, has_stub_baseline)
            lines.append(f"- `{fid}`: not proven (acceptance status: {status})")

    lines.extend(["", "## 未完成", ""])
    if unfinished:
        for env in unfinished:
            state = "invalid envelope" if not env["valid"] else env["classification"]
            lines.append(f"- `{env['task_id']}`: {state} ({env['base_sha'][:12]}..{env['head_sha'][:12]})")
    else:
        lines.append("- (no unfinished proof envelopes)")

    lines.extend(["", "## 未测量", ""])
    unmeasured_items: list[str] = []
    unmeasured = data.get("unmeasured")
    if isinstance(unmeasured, list):
        unmeasured_items.extend(f"- {str(item)}" for item in unmeasured if isinstance(item, str) and item.strip())
    for env in envelopes:
        if env["oracle_direct"]:
            unmeasured_items.append(
                f"- `{env['task_id']}`: oracle_direct merge — mutation probe not measured"
            )
    if unmeasured_items:
        lines.extend(unmeasured_items)
    else:
        lines.append("- (no unmeasured items declared)")
    return "\n".join(lines) + "\n"


def render_docs(repo: str | Path, *, out_dir: str | Path | None = None) -> dict[str, bytes]:
    """Render the six derived docs deterministically; returns {filename: utf-8 bytes}."""
    root = Path(repo).expanduser().resolve()
    data = _load_feature_map_raw(root)
    docs = {
        "PROJECT.md": _render_project(data),
        "ACCEPTANCE.md": _render_acceptance(root, data),
        "STRUCTURE.md": _render_structure(root, data),
        "INTERFACES.md": _render_interfaces(data),
        "INVARIANTS.md": _render_invariants(root),
        "PROOF.md": _render_proof(root, data),
    }
    return {name: docs[name].encode("utf-8") for name in RENDERED_DOC_NAMES}


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    checker = getattr(os.path, "isjunction", None)
    if callable(checker):
        try:
            return bool(checker(path))
        except OSError:
            return False
    return False


def resolve_out_dir(root: Path, out_dir: str | Path | None) -> Path:
    """Resolve the output directory; the default/relative dir must stay inside the repository."""
    if out_dir is None or str(out_dir).strip() == "":
        candidate = root / DEFAULT_OUT_DIR_REL
        if _is_symlink_or_junction(candidate):
            raise RendererError("OUT_DIR_UNSAFE", f"Default output directory is a symlink/junction: {candidate}")
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            raise RendererError("OUT_DIR_UNSAFE", f"Default output directory escapes the repository: {resolved}")
        return resolved
    candidate = Path(out_dir).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            raise RendererError("OUT_DIR_UNSAFE", f"Output directory escapes the repository: {resolved}")
        return resolved
    return candidate.resolve()


def _content_matches(expected: bytes, actual: bytes) -> tuple[bool, bool]:
    """Compare rendered bytes, tolerating only uniform Git Windows CRLF checkout translation.

    Any non-EOL content difference, or mixed LF/CRLF (or bare-CR) line endings, fails as drift.
    """
    if actual == expected:
        return True, False
    if b"\r\n" not in actual:
        return False, False
    if actual.replace(b"\r\n", b"\n") != expected:
        return False, False
    # Uniform CRLF only: after removing CRLF pairs, no bare LF or bare CR may remain.
    remainder = actual.replace(b"\r\n", b"")
    if b"\n" in remainder or b"\r" in remainder:
        return False, False
    return True, True


def render_and_write(repo: str | Path, out_dir: str | Path | None = None) -> dict[str, Any]:
    """Render and write the six docs into out_dir (default: <repo>/.project)."""
    root = Path(repo).expanduser().resolve()
    try:
        docs = render_docs(root)
    except RendererError as exc:
        return {"status": "fail", "schema": RENDER_SCHEMA, "code": exc.code, "error": str(exc)}
    try:
        target_dir = resolve_out_dir(root, out_dir)
    except RendererError as exc:
        return {"status": "fail", "schema": RENDER_SCHEMA, "code": exc.code, "error": str(exc)}
    files_meta: dict[str, dict[str, Any]] = {}
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"status": "fail", "schema": RENDER_SCHEMA, "code": "OUT_DIR_UNWRITABLE", "error": str(exc)}
    for name in RENDERED_DOC_NAMES:
        data = docs[name]
        dest = target_dir / name
        if dest.is_symlink():
            return {
                "status": "fail", "schema": RENDER_SCHEMA, "code": "OUT_PATH_UNSAFE",
                "error": f"Refusing to write through symlink: {dest}",
            }
        tmp = dest.with_name(dest.name + f".{os.getpid()}.tmp")
        try:
            tmp.write_bytes(data)
            os.replace(tmp, dest)
        except OSError as exc:
            return {"status": "fail", "schema": RENDER_SCHEMA, "code": "WRITE_FAILED", "error": str(exc)}
        files_meta[name] = {"bytes": len(data), "sha256": _sha(data)}
    return {
        "status": "ok",
        "schema": RENDER_SCHEMA,
        "out_dir": str(target_dir),
        "files": files_meta,
    }


def check_docs(repo: str | Path, out_dir: str | Path | None = None) -> dict[str, Any]:
    """Compare rendered bytes against the docs on disk; any 1-byte difference fails."""
    root = Path(repo).expanduser().resolve()
    try:
        target_dir = resolve_out_dir(root, out_dir)
        docs = render_docs(root)
    except RendererError as exc:
        return {
            "status": "fail",
            "schema": RENDER_SCHEMA,
            "out_dir": str(out_dir or DEFAULT_OUT_DIR_REL),
            "code": exc.code,
            "error": str(exc),
            "files": {},
            "drift": [{"file": "*", "reason": "render_error", "detail": str(exc)}],
        }
    files_meta: dict[str, dict[str, Any]] = {}
    drift: list[dict[str, Any]] = []
    for name in RENDERED_DOC_NAMES:
        expected = docs[name]
        expected_sha = _sha(expected)
        path = target_dir / name
        if path.is_symlink():
            drift.append({"file": name, "reason": "symlink", "detail": "Rendered doc path is a symlink."})
            files_meta[name] = {
                "expected_sha256": expected_sha, "actual_sha256": "", "expected_bytes": len(expected), "actual_bytes": 0,
            }
            continue
        if not path.is_file():
            drift.append({"file": name, "reason": "missing", "detail": "Rendered doc is missing on disk."})
            files_meta[name] = {
                "expected_sha256": expected_sha, "actual_sha256": "", "expected_bytes": len(expected), "actual_bytes": 0,
            }
            continue
        try:
            actual = path.read_bytes()
        except OSError as exc:
            drift.append({"file": name, "reason": "unreadable", "detail": str(exc)})
            files_meta[name] = {
                "expected_sha256": expected_sha, "actual_sha256": "", "expected_bytes": len(expected), "actual_bytes": 0,
            }
            continue
        actual_sha = _sha(actual)
        matches, eol_normalized = _content_matches(expected, actual)
        files_meta[name] = {
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "expected_bytes": len(expected),
            "actual_bytes": len(actual),
            "eol_normalized": eol_normalized,
        }
        if not matches:
            drift.append({
                "file": name,
                "reason": "byte_diff",
                "detail": f"Byte drift: expected {expected_sha[:12]} ({len(expected)} bytes), "
                          f"got {actual_sha[:12]} ({len(actual)} bytes).",
            })
    return {
        "status": "fail" if drift else "pass",
        "schema": RENDER_SCHEMA,
        "out_dir": str(target_dir),
        "files": files_meta,
        "drift": drift,
    }


def render_text(payload: Mapping[str, Any]) -> str:
    """Human-readable summary for the render CLI."""
    status = payload.get("status")
    lines = [f"render: {status} ({payload.get('schema', RENDER_SCHEMA)})"]
    if payload.get("out_dir"):
        lines.append(f"out_dir: {payload['out_dir']}")
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    for name, meta in sorted((payload.get("files") or {}).items()):
        sha = meta.get("sha256") or meta.get("expected_sha256") or ""
        lines.append(f"- {name}: {sha}")
    for item in payload.get("drift") or []:
        lines.append(f"drift: {item.get('file')} [{item.get('reason')}] {item.get('detail', '')}".rstrip())
    return "\n".join(lines) + "\n"
