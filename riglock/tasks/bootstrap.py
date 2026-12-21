"""Zero-config repository bootstrap: ratchet baseline + starter FEATURE_MAP.json.

Analyzes recent git log (churn and revert hotspots) and the local import graph
to generate a conservative starter .project/FEATURE_MAP.json and initialize
.riglock/baseline.json without clobbering existing user configuration.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from riglock.harnesses.context_slice import FEATURE_MAP_REL
from riglock.harnesses.git_gate import normalize_posix_path
import riglock.tasks.ratchet as ratchet
from riglock.tasks.state import scrubbed_env

_REVERT_MSG_RE = re.compile(r"\b(?:revert|rollback|hotfix|fix)\b", re.IGNORECASE)
_COMMIT_MARKER = "__RIGLOCK_COMMIT__"


def _run_git_log(repo: Path, max_commits: int = 100) -> tuple[Counter[str], Counter[str]]:
    """Return (churn_counts, revert_counts) keyed by repo-relative posix file paths."""
    churn: Counter[str] = Counter()
    reverts: Counter[str] = Counter()
    try:
        proc = subprocess.run(
            [
                "git", "log", f"-n{max(1, int(max_commits))}",
                f"--pretty=format:{_COMMIT_MARKER}%s",
                "--name-only", "--no-renames",
            ],
            cwd=str(repo),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            env=scrubbed_env(),
        )
    except OSError:
        return churn, reverts
    if proc.returncode != 0:
        return churn, reverts

    is_revert = False
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(_COMMIT_MARKER):
            subject = line[len(_COMMIT_MARKER):]
            is_revert = bool(_REVERT_MSG_RE.search(subject))
            continue
        norm = normalize_posix_path(line)
        if not norm or norm.startswith("/") or ".." in norm.split("/"):
            continue
        churn[norm] += 1
        if is_revert:
            reverts[norm] += 1
    return churn, reverts


def _import_fan_in(repo: Path, files: list[tuple[str, Path]]) -> Counter[str]:
    """Compute reverse-import fan-in counts across Python and TS/JS source files."""
    fan_in: Counter[str] = Counter()
    mod_map = ratchet._python_module_map(files)
    path_set = {rel for rel, _ in files}

    for rel, fpath in files:
        try:
            source = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        targets: set[str] = set()
        if rel.endswith(".py"):
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for target in ratchet._resolve_python_import(rel, node, mod_map):
                        if target != rel:
                            targets.add(target)
        elif fpath.suffix.lower() in ratchet.TS_JS_EXTS:
            for match in ratchet._TS_IMPORT_RE.finditer(source):
                ts_target = ratchet._resolve_ts_import(rel, match.group(1), path_set)
                if ts_target and ts_target != rel:
                    targets.add(ts_target)
        for target in targets:
            fan_in[target] += 1
    return fan_in


def detect_hotspots(
    repo: str | Path,
    *,
    max_commits: int = 100,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Infer high-risk hotspot files from git churn/reverts and import fan-in."""
    root = Path(repo).expanduser().resolve()
    files = ratchet.iter_repo_source_files(root)
    existing = {rel for rel, _ in files}
    churn, reverts = _run_git_log(root, max_commits=max_commits)
    fan_in = _import_fan_in(root, files)

    candidates = set(existing) | {p for p in churn if (root / p).is_file()}
    scored: list[dict[str, Any]] = []
    for rel in sorted(candidates):
        if rel.startswith((".riglock/", ".project/", ".git/")):
            continue
        c_count = churn.get(rel, 0)
        r_count = reverts.get(rel, 0)
        in_deg = fan_in.get(rel, 0)
        score = c_count + (r_count * 3) + (in_deg * 2)
        if score <= 0:
            continue
        risk_hint = "high" if (r_count >= 2 or in_deg >= 4 or score >= 12) else ("standard" if score >= 4 else "fast")
        scored.append({
            "path": rel,
            "score": score,
            "churn": c_count,
            "reverts": r_count,
            "fan_in": in_deg,
            "suggested_risk": risk_hint,
        })

    scored.sort(key=lambda item: (-item["score"], -item["reverts"], -item["fan_in"], item["path"]))
    return scored[: max(1, int(limit))]


def _build_starter_feature_map(
    repo: Path,
    files: list[tuple[str, Path]],
    hotspots: list[dict[str, Any]],
) -> dict[str, Any]:
    hotspot_paths = [h["path"] for h in hotspots if (repo / h["path"]).is_file()]
    grouped: dict[str, list[str]] = {}
    for rel, _ in files:
        if rel.startswith(("tests/", "test/")):
            continue
        parts = rel.split("/")
        key = parts[0] if len(parts) > 1 else "core"
        safe_key = re.sub(r"[^A-Za-z0-9_-]+", "_", key).strip("_").lower() or "core"
        grouped.setdefault(safe_key, []).append(rel)

    features: dict[str, Any] = {}
    if hotspot_paths:
        hotspot_set = set(hotspot_paths)
        top_risk = "high" if any(h["suggested_risk"] == "high" for h in hotspots[:3]) else "standard"
        features["hotspots"] = {
            "description": "Auto-detected churn/revert and high fan-in hotspot files (review and refine).",
            "owned_files": sorted(hotspot_paths),
            "entrypoints": [],
            "risk_tier": top_risk,
        }
    else:
        hotspot_set = set()

    for name in sorted(grouped):
        owned = sorted(p for p in grouped[name] if p not in hotspot_set)
        if not owned:
            continue
        features[name] = {
            "description": f"Starter scope inferred from '{name}' directory.",
            "owned_files": owned[:200],
            "entrypoints": [],
        }

    if not features:
        all_non_test = [rel for rel, _ in files if not rel.startswith(("tests/", "test/"))]
        if all_non_test:
            features["core"] = {
                "description": "Starter scope inferred from repository source files.",
                "owned_files": all_non_test[:200],
                "entrypoints": [],
            }

    return {
        "version": 1,
        "generated_by": "riglock bootstrap",
        "features": features,
    }


def bootstrap_repo(
    repo: str | Path = ".",
    *,
    force: bool = False,
    max_commits: int = 100,
) -> dict[str, Any]:
    """Initialize ratchet baseline and starter .project/FEATURE_MAP.json safely."""
    root = Path(repo).expanduser().resolve()
    if not root.exists():
        return {
            "status": "fail",
            "code": "INVALID_REPO",
            "repo": str(root),
            "error": f"Repository path does not exist: {root}",
        }
    if not root.is_dir():
        return {
            "status": "fail",
            "code": "INVALID_REPO",
            "repo": str(root),
            "error": f"Repository path is not a directory: {root}",
        }
    baseline_path = root / ratchet.BASELINE_REL
    feature_map_path = root / FEATURE_MAP_REL

    generated: list[str] = []
    preserved: list[str] = []
    baseline_summary: dict[str, Any] = {}

    if baseline_path.is_file() and not force:
        preserved.append(ratchet.BASELINE_REL)
    else:
        baseline_summary = ratchet.init_baseline(root)
        generated.append(ratchet.BASELINE_REL)

    files = ratchet.iter_repo_source_files(root)
    hotspots = detect_hotspots(root, max_commits=max_commits, limit=10)

    if feature_map_path.is_file() and not force:
        preserved.append(FEATURE_MAP_REL)
    else:
        starter = _build_starter_feature_map(root, files, hotspots)
        feature_map_path.parent.mkdir(parents=True, exist_ok=True)
        feature_map_path.write_text(
            json.dumps(starter, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        generated.append(FEATURE_MAP_REL)

    return {
        "status": "ok",
        "repo": str(root),
        "generated": generated,
        "preserved": preserved,
        "hotspots": hotspots,
        "baseline_path": str(baseline_path),
        "feature_map_path": str(feature_map_path),
        "baseline_initialized": ratchet.BASELINE_REL in generated,
        "feature_map_initialized": FEATURE_MAP_REL in generated,
        "files_scanned": len(files),
        "baseline": {
            "import_cycles": baseline_summary.get("import_cycles"),
            "max_cyclomatic_complexity": baseline_summary.get("max_cyclomatic_complexity"),
            "public_api_count": len(baseline_summary.get("public_api", [])) if baseline_summary else None,
        } if baseline_summary else None,
    }


def render_bootstrap_text(result: dict[str, Any]) -> str:
    """Format a concise human-readable summary of a bootstrap run."""
    if result.get("status") != "ok":
        code = result.get("code", "BOOTSTRAP_ERROR")
        err = result.get("error", "Bootstrap failed.")
        return f"RigLock bootstrap failed [{code}]: {err}"
    lines = [f"RigLock bootstrap: {result['repo']}"]
    lines.append(f"  Generated: {', '.join(result['generated']) if result['generated'] else 'none'}")
    lines.append(f"  Preserved: {', '.join(result['preserved']) if result['preserved'] else 'none'}")
    lines.append(f"  Source files scanned: {result.get('files_scanned', 0)}")
    hotspots = result.get("hotspots") or []
    if hotspots:
        lines.append("  Detected hotspots:")
        for item in hotspots[:5]:
            lines.append(
                f"    - {item['path']} (score={item['score']}, "
                f"churn={item['churn']}, reverts={item['reverts']}, "
                f"fan_in={item['fan_in']}, risk={item['suggested_risk']})"
            )
    else:
        lines.append("  Detected hotspots: none")
    return "\n".join(lines)
