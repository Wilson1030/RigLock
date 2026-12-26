"""Safe 4-part prompt assembly with 1-hop dependency-graph context slicing."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from riglock.harnesses import static_quality_gate as sqg
from riglock.tasks._paths import _is_junction
import riglock.tasks.ledger as ledger
from riglock.tasks.state import TaskManager, scrubbed_env

DEFAULT_MAX_TOKENS = 8000
IMMUTABLE_PREFIX_MARKER = "# IMMUTABLE PREFIX"
PER_FEATURE_DELTA_MARKER = "# PER-FEATURE DELTA"
FAILURE_LOCATION_MAX_LINES = 15
REFUSED_PROMPT_BASENAMES = frozenset({
    # Rendered derived docs (must never be fed back into a worker prompt).
    "project.md", "acceptance.md", "structure.md", "interfaces.md", "invariants.md", "proof.md",
    # Skill / agent prose.
    "skill.md", "soul.md", "charter.md", "agents.md", "claude.md",
})
_TS_DECL_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?|declare\s+)*(?:async\s+)?"
    r"(?:function\s*\*?|class|interface|type|enum)\s+[A-Za-z_$][\w$]*"
)
_TS_CONST_EXPORT_RE = re.compile(
    r"^\s*export\s+(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=;]+)?="
)
_TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.py|[^/]+\.(?:test|spec)\.(?:[cm]?[tj]sx?))$"
)


def estimate_tokens(text: str) -> int:
    """Deterministic character-based token estimate (ceil(len / 4))."""
    if not text:
        return 0
    return (len(text) + 3) // 4


def _normalize_rel_posix(raw: str) -> str | None:
    text = str(raw or "").replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    text = re.sub(r"/+", "/", text).rstrip("/")
    if not text or text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return None
    parts = text.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    return "/".join(parts)


def _check_safe_regular_file(
    worktree_root: Path,
    raw_rel: str,
) -> tuple[Path | None, str | None, str]:
    """Verify raw_rel refers strictly to a regular file inside worktree_root without symlinks.

    Returns (path_or_none, reason_or_none, normalized_label).
    """
    label = str(raw_rel or "").replace("\\", "/").strip()
    norm = _normalize_rel_posix(raw_rel)
    if norm is None:
        return None, "invalid_path", label or str(raw_rel)

    root_resolved = worktree_root.resolve()
    cursor = root_resolved
    for part in norm.split("/"):
        cursor = cursor / part
        if cursor.is_symlink() or _is_junction(cursor):
            return None, "symlink", norm

    try:
        resolved = cursor.resolve()
    except OSError:
        return None, "unresolvable", norm

    if not resolved.is_relative_to(root_resolved):
        return None, "outside_worktree", norm

    try:
        st = os.lstat(cursor)
    except FileNotFoundError:
        return None, "missing", norm
    except OSError:
        return None, "stat_failed", norm

    if stat.S_ISLNK(st.st_mode):
        return None, "symlink", norm
    if not stat.S_ISREG(st.st_mode):
        return None, "non_regular_file", norm

    return cursor, None, norm


def _is_refused_prompt_path(label: str) -> bool:
    """Refuse rendered docs, PRD files, and skill/agent prose from worker prompts."""
    name = PurePosixPath(str(label or "").replace("\\", "/")).name.casefold()
    if not name:
        return False
    if name in REFUSED_PROMPT_BASENAMES:
        return True
    # *PRD*.md and prd.md (case-insensitive).
    return name.endswith(".md") and "prd" in name


def _safe_read_text(
    worktree_root: Path,
    raw_rel: str,
    skipped_unsafe: set[str],
) -> tuple[str | None, str]:
    """Safely read UTF-8 text from a regular file strictly inside worktree_root.

    Refused unsafe entries (symlinks, escapes, non-regular files, rendered docs, PRD files,
    and skill/agent prose) are recorded in skipped_unsafe and never opened or read.
    """
    path, reason, label = _check_safe_regular_file(worktree_root, raw_rel)
    if path is None:
        if reason != "missing":
            skipped_unsafe.add(label)
        return None, label
    if _is_refused_prompt_path(label):
        skipped_unsafe.add(label)
        return None, label
    try:
        return path.read_text(encoding="utf-8", errors="replace"), label
    except OSError:
        skipped_unsafe.add(label)
        return None, label


def _safe_walk_worktree(
    worktree_root: Path,
    skipped_unsafe: set[str],
) -> tuple[list[tuple[str, Path]], list[tuple[str, Path]], list[str]]:
    """Walk worktree safely, skipping symlinks/junctions and ignored dirs.

    Returns (py_files, ts_js_files, all_regular_rel_paths).
    """
    root_resolved = worktree_root.resolve()
    py_files: list[tuple[str, Path]] = []
    ts_js_files: list[tuple[str, Path]] = []
    all_files: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root_resolved)
        rel_parts = () if rel_dir == Path(".") else rel_dir.parts

        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in sqg.IGNORED_DIRS or (rel_parts == (".project",) and d == "03_EVIDENCE"):
                continue
            cand = Path(dirpath) / d
            rel = cand.relative_to(root_resolved).as_posix()
            if cand.is_symlink() or _is_junction(cand):
                skipped_unsafe.add(rel)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            cand = Path(dirpath) / name
            rel = cand.relative_to(root_resolved).as_posix()
            if _is_refused_prompt_path(rel):
                skipped_unsafe.add(rel)
                continue
            if cand.is_symlink() or _is_junction(cand):
                skipped_unsafe.add(rel)
                continue
            try:
                st = os.lstat(cand)
            except OSError:
                skipped_unsafe.add(rel)
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                skipped_unsafe.add(rel)
                continue
            try:
                if not cand.resolve().is_relative_to(root_resolved):
                    skipped_unsafe.add(rel)
                    continue
            except OSError:
                skipped_unsafe.add(rel)
                continue
            all_files.append(rel)
            if name.endswith(".py"):
                py_files.append((rel, cand))
            elif (
                name.endswith(sqg.TS_JS_EXTENSIONS)
                and not name.endswith(sqg.TS_JS_DECLARATION_SUFFIXES)
            ):
                ts_js_files.append((rel, cand))

    py_files.sort(key=lambda item: item[0])
    ts_js_files.sort(key=lambda item: item[0])
    all_files.sort()
    return py_files, ts_js_files, all_files


def _format_py_func_sig(node: ast.FunctionDef | ast.AsyncFunctionDef, indent: str = "") -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    try:
        args_str = ast.unparse(node.args)
    except Exception:
        args_str = "..."
    ret_str = ""
    if node.returns is not None:
        try:
            ret_str = f" -> {ast.unparse(node.returns)}"
        except Exception:
            ret_str = ""
    return f"{indent}{prefix} {node.name}({args_str}){ret_str}: ..."


def extract_python_signature_skeleton(source: str) -> str:
    """Extract Python class/function signatures only (no full bodies)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return f"# syntax error at line {exc.lineno or 1}: {exc.msg}"

    lines: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            lines.append(_format_py_func_sig(node))
        elif isinstance(node, ast.ClassDef):
            bases = ""
            if node.bases:
                try:
                    bases = "(" + ", ".join(ast.unparse(b) for b in node.bases) + ")"
                except Exception:
                    bases = ""
            lines.append(f"class {node.name}{bases}:")
            methods = [
                sub for sub in node.body
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            if not methods:
                lines.append("    ...")
            else:
                for method in methods:
                    lines.append(_format_py_func_sig(method, indent="    "))
    return "\n".join(lines) if lines else "# (no top-level class or function signatures)"


def extract_ts_js_signature_skeleton(source: str) -> str:
    """Extract TS/JS exported/declared signatures only (no full bodies)."""
    cleaned = sqg._strip_ts_js_comments(source)
    out: list[str] = []
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _TS_DECL_RE.match(raw_line):
            if "{" in line:
                head = line.split("{", 1)[0].rstrip()
                out.append(f"{head} {{ ... }}")
            else:
                out.append(line.rstrip(";") + (";" if not line.endswith(";") else ""))
        elif _TS_CONST_EXPORT_RE.match(raw_line):
            head = line.split("=", 1)[0].rstrip()
            if "=>" in line or "{" in line:
                out.append(f"{head} = ...;")
            else:
                out.append(line)
    return "\n".join(out) if out else "// (no top-level exported or declared signatures)"


def _module_index(
    worktree_root: Path, py_files: list[tuple[str, Path]],
) -> tuple[dict[str, str], dict[str, str], list[tuple[str, str, bool]]]:
    has_src_pkg = (worktree_root / "src").is_dir() and not (worktree_root / "src" / "__init__.py").exists()

    alias_to_canonical: dict[str, str] = {}
    canonical_to_rel: dict[str, str] = {}
    py_meta: list[tuple[str, str, bool]] = []
    for rel, _ in py_files:
        canonical, aliases = sqg._module_names_for_file(rel, has_src_pkg)
        is_init = PurePosixPath(rel).name == "__init__.py"
        canonical_to_rel[canonical] = rel
        for alias in aliases:
            alias_to_canonical[alias] = canonical
        py_meta.append((rel, canonical, is_init))
    return alias_to_canonical, canonical_to_rel, py_meta


def _connect_ts(worktree_root: Path, ts_js_files: list[tuple[str, Path]], source: Callable[[str], str | None],
                connect: Callable[[str, str | None], None]) -> None:
    if ts_js_files:
        paths = {path for path, _ in ts_js_files}
        base_url, tsconfig_paths = sqg._load_tsconfig_paths(worktree_root)
        for rel, _ in ts_js_files:
            src = source(rel)
            if src is not None:
                for spec, _lineno, _type in sqg._extract_ts_js_imports(src):
                    connect(rel, sqg._resolve_ts_js_specifier(spec, rel, paths, base_url, tsconfig_paths))


def _build_1hop_neighbors(
    worktree_root: Path,
    target_rels: list[str],
    py_files: list[tuple[str, Path]],
    ts_js_files: list[tuple[str, Path]],
    skipped_unsafe: set[str],
    source_cache: dict[str, str],
) -> list[str]:
    """Build 1-hop dependency-graph neighbor list (imports and reverse-imports) and source cache."""
    targets = set(target_rels)
    neighbors: set[str] = set()

    def connect(rel: str, dep: str | None) -> None:
        if dep and dep in targets:
            neighbors.add(rel)
        if dep and rel in targets:
            neighbors.add(dep)

    def source(rel: str) -> str | None:
        if rel not in source_cache:
            src, _ = _safe_read_text(worktree_root, rel, skipped_unsafe)
            if src is None:
                return None
            source_cache[rel] = src
        return source_cache[rel]

    aliases, modules, metadata = _module_index(worktree_root, py_files)
    for rel, canonical, is_init in metadata:
        src = source(rel)
        if src is None:
            continue
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError:
            continue
        for mod, _lineno, _runtime in sqg._collect_imports(tree, canonical, is_init):
            if mod in aliases:
                connect(rel, modules.get(aliases[mod]))

    _connect_ts(worktree_root, ts_js_files, source, connect)
    return sorted(neighbors - targets)


def _find_related_tests(
    target_rels: list[str],
    neighbor_rels: list[str],
    all_files: list[str],
) -> list[str]:
    """Match target file stems and 1-hop test importers to related test files."""
    stems = {PurePosixPath(r).stem.lower() for r in target_rels if PurePosixPath(r).stem}
    related: set[str] = set()
    for rel in neighbor_rels:
        if _TEST_FILE_RE.search(rel):
            related.add(rel)
    for rel in all_files:
        if not _TEST_FILE_RE.search(rel):
            continue
        name_lower = PurePosixPath(rel).stem.lower()
        for stem in stems:
            if len(stem) >= 2 and (stem == name_lower or stem in name_lower):
                related.add(rel)
                break
    return sorted(related)


def _git_diff_summary(worktree_root: Path, base_sha: str) -> str:
    """Return a concise diff against base_sha (or working tree) if available."""
    if not worktree_root.is_dir():
        return ""
    rev = base_sha.strip() if base_sha else "HEAD"
    args = ["git", "diff", "--stat", rev]
    try:
        proc = subprocess.run(
            args, cwd=str(worktree_root), capture_output=True, text=True,
            encoding="utf-8", errors="replace", check=False, env=scrubbed_env(),
        )
        stat_out = proc.stdout.strip() if proc.returncode == 0 else ""
        if not stat_out:
            proc2 = subprocess.run(
                ["git", "diff", "--stat"], cwd=str(worktree_root), capture_output=True,
                text=True, encoding="utf-8", errors="replace", check=False, env=scrubbed_env(),
            )
            stat_out = proc2.stdout.strip() if proc2.returncode == 0 else ""
        return stat_out
    except OSError:
        return ""


def _truncate_to_tokens(text: str, budget_tokens: int) -> str:
    if budget_tokens <= 0:
        return ""
    max_chars = budget_tokens * 4
    if len(text) <= max_chars:
        return text
    marker = "\n... [truncated to token budget]"
    if max_chars <= len(marker):
        return text[:max_chars]
    return text[: max_chars - len(marker)].rstrip() + marker


def _render_part1(state: dict[str, Any], goal: str) -> str:
    paths = state.get("paths") or []
    lines = [
        "## Part 1: Goal, Scope & Constraints",
        f"- **Task ID**: `{state.get('task_id', '')}`",
        f"- **State**: `{state.get('state', '')}` (strike_level={state.get('strike_level', 0)})",
        f"- **Risk Tier**: `{state.get('risk', 'fast')}`",
        f"- **Role / Provider**: `{state.get('role', 'TIER_BUILD')}` / `{state.get('provider', 'local')}`",
        f"- **Feature**: `{state.get('feature') or 'none'}`",
        f"- **Branch**: `{state.get('branch', '')}`",
        f"- **Locked Paths**: {', '.join(f'`{p}`' for p in paths) if paths else '(unrestricted relative to task scope)'}",
    ]
    if goal.strip():
        lines.append(f"- **Goal**: {goal.strip()}")
    return "\n".join(lines)


def _failing_checks(state: dict[str, Any]) -> list[dict[str, Any]]:
    checks = state.get("checks") or []
    failing_checks = [c for c in checks if isinstance(c, dict) and int(c.get("exit_code", 0) or 0) != 0]
    return failing_checks


def _failure_details(lines: list[str], failing_checks: list[dict[str, Any]]) -> None:
    tails = [_compress_failure_tail(str(chk.get("tail") or "")) for chk in failing_checks]
    last_non_empty_idx = max((i for i, tail in enumerate(tails) if tail), default=-1)
    for idx, (chk, tail) in enumerate(zip(failing_checks, tails)):
        lines.append(f"### Failing check: `{chk.get('name', 'check')}` (exit={chk.get('exit_code')})")
        if tail and idx != last_non_empty_idx:
            lines.append("```")
            lines.append(tail)
            lines.append("```")


def _render_part3(state: dict[str, Any], diff_text: str) -> tuple[str, str]:
    """Return (failure_proof_text, diff_section_text)."""
    strike_level = int(state.get("strike_level", 0) or 0)
    last_fp = str(state.get("last_failure_fingerprint", ""))
    same_loop = bool(state.get("same_error_loop", False))
    mutation = str(state.get("mutation") or "SKIP")
    mutation_reason = str(state.get("mutation_reason", ""))
    failing_checks = _failing_checks(state)
    has_failure = any((strike_level > 0, last_fp, same_loop, failing_checks, mutation == "FAIL"))
    if not has_failure:
        return "", ""

    lines = [
        "## Part 3: Failure Proof & Previous Attempt Delta",
        f"- **Strike Level**: {strike_level} (`{state.get('state', '')}`)",
        f"- **Role**: `{state.get('role', 'TIER_BUILD')}`",
    ]
    if same_loop:
        lines.append(
            f"- **Same-Error Loop**: TRUE — repeated failure fingerprint `{last_fp}`. "
            "Escalated immediately to `strike_2` (`TIER_AUDIT`). Change approach; do not repeat the same fix."
        )
    elif last_fp:
        lines.append(f"- **Last Failure Fingerprint**: `{last_fp}`")

    if mutation == "FAIL":
        lines.append(f"- **Mutation Probe**: FAIL ({mutation_reason})")

    _failure_details(lines, failing_checks)
    diff_section = ""
    if diff_text.strip():
        diff_section = "### Diff Summary\n```\n" + diff_text.strip() + "\n```"

    return "\n".join(lines), diff_section


def _compress_failure_tail(tail: str, max_lines: int = FAILURE_LOCATION_MAX_LINES) -> str:
    """Compress a failure tail to at most ``max_lines`` deterministic lines."""
    raw_lines = [line.rstrip() for line in str(tail or "").strip().splitlines() if line.strip()]
    if not raw_lines:
        return ""
    kept = raw_lines[-max_lines:]
    return "\n".join(line[:200] for line in kept)


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Hard byte cap on UTF-8 text (never exceeds ``max_bytes``)."""
    if max_bytes <= 0:
        return ""
    data = text.encode("utf-8")
    if len(data) <= max_bytes:
        return text
    marker = "\n... [truncated to byte cap]"
    marker_bytes = marker.encode("utf-8")
    limit = max_bytes - len(marker_bytes)
    if limit <= 0:
        return data[:max_bytes].decode("utf-8", errors="ignore")
    cut = data[:limit].decode("utf-8", errors="ignore").rstrip()
    return cut + marker


def _load_prompt_contract(state: dict[str, Any], worktree_root: Path) -> dict[str, Any] | None:
    """Load snapshot/feature-map contract data for prompt prefix and feature delta."""
    if not worktree_root.is_dir():
        return None
    for rel in (".project/SNAPSHOT.json", ".project/FEATURE_MAP.json"):
        path, _reason, _label = _check_safe_regular_file(worktree_root, rel)
        if path is None:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        if rel.endswith("SNAPSHOT.json"):
            raw_interfaces = data.get("public_interfaces")
            skeleton = data.get("skeleton_defaults")
            features = data.get("features")
            if isinstance(raw_interfaces, dict) or isinstance(skeleton, dict):
                return {
                    "source": "snapshot",
                    "interfaces": raw_interfaces if isinstance(raw_interfaces, dict) else {},
                    "skeleton": skeleton if isinstance(skeleton, dict) else {},
                    "features": features if isinstance(features, dict) else {},
                }
            continue
        raw_feats = data.get("features")
        feats: dict[str, Any] = raw_feats if isinstance(raw_feats, dict) else {}
        interfaces: dict[str, list[str]] = {}
        for fid in sorted(feats):
            feat = feats[fid]
            if isinstance(feat, dict) and isinstance(feat.get("public_interfaces"), list):
                interfaces[str(fid)] = [str(x) for x in feat["public_interfaces"] if str(x).strip()]
        raw_skeleton = data.get("skeleton_defaults")
        skeleton = raw_skeleton if isinstance(raw_skeleton, dict) else {}
        return {"source": "feature_map", "interfaces": interfaces, "skeleton": skeleton, "features": feats}
    return None


def _render_immutable_prefix(contract: dict[str, Any] | None) -> str:
    """Byte-stable immutable prefix: skeleton constraints + locked shared interface signatures.

    Contains no timestamps, no random ids, and no task-specific metadata; identical for every
    feature in the same confirmed snapshot.
    """
    lines: list[str] = [
        f"{IMMUTABLE_PREFIX_MARKER} (identical across every feature in this snapshot; do not edit)",
        "",
        "## Skeleton Constraints",
        "- Skeleton files and locked public interfaces are immutable during the task.",
        "- Edit only the Allowed Owned Files listed for this feature; never modify hash-locked acceptance tests.",
        "- Do not weaken, skip, or delete assertions; acceptance commands must stay RED until implemented, then GREEN.",
    ]
    skeleton = (contract or {}).get("skeleton") or {}
    if isinstance(skeleton, dict) and skeleton:
        lines.append("- Locked skeleton files: " + ", ".join(f"`{rel}`" for rel in sorted(skeleton)))
    lines.extend(["", "## Locked Shared Interface Signatures"])
    signatures: set[str] = set()
    interfaces = (contract or {}).get("interfaces") or {}
    if isinstance(interfaces, dict):
        for fid in sorted(interfaces):
            values = interfaces[fid]
            if isinstance(values, list):
                for raw in values:
                    text = str(raw).strip()
                    if text:
                        signatures.add(text)
    if signatures:
        lines.append("```text")
        lines.extend(sorted(signatures))
        lines.append("```")
    else:
        lines.append("- (no locked interfaces in this snapshot)")
    return "\n".join(lines) + "\n"


def _render_part4(state: dict[str, Any]) -> str:
    risk = str(state.get("risk") or "fast").lower()
    if risk in {"standard", "high"}:
        verifier_rule = (
            f"`{risk}` risk requires an independent verifier dispatch HMAC binding "
            "before `riglock task merge`."
        )
    else:
        verifier_rule = "`fast` risk may use Oracle-Direct merge once all gate checks pass with no protected edits."
    return "\n".join([
        "## Part 4: Verification & Exit Contract",
        "- Keep edits strictly inside the locked paths and commit changes on the task branch.",
        "- Ensure the worktree is clean before running `riglock task gate`.",
        f"- {verifier_rule}",
        "- Do not bypass gates, weaken tests, or read/modify files outside the worktree.",
    ])


def _locked_command(feat: dict[str, Any]) -> str:
    raw_cmd = feat.get("fast_test_cmd")
    if isinstance(raw_cmd, str):
        locked_command = raw_cmd.strip()
    elif isinstance(raw_cmd, list):
        locked_command = " ".join(str(part) for part in raw_cmd)
    else:
        locked_command = ""
    return locked_command or "(not locked in contract)"


def _allowed_files(feat: dict[str, Any], state: dict[str, Any]) -> list[str]:
    owned = [str(p) for p in (feat.get("owned_files") or []) if str(p).strip()]
    if not owned:
        owned = [str(p) for p in (state.get("paths") or []) if str(p).strip()]
    return owned


def _target_stubs(lines: list[str], owned: list[str], skeleton: Any) -> None:
    stub_blocks: list[tuple[str, str]] = []
    if isinstance(skeleton, dict):
        for rel in owned:
            norm = str(rel).replace("\\", "/").strip()
            while norm.startswith("./"):
                norm = norm[2:]
            if norm in skeleton:
                stub_blocks.append((norm, str(skeleton[norm])))
    if stub_blocks:
        for rel, source in sorted(stub_blocks):
            lines.append(f"#### `{rel}`")
            lines.append("```python")
            lines.extend(source.rstrip("\n").splitlines()[:24])
            lines.append("```")
    else:
        lines.append("- (no locked stub declared for the allowed files)")


def _failure_location(lines: list[str], state: dict[str, Any]) -> None:
    lines.extend(["", f"### Failure Location (compressed <= {FAILURE_LOCATION_MAX_LINES} lines)"])
    failing_tails = [_compress_failure_tail(str(chk.get("tail") or "")) for chk in _failing_checks(state)]
    last = next((tail for tail in reversed(failing_tails) if tail), "")
    lines.extend(["```text", last, "```"] if last else ["- (no failure recorded)"])


def _prerequisite_signatures(feat: dict[str, Any], features: Any) -> list[str]:
    dep_lines: list[str] = []
    raw_prereqs = feat.get("prerequisites")
    prereqs: list[Any] = raw_prereqs if isinstance(raw_prereqs, list) else []
    for dep in prereqs:
        dep_feat = features.get(str(dep)) if isinstance(features, dict) else None
        if isinstance(dep_feat, dict):
            for sig in dep_feat.get("public_interfaces") or []:
                text = str(sig).strip()
                if text:
                    dep_lines.append(text)
    return dep_lines


def _dependency_signatures(lines: list[str], feat: dict[str, Any], features: Any, skeleton_blocks: list[tuple[str, str]]) -> None:
    lines.extend(["", "### 1-Hop Dependency Signatures"])
    dep_lines = _prerequisite_signatures(feat, features)
    for rel, skel in skeleton_blocks:
        for line in skel.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith(("#", "//")):
                dep_lines.append(f"{rel}: {stripped}")
    dep_lines = sorted(set(dep_lines))
    if dep_lines:
        lines.append("```text")
        lines.extend(dep_lines[:12])
        lines.append("```")
        if len(dep_lines) > 12:
            lines.append(f"- ({len(dep_lines) - 12} more signatures omitted)")
    else:
        lines.append("- (no additional signatures)")


def _retry_summary(lines: list[str], state: dict[str, Any], diff_text: str) -> None:
    strike_level = int(state.get("strike_level", 0) or 0)
    if strike_level >= 1 or bool(state.get("same_error_loop", False)):
        lines.extend(["", "### Minimal Diff From Shot 1"])
        if diff_text.strip():
            diff_lines = [ln[:160] for ln in diff_text.strip().splitlines()[:10]]
            lines.extend(["```text", *diff_lines, "```"])
        else:
            lines.append("- (no diff against base)")


def _render_feature_delta(
    state: dict[str, Any],
    contract: dict[str, Any] | None,
    diff_text: str,
    skeleton_blocks: list[tuple[str, str]],
) -> str:
    """Render the per-feature delta: locked command, failure location, allowed files, deps, shot-2 diff."""
    fid = str(state.get("feature") or "").strip()
    contract = contract or {}
    features = contract.get("features", {})
    feat = features.get(fid) if isinstance(features, dict) else None
    if not isinstance(feat, dict):
        feat = {}
    skeleton = contract.get("skeleton", {})

    locked_command = _locked_command(feat)
    owned = _allowed_files(feat, state)
    lines: list[str] = [
        f"{PER_FEATURE_DELTA_MARKER} (feature-specific; deterministic)",
        f"- **Feature**: `{fid or 'none'}`",
        f"- **Locked Command**: `{locked_command}`",
        f"- **Allowed Owned Files**: {', '.join(f'`{p}`' for p in owned) if owned else '(none declared)'}",
        "",
        "### Target Stub",
    ]
    _target_stubs(lines, owned, skeleton)
    _failure_location(lines, state)
    _dependency_signatures(lines, feat, features, skeleton_blocks)
    _retry_summary(lines, state, diff_text)
    return "\n".join(lines) + "\n"


def _render_verify_delta(
    state: dict[str, Any],
    contract: dict[str, Any] | None,
) -> str:
    """Render a cold-start verification brief with zero author retry/Shot-1 chatter."""
    fid = str(state.get("feature") or "").strip()
    features = (contract or {}).get("features") or {}
    feat = features.get(fid) if isinstance(features, dict) and isinstance(features.get(fid), dict) else {}

    raw_cmd = feat.get("fast_test_cmd") if isinstance(feat, dict) else None
    if isinstance(raw_cmd, str):
        locked_command = raw_cmd.strip()
    elif isinstance(raw_cmd, list):
        locked_command = " ".join(str(part) for part in raw_cmd)
    else:
        locked_command = ""
    locked_command = locked_command or "(not locked in contract)"

    owned = [str(p) for p in ((feat.get("owned_files") if isinstance(feat, dict) else None) or []) if str(p).strip()]
    if not owned:
        owned = [str(p) for p in (state.get("paths") or []) if str(p).strip()]

    lines: list[str] = [
        f"{PER_FEATURE_DELTA_MARKER} (cold-start verify; author retry history excluded)",
        f"- **Feature**: `{fid or 'none'}`",
        f"- **Locked Acceptance Command**: `{locked_command}`",
        f"- **Allowed Owned Files**: {', '.join(f'`{p}`' for p in owned) if owned else '(none declared)'}",
    ]
    spec_hashes = state.get("spec_test_hashes") or {}
    if isinstance(spec_hashes, dict) and spec_hashes:
        lines.append("")
        lines.append("### Hash-Locked Spec Tests")
        for rel in sorted(spec_hashes):
            digest = str(spec_hashes[rel])[:12]
            lines.append(f"- `{rel}` (`sha256:{digest}...`)")
    return "\n".join(lines) + "\n"


def _render_verify_part4(state: dict[str, Any]) -> str:
    risk = str(state.get("risk") or "fast").lower()
    return "\n".join([
        "## Part 4: Cold-Start Verification Contract",
        f"- **Risk Tier**: `{risk}`",
        "- Operate read-only against the exact target diff and locked contract; do not edit code.",
        "- Verify behavior independently against the locked acceptance commands and hash-locked spec tests.",
        "- Reject any unverified claim, weakened assertion, or copied verdict artifact.",
    ])


def _fit_neighbors(skeletons: list[tuple[str, str]], tests: list[str], remaining: int,
                   chunks: list[str], ends: list[list[tuple[str, int]]], size: int) -> None:
    for rel, skel in skeletons:
        header = "" if ends[1] else "\n### 1-Hop Dependency Skeletons"
        block = f"{header}\n#### `{rel}` (signatures only)\n```\n{skel}\n```"
        if size + len(block) > remaining:
            break
        chunks.append(block)
        size += len(block)
        ends[1].append((rel, size))
    else:
        for rel in tests:
            header = "" if ends[2] else "\n### Related Tests"
            block = f"{header}\n- `{rel}`"
            if size + len(block) > remaining:
                break
            chunks.append(block)
            size += len(block)
            ends[2].append((rel, size))


def _fit_context(
    targets: list[tuple[str, str]], skeletons: list[tuple[str, str]], tests: list[str], remaining: int,
) -> tuple[str, list[list[tuple[str, int]]]]:
    """Allocate in priority order, recording complete block ends for the final UTF-8 cut."""
    chunks: list[str] = []
    ends: list[list[tuple[str, int]]] = [[], [], []]
    size = 0
    for rel, content in targets:
        start = f"\n#### `{rel}`\n```\n"
        end = "\n```"
        available = remaining - size - len(start) - len(end)
        content = content.rstrip("\n")
        partial = len(content) > available
        if partial:
            if available < 64:
                break
            content = _truncate_to_tokens(content, available // 4)
        chunks.append(start + content + end)
        size += len(chunks[-1])
        ends[0].append((rel, size))
        if partial:
            break
    if not chunks:
        chunks.append("\n- (targets omitted for budget)" if targets else "\n- (no readable target files)")
        size += len(chunks[-1])
    if len(ends[0]) == len(targets):
        _fit_neighbors(skeletons, tests, remaining, chunks, ends, size)
    return "".join(chunks), ends


def _resolve_targets(root: Path, norm: str, all_files: list[str], skipped: set[str]) -> list[str]:
    path, reason, label = _check_safe_regular_file(root, norm)
    if path is not None:
        if _is_refused_prompt_path(label):
            skipped.add(label)
            return []
        return [norm]
    if reason in {"symlink", "outside_worktree", "invalid_path"}:
        skipped.add(label)
        return []
    prefix = norm.rstrip("/") + "/"
    matches = [f for f in all_files if f.startswith(prefix)]
    if not matches and reason == "non_regular_file" and not (root / norm).is_dir():
        skipped.add(label)
    return matches


def _target_list(state: dict[str, Any], worktree_root: Path, all_files: list[str], skipped_unsafe: set[str]) -> list[str]:
    target_rels: list[str] = []
    seen: set[str] = set()
    for raw in state.get("paths") or []:
        norm = _normalize_rel_posix(raw)
        if norm is None or _is_refused_prompt_path(norm):
            skipped_unsafe.add(str(raw) if norm is None else norm)
        elif norm not in seen:
            for rel in _resolve_targets(worktree_root, norm, all_files, skipped_unsafe):
                if rel not in seen:
                    seen.add(rel)
                    target_rels.append(rel)
    return target_rels


def _neighbor_blocks(neighbors: list[str], source_cache: dict[str, str]) -> list[tuple[str, str]]:
    skeleton_blocks: list[tuple[str, str]] = []
    for rel in neighbors:
        src = source_cache.get(rel)
        if src is None:
            continue
        if rel.endswith(".py"):
            skel = extract_python_signature_skeleton(src)
        elif rel.endswith(sqg.TS_JS_EXTENSIONS):
            skel = extract_ts_js_signature_skeleton(src)
        else:
            continue
        skeleton_blocks.append((rel, skel))
    return skeleton_blocks


def _prompt_context(state: dict[str, Any], worktree_root: Path, skipped_unsafe: set[str],
                    ) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[str]]:
    py_files: list[tuple[str, Path]] = []
    ts_js_files: list[tuple[str, Path]] = []
    all_files: list[str] = []
    if worktree_root.is_dir() and not worktree_root.is_symlink() and not _is_junction(worktree_root):
        py_files, ts_js_files, all_files = _safe_walk_worktree(worktree_root, skipped_unsafe)

    target_rels = _target_list(state, worktree_root, all_files, skipped_unsafe)
    # Read target file full contents safely.
    target_blocks: list[tuple[str, str]] = []
    for rel in target_rels:
        content, label = _safe_read_text(worktree_root, rel, skipped_unsafe)
        if content is not None:
            target_blocks.append((label, content))

    # Build 1-hop dependency-graph skeletons.
    source_cache = dict(target_blocks)
    neighbors = _build_1hop_neighbors(
        worktree_root, target_rels, py_files, ts_js_files, skipped_unsafe, source_cache
    )
    skeleton_blocks = _neighbor_blocks(neighbors, source_cache)
    related_tests = _find_related_tests(target_rels, neighbors, all_files)
    return target_blocks, skeleton_blocks, related_tests


def _remaining_diff(state: dict[str, Any], diff_text: str, part3_diff: str) -> str:
    if part3_diff and (int(state.get("strike_level", 0) or 0) >= 1 or state.get("same_error_loop")):
        lines = diff_text.strip().splitlines()
        rest = [f"Line {i} continued: {line[160:]}" for i, line in enumerate(lines[:10], 1) if len(line) > 160] + lines[10:]
        part3_diff = "### Diff Summary (continued)\n```\n" + "\n".join(rest) + "\n```" if rest else ""
    return part3_diff


def _role_sections(norm_role: str, state: dict[str, Any], contract: dict[str, Any] | None,
                   diff_text: str) -> tuple[str, str, str, str]:
    if norm_role == "verify":
        part3_core = ""
        part3_diff = ("### Diff Summary\n```\n" + diff_text.strip() + "\n```") if diff_text.strip() else ""
        part4 = _render_verify_part4(state)
        delta_core = _render_verify_delta(state, contract)
    else:
        part3_core, part3_diff = _render_part3(state, diff_text)
        part4 = _render_part4(state)
        delta_core = _render_feature_delta(state, contract, diff_text, [])
        part3_diff = _remaining_diff(state, diff_text, part3_diff)
    return delta_core, part3_core, part3_diff, part4


def _prompt_sections(
    state: dict[str, Any], worktree_root: Path, goal: str, norm_role: str, budget: int, include_diff: bool,
    target_blocks: list[tuple[str, str]], skeleton_blocks: list[tuple[str, str]], related_tests: list[str],
) -> tuple[str, str, str, list[list[tuple[str, int]]]]:
    # Build sections: byte-stable immutable prefix first, per-feature delta second.
    contract = _load_prompt_contract(state, worktree_root)
    prefix = _render_immutable_prefix(contract)
    part1 = _render_part1(state, goal)
    diff_text = _git_diff_summary(worktree_root, str(state.get("base_sha") or "")) if include_diff else ""
    delta_core, part3_core, part3_diff, part4 = _role_sections(norm_role, state, contract, diff_text)
    head = "\n\n".join((prefix.rstrip("\n"), delta_core.rstrip("\n"), part1,
                         "## Part 2: Target Context, 1-Hop Skeletons & Related Tests\n### Target Files"))
    tail = "\n\n".join(["", *filter(None, (part3_core, part3_diff, part4))]) + "\n"
    blocks, ends = _fit_context(target_blocks, skeleton_blocks, related_tests, budget * 4 - len(head) - len(tail))
    if norm_role == "build":
        dropped = skeleton_blocks[len(ends[1]):]
        if dropped:
            delta = _render_feature_delta(state, contract, diff_text, dropped)
            extra = len(delta) - len(delta_core)
            if len(head) + extra + len(blocks) + len(tail) <= budget * 4:
                head = head.replace(delta_core.rstrip("\n"), delta.rstrip("\n"), 1)
    if part3_diff and len(head) + len(tail) > budget * 4:
        tail = "\n\n".join(["", *filter(None, (part3_core, part4))]) + "\n"
    return head, blocks, tail, ends


def _visible_context(rendered: str, head: str, ends: list[list[tuple[str, int]]]) -> list[list[str]]:
    # Compare exact section offsets, never filenames that can also occur in the prefix or source.
    visible = len(rendered) - len(head)
    for marker in ("\n... [truncated to byte cap]", "\n... [truncated to token budget]"):
        if rendered.endswith(marker):
            visible -= len(marker)
    return [
        [rel for rel, end in group if end <= visible] for group in ends
    ]


def assemble_prompt_pack(
    state: dict[str, Any],
    *,
    goal: str = "",
    max_tokens: int = DEFAULT_MAX_TOKENS,
    include_diff: bool = True,
    max_bytes: int | None = None,
    role: str = "build",
) -> dict[str, Any]:
    """Assemble a deterministic byte-stable prefix + per-feature delta prompt pack."""
    norm_role = (role or "build").strip().lower()
    if norm_role not in {"build", "verify"}:
        raise ValueError(f"Unsupported prompt role: {role!r} (expected 'build' or 'verify')")
    budget = max(1, int(max_tokens))
    byte_cap = budget * 4
    if max_bytes is not None:
        byte_cap = max(1, min(byte_cap, int(max_bytes)))
    worktree_raw = str(state.get("worktree") or "")
    worktree_root = Path(worktree_raw) if worktree_raw else Path(str(state.get("repo_root") or "."))
    skipped_unsafe: set[str] = set()

    target_blocks, skeleton_blocks, related_tests = _prompt_context(state, worktree_root, skipped_unsafe)
    head, blocks, tail, ends = _prompt_sections(
        state, worktree_root, goal, norm_role, budget, include_diff, target_blocks, skeleton_blocks, related_tests,
    )
    rendered = _truncate_to_tokens(head + blocks + tail, budget)
    rendered = _truncate_utf8_bytes(rendered, byte_cap)
    kept_targets, sliced_skeleton_files, kept_tests = _visible_context(rendered, head, ends)
    prefix_part = rendered.split(PER_FEATURE_DELTA_MARKER, 1)[0]
    prefix_bytes = prefix_part.encode("utf-8")

    return {
        "status": "ok",
        "task_id": state.get("task_id"),
        "role": norm_role,
        "prompt": rendered,
        "prompt_bytes": len(rendered.encode("utf-8")),
        "estimated_tokens": estimate_tokens(rendered),
        "max_tokens": budget,
        "max_bytes": byte_cap,
        "immutable_prefix_bytes": len(prefix_bytes),
        "immutable_prefix_sha256": hashlib.sha256(prefix_bytes).hexdigest(),
        "target_files": kept_targets,
        "sliced_skeleton_files": sliced_skeleton_files,
        "related_tests": kept_tests,
        "skipped_unsafe_paths": sorted(skipped_unsafe),
        "same_error_loop": bool(state.get("same_error_loop", False)),
        "last_failure_fingerprint": str(state.get("last_failure_fingerprint") or ""),
    }


def build_task_prompt(
    manager: TaskManager,
    task_id: str,
    *,
    goal: str = "",
    max_tokens: int = DEFAULT_MAX_TOKENS,
    max_bytes: int | None = None,
    role: str = "build",
) -> dict[str, Any]:
    """Load task state, assemble safe prompt pack, and append signed ledger telemetry."""
    state = manager.load(task_id)
    pack = assemble_prompt_pack(
        state, goal=goal, max_tokens=max_tokens, max_bytes=max_bytes, role=role
    )
    ledger.append_ledger_record(
        manager.repo,
        task_id,
        {
            "event": "prompt",
            "state": state.get("state", ""),
            "risk": state.get("risk", ""),
            "strike_level": state.get("strike_level", 0),
            "role": state.get("role", ""),
            "provider": state.get("provider", ""),
            "author_dispatch_id": state.get("author_dispatch_id", ""),
            "verifier_dispatch_id": state.get("verifier_dispatch_id", ""),
            "hmac_verified": bool(state.get("hmac_verified", False)),
            "mutation": state.get("mutation", "SKIP"),
            "mutation_reason": state.get("mutation_reason", ""),
            "failure_fingerprint": str(state.get("last_failure_fingerprint") or ""),
            "same_error_loop": bool(state.get("same_error_loop", False)),
            "prompt_bytes": pack["prompt_bytes"],
            "estimated_tokens": pack["estimated_tokens"],
            "max_tokens": pack["max_tokens"],
            "max_bytes": pack["max_bytes"],
            "immutable_prefix_sha256": pack["immutable_prefix_sha256"],
            "sliced_skeleton_files": pack["sliced_skeleton_files"],
            "skipped_unsafe_paths": pack["skipped_unsafe_paths"],
        },
        root=manager.root,
        key_file=manager.key_file,
    )
    pack["ledger_path"] = str(manager._dir(task_id) / "ledger.jsonl")
    return pack
