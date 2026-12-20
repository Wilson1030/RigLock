"""Safe 4-part prompt assembly with 1-hop dependency-graph context slicing."""

from __future__ import annotations

import ast
import os
import re
import stat
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

from riglock.harnesses import static_quality_gate as sqg
import riglock.tasks.ledger as ledger
from riglock.tasks.state import TaskError, TaskManager, scrubbed_env

DEFAULT_MAX_TOKENS = 8000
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


def _is_junction(path: Path) -> bool:
    checker = getattr(os.path, "isjunction", None)
    if callable(checker):
        try:
            return bool(checker(path))
        except OSError:
            return False
    return False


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


def _safe_read_text(
    worktree_root: Path,
    raw_rel: str,
    skipped_unsafe: set[str],
) -> tuple[str | None, str]:
    """Safely read UTF-8 text from a regular file strictly inside worktree_root.

    Refused unsafe entries (symlinks, escapes, non-regular files) are recorded in
    skipped_unsafe and never opened or read.
    """
    path, reason, label = _check_safe_regular_file(worktree_root, raw_rel)
    if path is None:
        if reason != "missing":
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


def _build_1hop_neighbors(
    worktree_root: Path,
    target_rels: list[str],
    py_files: list[tuple[str, Path]],
    ts_js_files: list[tuple[str, Path]],
    skipped_unsafe: set[str],
) -> tuple[list[str], dict[str, str]]:
    """Build 1-hop dependency-graph neighbor list (imports and reverse-imports) and source cache."""
    target_set = set(target_rels)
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

    ts_js_set = {rel for rel, _ in ts_js_files}
    edges: dict[str, set[str]] = {rel: set() for rel in [r for r, _ in py_files] + [r for r, _ in ts_js_files]}
    reverse_edges: dict[str, set[str]] = {rel: set() for rel in edges}
    source_cache: dict[str, str] = {}

    for rel, canonical, is_init in py_meta:
        src, _ = _safe_read_text(worktree_root, rel, skipped_unsafe)
        if src is None:
            continue
        source_cache[rel] = src
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError:
            continue
        for mod_name, _lineno, _is_runtime in sqg._collect_imports(tree, canonical, is_init):
            tgt_canon = alias_to_canonical.get(mod_name)
            if tgt_canon is not None:
                tgt_rel = canonical_to_rel.get(tgt_canon)
                if tgt_rel and tgt_rel != rel:
                    edges[rel].add(tgt_rel)
                    reverse_edges[tgt_rel].add(rel)

    if ts_js_files:
        base_url, tsconfig_paths = sqg._load_tsconfig_paths(worktree_root)
        for rel, _ in ts_js_files:
            src, _ = _safe_read_text(worktree_root, rel, skipped_unsafe)
            if src is None:
                continue
            source_cache[rel] = src
            for spec, _lineno, _is_type in sqg._extract_ts_js_imports(src):
                resolved = sqg._resolve_ts_js_specifier(spec, rel, ts_js_set, base_url, tsconfig_paths)
                if resolved and resolved != rel:
                    edges[rel].add(resolved)
                    reverse_edges[resolved].add(rel)

    neighbors: set[str] = set()
    for tgt in target_set:
        neighbors.update(edges.get(tgt, set()))
        neighbors.update(reverse_edges.get(tgt, set()))
    neighbors.difference_update(target_set)
    return sorted(neighbors), source_cache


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


def _render_part3(state: dict[str, Any], diff_text: str) -> tuple[str, str]:
    """Return (failure_proof_text, diff_section_text)."""
    strike_level = int(state.get("strike_level", 0) or 0)
    last_fp = str(state.get("last_failure_fingerprint") or "")
    same_loop = bool(state.get("same_error_loop", False))
    mutation = str(state.get("mutation") or "SKIP")
    mutation_reason = str(state.get("mutation_reason") or "")
    checks = state.get("checks") or []
    failing_checks = [c for c in checks if isinstance(c, dict) and int(c.get("exit_code", 0) or 0) != 0]

    has_failure = bool(strike_level > 0 or last_fp or same_loop or failing_checks or mutation == "FAIL")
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

    for chk in failing_checks:
        lines.append(f"### Failing check: `{chk.get('name', 'check')}` (exit={chk.get('exit_code')})")
        tail = str(chk.get("tail") or "").strip()
        if tail:
            lines.append("```")
            lines.append(tail)
            lines.append("```")

    diff_section = ""
    if diff_text.strip():
        diff_section = "### Diff Summary\n```\n" + diff_text.strip() + "\n```"

    return "\n".join(lines), diff_section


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


def assemble_prompt_pack(
    state: dict[str, Any],
    *,
    goal: str = "",
    max_tokens: int = DEFAULT_MAX_TOKENS,
    include_diff: bool = True,
) -> dict[str, Any]:
    """Assemble a deterministic 4-part prompt pack enforcing safety and token budget."""
    budget = max(1, int(max_tokens))
    worktree_raw = str(state.get("worktree") or "")
    worktree_root = Path(worktree_raw) if worktree_raw else Path(str(state.get("repo_root") or "."))
    skipped_unsafe: set[str] = set()

    py_files: list[tuple[str, Path]] = []
    ts_js_files: list[tuple[str, Path]] = []
    all_files: list[str] = []
    if worktree_root.is_dir() and not worktree_root.is_symlink() and not _is_junction(worktree_root):
        py_files, ts_js_files, all_files = _safe_walk_worktree(worktree_root, skipped_unsafe)

    # Resolve target paths safely (expand simple directories if listed in state.paths).
    raw_targets = list(state.get("paths") or [])
    target_rels: list[str] = []
    target_seen: set[str] = set()
    for raw in raw_targets:
        norm = _normalize_rel_posix(raw)
        if norm is None:
            skipped_unsafe.add(str(raw))
            continue
        if norm in target_seen:
            continue
        # Check if raw is a file/symlink/escape first
        path, reason, label = _check_safe_regular_file(worktree_root, norm)
        if path is not None:
            target_seen.add(norm)
            target_rels.append(norm)
            continue
        if reason in {"symlink", "outside_worktree", "invalid_path"}:
            skipped_unsafe.add(label)
            continue
        # If it is a directory or glob prefix, match safe regular files under it
        prefix = norm.rstrip("/") + "/"
        matched_dir = [f for f in all_files if f.startswith(prefix)]
        if matched_dir:
            for mf in matched_dir:
                if mf not in target_seen:
                    target_seen.add(mf)
                    target_rels.append(mf)
        elif reason == "non_regular_file":
            # Only record as unsafe if it is not a normal directory
            cand = worktree_root / norm
            if not cand.is_dir():
                skipped_unsafe.add(label)

    # Read target file full contents safely.
    target_blocks: list[tuple[str, str]] = []
    for rel in target_rels:
        content, label = _safe_read_text(worktree_root, rel, skipped_unsafe)
        if content is not None:
            target_blocks.append((label, content))

    # Build 1-hop dependency-graph skeletons.
    neighbors, source_cache = _build_1hop_neighbors(
        worktree_root, target_rels, py_files, ts_js_files, skipped_unsafe
    )
    skeleton_blocks: list[tuple[str, str]] = []
    for rel in neighbors:
        src = source_cache.get(rel)
        if src is None:
            src, _ = _safe_read_text(worktree_root, rel, skipped_unsafe)
        if src is None:
            continue
        if rel.endswith(".py"):
            skel = extract_python_signature_skeleton(src)
        elif rel.endswith(sqg.TS_JS_EXTENSIONS):
            skel = extract_ts_js_signature_skeleton(src)
        else:
            continue
        skeleton_blocks.append((rel, skel))

    related_tests = _find_related_tests(target_rels, neighbors, all_files)

    # Build sections.
    part1 = _render_part1(state, goal)
    diff_text = _git_diff_summary(worktree_root, str(state.get("base_sha") or "")) if include_diff else ""
    part3_core, part3_diff = _render_part3(state, diff_text)
    part4 = _render_part4(state)

    # Priority order: Contract (Part 1 + Part 4) & Failure Proof (Part 3 core)
    # > Diff (Part 3 diff) > Target files > 1-hop skeletons > related test list.
    def join_prompt(
        p1: str,
        p3_core: str,
        p3_diff: str,
        t_blocks: list[tuple[str, str]],
        s_blocks: list[tuple[str, str]],
        tests: list[str],
        p4: str,
    ) -> str:
        sections: list[str] = [p1]
        p2_lines: list[str] = ["## Part 2: Target Context, 1-Hop Skeletons & Related Tests"]
        if t_blocks:
            p2_lines.append("### Target Files")
            for rel, content in t_blocks:
                p2_lines.append(f"#### `{rel}`")
                p2_lines.append("```")
                p2_lines.append(content.rstrip("\n"))
                p2_lines.append("```")
        else:
            p2_lines.append("### Target Files\n- (no readable target files)")
        if s_blocks:
            p2_lines.append("### 1-Hop Dependency Skeletons")
            for rel, skel in s_blocks:
                p2_lines.append(f"#### `{rel}` (signatures only)")
                p2_lines.append("```")
                p2_lines.append(skel)
                p2_lines.append("```")
        if tests:
            p2_lines.append("### Related Tests")
            for rel in tests:
                p2_lines.append(f"- `{rel}`")
        sections.append("\n".join(p2_lines))
        if p3_core:
            sections.append(p3_core + ("\n\n" + p3_diff if p3_diff else ""))
        sections.append(p4)
        return "\n\n".join(sections) + "\n"

    kept_targets = list(target_blocks)
    kept_skeletons = list(skeleton_blocks)
    kept_tests = list(related_tests)
    kept_diff = part3_diff
    kept_p1, kept_p3_core, kept_p4 = part1, part3_core, part4

    rendered = join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)

    # 1. Drop related tests from end first.
    while estimate_tokens(rendered) > budget and kept_tests:
        kept_tests.pop()
        rendered = join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)

    # 2. Drop 1-hop skeletons from end next.
    while estimate_tokens(rendered) > budget and kept_skeletons:
        kept_skeletons.pop()
        rendered = join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)

    # 3. Drop/truncate target files from end next.
    while estimate_tokens(rendered) > budget and kept_targets:
        rel, content = kept_targets.pop()
        remaining_tokens = budget - estimate_tokens(
            join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)
        )
        if remaining_tokens > 32:
            truncated = _truncate_to_tokens(content, remaining_tokens - 16)
            if truncated:
                kept_targets.append((rel, truncated))
                rendered = join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)
                break
        rendered = join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)

    # 4. Drop/truncate diff if still over budget.
    if estimate_tokens(rendered) > budget and kept_diff:
        kept_diff = ""
        rendered = join_prompt(kept_p1, kept_p3_core, kept_diff, kept_targets, kept_skeletons, kept_tests, kept_p4)

    # 5. Final hard cap if even minimal contract exceeds a tiny budget.
    if estimate_tokens(rendered) > budget:
        rendered = _truncate_to_tokens(rendered, budget)

    sliced_skeleton_files = [rel for rel, _ in kept_skeletons]
    skipped_list = sorted(skipped_unsafe)
    prompt_bytes = len(rendered.encode("utf-8"))
    est_tokens = estimate_tokens(rendered)

    return {
        "status": "ok",
        "task_id": state.get("task_id"),
        "prompt": rendered,
        "prompt_bytes": prompt_bytes,
        "estimated_tokens": est_tokens,
        "max_tokens": budget,
        "target_files": [rel for rel, _ in kept_targets],
        "sliced_skeleton_files": sliced_skeleton_files,
        "related_tests": kept_tests,
        "skipped_unsafe_paths": skipped_list,
        "same_error_loop": bool(state.get("same_error_loop", False)),
        "last_failure_fingerprint": str(state.get("last_failure_fingerprint") or ""),
    }


def build_task_prompt(
    manager: TaskManager,
    task_id: str,
    *,
    goal: str = "",
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> dict[str, Any]:
    """Load task state, assemble safe 4-part prompt pack, and append signed ledger telemetry."""
    state = manager.load(task_id)
    pack = assemble_prompt_pack(state, goal=goal, max_tokens=max_tokens)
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
            "sliced_skeleton_files": pack["sliced_skeleton_files"],
            "skipped_unsafe_paths": pack["skipped_unsafe_paths"],
        },
        root=manager.root,
        key_file=manager.key_file,
    )
    pack["ledger_path"] = str(manager._dir(task_id) / "ledger.jsonl")
    return pack
