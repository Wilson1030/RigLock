"""Closed-loop state-machine queue: deterministic ready batches, manifest-tier 2-shot ladder.

Drives a confirmed ``riglock-snapshot-v1`` strictly by ``prerequisites`` and
existing single-path write locks. Zero human ``approve``, zero coordinator model
calls, zero noise/logic triage classifier: every routing decision comes from the
user's manifest tiers and the deterministic gate.

Shot 1 uses the manifest's implementation tier (``TIER_BUILD`` /
``TIER_BUILD_LIGHT``). Shot 2 runs ONLY when a strictly stronger tier exists in
the user's manifest (``TIER_CORE`` / ``TIER_AUDIT``); otherwise the feature is
rolled back immediately with no second call. No model name is hardcoded here.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from riglock.tasks import boundary, renderer, snapshot as snapshot_mod
from riglock.tasks.prompt import assemble_prompt_pack
from riglock.tasks.state import compute_failure_fingerprint, parse_command_argv, paths_overlap, scrubbed_env

QUEUE_SCHEMA = "riglock-queue-v1"
QUEUE_STATE_REL = ".riglock/queue_state.json"
DEFAULT_PROMPT_MAX_TOKENS = 4000
DEFAULT_PROMPT_MAX_BYTES = 16384
DEFAULT_ACCEPTANCE_TIMEOUT = 90.0
IMPLEMENTATION_TIERS: tuple[str, ...] = ("TIER_BUILD", "TIER_BUILD_LIGHT")
STRONGER_TIERS: tuple[str, ...] = ("TIER_CORE", "TIER_AUDIT")

Executor = Callable[[dict[str, Any]], dict[str, Any]]


def resolve_manifest_tiers(manifest: str | Path | None) -> dict[str, dict[str, str]]:
    """Return enabled tiers from a user manifest; never invents or hardcodes model ids."""
    if not manifest:
        return {}
    path = Path(manifest).expanduser()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    tiers = data.get("model_tiers") if isinstance(data, Mapping) else None
    if not isinstance(tiers, Mapping):
        return {}
    out: dict[str, dict[str, str]] = {}
    for key in sorted(tiers):
        spec = tiers[key]
        if not isinstance(spec, Mapping) or spec.get("enabled") is not True:
            continue
        out[str(key)] = {
            "agent": str(spec.get("agent") or ""),
            "model": str(spec.get("model") or ""),
            "effort": str(spec.get("effort") or ""),
            "role": str(spec.get("role") or ""),
        }
    return out


def pick_implementation_tier(tiers: Mapping[str, Any]) -> str:
    for key in IMPLEMENTATION_TIERS:
        if key in tiers:
            return key
    return ""


def pick_stronger_tier(tiers: Mapping[str, Any]) -> str:
    for key in STRONGER_TIERS:
        if key in tiers:
            return key
    return ""


def load_executor(spec: str) -> Executor:
    """Load a deterministic worker executor from ``path/to/module.py::function``."""
    path_part, _, func_name = str(spec or "").partition("::")
    path = Path(path_part).expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"Executor module not found: {path}")
    module_spec = importlib.util.spec_from_file_location("_riglock_queue_executor", path)
    if module_spec is None or module_spec.loader is None:
        raise ValueError(f"Executor module could not be loaded: {path}")
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    func = getattr(module, func_name or "execute", None)
    if not callable(func):
        raise ValueError(f"Executor callable not found in {path}: {func_name or 'execute'}")
    executor: Callable[[dict[str, Any]], dict[str, Any]] = func
    return executor


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "--literal-pathspecs", *args], cwd=str(repo), shell=False, capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False, env=scrubbed_env(),
    )


def _safe_join(root: Path, rel: str) -> Path | None:
    norm = str(rel or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/") or ".." in norm.split("/"):
        return None
    try:
        base = root.resolve()
        expected = base / norm
        resolved = expected.resolve()
        if resolved != expected or not resolved.is_relative_to(base):
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved


class QueueRunner:
    """Deterministic closed-loop scheduler over a confirmed ``riglock-snapshot-v1``."""

    def __init__(
        self,
        repo: str | Path,
        *,
        snapshot_path: str | Path | None = None,
        manifest_path: str | Path | None = None,
        executor: Executor | None = None,
        goal: str = "",
        max_tokens: int = DEFAULT_PROMPT_MAX_TOKENS,
        max_bytes: int = DEFAULT_PROMPT_MAX_BYTES,
        acceptance_timeout: float = DEFAULT_ACCEPTANCE_TIMEOUT,
        persist: bool = True,
    ) -> None:
        self.repo = Path(repo).expanduser().resolve()
        self.snapshot_path = Path(snapshot_path).expanduser() if snapshot_path else None
        self.manifest_path = Path(manifest_path).expanduser() if manifest_path else None
        self.executor = executor
        self.goal = goal
        self.max_tokens = int(max_tokens)
        self.max_bytes = int(max_bytes)
        self.acceptance_timeout = float(acceptance_timeout)
        self.persist = persist
        self.snapshot: dict[str, Any] = {}
        self.features: dict[str, dict[str, Any]] = {}
        self.interfaces: dict[str, list[str]] = {}
        self.acceptance: dict[str, dict[str, Any]] = {}
        self.tiers: dict[str, dict[str, str]] = {}
        self.baseline: dict[str, bytes | None] = {}
        self.base_sha = ""
        self._calls = 0
        self._prompt_bytes: list[int] = []
        self._prefix_shas: list[str] = []
        self.rollback_errors: dict[str, str] = {}

    # --- setup ---------------------------------------------------------
    def _read_features(self, snap: dict[str, Any]) -> None:
        self.features = {
            str(fid): dict(spec) for fid, spec in sorted((snap.get("features") or {}).items())
        }
        self.interfaces = {
            str(fid): [str(x) for x in (values or [])]
            for fid, values in sorted((snap.get("public_interfaces") or {}).items())
        }
        self.acceptance = {
            str(fid): dict(entry) for fid, entry in sorted((snap.get("acceptance") or {}).items())
        }
        self.snapshot = snap

    def _baseline_bytes(self, rel: str) -> bytes | None:
        path = _safe_join(self.repo, rel)
        if path is None:
            raise OSError("unsafe owned path")
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(mode):
            raise OSError("expected a regular file")
        return path.read_bytes()

    def _capture_baselines(self) -> dict[str, Any] | None:
        self.baseline.clear()
        self.rollback_errors.clear()
        for spec in self.features.values():
            for rel in spec.get("owned_files") or []:
                if rel in self.baseline:
                    continue
                try:
                    self.baseline[rel] = self._baseline_bytes(rel)
                except OSError as exc:
                    return {"status": "fail", "code": "BASELINE_UNREADABLE", "error": f"{rel}: {exc}"}
        return None

    def _load_contract(self) -> dict[str, Any]:
        target = self.snapshot_path or (self.repo / ".project" / "SNAPSHOT.json")
        check = snapshot_mod.verify_snapshot_file(target)
        if check.get("status") != "pass":
            return {"status": "fail", "code": check.get("code", "SNAPSHOT_MISSING"),
                    "error": check.get("error", "Confirmed snapshot not found.")}
        snap = check["snapshot"]
        self._read_features(snap)
        if error := self._index_error():
            return {"status": "fail", "code": "INDEX_NOT_CLEAN", "error": error}
        head = _git(self.repo, "rev-parse", "HEAD")
        if (self.repo / ".git").exists() and head.returncode:
            return {"status": "fail", "code": "HEAD_UNAVAILABLE", "error": head.stderr.strip()}
        self.base_sha = head.stdout.strip() if head.returncode == 0 else ""
        if failure := self._capture_baselines():
            return failure
        return {"status": "pass", "snapshot": snap, "snapshot_sha256": check.get("snapshot_sha256", "")}

    # --- helpers -------------------------------------------------------
    def _dependents(self) -> dict[str, list[str]]:
        deps: dict[str, list[str]] = {fid: [] for fid in self.features}
        for fid, spec in self.features.items():
            for prereq in spec.get("prerequisites") or []:
                deps.setdefault(str(prereq), []).append(fid)
        return {key: sorted(value) for key, value in deps.items()}

    def _mark_dependents_incomplete(self, fid: str, deps: Mapping[str, list[str]],
                                    states: dict[str, dict[str, Any]]) -> list[str]:
        marked: list[str] = []
        queue = list(deps.get(fid, []))
        seen: set[str] = set()
        while queue:
            current = queue.pop(0)
            if current in seen or current not in states:
                continue
            seen.add(current)
            if states[current]["status"] in {"proven", "incomplete"}:
                continue
            states[current]["status"] = "incomplete"
            states[current]["reason"] = f"prerequisite_incomplete:{fid}"
            states[current]["calls"] = 0
            marked.append(current)
            queue.extend(deps.get(current, []))
        return sorted(marked)

    def _rollback(self, owned: Sequence[str]) -> list[str]:
        restored: list[str] = []
        for rel in owned:
            path = _safe_join(self.repo, str(rel))
            try:
                if path is None or rel not in self.baseline:
                    raise OSError("unsafe path or missing baseline")
                base = self.baseline[rel]
                if base is None:
                    path.unlink(missing_ok=True)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if path.write_bytes(base) != len(base):
                        raise OSError("short write restoring owned file")
                restored.append(str(rel))
            except OSError as exc:
                self.rollback_errors[rel] = str(exc)
        return restored

    def _prompt_state(self, fid: str, spec: Mapping[str, Any], tier: str, **overrides: Any) -> dict[str, Any]:
        state: dict[str, Any] = {
            "task_id": f"queue-{fid}",
            "state": "approved",
            "strike_level": 0,
            "risk": str(spec.get("risk_tier") or "fast"),
            "provider": "manifest",
            "role": tier,
            "feature": fid,
            "paths": [str(p) for p in (spec.get("owned_files") or [])],
            "worktree": str(self.repo),
            "repo_root": str(self.repo),
            "base_sha": self.base_sha,
            "branch": "",
            "checks": [],
            "mutation": "SKIP",
            "mutation_reason": "",
            "same_error_loop": False,
            "last_failure_fingerprint": "",
        }
        state.update(overrides)
        return state

    def _assemble(self, state: Mapping[str, Any]) -> dict[str, Any]:
        pack = assemble_prompt_pack(
            dict(state), goal=self.goal, max_tokens=self.max_tokens, max_bytes=self.max_bytes,
        )
        self._prompt_bytes.append(int(pack["prompt_bytes"]))
        self._prefix_shas.append(str(pack["immutable_prefix_sha256"]))
        return pack

    def _acceptance_checks(self, fid: str, owned: Sequence[str]) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []
        entry = self.acceptance.get(fid) or {}
        raw_cmd = entry.get("fast_test_cmd") or []
        argv = parse_command_argv(raw_cmd) if raw_cmd else []
        if argv:
            try:
                proc = subprocess.run(
                    argv, cwd=str(self.repo), shell=False, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=self.acceptance_timeout,
                    env=scrubbed_env(),
                )
                rc = proc.returncode
                output = (proc.stdout or "") + (proc.stderr or "")
            except (OSError, subprocess.SubprocessError) as exc:
                rc, output = 127, f"acceptance command execution failed: {exc}"
            checks.append({
                "name": f"acceptance:{fid}",
                "cmd": " ".join(argv),
                "exit_code": rc,
                "tail": "\n".join(output.strip().splitlines()[-20:])[-3000:],
            })
        default_file = next((str(p) for p in owned if str(p).endswith(".py")), None)
        probe = boundary.run_boundary_probe(
            self.repo, self.interfaces.get(fid) or [], default_file=default_file,
        )
        if probe.get("status") != "pass":
            checks.append({
                "name": "boundary_probe",
                "cmd": "riglock boundary crash probe",
                "exit_code": 1,
                "tail": "\n".join(probe.get("violations") or [])[-3000:],
            })
        if not checks:
            checks.append({
                "name": f"acceptance:{fid}", "cmd": "", "exit_code": 1,
                "tail": "no locked acceptance command for feature",
            })
        return checks

    def _call_executor(self, context: dict[str, Any]) -> dict[str, Any]:
        self._calls += 1
        if self.executor is None:
            return {"ok": False, "error": "no worker executor configured", "diff": "", "failure_location": ""}
        try:
            result = self.executor(context)
        except Exception as exc:  # pragma: no cover - executor faults are gate failures
            return {"ok": False, "error": f"executor raised {type(exc).__name__}: {exc}", "diff": ""}
        if not isinstance(result, Mapping):
            return {"ok": False, "error": "executor returned a non-object result", "diff": ""}
        return dict(result)

    def _gate(self, fid: str, owned: Sequence[str], result: Mapping[str, Any]) -> dict[str, Any]:
        checks: list[dict[str, Any]]
        if not result.get("ok"):
            tail = str(result.get("error") or result.get("failure_location") or "worker failed")[-3000:]
            checks = [{"name": f"worker:{fid}", "cmd": "", "exit_code": 1, "tail": tail}]
        else:
            checks = self._acceptance_checks(fid, owned)
        passed = all(int(row.get("exit_code", 0) or 0) == 0 for row in checks)
        failing = [row for row in checks if int(row.get("exit_code", 0) or 0) != 0]
        location = "\n".join(str(row.get("tail") or "") for row in failing if row.get("tail"))
        return {
            "passed": passed,
            "checks": checks,
            "failure_fingerprint": "" if passed else compute_failure_fingerprint(checks),
            "failure_location": location,
            "diff": str(result.get("diff") or ""),
        }

    def _minimal_diff(self, owned: Sequence[str]) -> str:
        args = ["diff", "--stat", self.base_sha, "--", *[str(p) for p in owned]] if self.base_sha \
            else ["diff", "--stat", "--", *[str(p) for p in owned]]
        proc = _git(self.repo, *args)
        return proc.stdout.strip() if proc.returncode == 0 else ""

    # --- per-feature ladder --------------------------------------------
    def _retry(self, fid: str, owned: list[str], entry: dict[str, Any], first: dict[str, Any]) -> None:
        entry["failure_fingerprint"] = first["failure_fingerprint"]
        stronger = pick_stronger_tier(self.tiers)
        if stronger:
            second = self._attempt(fid, owned, entry, stronger, first)
            if second["passed"]:
                entry["status"] = "proven"
                return
            entry["failure_fingerprint"] = second["failure_fingerprint"] or first["failure_fingerprint"]
            entry["same_fingerprint"] = entry["attempts"][-1]["same_fingerprint"]
        entry.update(status="incomplete", reason="shot2_gate_failed" if stronger else "no_stronger_tier_in_manifest")
        entry["rolled_back"] = self._rollback(owned)

    def _run_feature(self, fid: str, state: dict[str, Any]) -> None:
        spec = self.features[fid]
        owned = [str(p) for p in (spec.get("owned_files") or [])]
        entry = state[fid]
        entry["status"] = "in_progress"
        for rel in self._proven_paths.intersection(owned):
            try:
                self.baseline[rel] = self._baseline_bytes(rel)
            except OSError as exc:
                entry.update(status="incomplete", reason=f"shared baseline unavailable: {rel}: {exc}")
                return
        implementation_tier = pick_implementation_tier(self.tiers)
        if not implementation_tier or self.executor is None:
            entry["status"] = "incomplete"
            entry["reason"] = "no_implementation_tier_in_manifest" if not implementation_tier else "no_executor"
            return

        first = self._attempt(fid, owned, entry, implementation_tier)
        if first["passed"]:
            entry["status"] = "proven"
            return
        self._retry(fid, owned, entry, first)

    def _attempt(self, fid: str, owned: list[str], entry: dict[str, Any], tier: str,
                 first: dict[str, Any] | None = None) -> dict[str, Any]:
        state = self._prompt_state(fid, self.features[fid], tier)
        if first:
            state.update(state="strike_1", strike_level=1, last_failure_fingerprint=first["failure_fingerprint"],
                         checks=first["checks"])
        pack = self._assemble(state)
        attempt = {"shot": 2 if first else 1, "tier": tier, "prompt_bytes": pack["prompt_bytes"],
                   "immutable_prefix_sha256": pack["immutable_prefix_sha256"]}
        context = dict(attempt, feature=fid, tier_spec=dict(self.tiers[tier]), prompt=pack["prompt"],
                       owned_files=owned, repo=str(self.repo))
        if first:
            context.update(shot1_diff=self._minimal_diff(owned) or first["diff"],
                           failure_location=first["failure_location"])
        gate = self._gate(fid, owned, self._call_executor(context))
        attempt.update(passed=gate["passed"], failure_fingerprint=gate["failure_fingerprint"], checks=gate["checks"])
        if first:
            attempt["same_fingerprint"] = gate["failure_fingerprint"] == first["failure_fingerprint"]
        entry["calls"] += 1
        entry["attempts"].append(attempt)
        return gate

    # --- finalization --------------------------------------------------
    def _locked_doc_drift(self) -> list[dict[str, Any]]:
        """Compare on-disk rendered docs against the confirmed snapshot's locked doc hashes."""
        locked = self.snapshot.get("rendered_docs") if isinstance(self.snapshot, Mapping) else None
        if not isinstance(locked, Mapping) or not locked:
            return []
        out_dir = self.repo / renderer.DEFAULT_OUT_DIR_REL
        drift: list[dict[str, Any]] = []
        for name in renderer.RENDERED_DOC_NAMES:
            entry = locked.get(name)
            expected_sha = str(entry.get("sha256") or "") if isinstance(entry, Mapping) else ""
            if not expected_sha:
                continue
            path = out_dir / name
            try:
                actual = path.read_bytes() if path.is_file() and not path.is_symlink() else b""
            except OSError:
                actual = b""
            candidates = {hashlib.sha256(actual).hexdigest()} if actual else {""}
            if b"\r\n" in actual:
                candidates.add(hashlib.sha256(actual.replace(b"\r\n", b"\n")).hexdigest())
            if expected_sha not in candidates:
                drift.append({
                    "file": name,
                    "reason": "locked_doc_drift",
                    "detail": f"Disk bytes differ from confirmed snapshot hash {expected_sha[:12]}.",
                })
        return drift

    def _index_error(self) -> str:
        if not (self.repo / ".git").exists():
            return ""
        check = _git(self.repo, "diff", "--cached", "--quiet", "--ita-visible-in-index")
        if check.returncode == 1:
            return "Queue requires an empty staging area."
        return (check.stderr.strip() or "Cannot inspect staging area.") if check.returncode else ""

    def _commit_paths(self, proven: list[str]) -> list[str]:
        files = {str(rel) for fid in proven for rel in self.features[fid].get("owned_files") or []}
        files.update(f".project/{name}" for name in renderer.RENDERED_DOC_NAMES)
        return sorted(files)

    def _commit_only(self, paths: list[str], additions: list[str], merge: dict[str, Any]) -> dict[str, Any]:
        if additions:
            add = _git(self.repo, "add", "--intent-to-add", "--", *additions)
            if add.returncode:
                return dict(merge, detail=add.stderr.strip()[-400:])
        commit = _git(self.repo, "commit", "--only", "-m",
                      f"riglock queue: merge {len(merge['features'])} proven feature(s)", "--", *paths)
        if commit.returncode:
            detail = (commit.stderr or commit.stdout).strip()[-400:]
            if additions:
                reset = _git(self.repo, "reset", "--quiet", "HEAD", "--", *additions)
                if reset.returncode:
                    detail += f" Index cleanup failed: {reset.stderr.strip()}"
            return dict(merge, detail=detail)
        return dict(merge, status="committed", sha=_git(self.repo, "rev-parse", "HEAD").stdout.strip())

    def _ls_files(self, paths: list[str], *extra: str) -> tuple[list[str], str]:
        proc = _git(self.repo, "ls-files", "-z", *extra, "--", *paths)
        if proc.returncode:
            return [], proc.stderr.strip() or "git ls-files failed."
        return (proc.stdout.rstrip("\0").split("\0") if proc.stdout else []), ""

    def _unsafe_commit_path(self, paths: list[str]) -> str:
        for rel in paths:
            path = _safe_join(self.repo, rel)
            if path is None or path.is_dir():
                return rel
        return ""

    def _merge_proven(self, proven: list[str]) -> dict[str, Any]:
        merge: dict[str, Any] = {"status": "failed", "pushed": False, "features": proven}
        paths = self._commit_paths(proven)
        if error := self._index_error():
            return dict(merge, detail=error)
        if unsafe := self._unsafe_commit_path(paths):
            return dict(merge, detail=f"Unsafe commit path: {unsafe}")
        changed = _git(self.repo, "diff", "--quiet", "HEAD", "--", *paths)
        existing, tracked_err = self._ls_files(paths)
        additions, new_err = self._ls_files(paths, "--others")
        if changed.returncode not in (0, 1) or tracked_err or new_err:
            return dict(merge, detail=(changed.stderr + tracked_err + new_err).strip())
        if not additions and not changed.returncode:
            return dict(merge, status="noop")
        return self._commit_only(sorted(set(existing) | set(additions)), additions, merge)

    def _verify_rendered(self, render: Mapping[str, Any], post_drift: list[dict[str, Any]]) -> None:
        # 3) Explicit post-write byte verification against the deterministic render.
        if render.get("status") == "ok":
            try:
                expected = renderer.render_docs(self.repo)
            except Exception as exc:  # pragma: no cover - defensive
                post_drift.append({"file": "*", "reason": "render_error", "detail": str(exc)})
            else:
                out_dir = self.repo / renderer.DEFAULT_OUT_DIR_REL
                for name in renderer.RENDERED_DOC_NAMES:
                    path = out_dir / name
                    try:
                        actual = path.read_bytes() if path.is_file() and not path.is_symlink() else None
                    except OSError:
                        actual = None
                    if actual is None:
                        post_drift.append({"file": name, "reason": "missing",
                                           "detail": "Rendered doc missing after write."})
                        continue
                    if actual != expected[name] and actual.replace(b"\r\n", b"\n") != expected[name]:
                        post_drift.append({
                            "file": name, "reason": "post_write_byte_diff",
                            "detail": "Post-write bytes differ from the deterministic render.",
                        })

    def _pre_write_drift(self) -> dict[str, Any] | None:
        # 1) Pre-write drift detection: never overwrite drifted locked docs. Both the
        #    deterministic renderer check and the snapshot's locked doc hashes must be clean.
        pre_check = renderer.check_docs(self.repo)
        pre_drift = list(pre_check.get("drift") or [])
        locked_drift = self._locked_doc_drift()
        if pre_drift or locked_drift:
            return {
                "status": "fail",
                "pre_write_drift": True,
                "render": {"status": "skipped", "out_dir": pre_check.get("out_dir")},
                "render_check": {"status": "fail", "drift": pre_drift + locked_drift},
                "merge": {"status": "skipped", "pushed": False, "features": []},
            }
        return None

    def _finalize(self, proven: list[str]) -> dict[str, Any]:
        if error := self._index_error():
            return {"status": "fail", "merge": {"status": "failed", "pushed": False, "detail": error}}
        if failure := self._pre_write_drift():
            return failure
        # 2) Clean locked docs are re-rendered from the final contract + proof state.
        render = renderer.render_and_write(self.repo)
        check = renderer.check_docs(self.repo)
        post_drift = list(check.get("drift") or [])
        self._verify_rendered(render, post_drift)
        post_ok = check.get("status") == "pass" and not post_drift
        merge: dict[str, Any] = {"status": "skipped", "pushed": False, "features": []}
        is_git = (self.repo / ".git").exists()
        render_ok = render.get("status") == "ok" and post_ok
        if all((render_ok, proven, is_git)):
            merge = self._merge_proven(proven)
        ok = render_ok and merge.get("status") != "failed"
        return {
            "status": "pass" if ok else "fail",
            "pre_write_drift": False,
            "render": {"status": render.get("status"), "out_dir": render.get("out_dir")},
            "render_check": {"status": "pass" if post_ok else "fail", "drift": post_drift},
            "merge": merge,
        }

    # --- run -----------------------------------------------------------
    def _ready(self, states: dict[str, dict[str, Any]]) -> list[str]:
        ready: list[str] = []
        for fid in sorted(states):
            if states[fid]["status"] != "pending":
                continue
            prereqs = [str(p) for p in (self.features[fid].get("prerequisites") or [])]
            if any(states.get(p, {}).get("status") == "incomplete" for p in prereqs):
                states[fid]["status"] = "incomplete"
                states[fid]["reason"] = "prerequisite_incomplete"
                states[fid]["calls"] = 0
                continue
            if any(states.get(p, {}).get("status") != "proven" for p in prereqs if p in states):
                continue
            ready.append(fid)
        return ready

    def _batch(self, ready: list[str]) -> list[str]:
        batch: list[str] = []
        for fid in ready:
            owned = [str(p) for p in (self.features[fid].get("owned_files") or [])]
            if any(paths_overlap(a, b) for other in batch
                   for a in owned
                   for b in [str(p) for p in (self.features[other].get("owned_files") or [])]):
                continue
            batch.append(fid)
        return batch

    def _execute_batches(self) -> tuple[dict[str, dict[str, Any]], list[list[str]]]:
        deps = self._dependents()
        states: dict[str, dict[str, Any]] = {
            fid: {"status": "pending", "calls": 0, "attempts": [], "failure_fingerprint": "",
                  "reason": "", "rolled_back": []}
            for fid in sorted(self.features)
        }
        batches: list[list[str]] = []
        while not self.rollback_errors:
            ready = self._ready(states)
            if not ready:
                break
            batch = self._batch(ready)
            batches.append(batch)
            for fid in batch:
                self._run_feature(fid, states)
                if states[fid]["status"] == "proven":
                    self._proven_paths.update(self.features[fid].get("owned_files") or [])
                else:
                    self._mark_dependents_incomplete(fid, deps, states)
                    if self.rollback_errors:
                        states[fid]["rollback_errors"] = self.rollback_errors
                        break
        return states, batches

    def _delivery(self, states: dict[str, dict[str, Any]]) -> tuple[list[str], list[str], dict[str, Any], str]:
        proven = sorted(fid for fid, st in states.items() if st["status"] == "proven")
        incomplete = sorted(fid for fid, st in states.items() if st["status"] != "proven")
        if self.rollback_errors or not proven:
            finalization = {"status": "fail", "merge": {"status": "skipped", "pushed": False}}
        else:
            finalization = self._finalize(proven)
        delivery = "refused"
        if finalization["status"] == "pass":
            delivery = "partial" if incomplete else "ready"
        return proven, incomplete, finalization, delivery

    def _report(self, states: dict[str, dict[str, Any]], batches: list[list[str]]) -> dict[str, Any]:
        proven, incomplete, finalization, delivery = self._delivery(states)
        calls_per_feature = {fid: int(st["calls"]) for fid, st in sorted(states.items())}
        report: dict[str, Any] = {
            "schema": QUEUE_SCHEMA,
            "status": "pass" if delivery == "ready" else "fail",
            "snapshot_sha256": str(self.snapshot.get("snapshot_sha256") or ""),
            "features": dict(sorted(states.items())),
            "batches": batches,
            "proven": proven,
            "incomplete": incomplete,
            "finalization": finalization,
            "delivery": delivery,
            "rollback_errors": self.rollback_errors,
            "cost_metrics": {
                "human_interventions": 0,
                "coordinator_tokens": 0,
                "worker_calls": int(self._calls),
                "calls_per_feature": calls_per_feature,
                "max_calls_per_feature": max(calls_per_feature.values()) if calls_per_feature else 0,
            },
            "prompt_metrics": {
                "prompt_bytes": list(self._prompt_bytes),
                "max_prompt_bytes": max(self._prompt_bytes) if self._prompt_bytes else 0,
                "prompt_byte_cap": self.max_bytes,
                "prompt_token_cap": self.max_tokens,
                "immutable_prefix_sha256": list(self._prefix_shas),
                "immutable_prefix_byte_identical": len(set(self._prefix_shas)) <= 1,
            },
            "tiers": sorted(self.tiers),
        }
        return report

    def run(self) -> dict[str, Any]:
        loaded = self._load_contract()
        if loaded["status"] != "pass":
            return {"schema": QUEUE_SCHEMA, "status": "fail", "code": loaded["code"],
                    "delivery": "refused", "proven": [], "incomplete": sorted(self.features),
                    "error": loaded.get("error", ""), "features": {}, "batches": []}
        self._proven_paths: set[str] = set()
        self._calls = 0
        self._prompt_bytes.clear()
        self._prefix_shas.clear()
        self.tiers = resolve_manifest_tiers(self.manifest_path)
        states, batches = self._execute_batches()
        report = self._report(states, batches)
        if self.persist:
            state_path = self.repo / QUEUE_STATE_REL
            state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = state_path.with_name(state_path.name + f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                           encoding="utf-8")
            os.replace(tmp, state_path)
        return report


def queue_status(repo: str | Path) -> dict[str, Any]:
    """Read the persisted queue report (``riglock queue status``)."""
    root = Path(repo).expanduser().resolve()
    path = root / QUEUE_STATE_REL
    if not path.is_file():
        return {"schema": QUEUE_SCHEMA, "status": "absent", "error": f"No queue state at {path}"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"schema": QUEUE_SCHEMA, "status": "fail", "error": str(exc)}
    if not isinstance(data, dict):
        return {"schema": QUEUE_SCHEMA, "status": "fail", "error": "queue state is not an object"}
    if data.get("status") == "pass" and any((data.get("incomplete"), data.get("rollback_errors"))):
        partial = data.get("proven") and not data.get("rollback_errors") and (
            data.get("finalization") or {}
        ).get("status") == "pass"
        data.update(status="fail", delivery="partial" if partial else "refused")
    return data


def _queue_metrics(payload: Mapping[str, Any], lines: list[str]) -> None:
    metrics = payload.get("cost_metrics") or {}
    if metrics:
        lines.append(
            f"cost: human_interventions={metrics.get('human_interventions', 0)} "
            f"coordinator_tokens={metrics.get('coordinator_tokens', 0)} "
            f"max_calls_per_feature={metrics.get('max_calls_per_feature', 0)}"
        )
    prompt_metrics = payload.get("prompt_metrics") or {}
    if prompt_metrics:
        lines.append(
            f"prompt: max_prompt_bytes={prompt_metrics.get('max_prompt_bytes', 0)} "
            f"cap={prompt_metrics.get('prompt_byte_cap', 0)}"
        )


def _delivery_text(payload: Mapping[str, Any], lines: list[str]) -> None:
    finalization = payload.get("finalization") or {}
    if finalization:
        if detail := (finalization.get("merge") or {}).get("detail"):
            lines.append(f"merge: {detail}")
        lines.append(f"delivery: {payload.get('delivery', '')} "
                     f"render_check={((finalization.get('render_check') or {}).get('status'))}")


def render_queue_text(payload: Mapping[str, Any]) -> str:
    lines = [f"queue: {payload.get('status')} ({payload.get('schema', QUEUE_SCHEMA)})"]
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    for fid, state in (payload.get("features") or {}).items():
        lines.append(
            f"- {fid}: {state.get('status')} calls={state.get('calls', 0)}"
            + (f" reason={state['reason']}" if state.get("reason") else "")
        )
    for path, error in (payload.get("rollback_errors") or {}).items():
        lines.append(f"rollback failed for {path}: {error}")
    if payload.get("batches"):
        lines.append("batches: " + " | ".join(",".join(batch) for batch in payload["batches"]))
    _queue_metrics(payload, lines)
    _delivery_text(payload, lines)
    return "\n".join(lines) + "\n"
