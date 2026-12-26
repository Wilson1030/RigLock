"""Step 11 reproducible multi-feature closed-loop benchmark.

Runs a deterministic, zero-API-key benchmark on the ``python-lib`` skeleton
with mock worker executors: parallel independent features pass on Shot 1, one
feature is rescued on Shot 2 via a stronger manifest tier, and one failing
feature is fully rolled back while its dependent is marked ``incomplete`` with
zero model calls.

Only measured numbers are reported here. No KV-Cache discount or unmeasured
multiplier is asserted.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from riglock.tasks import renderer, skeleton, snapshot
from riglock.tasks.queue import (
    DEFAULT_PROMPT_MAX_BYTES,
    DEFAULT_PROMPT_MAX_TOKENS,
    QueueRunner,
    resolve_manifest_tiers,
)
from riglock.tasks.spec_compiler import canonical_json

BENCHMARK_SCHEMA = "riglock-benchmark-v1"
PROMPT_BYTE_CAP = DEFAULT_PROMPT_MAX_BYTES
PROMPT_TOKEN_CAP = DEFAULT_PROMPT_MAX_TOKENS
MOCK_MANIFEST_TIERS: dict[str, dict[str, Any]] = {
    "TIER_ORCHESTRATE": {"enabled": True, "agent": "mock-orchestrator", "model": "mock-model-top",
                         "effort": "high", "role": "ORCHESTRATE"},
    "TIER_BUILD": {"enabled": True, "agent": "mock-builder", "model": "mock-model-build",
                   "effort": "medium", "role": "BUILD"},
    "TIER_CORE": {"enabled": True, "agent": "mock-core", "model": "mock-model-core",
                  "effort": "high", "role": "CORE"},
    "TIER_AUDIT": {"enabled": False, "agent": "mock-audit", "model": "mock-model-audit",
                   "effort": "high", "role": "AUDIT"},
}

_FEATURES: tuple[dict[str, Any], ...] = (
    {
        "id": "alpha",
        "pkg": "alpha",
        "rel": "src/python_lib/alpha.py",
        "func": "alpha_sum",
        "params": "a: int, b: int",
        "ret": "int",
        "prereq": [],
        "happy": ("alpha_sum(2, 3)", "5"),
        "edge": ("alpha_sum(0, 0)", "0"),
        "impls": {1: "return a + b", 2: "return a + b"},
    },
    {
        "id": "beta",
        "pkg": "beta",
        "rel": "src/python_lib/beta.py",
        "func": "beta_scale",
        "params": "a: int, b: int",
        "ret": "int",
        "prereq": [],
        "happy": ("beta_scale(2, 3)", "6"),
        "edge": ("beta_scale(0, 0)", "0"),
        "impls": {1: "return a * b", 2: "return a * b"},
    },
    {
        "id": "gamma",
        "pkg": "gamma",
        "rel": "src/python_lib/gamma.py",
        "func": "gamma_diff",
        "params": "a: int, b: int",
        "ret": "int",
        "prereq": [],
        "happy": ("gamma_diff(5, 2)", "3"),
        "edge": ("gamma_diff(0, 0)", "0"),
        "impls": {1: "return a + b + 1", 2: "return a - b"},
    },
    {
        "id": "delta",
        "pkg": "delta",
        "rel": "src/python_lib/delta.py",
        "func": "delta_first",
        "params": "values: list",
        "ret": "int",
        "prereq": [],
        "happy": ("delta_first([9, 8, 7])", "9"),
        "edge": ("delta_first([0])", "0"),
        "impls": {1: "return values[5]", 2: "return values[5]"},
    },
    {
        "id": "epsilon",
        "pkg": "epsilon",
        "rel": "src/python_lib/epsilon.py",
        "func": "epsilon_note",
        "params": "text: str",
        "ret": "str",
        "prereq": ["delta"],
        "happy": ("epsilon_note('ok')", "'ok'"),
        "edge": ("epsilon_note('')", "''"),
        "impls": {},  # never called: prerequisite delta is rolled back
    },
)


def _stub_source(spec: dict[str, Any]) -> str:
    return (
        f"def {spec['func']}({spec['params']}) -> {spec['ret']}:\n"
        f"    raise NotImplementedError({spec['func']!r})\n"
    )


def _impl_source(spec: dict[str, Any], body: str) -> str:
    return f"def {spec['func']}({spec['params']}) -> {spec['ret']}:\n    {body}\n"


def _test_source(spec: dict[str, Any]) -> str:
    cls = "Test" + spec["id"].capitalize()
    return (
        "import sys\n"
        "import unittest\n"
        "from pathlib import Path\n\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / \"src\"))\n\n"
        f"from python_lib import {spec['pkg']}  # noqa: E402\n\n\n"
        f"class {cls}(unittest.TestCase):\n"
        f"    def test_{spec['func']}_happy(self):\n"
        f"        self.assertEqual({spec['pkg']}.{spec['happy'][0]}, {spec['happy'][1]})\n\n"
        f"    def test_{spec['func']}_edge(self):\n"
        f"        self.assertEqual({spec['pkg']}.{spec['edge'][0]}, {spec['edge'][1]})\n\n"
        f"    def test_{spec['func']}_error(self):\n"
        "        with self.assertRaises(TypeError):\n"
        f"            {spec['pkg']}.{spec['func']}(None)\n\n\n"
        "if __name__ == \"__main__\":\n"
        "    unittest.main()\n"
    )


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=str(repo), shell=False, capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False,
    )


def _feature_map() -> dict[str, Any]:
    skeleton_defaults: dict[str, str] = {}
    features: dict[str, Any] = {}
    for spec in _FEATURES:
        stub = _stub_source(spec)
        skeleton_defaults[spec["rel"]] = stub
        features[spec["id"]] = {
            "summary": f"Deterministic {spec['func']} helper.",
            "risk_tier": "fast",
            "behavioral": True,
            "owned_files": [spec["rel"]],
            "prerequisites": list(spec["prereq"]),
            "public_interfaces": [f"{spec['rel']}:def {spec['func']}({spec['params']}) -> {spec['ret']}"],
            "fast_test_cmd": ["{PYTHON}", "-B", f"tests/test_{spec['pkg']}.py"],
            "acceptance_tests": [f"tests/test_{spec['pkg']}.py"],
            "invariants": [f"{spec['func']} stays pure and typed"],
        }
    return {
        "version": 1,
        "goal": "Deterministic multi-feature closed-loop queue benchmark.",
        "non_goals": ["No network access", "No third-party runtime dependency"],
        "io_contract": {"inputs": ["int operands", "list values", "str text"], "outputs": ["int", "str"]},
        "unmeasured": ["real model latency", "real provider token billing"],
        "skeleton_defaults": skeleton_defaults,
        "skeleton_defaults_hash": hashlib.sha256(canonical_json(skeleton_defaults).encode("utf-8")).hexdigest(),
        "features": features,
    }


def _unsliced_baseline_bytes(repo: Path) -> int:
    """Un-sliced baseline prompt size: every text file in the repo dumped as context."""
    total = 0
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__"})
        for name in sorted(files):
            path = Path(root) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                total += len(path.read_bytes())
            except OSError:
                continue
    return total


def _rmtree(path: Path) -> None:
    for root, dirs, files in os.walk(path):
        for name in list(dirs) + list(files):
            try:
                os.chmod(os.path.join(root, name), stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                continue
    shutil.rmtree(path, ignore_errors=True)


def _make_mock_executor(repo: Path) -> Any:
    specs = {spec["id"]: spec for spec in _FEATURES}

    def execute(context: dict[str, Any]) -> dict[str, Any]:
        fid = str(context.get("feature") or "")
        shot = int(context.get("shot") or 1)
        spec = specs.get(fid)
        if spec is None:
            return {"ok": False, "error": f"unknown benchmark feature {fid}", "diff": ""}
        body = spec["impls"].get(shot)
        if body is None:
            return {"ok": False, "error": f"no deterministic worker output for {fid} shot {shot}", "diff": ""}
        target = repo / spec["rel"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_impl_source(spec, body), encoding="utf-8")
        return {"ok": True, "diff": f"{spec['rel']}: {body}", "failure_location": ""}

    return execute


def _prepare_repo(repo: Path) -> dict[str, Any]:
    created = skeleton.init_skeleton(repo)
    if created["status"] != "ok":
        return {"status": "fail", "code": created.get("code", "SKELETON_INIT_FAILED"),
                "error": created.get("error", "")}
    for spec in _FEATURES:
        (repo / spec["rel"]).parent.mkdir(parents=True, exist_ok=True)
        (repo / spec["rel"]).write_text(_stub_source(spec), encoding="utf-8")
        (repo / "tests" / f"test_{spec['pkg']}.py").write_text(_test_source(spec), encoding="utf-8")
    (repo / ".project" / "FEATURE_MAP.json").write_text(
        json.dumps(_feature_map(), indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (repo / ".riglock" / "invariants").mkdir(parents=True, exist_ok=True)
    (repo / ".riglock" / "invariants" / "no-eval.json").write_text(json.dumps({
        "schema": "riglock-invariant-v1",
        "id": "no-eval",
        "description": "Never call eval",
        "rule_type": "forbidden_call",
        "pattern": "eval",
        "path_globs": ["*.py"],
        "red_example": "eval('1')\n",
        "green_example": "int('1')\n",
    }, indent=2) + "\n", encoding="utf-8")
    (repo / "manifest.json").write_text(
        json.dumps({"schema": "riglock-manifest-v1", "model_tiers": MOCK_MANIFEST_TIERS},
                   indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    from riglock.tasks.ratchet import init_baseline

    init_baseline(repo)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "RigLock Benchmark")
    _git(repo, "config", "user.email", "benchmark@example.com")
    _git(repo, "config", "core.autocrlf", "false")
    render = renderer.render_and_write(repo)
    if render.get("status") != "ok":
        return {"status": "fail", "code": "RENDER_FAILED", "error": str(render.get("error"))}
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "benchmark baseline")
    confirmed = snapshot.build_confirmation_snapshot(repo, timeout=120.0)
    if confirmed.get("status") != "pass":
        return {"status": "fail", "code": "CONFIRM_FAILED", "error": confirmed.get("error"),
                "violations": confirmed.get("violations")}
    return {"status": "pass", "snapshot_sha256": confirmed.get("snapshot_sha256")}


def _extract_metrics(report: dict[str, Any], baseline_bytes: int) -> dict[str, Any]:
    cost = report.get("cost_metrics") or {}
    prompt_metrics = report.get("prompt_metrics") or {}
    max_prompt = int(prompt_metrics.get("max_prompt_bytes", 0) or 0)
    mean_prompt = (
        round(sum(prompt_metrics.get("prompt_bytes") or []) / len(prompt_metrics["prompt_bytes"]))
        if prompt_metrics.get("prompt_bytes") else 0
    )
    features = report.get("features") or {}
    return {
        "human_interventions": int(cost.get("human_interventions", 0)),
        "coordinator_tokens": int(cost.get("coordinator_tokens", 0)),
        "max_prompt_bytes": max_prompt,
        "prompt_byte_cap": int(prompt_metrics.get("prompt_byte_cap", PROMPT_BYTE_CAP)),
        "max_calls_per_feature": int(cost.get("max_calls_per_feature", 0)),
        "immutable_prefix_byte_identical": bool(prompt_metrics.get("immutable_prefix_byte_identical", False)),
        "calls_per_feature": dict(cost.get("calls_per_feature") or {}),
        "feature_status": {fid: st.get("status") for fid, st in sorted(features.items())},
        "batches": report.get("batches") or [],
        "unsliced_baseline_bytes": int(baseline_bytes),
        "riglock_max_prompt_bytes": max_prompt,
        "riglock_mean_prompt_bytes": int(mean_prompt),
        "prompt_bytes_ratio_max": round(baseline_bytes / max_prompt, 2) if max_prompt else 0.0,
        "prompt_bytes_ratio_mean": round(baseline_bytes / mean_prompt, 2) if mean_prompt else 0.0,
    }


def _stubs_restored(repo: Path) -> bool:
    stubs_restored = True
    for spec in _FEATURES:
        if spec["id"] in {"delta", "epsilon"}:
            current = (repo / spec["rel"]).read_text(encoding="utf-8")
            stubs_restored = stubs_restored and current == _stub_source(spec)
    return stubs_restored


def _benchmark_criteria(repo: Path, metrics: dict[str, Any], report: dict[str, Any]) -> dict[str, bool]:
    # Verify the rolled-back feature and its dependent kept their baseline stub bytes.
    stubs_restored = _stubs_restored(repo)
    criteria = {
        "human_interventions_zero": metrics["human_interventions"] == 0,
        "coordinator_tokens_zero": metrics["coordinator_tokens"] == 0,
        "max_prompt_bytes_within_cap": 0 < metrics["max_prompt_bytes"] <= metrics["prompt_byte_cap"],
        "max_calls_per_feature_le_2": 0 < metrics["max_calls_per_feature"] <= 2,
        "immutable_prefix_byte_identical": metrics["immutable_prefix_byte_identical"],
        "shot2_used_stronger_manifest_tier": any(
            attempt.get("shot") == 2 and attempt.get("tier") == "TIER_CORE"
            for attempt in ((report.get("features") or {}).get("gamma") or {}).get("attempts", [])
        ),
        "delta_rolled_back": (
            ((report.get("features") or {}).get("delta") or {}).get("status") == "incomplete"
            and stubs_restored
        ),
        "epsilon_zero_calls": int(
            ((report.get("features") or {}).get("epsilon") or {}).get("calls", -1)
        ) == 0,
    }
    return criteria


def _feature_results(report: dict[str, Any]) -> dict[str, Any]:
    return {
        fid: {
            "status": st.get("status"),
            "calls": st.get("calls"),
            "reason": st.get("reason", ""),
            "attempts": [
                {
                    "shot": attempt.get("shot"),
                    "tier": attempt.get("tier"),
                    "passed": attempt.get("passed"),
                    "prompt_bytes": attempt.get("prompt_bytes"),
                }
                for attempt in st.get("attempts", [])
            ],
        }
        for fid, st in sorted((report.get("features") or {}).items())
    }


def _benchmark_report(repo: Path, prepared: dict[str, Any], metrics: dict[str, Any], report: dict[str, Any], criteria: dict[str, bool]) -> dict[str, Any]:
    hard_pass = all(criteria[key] for key in (
        "human_interventions_zero", "coordinator_tokens_zero",
        "max_prompt_bytes_within_cap", "max_calls_per_feature_le_2",
    ))
    payload: dict[str, Any] = {
        "schema": BENCHMARK_SCHEMA,
        "status": "pass" if (hard_pass and report.get("delivery") == "partial"
                             and report.get("proven") == ["alpha", "beta", "gamma"]
                             and report.get("incomplete") == ["delta", "epsilon"] and all(criteria.values())) else "fail",
        "skeleton": skeleton.SKELETON_ID,
        "snapshot_sha256": prepared.get("snapshot_sha256", ""),
        "tiers": sorted(resolve_manifest_tiers(repo / "manifest.json")),
        "criteria": criteria,
        "hard_pass": hard_pass,
        "metrics": metrics,
        "features": _feature_results(report),
        "delivery": report.get("delivery"),
        "finalization": report.get("finalization"),
    }
    return payload


def run_step11_benchmark(*, keep: bool = False) -> dict[str, Any]:
    """Run the deterministic Step 11 multi-feature benchmark and report measured metrics only."""
    temp_root = Path(tempfile.mkdtemp(prefix="riglock_bench_"))
    repo = temp_root / "repo"
    try:
        prepared = _prepare_repo(repo)
        if prepared.get("status") != "pass":
            return {"schema": BENCHMARK_SCHEMA, "status": "fail", "code": prepared.get("code"),
                    "error": prepared.get("error"), "violations": prepared.get("violations") or []}
        baseline_bytes = _unsliced_baseline_bytes(repo)
        runner = QueueRunner(
            repo,
            manifest_path=repo / "manifest.json",
            executor=_make_mock_executor(repo),
            goal="Deterministic multi-feature closed-loop queue benchmark.",
            max_tokens=PROMPT_TOKEN_CAP,
            max_bytes=PROMPT_BYTE_CAP,
        )
        report = runner.run()
        metrics = _extract_metrics(report, baseline_bytes)
        criteria = _benchmark_criteria(repo, metrics, report)
        payload = _benchmark_report(repo, prepared, metrics, report, criteria)
        if keep:
            payload["kept_dir"] = str(temp_root)
        return payload
    finally:
        if not keep:
            _rmtree(temp_root)


def render_benchmark_text(payload: dict[str, Any]) -> str:
    metrics = payload.get("metrics") or {}
    lines = [f"benchmark: {payload.get('status')} ({payload.get('schema', BENCHMARK_SCHEMA)})"]
    if payload.get("error"):
        lines.append(f"error: {payload['error']}")
    lines.append(
        f"criteria: human_interventions={metrics.get('human_interventions')} "
        f"coordinator_tokens={metrics.get('coordinator_tokens')} "
        f"max_prompt_bytes={metrics.get('max_prompt_bytes')}/{metrics.get('prompt_byte_cap')} "
        f"max_calls_per_feature={metrics.get('max_calls_per_feature')}"
    )
    lines.append(
        f"prompt_bytes: unsliced_baseline={metrics.get('unsliced_baseline_bytes')} "
        f"riglock_max={metrics.get('riglock_max_prompt_bytes')} "
        f"ratio_max={metrics.get('prompt_bytes_ratio_max')}x "
        f"ratio_mean={metrics.get('prompt_bytes_ratio_mean')}x"
    )
    lines.append(
        f"immutable_prefix_byte_identical={metrics.get('immutable_prefix_byte_identical')}"
    )
    for fid, state in sorted((payload.get("features") or {}).items()):
        lines.append(f"- {fid}: {state.get('status')} calls={state.get('calls')}")
    return "\n".join(lines) + "\n"
