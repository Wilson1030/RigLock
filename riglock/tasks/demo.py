"""Zero-key offline end-to-end walkthrough for RigLock (<5 seconds).

Creates an isolated temporary Git repository (cleaned up unless --keep-dir),
runs bootstrap, demonstrates non-downgradable high-risk escalation on a
protected test/policy path, proves self-approval rejection (SELF_APPROVAL),
binds an independent verifier, emits a riglock-proof-v1 envelope, verifies it
with ci-verify, and summarizes verified ledger.jsonl & stats output.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from riglock.harnesses import git_gate
from riglock.stats import collect_stats
from riglock.tasks import TaskError, TaskManager
from riglock.tasks.bootstrap import bootstrap_repo
from riglock.tasks.calibrate import calibrate_from_ledger
from riglock.tasks.proof import ci_verify, prove_task
from riglock.tasks.state import scrubbed_env


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=scrubbed_env(),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()}")
    return proc


def _rmtree_force(path: Path) -> None:
    """Remove a directory tree including read-only .git/objects files on Windows."""
    if not path.exists():
        return

    def _make_writable_and_retry(func: Any, target: str, _exc: Any) -> None:
        try:
            parent = os.path.dirname(target)
            if parent:
                os.chmod(parent, os.stat(parent).st_mode | stat.S_IWUSR | stat.S_IRUSR)
        except OSError:
            pass
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_make_writable_and_retry)
    else:
        shutil.rmtree(path, onerror=_make_writable_and_retry)


def run_offline_demo(*, keep_dir: bool = False) -> dict[str, Any]:
    """Run the zero-key, zero-network end-to-end RigLock governance demo."""
    t0 = time.monotonic()
    tmp_root = Path(tempfile.mkdtemp(prefix="riglock_offline_demo_")).resolve()
    repo = tmp_root / "repo"
    state_root = tmp_root / "state"
    worktree_root = tmp_root / "worktrees"
    verifier_wt = tmp_root / "verifier_wt"
    secrets_dir = tmp_root / "secrets"
    key_file = secrets_dir / "coordinator_hmac.key"
    proof_file = tmp_root / "proof.json"
    steps: list[dict[str, Any]] = []
    old_wt_env = os.environ.get("RIGLOCK_WORKTREE_ROOT")
    old_wt_attr = git_gate.WORKTREE_ROOT
    os.environ["RIGLOCK_WORKTREE_ROOT"] = str(worktree_root)
    git_gate.WORKTREE_ROOT = worktree_root

    try:
        # 1. Initialize isolated repo + starter files + bootstrap ratchet baseline.
        repo.mkdir(parents=True, exist_ok=True)
        secrets_dir.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "RigLock Demo")
        _git(repo, "config", "user.email", "demo@riglock.local")

        (repo / "src").mkdir(parents=True, exist_ok=True)
        (repo / "tests").mkdir(parents=True, exist_ok=True)
        (repo / ".project").mkdir(parents=True, exist_ok=True)

        (repo / "src" / "math_ops.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_math_ops.py").write_text(
            "import unittest\n"
            "from src.math_ops import add\n\n\n"
            "class TestMathOps(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n",
            encoding="utf-8",
        )
        (repo / ".project" / "RISK_POLICY.json").write_text(
            json.dumps(
                {
                    "protected_paths": ["tests/**", ".project/RISK_POLICY.json"],
                    "standard_loc_threshold": 200,
                    "standard_file_threshold": 5,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (repo / ".project" / "VERIFY_COMMANDS.json").write_text(
            json.dumps(
                {"commands": [{"name": "unit", "cmd": "{PYTHON} -B -m unittest discover -s tests"}]},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "chore: initial demo repo")

        boot = bootstrap_repo(repo)
        steps.append({
            "step": "bootstrap",
            "status": "ok",
            "generated": boot["generated"],
            "files_scanned": boot["files_scanned"],
        })

        # 2. Open task requesting fast risk on a protected test path -> escalates to high.
        manager = TaskManager(repo, state_root=state_root, hmac_key_file=key_file)
        task_id = "demo-high-risk"
        init_out = manager.init(
            task_id,
            risk="fast",
            paths=["src/math_ops.py", "tests/test_math_ops.py"],
            provider="demo-author",
            author_dispatch_id="dispatch-author-1",
            offline=True,
        )
        worktree = Path(init_out["worktree"])
        (worktree / "src" / "math_ops.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n\n"
            "def mul(a: int, b: int) -> int:\n    return a * b\n",
            encoding="utf-8",
        )
        (worktree / "tests" / "test_math_ops.py").write_text(
            "import unittest\n"
            "from src.math_ops import add, mul\n\n\n"
            "class TestMathOps(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n\n"
            "    def test_mul(self) -> None:\n"
            "        self.assertEqual(mul(2, 3), 6)\n",
            encoding="utf-8",
        )
        _git(worktree, "add", "src/math_ops.py", "tests/test_math_ops.py")
        _git(worktree, "commit", "-m", "feat: add mul with test")

        gate_out = manager.gate(task_id, provider="demo-author", risk="fast", timeout=60.0)
        escalated_risk = gate_out.get("risk")
        if escalated_risk != "high":
            raise RuntimeError(f"Expected non-downgradable high risk escalation, got {escalated_risk!r}.")
        steps.append({
            "step": "high_risk_escalation",
            "status": "ok",
            "requested_risk": "fast",
            "enforced_risk": escalated_risk,
            "gate_status": gate_out.get("status"),
        })

        # 3. Demonstrate self-approval rejection (SELF_APPROVAL).
        self_approval_code = ""
        try:
            manager.verify(
                task_id,
                verifier_dispatch_id="dispatch-author-1",
                verifier_provider="demo-author",
                verdict="PASS",
            )
        except TaskError as exc:
            self_approval_code = exc.code
        if self_approval_code != "SELF_APPROVAL":
            raise RuntimeError(f"Expected SELF_APPROVAL rejection, got {self_approval_code!r}.")
        steps.append({
            "step": "self_approval_rejected",
            "status": "ok",
            "error_code": self_approval_code,
        })

        # 4. Independent verifier binding (separate cold-start worktree) + task prove + ci-verify PASS.
        head_sha = _git(worktree, "rev-parse", "HEAD").stdout.strip()
        _git(repo, "worktree", "add", "--detach", str(verifier_wt), head_sha)
        verify_out = manager.verify(
            task_id,
            verifier_dispatch_id="dispatch-verifier-2",
            verifier_provider="demo-verifier",
            verifier_worktree=str(verifier_wt),
            verdict="PASS",
        )
        r2g_cmd = '{PYTHON} -c "from src.math_ops import mul; assert mul(2, 3) == 6"'
        proof_env = prove_task(manager, task_id, test_cmd=r2g_cmd, out_path=proof_file, timeout=60.0)
        ci_out = ci_verify(
            worktree,
            proof_env["base_sha"],
            proof_env["head_sha"],
            proof_path=proof_file,
            hmac_key_file=key_file,  # // CHANGED
        )
        if ci_out.get("status") != "pass":
            raise RuntimeError(f"Expected ci-verify pass, got: {ci_out}")
        steps.append({
            "step": "independent_verify_and_ci",
            "status": "ok",
            "verify_state": verify_out.get("state"),
            "proof_schema": proof_env.get("schema"),
            "proof_sha256": proof_env.get("proof_sha256"),
            "ci_verify_status": ci_out.get("status"),
        })

        # 5. Real HMAC-verified ledger calibration & stats summary.
        calibration = calibrate_from_ledger(repo, state_root=state_root, key_file=key_file)
        stats = collect_stats(repo=repo, since="all", log_dirs=[tmp_root / "no-logs"])
        steps.append({
            "step": "ledger_and_stats",
            "status": "ok",
            "verified_records": calibration["verified_records"],
            "rejected_hmac_records": calibration["rejected_hmac_records"],
            "tasks_total": calibration["tasks_total"],
            "cost_per_verified_pr": calibration["cost_per_verified_pr"],
        })

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "status": "pass",
            "offline": True,
            "elapsed_ms": elapsed_ms,
            "kept_dir": str(tmp_root) if keep_dir else None,
            "steps": steps,
            "proof": {
                "schema": proof_env["schema"],
                "risk": proof_env["risk"],
                "assertion_preserved": proof_env["assertion_preserved"],
                "invariants_passed": proof_env["invariants_passed"],
                "ratchet_passed": proof_env["ratchet_passed"],
                "proof_sha256": proof_env["proof_sha256"],
            },
            "ci_verify": {
                "status": ci_out["status"],
                "risk": ci_out["risk"],
                "proof_valid": ci_out["proof_valid"],
            },
            "calibration": calibration,
            "stats": {
                "repo": stats["repo"],
                "context_diet": stats["context_diet"],
                "tokens_has_data": stats["tokens"]["has_token_data"],
            },
        }
    finally:
        git_gate.WORKTREE_ROOT = old_wt_attr
        if old_wt_env is None:
            os.environ.pop("RIGLOCK_WORKTREE_ROOT", None)
        else:
            os.environ["RIGLOCK_WORKTREE_ROOT"] = old_wt_env
        if not keep_dir:
            _rmtree_force(tmp_root)


def render_demo_text(result: dict[str, Any]) -> str:
    """Render a concise terminal summary for `riglock demo`."""
    lines = [
        f"RigLock offline demo: {result['status'].upper()} ({result['elapsed_ms']} ms)",
    ]
    for idx, step in enumerate(result.get("steps") or [], 1):
        name = step.get("step", "")
        if name == "bootstrap":
            lines.append(f"  {idx}. Bootstrap: generated {', '.join(step['generated'])} ({step['files_scanned']} files)")
        elif name == "high_risk_escalation":
            lines.append(
                f"  {idx}. Risk escalation: requested '{step['requested_risk']}' -> enforced '{step['enforced_risk']}' (gate={step['gate_status']})"
            )
        elif name == "self_approval_rejected":
            lines.append(f"  {idx}. Self-approval blocked: {step['error_code']}")
        elif name == "independent_verify_and_ci":
            lines.append(
                f"  {idx}. Verify + prove + ci-verify: {step['proof_schema']} -> ci-verify={step['ci_verify_status'].upper()}"
            )
        elif name == "ledger_and_stats":
            lines.append(
                f"  {idx}. Ledger verified: {step['verified_records']} records "
                f"(rejected_hmac={step['rejected_hmac_records']}, cost_per_verified_pr={step['cost_per_verified_pr']})"
            )
    if result.get("kept_dir"):
        lines.append(f"  Kept demo dir: {result['kept_dir']}")
    return "\n".join(lines)
