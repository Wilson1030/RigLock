"""Non-interactive JSON CLI entrypoint for RigLock."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from riglock import __version__  # noqa: E402
from riglock.adapters import SUPPORTED_HOSTS  # noqa: E402

COST_PROFILES = ("lean", "balanced", "full")
PRESETS = ("auto", "dual", "single", "gate-only")
THEMES = ("blue", "purple")


class _RigLockVersionAction(argparse.Action):
    def __init__(self, option_strings: Sequence[str], dest: str = argparse.SUPPRESS, default: str = argparse.SUPPRESS, help: str = "show program's version number and exit") -> None:
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: object, option_string: str | None = None) -> None:
        print(f"riglock {__version__}")
        if sys.stdout.isatty():
            try:
                from riglock.updater import get_last_auto_update_display

                last_upd = get_last_auto_update_display()
                if last_upd:
                    print(last_upd)
            except Exception:
                pass
        parser.exit()


def build_parser() -> argparse.ArgumentParser:
    from riglock.harnesses.context_audit_monitor import add_audit_arguments
    from riglock.models import add_catalog_arguments
    from riglock.wizard import add_wizard_arguments

    parser = argparse.ArgumentParser(prog="riglock", description="RigLock headless JSON CLI")
    parser.add_argument("--version", "-v", action=_RigLockVersionAction)
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect", help="Detect local environment, CLIs, and API key presence")
    p_detect.add_argument("--cwd", default=None, help="Target workspace directory")
    p_detect.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    p_solve = sub.add_parser("solve", help="Run deterministic tier degradation solver")
    p_solve.add_argument("--providers", nargs="*", default=[], help="Confirmed provider names")
    p_solve.add_argument("--cost-profile", choices=COST_PROFILES, default="balanced")
    p_solve.add_argument("--disable-external-research", action="store_true")
    p_solve.add_argument("--target-dir", help=argparse.SUPPRESS)
    p_solve.add_argument("--host", choices=SUPPORTED_HOSTS, help=argparse.SUPPRESS)

    p_doctor = sub.add_parser("doctor", help="Verify Git, Python, hooks, manifest, HMAC key, and spine")
    p_doctor.add_argument("--repo", default=None, help="Target git repository root")
    p_doctor.add_argument("--manifest", default=None, help="Path to manifest.json")
    p_doctor.add_argument("--hmac-key-file", default=None, help="Path to coordinator HMAC key")
    p_doctor.add_argument("--yes", "-y", action="store_true", help="Report updates without prompting")
    p_doctor.add_argument("--dry-run", action="store_true", help="Report updates without prompting")
    p_doctor.add_argument("--skip-model-check", action="store_true", help=argparse.SUPPRESS)
    p_doctor.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    add_catalog_arguments(p_doctor)

    model_actions = sub.add_parser("models", help="Check for or approve tier model updates").add_subparsers(
        dest="model_action", required=True)
    for action in ("check", "update"):
        model_parser = model_actions.add_parser(action)
        model_parser.add_argument("--manifest", help="Path to manifest.json")
        model_parser.add_argument("--target-dir", help=argparse.SUPPRESS)
        model_parser.add_argument("--host", choices=SUPPORTED_HOSTS, help=argparse.SUPPRESS)
        model_parser.add_argument("--yes", "-y", action="store_true", help="Run without prompting")
        add_catalog_arguments(model_parser)
        if action == "check":
            model_parser.add_argument("--json", action="store_true", help="Emit proposed updates as JSON")
            model_parser.add_argument("--startup", action="store_true", help=argparse.SUPPRESS)
            model_parser.add_argument("--no-color", action="store_true", help=argparse.SUPPRESS)
        else:
            model_parser.add_argument("--tiers", help="Comma-separated tier names or all")
            model_parser.add_argument("--apply", action="store_true", help="Apply eligible updates without prompting")

    p_upgrade = sub.add_parser("upgrade", help="Upgrade RigLock package or host templates while preserving manifest.json")
    p_upgrade.add_argument("--check", action="store_true", help="Check for newer RigLock releases without modifying files")
    p_upgrade.add_argument("--cached", action="store_true", help="Respect update_check config and 24h cache TTL")
    p_upgrade.add_argument("--yes", "-y", action="store_true", help="Upgrade without prompting")
    p_upgrade.add_argument("--offline", action="store_true", help="Skip network requests")
    p_upgrade.add_argument("--json", action="store_true", help="Emit JSON result")
    p_upgrade.add_argument("--self", action="store_true", help="Upgrade RigLock package itself")
    p_upgrade.add_argument("--rollback", nargs="?", const="", default=None, metavar="VERSION",
                           help="Roll back RigLock to previous recorded version (or explicit VERSION)")
    p_upgrade.add_argument("--accept-major", default=None, metavar="VERSION",
                           help="Explicitly consent to a major/cross-0.N upgrade matching exact VERSION")
    p_upgrade.add_argument("--from-protocol", default=None, help=argparse.SUPPRESS)
    p_upgrade.add_argument("--templates", action="store_true", help="Upgrade host templates only")
    p_upgrade.add_argument("--host", default=None, choices=SUPPORTED_HOSTS)
    p_upgrade.add_argument("--target", "--target-dir", dest="target", default=None, help="Target host/project root")
    p_upgrade.add_argument("--dept-dir", default=None)
    p_upgrade.add_argument("--manifest", default=None)
    p_upgrade.add_argument("--user-language", default=None)
    p_upgrade.add_argument("--force", action="store_true", help="Overwrite user-modified host files")

    p_config = sub.add_parser("config", help="View or update RigLock updater configuration")
    cfg_sub = p_config.add_subparsers(dest="config_command", required=True)
    p_cfg_list = cfg_sub.add_parser("list", help="List configuration keys and values")
    p_cfg_list.add_argument("--json", action="store_true", help="Emit JSON output")
    p_cfg_get = cfg_sub.add_parser("get", help="Get a single configuration value")
    p_cfg_get.add_argument("key", help="Configuration key (update_check, auto_update, update_notify, remind_interval, pinned_version, notify_language)")
    p_cfg_get.add_argument("--json", action="store_true", help="Emit JSON output")
    p_cfg_set = cfg_sub.add_parser("set", help="Set a single configuration value")
    p_cfg_set.add_argument("key", help="Configuration key (update_check, auto_update, update_notify, remind_interval, pinned_version, notify_language)")
    p_cfg_set.add_argument("value", help="Value (bool, duration like '24h', semver/null, or auto/en/zh)")
    p_cfg_set.add_argument("--json", action="store_true", help="Emit JSON output")

    p_uninstall = sub.add_parser("uninstall", help="Cleanly remove RigLock hooks and managed files")
    p_uninstall.add_argument("--repo", default=None, help="Target git repository root")
    p_uninstall.add_argument("--host", default=None, choices=SUPPORTED_HOSTS)
    p_uninstall.add_argument("--target", "--target-dir", dest="target", default=None, help="Target host/project root")
    p_uninstall.add_argument("--dept-dir", default=None)

    p_audit = sub.add_parser("audit-check", help="Check Context Budgets and Local Telemetry")
    add_audit_arguments(p_audit)

    from riglock.stats import add_stats_arguments
    p_stats = sub.add_parser("stats", help="Show local ROI ledger (guardrails, tokens/cache, context diet)")
    add_stats_arguments(p_stats)

    p_demo = sub.add_parser("demo", help="Run zero-key offline end-to-end governance demo")
    p_demo.add_argument("--keep-dir", action="store_true", help="Keep the temporary demo repository on disk")
    p_demo.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_bootstrap = sub.add_parser("bootstrap", help="Initialize ratchet baseline and starter .project/FEATURE_MAP.json")
    p_bootstrap.add_argument("--repo", default=".", help="Target Git repository")
    p_bootstrap.add_argument("--force", action="store_true", help="Overwrite existing baseline and FEATURE_MAP.json")
    p_bootstrap.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_mcp = sub.add_parser("mcp", help="Run zero-dependency 4-tool stdio JSON-RPC 2.0 MCP server")
    p_mcp.add_argument("--repo", default=".", help="Target Git repository")
    p_mcp.add_argument("--state-root", default=None, help=argparse.SUPPRESS)
    p_mcp.add_argument("--hmac-key-file", default=None, help=argparse.SUPPRESS)
    p_mcp.add_argument("--manifest", default=None, help=argparse.SUPPRESS)

    p_pre = sub.add_parser("pre-commit", aliases=["check"], help="Run staged pre-commit check via GateSpine (BiteLock or Python)")
    p_pre.add_argument("--repo", default=".", help="Target git repository root")
    p_pre.add_argument("--spine", choices=("auto", "python", "bitelock"), default="auto",
                       help="Auto enforces the Python staged guard and accepts compatible BiteLock results")
    p_pre.add_argument("--format", choices=("text", "json"), default="text")

    p_init = sub.add_parser("init", help="Run the 5-step RigLock interactive setup wizard")
    add_wizard_arguments(p_init)

    p_reconf = sub.add_parser("reconfigure", help="Re-run the setup wizard using existing manifest defaults")
    add_wizard_arguments(p_reconf)

    p_defaults = sub.add_parser("defaults", help="Resolve wizard defaults (for Node/external launchers)")
    p_defaults.add_argument("--reconfigure", action="store_true")
    p_defaults.add_argument("--preset", choices=PRESETS, default="auto")
    p_defaults.add_argument("--target-dir", default=None)
    p_defaults.add_argument("--host", choices=SUPPORTED_HOSTS, default=None)
    p_defaults.add_argument("--user-language", "--language", dest="user_language", default=None)
    p_defaults.add_argument("--cost-profile", choices=COST_PROFILES, default=None)

    p_apply = sub.add_parser("apply", help="Headless JSON apply for Node/external launchers")
    p_apply.add_argument("--host", required=True, choices=SUPPORTED_HOSTS)
    p_apply.add_argument("--target-dir", required=True)
    p_apply.add_argument("--providers", nargs="*", default=[])
    p_apply.add_argument("--cost-profile", choices=COST_PROFILES, default="balanced")
    p_apply.add_argument("--user-language", default="English")
    p_apply.add_argument("--solved-json", default=None, help="Optional pre-solved JSON string")
    p_apply.add_argument("--dry-run", action="store_true")
    p_apply.add_argument("--preserve-manifest", action="store_true", help=argparse.SUPPRESS)
    p_apply.add_argument("--force", action="store_true")
    apply_hook_group = p_apply.add_mutually_exclusive_group()
    apply_hook_group.add_argument("--with-hook", dest="install_hook", action="store_true", default=False)
    apply_hook_group.add_argument("--no-hook", dest="install_hook", action="store_false")

    p_task = sub.add_parser("task", help="Phase 2 task state machine (strikes, risk, locks, ledger)")
    task_sub = p_task.add_subparsers(dest="task_command", required=True)

    def task_common(name: str, *, task_required: bool = True) -> argparse.ArgumentParser:
        tp = task_sub.add_parser(name)
        tp.add_argument("--repo", default=".")
        if task_required:
            tp.add_argument("--task", required=True)
        else:
            tp.add_argument("--task", default="")
        tp.add_argument("--state-root", default=None)
        tp.add_argument("--hmac-key-file", default=None)
        tp.add_argument("--manifest", default=None)
        return tp

    ti = task_common("init")
    ti.add_argument("--risk", choices=["fast", "standard", "high"], default=None)
    ti.add_argument("--paths", nargs="*", default=[])
    ti.add_argument("--path", action="append", default=[])
    ti.add_argument("--provider", "--author-provider", dest="provider", default=None)
    ti.add_argument("--author-dispatch-id", "--dispatch-id", dest="author_dispatch_id", default=None)
    ti.add_argument("--feature", default="", help="Feature ID in .project/FEATURE_MAP.json")
    ti.add_argument("--spec-tests", nargs="*", default=[], help="Spec/acceptance test files to SHA-256 hash-lock")
    ti.add_argument("--pid", type=int, default=None)
    ti.add_argument("--offline", action="store_true", help="Explicitly disable pushes locally; origin is untouched on normal paths")

    task_common("status", task_required=False)
    task_common("doctor", task_required=False)
    task_common("list", task_required=False)

    ta = task_common("approve")
    ta.add_argument("--release-stale", action="store_true")
    ta.add_argument("--release-task", default="")
    ta.add_argument("--pid", type=int, default=None)
    ta.add_argument("--verifier-dispatch-id", default="")
    ta.add_argument("--verifier-provider", default="")
    ta.add_argument("--verifier-worktree", default="")
    ta.add_argument("--verdict", default="PASS")

    for name in ("gate", "verify", "merge"):
        tp = task_common(name)
        if name == "verify":
            tp.add_argument("--verifier-dispatch-id", "--dispatch-id", dest="verifier_dispatch_id", required=True)
        else:
            tp.add_argument("--verifier-dispatch-id", dest="verifier_dispatch_id", default="")
        tp.add_argument("--verifier-provider", default="")
        tp.add_argument("--verifier-worktree", default="")
        tp.add_argument("--verdict", default="PASS")
        tp.add_argument("--provider", "--author-provider", dest="provider", default=None)
        tp.add_argument("--risk", choices=["fast", "standard", "high"], default=None)
        if name == "gate":
            tp.add_argument("--dispatch-id", "--author-dispatch-id", dest="dispatch_id", default=None)
            tp.add_argument("--timeout", type=float, default=120.0)

    task_common("abort")

    tp_prompt = task_common("prompt", task_required=False)
    tp_prompt.add_argument("task_id_pos", nargs="?", default="", metavar="task_id",
                           help="Task ID (positional alternative to --task)")
    tp_prompt.add_argument("--goal", default="", help="Task goal included in Part 1")
    tp_prompt.add_argument("--role", choices=["build", "verify"], default="build",
                           help="Prompt role: build (default) or cold-start verify")
    tp_prompt.add_argument("--max-tokens", type=int, default=8000, help="Hard estimated token budget (default: 8000)")
    tp_prompt.add_argument("--max-bytes", type=int, default=None, help="Hard UTF-8 byte cap for the assembled prompt")
    tp_prompt.add_argument("--json", action="store_true", help="Emit JSON payload instead of Markdown text")

    tp_prove = task_common("prove", task_required=False)
    tp_prove.add_argument("task_id_pos", nargs="?", default="", metavar="task_id",
                          help="Task ID (positional alternative to --task)")
    tp_prove.add_argument("--test-cmd", default="", help="Targeted regression test command for Red->Green proof")
    tp_prove.add_argument("--out", default="", help="Output path for the riglock-proof-v1 JSON envelope")
    tp_prove.add_argument("--timeout", type=float, default=120.0)
    tp_prove.add_argument("--json", action="store_true", help="Emit JSON payload")

    p_civerify = sub.add_parser("ci-verify", help="Remote CI hard gate (risk, assertions, invariants, ratchet, proof)")
    p_civerify.add_argument("--base", required=True, help="Base commit SHA or ref")
    p_civerify.add_argument("--head", required=True, help="Head commit SHA or ref")
    p_civerify.add_argument("--proof", default="", help="Path to riglock-proof-v1 JSON envelope")
    p_civerify.add_argument("--repo", default=".", help="Target Git repository")
    p_civerify.add_argument("--typecheck", action="store_true",
                            help="Run the auto-detected lint/typecheck toolchain probe")
    p_civerify.add_argument("--require-tool", action="append", default=[],
                            help="Require named tool to be installed and pass (fail closed if missing)")
    p_civerify.add_argument("--verifier-artifact", action="append", default=[],
                            help="Verifier verdict artifact for pairwise raw-byte collision detection (repeatable)")
    p_civerify.add_argument("--verifier-dispatch-id", action="append", default=[],
                            help="Verifier dispatch id matching --verifier-artifact order (repeatable)")
    p_civerify.add_argument("--json", action="store_true", help="Emit compact JSON report")

    p_vbatch = sub.add_parser("verify-batch", help="Pairwise raw-byte collision check across verifier artifacts")
    p_vbatch.add_argument("--artifact", action="append", required=True,
                          help="Artifact spec: PATH or LABEL:DISPATCH_ID:PATH (repeatable)")
    p_vbatch.add_argument("--dispatch-id", action="append", default=[],
                          help="Fallback dispatch id matching --artifact order when omitted from spec (repeatable)")
    p_vbatch.add_argument("--json", action="store_true", help="Emit JSON report")

    p_ratchet = sub.add_parser("ratchet", help="Monotonic architectural ratchet (.riglock/baseline.json)")
    rat_sub = p_ratchet.add_subparsers(dest="ratchet_command", required=True)
    p_rat_init = rat_sub.add_parser("init", help="Write .riglock/baseline.json from current repo metrics")
    p_rat_init.add_argument("--repo", default=".")
    p_rat_init.add_argument("--json", action="store_true")
    p_rat_check = rat_sub.add_parser("check", help="Check current repo metrics against .riglock/baseline.json")
    p_rat_check.add_argument("--repo", default=".")
    p_rat_check.add_argument("--json", action="store_true")

    p_render = sub.add_parser("render", help="Render the 6 derived contract docs (deterministic single source)")
    p_render.add_argument("--repo", default=".", help="Target Git repository")
    p_render.add_argument("--out-dir", default=None, help="Output directory (default: <repo>/.project)")
    p_render.add_argument("--check", action="store_true", help="Compare rendered bytes against files on disk")
    p_render.add_argument("--json", action="store_true", help="Emit JSON result")

    p_confirm = sub.add_parser("confirm", help="Validate closure and write the immutable confirmation snapshot")
    p_confirm.add_argument("--repo", default=".", help="Target Git repository")
    p_confirm.add_argument("--out", default=None, help="Snapshot output path (default: <repo>/.project/SNAPSHOT.json)")
    p_confirm.add_argument("--timeout", type=float, default=60.0, help="Per-command RED verification timeout (seconds)")
    p_confirm.add_argument("--json", action="store_true", help="Emit JSON result")

    p_inv = sub.add_parser("invariant", help="Self-compiling portable invariants (.riglock/invariants/)")
    inv_sub = p_inv.add_subparsers(dest="invariant_command", required=True)
    p_inv_add = inv_sub.add_parser("add", help="Self-verify and add an invariant JSON spec")
    p_inv_add.add_argument("--repo", default=".")
    p_inv_add.add_argument("--file", default="", help="Path to invariant JSON spec file")
    p_inv_add.add_argument("--id", default="")
    p_inv_add.add_argument("--description", default="")
    p_inv_add.add_argument("--rule-type", choices=["forbidden_regex", "forbidden_import", "forbidden_call"], default="")
    p_inv_add.add_argument("--pattern", default="")
    p_inv_add.add_argument("--path-globs", nargs="*", default=[])
    p_inv_add.add_argument("--red-example", default="")
    p_inv_add.add_argument("--green-example", default="")
    p_inv_add.add_argument("--json", action="store_true")
    p_inv_verify = inv_sub.add_parser("verify", help="Self-verify one or all invariants")
    p_inv_verify.add_argument("inv_id", nargs="?", default="", help="Invariant ID to verify")
    p_inv_verify.add_argument("--all", action="store_true", dest="verify_all", help="Verify all invariants")
    p_inv_verify.add_argument("--repo", default=".")
    p_inv_verify.add_argument("--json", action="store_true")
    p_inv_check = inv_sub.add_parser("check", help="Check all invariants against repository files")
    p_inv_check.add_argument("--repo", default=".")
    p_inv_check.add_argument("--json", action="store_true")

    p_queue = sub.add_parser("queue", help="Closed-loop state-machine queue over a confirmed snapshot")
    queue_sub = p_queue.add_subparsers(dest="queue_command", required=True)
    p_queue_run = queue_sub.add_parser("run", help="Run the readiness queue (manifest-tier 2-shot ladder)")
    p_queue_run.add_argument("--repo", default=".", help="Target Git repository")
    p_queue_run.add_argument("--snapshot", default=None, help="Snapshot path (default: <repo>/.project/SNAPSHOT.json)")
    p_queue_run.add_argument("--manifest", default=None, help="User manifest path (tier routing source)")
    p_queue_run.add_argument("--executor", default="", help="Deterministic worker executor: path/to/module.py::function")
    p_queue_run.add_argument("--goal", default="", help="Goal line included in the prompt")
    p_queue_run.add_argument("--max-tokens", type=int, default=4000, help="Prompt token cap")
    p_queue_run.add_argument("--max-bytes", type=int, default=16384, help="Prompt byte cap")
    p_queue_run.add_argument("--json", action="store_true", help="Emit JSON result")
    p_queue_status = queue_sub.add_parser("status", help="Read the persisted queue report")
    p_queue_status.add_argument("--repo", default=".", help="Target Git repository")
    p_queue_status.add_argument("--json", action="store_true", help="Emit JSON result")

    p_skeleton = sub.add_parser("skeleton", help="Scaffold a project skeleton (single python-lib skeleton)")
    skel_sub = p_skeleton.add_subparsers(dest="skeleton_command", required=True)
    p_skel_init = skel_sub.add_parser("init", help="Copy the python-lib skeleton into --target")
    p_skel_init.add_argument("--target", required=True, help="Destination directory")
    p_skel_init.add_argument("--skeleton", default="python-lib", choices=["python-lib"])
    p_skel_init.add_argument("--force", action="store_true", help="Overwrite conflicting skeleton files")
    p_skel_init.add_argument("--json", action="store_true", help="Emit JSON result")

    p_promote = sub.add_parser("promote", help="Promote a failure pattern into a ready-to-verify invariant or diff rule")
    p_promote.add_argument("--repo", default=".", help="Target Git repository")
    p_promote.add_argument("--id", required=True, help="Unique rule/invariant id")
    p_promote.add_argument("--pattern", required=True, help="Forbidden regex, import module, or call name")
    p_promote.add_argument("--rule-kind", choices=["regex", "import", "call"], default="regex")
    p_promote.add_argument("--target", choices=["invariant", "custom-diff-rule"], default="invariant")
    p_promote.add_argument("--path-glob", action="append", default=[],
                           help="Path glob the rule applies to (repeatable)")
    p_promote.add_argument("--description", default="")
    p_promote.add_argument("--reason", default="")
    p_promote.add_argument("--fix-hint", default="")
    p_promote.add_argument("--red-example", default="")
    p_promote.add_argument("--green-example", default="")
    p_promote.add_argument("--policy", default="", help="Override RISK_POLICY.json path for custom-diff-rule")
    p_promote.add_argument("--json", action="store_true")

    p_bench = sub.add_parser("benchmark", help="Step 11 reproducible multi-feature closed-loop benchmark")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON result")
    p_bench.add_argument("--keep", action="store_true", help="Keep the temporary benchmark repository")

    p_policy = sub.add_parser("policy", help="Manage signed policy/test edit authorization tickets")
    pol_sub = p_policy.add_subparsers(dest="policy_command", required=True)
    p_pol_auth = pol_sub.add_parser("authorize", help="Issue a signed single-use HMAC authorization ticket")
    p_pol_auth.add_argument("--edit", action="store_true", required=True, help="Authorize editing protected/test paths")
    p_pol_auth.add_argument("--paths", nargs="+", required=True, help="Relative path(s) or glob(s) to authorize")
    p_pol_auth.add_argument("--ttl", default="10m", help="Ticket lifetime (e.g., 10m, 30s, 1h; default: 10m)")
    p_pol_auth.add_argument("--scope", choices=["policy_edit", "test_edit", "both"], default="both")
    p_pol_auth.add_argument("--repo", default=".", help="Target Git repository")
    p_pol_auth.add_argument("--hmac-key-file", default=None, help="External coordinator HMAC key file")
    p_pol_auth.add_argument("--json", action="store_true", help="Emit JSON result")
    return parser


def _emit_json(payload: object) -> int:
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    if isinstance(payload, dict) and "status" in payload:
        status_raw = str(payload.get("status") or "").strip().lower()
        if status_raw in {"fail", "blocked", "error", "audit_required"}:
            from riglock.gate.envelope import exit_code_for_status

            return exit_code_for_status(status_raw)
    return 0


def _run_config_command(args: argparse.Namespace) -> int:
    from riglock.updater import CONFIG_KEYS, format_config_value, get_config, set_config

    if args.config_command == "list":
        cfg = get_config()
        if args.json:
            return _emit_json(cfg)
        for k, v in cfg.items():
            print(f"{k} = {format_config_value(v)}")
        return 0
    if args.config_command == "get":
        if args.key not in CONFIG_KEYS:
            msg = f"Unknown config key '{args.key}' (expected one of: {', '.join(CONFIG_KEYS)})"
            if args.json:
                _emit_json({"status": "fail", "error": msg})
            else:
                print(msg, file=sys.stderr)
            return 2
        val = get_config()[args.key]
        if args.json:
            return _emit_json({"key": args.key, "value": val})
        print(format_config_value(val))
        return 0
    try:
        cfg = set_config(args.key, args.value)
    except ValueError as exc:
        if args.json:
            _emit_json({"status": "fail", "error": str(exc)})
        else:
            print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        return _emit_json(cfg)
    print(f"{args.key} = {format_config_value(cfg[args.key])}")
    return 0


def _run_upgrade_command(args: argparse.Namespace) -> int:
    template_flags = any((
        args.templates, args.host, args.target, args.dept_dir,
        args.manifest, args.user_language, args.force,
    ))
    self_flags = any((
        args.check,
        args.cached,
        args.yes,
        args.offline,
        args.json,
        args.self,
        args.rollback is not None,
        args.accept_major is not None,
        args.from_protocol is not None,
    ))
    use_templates = template_flags
    if not template_flags and not self_flags:
        from riglock.lifecycle import infer_install_context

        ctx = infer_install_context()
        use_templates = bool(ctx.get("state_path") and Path(ctx["state_path"]).is_file())
    if use_templates:
        from riglock.lifecycle import run_upgrade

        out = run_upgrade(args.host, args.target, dept_dir=args.dept_dir, manifest_path=args.manifest,
                          user_language=args.user_language, force=args.force)
        _emit_json(out)
        return 0 if out.get("status") != "error" else 1

    if args.rollback is not None:
        from riglock.updater import schedule_rollback

        target_ver = args.rollback.strip() or None
        out = schedule_rollback(target_ver)
        if args.json:
            _emit_json(out)
        elif out.get("status") == "error":
            print(out.get("error", "Rollback failed."), file=sys.stderr)
        else:
            print(out.get("message", "Rollback scheduled."))
        return 0 if out.get("status") != "error" else 1

    from riglock.updater import run_self_upgrade

    out = run_self_upgrade(
        check_only=args.check,
        yes=args.yes,
        offline=args.offline,
        cached=args.cached,
        accept_major=args.accept_major,
        from_protocol=args.from_protocol,
    )
    if args.json:
        _emit_json(out)
    elif out.get("status") == "error":
        print(out.get("error", "Upgrade failed."), file=sys.stderr)
    elif out.get("message"):
        print(out["message"])
    elif args.check:
        cur, lat = out.get("current"), out.get("latest")
        if out.get("update_available") and lat:
            print(f"Update available: {cur} -> {lat} ({out.get('install_method')}, tier={out.get('tier', 'minor')})")
        else:
            print(f"RigLock {cur} is up to date ({out.get('install_method')}).")
    elif out.get("status") == "upgraded":
        print(f"Upgraded RigLock to {out.get('latest') or 'latest'} ({out.get('install_method')}).")
    elif out.get("status") == "major_consent_required":
        print(out.get("message", "Major update requires --accept-major <version>."))
    else:
        print(f"RigLock {out.get('current')} is up to date.")
    return 0 if out.get("status") not in ("error", "major_consent_required") else 1


def _run_task_command(args: argparse.Namespace) -> int:
    from riglock.dispatch import DispatchError
    from riglock.tasks import TaskError, TaskManager

    manager = TaskManager(
        args.repo, state_root=args.state_root, hmac_key_file=args.hmac_key_file,
        manifest=args.manifest, pid=getattr(args, "pid", None),
    )
    try:
        cmd = args.task_command
        if cmd == "init":
            out = manager.init(
                args.task, risk=args.risk, paths=[*args.paths, *args.path],
                provider=args.provider, author_dispatch_id=args.author_dispatch_id,
                feature=args.feature, offline=args.offline, spec_tests=args.spec_tests or None,
            )
        elif cmd in ("status", "doctor"):
            out = manager.status(args.task or None)
        elif cmd == "list":
            out = manager.list_tasks()
        elif cmd == "approve":
            out = manager.approve(args.task, release_stale=args.release_stale,
                                  release_task=args.release_task, pid=args.pid)
            if args.verifier_dispatch_id:
                out = manager.verify(
                    args.task, verifier_dispatch_id=args.verifier_dispatch_id,
                    verifier_provider=args.verifier_provider,
                    verifier_worktree=args.verifier_worktree, verdict=args.verdict,
                )
        elif cmd == "abort":
            out = manager.abort(args.task)
        elif cmd == "prompt":
            from riglock.tasks.prompt import build_task_prompt

            task_id = (args.task or args.task_id_pos or "").strip()
            if not task_id:
                print(json.dumps({"status": "fail", "code": "MISSING_TASK_ID",
                                  "error": "Provide <task_id> or --task <task_id>."},
                                 indent=2, ensure_ascii=False))
                return 2
            out = build_task_prompt(
                manager, task_id, goal=args.goal, max_tokens=args.max_tokens,
                max_bytes=args.max_bytes, role=args.role,
            )
            if args.json:
                print(json.dumps(out, indent=2, ensure_ascii=False))
            else:
                sys.stdout.write(out["prompt"])
            return 0
        elif cmd == "prove":
            from riglock.tasks.proof import prove_task

            task_id = (args.task or args.task_id_pos or "").strip()
            if not task_id:
                print(json.dumps({"status": "fail", "code": "MISSING_TASK_ID",
                                  "error": "Provide <task_id> or --task <task_id>."},
                                 indent=2, ensure_ascii=False))
                return 2
            out = prove_task(
                manager, task_id, test_cmd=args.test_cmd or None,
                out_path=args.out or None, timeout=args.timeout,
            )
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0
        elif cmd == "verify":
            out = manager.verify(
                args.task, verifier_dispatch_id=args.verifier_dispatch_id or "",
                verifier_provider=args.verifier_provider, verifier_worktree=args.verifier_worktree,
                verdict=args.verdict,
            )
        elif cmd == "merge":
            out = manager.merge(
                args.task, verifier_dispatch_id=args.verifier_dispatch_id or "",
                verifier_provider=args.verifier_provider, verifier_worktree=args.verifier_worktree,
                verdict=args.verdict, risk=args.risk,
            )
        elif cmd == "gate":
            out = manager.gate(
                args.task, dispatch_id=args.dispatch_id, provider=args.provider, risk=args.risk,
                timeout=args.timeout, verifier_dispatch_id=args.verifier_dispatch_id or "",
                verifier_provider=args.verifier_provider, verifier_worktree=args.verifier_worktree,
                verdict=args.verdict,
            )
        else:
            return 2
    except TaskError as exc:
        print(json.dumps({"status": "fail", "code": exc.code, "error": str(exc), **exc.extra},
                         indent=2, ensure_ascii=False))
        return 1
    except DispatchError as exc:
        print(json.dumps({"status": "fail", "code": exc.code, "error": str(exc)},
                         indent=2, ensure_ascii=False))
        return 1
    print(json.dumps(out, indent=2, ensure_ascii=False))
    if out.get("status") in {"fail", "blocked", "error", "audit_required"}:
        from riglock.gate.envelope import exit_code_for_status

        return exit_code_for_status(str(out["status"]))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    from riglock.stdio import configure_utf8_stdio

    configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command not in ("config", "upgrade", "defaults", "apply", "mcp", "solve", "detect"):
        from riglock.lifecycle import maybe_lazy_refresh_repo
        from riglock.updater import maybe_notify_update

        always_json_cmds = {"task", "ci-verify", "verify-batch", "ratchet", "invariant"}
        json_out = bool(
            getattr(args, "json", False)
            or getattr(args, "format", "") == "json"
            or args.command in always_json_cmds
        )
        maybe_notify_update(
            offline=bool(getattr(args, "offline", False)),
            json_output=json_out,
            dry_run=bool(getattr(args, "dry_run", False)),
        )
        if not json_out and sys.stderr.isatty():
            maybe_lazy_refresh_repo(
                offline=bool(getattr(args, "offline", False)),
                dry_run=bool(getattr(args, "dry_run", False)),
            )

    if args.command == "policy":
        from riglock.policy.authorization import issue_authorization_ticket

        try:
            ticket = issue_authorization_ticket(
                args.repo,
                paths=list(args.paths),
                scope=args.scope,
                ttl=args.ttl,
                key_file=args.hmac_key_file,
            )
        except Exception as exc:
            return _emit_json({"status": "fail", "code": "POLICY_AUTH_ERROR", "error": str(exc)})
        payload = {"status": "pass", "ticket": ticket, "path": str((Path(args.repo).resolve() / ".riglock" / "authorization.json"))}
        if args.json:
            return _emit_json(payload)
        print(f"Authorized {ticket['paths']} until {ticket['expires_at']} (head={ticket['head_sha'][:12]})")
        return 0

    if args.command == "task":
        return _run_task_command(args)

    if args.command == "ci-verify":
        from riglock.tasks.proof import ci_verify

        try:
            out = ci_verify(
                args.repo, args.base, args.head, proof_path=args.proof or None,
                typecheck=bool(args.typecheck), require_tools=list(args.require_tool),
                verifier_artifacts=[str(p) for p in (args.verifier_artifact or ())],
                verifier_dispatch_ids=list(args.verifier_dispatch_id or ()),
            )
        except Exception as exc:
            print(json.dumps({"status": "fail", "code": "CI_VERIFY_ERROR", "error": str(exc)},
                             indent=2, ensure_ascii=False))
            return 1
        return _emit_json(out)

    if args.command == "verify-batch":
        from riglock.tasks.verdict_collection import verify_verdict_collection

        entries: list[tuple[str, str, str]] = []
        fallback_ids = list(args.dispatch_id or ())
        for idx, raw_spec in enumerate(args.artifact or ()):
            raw_artifact = str(raw_spec)
            fallback_disp = fallback_ids[idx] if idx < len(fallback_ids) else ""
            # Support LABEL:DISPATCH_ID:PATH without breaking Windows drive letters (e.g. C:\...)
            parts = raw_artifact.split(":", 2)
            if len(parts) == 3 and len(parts[0]) > 1 and not parts[1].startswith(("\\", "/")):
                label, disp, path_str = parts[0], parts[1], parts[2]
            else:
                label, disp, path_str = f"verifier_{idx + 1}", fallback_disp, raw_artifact
            entries.append((label, disp, path_str))
        out = verify_verdict_collection(entries)
        return _emit_json(out)

    if args.command == "promote":
        from riglock.tasks.promote import promote_failure_pattern, render_promote_text

        out = promote_failure_pattern(
            args.repo, rule_id=args.id, pattern=args.pattern, path_globs=list(args.path_glob),
            rule_kind=args.rule_kind, target=args.target, description=args.description,
            reason=args.reason, fix_hint=args.fix_hint, red_example=args.red_example,
            green_example=args.green_example, policy_path=args.policy or None,
        )
        if args.json:
            _emit_json(out)
        else:
            print(render_promote_text(out), end="")
        return 0 if out.get("status") == "pass" else 1

    if args.command == "ratchet":
        from riglock.tasks.ratchet import check_ratchet, init_baseline

        if args.ratchet_command == "init":
            out = init_baseline(args.repo)
            _emit_json(out)
            return 0
        out = check_ratchet(args.repo)
        return _emit_json(out)

    if args.command == "render":
        from riglock.tasks import renderer

        out = renderer.check_docs(args.repo, args.out_dir) if args.check else renderer.render_and_write(args.repo, args.out_dir)
        if args.json:
            _emit_json(out)
        else:
            print(renderer.render_text(out), end="")
        return 0 if out.get("status") in {"ok", "pass"} else 1

    if args.command == "confirm":
        from riglock.tasks import snapshot

        out = snapshot.build_confirmation_snapshot(args.repo, out_path=args.out, timeout=args.timeout)
        if args.json:
            _emit_json(out)
        else:
            print(snapshot.render_confirmation_text(out), end="")
        return 0 if out.get("status") == "pass" else 1

    if args.command == "invariant":
        from riglock.tasks.invariants import add_invariant, check_invariants, verify_invariants

        if args.invariant_command == "add":
            if args.file:
                spec_path = Path(args.file).expanduser().resolve()
                try:
                    spec = json.loads(spec_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    print(json.dumps({"status": "fail", "code": "INVALID_SPEC_FILE", "error": str(exc)},
                                     indent=2, ensure_ascii=False))
                    return 1
            else:
                spec = {
                    "schema": "riglock-invariant-v1",
                    "id": args.id,
                    "description": args.description,
                    "rule_type": args.rule_type,
                    "pattern": args.pattern,
                    "path_globs": list(args.path_globs),
                    "red_example": args.red_example,
                    "green_example": args.green_example,
                }
            out = add_invariant(args.repo, spec)
            _emit_json(out)
            return 0 if out["status"] == "pass" else 1
        if args.invariant_command == "verify":
            out = verify_invariants(args.repo, inv_id=args.inv_id or None, all_rules=args.verify_all)
            _emit_json(out)
            return 0 if out["status"] == "pass" else 1
        out = check_invariants(args.repo)
        return _emit_json(out)

    if args.command == "queue":
        from riglock.tasks.queue import QueueRunner, load_executor, queue_status, render_queue_text

        if args.queue_command == "status":
            out = queue_status(args.repo)
            if args.json:
                _emit_json(out)
            else:
                print(render_queue_text(out), end="")
            return 0 if out.get("status") == "pass" else 1
        executor = None
        if args.executor:
            try:
                executor = load_executor(args.executor)
            except (ValueError, OSError) as exc:
                print(json.dumps({"status": "fail", "code": "EXECUTOR_INVALID", "error": str(exc)},
                                 indent=2, ensure_ascii=False))
                return 1
        runner = QueueRunner(
            args.repo, snapshot_path=args.snapshot, manifest_path=args.manifest,
            executor=executor, goal=args.goal, max_tokens=args.max_tokens, max_bytes=args.max_bytes,
        )
        out = runner.run()
        if args.json:
            _emit_json(out)
        else:
            print(render_queue_text(out), end="")
        return 0 if out.get("status") == "pass" else 1

    if args.command == "skeleton":
        from riglock.tasks.skeleton import init_skeleton, render_skeleton_text

        out = init_skeleton(args.target, skeleton=args.skeleton, force=args.force)
        if args.json:
            _emit_json(out)
        else:
            print(render_skeleton_text(out), end="")
        return 0 if out.get("status") == "ok" else 1

    if args.command == "benchmark":
        from riglock.tasks.benchmark import render_benchmark_text, run_step11_benchmark

        out = run_step11_benchmark(keep=args.keep)
        if args.json:
            _emit_json(out)
        else:
            print(render_benchmark_text(out), end="")
        return 0 if out.get("status") == "pass" else 1

    if args.command == "detect":
        from riglock.detect import detect_environment

        return _emit_json(detect_environment(cwd=args.cwd))

    if args.command == "solve":
        from riglock.solver import solve_tiers

        ext = False if args.disable_external_research else None
        out = solve_tiers(args.providers, cost_profile=args.cost_profile, enable_external_research=ext)
        if args.target_dir:
            from riglock.wizard import existing_routing

            out = existing_routing(args.target_dir, args.host, out)
        return _emit_json(out)

    if args.command == "models":
        from riglock.models import run_model_command

        if args.manifest:
            manifest_path: Path | None = Path(args.manifest).expanduser().resolve()
        else:
            from riglock.lifecycle import infer_install_context

            manifest_path = infer_install_context(target_root=args.target_dir, host=args.host)["manifest_path"]
        return run_model_command(manifest_path, args)

    if args.command == "doctor":
        from riglock.adapters import is_git_repo
        from riglock.lifecycle import infer_install_context, run_doctor

        repo_arg = args.repo or (str(Path.cwd()) if is_git_repo(Path.cwd()) else None)
        manifest_arg = args.manifest
        if manifest_arg is None:
            ctx = infer_install_context(repo_root=args.repo)
            if ctx["manifest_path"] and Path(ctx["manifest_path"]).is_file():
                manifest_arg = str(ctx["manifest_path"])
        if manifest_arg and not args.skip_model_check:
            from riglock.models import startup_check

            startup_check(Path(manifest_arg), args)
        out = run_doctor(repo_root=repo_arg, manifest_path=manifest_arg, key_file=args.hmac_key_file)
        _emit_json(out)
        return 0 if out["status"] != "fail" else 1

    if args.command == "config":
        return _run_config_command(args)

    if args.command == "upgrade":
        return _run_upgrade_command(args)

    if args.command == "uninstall":
        from riglock.lifecycle import run_uninstall

        return _emit_json(run_uninstall(repo_root=args.repo, host=args.host, target_root=args.target, dept_dir=args.dept_dir))

    if args.command == "audit-check":
        from riglock.harnesses.context_audit_monitor import run_audit

        return run_audit(args)

    if args.command == "stats":
        from riglock.stats import run_stats

        return run_stats(args)

    if args.command == "demo":
        from riglock.tasks.demo import render_demo_text, run_offline_demo

        out = run_offline_demo(keep_dir=args.keep_dir)
        if args.json:
            _emit_json(out)
        else:
            print(render_demo_text(out))
        return 0 if out["status"] == "pass" else 1

    if args.command == "bootstrap":
        from riglock.tasks.bootstrap import bootstrap_repo, render_bootstrap_text

        out = bootstrap_repo(args.repo, force=args.force)
        if args.json:
            _emit_json(out)
        else:
            print(render_bootstrap_text(out))
        return 0 if out.get("status") == "ok" else 1

    if args.command == "mcp":
        from riglock.tasks.mcp_server import serve_stdio

        return serve_stdio(
            args.repo,
            state_root=args.state_root,
            hmac_key_file=args.hmac_key_file,
            manifest=args.manifest,
        )

    if args.command in ("pre-commit", "check"):
        from riglock.harnesses import spine_adapter

        repo_root = Path(args.repo).resolve()
        res = spine_adapter.run_with_spine(args.spine, "pre-commit-check", ["--repo", str(repo_root), "--format", args.format], repo_root)
        if res.get("stdout"):
            sys.stdout.write(res["stdout"])
        if res.get("stderr"):
            sys.stderr.write(res["stderr"])
        return int(res.get("exit_code", 1))

    if args.command == "defaults":
        from riglock.wizard import resolve_wizard_defaults

        return _emit_json(resolve_wizard_defaults(
            reconfigure=args.reconfigure, preset=args.preset, target_dir=args.target_dir,
            host=args.host, user_language=args.user_language, cost_profile=args.cost_profile,
        ))

    if args.command in ("init", "reconfigure"):
        from riglock.wizard import run_wizard

        out = run_wizard(
            reconfigure=(args.command == "reconfigure"), theme=args.theme, no_color=args.no_color,
            assume_yes=args.yes, preset=args.preset, dry_run=args.dry_run, target_dir=args.target_dir,
            host=args.host, user_language=args.user_language, cost_profile=args.cost_profile,
            force=args.force, install_hook=args.install_hook, json_output=args.json, catalog_options=args,
        )
        if args.json:
            _emit_json(out)
        return 1 if out.get("status") == "fail" or out.get("doctor", {}).get("status") == "fail" else 0

    if args.command == "apply":
        from riglock.dispatch import DispatchError
        from riglock.solver import solve_tiers
        from riglock.wizard import apply_configuration

        solved = json.loads(args.solved_json) if args.solved_json else solve_tiers(args.providers, cost_profile=args.cost_profile)
        try:
            out = apply_configuration(
                host=args.host, target_dir=args.target_dir, solved=solved, user_language=args.user_language,
                dry_run=args.dry_run, force=args.force, install_hook=bool(args.install_hook),
                preserve_manifest=args.preserve_manifest,
            )
        except DispatchError as exc:
            print(json.dumps({"status": "fail", "code": exc.code, "error": str(exc)}, indent=2, ensure_ascii=False), file=sys.stderr)
            return 1
        return _emit_json(out)

    return 2


if __name__ == "__main__":
    sys.exit(main())
