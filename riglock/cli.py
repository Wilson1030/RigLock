"""Non-interactive JSON CLI entrypoint for RigLock."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from riglock import __version__
from riglock.detect import detect_environment
from riglock.lifecycle import run_demo, run_doctor, run_uninstall, run_upgrade
from riglock.solver import COST_PROFILES, solve_tiers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="riglock", description="RigLock headless JSON CLI")
    parser.add_argument("--version", action="version", version=f"riglock {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect", help="Detect local environment, CLIs, and API key presence")
    p_detect.add_argument("--cwd", default=None, help="Target workspace directory")

    p_solve = sub.add_parser("solve", help="Run deterministic tier degradation solver")
    p_solve.add_argument("--providers", nargs="*", default=[], help="Confirmed provider names")
    p_solve.add_argument("--cost-profile", choices=COST_PROFILES, default="balanced")
    p_solve.add_argument("--disable-external-research", action="store_true")

    p_doctor = sub.add_parser("doctor", help="Verify Git, Python, hooks, manifest, HMAC key, and spine")
    p_doctor.add_argument("--repo", default=None, help="Target git repository root")
    p_doctor.add_argument("--manifest", default=None, help="Path to manifest.json")
    p_doctor.add_argument("--hmac-key-file", default=None, help="Path to coordinator HMAC key")

    p_upgrade = sub.add_parser("upgrade", help="Upgrade RigLock templates while preserving manifest.json")
    p_upgrade.add_argument("--host", required=True, choices=("orca", "claude-code", "codex", "cursor", "generic"))
    p_upgrade.add_argument("--target", required=True, help="Target host/project root")
    p_upgrade.add_argument("--dept-dir", default=None)
    p_upgrade.add_argument("--manifest", default=None)
    p_upgrade.add_argument("--user-language", default=None)

    p_uninstall = sub.add_parser("uninstall", help="Cleanly remove RigLock hooks and managed files")
    p_uninstall.add_argument("--repo", default=None, help="Target git repository root")
    p_uninstall.add_argument("--host", default=None, choices=("orca", "claude-code", "codex", "cursor", "generic"))
    p_uninstall.add_argument("--target", default=None, help="Target host/project root")
    p_uninstall.add_argument("--dept-dir", default=None)

    sub.add_parser("demo", help="Run isolated 0-token gate demo (violation -> block -> fix -> pass)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "detect":
        out = detect_environment(cwd=args.cwd)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "solve":
        ext = False if args.disable_external_research else None
        out = solve_tiers(args.providers, cost_profile=args.cost_profile, enable_external_research=ext)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "doctor":
        out = run_doctor(repo_root=args.repo, manifest_path=args.manifest, key_file=args.hmac_key_file)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["status"] != "fail" else 1

    if args.command == "upgrade":
        out = run_upgrade(
            args.host,
            Path(args.target),
            dept_dir=args.dept_dir,
            manifest_path=args.manifest,
            user_language=args.user_language,
        )
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "uninstall":
        out = run_uninstall(
            repo_root=args.repo,
            host=args.host,
            target_root=args.target,
            dept_dir=args.dept_dir,
        )
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "demo":
        out = run_demo()
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["status"] == "pass" else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
