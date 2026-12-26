"""Tests for RigLock Python/Node wizards, parity, UTF-8 transport, and safety checks."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.adapters import install_host_adapter
from riglock.cli import main as cli_main
from riglock.dispatch import DispatchError
from riglock.harnesses import git_gate
from riglock.lifecycle import run_doctor, run_uninstall
from riglock.solver import solve_tiers
from riglock.wizard import apply_configuration, resolve_wizard_defaults, run_wizard

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWizard(unittest.TestCase):
    def setUp(self) -> None:
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        root = Path(state.name)
        env = patch.dict(os.environ, {
            "LOCALAPPDATA": str(root / "local"), "XDG_CACHE_HOME": str(root / "cache"),
            "CODEX_HOME": str(root / "codex"),
            "RIGLOCK_HOME": str(root / "riglock_home"),
            "RIGLOCK_NO_UPDATE_CHECK": "1",
        })
        env.start()
        self.addCleanup(env.stop)

    def test_dry_run_reconfigure_writes_no_model_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "workspace"
            (target / ".riglock").mkdir(parents=True)
            (target / ".riglock" / "manifest.json").write_text(json.dumps({"model_tiers": {"TIER_BUILD": {
                "provider": "openai", "agent": "codex", "model": "gpt-6.2-sol", "effort": "medium"}}}), encoding="utf-8")
            state = root / "state"
            with (
                patch.dict(os.environ, {"LOCALAPPDATA": str(state), "XDG_CACHE_HOME": str(state)}),
                patch("riglock.models.shutil.which", return_value="orca"),
                patch("riglock.models._probe", return_value={"codex": []}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                res = run_wizard(theme="blue", no_color=True, assume_yes=True, preset="dual",
                                 dry_run=True, target_dir=str(target), host="generic")
            self.assertEqual(res["status"], "ok")
            self.assertEqual(list(state.rglob("*.json")) if state.exists() else [], [])

    def test_python_optional_actions_require_interactive_init(self) -> None:
        cases = ((True, False, True, "", False), (False, True, True, "", False),
                 (False, False, False, "", False), (False, False, True, "1", False),
                 (False, False, True, "", True))
        for yes, dry, tty, ci, offered in cases:
            with self.subTest(yes=yes, dry=dry, tty=tty, ci=ci), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                target = root / "workspace"
                target.mkdir()
                env = {"RIGLOCK_HMAC_KEY_FILE": str(root / "key"), "CI": ci}
                defaults = resolve_wizard_defaults(target_dir=str(target), host="generic", preset="gate-only")
                defaults["env"]["tools"]["bitelock"]["available"] = False
                with (
                    contextlib.redirect_stdout(io.StringIO()) as out,
                    patch.dict(os.environ, env),
                    patch.object(sys.stdin, "isatty", return_value=tty),
                    patch.object(out, "isatty", return_value=tty),
                    patch("riglock.wizard.resolve_wizard_defaults", return_value=defaults),
                    patch("riglock.wizard.WizardUI.prompt_text", return_value=str(target)),
                    patch("riglock.wizard.WizardUI.select_one", side_effect=lambda _, options, index: (options[index][0], False)),
                    patch("riglock.wizard.WizardUI.select_multi", return_value=([], False)),
                    patch("riglock.wizard._confirm_optional", return_value=True) as confirm,
                    patch("riglock.wizard._install_bitelock") as install,
                    patch("riglock.wizard._star_riglock") as star,
                ):
                    result = run_wizard(assume_yes=yes, dry_run=dry, install_hook=False)
                self.assertEqual(result["status"], "ok")
                self.assertEqual(confirm.call_count, 2 if offered else 0)
                self.assertEqual(install.call_count, int(offered))
                self.assertEqual(star.call_count, int(offered))

    def test_node_optional_actions_are_skipped_in_automation(self) -> None:
        node = shutil.which("node")
        entry = REPO_ROOT / "dist" / "wizard.js"
        if not node or not entry.is_file():
            self.skipTest("Node or compiled wizard is unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loader = root / "mock-prompts.mjs"
            loader.write_text("""
const mock = `
export function intro() {}
export function note() {}
export function outro() {}
export const isCancel = () => false;
export const text = async options => options.initialValue;
export const select = async options => options.initialValue ?? options.options[0].value;
export const multiselect = async options => options.initialValues;
export const log = { info() {} };
export const spinner = () => ({start() {}, stop() {}});
export const confirm = () => { throw Error("Unexpected optional action prompt"); };
`;
export function resolve(name, context, next) {
  return name === "@clack/prompts" ? {url: "data:text/javascript," + encodeURIComponent(mock), shortCircuit: true}
    : next(name, context);
}
""", encoding="utf-8")
            script = """
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
childProcess.spawn = () => { throw Error('Unexpected optional subprocess'); };
syncBuiltinESMExports();
const [entry, targetDir, mode] = process.argv.slice(1);
process.stdin.isTTY = process.stdout.isTTY = mode !== 'non-tty';
const {runNodeWizard} = await import(entry);
process.exitCode = await runNodeWizard({targetDir, host: 'generic', preset: 'gate-only',
  installHook: false, noColor: true, yes: mode === 'yes', dryRun: mode === 'dry-run'});
"""
            for mode in ("yes", "dry-run", "non-tty", "ci"):
                with self.subTest(mode=mode):
                    target = root / mode
                    target.mkdir()
                    env = {**os.environ, "RIGLOCK_HMAC_KEY_FILE": str(root / "key"), "CI": "1" if mode == "ci" else ""}
                    run = subprocess.run(
                        [node, "--experimental-loader", loader.as_uri(), "--input-type=module", "-e", script,
                         entry.as_uri(), str(target), mode],
                        env=env, cwd=REPO_ROOT, capture_output=True, timeout=30, encoding="utf-8",
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)

    def test_dry_run_creates_no_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "workspace"
            target.mkdir()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main([
                    "init",
                    "--yes",
                    "--dry-run",
                    "--preset",
                    "dual",
                    "--host",
                    "codex",
                    "--target-dir",
                    str(target),
                    "--no-color",
                ])
            self.assertEqual(rc, 0)
            self.assertFalse((target / "AGENTS.md").exists())
            self.assertFalse((target / ".riglock").exists())
            self.assertIn("RigLock Init - Local Only · Zero Telemetry", buf.getvalue())
            self.assertIn("[dry-run] No target configuration files modified", buf.getvalue())
            self.assertIn("Dry-run complete", buf.getvalue())

    def test_theme_blue_purple_and_no_color(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ws"
            target.mkdir()

            for theme in ("blue", "purple"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    res = run_wizard(
                        theme=theme,
                        no_color=True,
                        assume_yes=True,
                        preset="gate-only",
                        dry_run=True,
                        target_dir=str(target),
                        host="generic",
                    )
                self.assertEqual(res["status"], "ok")
                self.assertNotIn("\x1b[", buf.getvalue())

    def test_pre_write_hmac_validation_writes_zero_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
            unsafe_key = repo / "inside_repo.key"

            with patch.dict(os.environ, {"RIGLOCK_HMAC_KEY_FILE": str(unsafe_key)}, clear=False):
                with self.assertRaises(DispatchError) as ctx:
                    apply_configuration(
                        host="codex",
                        target_dir=repo,
                        solved=solve_tiers(["anthropic", "openai"]),
                        dry_run=False,
                    )
                self.assertEqual(ctx.exception.code, "UNSAFE_KEY_LOCATION")
            self.assertFalse((repo / "AGENTS.md").exists())
            self.assertFalse((repo / ".riglock").exists())
            self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())
            self.assertFalse(unsafe_key.exists())

    def test_existing_invalid_key_and_external_evidence_fail_before_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            invalid = base / "invalid.key"
            invalid.write_bytes(b"invalid-key")
            unsafe = base / "external" / ".project" / "03_EVIDENCE" / "hmac.key"
            for key, expected in ((invalid, "INVALID_HMAC_KEY"), (unsafe, "UNSAFE_KEY_LOCATION")):
                with self.subTest(code=expected), patch.dict(os.environ, {"RIGLOCK_HMAC_KEY_FILE": str(key)}):
                    with self.assertRaises(DispatchError) as ctx:
                        apply_configuration(host="generic", target_dir=repo, solved=solve_tiers([]))
                    self.assertEqual(ctx.exception.code, expected)
                    checks = run_doctor(repo_root=repo)["checks"]
                    self.assertEqual(next(c for c in checks if c["name"] == "hmac_key")["status"], "fail")
                    with self.assertRaises(git_gate.GateError):
                        git_gate.coordinator_hmac_key(repo, create=True)
                    self.assertFalse((repo / ".riglock").exists())
                    self.assertFalse((repo / "AGENTS.md").exists())
                    self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())
            self.assertEqual(invalid.read_bytes(), b"invalid-key")
            self.assertFalse(unsafe.parent.exists())

    def test_manifest_json_valid_with_quotes_and_non_ascii_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "测试路径_non_ascii"
            solved = solve_tiers(["anthropic", "openai"])
            res = install_host_adapter(
                "generic",
                target,
                solved,
                bot_name='Bot "Quoted" \\ Name',
                user_language='English "Strict"',
            )
            manifest = Path(res["manifest_path"])
            self.assertTrue(manifest.is_file())
            parsed = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(parsed["host"], "generic")
            self.assertEqual(parsed["bot_name"], 'Bot "Quoted" \\ Name')
            self.assertEqual(parsed["language_mandate"]["user_facing"], 'English "Strict"')

    def test_reconfigure_preserves_host_cost_profile_language_and_providers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_base:
            repo = Path(tmp_base) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
            key_file = Path(tmp_base) / "secrets" / "hmac.key"

            with patch.dict(os.environ, {"RIGLOCK_HMAC_KEY_FILE": str(key_file)}, clear=False):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = cli_main([
                        "init",
                        "--yes",
                        "--preset",
                        "dual",
                        "--host",
                        "cursor",
                        "--cost-profile",
                        "lean",
                        "--user-language",
                        "Chinese (zh-CN)",
                        "--target-dir",
                        str(repo),
                        "--json",
                    ])
                self.assertEqual(rc, 0)

                defaults = resolve_wizard_defaults(reconfigure=True, target_dir=str(repo))
                self.assertEqual(defaults["host"], "cursor")
                self.assertEqual(defaults["cost_profile"], "lean")
                self.assertEqual(defaults["user_language"], "Chinese (zh-CN)")
                self.assertEqual(len(defaults["providers"]), 2)

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc2 = cli_main([
                        "reconfigure",
                        "--yes",
                        "--target-dir",
                        str(repo),
                        "--json",
                    ])
                self.assertEqual(rc2, 0)
                reconf_out = json.loads(buf.getvalue())
                self.assertEqual(reconf_out["host"], "cursor")
                self.assertEqual(reconf_out["solved"]["cost_profile"], "lean")
                self.assertEqual(reconf_out["user_language"], "Chinese (zh-CN)")

    def test_post_install_doctor_fail_propagates_nonzero_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ws"
            target.mkdir()
            failing_doctor = {
                "status": "fail",
                "spine_backend": "python",
                "checks": [{"name": "git", "status": "fail", "detail": "git missing"}],
                "fix_hints": ["Install Git"],
            }
            with patch("riglock.wizard.run_doctor", return_value=failing_doctor):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main([
                        "init",
                        "--yes",
                        "--dry-run",
                        "--host",
                        "generic",
                        "--target-dir",
                        str(target),
                        "--json",
                    ])
                self.assertEqual(rc, 1)

    def test_node_cli_parity_theme_validation_utf8_and_doctor_exit(self) -> None:
        node_bin = shutil.which("node")
        dist_entry = REPO_ROOT / "dist" / "index.js"
        if not node_bin or not dist_entry.is_file():
            return

        # Invalid --theme must exit 2
        bad_theme = subprocess.run(
            [node_bin, str(REPO_ROOT / "bin" / "riglock.js"), "--theme", "bogus"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_theme.returncode, 2)

        for args in (["doctor", "--bogus"], ["upgrade", "--host", "bogus"], ["demo", "--bogus"],
                     ["init", "--yes", "--bogus"], ["reconfigure", "--yes", "--bogus"]):
            with self.subTest(args=args):
                node = subprocess.run([node_bin, str(REPO_ROOT / "bin" / "riglock.js"), *args], cwd=REPO_ROOT,
                                      capture_output=True, encoding="utf-8", errors="replace")
                self.assertEqual(node.returncode, 2, node.stderr)
                self.assertEqual(node.stdout, "")
                if args[0] in ("doctor", "upgrade", "demo"):
                    python = subprocess.run([sys.executable, "-B", "-m", "riglock", *args], cwd=REPO_ROOT,
                                            capture_output=True, encoding="utf-8", errors="replace")
                    self.assertEqual(node.stderr, python.stderr)

        with tempfile.TemporaryDirectory() as tmp_base:
            non_ascii = Path(tmp_base) / "项目_utf8_repo"
            non_ascii.mkdir()
            subprocess.run(["git", "init"], cwd=str(non_ascii), check=True, capture_output=True)
            key_file = Path(tmp_base) / "secrets" / "hmac.key"
            env = {**os.environ, "RIGLOCK_HMAC_KEY_FILE": str(key_file)}

            init_proc = subprocess.run(
                [
                    node_bin,
                    str(REPO_ROOT / "bin" / "riglock.js"),
                    "init",
                    "--yes",
                    "--preset",
                    "dual",
                    "--host",
                    "generic",
                    "--cost-profile",
                    "lean",
                    "--user-language",
                    "Chinese (zh-CN)",
                    "--target-dir",
                    str(non_ascii),
                    "--no-color",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(init_proc.returncode, 0, init_proc.stderr)
            self.assertTrue((non_ascii / ".riglock" / "manifest.json").is_file())

            # Node reconfigure preserves host, cost_profile, and language from Python defaults
            reconf_proc = subprocess.run(
                [
                    node_bin,
                    str(REPO_ROOT / "bin" / "riglock.js"),
                    "reconfigure",
                    "--yes",
                    "--dry-run",
                    "--target-dir",
                    str(non_ascii),
                    "--no-color",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(reconf_proc.returncode, 0, reconf_proc.stderr)
            self.assertIn("Host: generic", reconf_proc.stdout)
            self.assertIn("Language: Chinese (zh-CN)", reconf_proc.stdout)
            self.assertIn("Cost: lean", reconf_proc.stdout)
            self.assertIn("[dry-run] No target configuration files modified", reconf_proc.stdout)

            # Doctor fail propagates non-zero exit through Node CLI
            bad_doc = subprocess.run(
                [
                    node_bin,
                    str(REPO_ROOT / "bin" / "riglock.js"),
                    "doctor",
                    "--repo",
                    str(non_ascii),
                    "--hmac-key-file",
                    str(non_ascii / "bad.key"),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_doc.returncode, 1)

    def test_full_lifecycle_init_doctor_reconfigure_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_base:
            repo = Path(tmp_base) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)

            key_file = Path(tmp_base) / "secrets" / "hmac.key"
            old_env = os.environ.get("RIGLOCK_HMAC_KEY_FILE")
            os.environ["RIGLOCK_HMAC_KEY_FILE"] = str(key_file)
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main([
                        "init",
                        "--yes",
                        "--preset",
                        "dual",
                        "--host",
                        "orca",
                        "--target-dir",
                        str(repo),
                        "--no-color",
                    ])
                self.assertEqual(rc, 0)
                self.assertTrue((repo / "SOUL.md").is_file())
                self.assertTrue((repo / "dept" / "CHARTER.md").is_file())
                self.assertTrue((repo / "dept" / "manifest.json").is_file())
                # Default --yes mode is hook-free (zero Git hooks touched).
                self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())
                self.assertTrue(key_file.is_file())

                doc = run_doctor(repo_root=repo, manifest_path=repo / "dept" / "manifest.json", key_file=key_file)
                self.assertEqual(doc["status"], "ok", f"Doctor checks: {doc['checks']}")
                hook_chk = next(c for c in doc["checks"] if c["name"] == "git_hook")
                self.assertEqual(hook_chk["status"], "ok")
                self.assertIn("Hook-free mode", hook_chk["detail"])

                # Opt-in --with-hook installs the chained pre-commit hook.
                buf_hook = io.StringIO()
                with contextlib.redirect_stdout(buf_hook):
                    rc_hook = cli_main([
                        "init",
                        "--yes",
                        "--with-hook",
                        "--preset",
                        "dual",
                        "--host",
                        "orca",
                        "--target-dir",
                        str(repo),
                        "--no-color",
                    ])
                self.assertEqual(rc_hook, 0)
                self.assertTrue((repo / ".git" / "hooks" / "pre-commit").is_file())

                buf_reconf = io.StringIO()
                with contextlib.redirect_stdout(buf_reconf):
                    rc2 = cli_main([
                        "reconfigure",
                        "--yes",
                        "--preset",
                        "single",
                        "--host",
                        "orca",
                        "--target-dir",
                        str(repo),
                        "--no-color",
                    ])
                self.assertEqual(rc2, 0)
                manifest = json.loads((repo / "dept" / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["solver_mode"], "single-vendor")

                uninst = run_uninstall(repo_root=repo, host="orca", target_root=repo)
                self.assertEqual(uninst["status"], "uninstalled")
                self.assertFalse((repo / "SOUL.md").exists())
                self.assertFalse((repo / ".git" / "hooks" / "pre-commit").exists())
            finally:
                if old_env is None:
                    os.environ.pop("RIGLOCK_HMAC_KEY_FILE", None)
                else:
                    os.environ["RIGLOCK_HMAC_KEY_FILE"] = old_env

    def test_riglock_check_alias_python_and_node(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(repo), check=True)
            (repo / "clean.py").write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "clean.py"], cwd=str(repo), check=True)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["check", "--repo", str(repo), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "pass")

            # Also verify Node CLI `riglock check` if dist/index.js is built.
            bin_js = Path(__file__).resolve().parents[1] / "bin" / "riglock.js"
            dist_js = Path(__file__).resolve().parents[1] / "dist" / "index.js"
            if bin_js.is_file() and dist_js.is_file() and shutil.which("node"):
                proc = subprocess.run(
                    ["node", str(bin_js), "check", "--repo", str(repo), "--format", "json"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                node_payload = json.loads(proc.stdout)
                self.assertEqual(node_payload["status"], "pass")


if __name__ == "__main__":
    unittest.main()
