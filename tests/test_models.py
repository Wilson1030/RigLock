"""Verify model discovery, explicit approval, and Python/Node command parity."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from riglock.cli import main
from riglock.models import _fetch_catalog, _is_public_address, _probe, _resolves_only_to_public, model_identity
from riglock.solver import solve_tiers

REPO = Path(__file__).resolve().parents[1]


class TestModels(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.workspace = self.root / "example"
        self.workspace.mkdir()
        state = self.workspace / ".riglock"
        state.mkdir()
        self.manifest = state / "manifest.json"
        self.catalog = self.root / "catalog.json"
        plan = solve_tiers(["openai"])
        config = {"host": "generic", "solver_mode": plan["mode"], "model_tiers": plan["tiers"], "extra": True}
        self.manifest.write_text(json.dumps(config), encoding="utf-8")
        self.before = self.manifest.read_bytes()
        self.catalog.write_text(json.dumps({"providers": {"openai": [
            {"id": "gpt-6.3-sol", "efforts": ["medium"]},
            {"id": "gpt-6.10-sol", "efforts": ["high"]},
            "gpt-7-opus",
        ]}}), encoding="utf-8")
        local = self.root / "state"
        environment = patch.dict(os.environ, {
            "CODEX_HOME": str(self.root / "codex"), "LOCALAPPDATA": str(local),
            "XDG_CACHE_HOME": str(local), "RIGLOCK_HMAC_KEY_FILE": str(self.root / "coordinator.key"),
            "RIGLOCK_HOME": str(self.root / "riglock_home"), "RIGLOCK_NO_UPDATE_CHECK": "1",
        })
        environment.start()
        self.addCleanup(environment.stop)

    def command(self, *args: str) -> tuple[int, str, str]:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            status = main(args)
        return status, out.getvalue(), err.getvalue()

    def model_command(self, action: str, *args: str) -> tuple[int, str, str]:
        return self.command("models", action, "--manifest", str(self.manifest), *args)

    def test_same_family_semver_and_supported_effort(self) -> None:
        status, out, err = self.model_command("check", "--json", "--offline", "--catalog", str(self.catalog))
        updates = {item["tier"]: item for item in json.loads(out)["updates"]}
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(updates["TIER_VERIFY"], {
            "tier": "TIER_VERIFY", "provider": "openai", "old": "gpt-6.2-sol", "new": "gpt-6.3-sol", "effort": "medium",
        })
        self.assertEqual(updates["TIER_AUDIT"]["new"], "gpt-6.10-sol")
        self.assertEqual(self.manifest.read_bytes(), self.before)

    def test_haiku_never_updates_to_opus_or_other_provider(self) -> None:
        self.manifest.write_text(json.dumps({"model_tiers": {"TIER_RECON": {
            "provider": "anthropic", "agent": "claude", "model": "claude-haiku-5.5",
        }}}), encoding="utf-8")
        self.catalog.write_text(json.dumps({"providers": {
            "anthropic": ["claude-opus-5.5", "claude-opus-5.6"], "openai": ["claude-haiku-5.6"],
        }}), encoding="utf-8")
        status, out, _ = self.model_command("check", "--json", "--offline", "--catalog", str(self.catalog))
        self.assertEqual((status, json.loads(out)), (0, {"updates": []}))

    def test_offline_and_unreachable_public_catalog(self) -> None:
        with socket.socket() as sock, patch("riglock.models.shutil.which", return_value=None):
            sock.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{sock.getsockname()[1]}"
            with patch("riglock.models._fetch_catalog") as fetch:
                status, out, _ = self.model_command("check", "--json", "--offline", "--catalog-url", url)
                self.assertEqual((status, json.loads(out)), (0, {"updates": []}))
                fetch.assert_not_called()
            status, out, _ = self.model_command("check", "--json", "--no-cache", "--catalog-url", url)
            self.assertEqual((status, json.loads(out)), (0, {"updates": []}))

    def test_catalog_url_rejects_non_public_and_metadata_addresses(self) -> None:
        blocked = ("127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                   "224.0.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "ff02::1", "::ffff:127.0.0.1")
        for address in blocked:
            with self.subTest(address=address):
                self.assertFalse(_is_public_address(address))
                self.assertFalse(_resolves_only_to_public(address, 80))
        self.assertTrue(_is_public_address("93.184.216.34"))
        self.assertIsNone(_fetch_catalog("http://169.254.169.254/latest/meta-data/"))
        self.assertIsNone(_fetch_catalog("http://127.0.0.1:9/models"))

        mixed = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                 (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
        with patch("riglock.models.socket.getaddrinfo", return_value=mixed):
            self.assertFalse(_resolves_only_to_public("catalog.example", 443))
        with patch("riglock.models.socket.getaddrinfo", return_value=mixed[:1]):
            self.assertTrue(_resolves_only_to_public("catalog.example", 443))
        with patch("riglock.models.socket.getaddrinfo", side_effect=OSError("dns failure")):
            self.assertFalse(_resolves_only_to_public("catalog.example", 443))

    def test_cache_hit_expiry_and_no_cache(self) -> None:
        args = ("--json", "--catalog-url", "https://example.invalid/models")
        with (
            patch("riglock.models.shutil.which", return_value=None),
            patch("riglock.models._fetch_catalog") as fetch,
            patch("riglock.models.time.time", return_value=200_000.0) as now,
        ):
            fetch.return_value = {"openai": ["gpt-6.3-sol"]}
            self.assertIn("gpt-6.3-sol", self.model_command("check", *args)[1])
            fetch.return_value = {"openai": ["gpt-6.4-sol"]}
            now.return_value += 86_399
            self.assertIn("gpt-6.3-sol", self.model_command("check", *args)[1])
            fetch.assert_called_once()
            self.assertIn("gpt-6.4-sol", self.model_command("check", *args, "--no-cache")[1])
            now.return_value += 1
            self.assertIn("gpt-6.4-sol", self.model_command("check", *args)[1])
            self.assertEqual(fetch.call_count, 3)

    def test_configured_provider_probe_only_and_no_secret_values(self) -> None:
        with (
            patch("riglock.models.shutil.which", return_value="orca"),
            patch("riglock.models._probe", return_value={"codex": ["gpt-6.8-sol"]}) as probe,
        ):
            self.assertIn("gpt-6.8-sol", self.model_command("check", "--json", "--no-cache")[1])
            probe.assert_called_once_with("orca", "codex")
        output = subprocess.CompletedProcess("orca", 0, stdout=b'{"result":{"agent":"codex","models":["gpt-6.8-sol"]}}')
        with patch("riglock.models.subprocess.run", return_value=output) as run, patch.dict(
            os.environ, {"OPENAI_API_KEY": "example-only", "ANTHROPIC_API_KEY": "example-only"}
        ):
            self.assertEqual(_probe("orca", "codex"), {"codex": [{"id": "gpt-6.8-sol", "efforts": []}]})
            self.assertNotIn("OPENAI_API_KEY", run.call_args.kwargs["env"])
            self.assertNotIn("ANTHROPIC_API_KEY", run.call_args.kwargs["env"])
            self.assertGreaterEqual(run.call_args.kwargs["timeout"], 5.0)

    def test_unversioned_and_multi_version_model_upgrades(self) -> None:
        self.assertEqual(model_identity("gemini-helium"), ("", "gemini-helium", ()))
        self.assertEqual(model_identity("gemini-helium-2.1"), ("", "gemini-helium", (2, 1)))
        self.assertEqual(model_identity("gemini-4-hydrogen-2"), ("", "gemini-hydrogen", (4, 2)))
        cases = (
            ("gemini-helium", ("gemini-helium", "gemini-helium-2.1", "gemini-4-neon-9"), "gemini-helium-2.1"),
            ("gemini-4-hydrogen-2", ("gemini-4-hydrogen-2.1", "gemini-4-hydrogen-3", "gemini-4-neon-9"), "gemini-4-hydrogen-3"),
            ("gemini-helium-2.1", ("gemini-helium-2.2", "gemini-helium-3"), "gemini-helium-3"),
        )
        for current, candidates, expected in cases:
            with self.subTest(current=current):
                self.manifest.write_text(json.dumps({"model_tiers": {"TIER_BUILD": {
                    "provider": "gemini", "agent": "gemini", "model": current, "effort": "high"}}}), encoding="utf-8")
                self.catalog.write_text(json.dumps({"providers": {"gemini": [
                    {"id": candidate, "efforts": ["high"]} for candidate in candidates
                ]}}), encoding="utf-8")
                status, out, err = self.model_command("check", "--json", "--offline", "--catalog", str(self.catalog))
                self.assertEqual((status, err), (0, ""))
                self.assertEqual([u["new"] for u in json.loads(out)["updates"]], [expected])

    def test_failed_probe_and_fetch_are_not_cached(self) -> None:
        url = "https://example.invalid/models"
        with (
            patch("riglock.models.shutil.which", return_value="orca"),
            patch("riglock.models._probe", return_value=None) as probe,
            patch("riglock.models._fetch_catalog", return_value=None) as fetch,
            patch("riglock.models.time.time", return_value=300_000.0),
        ):
            for _ in range(2):
                status, out, _ = self.model_command("check", "--json", "--catalog-url", url)
                self.assertEqual((status, json.loads(out)), (0, {"updates": []}))
            self.assertEqual((probe.call_count, fetch.call_count), (2, 2))
        with (
            patch("riglock.models.shutil.which", return_value="orca"),
            patch("riglock.models._probe", return_value={"codex": []}) as probe,
            patch("riglock.models.time.time", return_value=300_000.0),
        ):
            for _ in range(2):
                self.model_command("check", "--json")
            self.assertEqual(probe.call_count, 1)

    def test_dry_run_reconfigure_writes_no_model_cache(self) -> None:
        with (
            patch("riglock.models.shutil.which", return_value="orca"),
            patch("riglock.models._probe", return_value={"codex": ["gpt-6.8-sol"]}) as probe,
        ):
            status, _, err = self.command("reconfigure", "--target-dir", str(self.workspace), "--yes", "--dry-run")
            self.assertEqual(status, 0, err)
            self.assertEqual(probe.call_count, 1)
        self.assertFalse((self.root / "state" / "riglock" / "models").exists())

    def test_startup_is_notice_only_without_approval(self) -> None:
        catalog = ("--offline", "--catalog", str(self.catalog))
        for args in (("doctor", "--manifest", str(self.manifest)), ("init", "--target-dir", str(self.workspace)),
                     ("reconfigure", "--target-dir", str(self.workspace), "--yes", "--dry-run"),
                     ("reconfigure", "--target-dir", str(self.workspace), "--yes", "--json")):
            with self.subTest(args=args):
                status, _, err = self.command(*args, *catalog)
                self.assertEqual(status, 0)
                self.assertIn("Update available:", err)
                self.assertEqual(self.manifest.read_bytes(), self.before)
        self.assertEqual(self.model_command("update", "--yes", *catalog)[0], 0)
        self.assertEqual(self.manifest.read_bytes(), self.before)
        self.assertEqual(self.model_command("update", "--yes", "--tiers", "TIER_VERIFY", *catalog)[0], 0)
        expected = json.loads(self.before)
        expected["model_tiers"]["TIER_VERIFY"]["model"] = "gpt-6.3-sol"
        self.assertEqual(json.loads(self.manifest.read_bytes()), expected)

    def test_interactive_default_skip_and_select(self) -> None:
        catalog = ("--offline", "--catalog", str(self.catalog))
        opts = ("doctor", "--manifest", str(self.manifest), *catalog)
        for replies in ([""], ["select", "TIER_VERIFY"]):
            with (
                patch.dict(os.environ, {"CI": "", "NO_COLOR": ""}),
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err,
                patch.object(out, "isatty", return_value=True), patch.object(err, "isatty", return_value=True),
                patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", side_effect=replies),
            ):
                self.assertEqual(main(opts), 0)
                self.assertIn("[Enter] Skip", err.getvalue())
                self.assertIn("medium preserved", err.getvalue())
            if replies == [""]:
                self.assertEqual(self.manifest.read_bytes(), self.before)
        self.assertEqual(json.loads(self.manifest.read_bytes())["model_tiers"]["TIER_VERIFY"]["model"], "gpt-6.3-sol")

    def test_node_check_startup_and_exit_code_parity(self) -> None:
        node = shutil.which("node")
        if not node or not (REPO / "dist" / "index.js").is_file():
            self.skipTest("Node CLI must be built first.")
        cli = [node, str(REPO / "bin" / "riglock.js")]
        catalog = ["--offline", "--catalog", str(self.catalog)]
        args = ["models", "check", "--json", *catalog]
        result = subprocess.run(cli + args, cwd=self.workspace, capture_output=True, encoding="utf-8", check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gpt-6.3-sol", result.stdout)
        wizard = subprocess.run(
            cli + ["reconfigure", "--yes", *catalog], cwd=self.workspace, capture_output=True, encoding="utf-8", check=False)
        self.assertEqual(wizard.returncode, 0, wizard.stderr)
        self.assertIn("Update available:", wizard.stderr)
        self.assertEqual(self.manifest.read_bytes(), self.before)
        invalid = subprocess.run(cli + args + ["--unknown"], cwd=self.workspace, capture_output=True, check=False)
        self.assertEqual(invalid.returncode, 2)
