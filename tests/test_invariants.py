"""Property-based and invariant regression tests for RigLock."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import subprocess
import tempfile
import unittest
from collections.abc import Iterator, Mapping
from pathlib import Path
from unittest.mock import patch

from riglock.adapters import (
    chain_pre_commit_hook,
    install_git_resources,
    install_host_adapter,
    load_owned_install_state,
    unchain_pre_commit_hook,
    uninstall_git_resources,
)
from riglock.detect import API_KEY_ENV_VARS, detect_api_keys, detect_environment
from riglock.dispatch import (
    DispatchError,
    assert_key_outside_repo,
    authorize_verification,
    ensure_hmac_key,
    verify_authorization_binding,
)
from riglock.harnesses import context_slice, git_gate
from riglock.models import collect_updates, model_identity
from riglock.solver import COST_PROFILES, TIERS, solve_tiers


class _ZeroReadEnv(Mapping[str, str]):
    """Mapping that forbids __getitem__ and .get() reads of secret values."""

    def __init__(self, data: dict[str, str]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> str:
        raise AssertionError(f"Secret value read via __getitem__({key!r})")

    def get(self, key: str, default: str | None = None) -> str | None:
        raise AssertionError(f"Secret value read via .get({key!r})")

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class TestRigLockInvariants(unittest.TestCase):
    def test_solver_order_independence_and_cold_start_properties(self) -> None:
        rng = random.Random(20261206)
        tokens = [
            "anthropic", "claude", "openai", "codex", "gpt", "gemini",
            "google", "antigravity", "deepseek", "pi", "xai", "grok",
            "openrouter", "unknown_vendor", "  OPENAI ", "",
        ]
        for _ in range(60):
            k = rng.randint(0, len(tokens))
            chosen = [rng.choice(tokens) for _ in range(k)]
            shuffled = list(chosen)
            rng.shuffle(shuffled)
            cost = rng.choice(COST_PROFILES)
            ext = rng.choice([None, True, False])

            r1 = solve_tiers(chosen, cost_profile=cost, enable_external_research=ext)
            r2 = solve_tiers(shuffled, cost_profile=cost, enable_external_research=ext)
            self.assertEqual(r1, r2)
            self.assertEqual(r1["deterministic_hash"], r2["deterministic_hash"])
            self.assertEqual(set(r1["tiers"].keys()), set(TIERS))

            contract = r1["isolation_contract"]
            self.assertTrue(contract["enforce_cold_start"])
            self.assertTrue(contract["require_distinct_dispatch_id"])

            eng = [p for p in r1["providers"] if p != "xai"]
            if not r1["providers"]:
                self.assertEqual(r1["mode"], "gate-only")
                self.assertFalse(contract["cross_vendor_verification"])
                self.assertTrue(all(not t["enabled"] for t in r1["tiers"].values()))
            elif len(eng) <= 1:
                self.assertEqual(r1["mode"], "single-vendor")
                self.assertFalse(contract["cross_vendor_verification"])
            else:
                self.assertTrue(contract["cross_vendor_verification"])
                self.assertNotEqual(
                    r1["tiers"]["TIER_BUILD"]["provider"],
                    r1["tiers"]["TIER_VERIFY"]["provider"],
                )

    def test_detect_api_keys_zero_getitem_across_random_envs(self) -> None:
        rng = random.Random(20261207)
        for trial in range(50):
            raw: dict[str, str] = {}
            expected: dict[str, bool] = {}
            for var in API_KEY_ENV_VARS:
                present = rng.choice([True, False])
                expected[var] = present
                if present:
                    raw[var] = "" if rng.random() < 0.25 else f"sk-secret-{trial}-{rng.randint(1000, 9999)}"
            for extra in range(rng.randint(0, 5)):
                raw[f"RANDOM_VAR_{extra}"] = f"unrelated-{rng.randint(100, 999)}"

            trap = _ZeroReadEnv(raw)
            self.assertEqual(detect_api_keys(env=trap), expected)
            env_report = detect_environment(env=trap)
            dumped = json.dumps(env_report)
            for val in raw.values():
                if val:
                    self.assertNotIn(val, dumped)

    def test_models_semver_monotonicity_cross_family_effort_and_clock_skew(self) -> None:
        rng = random.Random(20261208)
        for _ in range(55):
            major = rng.randint(1, 9)
            minor = rng.randint(0, 15)
            bump = rng.randint(1, 5)
            effort = rng.choice(["low", "medium", "high"])
            other_effort = "low" if effort != "low" else "high"
            use_dash = rng.random() < 0.3

            cur_ver = f"{major}-{minor}" if use_dash else f"{major}.{minor}"
            higher_ver = f"{major}.{minor + bump}"
            equal_zero_ver = f"{major}.{minor}.0"
            lower_ver = f"{major - 1}.{minor + 9}" if major > 1 else f"{major}.{max(0, minor - 1)}"

            current_id = f"claude-sonnet-{cur_ver}"
            higher_id = f"claude-sonnet-{higher_ver}"
            equal_zero_id = f"claude-sonnet-{equal_zero_ver}"
            lower_id = f"claude-sonnet-{lower_ver}"
            cross_family_id = f"claude-opus-{major + 2}.0"
            wrong_effort_id = f"claude-sonnet-{major + 3}.0"

            self.assertEqual(model_identity(equal_zero_id)[2], model_identity(current_id)[2])

            manifest = {
                "model_tiers": {
                    "TIER_BUILD": {
                        "provider": "anthropic",
                        "agent": "claude",
                        "model": current_id,
                        "effort": effort,
                        "enabled": True,
                    }
                }
            }
            with tempfile.TemporaryDirectory() as tmp:
                cat_path = Path(tmp) / "catalog.json"
                cat_path.write_text(
                    json.dumps({
                        "providers": {
                            "anthropic": [
                                {"id": lower_id, "efforts": [effort]},
                                {"id": equal_zero_id, "efforts": [effort]},
                                {"id": cross_family_id, "efforts": [effort]},
                                {"id": wrong_effort_id, "efforts": [other_effort]},
                                {"id": higher_id, "efforts": [effort, other_effort]},
                            ]
                        }
                    }),
                    encoding="utf-8",
                )
                opts = argparse.Namespace(
                    offline=True, no_cache=True, catalog=str(cat_path),
                    catalog_url=None, ttl_hours=24.0,
                )
                updates = collect_updates(manifest, opts)
                self.assertEqual(len(updates), 1)
                self.assertEqual(updates[0]["new"], higher_id)
                self.assertEqual(updates[0]["effort"], effort)

        # Clock-skew & invalid timestamp cache expiry invariants
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "cache"
            manifest = {
                "model_tiers": {
                    "TIER_BUILD": {
                        "provider": "anthropic", "agent": "claude",
                        "model": "claude-sonnet-5.5", "effort": "medium", "enabled": True,
                    }
                }
            }
            url = "https://example.invalid/catalog.json"
            cache_key = f"url:v2:{url}:['[\"anthropic\", \"claude\"]']"
            cache_file = state_dir / f"{hashlib.sha256(cache_key.encode('utf-8')).hexdigest()}.json"
            state_dir.mkdir(parents=True, exist_ok=True)
            opts = argparse.Namespace(
                offline=False, no_cache=False, catalog=None,
                catalog_url=url, ttl_hours=24.0,
            )
            now = 500_000.0
            for bad_ts in (now + 60.0, now - 25 * 3600.0, True, False, float("nan")):
                cache_file.write_text(
                    json.dumps({"checked_at": bad_ts, "data": {'["anthropic", "claude"]': ["claude-sonnet-5.9"]}}),
                    encoding="utf-8",
                )
                with (
                    patch("riglock.models._state_dir", return_value=state_dir),
                    patch("riglock.models.shutil.which", return_value=None),
                    patch("riglock.models.time.time", return_value=now),
                    patch("riglock.models._fetch_catalog", return_value={"providers": {"anthropic": ["claude-sonnet-5.6"]}}) as fetch,
                ):
                    updates = collect_updates(manifest, opts)
                    self.assertEqual(fetch.call_count, 1)
                    self.assertEqual([u["new"] for u in updates], ["claude-sonnet-5.6"])

    def test_dispatch_containment_and_anti_self_approval_invariants(self) -> None:
        rng = random.Random(20261209)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(repo), check=True)
            (repo / "README.md").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

            key_file = base / "secrets" / "hmac.key"
            ensure_hmac_key(key_file, repo_root=repo)

            for unsafe in (
                repo / "hmac.key",
                repo / ".git" / "hmac.key",
                repo / ".project" / "03_EVIDENCE" / "active" / "hmac.key",
            ):
                with self.assertRaises(DispatchError) as ctx:
                    assert_key_outside_repo(unsafe, repo_root=repo)
                self.assertEqual(ctx.exception.code, "UNSAFE_KEY_LOCATION")

            for i in range(30):
                same_id = f"disp_{i}_{rng.randint(100, 999)}"
                with self.assertRaises(DispatchError) as ctx:
                    authorize_verification(
                        task_id=f"t_{i}",
                        author_dispatch_id=same_id,
                        verifier_dispatch_id=f" {same_id} ",
                        verdict="PASS",
                        commit_sha="a" * 40,
                        key_file=key_file,
                        repo_root=repo,
                    )
                self.assertEqual(ctx.exception.code, "VERDICT_SELF_APPROVAL")

                fail_binding = authorize_verification(
                    task_id=f"t_{i}",
                    author_dispatch_id=f"{same_id}_a",
                    verifier_dispatch_id=f"{same_id}_v",
                    verdict="FAIL",
                    commit_sha="b" * 40,
                    key_file=key_file,
                    repo_root=repo,
                )
                self.assertTrue(verify_authorization_binding(fail_binding, key_file=key_file, repo_root=repo))
                # Tampering approved bool without altering signed payload must be rejected.
                tampered_approved = dict(fail_binding, approved=True)
                self.assertFalse(verify_authorization_binding(tampered_approved, key_file=key_file, repo_root=repo))
                self.assertFalse(verify_authorization_binding({"author_dispatch_id": None, "verifier_dispatch_id": "v"}))

    def test_hook_chaining_byte_exact_idempotence_and_corrupt_state_recovery(self) -> None:
        rng = random.Random(20261210)
        samples = [
            b"#!/bin/sh\necho custom\nexit 0\n",
            b"#!/usr/bin/env python3\r\nimport sys\r\nsys.exit(0)\r\n",
            b"#!/bin/sh\n# trailing bytes " + bytes(range(65, 91)) + b"\n",
        ]
        for idx, payload in enumerate(samples):
            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / f"r_{idx}_{rng.randint(1, 99)}"
                repo.mkdir()
                subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
                hook = repo / ".git" / "hooks" / "pre-commit"
                hook.parent.mkdir(parents=True, exist_ok=True)
                hook.write_bytes(payload)
                os.chmod(hook, 0o755)

                chain_pre_commit_hook(repo)
                chain_pre_commit_hook(repo)  # idempotent re-chain
                unchain_pre_commit_hook(repo)
                self.assertEqual(hook.read_bytes(), payload)
                # Second unchain when no riglock block exists must be a no-op.
                res2 = unchain_pre_commit_hook(repo)
                self.assertEqual(res2["action"], "no_riglock_block")
                self.assertEqual(hook.read_bytes(), payload)

        # Corrupted/empty shared owners & corrupted RISK_POLICY recovery
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "corrupt"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            registry = repo / ".git" / "riglock-shared-owners.json"
            for bad_json in ("", "{not-json", "[]"):
                registry.write_text(bad_json, encoding="utf-8")
                hook_res, exc_res = install_git_resources(repo, install_hook=False)
                self.assertIsNone(hook_res)
                self.assertIn(exc_res["action"], ("added", "already_present"))
                uninstall_git_resources(repo)

            # Empty/invalid install-state.json should never crash load_owned_install_state
            install_host_adapter("generic", repo, solve_tiers([]))
            state_file = repo / ".riglock" / "install-state.json"
            state_file.write_text("{bad", encoding="utf-8")
            self.assertEqual(load_owned_install_state(state_file, repo.resolve()), {})

            # Corrupted RISK_POLICY.json in staged check fails closed with POLICY_INVALID GateError
            (repo / ".project").mkdir(exist_ok=True)
            (repo / ".project" / "RISK_POLICY.json").write_text("{corrupt", encoding="utf-8")
            (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "ok.py"], cwd=str(repo), check=True)
            with self.assertRaises(git_gate.GateError) as ctx:
                git_gate.cmd_pre_commit_check(argparse.Namespace(repo=str(repo), format="json"))
            self.assertEqual(ctx.exception.violations[0]["rule_id"], "POLICY_INVALID")

    def test_context_slice_prioritizes_reverse_callers_within_max_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".project").mkdir()
            (repo / "core.py").write_text(
                "def target_fn(x: int) -> int:\n"
                + "".join(f"    y_{i} = x + {i}\n" for i in range(60))
                + "    return y_59\n",
                encoding="utf-8",
            )
            (repo / "caller_mod.py").write_text(
                "from core import target_fn\n\ndef run() -> int:\n    return target_fn(1)\n",
                encoding="utf-8",
            )
            (repo / ".project" / "FEATURE_MAP.json").write_text(
                json.dumps({
                    "version": 1,
                    "features": {
                        "core_feat": {
                            "summary": "Core calc",
                            "risk_tier": "high",
                            "owned_files": ["core.py"],
                            "entrypoints": ["core.py:target_fn"],
                        }
                    },
                }),
                encoding="utf-8",
            )
            rendered = context_slice.build_feature_slice(repo, "core_feat", max_lines=25)
            lines = rendered.splitlines()
            self.assertLessEqual(len(lines), 25)
            self.assertIn("## Reverse Callers (0-Token AST Scan)", rendered)
            self.assertIn("caller_mod.py", rendered)


if __name__ == "__main__":
    unittest.main()
