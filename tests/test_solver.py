"""Tests for riglock.solver."""

from __future__ import annotations

import unittest

from riglock.solver import TIERS, solve_tiers


class TestSolver(unittest.TestCase):
    def test_zero_providers_gate_only(self) -> None:
        res = solve_tiers([])
        self.assertEqual(res["mode"], "gate-only")
        self.assertEqual(set(res["tiers"].keys()), set(TIERS))
        for tier in TIERS:
            self.assertFalse(res["tiers"][tier]["enabled"])
        self.assertTrue(res["isolation_contract"]["require_distinct_dispatch_id"])
        self.assertFalse(res["isolation_contract"]["cross_vendor_verification"])

    def test_single_provider_folding_preserves_cold_start(self) -> None:
        res = solve_tiers(["anthropic"])
        self.assertEqual(res["mode"], "single-vendor")
        self.assertTrue(res["tiers"]["TIER_BUILD"]["enabled"])
        self.assertTrue(res["tiers"]["TIER_VERIFY"]["enabled"])
        self.assertEqual(res["tiers"]["TIER_BUILD"]["provider"], "anthropic")
        self.assertEqual(res["tiers"]["TIER_VERIFY"]["provider"], "anthropic")
        self.assertIn("TIER_RESEARCH_EXTERNAL", res["pruned_modules"])
        self.assertFalse(res["tiers"]["TIER_RESEARCH_EXTERNAL"]["enabled"])
        self.assertTrue(res["isolation_contract"]["enforce_cold_start"])
        self.assertTrue(res["isolation_contract"]["require_distinct_dispatch_id"])
        self.assertFalse(res["isolation_contract"]["cross_vendor_verification"])

    def test_dual_vendor_cross_provider_verification(self) -> None:
        res = solve_tiers(["claude", "codex"])
        self.assertEqual(res["mode"], "dual-vendor")
        self.assertNotEqual(
            res["tiers"]["TIER_BUILD"]["provider"],
            res["tiers"]["TIER_VERIFY"]["provider"],
        )
        self.assertTrue(res["isolation_contract"]["cross_vendor_verification"])
        self.assertIn("TIER_RESEARCH_EXTERNAL", res["pruned_modules"])

    def test_full_heterogeneous_with_xai_and_cost_profiles(self) -> None:
        balanced = solve_tiers(["anthropic", "openai", "gemini", "deepseek", "xai"], cost_profile="balanced")
        self.assertEqual(balanced["mode"], "full-heterogeneous")
        self.assertEqual(balanced["pruned_modules"], [])
        self.assertTrue(balanced["tiers"]["TIER_RESEARCH_EXTERNAL"]["enabled"])
        self.assertEqual(balanced["tiers"]["TIER_RESEARCH_EXTERNAL"]["provider"], "xai")
        self.assertTrue(balanced["tiers"]["TIER_BUILD"]["alternatives"])

        lean = solve_tiers(["anthropic", "openai", "gemini", "deepseek", "xai"], cost_profile="lean")
        self.assertNotEqual(lean["deterministic_hash"], balanced["deterministic_hash"])
        self.assertEqual(lean["tiers"]["TIER_BUILD"]["model"], "claude-haiku-4-5")

    def test_determinism_independent_of_input_order(self) -> None:
        a = solve_tiers(["openai", "anthropic", "deepseek"])
        b = solve_tiers(["deepseek", "openai", "anthropic"])
        self.assertEqual(a["deterministic_hash"], b["deterministic_hash"])


if __name__ == "__main__":
    unittest.main()
