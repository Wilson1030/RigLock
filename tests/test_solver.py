"""Tests for riglock.solver."""

from __future__ import annotations

import unittest

from riglock.solver import COST_PROFILES, SLOT_RANK, TIER_SLOT_TABLES, TIERS, solve_tiers

# Weakest -> strongest model order per provider, independent of the solver slot tables.
MODEL_STRENGTH: dict[str, tuple[str, ...]] = {
    "anthropic": ("claude-haiku-5.5", "claude-sonnet-5.5", "claude-opus-5.5"),
    "openai": ("gpt-6.2-sol",),
    "gemini": ("gemini-4-flash", "gemini-4-hydrogen", "gemini-helium", "gemini-4-neon"),
    "deepseek": ("deepseek/deepseek-flash", "deepseek/deepseek-reasoner"),
    "openrouter": ("openrouter/auto-fast", "openrouter/auto"),
    "xai": ("grok-4.7",),
}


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
        self.assertEqual(res["tiers"]["TIER_CORE"]["model"], "claude-opus-5.5")  # CHANGED
        self.assertEqual(res["tiers"]["TIER_BUILD_LIGHT"]["model"], "claude-haiku-5.5")  # CHANGED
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
        self.assertEqual(res["tiers"]["TIER_BUILD"]["model"], "claude-sonnet-5.5")  # CHANGED
        self.assertEqual(res["tiers"]["TIER_VERIFY"]["model"], "gpt-6.2-sol")  # CHANGED
        self.assertEqual(res["tiers"]["TIER_VERIFY"]["alternatives"], [])  # CHANGED

    def test_full_heterogeneous_with_xai_and_cost_profiles(self) -> None:
        balanced = solve_tiers(["anthropic", "openai", "gemini", "deepseek", "xai"], cost_profile="balanced")
        self.assertEqual(balanced["mode"], "full-heterogeneous")
        self.assertEqual(balanced["pruned_modules"], [])
        self.assertTrue(balanced["tiers"]["TIER_RESEARCH_EXTERNAL"]["enabled"])
        self.assertEqual(balanced["tiers"]["TIER_RESEARCH_EXTERNAL"]["provider"], "xai")
        self.assertEqual(balanced["tiers"]["TIER_RESEARCH_EXTERNAL"]["model"], "grok-4.7")  # CHANGED
        self.assertEqual(balanced["tiers"]["TIER_ORCHESTRATE"]["model"], "gemini-4-neon")  # CHANGED
        self.assertEqual(balanced["tiers"]["TIER_RECON"]["model"], "deepseek/deepseek-flash")  # CHANGED
        self.assertTrue(balanced["tiers"]["TIER_BUILD"]["alternatives"])

        lean = solve_tiers(["anthropic", "openai", "gemini", "deepseek", "xai"], cost_profile="lean")
        self.assertNotEqual(lean["deterministic_hash"], balanced["deterministic_hash"])
        self.assertEqual(lean["tiers"]["TIER_BUILD"]["model"], "gemini-4-flash")

    def test_owner_four_provider_stack_matches_proven_defaults(self) -> None:
        tiers = solve_tiers(["openai", "gemini", "deepseek", "xai"], cost_profile="balanced")["tiers"]
        self.assertEqual(tiers["TIER_ORCHESTRATE"]["model"], "gemini-4-neon")
        self.assertEqual(tiers["TIER_ORCHESTRATE"]["effort"], "medium")
        self.assertEqual(tiers["TIER_BUILD"]["model"], "gemini-helium")  # CHANGED
        self.assertEqual(tiers["TIER_BUILD"]["effort"], "medium")
        self.assertEqual(tiers["TIER_CORE"]["model"], "gemini-helium")  # CHANGED
        self.assertEqual(tiers["TIER_CORE"]["effort"], "high")
        self.assertIn("gemini-4-hydrogen", tiers["TIER_BUILD"]["alternatives"])  # CHANGED
        self.assertIn("gemini-4-hydrogen", tiers["TIER_CORE"]["alternatives"])  # CHANGED
        self.assertEqual(tiers["TIER_VERIFY"]["model"], "gpt-6.2-sol")
        self.assertEqual(tiers["TIER_VERIFY"]["effort"], "medium")
        self.assertEqual(tiers["TIER_AUDIT"]["model"], "gpt-6.2-sol")
        self.assertEqual(tiers["TIER_AUDIT"]["effort"], "high")
        self.assertEqual(tiers["TIER_RECON"]["model"], "deepseek/deepseek-flash")
        self.assertEqual(tiers["TIER_BUILD_LIGHT"]["model"], "deepseek/deepseek-flash")
        self.assertEqual(tiers["TIER_RESEARCH_EXTERNAL"]["model"], "grok-4.7")

    def test_gemini_and_pi_single_vendor_roles(self) -> None:  # CHANGED
        gemini = solve_tiers(["antigravity"])["tiers"]
        self.assertEqual(gemini["TIER_ORCHESTRATE"]["model"], "gemini-4-neon")
        self.assertEqual(gemini["TIER_BUILD"]["model"], "gemini-helium")  # CHANGED
        self.assertEqual(gemini["TIER_CORE"]["model"], "gemini-helium")  # CHANGED
        self.assertEqual(gemini["TIER_BUILD_LIGHT"]["model"], "gemini-4-flash")
        self.assertEqual(gemini["TIER_VERIFY"]["model"], "gemini-4-hydrogen")  # CHANGED
        self.assertEqual(gemini["TIER_AUDIT"]["model"], "gemini-4-neon")  # CHANGED
        self.assertEqual(gemini["TIER_BUILD"]["alternatives"], ["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-flash"])  # CHANGED
        self.assertEqual(gemini["TIER_CORE"]["alternatives"], ["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-flash"])  # CHANGED
        self.assertEqual(solve_tiers(["gemini"], cost_profile="lean")["tiers"]["TIER_ORCHESTRATE"]["model"],
                         "gemini-4-flash")
        self.assertEqual(solve_tiers(["gemini"], cost_profile="lean")["tiers"]["TIER_BUILD"]["model"],
                         "gemini-4-flash")  # CHANGED
        full = solve_tiers(["gemini"], cost_profile="full")["tiers"]
        self.assertEqual(full["TIER_BUILD"]["model"], "gemini-helium")
        self.assertEqual(full["TIER_CORE"]["model"], "gemini-4-neon")
        self.assertEqual(solve_tiers(["gemini"], cost_profile="lean")["tiers"]["TIER_AUDIT"]["model"],
                         "gemini-4-hydrogen")  # CHANGED
        self.assertEqual(solve_tiers(["gemini"], enable_external_research=True)["tiers"]["TIER_RESEARCH_EXTERNAL"]["model"],
                         "gemini-4-hydrogen")  # CHANGED

        deepseek = solve_tiers(["pi"])["tiers"]
        self.assertEqual(deepseek["TIER_RECON"]["model"], "deepseek/deepseek-flash")
        self.assertEqual(deepseek["TIER_BUILD_LIGHT"]["model"], "deepseek/deepseek-flash")
        self.assertEqual(deepseek["TIER_BUILD"]["model"], "deepseek/deepseek-reasoner")
        self.assertEqual(deepseek["TIER_CORE"]["model"], "deepseek/deepseek-reasoner")

    def test_build_core_ordering_across_providers_and_profiles(self) -> None:
        build_idx, core_idx = TIERS.index("TIER_BUILD"), TIERS.index("TIER_CORE")
        for provider, profiles in TIER_SLOT_TABLES.items():
            self.assertEqual(set(profiles), set(COST_PROFILES))
            for profile, slots in profiles.items():
                with self.subTest(provider=provider, cost_profile=profile):
                    self.assertEqual(len(slots), len(TIERS))
                    self.assertLessEqual(SLOT_RANK[slots[build_idx]], SLOT_RANK[slots[core_idx]])
        for provider, strength in MODEL_STRENGTH.items():
            rank = {model: idx for idx, model in enumerate(strength)}
            for cost_profile in COST_PROFILES:
                with self.subTest(provider=provider, cost_profile=cost_profile):
                    tiers = solve_tiers([provider], cost_profile=cost_profile)["tiers"]
                    build = tiers["TIER_BUILD"]["model"]
                    core = tiers["TIER_CORE"]["model"]
                    self.assertIn(build, rank)
                    self.assertIn(core, rank)
                    self.assertLessEqual(rank[build], rank[core], f"{build} is heavier than {core}")

    def test_single_model_providers_report_no_cost_profile_effect(self) -> None:
        for provider in ("openai", "xai"):
            balanced = solve_tiers([provider])["tiers"]
            balanced_models = {tier: spec["model"] for tier, spec in balanced.items()}
            for cost_profile in COST_PROFILES:
                with self.subTest(provider=provider, cost_profile=cost_profile):
                    res = solve_tiers([provider], cost_profile=cost_profile)
                    self.assertEqual(res["cost_profile_effect"], "none")
                    self.assertEqual({tier: spec["model"] for tier, spec in res["tiers"].items()}, balanced_models)
                    self.assertFalse(
                        any("downgrad" in note or "escalat" in note for note in res["tradeoffs"])
                    )

    def test_cost_profile_effect_applied_only_when_models_change(self) -> None:
        gemini_full = solve_tiers(["gemini"], cost_profile="full")
        self.assertEqual(gemini_full["cost_profile_effect"], "applied")
        self.assertTrue(any("escalated" in note for note in gemini_full["tradeoffs"]))
        self.assertEqual(solve_tiers(["gemini"], cost_profile="lean")["cost_profile_effect"], "applied")
        self.assertEqual(solve_tiers([], cost_profile="full")["cost_profile_effect"], "none")

    def test_output_keeps_backward_compatible_keys(self) -> None:
        res = solve_tiers(["anthropic", "openai"])
        for key in ("mode", "cost_profile", "cost_profile_effect", "providers", "tiers",
                    "pruned_modules", "isolation_contract", "tradeoffs", "deterministic_hash"):
            self.assertIn(key, res)

    def test_determinism_independent_of_input_order(self) -> None:
        a = solve_tiers(["openai", "anthropic", "deepseek"])
        b = solve_tiers(["deepseek", "openai", "anthropic"])
        self.assertEqual(a["deterministic_hash"], b["deterministic_hash"])


if __name__ == "__main__":
    unittest.main()
