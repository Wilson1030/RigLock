"""Deterministic Tier Degradation Solver for RigLock."""

from __future__ import annotations

import hashlib
import json
from typing import Any

TIERS: tuple[str, ...] = (
    "TIER_ORCHESTRATE",
    "TIER_RECON",
    "TIER_BUILD_LIGHT",
    "TIER_BUILD",
    "TIER_CORE",
    "TIER_VERIFY",
    "TIER_AUDIT",
    "TIER_RESEARCH_EXTERNAL",
)

TIER_ROLES: dict[str, str] = {  # // CHANGED: sent only for the selected role.
    "TIER_ORCHESTRATE": "Check ownership once per wave. Dispatch disjoint ready scopes and deliver verified results.",
    "TIER_RECON": "Resolve unmapped questions with paths, line ranges, tests and remaining gaps.",
    "TIER_BUILD_LIGHT": "Own bounded docs, config or formatting edits through validation and one repair.",
    "TIER_BUILD": "Read mapped ranges, callers and tests. Own one change through validation and one repair.",
    "TIER_CORE": "Implement shared schemas, APIs and complex core changes serially. Verify affected callers.",
    "TIER_VERIFY": "Start from AUDIT_INDEX.md when present. Independently validate the pinned diff and evidence.",
    "TIER_AUDIT": "Lock high-risk red tests. Investigate failed claims and rescue Strike-2. Require fresh review.",
    "TIER_RESEARCH_EXTERNAL": "Batch unresolved external questions. Reuse current primary sources in this task and cite gaps.",
}

PROVIDER_ALIASES: dict[str, str] = {
    "claude": "anthropic",
    "anthropic": "anthropic",
    "codex": "openai",
    "openai": "openai",
    "gpt": "openai",
    "gemini": "gemini",
    "google": "gemini",
    "antigravity": "gemini",
    "deepseek": "deepseek",
    "pi": "deepseek",
    "xai": "xai",
    "grok": "xai",
    "openrouter": "openrouter",
}

PROVIDER_PRIORITY: tuple[str, ...] = (
    "anthropic",
    "openai",
    "gemini",
    "deepseek",
    "openrouter",
    "xai",
)

PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "anthropic": {
        "agent": "claude",
        "strong": "claude-sonnet-5.5",
        "heavy": "claude-opus-5.5",
        "fast": "claude-haiku-5.5",
        "alternatives": ["claude-opus-5.5", "claude-sonnet-5.5", "claude-haiku-5.5"],
    },
    "openai": {
        "agent": "codex",
        "strong": "gpt-6.2-sol",
        "heavy": "gpt-6.2-sol",
        "fast": "gpt-6.2-sol",
        "alternatives": ["gpt-6.2-sol"],
    },
    "gemini": {
        "agent": "gemini",
        "strong": "gemini-4-hydrogen",
        "heavy": "gemini-4-neon",
        "fast": "gemini-4-flash",
        "coding": "gemini-helium",  # CHANGED
        "alternatives": ["gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "gemini-4-flash"],  # CHANGED
    },
    "deepseek": {
        "agent": "pi",
        "strong": "deepseek/deepseek-reasoner",
        "heavy": "deepseek/deepseek-reasoner",
        "fast": "deepseek/deepseek-flash",
        "alternatives": ["deepseek/deepseek-flash", "deepseek/deepseek-reasoner"],
    },
    "openrouter": {
        "agent": "opencode",
        "strong": "openrouter/auto",
        "heavy": "openrouter/auto",
        "fast": "openrouter/auto-fast",
        "alternatives": ["openrouter/auto", "openrouter/auto-fast"],
    },
    "xai": {
        "agent": "grok",
        "strong": "grok-4.7",
        "heavy": "grok-4.7",
        "fast": "grok-4.7",
        "alternatives": ["grok-4.7"],
    },
}

COST_PROFILES = ("lean", "balanced", "full")


def normalize_providers(providers: list[str] | tuple[str, ...]) -> list[str]:
    """Normalize provider names and preserve deterministic priority ordering."""
    seen: set[str] = set()
    normalized: list[str] = []
    for raw in providers:
        key = PROVIDER_ALIASES.get(raw.strip().lower(), raw.strip().lower())
        if key in PROVIDER_CATALOG and key not in seen:
            seen.add(key)
            normalized.append(key)
    rank = {p: idx for idx, p in enumerate(PROVIDER_PRIORITY)}
    normalized.sort(key=lambda p: rank.get(p, 999))
    return normalized


def _tier_entry(
    tier: str,
    provider: str | None,
    slot: str,
    effort: str,
    enabled: bool = True,
) -> dict[str, Any]:
    if not enabled or provider is None:
        return {
            "agent": None,
            "model": None,
            "effort": None,
            "provider": None,
            "role": TIER_ROLES[tier],
            "enabled": False,
            "alternatives": [],
        }
    spec = PROVIDER_CATALOG[provider]
    if tier == "TIER_ORCHESTRATE" and provider == "gemini" and slot == "strong":
        slot = "heavy"
    elif tier == "TIER_CORE" and provider == "gemini" and slot == "heavy":
        slot = "strong"
    if provider == "gemini" and tier in ("TIER_BUILD", "TIER_CORE") and slot == "strong":  # CHANGED
        slot = "coding"
    model = spec[slot]
    alts = [m for m in spec["alternatives"] if m != model]
    return {
        "agent": spec["agent"],
        "model": model,
        "effort": effort,
        "provider": provider,
        "role": TIER_ROLES[tier],
        "enabled": True,
        "alternatives": alts,
    }


def _slot_for_cost(cost_profile: str, default_slot: str) -> str:
    if cost_profile == "lean":
        return "fast" if default_slot == "strong" else "strong"
    if cost_profile == "full":
        return "heavy" if default_slot in ("strong", "heavy") else "strong"
    return default_slot


def canonical_hash(payload: dict[str, Any]) -> str:
    """Return a deterministic SHA-256 hex digest for a canonical JSON dictionary."""
    digest_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(digest_bytes).hexdigest()


def solve_tiers(
    providers: list[str] | tuple[str, ...],
    cost_profile: str = "balanced",
    enable_external_research: bool | None = None,
) -> dict[str, Any]:
    """Deterministically map confirmed providers to the 8 RigLock tiers."""
    if cost_profile not in COST_PROFILES:
        raise ValueError(f"Unsupported cost_profile {cost_profile!r}; expected one of {COST_PROFILES}")

    norm = normalize_providers(providers)
    eng_providers = [p for p in norm if p != "xai"]
    if not eng_providers and "xai" in norm:
        eng_providers = ["xai"]

    has_xai = "xai" in norm
    research_enabled = has_xai if enable_external_research is None else (enable_external_research and bool(norm))

    pruned_modules: list[str] = []
    tradeoffs: list[str] = []
    tiers: dict[str, dict[str, Any]] = {}

    count = len(eng_providers)
    if count == 0:
        mode = "gate-only"
        for tier in TIERS:
            tiers[tier] = _tier_entry(tier, None, "strong", "medium", enabled=False)
        pruned_modules = list(TIERS)
        tradeoffs.append(
            "Zero LLM providers configured: running in 0-token gate-only mode "
            "(deterministic git_gate, static_quality_gate, mutation_probe, and artifact_checks remain active)."
        )
        cross_vendor = False
    elif count == 1:
        mode = "single-vendor"
        p0 = eng_providers[0]
        tiers["TIER_ORCHESTRATE"] = _tier_entry("TIER_ORCHESTRATE", p0, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_RECON"] = _tier_entry("TIER_RECON", p0, "fast", "high")
        tiers["TIER_BUILD_LIGHT"] = _tier_entry("TIER_BUILD_LIGHT", p0, "fast", "high")
        tiers["TIER_BUILD"] = _tier_entry("TIER_BUILD", p0, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_CORE"] = _tier_entry("TIER_CORE", p0, _slot_for_cost(cost_profile, "heavy"), "high")
        tiers["TIER_VERIFY"] = _tier_entry("TIER_VERIFY", p0, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_AUDIT"] = _tier_entry("TIER_AUDIT", p0, _slot_for_cost(cost_profile, "heavy"), "high")
        tradeoffs.append(
            f"Single-vendor mode ({p0}): folds all engineering tiers into strong/fast models from {p0}. "
            "Cold-start isolation (author_dispatch_id != verifier_dispatch_id) is still enforced, "
            "but cross-vendor blind-spot diversity is unavailable."
        )
        cross_vendor = False
    elif count == 2:
        mode = "dual-vendor"
        if "gemini" in eng_providers and "openai" in eng_providers:
            p_build, p_verify = "gemini", "openai"
        else:
            p_build, p_verify = eng_providers[0], eng_providers[1]
        p_light = "deepseek" if "deepseek" in eng_providers else ("gemini" if "gemini" in eng_providers else p_build)
        tiers["TIER_ORCHESTRATE"] = _tier_entry("TIER_ORCHESTRATE", p_build, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_RECON"] = _tier_entry("TIER_RECON", p_light, "fast", "high")
        tiers["TIER_BUILD_LIGHT"] = _tier_entry("TIER_BUILD_LIGHT", p_light, "fast", "high")
        tiers["TIER_BUILD"] = _tier_entry("TIER_BUILD", p_build, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_CORE"] = _tier_entry("TIER_CORE", p_build, _slot_for_cost(cost_profile, "heavy"), "high")
        tiers["TIER_VERIFY"] = _tier_entry("TIER_VERIFY", p_verify, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_AUDIT"] = _tier_entry("TIER_AUDIT", p_verify, _slot_for_cost(cost_profile, "heavy"), "high")
        tradeoffs.append(
            f"Dual-vendor mode ({p_build} build / {p_verify} verify): preserves cross-vendor verification "
            "while sharing light/recon capacity with one of the two active vendors."
        )
        cross_vendor = True
    else:
        mode = "full-heterogeneous"
        p_orch = "gemini" if "gemini" in eng_providers else eng_providers[0]
        if "gemini" in eng_providers and "openai" in eng_providers:
            p_build = "gemini"
            p_verify = "openai"
        else:
            p_build = eng_providers[0]
            p_verify = eng_providers[1]
        if "deepseek" in eng_providers:
            p_light = "deepseek"
        else:
            remaining = [p for p in eng_providers if p not in (p_build, p_verify)]
            p_light = remaining[0] if remaining else eng_providers[2]
        tiers["TIER_ORCHESTRATE"] = _tier_entry("TIER_ORCHESTRATE", p_orch, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_RECON"] = _tier_entry("TIER_RECON", p_light, "fast", "high")
        tiers["TIER_BUILD_LIGHT"] = _tier_entry("TIER_BUILD_LIGHT", p_light, "fast", "high")
        tiers["TIER_BUILD"] = _tier_entry("TIER_BUILD", p_build, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_CORE"] = _tier_entry("TIER_CORE", p_build, _slot_for_cost(cost_profile, "heavy"), "high")
        tiers["TIER_VERIFY"] = _tier_entry("TIER_VERIFY", p_verify, _slot_for_cost(cost_profile, "strong"), "medium")
        tiers["TIER_AUDIT"] = _tier_entry("TIER_AUDIT", p_verify, _slot_for_cost(cost_profile, "heavy"), "high")
        tradeoffs.append(
            f"Full-heterogeneous mode ({p_orch} orchestrate / {p_build} build / {p_verify} verify / {p_light} light): "
            "maximum vendor diversity and cost/latency specialization."
        )
        cross_vendor = True

    if count > 0:
        if research_enabled:
            res_provider = "xai" if has_xai else eng_providers[0]
            tiers["TIER_RESEARCH_EXTERNAL"] = _tier_entry("TIER_RESEARCH_EXTERNAL", res_provider, "strong", "high", enabled=True)
            if not has_xai:
                tradeoffs.append(
                    f"TIER_RESEARCH_EXTERNAL routed to {res_provider} because no xAI/Grok provider was configured."
                )
        else:
            tiers["TIER_RESEARCH_EXTERNAL"] = _tier_entry("TIER_RESEARCH_EXTERNAL", None, "strong", "high", enabled=False)
            pruned_modules.append("TIER_RESEARCH_EXTERNAL")
            tradeoffs.append("TIER_RESEARCH_EXTERNAL pruned (no search/Grok provider configured or explicitly disabled).")

    if cost_profile == "lean":
        tradeoffs.append("Lean cost profile: strong tiers downgraded to fast models where available.")
    elif cost_profile == "full":
        tradeoffs.append("Full cost profile: core/audit tiers escalated to heaviest available models.")

    payload = {
        "mode": mode,
        "cost_profile": cost_profile,
        "providers": norm,
        "tiers": tiers,
        "pruned_modules": pruned_modules,
        "isolation_contract": {
            "enforce_cold_start": True,
            "require_distinct_dispatch_id": True,
            "cross_vendor_verification": cross_vendor,
        },
        "tradeoffs": tradeoffs,
    }
    payload["deterministic_hash"] = canonical_hash(payload)
    return payload
