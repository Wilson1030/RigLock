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

# Slot strength order (weakest to strongest). TIER_CORE must never rank below TIER_BUILD.
SLOT_RANK: dict[str, int] = {"fast": 0, "strong": 1, "coding": 2, "heavy": 3}

# Explicit per-provider slot tables: provider -> cost profile -> slot per tier, in TIERS order.
TIER_SLOT_TABLES: dict[str, dict[str, tuple[str, ...]]] = {
    "anthropic": {
        "lean": ("fast", "fast", "fast", "fast", "strong", "fast", "strong", "strong"),
        "balanced": ("strong", "fast", "fast", "strong", "heavy", "strong", "heavy", "strong"),
        "full": ("heavy", "fast", "fast", "heavy", "heavy", "heavy", "heavy", "strong"),
    },
    "openai": {
        "lean": ("fast", "fast", "fast", "fast", "strong", "fast", "strong", "strong"),
        "balanced": ("strong", "fast", "fast", "strong", "heavy", "strong", "heavy", "strong"),
        "full": ("heavy", "fast", "fast", "heavy", "heavy", "heavy", "heavy", "strong"),
    },
    "gemini": {
        "lean": ("fast", "fast", "fast", "fast", "coding", "fast", "strong", "strong"),
        "balanced": ("heavy", "fast", "fast", "coding", "coding", "strong", "heavy", "strong"),
        "full": ("heavy", "fast", "fast", "coding", "heavy", "heavy", "heavy", "strong"),
    },
    "deepseek": {
        "lean": ("fast", "fast", "fast", "fast", "strong", "fast", "strong", "strong"),
        "balanced": ("strong", "fast", "fast", "strong", "heavy", "strong", "heavy", "strong"),
        "full": ("heavy", "fast", "fast", "heavy", "heavy", "heavy", "heavy", "strong"),
    },
    "openrouter": {
        "lean": ("fast", "fast", "fast", "fast", "strong", "fast", "strong", "strong"),
        "balanced": ("strong", "fast", "fast", "strong", "heavy", "strong", "heavy", "strong"),
        "full": ("heavy", "fast", "fast", "heavy", "heavy", "heavy", "heavy", "strong"),
    },
    "xai": {
        "lean": ("fast", "fast", "fast", "fast", "strong", "fast", "strong", "strong"),
        "balanced": ("strong", "fast", "fast", "strong", "heavy", "strong", "heavy", "strong"),
        "full": ("heavy", "fast", "fast", "heavy", "heavy", "heavy", "heavy", "strong"),
    },
}

TIER_EFFORT: dict[str, str] = {
    "TIER_ORCHESTRATE": "medium",
    "TIER_RECON": "high",
    "TIER_BUILD_LIGHT": "high",
    "TIER_BUILD": "medium",
    "TIER_CORE": "high",
    "TIER_VERIFY": "medium",
    "TIER_AUDIT": "high",
    "TIER_RESEARCH_EXTERNAL": "high",
}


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


def _slot(provider: str, cost_profile: str, tier: str) -> str:
    return TIER_SLOT_TABLES[provider][cost_profile][TIERS.index(tier)]


def _model(provider: str, cost_profile: str, tier: str) -> str:
    return PROVIDER_CATALOG[provider][_slot(provider, cost_profile, tier)]


def _tier_entry(
    tier: str,
    provider: str | None,
    cost_profile: str,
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
    model = _model(provider, cost_profile, tier)
    return {
        "agent": spec["agent"],
        "model": model,
        "effort": TIER_EFFORT[tier],
        "provider": provider,
        "role": TIER_ROLES[tier],
        "enabled": True,
        "alternatives": [m for m in spec["alternatives"] if m != model],
    }


def _cost_profile_effect(providers: list[str], cost_profile: str) -> str:
    """Return "none" when the profile leaves every model unchanged from balanced."""
    if cost_profile == "balanced":
        return "none"
    changed = any(
        _model(provider, cost_profile, tier) != _model(provider, "balanced", tier)
        for provider in providers
        for tier in TIERS
    )
    return "applied" if changed else "none"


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
    effect = _cost_profile_effect(norm, cost_profile)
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
            tiers[tier] = _tier_entry(tier, None, cost_profile, enabled=False)
        pruned_modules = list(TIERS)
        tradeoffs.append(
            "Zero LLM providers configured: running in 0-token gate-only mode "
            "(deterministic git_gate, static_quality_gate, mutation_probe, and artifact_checks remain active)."
        )
        cross_vendor = False
    elif count == 1:
        mode = "single-vendor"
        p0 = eng_providers[0]
        for tier in TIERS[:-1]:
            tiers[tier] = _tier_entry(tier, p0, cost_profile)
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
        for tier, provider in zip(TIERS[:-1], (p_build, p_light, p_light, p_build, p_build, p_verify, p_verify)):
            tiers[tier] = _tier_entry(tier, provider, cost_profile)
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
        for tier, provider in zip(TIERS[:-1], (p_orch, p_light, p_light, p_build, p_build, p_verify, p_verify)):
            tiers[tier] = _tier_entry(tier, provider, cost_profile)
        tradeoffs.append(
            f"Full-heterogeneous mode ({p_orch} orchestrate / {p_build} build / {p_verify} verify / {p_light} light): "
            "maximum vendor diversity and cost/latency specialization."
        )
        cross_vendor = True

    if count > 0:
        if research_enabled:
            res_provider = "xai" if has_xai else eng_providers[0]
            tiers["TIER_RESEARCH_EXTERNAL"] = _tier_entry("TIER_RESEARCH_EXTERNAL", res_provider, cost_profile, enabled=True)
            if not has_xai:
                tradeoffs.append(
                    f"TIER_RESEARCH_EXTERNAL routed to {res_provider} because no xAI/Grok provider was configured."
                )
        else:
            tiers["TIER_RESEARCH_EXTERNAL"] = _tier_entry("TIER_RESEARCH_EXTERNAL", None, cost_profile, enabled=False)
            pruned_modules.append("TIER_RESEARCH_EXTERNAL")
            tradeoffs.append("TIER_RESEARCH_EXTERNAL pruned (no search/Grok provider configured or explicitly disabled).")

    if effect == "applied" and cost_profile == "lean":
        tradeoffs.append("Lean cost profile: strong tiers downgraded to fast models where available.")
    elif effect == "applied" and cost_profile == "full":
        tradeoffs.append("Full cost profile: core/audit tiers escalated to heaviest available models.")

    payload = {
        "mode": mode,
        "cost_profile": cost_profile,
        "cost_profile_effect": effect,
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
