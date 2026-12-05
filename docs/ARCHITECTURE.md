# RigLock Architecture

RigLock is organized into three decoupled layers so host conventions, model routing, and commit-time enforcement can evolve independently.

![RigLock End-to-End Execution & Governance Flow](../assets/architecture.svg)

## 1. Universal Hosts & Adapters (Layer 1)

`riglock/adapters.py` renders host-specific instructions and skills from `riglock/templates/` while tracking ownership in `install-state.json`:

| Host | Entrypoint | State & Manifest |
| :--- | :--- | :--- |
| `orca` | `SOUL.md`, `dept/CHARTER.md` | `dept/manifest.json`, `dept/install-state.json` |
| `claude-code` | `CLAUDE.md`, `.claude/skills/` | `.riglock/manifest.json`, `.riglock/install-state.json` |
| `codex` | `AGENTS.md`, `.agents/skills/` | `.riglock/manifest.json`, `.riglock/install-state.json` |
| `cursor` | `.cursor/rules/riglock.mdc` | `.riglock/manifest.json`, `.riglock/install-state.json` |
| `generic` | `AGENTS.md` | `.riglock/manifest.json`, `.riglock/install-state.json` |

xAI Grok (`grok`), Gemini/Antigravity, and DeepSeek/Pi read `AGENTS.md` and `.agents/skills/` through the same adapter contract. Pre-existing user files are never overwritten unless `--force` is passed, and `install-state.json` records which files RigLock created so `uninstall` removes only RigLock-owned artifacts.

## 2. Deterministic Tier Routing & Cold-Start Verification (Layer 2)

### The 8-Tier Contract

One resident coordinator owns human alignment, task splitting and merge approval. Independent work runs in disposable Git worktrees. Shared schemas and public APIs use a serial lane. See the [8-tier role table](../README.md#resident-coordinator--8-tier-layered-architecture) for the concurrency and approval rules.

`riglock/solver.py` maps confirmed providers across eight tiers (`TIERS`). Given the same providers and `--cost-profile` (`lean`, `balanced`, `full`), the solver produces the same routing plan regardless of input order:

| Tier | Role |
| :--- | :--- |
| `TIER_ORCHESTRATE` | Front-brain alignment, contract definition, final delivery |
| `TIER_RECON` | Read-only repository reconnaissance and context gathering |
| `TIER_BUILD_LIGHT` | Docs, config, JSON/YAML, formatting, and Strike-1 local hunk repair |
| `TIER_BUILD` | Surgical core implementation after 0-token context slicing |
| `TIER_CORE` | Shared schema, public API, or complex core logic (serial) |
| `TIER_VERIFY` | Merge-ready cold-start independent verification |
| `TIER_AUDIT` | High-risk red-test lock, adversarial interrogation, Strike-2 rescue |
| `TIER_RESEARCH_EXTERNAL` | On-demand external research only (0 engineering pipeline usage) |

### Degradation Modes

- **`full-heterogeneous` (3+ engineering providers):** Cross-vendor blind audit (`TIER_BUILD` and `TIER_VERIFY` on different vendors) plus dedicated light/recon capacity.
- **`dual-vendor` (2 engineering providers):** Cross-vendor blind audit preserved; light/recon shares capacity with one active vendor.
- **`single-vendor` (1 engineering provider):** Cold-start isolation enforces `author_dispatch_id != verifier_dispatch_id` within the same vendor.
- **`gate-only` (0 providers):** LLM tiers disabled; 0-token Git and static gates remain active.

Routing previews use local preset IDs. Confirm availability in the target agent before dispatching, especially the `gemini-4-flash` slot. DeepSeek retired the direct API alias `deepseek-reasoner`. Confirm that your Pi provider exposes the configured `deepseek/deepseek-reasoner` ID before using it. [Google Antigravity Models](https://antigravity.google/docs/models/) · [DeepSeek API Release Notes](https://api-docs.deepseek.com/news/news260424/)

### HMAC Trust Boundary & Anti-Self-Approval

`riglock/dispatch.py` isolates worker dispatches in dedicated Git worktrees and enforces a cryptographic trust boundary:

- **Key placement:** The Coordinator HMAC-SHA256 key lives outside all repositories at `~/.riglock_secrets/coordinator_hmac.key` (override via `RIGLOCK_HMAC_KEY_FILE`), created atomically with `0600` permissions on POSIX. `assert_key_outside_repo` fails closed before writing files if the key path is inside any Git working tree, `.git` directory, or `.project/03_EVIDENCE/`.
- **Anti-self-approval:** Every dispatch receipt is signed with canonical JSON over the dispatch metadata. Verification rejects any attempt where `author_dispatch_id == verifier_dispatch_id`.

## 3. 0-Token Git Guardrails & GateSpine (Layer 3)

### Hook-Free Default & Opt-In Non-Invasive Hook Chaining

By default, RigLock leaves `.git/hooks/` untouched (`--no-hook` / `Manual / CI only`) and exposes `riglock check` (alias for `riglock pre-commit`) for manual or CI execution. When you opt in with `--with-hook`, `riglock/adapters.py` resolves hooks through `git rev-parse --git-path hooks`:
- Supports standard `.git/hooks`, `core.hooksPath` (`.husky`), and linked worktrees.
- Backs up any pre-existing `pre-commit` hook byte-for-byte with original permissions to `pre-commit.riglock.orig` and runs it before RigLock's check.
- Tracks worktree references in `pre-commit.riglock.meta.json` and `riglock-exclude.meta.json` so shared Git hooks and `.git/info/exclude` entries survive until the last RigLock-managed worktree uninstalls.

### GateSpine (`--spine auto|python|bitelock`)

`riglock/harnesses/spine_adapter.py` provides a pluggable execution spine:
- **`PythonSpine` (default):** Runs `riglock/harnesses/git_gate.py` and static checks (`AST`, `SIMPLICITY_*`, anti-gaming skip/assertion guards, secret pattern checks) with 0 LLM tokens.
- **`BiteLockSpine` (optional):** Detects native `bitelock` on `PATH` or `~/.cargo/bin/bitelock`. In `--spine auto`, RigLock runs the Python staged guard and accepts a clean native BiteLock result when `.project/RISK_POLICY.json` exists and the native gate succeeds; missing policy or `RECEIPT_MISSING` leaves the Python result in effect. `--spine bitelock` enforces BiteLock directly.

### Strike-1 / 2 / 3 Circuit Breaker

1. **Strike 1:** Local deterministic gate violation (e.g. `SIMPLICITY_UNUSED_IMPORT`) is returned as compact JSON with `file`, `line`, `reason`, and `fix_hint` for immediate local hunk repair (`TIER_BUILD_LIGHT` / author).
2. **Strike 2:** Repeated failure on the same task escalates to `TIER_AUDIT` for adversarial inspection and targeted rescue.
3. **Strike 3:** Third consecutive failure halts automated retries and escalates to the coordinator/user rather than looping.

The orchestration policy sends either repair through the gates again. Passing low-risk changes qualify for Oracle-Direct merge on deterministic evidence. High-risk changes need a cold-start verifier and coordinator-signed evidence at the external HMAC boundary before merging to `main`.

### Opt-In Telemetry

Local merge telemetry (`telemetry.jsonl`) is strictly disabled by default. It is recorded only when `RIGLOCK_TELEMETRY=1` or `--telemetry` is explicitly passed, and never leaves the local machine.
