<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/header-light.svg">
  <img src="assets/header-light.svg" alt="RigLock — Stop coding agents from approving their own edits." width="100%">
</picture>

English | [简体中文](./README.zh-CN.md) · [Quickstart](#installation) · [Failure Modes](docs/FAILURE_MODES.md) · [GitHub Action](#use-in-github-actions-5-lines) · [Website](https://wilson1030.github.io/riglock/)

[![CI](https://github.com/wilson1030/riglock/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/wilson1030/riglock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wilson1030/riglock?style=flat-square)](https://github.com/wilson1030/riglock/releases/latest)
[![npm](https://img.shields.io/npm/v/@wilson1030/riglock?style=flat-square)](https://www.npmjs.com/package/@wilson1030/riglock)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/trust-flow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/trust-flow-light.svg">
  <img src="assets/trust-flow-light.svg" alt="RigLock trust boundary: Coordinator -> Author Worktree -> Cold-Start Verifier (A != V) -> ci-verify -> Merge" width="100%">
</picture>

</div>

https://github.com/user-attachments/assets/b8390b1c-6338-4d9a-a7ce-853e0f011a4d

**Sample repo benchmark** (`riglock benchmark --json`): **4.49x max / 6.63x mean** prompt-byte ratio vs un-sliced baseline · **0** human interventions · **0** coordinator tokens *(baseline numbers apply to the benchmark sample only — see caveats below)*.

```sh
npx @wilson1030/riglock demo   # 5s offline walkthrough, zero API keys
npx @wilson1030/riglock check  # 0-token static check, zero writes
```

### Use in GitHub Actions (5 lines)

Run 0-token static guardrails (`mode: check`) or PR proof-envelope verification (`mode: ci-verify`) on Linux, macOS, or Windows runners without installing packages from PyPI or npm. Use the floating minor tag `@v0.3` (tracks `0.3.x` patches only) or pin an exact release tag `@v0.3.2`:

```yaml
- uses: Wilson1030/RigLock@v0.3
  with:
    mode: check        # default: 0-token static guardrails
    # mode: ci-verify  # verify riglock-proof-v1 on pull requests
    # update-notice: "true"  # opt-in 2s read-only npm check -> GITHUB_STEP_SUMMARY + ::notice::
```

<details>
<summary>Optional: Dependabot config for pinned GitHub Actions</summary>

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
```

</details>

See [docs/FAILURE_MODES.md](docs/FAILURE_MODES.md) for three concrete, reproducible failure modes and the exact CLI commands that verify each guardrail.

Coding agents frequently verify their own edits, skip checks under context pressure, or run expensive models on trivial tasks. RigLock routes work across 8 deterministic tiers using the providers you already pay for, enforces cold-start verification where an author cannot approve its own dispatch, and runs 0-token static checks with **zero forced Git hooks** (manual or CI, or opt in with `--with-hook`). Zero telemetry by default; lightweight read-only update checks and opt-out auto-updates can be disabled anytime (`riglock config set auto_update false`, `RIGLOCK_NO_UPDATE_CHECK=1`, or `--offline`).

## Installation

Requires **Python 3.10+** and **Git**. Node.js 18+ is optional for the `@clack/prompts` interactive TUI; when Node is absent, RigLock falls back to its zero-dependency Python ANSI wizard.

With Node.js 18+:

```sh
npx @wilson1030/riglock init
# or install globally
npm install -g @wilson1030/riglock
```

Try the zero-key offline walkthrough first (creates a temporary Git repo, runs `bootstrap`, tests high-risk escalation, self-approval rejection, proof generation, and `ci-verify` in under 5 seconds):

```sh
npx @wilson1030/riglock demo
```

On macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/Wilson1030/RigLock/main/install.sh | sh
```

On Windows (PowerShell 5.1+ or 7+):

```powershell
powershell -NoProfile -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/Wilson1030/RigLock/main/install.ps1 | Out-String | iex"
```

Run `riglock init --yes --dry-run` (or `python3 -B init.py --yes --dry-run`) to preview changes before writing any files. See [docs/INSTALL.md](docs/INSTALL.md) for Windows, macOS, Linux, Husky coexistence, and upgrade instructions.

Interactive setup offers two default-No choices after applying the configuration. You can install the optional BiteLock binary or star the projects on GitHub. Both actions require your approval before connecting to GitHub. With `--yes`, `--dry-run`, or a non-interactive terminal, neither prompt appears.

<details>
<summary>Download and Verify an Archive Manually, or Clone from Source</summary>

Download `riglock-v0.3.2.tar.gz` (macOS/Linux) or `riglock-v0.3.2.zip` (Windows) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Wilson1030/RigLock/releases/tag/v0.3.2).

```sh
# macOS / Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf riglock-v0.3.2.tar.gz && cd riglock-v0.3.2
./install.sh
```

```powershell
# Windows (PowerShell)
Get-FileHash -Algorithm SHA256 .\riglock-v0.3.2.zip
Expand-Archive .\riglock-v0.3.2.zip -DestinationPath .
cd riglock-v0.3.2
.\install.ps1
```

Or run directly from a Git clone without npm dependencies:

```sh
git clone https://github.com/Wilson1030/RigLock.git
cd riglock
python3 -B init.py
```

</details>

## Supported Hosts & Agents

| Host / Agent | Managed Entrypoint | State & Manifest | Skills Directory |
| :--- | :--- | :--- | :--- |
| **xAI Grok** (`grok`) | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Orca** | `SOUL.md` + `dept/CHARTER.md` | `dept/manifest.json` | `dept/skills/` |
| **Claude Code** | `CLAUDE.md` | `.riglock/manifest.json` | `.claude/skills/` |
| **Codex CLI** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Cursor** | `.cursor/rules/riglock.mdc` | `.riglock/manifest.json` | — |
| **Gemini / Antigravity** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **DeepSeek / Pi** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Generic** | `AGENTS.md` | `.riglock/manifest.json` | — |

Pre-existing user-owned host files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/riglock.mdc`, and existing skills) are preserved automatically unless `--force` is passed.

## Subscription Degradation Matrix

RigLock maps your confirmed providers deterministically across eight tiers. The number of engineering providers determines the mode. Grok fills the external research tier when available and counts as an engineering provider only when it is the sole configured provider. Input order does not affect the solved plan.

| Engineering Providers | Solver Mode | Verification Boundary |
| :--- | :--- | :--- |
| **3+** (e.g. Anthropic + OpenAI + Gemini + DeepSeek) | `full-heterogeneous` | Cross-vendor blind audit + specialized light/recon tiers |
| **2** (e.g. OpenAI + Gemini) | `dual-vendor` | Cross-vendor blind audit preserved; light/recon shared |
| **1** (single provider) | `single-vendor` | Cold-start isolation enforced (`author_dispatch_id != verifier_dispatch_id`) |
| **0** (no LLM providers) | `gate-only` | 0-token deterministic Git & static quality gates active |

![RigLock Step 3 Deterministic Tier Routing Preview](assets/wizard.png)

## Architecture

New manifests record the legacy architecture field in `ped_version` (kept for backward compatibility) and the package version in `version`. Upgrades preserve existing user manifests.

[RigLock workflow](docs/ARCHITECTURE.md#riglock-workflow) covers single-role routing, duplicate dispatch checks, compact source ranges, pinned review handoffs and opt-in per-model accounting.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img src="assets/architecture-light.svg" alt="RigLock End-to-End Execution &amp; Governance Flow" width="100%">
</picture>

### Resident Coordinator & 8-Tier Layered Architecture

Each orchestrated workflow has one resident coordinator (`TIER_ORCHESTRATE`). It aligns scope and acceptance criteria with the human, splits disjoint work, orders shared changes, and holds HMAC signing and final merge authority. The operating target is **2–4 coordinator turns per task**. Local scripts run mechanical checks and produce repair diagnostics with zero LLM tokens, so the coordinator can dispatch workers directly without an LLM middle-management layer. Workers start on demand, use task-scoped context, and run in disposable, isolated Git worktrees. Gate-only mode runs without a coordinator.

| Tier | Responsibility | Concurrency Rule | Token and Approval Boundary |
| :--- | :--- | :--- | :--- |
| `TIER_ORCHESTRATE` | Align scope with the human, define acceptance, dispatch work, sign receipts and approve merges. | One resident coordinator per workflow. | Keeps alignment and merge authority in one session, outside worker worktrees. |
| `TIER_RECON` | Inspect unfamiliar repos or look up vault context and return the relevant findings. | Read-only and parallel when independent. | Gives builders a focused context slice without repeating discovery. |
| `TIER_BUILD_LIGHT` | Edit docs, config, JSON/YAML or formatting. Apply a bounded Strike-1 hunk repair. | Parallel for disjoint edits. A repair follows its failing check in the same lane. | Uses the compact gate diagnostic and a lower-cost model where available. |
| `TIER_BUILD` | Implement scoped changes after deterministic context slicing. | Parallel for disjoint files and contracts. | Limits implementation context. The author cannot independently verify its own dispatch. |
| `TIER_CORE` | Change shared schemas, public APIs or tightly coupled core logic. | Forced serial for the shared contract. | Avoids conflicting edits and repeated integration work. |
| `TIER_VERIFY` | Independently retest a high-risk candidate from a cold start using the audit brief. | After the candidate passes gates. Independent, pinned candidates can be verified in parallel. | Requires `author_dispatch_id != verifier_dispatch_id`, even in single-vendor mode. |
| `TIER_AUDIT` | Lock high-risk red tests, interrogate assumptions or make the cold-start Strike-2 rescue. | On demand. A rescue follows Strike-1 on the same task. | Uses deeper reasoning only where risk or a repeated failure warrants it. A rescue author still needs a distinct verifier on the high-risk path. |
| `TIER_RESEARCH_EXTERNAL` | Gather external evidence when explicitly needed. | On demand and parallel for independent questions. | Keeps external research context out of the default engineering path. |

After local gates pass, the low-risk Oracle-Direct path needs only deterministic evidence for coordinator approval. The high-risk path adds a cold-start verifier and validates signed evidence at the external coordinator HMAC boundary before merging to `main`. On failure, a compact Strike-1 repair or cold-start Strike-2 rescue must pass the gates again. Strike-3 halts automated retries. See [RigLock Architecture](docs/ARCHITECTURE.md) for the host, worktree and hook contracts, and [Failure Modes](docs/FAILURE_MODES.md) for reproducible checks.

## Key Engineering Designs

### 1. Cold-Start Anti-Self-Approval and the Coordinator HMAC Trust Boundary

An author has already seen the implementation decisions that a reviewer needs to question. RigLock's workflow sends verification to a separate, cold-start dispatch (`riglock task prompt --role verify` excludes author retry/Shot-1 repair chatter) and rejects a passing verdict when `author_dispatch_id == verifier_dispatch_id`. The coordinator signs dispatch metadata and verdict bindings with HMAC-SHA256. Its key lives outside every Git repository and worktree, so it stays outside the tree the worker can change and commit. RigLock enforces that path boundary even when run without Orca.

**Verifier Artifact Collision Guard (`VERIFIER_COLLISION_IDENTICAL_BYTES`):** When multiple verifier verdict artifacts are collected (`riglock ci-verify --verifier-artifact ...`, `riglock verify-batch`, or `TaskManager.verify(..., verifier_artifacts=...)`), RigLock runs a pairwise exact raw-byte equality check (no decoding, stripping, or JSON re-serialization) with a non-empty guard (`VERIFIER_ARTIFACT_EMPTY`) and unreadable-file check (`VERIFIER_ARTIFACT_UNREADABLE`). Any byte-identical non-empty pair fails closed (exit `1`, `proof_valid=false`) while leaving the `riglock-proof-v1` schema unchanged. This guard is adapted from the blind-grading instrument discipline documented by [`@inkandchoice`](https://github.com/PvPro2008/interactive-stories) (`PvPro2008/interactive-stories`), specifically the identical-evidence byte-identity check that caught a runtime session collision in run9 ([`audit/SYNTHESIS.md`](https://pvpro2008.github.io/interactive-stories/audit/SYNTHESIS.md)) and the prohibition-compression audit ([`audit/run9/FP1_GATE_PINNING.md`](https://pvpro2008.github.io/interactive-stories/audit/run9/FP1_GATE_PINNING.md)). The cited 14/14 prohibition-compression observation is scoped to that study's frozen 16-item corpus and encoding protocol and is cited only as empirical motivation for checking raw serialized artifacts rather than interpreted fields—not as a universal law.

### 2. Zero-Token Guardrails First and the Optional BiteLock Rust Spine

Run `riglock check` against staged changes for deterministic violations: Python syntax errors, unused imports and other `SIMPLICITY_*` AST rules, anti-gaming skip/assertion guards, and user-defined `custom_diff_rules`. The full `git_gate.py gate` path additionally checks Python import cycles, configured architecture boundaries, and artifact contracts for CSV, DOCX, and UI tokens; for eligible Python changes its mutation probe alters changed logic in a temporary copy and runs the configured tests to see whether they catch it. These checks use zero LLM tokens. With `--spine auto`, RigLock can use BiteLock's native Rust gate when the binary, policy, and receipts are available. See [Works with BiteLock](#works-with-bitelock).

### 3. Blinded Context Ablation Audit and Optional Weekly Bloat Check

The [`context-ablation-audit` skill](riglock/templates/skills/context-ablation-audit/SKILL.md.tmpl) tests which agent-facing instructions earn space in the prompt.

1. Inventory docs, rules, and skills with exact file sizes using local tooling. Identify duplicated facts, enforceable requirements, and judgment calls.
2. Move enforceable requirements into lints, types, CI checks, or tests. Remove text that simply repeats code or types.
3. Before running representative tasks, record the scoring criteria and prune rules. Compare A (full instructions), B (domain-only instructions), and C (minimal root instructions). Give a separate verifier the outputs without identifying their variants, then score automated probes alongside its review.
4. Remove prose whose absence meets the agreed prune rule. Preserve concise guidance where removing it causes a regression, and turn repeatable failures into checks.

An owner can schedule a weekly, zero-token inventory to flag growth against a recorded baseline and trigger an audit. The inventory runs locally and can be used on its own. The blinded evaluation uses model calls when run.

### 4. Strike-1 / Strike-2 / Strike-3 Circuit Breaker and Bounded Reuse

On Strike-1, the current worker gets one local repair attempt with compact JSON pointing to the failing file and line, reason, and fix hint. A repeated failure sends the task to a cold-start `TIER_AUDIT` dispatch for targeted rescue. Strike-3 halts automated retries and hands the failure to the coordinator or owner. The retry limit keeps a stuck task from consuming quota indefinitely.

### 5. On-Demand Skills and Zero-Token AST Context Slicing

Full skill bodies stay on disk until loaded for a task: on Orca (`dept/skills/`), even summaries stay off the resident prompt (0 resident tokens) until the coordinator mounts a skill; on Claude Code, Codex, and Grok (`.claude/skills/`, `.agents/skills/`), the host indexes only a one-line frontmatter summary for automatic intent discovery and loads the full `SKILL.md` on demand. For Python work, `context_slice.py` starts with the affected feature in `.project/FEATURE_MAP.json`, extracts relevant symbol skeletons with the AST, and finds reverse callers within the configured output budget. A worker gets the signatures and call sites it needs to start without loading whole modules into its prompt.

### 6. Subscription-Aware Tier Degradation and Zero Forced Hooks

The solver routes eight tiers from confirmed providers. Three or more providers support specialized lanes. Two share light build and reconnaissance capacity while keeping verification cross-vendor. One keeps author and verifier dispatches separate within the same vendor. Zero leaves the local gates available. RigLock installs no agent runtime hooks. Run `riglock check` manually or in CI, or opt into Git pre-commit chaining with `--with-hook`.

### 7. Startup Model Updates With Owner Approval

On startup, `init` (when a manifest exists), `reconfigure`, and `doctor` check the providers already configured in `manifest.json`. RigLock proposes only newer models in the same family and preserves each tier’s effort. Interactive runs offer All, Select, or Skip. Automation prints a notice. Check or approve updates later with `riglock models`. Use `--offline` to skip provider discovery and public catalog requests.

### 8. Extreme Optimization & Token Diet

Mount `extreme-optimization` for one measured pass: profile bottlenecks (`100x-speed`), remove dead code and abstraction (`delete-half`), turn historical fixes into property tests (`bugs-to-property-tests`), prove invariants or produce counterexamples (`prove-or-break-invariants`), or reduce token use with deterministic scripts and AST slicing (`cut-token-burn`).

Run `riglock audit-check` on demand to check agent-facing document budgets. Record a local source baseline with `--write-baseline <file>` and compare against it with `--baseline <file>`. Pass `--telemetry <file>` to check recent strike rate, latency, and token use from local merge records. It exits silently on success or emits JSON recommendations with exit 2 when thresholds are crossed. Run it manually or schedule it in your own automation.

## Built-In Skills (On-Demand Loading)

Full skill bodies never sit in the resident prompt. On **Orca** (`dept/skills/`), skills add **zero resident tokens** (not even summaries) until explicitly mounted by the coordinator or requested by the owner. On **Claude Code / Codex / Grok** (`.claude/skills/`, `.agents/skills/`), the host reads only a one-line frontmatter summary at startup so it can auto-discover relevant skills, and loads the full `SKILL.md` only when matched.

- **Tip for custom skills**: Keep engineering/audit skills in `dept/skills/` (0 summary tax), and place domain/design skills you want auto-matched without naming them (such as frontend UI/UX skills) in your host's native skills directory (`.agents/skills/` or `.claude/skills/`).

| Skill | When to Load It |
| :--- | :--- |
| `context-ablation-audit` | Run a blinded A/B/C evaluation of agent instructions and move enforceable rules into lints and tests. |
| `interrogate` | Challenge a spec or code path before building to expose contradictions, missing evidence, and weak acceptance checks. |
| `compound-and-correct` | Convert recurring mistakes into deterministic tests or checks so future runs catch them automatically. |
| `deep-trace` | Follow the call graph and data flow to identify a root cause before editing. |
| `laziness-refactor` | Find the smallest viable diff and keep unrequested refactors out of scope. |
| `feature-map-builder` | Build and validate `FEATURE_MAP.json` for zero-token AST context slicing. |
| `project-intake` | Play back the complete scope, constraints, and acceptance criteria for owner alignment before execution. |
| `obsidian-vault-lookup` | Look up relevant notes on demand in a local Obsidian vault. |
| `extreme-optimization` | Run an on-demand performance, code pruning, regression testing, invariant, or token reduction pass. |

## Commands

| Command | Purpose |
| :--- | :--- |
| `riglock init` | Run the 5-step setup wizard (`--yes`, `--dry-run`, `--with-hook`, `--no-hook`, `--preset auto\|dual\|single\|gate-only`, `--theme blue\|purple`, `--no-color`, `--force`) |
| `riglock reconfigure` | Re-run the wizard pre-loaded from your existing `manifest.json` |
| `riglock defaults` | Resolve wizard defaults as JSON for Node and external launchers (`--reconfigure`, `--preset`, `--target-dir`, `--host`, `--user-language`, `--cost-profile`) |
| `riglock apply` | Headless non-interactive apply for Node and external launchers (`--host`, `--target-dir`, `--providers`, `--cost-profile`, `--user-language`, `--solved-json`, `--dry-run`, `--with-hook\|--no-hook`, `--force`) |
| `riglock bootstrap` | Initialize `.riglock/baseline.json` and infer a starter `.project/FEATURE_MAP.json` from recent `git log` churn/reverts and import fan-in (`--repo`, `--force`, `--json`) |
| `riglock demo` | Run a zero-key offline end-to-end walkthrough in a temporary repo (`--keep-dir`, `--json`) |
| `riglock detect` | Detect local environment, agent CLIs, and API key presence (`--cwd`, `--json`) |
| `riglock solve` | Run the deterministic tier degradation solver for confirmed providers (`--providers`, `--cost-profile lean\|balanced\|full`, `--disable-external-research`) |
| `riglock task <subcmd>` | Task state machine and worktree lifecycle: `init`, `prompt` (`--role build\|verify`), `gate` (includes the same-gate boundary crash probe), `verify`, `prove`, `merge`, `status`, `doctor`, `approve`, `abort`, `list` |
| `riglock render` | Render the 6 derived contract docs from the single contract source (`--repo`, `--out-dir`, `--check` fails on any 1-byte drift, `--json`) |
| `riglock confirm` | Validate closure and write the immutable `riglock-snapshot-v1` confirmation snapshot (`--repo`, `--out`, `--timeout`, `--json`) |
| `riglock queue <run\|status>` | Closed-loop state-machine queue over a confirmed snapshot: deterministic ready batches from `prerequisites` + single-path write locks, manifest-tier 2-shot ladder (Shot 1 `TIER_BUILD`/`TIER_BUILD_LIGHT`, Shot 2 only when `TIER_CORE`/`TIER_AUDIT` is enabled), rollback plus transitive dependents with 0 model calls, local-only merge and `riglock render --check` finalization (`--repo`, `--manifest`, `--executor path.py::func`, `--max-tokens`, `--max-bytes`, `--json`) |
| `riglock skeleton init` | Copy the single `python-lib` skeleton (`src/` + `tests/` layout, `.project/FEATURE_MAP.json`, `.riglock/baseline.json`) into `--target` (`--force`, `--json`) |
| `riglock benchmark` | Run the reproducible Step 11 multi-feature closed-loop benchmark with deterministic mock workers and zero API keys (`--json`, `--keep`) |
| `riglock ci-verify` | Remote CI hard gate verifying risk escalation, AST assertion preservation, invariants, ratchet, `riglock-proof-v1` envelope, and optional pairwise verifier artifact collision checks (`--base`, `--head`, `--proof`, `--verifier-artifact`, `--verifier-dispatch-id`, `--json`) |
| `riglock verify-batch` | Pairwise raw-byte collision guard across verifier verdict artifacts (`--artifact PATH\|LABEL:DISPATCH_ID:PATH`, `--dispatch-id`, `--json`) |
| `riglock ratchet <init\|check>` | Maintain and enforce the monotonic architectural baseline at `.riglock/baseline.json` (import cycles, public API signatures, max cyclomatic complexity) |
| `riglock invariant <add\|verify\|check>` | Add self-verifying portable rules under `.riglock/invariants/<id>.json` (`red_example` must fail, `green_example` must pass) and check repo files |
| `riglock promote` | Promote a failure pattern into a ready-to-verify invariant or custom diff rule (`--id`, `--pattern`, `--rule-kind regex\|import\|call`, `--target invariant\|custom-diff-rule`, `--path-glob`, `--policy`, `--json`) |
| `riglock mcp` | Zero-dependency stdio JSON-RPC 2.0 MCP server exposing 4 atomic tools: `acquire_scope`, `get_sliced_context`, `verify_change`, `record_invariant` (`--repo`) |
| `riglock stats` | Show local ROI ledger: 0-token guardrails, token/cache accounting, context diet, and HMAC-verified empirical calibration grouped by `(provider, role, risk)` (`cost_per_verified_pr` stays `null` when unrecorded) |
| `riglock check` | Run the 0-token staged check manually or in CI (alias for `riglock pre-commit`, `--spine auto\|python\|bitelock`, `--format text\|json`) |
| `riglock doctor` | Check Python, Git, guardrail mode / hook wrapper, manifest schema, HMAC key, and spine |
| `riglock models check` | List newer same-family models for configured tiers (`--json`, `--offline`, `--catalog`, `--catalog-url`, `--ttl-hours`, `--no-cache`) |
| `riglock models update` | Approve model updates interactively or explicitly use `--yes --tiers TIER_VERIFY` (or `--tiers all`). Supports the same catalog and offline options. |
| `riglock upgrade` | Upgrade the RigLock package itself (`--check`, `--cached`, `--yes`, `--offline`, `--self`, `--rollback [VERSION]`, `--accept-major VERSION`) or re-render host templates while preserving `manifest.json` (`--templates`, `--host`, `--target`, `--force`, `--json`) |
| `riglock config <list\|get\|set>` | Read or write typed updater settings: `update_check`, `auto_update`, `update_notify`, `remind_interval` (e.g. `24h`), `pinned_version` (semver or `null`), `notify_language` (`auto\|en\|zh`) (`--json`) |
| `riglock uninstall` | Restore original pre-commit hook bytes/mode and remove only RigLock-owned excludes and managed files |
| `riglock audit-check` | Check local context and LOC budgets and optionally read merge telemetry. Silent on success. Emits JSON recommendations with exit 2 on threshold breaches. |
| `riglock pre-commit` | Alias target of `riglock check` (`--spine auto\|python\|bitelock`, `--format text\|json`) |

Headless JSON subcommands (`python -B -m riglock detect`, `solve`, `defaults`, `apply`, `bootstrap`, `promote`, `mcp`, `stats`, `task`, `render`, `confirm`, `queue`, `skeleton`, `benchmark`, `ci-verify`, `verify-batch`, `ratchet`, `invariant`, `audit-check`, `models`, `config`, `doctor`, `upgrade`, `uninstall`, `check`, `pre-commit`, `demo`) are available for CI and scripts.

<details>
<summary>Optional: weekly 0-token context bloat audit (opt-in GitHub Actions)</summary>

RigLock never installs a cron job, Task Scheduler entry, or background timer on your machine. Nothing runs on a schedule unless you set it up yourself.

The built-in monitor reads only local files (agent-facing docs such as `AGENTS.md`, `CLAUDE.md`, `.claude/skills/`, `dept/skills/`, plus source line counts and, if you opt in, a local merge JSONL file). It makes no model calls and costs zero tokens. Use it directly or through the CLI alias:

```sh
python -m riglock.harnesses.context_audit_monitor --repo . --write-baseline .riglock/context-baseline.json
python -m riglock.harnesses.context_audit_monitor --repo . --baseline .riglock/context-baseline.json --json
riglock audit-check --repo . --json   # same audit through the CLI
```

Weekly GitHub Actions example:

```yaml
name: context-audit
on: {schedule: [{cron: "0 3 * * 1"}], workflow_dispatch: {}}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: {node-version: "20"}
      - run: npx --yes @wilson1030/riglock audit-check --repo . --json
```

Exit codes: `0` under budget, `2` with JSON recommendations when a threshold is crossed, `1` when inputs cannot be read. Thresholds are tunable: `--max-doc-bytes`, `--max-single-doc-bytes`, `--max-loc-growth`, `--max-strike-rate`, `--max-latency-ms`, `--max-tokens`. Pass `--telemetry <merge.jsonl>` to include recent strike rate, latency, and token use from local merge records.

</details>

## Closed-Loop Queue Benchmark (Step 11)

`riglock benchmark --json` runs a deterministic multi-feature queue on the `python-lib` skeleton with mock workers (no API keys). Features: `alpha`/`beta` proven on Shot 1 in the same ready batch, `gamma` failed Shot 1 and was rescued on Shot 2 by the stronger manifest tier (`TIER_CORE`), `delta` failed both shots and was rolled back, and its dependent `epsilon` was marked `incomplete` with `0` model calls.

Measured on this repository's benchmark sample:

| Metric | Measured |
| :--- | :--- |
| `human_interventions` | `0` |
| `coordinator_tokens` | `0` |
| `max_prompt_bytes` | `5055` (cap `16384`) |
| `max_calls_per_feature` | `2` |
| `immutable_prefix_byte_identical` | `true` |
| Un-sliced repo prompt bytes (baseline) | `22681` |
| RigLock capped prompt bytes (max / mean) | `5055` / `3420` |
| Prompt-byte ratio, baseline vs RigLock (max / mean) | `4.49x` / `6.63x` |

These are measured sample ratios on the benchmark repository only; absolute byte counts vary slightly by OS and temp-path length (a Windows run measured `max_prompt_bytes=5191`, baseline `22721`, mean `3454`, ratios `4.38x`/`6.58x`) while the four hard criteria and `immutable_prefix_byte_identical` hold identically. No KV-Cache discount or larger-repository multiplier is claimed.

## Works With BiteLock

RigLock's Git hook runs with `--spine auto`. By default, the built-in 0-dependency Python staged check determines whether a commit passes. When [BiteLock](https://github.com/Wilson1030/bitelock) is installed on `PATH` (or `~/.cargo/bin/bitelock`) and `.project/RISK_POLICY.json` exists, RigLock delegates to the native Rust gate and accepts clean native results. A missing policy, missing receipt (`RECEIPT_MISSING`), or other native error leaves the Python result in effect. Pass `--spine bitelock` to enforce BiteLock's policy and receipt gates directly.

## Privacy, Security & Scope

- **Local-first & zero telemetry by default:** All detection, solving, template rendering, and gate checks run locally with zero telemetry or machine identifiers. Interactive CLI runs perform a lightweight read-only version check (24h cache, `1.5s` timeout) and opt-out auto-update for `npm-global` and `archive` installs; disable anytime with `--offline`, `RIGLOCK_NO_UPDATE_CHECK=1`, `RIGLOCK_NO_AUTO_UPDATE=1`, `riglock config set update_check false`, or `riglock config set auto_update false`. Local merge telemetry is disabled unless explicitly enabled with `RIGLOCK_TELEMETRY=1` or `--telemetry`.
- **Confined prompt assembly & scrubbed subprocesses:** `riglock task prompt` only reads regular files inside the task worktree (external symlinks and junctions are refused), and gate/verification subprocesses run with a scrubbed environment allowlist that strips secret and token variables.
- **API keys never read:** `detect` checks environment variable presence only (`key in source`) without reading values.
- **HMAC boundary outside repo:** Coordinator dispatch signatures use an HMAC-SHA256 key stored outside repositories (`~/.riglock_secrets/coordinator_hmac.key`), created with `0600` permissions on POSIX. RigLock fails closed before writing files if a key path lies inside any Git repo or worktree.
- **Remote merge authority:** RigLock does not replace GitHub branch protection. Remote merge authority relies on repository owners configuring `riglock ci-verify` as a required check on protected branches.
- **No secret-content scanning:** RigLock does NOT scan source code for secret contents (hardcoded keys, tokens, or credentials). If you want secret scanning, add a dedicated scanner (such as gitleaks or GitHub secret scanning) to your required CI checks.
- **Zero forced Git hooks & non-invasive chaining:** Default `--yes` and recommended interactive setup leave `.git/hooks/` untouched (`Manual / CI only` via `riglock check`). When you opt in with `--with-hook`, hook directories are resolved via `git rev-parse --git-path hooks`, supporting `.husky`, Lefthook, and linked worktrees. Pre-existing hooks are backed up byte-for-byte with original permissions to `pre-commit.riglock.orig` and chained before RigLock's check, then restored identically on `uninstall`.

## License

[MIT](LICENSE).
