# RigLock

Coding agents frequently verify their own edits, skip checks under context pressure, or run expensive models on trivial tasks. RigLock is a local-first orchestration and guardrail layer: it routes work across 8 deterministic tiers based on the providers you already pay for, enforces cold-start verification where an author cannot approve its own dispatch, and runs 0-token static checks via `riglock check` with **zero forced Git hooks** (run manually or in CI, or opt in to pre-commit chaining with `--with-hook`). It runs on your machine with zero telemetry by default.

[![CI](https://github.com/Wilson1030/riglock/actions/workflows/ci.yml/badge.svg)](https://github.com/Wilson1030/riglock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Wilson1030/riglock?style=flat-square)](https://github.com/Wilson1030/riglock/releases/latest)
[![npm](https://img.shields.io/npm/v/riglock?style=flat-square)](https://www.npmjs.com/package/riglock)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

![RigLock interactive wizard and 0-token pre-commit demo](assets/demo.gif)

## Installation

Requires **Python 3.10+** and **Git**. Node.js 18+ is optional for the `@clack/prompts` interactive TUI; when Node is absent, RigLock falls back to its zero-dependency Python ANSI wizard.

With Node.js 18+:

```sh
npx riglock init
```

On macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/Wilson1030/riglock/main/install.sh | sh
```

On Windows (PowerShell 5.1+ or 7+):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/Wilson1030/riglock/main/install.ps1 | iex"
```

Run `riglock init --yes --dry-run` (or `python3 -B init.py --yes --dry-run`) to preview changes before writing any files. See [docs/INSTALL.md](docs/INSTALL.md) for Windows, macOS, Linux, Husky coexistence, and upgrade instructions.

<details>
<summary>Download and verify an archive manually, or clone from source</summary>

Download `riglock-v0.1.0.tar.gz` (macOS/Linux) or `riglock-v0.1.0.zip` (Windows) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Wilson1030/riglock/releases/tag/v0.1.0).

```sh
# macOS / Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf riglock-v0.1.0.tar.gz && cd riglock-v0.1.0
./install.sh
```

```powershell
# Windows (PowerShell)
Get-FileHash -Algorithm SHA256 .\riglock-v0.1.0.zip
Expand-Archive .\riglock-v0.1.0.zip -DestinationPath .
cd riglock-v0.1.0
.\install.ps1
```

Or run directly from a Git clone without npm dependencies:

```sh
git clone https://github.com/Wilson1030/riglock.git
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

RigLock maps your confirmed providers deterministically across 8 engineering tiers (`TIER_ORCHESTRATE` through `TIER_RESEARCH_EXTERNAL`). Input order does not affect the solved plan.

| Active Providers | Solver Mode | Verification Boundary |
| :--- | :--- | :--- |
| **3+** (e.g. Anthropic + OpenAI + Gemini/DeepSeek/xAI) | `full-heterogeneous` | Cross-vendor blind audit + specialized light/recon tiers |
| **2** (e.g. OpenAI + Gemini) | `dual-vendor` | Cross-vendor blind audit preserved; light/recon shared |
| **1** (single provider) | `single-vendor` | Cold-start isolation enforced (`author_dispatch_id != verifier_dispatch_id`) |
| **0** (no LLM providers) | `gate-only` | 0-token deterministic Git & static quality gates active |

![RigLock Step 3 deterministic tier routing preview](assets/wizard.png)

## Architecture

![RigLock 3-layer architecture](assets/architecture.svg)

RigLock separates host templates, deterministic tier routing with HMAC-signed dispatch boundaries, and 0-token Git guardrails. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the 8-tier contract, multi-worktree hook ownership, and Strike-1/2/3 circuit breaker.

## Commands

| Command | Purpose |
| :--- | :--- |
| `riglock init` | Run the 5-step setup wizard (`--yes`, `--dry-run`, `--with-hook`, `--no-hook`, `--preset auto\|dual\|single\|gate-only`, `--theme blue\|purple`, `--no-color`, `--force`) |
| `riglock reconfigure` | Re-run the wizard pre-loaded from your existing `manifest.json` |
| `riglock check` | Run the 0-token staged check manually or in CI (first-class alias for `riglock pre-commit`, `--spine auto\|python\|bitelock`, `--format text\|json`) |
| `riglock doctor` | Check Python, Git, guardrail mode / hook wrapper, manifest schema, HMAC key, and spine |
| `riglock upgrade` | Update rendered rules and skills while preserving `manifest.json` |
| `riglock uninstall` | Restore original pre-commit hook bytes/mode and remove only RigLock-owned excludes and managed files |
| `riglock demo` | Run an isolated temporary-repo 0-token gate demo (violation -> block -> fix -> pass) |
| `riglock pre-commit` | Alias target of `riglock check` (`--spine auto\|python\|bitelock`, `--format text\|json`) |

Headless JSON subcommands (`python -B -m riglock detect`, `solve`, `doctor`, `upgrade`, `uninstall`, `check`, `pre-commit`, `demo`) are available for CI and scripts.

## Works with BiteLock

RigLock's Git hook runs with `--spine auto`. By default, the built-in 0-dependency Python staged check determines whether a commit passes. When [BiteLock](https://github.com/Wilson1030/bitelock) is installed on `PATH` (or `~/.cargo/bin/bitelock`) and `.project/RISK_POLICY.json` exists, RigLock delegates to the native Rust gate and accepts clean native results. A missing policy, missing receipt (`RECEIPT_MISSING`), or other native error leaves the Python result in effect. Pass `--spine bitelock` to enforce BiteLock's policy and receipt gates directly.

## Privacy & Security

- **100% local & zero telemetry by default:** All detection, solving, template rendering, and gate checks run locally with zero outbound network calls. Local merge telemetry is disabled unless explicitly enabled with `RIGLOCK_TELEMETRY=1` or `--telemetry`.
- **API keys never read:** `detect` checks environment variable presence only (`key in source`) without reading values, and strips known secret and token variables from CLI version probe subprocesses.
- **HMAC boundary outside repo:** Coordinator dispatch signatures use an HMAC-SHA256 key stored outside repositories (`~/.riglock_secrets/coordinator_hmac.key`), created with `0600` permissions on POSIX. RigLock fails closed before writing files if a key path lies inside any Git repo or worktree.
- **Zero forced Git hooks & non-invasive chaining:** Default `--yes` and recommended interactive setup leave `.git/hooks/` untouched (`Manual / CI only` via `riglock check`). When you opt in with `--with-hook`, hook directories are resolved via `git rev-parse --git-path hooks`, supporting `.husky`, Lefthook, and linked worktrees. Pre-existing hooks are backed up byte-for-byte with original permissions to `pre-commit.riglock.orig` and chained before RigLock's check, then restored identically on `uninstall`.

## License

[MIT](LICENSE).
