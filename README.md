# RigLock

Platform-agnostic multi-model orchestration, 0-token Git guardrails, and cold-start blind verification.

RigLock separates coding agents from verification agents, enforces deterministic pre-commit quality gates without spending LLM tokens, and adapts cleanly to whatever AI providers and host IDE you already have.

---

## Install

Requires **Python 3.10+** and **Git**. Node.js 18+ is optional (used for the `@clack/prompts` interactive TUI; falls back automatically to the zero-dependency Python ANSI wizard when absent).

### 1. npx (Node.js)

```sh
npx riglock init
```

### 2. Release archive (zero npm dependencies)

Download `riglock-v0.1.0.tar.gz` (macOS/Linux) or `riglock-v0.1.0.zip` (Windows) from GitHub Releases, extract, and run:

```sh
# macOS / Linux
./install.sh

# Windows (PowerShell)
.\install.ps1
```

### 3. One-line installer

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/riglock/riglock/main/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/riglock/riglock/main/install.ps1 | iex
```

### 4. Git clone

```sh
git clone https://github.com/riglock/riglock.git
cd riglock
python3 -B init.py
```

Run `riglock init --yes --dry-run` (or `python3 -B init.py --yes --dry-run`) to preview changes before writing any files.

---

## Supported Hosts

| Host | Managed Entrypoint | State & Manifest | Skills Directory |
| :--- | :--- | :--- | :--- |
| **Orca** | `SOUL.md` + `dept/CHARTER.md` | `dept/manifest.json` | `dept/skills/` |
| **Claude Code** | `CLAUDE.md` | `.riglock/manifest.json` | `.claude/skills/` |
| **Codex CLI** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Cursor** | `.cursor/rules/riglock.mdc` | `.riglock/manifest.json` | — |
| **Generic** | `AGENTS.md` | `.riglock/manifest.json` | — |

Pre-existing user-owned host files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/riglock.mdc`, skills) are preserved automatically unless `--force` is passed.

---

## Subscription Degradation

RigLock maps your confirmed providers deterministically across 8 engineering tiers (`TIER_ORCHESTRATE` through `TIER_RESEARCH_EXTERNAL`):

| Active Providers | Solver Mode | Verification Boundary |
| :--- | :--- | :--- |
| **3+** (e.g. Anthropic + OpenAI + Gemini/DeepSeek) | `full-heterogeneous` | Cross-vendor blind audit + specialized light/recon tiers |
| **2** (e.g. Anthropic + OpenAI) | `dual-vendor` | Cross-vendor blind audit preserved; light/recon shared |
| **1** (single provider) | `single-vendor` | Cold-start isolation enforced (`author_dispatch_id != verifier_dispatch_id`) |
| **0** (no LLM providers) | `gate-only` | 0-token deterministic Git & static quality gates active |

> **Optional BiteLock Rust spine:** The Git hook uses `--spine auto`. The built-in Python staged check determines whether the commit passes. For a clean change, RigLock accepts the native result only when `.project/RISK_POLICY.json` exists, `bitelock` supports the staged gate, and that gate succeeds. A missing policy, missing receipt (`RECEIPT_MISSING`), or other native error leaves the Python result in effect. Use `--spine bitelock` to run the native gate directly and enforce its own policy and receipt requirements.

---

## Commands

| Command | Purpose |
| :--- | :--- |
| `riglock init` | Run the 5-step setup wizard (`--yes`, `--dry-run`, `--preset auto\|dual\|single\|gate-only`, `--theme blue\|purple`, `--no-color`, `--force`) |
| `riglock reconfigure` | Re-run the wizard pre-loaded from your existing `manifest.json` |
| `riglock doctor` | Check Python, Git, pre-commit hook wrapper, manifest schema, HMAC key, and spine |
| `riglock upgrade` | Update rendered rules and skills while preserving `manifest.json` (infers target/host from `.riglock/install-state.json`) |
| `riglock uninstall` | Restore original pre-commit hook bytes/mode and remove only RigLock-owned excludes and managed files |
| `riglock demo` | Run an isolated temporary-repo 0-token gate demo (violation -> block -> fix -> pass) |

Headless JSON subcommands (`python -B -m riglock detect`, `solve`, `doctor`, `upgrade`, `uninstall`, `pre-commit`, `demo`) are also available for CI and automation.

---

## Privacy & Security

- **100% local & zero telemetry by default:** All detection, solving, template rendering, and gate checks run locally with zero outbound network calls. Local merge telemetry is disabled unless explicitly enabled with `RIGLOCK_TELEMETRY=1` or `--telemetry`.
- **Keys never read:** `detect` checks environment variable *membership* only (`key in source`) without reading values, and strips known secret/token variables from tool version probe subprocesses.
- **HMAC boundary outside repo:** Coordinator dispatch signatures use an HMAC-SHA256 key stored outside repositories (`~/.riglock_secrets/coordinator_hmac.key`), created atomically with `0600` permissions on POSIX, and RigLock fails closed before writing files if a key path lies inside any Git repo or worktree.
- **Non-invasive Git integration:** Hook directories are resolved via `git rev-parse --git-path hooks` (supporting `.husky` and linked worktrees). Pre-existing hooks are backed up byte-for-byte with original permissions to `pre-commit.riglock.orig` and invoked from a POSIX wrapper before RigLock's check, then restored identically on `uninstall`. Ownership of host files and `.git/info/exclude` entries is tracked in `install-state.json`.

## License

MIT — see [LICENSE](LICENSE).
