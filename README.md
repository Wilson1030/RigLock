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
python3 init.py
```

Run `riglock init --yes --dry-run` (or `python3 init.py --yes --dry-run`) to preview changes before writing any files.

---

## Supported Hosts

| Host | Managed Entrypoint | Skills Directory |
| :--- | :--- | :--- |
| **Orca** | `SOUL.md` + `dept/CHARTER.md` + `dept/manifest.json` | `dept/skills/` |
| **Claude Code** | `CLAUDE.md` | `.claude/skills/` |
| **Codex CLI** | `AGENTS.md` | `.agents/skills/` |
| **Cursor** | `.cursor/rules/riglock.mdc` | — |
| **Generic** | `AGENTS.md` | — |

---

## Subscription Degradation

RigLock maps your confirmed providers deterministically across 8 engineering tiers (`TIER_ORCHESTRATE` through `TIER_RESEARCH_EXTERNAL`):

| Active Providers | Solver Mode | Verification Boundary |
| :--- | :--- | :--- |
| **3+** (e.g. Anthropic + OpenAI + Gemini/DeepSeek) | `full-heterogeneous` | Cross-vendor blind audit + specialized light/recon tiers |
| **2** (e.g. Anthropic + OpenAI) | `dual-vendor` | Cross-vendor blind audit preserved; light/recon shared |
| **1** (single provider) | `single-vendor` | Cold-start isolation enforced (`author_dispatch_id != verifier_dispatch_id`) |
| **0** (no LLM providers) | `gate-only` | 0-token deterministic Git & static quality gates active |

> **Optional BiteLock Rust spine:** If the `bitelock` binary is installed on `PATH`, RigLock routes supported static checks through it automatically. Otherwise, it runs on the built-in 0-dependency Python spine with identical gate semantics.

---

## Commands

| Command | Purpose |
| :--- | :--- |
| `riglock init` | Run the 5-step setup wizard (`--yes`, `--dry-run`, `--preset auto\|dual\|single\|gate-only`, `--theme blue\|purple`, `--no-color`) |
| `riglock reconfigure` | Re-run the wizard pre-loaded from your existing `manifest.json` |
| `riglock doctor` | Check Python, Git, pre-commit hook chaining, manifest schema, HMAC key, and spine |
| `riglock upgrade` | Update rendered rules and skills while preserving `manifest.json` |
| `riglock uninstall` | Remove only RigLock's fenced hook block, `info/exclude` entry, and managed files |
| `riglock demo` | Run an isolated temporary-repo 0-token gate demo (violation -> block -> fix -> pass) |

Headless JSON subcommands (`python -m riglock detect`, `solve`, `doctor`, `upgrade`, `uninstall`, `demo`) are also available for CI and automation.

---

## Privacy & Security

- **100% local:** All detection, solving, template rendering, and gate checks run locally on your machine.
- **Zero telemetry:** RigLock never makes outbound network calls during runtime.
- **Keys never read:** `detect` checks environment variable *presence* only (`bool(os.environ.get(...))`) and never reads, logs, or stores API key values.
- **HMAC boundary outside repo:** Coordinator dispatch signatures use an HMAC-SHA256 key stored outside the repository (`~/.riglock_secrets/coordinator_hmac.key`), and RigLock refuses to initialize or load a key inside `.git` or the working tree.
- **Non-invasive Git integration:** Pre-commit hooks are appended inside `# >>> RIGLOCK HOOK START >>>` / `# <<< RIGLOCK HOOK END <<<` fences so existing Husky or custom hooks are preserved, and `.project/03_EVIDENCE/` is added to `.git/info/exclude` rather than `.gitignore`.

## License

MIT — see [LICENSE](LICENSE).
