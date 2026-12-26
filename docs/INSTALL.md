# Installing RigLock

RigLock requires **Python 3.10+** and **Git**. Node.js 18+ is optional: when present, `npx @wilson1030/riglock init` launches the `@clack/prompts` interactive TUI; when absent, the installers and `init.py` launch the zero-dependency Python ANSI wizard with identical flags and output.

## Windows (PowerShell 5.1 & PowerShell 7+)

Run the one-line installer in PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/Wilson1030/RigLock/main/install.ps1 | Out-String | iex"
```

What it does:
1. Downloads `riglock-v0.3.1.zip` from GitHub Releases (or clones the repository if Git is available and the archive is unreachable).
2. Stages into a temporary directory and refuses to overwrite any existing directory at `%USERPROFILE%\.riglock\app` unless it carries the `.riglock-managed-install` marker.
3. Launches the Node TUI if `node` and `node_modules` are present, otherwise runs `python -B init.py` (supporting `python`, `python3`, and `py -3`).

Override the install path or version with environment variables:

```powershell
$env:RIGLOCK_INSTALL_DIR = "$HOME\.riglock\app"
$env:RIGLOCK_VERSION = "v0.3.1"
```

## macOS & Linux

Run the POSIX shell installer:

```sh
curl -fsSL https://raw.githubusercontent.com/Wilson1030/RigLock/main/install.sh | sh
```

The script checks `python3` and `python` for version 3.10+, stages into `mktemp -d`, verifies `.riglock-managed-install` before replacing `$HOME/.riglock/app`, and starts the setup wizard.

## Node.js TUI vs. Zero-Dependency Python Archive

| Method | Runtime Needed | Interactive UI | Best For |
| :--- | :--- | :--- | :--- |
| `npx @wilson1030/riglock init` | Node.js 18+ & Python 3.10+ | `@clack/prompts` TUI | Repos already using Node/npm |
| Release `.tar.gz` / `.zip` | Python 3.10+ & Git | Python ANSI wizard | Air-gapped or Node-free machines |
| `git clone` + `python3 -B init.py` | Python 3.10+ & Git | Python ANSI wizard | Local hacking or custom builds |

To preview without writing any files (prints the planned actions only):

```sh
npx @wilson1030/riglock init --yes --dry-run
# or
python3 -B init.py --yes --dry-run
```

## Configuring 1, 2, or 3+ Subscriptions

RigLock detects CLI tools and provider environment variable presence without reading key values. You can also pass `--preset` in non-interactive runs:

- **3+ providers (`--preset auto`):** Enables `full-heterogeneous` mode. Heavy build/core tiers, verify/audit tiers, and light/recon tiers are assigned to distinct vendors.
- **2 providers (`--preset dual`):** Enables `dual-vendor` mode. Keeps cross-vendor blind audit between author and verifier while sharing light/recon capacity.
- **1 provider (`--preset single`):** Enables `single-vendor` mode. Preserves cold-start isolation (`author_dispatch_id != verifier_dispatch_id`).
- **0 providers (`--preset gate-only`):** Disables LLM routing and enforces only the 0-token deterministic Git pre-commit gates.

To switch providers, host, or cost profile (`lean`, `balanced`, `full`) later:

```sh
riglock reconfigure
```

## Hook-Free Mode vs. Opt-In Git Hooks (`--with-hook` / `--no-hook`)

RigLock **never forces Git hooks** into `.git/hooks/`:
- **Default (`--no-hook` / `--yes`):** Leaves `.git/hooks/` untouched. Run `riglock check` manually or in CI whenever you want 0-token staged checks. `riglock doctor` reports `status: "ok"` (`Hook-free mode`).
- **Opt-in (`--with-hook`):** Chains RigLock into `pre-commit` non-invasively, preserving Husky, Lefthook, or custom hooks.

```sh
# Hook-free default (manual / CI via 'riglock check')
riglock init --yes

# Explicit opt-in to chained pre-commit hook
riglock init --yes --with-hook
```

## Coexisting With Husky & Existing Pre-Commit Hooks

When you opt in with `--with-hook` (or choose the opt-in pre-commit option in interactive Step 4), RigLock resolves the active hook directory via `git rev-parse --git-path hooks`. This respects `core.hooksPath` (such as `.husky/_` or `.husky`) as well as linked Git worktrees.

When an existing `pre-commit` hook is found:
1. RigLock copies its exact bytes and POSIX file mode to `pre-commit.riglock.orig` and records metadata in `pre-commit.riglock.meta.json`.
2. RigLock writes a POSIX wrapper that executes `pre-commit.riglock.orig` first (supporting shell scripts, Python hooks, and non-zero exits) and then runs `riglock pre-commit --spine auto`.
3. Adding `.project/03_EVIDENCE/` to `.git/info/exclude` is tracked in `riglock-exclude.meta.json` so existing exclude rules are untouched.

## Checking and Approving Model Updates

```bash
riglock models check
riglock models check --json --offline --catalog ./catalog.json
riglock models update
riglock models update --yes --tiers TIER_VERIFY --offline --catalog ./catalog.json
```

RigLock checks existing manifests during `init`, `reconfigure`, and `doctor`. The update prompt defaults to Skip. A non-interactive run only reports available updates. To apply a specific set without prompting, pass `--yes --tiers` with comma-separated tier names or `all`. `--apply` also provides explicit approval. Updates preserve each selected tier’s original effort and change only its model ID.

Local discovery uses the Codex model cache when present and the installed Orca host catalog when available. `--offline` uses local files only. You can supply an optional zero-auth HTTP(S) catalog with `--catalog-url`. Discovered catalogs use a 24-hour local cache. Set a different expiry with `--ttl-hours` or bypass it with `--no-cache`. Unavailable catalogs do not prevent startup.

A catalog maps provider names to model IDs or entries with an optional `efforts` array:

```json
{"providers":{"openai":[{"id":"gpt-6.3-sol","efforts":["medium"]}]}}
```

## Updates, Auto-Update & Configuration (`riglock upgrade`, `riglock config`)

RigLock performs lightweight read-only update checks by default (24h cache at `~/.riglock/update_state.json`, `1.5s` timeout, zero telemetry) and enables safe auto-update on interactive non-CI sessions for `npm-global` and `archive` installs (`git-clone` dev trees are never mutated):

```sh
riglock upgrade --check          # Check for newer releases without modifying files
riglock upgrade --yes            # Upgrade using detected method (npm-global or SHA-256 verified archive)
riglock config list              # Show update_check and auto_update settings
riglock config set auto_update false
riglock config set update_check false
```

Archive upgrades download the release archive and `SHA256SUMS.txt` and fail closed on any checksum mismatch. Skipping an update prompt in the interactive wizard dismisses only the current session and re-prompts on the next launch. To suppress update checks or auto-updates via environment/flags, use `RIGLOCK_NO_UPDATE_CHECK=1`, `RIGLOCK_NO_AUTO_UPDATE=1`, or `--offline`. CI runners (`CI=true`, `GITHUB_ACTIONS=true`, `PYTEST_CURRENT_TEST`) skip all network calls automatically.

## Upgrading Without Losing Custom Mappings

`riglock upgrade` updates rendered host templates and skills while preserving your `manifest.json` tier assignments:

```sh
riglock upgrade
```

Target directory and host are inferred automatically from `.riglock/install-state.json` (or `dept/install-state.json` for Orca). Pass `--force` only if you want to overwrite host instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/riglock.mdc`) that you edited manually.

## Clean Uninstall

```sh
riglock uninstall
```

`uninstall` checks `install-state.json` and `pre-commit.riglock.meta.json`:
- Restores `pre-commit.riglock.orig` byte-for-byte with its original file mode (or removes `pre-commit` if RigLock created it).
- Removes only RigLock-added lines from `.git/info/exclude`.
- In multi-worktree repositories, shared Git hooks and excludes are kept alive until the last RigLock-managed worktree uninstalls.
- Removes only RigLock-owned files; user-created manifests and host files are left intact.

## Troubleshooting

Run the built-in health check first:

```sh
riglock doctor
```

Common checks and fixes:
- **`python` fail:** Ensure Python 3.10+ is on `PATH` (`python3 --version` or `py -3 --version`).
- **`hmac_key` fail:** `riglock doctor` reports `HMAC key must live outside repository working tree` (or `must never live inside .git` / `task evidence`). Your `RIGLOCK_HMAC_KEY_FILE` points inside a Git repository, `.git`, or `.project/03_EVIDENCE/`. Unset it or move it outside any repo (default: `~/.riglock_secrets/coordinator_hmac.key`).
- **`git_hook` warn:** An existing unchained `pre-commit` hook was found; run `riglock init --with-hook` to chain it, or use `riglock check` in hook-free mode.
- **BiteLock spine (`--spine bitelock`):** If you enforce `--spine bitelock` explicitly, make sure `bitelock` is on `PATH` and `.project/RISK_POLICY.json` and a current `.project/.verified_receipt.json` exist. Otherwise, keep the default `--spine auto`.
