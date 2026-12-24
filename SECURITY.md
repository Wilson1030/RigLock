# Security Policy

RigLock is a local-first guardrail and orchestration tool. It executes locally using your Git repository, local files, and environment variable presence checks.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No (upgrade to latest `0.3.x`) |

## Security Boundaries

- **Local-first, zero telemetry by default:** Detection, solving, template rendering, and static checks run locally with zero telemetry or machine identifiers.
- **Tiered, detached updates & notifications:** Non-TTY (agent) CLI runs never perform inline network calls; at most once per 24h they acquire a non-blocking OS advisory lock and spawn a stdlib-only detached updater (`riglock/selfupdate.py`) outside the install directory that waits for the parent PID to exit before swapping code. Within the same `0.N.*` line (or same `M.*` after 1.0), updates install silently for `npm-global` (exact `@wilson1030/riglock@<ver>`) and `archive` (SHA-256 verified against `SHA256SUMS.txt`, fail-closed) installs; `git-clone` and `ephemeral` (`npx`) installs are never mutated. Cross-`0.N` / major updates never install silently and require explicit `--accept-major <exact_ver>` matching the offered version. CI/test environments (`CI=true`, `GITHUB_ACTIONS=true`, `PYTEST_CURRENT_TEST`) skip all update network calls automatically. The optional GitHub Action input `update-notice: "true"` performs a single read-only npm GET with a hard 2s timeout. Disable anytime via `riglock config set auto_update false`, `riglock config set update_check false`, `riglock config set update_notify false`, `RIGLOCK_NO_AUTO_UPDATE=1`, `RIGLOCK_NO_UPDATE_CHECK=1`, or `--offline`.
- **Windows `riglock://` protocol handler:** On Windows, desktop toast buttons register a per-user `HKCU` AUMID and `riglock://` URI handler (no admin required). URI arguments are strictly untrusted and ignored; the handler only consents to the version already recorded in `updater_journal.json["major_offer"]`. Linux uses `notify-send` (`-A` dispatched outside the updater lock; no-op when headless). macOS uses `terminal-notifier` if present, otherwise plain `osascript` notification (no custom icon or buttons).
- **Per-repo lazy entrypoint refresh:** Managed repo files (`CLAUDE.md`, `AGENTS.md`, skills) record their `sha256` in `install-state.json`. On interactive TTY runs inside a repo after a CLI upgrade, RigLock refreshes only unmodified managed files and skips/warns on user-modified files. Non-TTY agent runs never write repo files. Passing `--force` explicitly overwrites user-owned host files.
- **Environment variable handling:** Provider detection checks only key presence (`key in source`) and does not read API key values. Gate and verification subprocesses run with a scrubbed environment allowlist.
- **HMAC trust boundary:** Coordinator dispatch signatures use an HMAC-SHA256 key stored outside repositories (`~/.riglock_secrets/coordinator_hmac.key`, created with `0600` permissions on POSIX). RigLock fails closed if the key path resolves inside any Git repository or worktree.
- **Confined prompt assembly:** `riglock task prompt` reads only regular files inside the task worktree and refuses external symlinks and junctions.
- **Non-invasive Git hooks:** Default setup leaves `.git/hooks/` untouched. When you opt in with `--with-hook`, existing hooks are backed up byte-for-byte before chaining.

### Out of Scope

- **Secret-content scanning:** RigLock does not scan source code for hardcoded secrets, tokens, or credentials. Pair it with a dedicated scanner (such as gitleaks or GitHub secret scanning) in CI.
- **Remote branch protection:** RigLock does not replace GitHub branch protection rules. Configure `riglock ci-verify` as a required check on protected branches to enforce remote merge authority.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately via **GitHub Security Advisories**:

1. Open the repository's [Security tab](https://github.com/Wilson1030/RigLock/security/advisories/new).
2. Click **Report a vulnerability**.
3. Include a concise description, affected version, reproduction steps, and potential impact.

We aim to acknowledge reports within 72 hours and provide a remediation plan or status update as quickly as possible after reproducing the issue.
