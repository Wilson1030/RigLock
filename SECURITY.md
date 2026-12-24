# Security Policy

RigLock is a local-first guardrail and orchestration tool. It executes locally using your Git repository, local files, and environment variable presence checks.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2.0` | No (upgrade to latest `0.2.x`) |

## Security Boundaries

- **Local-first, zero telemetry by default:** Detection, solving, template rendering, and static checks run locally with zero telemetry or machine identifiers. Interactive CLI runs perform a read-only version check (24h cache, `1.5s` timeout, npm registry with GitHub Releases fallback) and default-on auto-update for `npm-global` and `archive` installs (SHA-256 verified against `SHA256SUMS.txt`, fail-closed on mismatch; `git-clone` dev repos are never mutated). CI/test environments (`CI=true`, `GITHUB_ACTIONS=true`, `PYTEST_CURRENT_TEST`) skip all update network calls automatically. Disable anytime via `riglock config set auto_update false`, `riglock config set update_check false`, `RIGLOCK_NO_AUTO_UPDATE=1`, `RIGLOCK_NO_UPDATE_CHECK=1`, or `--offline`.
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
