# Contributing to RigLock

Thanks for your interest in contributing. RigLock is a local-first orchestration and guardrail tool with a zero-dependency Python core and a thin TypeScript/Node CLI wrapper.

## Scope & Principles

- **Deterministic before LLM:** Prefer AST rules, static checks, and reproducible tests over prompt text.
- **Zero forced hooks & zero telemetry:** Never install runtime hooks or send outbound network traffic by default.
- **Honest metrics:** Do not add unmeasured claims, synthetic benchmarks, or inflated ratios.
- **Minimal dependencies:** Keep the Python core free of third-party runtime dependencies (Python 3.10+ stdlib only).

## Development Setup

Requirements: **Python 3.10+**, **Git**, and **Node.js 18+** (optional for the CLI wrapper).

```sh
git clone https://github.com/Wilson1030/RigLock.git
cd RigLock
npm ci && npm run build
```

For strict linting and type checking (matches CI):

```sh
python -m pip install mypy==1.14.1 ruff==0.8.6
```

## Running Checks Before Opening a PR

Run the same checks CI runs:

```sh
# Lint & static quality gate
python -m ruff check .
python -B riglock/harnesses/static_quality_gate.py --repo . --typecheck --require-tool mypy --require-tool ruff

# Python test suite (includes real Git hook execution tests)
python -B -m unittest discover -s tests -v

# Zero-token staged check and offline demo
python -B -m riglock check
python -B -m riglock demo

# Node CLI smoke test
node bin/riglock.js --help
node bin/riglock.js demo
npm run typecheck
```

## Pull Request Guidelines

- Keep PRs focused on one logical change. Do not bundle unrelated refactors or formatting churn.
- Add or update tests in `tests/` for every behavioral change, especially for gate rules, HMAC verification, and hook preservation.
- If you add a new host adapter, keep existing user-owned host files untouched unless `--force` is passed.
- Do not commit secrets, API keys, local telemetry logs, or generated build artifacts (`dist/`, `*.pyc`).
- Verify `scripts/build_release.py --check` passes if you modify packaging or template manifests.

## Reporting Bugs & Suggesting Hosts

Use the issue templates under `.github/ISSUE_TEMPLATE/` for bug reports, feature requests, and new host adapter proposals. For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of opening a public issue.
