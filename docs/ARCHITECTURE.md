# RigLock Architecture

RigLock is organized into three decoupled layers so host conventions, model routing, and commit-time enforcement can evolve independently.

![RigLock End-to-End Execution & Governance Flow](../assets/architecture.svg)

## PED 6.0 workflow

The commands below run from a source checkout. Replace `project`, its manifest path and the example feature with your own paths and ID. Installed host instructions supply the harness directory. From that directory you can run each script directly with Python. The package version remains independent of PED.

```sh
python -B -m riglock.harnesses.ped_dispatch --manifest project/.riglock/manifest.json --role BUILD
python -B -m riglock.harnesses.context_slice --repo project --validate-map
python -B -m riglock.harnesses.context_slice --repo project --feature checkout --compact
python -B -m riglock.harnesses.context_slice --repo project --feature checkout
```

1. **Route once per decision.** Read the selected enabled tier. Reuse its owner through tests and one repair. Serialize shared changes, batch unresolved research questions and inspect overlapping work before starting another worker.
2. **Check existing work.** On local Orca, add `--run RUN_ID` and optionally `--task TASK_ID` to the routing command. The helper reads tasks and, only for ready candidates, checks worker history. Review `inspect` before retrying. A failed read returns a nonzero exit and no ready tasks. The snapshot neither starts workers nor reserves work across coordinators. Other hosts can use `--role` without Orca and check ownership through their scheduler.
3. **Select context.** The compact index retains the mapped contract and shows source ranges for relevant symbols. It skips repository-wide caller discovery. Supply `--files src/a.py,src/b.py` for explicit targets. If the contract exceeds the compact budget, use the full slice. Inspect source, callers and tests before editing. The full view reserves space for reverse callers.
4. **Verify the pinned change.** When a gate generates `AUDIT_BRIEF.md`, send its sibling `AUDIT_INDEX.md` to the verifier. Inspect the complete diff at the supplied commits, source and required evidence. Rerun the mandatory checks. A clipped preview cannot support a verdict on its own. RigLock checks signed execution evidence for Oracle-Direct. The coordinator must still establish behavioral coverage or request independent verification. Merge rechecks the clean destination branch and pinned commit.
5. **Account locally if requested.** Pass only task-exclusive logs. Keep logs, credentials and receipts outside version control.

```sh
python -B -m riglock.harnesses.token_accountant --session-file task-logs/transcript_full.jsonl --session-file task-logs/usage.json
```

Supply Pi or Codex JSONL, a Gemini transcript, or a Grok `usage.json` with its sibling `chat_history.jsonl` for model identity. To include usage in an existing `git_gate.py merge` command, add `--telemetry --telemetry-file PATH --session-file LOG`. Repeat `--session-file` for separate sources. Merge telemetry stays off by default. Only counts, model identifiers and completeness are added to the merge record.

`per_model` separates uncached input, output and cache reads. Missing or ambiguous data can leave a model unattributed or a counter null. `per_model_complete` describes the supplied logs only. It cannot detect omitted sessions or measure billing savings.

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

Routing previews use local preset IDs. Confirm availability in the target agent before dispatching, especially the `gemini-4-flash` (light) and `gemini-helium` (coding tiers) slots. DeepSeek retired the direct API alias `deepseek-reasoner`. Confirm that your Pi provider exposes the configured `deepseek/deepseek-reasoner` ID before using it. [Google Antigravity Models](https://antigravity.google/docs/models/) · [DeepSeek API Release Notes](https://api-docs.deepseek.com/news/news260424/)

### HMAC Trust Boundary & Anti-Self-Approval

`riglock/dispatch.py` isolates worker dispatches in dedicated Git worktrees and enforces a cryptographic trust boundary:

- **Key placement:** The Coordinator HMAC-SHA256 key lives outside all repositories at `~/.riglock_secrets/coordinator_hmac.key` (override via `RIGLOCK_HMAC_KEY_FILE`), created atomically with `0600` permissions on POSIX. `assert_key_outside_repo` fails closed before writing files if the key path is inside any Git working tree, `.git` directory, or `.project/03_EVIDENCE/`.
- **Anti-self-approval:** Every dispatch receipt is signed with canonical JSON over the dispatch metadata. Verification rejects any attempt where `author_dispatch_id == verifier_dispatch_id`.
- **Verifier Artifact Collision Guard (`riglock/tasks/verdict_collection.py`):** While `VERDICT_SELF_APPROVAL` / `PROOF_SELF_APPROVAL` block the same dispatch ID from approving itself, `VERIFIER_COLLISION_IDENTICAL_BYTES` detects *distinct* dispatches that emit byte-identical non-empty serialized verdict artifacts (e.g., runtime session collisions or copied reports). Comparison is strictly pairwise (`itertools.combinations`) on exact raw bytes read via `Path.read_bytes()`—never decoded, stripped, or re-serialized. Empty or whitespace-only files emit `VERIFIER_ARTIFACT_EMPTY` without firing the collision code; unreadable/oversized files emit `VERIFIER_ARTIFACT_UNREADABLE`. Duplicate resolved paths are deduplicated, originals are preserved read-only, and any violation fails closed (`status="fail"`, exit `1`, `proof_valid=false`) while keeping the `riglock-proof-v1` schema unchanged. Adapted from the blind-grading instrument discipline documented by `@inkandchoice` ([`PvPro2008/interactive-stories`](https://github.com/PvPro2008/interactive-stories): [`audit/SYNTHESIS.md`](https://pvpro2008.github.io/interactive-stories/audit/SYNTHESIS.md), [`audit/run9/FP1_GATE_PINNING.md`](https://pvpro2008.github.io/interactive-stories/audit/run9/FP1_GATE_PINNING.md)); the 14/14 prohibition-compression result is scoped to that study's frozen 16-item corpus and cited as empirical motivation rather than a universal law.
- **Cold-start verification prompt (`riglock task prompt --role verify`):** Assembles a read-only brief containing the coordinator goal, locked paths, risk tier, immutable interface signatures, hash-locked acceptance commands, 1-hop context/tests, and git diff summary while omitting author retry/Shot-1 failure-repair chatter and refusing prose docs (`CLAUDE.md`, `AGENTS.md`, rendered PRDs).

## 3. 0-Token Git Guardrails & GateSpine (Layer 3)

### Hook-Free Default & Opt-In Non-Invasive Hook Chaining

By default, RigLock leaves `.git/hooks/` untouched (`--no-hook` / `Manual / CI only`) and exposes `riglock check` (alias for `riglock pre-commit`) for manual or CI execution. When you opt in with `--with-hook`, `riglock/adapters.py` resolves hooks through `git rev-parse --git-path hooks`:
- Supports standard `.git/hooks`, `core.hooksPath` (`.husky`), and linked worktrees.
- Backs up any pre-existing `pre-commit` hook byte-for-byte with original permissions to `pre-commit.riglock.orig` and runs it before RigLock's check.
- Tracks worktree references in `pre-commit.riglock.meta.json` and `riglock-exclude.meta.json` so shared Git hooks and `.git/info/exclude` entries survive until the last RigLock-managed worktree uninstalls.

### GateSpine (`--spine auto|python|bitelock`)

`riglock/harnesses/spine_adapter.py` provides a pluggable execution spine:
- **`PythonSpine` (default):** Runs `riglock/harnesses/git_gate.py` and static checks (`AST`, `SIMPLICITY_*`, anti-gaming skip/assertion guards, banned secret/runtime filename patterns, and optional user-defined `custom_diff_rules`) with 0 LLM tokens.
- **`BiteLockSpine` (optional):** Detects native `bitelock` on `PATH` or `~/.cargo/bin/bitelock`. In `--spine auto`, RigLock runs the Python staged guard and accepts a clean native BiteLock result when `.project/RISK_POLICY.json` exists and the native gate succeeds; missing policy or `RECEIPT_MISSING` leaves the Python result in effect. `--spine bitelock` enforces BiteLock directly.

### Strike-1 / 2 / 3 Circuit Breaker

1. **Strike 1:** Local deterministic gate violation (e.g. `SIMPLICITY_UNUSED_IMPORT`) is returned as compact JSON with `file`, `line`, `reason`, and `fix_hint` for immediate local hunk repair (`TIER_BUILD_LIGHT` / author).
2. **Strike 2:** Repeated failure on the same task escalates to `TIER_AUDIT` for adversarial inspection and targeted rescue.
3. **Strike 3:** Third consecutive failure halts automated retries and escalates to the coordinator/user rather than looping.

The orchestration policy sends either repair through the gates again. Passing low-risk changes qualify for Oracle-Direct merge on deterministic evidence. High-risk changes need a cold-start verifier and coordinator-signed evidence at the external HMAC boundary before merging to `main`.

### Deterministic Ceiling Gates (comment noise, toolchain, boundaries)

All three gates are diff-scoped in `git_gate` (`gate` + `pre-commit-check`) and repo-wide in `riglock ci-verify`, with 0 LLM tokens. `ci-verify` runs every content check (invariants, ratchet, boundaries, toolchain, diff rules) against an exact `git archive` snapshot of the `head` commit and strictly validates the base policy JSON/schema, so committed violations never pass by fixing only the working tree. `pre-commit-check` reads the policy, comments and toolchain probes from the git index (`checkout-index` snapshot), including on unborn first commits.

- **`COMMENT_NOISE`:** blocks AI process-narration comments (`# CHANGED:`, `// FIXED:`, ...) and commented-out dead-code blocks on added/modified lines. Comments are located with a full-source scanner per language (Python `tokenize`; template/regex/raw-string/block-comment aware scanners for JS/TS, Rust and Go) before intersecting with added lines, so docstrings, template literals, raw strings, `# noqa`, `# type: ignore`, `# pragma:`, license headers and prose ending in `;` are never flagged. Fix hint: `Delete narration/dead-code comment; keep only non-obvious WHY comments.`
- **`run_toolchain_probe`:** auto-detects `ruff`/`mypy`/`pyright`/`tsc`/`cargo` only when a policy opts in (`"toolchain": {"typecheck": true}`); absent optional tools report explicit `SKIP` (never a fake `PASS`), while a failing tool or any `--require-tool <name>` / `require_tools` entry fails closed. Repo-local `node_modules/.bin` shims are resolved explicitly for snapshot checks. Rust probes run `cargo clippy --all-targets --offline -- -D warnings` (falling back to `cargo check`) on an isolated copy with an external `CARGO_TARGET_DIR`, so `Cargo.lock` and `target/` never dirty the worktree. `git_gate gate --typecheck --require-tool mypy` and `riglock ci-verify --typecheck --require-tool mypy` wire the same probe into production gates.
- **`architecture_boundaries`:** loaded from `.project/RISK_POLICY.json` and `.riglock/architecture_boundaries.json` (the git gate reads the boundary file from the pinned `main` commit so a worktree edit cannot bypass it). Rules support `from_glob`/`from_globs` + `forbid_import`/`forbid_imports` for Python and TS/JS imports.

### Strike -> Rule Promotion

`riglock promote` turns a recorded failure pattern into a ready-to-verify rule without manual boilerplate. Regexes are compiled before example derivation, globs must name concrete code/text extensions (unbounded `**/*` and Markdown-only AST rule scopes are rejected), and the rule is self-verified against a real in-scope path and a real out-of-scope path. `--target invariant` writes a self-verifying `.riglock/invariants/<id>.json` (red example must trigger, green example must pass before the file is accepted); `--target custom-diff-rule` appends a validated `custom_diff_rules` entry to `.project/RISK_POLICY.json` (`riglock/harnesses/git_gate.py promote` remains the harness-level entrypoint). RigLock dogfoods this layout in its own `.riglock/invariants/`, `.riglock/architecture_boundaries.json` (harness/core/CLI layers) and `.riglock/baseline.json` ratchet.

### Opt-In Telemetry

Local merge telemetry (`telemetry.jsonl`) is strictly disabled by default. It is recorded only when `RIGLOCK_TELEMETRY=1` or `--telemetry` is explicitly passed, and never leaves the local machine.

### Reproducible Failure Modes

See [docs/FAILURE_MODES.md](FAILURE_MODES.md) for three concrete, zero-API-key reproducible failure modes (self-approval rejection, skipped/weakened test & static tampering checks, and bounded context/model burn via the Step 11 benchmark).
