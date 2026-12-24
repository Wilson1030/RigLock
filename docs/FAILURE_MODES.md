# Reproducible Failure-Mode Comparison

RigLock replaces prose reminders with deterministic checks and process boundaries. Each failure mode below can be reproduced locally with zero API keys and zero repository writes.

| Failure Mode | Bare Coding Agent | RigLock Enforcement | Reproducible Command |
| :--- | :--- | :--- | :--- |
| 1. Author self-approval under context pressure | Same session edits code and declares its own diff verified | Rejects passing verdict when `author_dispatch_id == verifier_dispatch_id` (`SELF_APPROVAL`) | `npx @wilson1030/riglock demo` |
| 2. Skipped/weakened tests & static tampering | Under failure or token pressure, agent adds skip markers, drops assertions, or leaves broken/noisy code | 0-token `riglock check` static gate + AST assertion preservation in `riglock ci-verify` | `npx @wilson1030/riglock check` |
| 3. Unbounded context/model burn | Full-repo prompts and expensive reasoning models run on every edit and retry loop | Deterministic 8-tier routing, AST context slicing, and 2-shot ladder with rollback | `python -B -m riglock benchmark --json` |
| 4. Verifier session collision / copied verdict artifacts | Distinct verifier dispatches reuse the same session or copy an existing artifact verbatim | Pairwise exact raw-byte collision guard fails closed (`VERIFIER_COLLISION_IDENTICAL_BYTES`, exit `1`) | `python -B -m riglock verify-batch --artifact G2:d1:<file> --artifact G3:d2:<file> --json` |

## 1. Author Self-Approval Under Context Pressure

- **Failure mode:** An agent that implemented a change carries its own assumptions into review and marks the task passed without an independent check.
- **Guardrail:** `riglock/dispatch.py` and `riglock task verify` bind dispatch IDs to coordinator-signed HMAC-SHA256 receipts stored outside every Git repository and worktree. Passing verdicts are rejected when `author_dispatch_id == verifier_dispatch_id`, including in `single-vendor` mode.
- **Reproduce (offline, temporary repo, ~4–5s):**

```sh
npx @wilson1030/riglock demo
# or from a source checkout:
python -B -m riglock demo --json
```

Observed fields from `riglock demo --json` on this checkout:

- `steps[1]`: `high_risk_escalation` (`requested_risk: "fast"` -> `enforced_risk: "high"`)
- `steps[2]`: `self_approval_rejected` (`error_code: "SELF_APPROVAL"`)
- `steps[3]`: `independent_verify_and_ci` (`verify_state: "ready_to_merge"`, `proof_schema: "riglock-proof-v1"`, `ci_verify_status: "pass"`)
- `steps[4]`: `ledger_and_stats` (`verified_records: 3`, `rejected_hmac_records: 0`)

## 2. Skipped / Weakened Tests & Static Tampering

- **Failure mode:** Under repeated failures or tight context budgets, an agent bypasses a failing test with skip markers, weakens assertions, introduces syntax/unused-import errors, or leaves narration/dead-code comments behind.
- **Guardrail:** `riglock check` (alias for `riglock pre-commit`) runs 0-token static checks against staged changes before any LLM reviewer is invoked. It covers Python syntax errors, `SIMPLICITY_*` AST rules, anti-gaming skip/assertion guards, `COMMENT_NOISE`, and user-defined `custom_diff_rules`. In pull requests, `riglock ci-verify` checks the exact `head` snapshot via `git archive` for risk escalation, AST assertion preservation, invariants, architectural ratchet, and `riglock-proof-v1` envelopes.
- **Reproduce (0 writes, 0 tokens):**

```sh
npx @wilson1030/riglock check
# or from a source checkout:
python -B -m riglock check --format json
```

On a clean staged diff, `python -B -m riglock check --format json` exits `0` with:

```json
{"status":"pass","violations":[]}
```

## 3. Unbounded Context / Model Burn

- **Failure mode:** Every edit sends full-repository context to a top-tier model, and stuck tasks loop indefinitely without a retry cap.
- **Guardrail:** `riglock/solver.py` deterministically routes work across 8 tiers (`TIER_BUILD_LIGHT`, `TIER_BUILD`, `TIER_CORE`, `TIER_AUDIT`, `TIER_VERIFY`, etc.). `context_slice.py` trims prompts to the relevant feature contract and AST skeletons within a byte/token cap. `riglock queue run` enforces a 2-shot ladder (Shot 1 on `TIER_BUILD`, Shot 2 escalated to `TIER_CORE` only when enabled) and rolls back failed features while marking transitive dependents `incomplete` with `0` model calls.
- **Reproduce (offline, deterministic mock workers, 0 API keys):**

```sh
python -B -m riglock benchmark --json
```

Observed results on this repository's `python-lib` benchmark sample (Windows run):

- `hard_pass`: `true`
- `human_interventions`: `0`
- `coordinator_tokens`: `0`
- `max_prompt_bytes`: `5191` (cap `16384`)
- `max_calls_per_feature`: `2`
- `immutable_prefix_byte_identical`: `true`
- `calls_per_feature`: `alpha=1`, `beta=1`, `gamma=2`, `delta=2` (rolled back), `epsilon=0` (dependent marked `incomplete`)

Absolute prompt byte counts vary slightly across operating systems and temp-path lengths (see [README.md](../README.md#closed-loop-queue-benchmark-step-11) for Linux vs Windows sample numbers). No KV-Cache discount or larger-repository multiplier is claimed.

## 4. Verifier Session Collision / Copied Verdict Artifacts

- **Failure mode:** Two supposedly independent verifier dispatches (or an author and verifier) produce byte-for-byte identical non-empty serialized verdict artifacts due to a runtime session collision or artifact copying. Field-level comparison misses serialization entropy and false-positives on legitimate agreement, whereas stripping/re-serializing erases formatting signals.
- **Guardrail:** `riglock/tasks/verdict_collection.py` reads exact raw bytes (`Path.read_bytes()`) and checks every unordered pair (`itertools.combinations`). Non-empty identical pairs fail closed with `VERIFIER_COLLISION_IDENTICAL_BYTES` in `riglock verify-batch`, `riglock ci-verify --verifier-artifact`, and `TaskManager.verify(..., verifier_artifacts=...)`. Empty/whitespace-only files emit `VERIFIER_ARTIFACT_EMPTY` instead of colliding; unreadable files emit `VERIFIER_ARTIFACT_UNREADABLE`.
- **Attribution & scope:** Adapted from the identical-evidence byte-identity check documented by `@inkandchoice` (`PvPro2008/interactive-stories`: [`audit/SYNTHESIS.md`](https://pvpro2008.github.io/interactive-stories/audit/SYNTHESIS.md) and [`audit/run9/FP1_GATE_PINNING.md`](https://pvpro2008.github.io/interactive-stories/audit/run9/FP1_GATE_PINNING.md)). The cited 14/14 prohibition-compression finding applies to that study's frozen 16-item corpus and encoding protocol, not as a universal law.
- **Reproduce (0 writes, 0 tokens):**

```sh
python -B -m riglock verify-batch \
  --artifact G2:disp_a:verdict.json \
  --artifact G3:disp_b:verdict_copy.json \
  --json
```

When `verdict.json` and `verdict_copy.json` contain identical non-empty bytes, `riglock verify-batch` exits `1` with `status: "fail"` and `VERIFIER_COLLISION_IDENTICAL_BYTES`.
