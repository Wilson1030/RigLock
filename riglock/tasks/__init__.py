"""RigLock task package: hard strike state machine, write locks, proofs, ratchet, invariants."""

from riglock.tasks.boundary import (
    CRASH_TYPES,
    run_boundary_probe,
)
from riglock.tasks.invariants import (
    add_invariant,
    check_invariants,
    verify_invariant_spec,
    verify_invariants,
)
from riglock.tasks.ledger import (
    append_ledger_record,
    iter_ledger_records,
    repo_state_dir,
    state_root,
    task_dir,
    verify_ledger_record,
)
from riglock.tasks.prompt import (
    DEFAULT_MAX_TOKENS,
    assemble_prompt_pack,
    build_task_prompt,
    estimate_tokens,
    extract_python_signature_skeleton,
    extract_ts_js_signature_skeleton,
)
from riglock.tasks.proof import (
    PROOF_SCHEMA,
    build_proof_envelope,
    check_assertion_preservation,
    ci_verify,
    compute_spec_test_hashes,
    prove_task,
    run_red_to_green_proof,
    verify_proof_envelope,
    verify_spec_test_hashes,
)
from riglock.tasks.ratchet import (
    check_ratchet,
    compute_metrics,
    init_baseline,
)
from riglock.tasks.skeleton import init_skeleton, list_skeletons
from riglock.tasks.state import (
    TaskError,
    TaskManager,
    compute_failure_fingerprint,
    paths_overlap,
    scrubbed_env,
    stale_locks_report,
)

__all__ = [
    "CRASH_TYPES",
    "DEFAULT_MAX_TOKENS",
    "PROOF_SCHEMA",
    "TaskError",
    "TaskManager",
    "add_invariant",
    "append_ledger_record",
    "assemble_prompt_pack",
    "build_proof_envelope",
    "build_task_prompt",
    "check_assertion_preservation",
    "check_invariants",
    "check_ratchet",
    "ci_verify",
    "compute_failure_fingerprint",
    "compute_metrics",
    "compute_spec_test_hashes",
    "estimate_tokens",
    "extract_python_signature_skeleton",
    "extract_ts_js_signature_skeleton",
    "init_baseline",
    "init_skeleton",
    "iter_ledger_records",
    "list_skeletons",
    "paths_overlap",
    "prove_task",
    "repo_state_dir",
    "run_boundary_probe",
    "run_red_to_green_proof",
    "scrubbed_env",
    "stale_locks_report",
    "state_root",
    "task_dir",
    "verify_invariant_spec",
    "verify_invariants",
    "verify_ledger_record",
    "verify_proof_envelope",
    "verify_spec_test_hashes",
]
