"""RigLock task package: hard strike state machine, write locks, proofs, ratchet, invariants."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from riglock.tasks.boundary import (
        CRASH_TYPES as CRASH_TYPES,
        run_boundary_probe as run_boundary_probe,
    )
    from riglock.tasks.invariants import (
        add_invariant as add_invariant,
        check_invariants as check_invariants,
        verify_invariant_spec as verify_invariant_spec,
        verify_invariants as verify_invariants,
    )
    from riglock.tasks.ledger import (
        append_ledger_record as append_ledger_record,
        iter_ledger_records as iter_ledger_records,
        repo_state_dir as repo_state_dir,
        state_root as state_root,
        task_dir as task_dir,
        verify_ledger_record as verify_ledger_record,
    )
    from riglock.tasks.prompt import (
        DEFAULT_MAX_TOKENS as DEFAULT_MAX_TOKENS,
        assemble_prompt_pack as assemble_prompt_pack,
        build_task_prompt as build_task_prompt,
        estimate_tokens as estimate_tokens,
        extract_python_signature_skeleton as extract_python_signature_skeleton,
        extract_ts_js_signature_skeleton as extract_ts_js_signature_skeleton,
    )
    from riglock.tasks.proof import (
        PROOF_SCHEMA as PROOF_SCHEMA,
        build_proof_envelope as build_proof_envelope,
        check_assertion_preservation as check_assertion_preservation,
        ci_verify as ci_verify,
        compute_spec_test_hashes as compute_spec_test_hashes,
        prove_task as prove_task,
        run_red_to_green_proof as run_red_to_green_proof,
        verify_proof_envelope as verify_proof_envelope,
        verify_spec_test_hashes as verify_spec_test_hashes,
    )
    from riglock.tasks.ratchet import (
        check_ratchet as check_ratchet,
        compute_metrics as compute_metrics,
        init_baseline as init_baseline,
    )
    from riglock.tasks.skeleton import init_skeleton as init_skeleton, list_skeletons as list_skeletons
    from riglock.tasks.state import (
        TaskError as TaskError,
        TaskManager as TaskManager,
        compute_failure_fingerprint as compute_failure_fingerprint,
        paths_overlap as paths_overlap,
        scrubbed_env as scrubbed_env,
        stale_locks_report as stale_locks_report,
    )


_EXPORTS = {
    name: module
    for module, names in {
        "boundary": "CRASH_TYPES run_boundary_probe",
        "invariants": "add_invariant check_invariants verify_invariant_spec verify_invariants",
        "ledger": "append_ledger_record iter_ledger_records repo_state_dir state_root task_dir verify_ledger_record",
        "prompt": "DEFAULT_MAX_TOKENS assemble_prompt_pack build_task_prompt estimate_tokens extract_python_signature_skeleton extract_ts_js_signature_skeleton",
        "proof": "PROOF_SCHEMA build_proof_envelope check_assertion_preservation ci_verify compute_spec_test_hashes prove_task run_red_to_green_proof verify_proof_envelope verify_spec_test_hashes",
        "ratchet": "check_ratchet compute_metrics init_baseline",
        "skeleton": "init_skeleton list_skeletons",
        "state": "TaskError TaskManager compute_failure_fingerprint paths_overlap scrubbed_env stale_locks_report",
    }.items()
    for name in names.split()
}
_MODULES = frozenset(_EXPORTS.values()) | {"verdict_collection"}
__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _MODULES:
        return import_module(f".{name}", __name__)
    module = _EXPORTS.get(name)
    if not module:
        raise AttributeError(name)
    value = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()).union(__all__, _MODULES))
