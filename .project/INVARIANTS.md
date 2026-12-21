# Invariants

One line per portable invariant from `.riglock/invariants/*.json`.

- `no-bare-except`: RigLock code must catch specific exception types instead of swallowing everything. — rule `forbidden_regex` pattern `^\s*except\s*:` on `riglock/**/*.py`
- `no-eval`: Never call eval() anywhere in RigLock. — rule `forbidden_call` pattern `eval` on `riglock/**/*.py`
- `no-network-in-harness`: Harness modules must stay offline: no socket/HTTP/requests imports in the deterministic gate layer. — rule `forbidden_regex` pattern `^\s*(?:import|from)\s+(?:socket|urllib|http|requests|httpx)\b` on `riglock/harnesses/**/*.py`
