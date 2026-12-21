# python-lib skeleton

Standard-library-only Python library layout created by `riglock skeleton init`.

- `src/python_lib/` — library package (feature modules live here).
- `tests/` — acceptance tests (`test_<name>_happy`, `test_<name>_edge`, `test_<name>_error`).
- `pyproject.toml` — strict `ruff` + `mypy` configuration (dogfooded by `mypy`/`ruff` when installed).
- `.project/FEATURE_MAP.json` — closed-loop contract template (fill the 4 root fields and `features`).
- `.project/RISK_POLICY.json` — gate policy (scope limits + toolchain opt-in).
- `.riglock/invariants/` — self-verifying invariants (red/green examples checked before acceptance).
- `.riglock/architecture_boundaries.json` — layer boundary rules enforced by `git_gate` and `ci-verify`.
- `.riglock/baseline.json` — import/API/cyclomatic ratchet baseline (`riglock ratchet check`).

Next steps:

```sh
riglock invariant verify --all --repo .
riglock ratchet check --repo .
riglock render --repo .
riglock confirm --repo .
```
