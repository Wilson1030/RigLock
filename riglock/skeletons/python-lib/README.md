# python-lib skeleton

Standard-library-only Python library layout created by `riglock skeleton init`.

- `src/python_lib/` — library package (feature modules live here).
- `tests/` — acceptance tests (`test_<name>_happy`, `test_<name>_edge`, `test_<name>_error`).
- `.project/FEATURE_MAP.json` — closed-loop contract template (fill the 4 root fields and `features`).
- `.riglock/baseline.json` — import/API/cyclomatic ratchet baseline (`riglock ratchet check`).

Next steps:

```sh
riglock ratchet check --repo .
riglock render --repo .
riglock confirm --repo .
```
