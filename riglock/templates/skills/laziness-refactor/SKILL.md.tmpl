---
name: laziness-refactor
description: Refactor for simplicity, shallow nesting, and zero duplication to pass `git_gate.py` AST simplicity gates.
---

# Laziness Refactor

Mount when `git_gate.py` flags `SIMPLICITY_*` violations or when simplifying verbose/duplicated code.

## 1. Mechanical Thresholds (`RISK_POLICY.json` -> `simplicity`)
- `max_function_lines`: `<= 60`
- `max_nesting_depth`: `<= 4`
- `max_cyclomatic_complexity`: `<= 10`
- `loc_budget`: `<= 400` net LOC added per task
- Zero unused imports (`SIMPLICITY_UNUSED_IMPORT`)

## 2. Refactoring Rules
1. **Extract Shared Helpers**: Parameterize duplicated logic into one helper or data table.
2. **Flatten Nesting**: Use early returns and guard clauses (`<= 4`).
3. **Uniform Dispatch**: Replace long `if/elif` chains with a mapping or shared path.
4. **Delete Dead Code**: Remove unused imports, unreachable branches, and speculative flags.
5. **Preserve Behavior**: Re-run `fast_test_cmd` and `git_gate.py`; never weaken assertions.
