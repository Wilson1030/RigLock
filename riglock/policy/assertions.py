"""Pure AST constant-folding and trivial-assertion helpers (zero upward imports)."""

from __future__ import annotations

import ast
from typing import Any


def _constant_compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    try:
        if isinstance(op, ast.Eq):
            return bool(left == right)
        if isinstance(op, ast.NotEq):
            return bool(left != right)
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if isinstance(op, ast.In):
            return bool(left in right)
        if isinstance(op, ast.NotIn):
            return bool(left not in right)
    except Exception:
        return False
    return False


def constant_fold(node: ast.expr) -> tuple[bool, Any]:
    """Fold a literal-only expression to its value. Returns (ok, value)."""
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.UnaryOp):
        ok, value = constant_fold(node.operand)
        if not ok:
            return False, None
        try:
            if isinstance(node.op, ast.Not):
                return True, not value
            if isinstance(node.op, ast.USub) and isinstance(value, (int, float, complex)) and not isinstance(value, bool):
                return True, -value
            if isinstance(node.op, ast.UAdd) and isinstance(value, (int, float, complex)) and not isinstance(value, bool):
                return True, +value
            if isinstance(node.op, ast.Invert) and isinstance(value, int) and not isinstance(value, bool):
                return True, ~value
        except Exception:
            return False, None
        return False, None
    if isinstance(node, ast.BinOp):
        left_ok, left = constant_fold(node.left)
        right_ok, right = constant_fold(node.right)
        if not (left_ok and right_ok):
            return False, None
        try:
            if isinstance(node.op, ast.Add):
                return True, left + right
            if isinstance(node.op, ast.Sub):
                return True, left - right
            if isinstance(node.op, ast.Mult):
                return True, left * right
            if isinstance(node.op, ast.Div):
                return True, left / right
            if isinstance(node.op, ast.FloorDiv):
                return True, left // right
            if isinstance(node.op, ast.Mod):
                return True, left % right
            if isinstance(node.op, ast.Pow):
                if isinstance(right, (int, float, complex)) and not isinstance(right, bool) and abs(right) > 64:
                    return False, None
                if isinstance(left, (int, float, complex)) and not isinstance(left, bool) and abs(left) > 10 ** 6:
                    return False, None
                return True, left ** right
            if isinstance(node.op, ast.BitOr):
                return True, left | right
            if isinstance(node.op, ast.BitAnd):
                return True, left & right
            if isinstance(node.op, ast.BitXor):
                return True, left ^ right
        except Exception:
            return False, None
        return False, None
    if isinstance(node, ast.BoolOp):
        values: list[Any] = []
        for item in node.values:
            ok, value = constant_fold(item)
            if not ok:
                return False, None
            values.append(value)
        try:
            if isinstance(node.op, ast.And):
                result: Any = True
                for value in values:
                    result = value
                    if not value:
                        break
                return True, result
            result = False
            for value in values:
                result = value
                if value:
                    break
            return True, result
        except Exception:
            return False, None
    if isinstance(node, ast.Compare):
        current_ok, current = constant_fold(node.left)
        if not current_ok:
            return False, None
        for op, comparator in zip(node.ops, node.comparators):
            right_ok, right = constant_fold(comparator)
            if not right_ok:
                return False, None
            if not _constant_compare(op, current, right):
                return True, False
            current = right
        return True, True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        values = []
        for elt in node.elts:
            ok, value = constant_fold(elt)
            if not ok:
                return False, None
            values.append(value)
        if isinstance(node, ast.Tuple):
            return True, tuple(values)
        if isinstance(node, ast.Set):
            try:
                return True, frozenset(values)
            except TypeError:
                return False, None
        return True, list(values)
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for key_node, value_node in zip(node.keys, node.values):
            if key_node is None:
                return False, None
            key_ok, key = constant_fold(key_node)
            value_ok, value = constant_fold(value_node)
            if not (key_ok and value_ok):
                return False, None
            try:
                out[key] = value
            except TypeError:
                return False, None
        return True, out
    return False, None


def is_constant_truthy(node: ast.expr) -> bool:
    """True when the expression folds to a constant truthy value (a tautology)."""
    ok, value = constant_fold(node)
    return ok and bool(value) is True


def is_trivial_py_assert(node: ast.Assert) -> bool:
    """Return True if a Python ``assert`` statement is a constant tautology."""
    return is_constant_truthy(node.test)


def is_trivial_unittest_assert(attr: str, node: ast.Call) -> bool:
    """Return True if a ``unittest`` assertion call only checks constant literals."""
    if attr == "assertTrue" and node.args:
        return is_constant_truthy(node.args[0])
    if attr == "assertFalse" and node.args:
        ok, value = constant_fold(node.args[0])
        return ok and bool(value) is False
    if attr == "assertIsNone" and node.args:
        ok, value = constant_fold(node.args[0])
        return ok and value is None
    if attr == "assertIsNotNone" and node.args:
        ok, value = constant_fold(node.args[0])
        return ok and value is not None
    if attr == "raises":
        return False
    if attr.startswith("assert"):
        exprs = list(node.args) + [kw.value for kw in node.keywords]
        if not exprs:
            return False
        if all(constant_fold(expr)[0] for expr in exprs):
            return True
    return False
