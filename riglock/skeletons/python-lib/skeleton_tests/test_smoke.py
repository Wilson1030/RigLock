"""Skeleton smoke test: proves the package imports without extra dependencies.

This file is materialized as ``tests/test_smoke.py`` by ``riglock skeleton init``.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import python_lib  # noqa: E402


class TestSkeleton(unittest.TestCase):
    def test_happy_package_imports(self) -> None:
        self.assertTrue(python_lib.__doc__)


if __name__ == "__main__":
    unittest.main()
