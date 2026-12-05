"""Tests for scripts/build_release.py archive creation and exclusions."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.build_release import build_release, verify_release


class TestReleaseBuilder(unittest.TestCase):
    def test_build_and_verify_release_archives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist-release"
            artifacts = build_release(output_dir=out_dir)
            self.assertTrue(artifacts["zip"].is_file())
            self.assertTrue(artifacts["tar_gz"].is_file())
            self.assertTrue(artifacts["sha256sums"].is_file())
            verify_release(artifacts)


if __name__ == "__main__":
    unittest.main()
