"""Sanitization test scanning the entire repository for personal data leakage."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Build forbidden patterns dynamically so this test file does not trigger itself.
FORBIDDEN_TOKENS: tuple[str, ...] = (
    "gx" + "293",
    "Project" + "Engineering",
    "a" + "share",
    "DS" + "3063",
    ".ped" + "_secrets",
    "chief-of-" + "staff",
    "Simplified " + "Chinese",
    "F:\\" + "Obsidian-Vault",
    "D:\\" + "Orca",
    "D:\\\\" + "Orca",
    "D:/" + "Orca",
)

SCAN_EXTENSIONS = {".py", ".tmpl", ".md", ".example", ".json", ".txt", ".sh", ".ps1", ".ts", ".js", ".yml"}


class TestSanitization(unittest.TestCase):
    def test_zero_personal_data_leakage_across_repo(self) -> None:
        pattern = re.compile("|".join(re.escape(t) for t in FORBIDDEN_TOKENS), re.IGNORECASE)
        violations: list[str] = []

        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if (
                rel.startswith(".git/")
                or rel.startswith("node_modules/")
                or rel.startswith("dist/")
                or rel.startswith("dist-release/")
                or rel.startswith((".mypy_cache/", ".ruff_cache/", ".pytest_cache/"))
                or "__pycache__/" in rel
            ):
                continue
            if path.suffix.lower() not in SCAN_EXTENSIONS and path.name not in ("LICENSE", ".gitignore", ".npmignore"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(text.splitlines(), 1):
                match = pattern.search(line)
                if match:
                    violations.append(f"{rel}:{idx}: matched {match.group(0)!r}")

        self.assertEqual(violations, [], "Personal data leakage detected:\n" + "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
