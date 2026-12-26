"""Strike-4 runner and configuration regressions. // CHANGED"""

import tempfile
import unittest
from pathlib import Path

from riglock.harnesses import git_gate
from tests.test_audit_strike1 import _git, _init_repo


class TestAuditStrike4(unittest.TestCase):
    def test_runner_options(self) -> None:
        cases = [
            ("noxfile.py", 'def tests(session):\n    session.run("pytest", "-k", "ok")', True),
            ("conftest.py", 'def pytest_configure(config):\n    config.option.keyword = config._parser.parse(["-k", "ok"]).keyword', True),
            ("pyproject.toml", '[tool.pytest.ini_options] # opts\naddopts = "-kok"', True),
            ("pytest.ini", "[pytest]\naddopts = -''kok", True),
            ("pytest.ini", '[pytest]\naddopts = -"k"ok', True),
            ("tox.ini", "[other]\naddopts = -kok", False),
            ("setup.cfg", "[tool:pytest]\naddopts = -qkok", True),
            ("setup.cfg", "[pytest]\naddopts = -qkok", False),
        ]
        for name, source, blocked in cases:
            with self.subTest(name=name, source=source, blocked=blocked), tempfile.TemporaryDirectory() as td:
                tmp_path = Path(td)
                _init_repo(tmp_path)
                (tmp_path / name).write_text(source + "\n", encoding="utf-8")
                _git(tmp_path, "add", name)
                hits = git_gate.check_anti_gaming(tmp_path, ("--cached",))
                self.assertEqual(any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits), blocked)


if __name__ == "__main__":
    unittest.main()
