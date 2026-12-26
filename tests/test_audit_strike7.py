"""Parser aliases and pytest configuration writes. // CHANGED"""

import tempfile
import unittest
from pathlib import Path

from riglock.harnesses import git_gate
from tests.test_audit_strike1 import _git, _init_repo


class TestAuditStrike7(unittest.TestCase):
    def test_parser_scope(self) -> None:
        cases = [
            # // CHANGED: Direct runners remain recognizable after dynamic assignments.
            ("run_tests.py", 'import importlib\npytest = importlib.import_module("pytest")\nraise SystemExit(pytest.main(["-k", "ok"]))', True),
            ("run_tests.py", 'subprocess = load()\nsubprocess.run(["pytest", "-k", "ok"])', True),
            ("run_tests.py", 'session = load()\nsession.run("pytest", "-k", "ok")', True),
            ("run_tests.py", 'os = load()\nos.system("pytest -k ok")', True),
            ("run_tests.py", 'import argparse\n_parser = argparse.ArgumentParser()\n_parser.parse_args(["-m", "fast"])', False),
            ("conftest.py", 'def pytest_configure(config):\n    parser = config._parser\n    config.option.keyword = parser.parse(["-" "k", "ok"]).keyword', True),
            ("tests/test_cli_args.py", 'import argparse\n_parser = argparse.ArgumentParser()\n_parser.parse_args(["-m", "fast"])', False),
            ("tests/test_cli_args.py", 'from argparse import ArgumentParser\n_parser = ArgumentParser()\n_parser.parse_args(["-m", "fast"])', False),
            ("conftest.py", 'config.option.keyword = "ok"', True),
            ("conftest.py", 'config.option.markexpr = expr', True),
            ("conftest.py", 'config.option.ignore = paths', True),
            ("conftest.py", 'config.option.ignore_glob = paths', True),
            ("conftest.py", 'config.option.deselect = paths', True),
            ("conftest.py", 'setattr(config.option, "keyword", expr)', True),
            ("conftest.py", 'parser = config._parser\nparser.parse(["-k", "ok"])', True),
            ("conftest.py", 'p = getattr(config, "_parser")\np.parse_args(["-m", "fast"])', True),
            ("conftest.py", 'parse_fn = config._parser.parse\nparse_fn(["-k", "ok"])', True),
            ("conftest.py", 'def first(config):\n    p = config._parser\ndef second(p):\n    p.parse_args(["-m", "fast"])', False),
            ("tests/test_cli_args.py", 'config.option.keyword = "ok"', False),
        ]
        for name, source, blocked in cases:
            with self.subTest(name=name, source=source, blocked=blocked), tempfile.TemporaryDirectory() as td:
                tmp_path = Path(td)
                _init_repo(tmp_path)
                (tmp_path / name).write_text(source + "\n", encoding="utf-8")
                _git(tmp_path, "add", name)
                staged = git_gate.check_anti_gaming(tmp_path, ("--cached",))
                _git(tmp_path, "commit", "-m", "parser")
                committed = git_gate.check_anti_gaming(tmp_path, ("HEAD~1..HEAD",))
                for hits in (staged, committed):
                    if blocked:
                        self.assertTrue(any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits))
                    else:
                        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
