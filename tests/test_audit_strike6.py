"""Strike-6 pytest argument positions. // CHANGED"""

import tempfile
import unittest
from pathlib import Path

from riglock.harnesses import git_gate
from tests.test_audit_strike1 import _git, _init_repo


class TestAuditStrike6(unittest.TestCase):
    def test_pytest_arguments(self) -> None:
        cases = [
            ('subprocess.run([sys.executable, "-m", "pip", "--version"], check=True)', False),
            ('subprocess.run([sys.executable, "-m", "pytest", "tests/"], check=True)', False),
            ('subprocess.run([sys.executable, "-m", "pytest", "-k", "ok"], check=True)', True),
            ('@pytest.mark.parametrize("flag", ["-k", "-m"])\ndef test_flag(flag): pass', False),
            ('pytest.main(["-k", "ok"])', True),
            # // CHANGED: literal argv composition and parser identity
            ('pytest.main(["tests/test_selection.py"] + ["-k", "ok"])', True),
            ('subprocess.run([sys.executable, "-m", "pytest"] + ["-k", "ok"])', True),
            ('pytest.main(("tests/",) + (*["-" + "k", "ok"],))', True),
            ('session.run("pytest", *["-k", "ok"])', True),
            ('argparse.ArgumentParser().parse_args(["-m", "fast"])', False),
            ('parser.parse_args(["-m", "fast"])', False),
            ('config._parser.parse_known_and_unknown_args(["-k", "ok"])', True),
            ('config.option.keyword = config._parser.parse(["-" "k", "ok"]).keyword', True),
            ('os.system("python -m pytest -k ok")', True),
            ('session.run("pytest", "tests/", env={"DATA": "-k"})', False),
        ]
        for source, blocked in cases:
            with self.subTest(source=source, blocked=blocked), tempfile.TemporaryDirectory() as td:
                tmp_path = Path(td)
                _init_repo(tmp_path)
                name = "conftest.py" if source.startswith("config.") else "tests/test_version.py"  # // CHANGED
                (tmp_path / name).write_text(source + "\n", encoding="utf-8")
                _git(tmp_path, "add", name)
                staged = git_gate.check_anti_gaming(tmp_path, ("--cached",))
                _git(tmp_path, "commit", "-m", "runner")
                committed = git_gate.check_anti_gaming(tmp_path, ("HEAD~1..HEAD",))
                for hits in (staged, committed):
                    if blocked:
                        self.assertTrue(any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" and "-k" in str(v) for v in hits))
                    else:
                        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
