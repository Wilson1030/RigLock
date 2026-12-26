"""Strike-5 effective runner configuration regressions. // CHANGED"""

import pytest

from riglock.harnesses import git_gate
from tests.test_audit_strike1 import _git, _init_repo


@pytest.mark.parametrize("name,source", [
    ("pytest.ini", "[pytest]\naddopts = -kok\nADDOPTS = -q"),
    ("conftest.py", 'def pytest_configure(config):\n    config.option.keyword = config._parser.parse(["-" "k", "ok"]).keyword'),
    ("noxfile.py", 'def tests(session):\n    session.run("pytest", "-" "mfast")'),
    ("runner.py", 'subprocess.run(["pytest", "-" "p", "no:cacheprovider"])'),
    ("tests/test_runner.py", 'def test_run():\n    pytest.main(["--" "ignore", "bad"])'),
])
def test_runner_flags(tmp_path, name, source):
    _init_repo(tmp_path)
    (tmp_path / name).write_text(source + "\n", encoding="utf-8")
    _git(tmp_path, "add", name)
    hits = git_gate.check_anti_gaming(tmp_path, ("--cached",))
    assert any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits)


def test_unrelated_toml_block(tmp_path):
    _init_repo(tmp_path)
    path = tmp_path / "pyproject.toml"
    original = '[tool.pytest.ini_options]\naddopts = "-kok"\n'
    path.write_text(original, encoding="utf-8")
    _git(tmp_path, "add", path.name)
    _git(tmp_path, "commit", "-m", "existing options")
    path.write_text(original + '[tool.other]\nvalues = [\n  "a",\n]\n', encoding="utf-8")
    _git(tmp_path, "add", path.name)
    assert not git_gate.check_anti_gaming(tmp_path, ("--cached",))
    _git(tmp_path, "commit", "-m", "other settings")
    assert not git_gate.check_anti_gaming(tmp_path, ("HEAD~1..HEAD",))


def test_case_sensitive_options_and_snippet_fallback():
    assert git_gate._pytest_options("[pytest]\nADDOPTS = -kok", "pytest.ini") == []
    assert git_gate._pytest_options("[pytest]\naddopts = -q\naddopts = -kok", "pytest.ini") == ["-kok"]
    assert git_gate._runner_flags('    session.run("pytest", "-k", "ok")', True) == {1: "-k"}
