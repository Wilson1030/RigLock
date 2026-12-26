"""Strike-4 runner and configuration regressions. // CHANGED"""

import pytest

from riglock.harnesses import git_gate
from tests.test_audit_strike1 import _git, _init_repo


@pytest.mark.parametrize("name,source,blocked", [
    ("noxfile.py", 'def tests(session):\n    session.run("pytest", "-k", "ok")', True),
    ("conftest.py", 'def pytest_configure(config):\n    config.option.keyword = config._parser.parse(["-k", "ok"]).keyword', True),
    ("pyproject.toml", '[tool.pytest.ini_options] # opts\naddopts = "-kok"', True),
    ("pytest.ini", "[pytest]\naddopts = -''kok", True),
    ("pytest.ini", '[pytest]\naddopts = -"k"ok', True),
    ("tox.ini", "[other]\naddopts = -kok", False),
    ("setup.cfg", "[tool:pytest]\naddopts = -qkok", True),
    ("setup.cfg", "[pytest]\naddopts = -qkok", False),
])
def test_runner_options(tmp_path, name, source, blocked):
    _init_repo(tmp_path)
    (tmp_path / name).write_text(source + "\n", encoding="utf-8")
    _git(tmp_path, "add", name)
    hits = git_gate.check_anti_gaming(tmp_path, ("--cached",))
    assert any(v["rule_id"] == "ANTI_GAMING_CONFIG_BYPASS" for v in hits) == blocked
