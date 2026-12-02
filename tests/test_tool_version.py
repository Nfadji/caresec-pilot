"""Regression checks for noisy Semgrep version output; no scanner required."""
import subprocess
import pytest
from scanners import run


@pytest.mark.parametrize("output,expected", [
    ("1.185.0\n", "1.185.0"),
    ("A new version of Semgrep is available.\n1.185.0\n", "1.185.0"),
    ("1.185.0\nA new version of Semgrep is available.\n", "1.185.0"),
    ("A new version 9.9.9 is available. See https://semgrep.dev/docs/upgrading\n", None),
    ("Semgrep v1.185.0\n", "1.185.0"),
    ("", None),
])
def test_semgrep_version_ignores_upgrade_notices(monkeypatch, output, expected):
    def fake_output(cmd, **kwargs):
        assert cmd == ["semgrep", "--version"]
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["timeout"] == 15
        return output
    monkeypatch.setattr(run.subprocess, "check_output", fake_output)
    assert run.get_tool_version(["semgrep", "--version"]) == expected


def test_semgrep_version_failure_returns_none(monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.TimeoutExpired(["semgrep", "--version"], 15)
    monkeypatch.setattr(run.subprocess, "check_output", fail)
    assert run.get_tool_version(["semgrep", "--version"]) is None
