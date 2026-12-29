"""A pytest warning has its own record in the report log. It has no PIN in it either."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_process_log_cli import _run

_PIN, _SO_PIN = "Echo-48291", "77345"
_BODY = """
import os
import warnings

class Told(UserWarning):
    def __init__(self, first, second):
        super().__init__(first, second)
        self.text = f"refused {first} for {second}"

    def __str__(self):
        return self.text

def test_warns():
    pin, so_pin = os.environ["P11TEST_PIN"], os.environ["P11TEST_SO_PIN"]
    warnings.warn(f"login with {pin}")
    warnings.warn(Told(so_pin, pin))
    warnings.warn("an ordinary one", DeprecationWarning)
"""
_WORKERS = """
[[worker]]
id = "a"
slot = 0
independent = true
env = { DEMO_CONF = "one" }
[[worker]]
id = "b"
slot = 0
independent = true
env = { DEMO_CONF = "two" }
"""


def _check(folder: Path, shown: str, log: Path) -> None:
    texts = {"console": shown} | {
        path.relative_to(folder).as_posix(): path.read_bytes().decode("utf-8", "replace")
        for path in folder.rglob("*")
        if path.is_file() and path.name != "test_a.py"
    }
    secret = re.compile(rf"{_PIN}|(?<![0-9]){_SO_PIN}(?![0-9])")
    assert [name for name, text in texts.items() if secret.search(text)] == []
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    warned = {
        (record["category"], str(record["message"]))
        for record in records
        if record.get("$report_type") == "WarningMessage"
    }
    assert warned >= {
        ("UserWarning", "login with <redacted>"),
        ("Told", "refused <redacted> for <redacted>"),
        ("DeprecationWarning", "an ordinary one"),
    }


@pytest.mark.parametrize("mode", ["none", "file", "test", "workers"])
def test_the_report_log_of_a_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.setenv("P11TEST_PIN", _PIN)
    monkeypatch.setenv("P11TEST_SO_PIN", _SO_PIN)
    args = ("--isolation", mode)
    if mode == "workers":
        (tmp_path / "workers.toml").write_text(_WORKERS, encoding="utf-8")
        args = ("--worker-config", "workers.toml", "--workers", "2")
    done, _ = _run(tmp_path, _BODY, *args, "-o", "json", "--output-file", "out/results.json")
    assert done.returncode == 0, done.stdout + done.stderr
    _check(tmp_path, done.stdout + done.stderr, tmp_path / "out" / "report.jsonl")


def test_the_report_log_of_pytest_xdist(tmp_path: Path) -> None:
    (tmp_path / "test_a.py").write_text(_BODY, encoding="utf-8")
    options = ["-n", "2", "--report-log", "report.jsonl", "-p", "no:cacheprovider"]
    done = subprocess.run(
        [sys.executable, "-m", "pytest", *options, "test_a.py"],
        cwd=tmp_path,
        env={**os.environ, "P11TEST_PIN": _PIN, "P11TEST_SO_PIN": _SO_PIN},
        capture_output=True,
        encoding="utf-8",
        timeout=240,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "login with <redacted>" in done.stdout
    _check(tmp_path, done.stdout + done.stderr, tmp_path / "report.jsonl")
