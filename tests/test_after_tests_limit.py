"""A process that hangs after its last test is ended on a limit of its own."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import child_progress, file_runner
from pkcs11_check.core._crash_classify import crash_classification

_FILE_LIMIT = 40

_CHILD = """
import os, sys, time
from pkcs11_check.core import child_progress

child_progress.begin()
child_progress.note_module_load()
if sys.argv[1] == "after-tests":
    child_progress.note_after_tests()
    time.sleep(float(sys.argv[2]))
elif sys.argv[1] == "unload":
    child_progress.note_after_tests()
    child_progress.end()
    time.sleep(float(sys.argv[2]))
elif sys.argv[1] == "in-unload":
    child_progress.note_after_tests()
    child_progress.note_closing("unload")
    time.sleep(float(sys.argv[2]))
else:
    time.sleep(float(sys.argv[2]))
"""


def _run(tmp_path: Path, where: str, seconds: float) -> tuple[bool, float]:
    """Whether the process was ended as a timeout, and how long it was given."""
    observation, waited = _observe(tmp_path, where, seconds)
    return observation["termination"]["kind"] == "timeout", waited


def _observe(tmp_path: Path, where: str, seconds: float) -> tuple[dict[str, Any], float]:
    log = tmp_path / "log.jsonl"
    env = {
        "PATH": "",
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        child_progress.PROGRESS_ENV: str(child_progress.progress_file_for(log)),
        "PKCS11_CHECK_UNIT_CHILD": "1",
    }
    cmd = [sys.executable, "-c", _CHILD, where, str(seconds), "--timeout", "1"]
    started = time.monotonic()
    returncode, _out, _err, observation = file_runner._run_subprocess_tee(
        cmd, env=env, timeout=_FILE_LIMIT
    )
    ended = observation["termination"]["kind"] == "timeout"
    assert ended == (returncode == 124), (returncode, observation)
    return observation, time.monotonic() - started


@pytest.mark.parametrize("where", ["after-tests", "unload"])
def test_a_hang_after_the_last_test_does_not_wait_for_the_file_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    monkeypatch.setattr(file_runner, "_AFTER_TESTS_MIN_SECONDS", 3)

    ended, waited = _run(tmp_path, where, 60)

    assert ended
    assert waited < 30


@pytest.mark.parametrize(
    ("where", "limit", "text"),
    [
        ("after-tests", 40, "timed out while it closed, after its last test had ended"),
        ("in-tests", 4, "timed out without completing -- completion and progress unknown"),
    ],
)
def test_the_record_says_whether_a_test_was_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, limit: int, text: str
) -> None:
    monkeypatch.setattr(file_runner, "_AFTER_TESTS_MIN_SECONDS", 3)
    monkeypatch.setattr(sys.modules[__name__], "_FILE_LIMIT", limit)

    observation, _ = _observe(tmp_path, where, 60)
    record = crash_classification(
        returncode=124, target="test_a.py", timed_out=True, observation=observation
    )

    assert text in str(record["summary"])
    assert (record["reason"], record["outcome"]) == ("probe_incomplete", "fail")


def test_the_tests_themselves_keep_the_file_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(file_runner, "_AFTER_TESTS_MIN_SECONDS", 3)

    ended, waited = _run(tmp_path, "in-tests", 8)

    assert not ended and waited >= 8


def test_the_limit_fits_a_slow_module(tmp_path: Path) -> None:
    # --timeout 1 does not leave a provider that needs some seconds to close without time.
    ended, waited = _run(tmp_path, "after-tests", 8)

    assert not ended and waited >= 8


def test_an_ended_process_leaves_no_cut_off_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "log.jsonl"
    log.write_text("", encoding="utf-8")
    _run(tmp_path, "unload", 0)

    child_progress.settle(log)

    assert log.read_text(encoding="utf-8") == ""
    assert not child_progress.progress_file_for(log).exists()


@pytest.mark.parametrize("code", [1, -9])
def test_a_process_that_was_ended_in_the_unload_is_a_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """``taskkill /F`` on Windows gives it the exit code 1, a signal elsewhere its number."""
    monkeypatch.setattr(file_runner, "_AFTER_TESTS_MIN_SECONDS", 3)
    real = file_runner.build_process_observation
    monkeypatch.setattr(
        file_runner,
        "build_process_observation",
        lambda **fields: real(**fields | {"returncode": code}),
    )
    monkeypatch.setattr(file_runner, "is_crash_returncode", lambda _code: code < 0)

    observation, _ = _observe(tmp_path, "in-unload", 60)

    assert observation["closing"] == "unload"
    assert observation["termination"]["kind"] == "timeout"
