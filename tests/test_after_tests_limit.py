"""A process that hangs after its last test is ended on a limit of its own."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from pkcs11_check.core import child_progress, file_runner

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
else:
    time.sleep(float(sys.argv[2]))
"""


def _run(tmp_path: Path, where: str, seconds: float) -> tuple[bool, float]:
    """Whether the process was ended as a timeout, and how long it was given."""
    log = tmp_path / "log.jsonl"
    env = {
        "PATH": "",
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        child_progress.PROGRESS_ENV: str(child_progress.progress_file_for(log)),
        "PKCS11_CHECK_UNIT_CHILD": "1",
    }
    cmd = [sys.executable, "-c", _CHILD, where, str(seconds), "--timeout", "1"]
    started = time.monotonic()
    returncode, _out, _err, observation = file_runner._run_subprocess_tee(cmd, env=env, timeout=40)
    ended = observation["termination"]["kind"] == "timeout"
    assert ended == (returncode == 124), (returncode, observation)
    return ended, time.monotonic() - started


@pytest.mark.parametrize("where", ["after-tests", "unload"])
def test_a_hang_after_the_last_test_does_not_wait_for_the_file_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    monkeypatch.setattr(file_runner, "_AFTER_TESTS_MIN_SECONDS", 3)

    ended, waited = _run(tmp_path, where, 60)

    assert ended
    assert waited < 30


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
