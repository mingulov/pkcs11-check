"""A check in a process of its own: begun now, answered later, never left behind."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import doctor_probe, preflight
from pkcs11_check.core.process_check import Begun, ProcessCheck, answers_of


def _look(folder: Path, seconds: int) -> Begun[Any]:
    return preflight.run_preflight_subprocess.begin(
        Path("module"), interface="auto", slot=0, timeout=seconds, output_path=folder / "m.json"
    )


def _login(_folder: Path, seconds: int) -> Begun[Any]:
    return doctor_probe.run_login_probe_subprocess.begin(
        Path("module"), interface="auto", slot=0, pin=b"", timeout=seconds
    )


@pytest.fixture()
def processes(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every check is a process that sleeps; these are all that were started."""
    started = []
    popen = preflight.subprocess.Popen

    def start(_command: list[str], **options: Any) -> Any:
        process = popen([sys.executable, "-c", "import time; time.sleep(60)"], **options)
        started.append(process)
        return process

    monkeypatch.setattr(preflight.subprocess, "Popen", start)
    return started


@pytest.mark.parametrize("check", [_look, _login])
def test_the_time_limit_of_a_check_counts_from_its_start(
    tmp_path: Path, processes: list[Any], check: Callable[[Path, int], Begun[Any]]
) -> None:
    begun = check(tmp_path, 1)
    time.sleep(1.1)
    asked = time.monotonic()
    answer = begun.answer()
    assert answer.status == "timeout" and "after 1s" in (
        answer.error if check is _look else answer.detail
    )
    assert time.monotonic() - asked < 1
    assert processes[0].poll() is not None


@pytest.mark.parametrize("check", [_look, _login])
def test_an_interrupt_ends_every_check_that_runs(
    tmp_path: Path, processes: list[Any], check: Callable[[Path, int], Begun[Any]]
) -> None:
    @ProcessCheck
    def interrupted() -> Any:
        yield
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        answers_of([interrupted.begin(), check(tmp_path, 60), check(tmp_path, 60)])
    assert [process.poll() is None for process in processes] == [False, False]


def test_an_interrupt_at_the_start_of_a_check_ends_the_earlier_ones(
    tmp_path: Path, processes: list[Any]
) -> None:
    def starting() -> Any:
        yield _look(tmp_path, 60)
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        answers_of(starting())
    assert processes[0].poll() is not None
