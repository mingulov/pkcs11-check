"""The module is taken out of memory after C_Finalize, as a program with plug-ins does."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import _platform
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_finalize_live_threads as live
from tests.test_native_contract_fixture import contract_fixture_so as contract_fixture_so
from tests.test_unload_at_exit import leaves_the_memory as leaves_the_memory

only_posix = pytest.mark.skipif(sys.platform == "win32", reason="the fault is built for POSIX")


@pytest.fixture(autouse=True)
def _fresh_records() -> Any:
    classification.clear()
    yield
    classification.clear()


def _run(module: Path, monkeypatch: pytest.MonkeyPatch, mode: str, *, idle: bool) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", mode)
    config = SimpleNamespace(module=module, slot=0, pin=None, interface="auto")
    test = live.TestUnloadAfterFinalize()
    (test.test_unload_with_an_idle_thread if idle else test.test_unload_and_load_again)(config)


def _failure(module: Path, monkeypatch: pytest.MonkeyPatch, mode: str, *, idle: bool) -> Any:
    with pytest.raises(pytest.fail.Exception):
        _run(module, monkeypatch, mode, idle=idle)
    (record,) = classification.get_records()
    return record


@pytest.mark.parametrize("idle", [False, True])
def test_a_module_that_leaves_nothing_behind_passes(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch, idle: bool
) -> None:
    _run(contract_fixture_so, monkeypatch, "random", idle=idle)
    assert classification.get_records() == []


@only_posix
def test_a_thread_that_ends_after_the_unload_calls_into_the_module(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control leg has no such thread any more and passes."""
    _run(contract_fixture_so, monkeypatch, "random-thread-data", idle=False)
    found = _failure(contract_fixture_so, monkeypatch, "random-thread-data", idle=True)
    assert (found.reason, found.kind) == ("crash", "lifecycle")
    assert "after the module was unloaded" in found.summary


@only_posix
@pytest.mark.parametrize("idle", [False, True])
def test_a_thread_of_the_module_itself_that_goes_on(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch, idle: bool
) -> None:
    """The thread can hit the missing memory before the unload returns, or later."""
    found = _failure(contract_fixture_so, monkeypatch, "random-own-thread", idle=idle)
    assert found.reason == "crash"
    assert re.search("(while|after) the module was unloaded", found.summary), found.summary


@pytest.mark.parametrize("idle", [False, True])
def test_a_crash_of_the_unload_itself(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch, idle: bool
) -> None:
    found = _failure(contract_fixture_so, monkeypatch, "random-segv-exit", idle=idle)
    assert found.reason == "crash"
    # With musl the module stays in memory, and dies when the process ends.
    assert re.search("while the module was unloaded|after the module was closed", found.summary)


def test_an_error_that_the_module_deals_with_itself_is_no_crash(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a module on Windows raises one here, as its loader does for a library on demand."""
    _run(contract_fixture_so, monkeypatch, "random-own-error-exit", idle=False)


@pytest.mark.parametrize(
    ("code", "fault"),
    [
        (0xC0000005, True),  # access violation
        (0xC00000FD, True),  # stack overflow
        (0xC06D007E, False),  # the loader of libraries on demand
        (0xE06D7363, False),  # an exception of C++
        (0x80000003, False),  # breakpoint
        (0x40010006, False),  # a debug text
    ],
)
def test_the_codes_that_mean_a_fault_of_the_unload_on_windows(code: int, fault: bool) -> None:
    assert _platform.is_system_fault(code) == fault


@only_posix
def test_a_module_that_works_only_once(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The common rules judge the code, as for each other call."""
    with pytest.raises(CkrAssertionError) as refused:
        _run(contract_fixture_so, monkeypatch, "random-only-once", idle=False)
    assert refused.value.operation == "C_Initialize"
    assert "loaded again" in str(refused.value) and "CKR_FUNCTION_FAILED" in str(refused.value)


_UNLOADED = """TOKEN_KIND:configured
WORKERS:1
JOIN_FIRST:1
WORKER_DONE:0
FINALIZE_ENTER
FINALIZE_RV=0x00000000
UNLOAD_ENTER
UNLOADED:{}
LOADED_AGAIN
OK
"""


def _verdict(stdout: str) -> live.OutcomeDecision:
    return live.decide_finalize_outcome(
        live.parse_child_records(stdout),
        workers=1,
        join_first=True,
        throwaway=False,
        context="unload",
        unload=True,
    )


def test_a_module_that_stays_in_memory_is_no_pass() -> None:
    """A library may keep itself loaded. Nothing was unloaded then, so nothing was tested."""
    assert _verdict(_UNLOADED.format(1)).outcome == "pass"
    stays = _verdict(_UNLOADED.format(0))
    assert stays.outcome == "skip" and "stays in memory" in stays.summary


@pytest.mark.parametrize("left_out", ["UNLOAD_ENTER\n", "UNLOADED:{}\n"])
def test_an_unload_that_is_not_reported_is_an_error_of_the_probe(left_out: str) -> None:
    found = _verdict(_UNLOADED.replace(left_out, "").format(1))
    assert (found.outcome, found.reason) == ("fail", "harness_error")


def test_a_refused_finalize_comes_before_the_unload() -> None:
    refused = _UNLOADED.format(1).replace("0x00000000", "0x00000006")
    assert _verdict(refused).outcome == "xfail"


def test_the_library_is_closed_as_often_as_it_was_opened(leaves_the_memory: Path) -> None:
    raw = RawPKCS11.from_lib(str(leaves_the_memory))
    other = RawPKCS11.from_lib(str(leaves_the_memory))
    assert raw.unload_library() is False, "somebody else still has it open"
    with pytest.raises(RuntimeError, match="not loaded"):
        raw.unload_library()
    assert other.unload_library() is True
    other.load_library_again()
    assert int(other.C_Initialize(None)) == 0
    assert other.call_log["C_Initialize"] == 1
    assert other.unload_library() is True


def test_only_this_child_gets_the_memory_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    given: list[Any] = []

    def probe(*_args: Any, env: Any = None, **_kw: Any) -> Any:
        given.append(env)
        raise RuntimeError("stop here")

    monkeypatch.setattr(live, "run_probe", probe)
    config = SimpleNamespace(module="m", slot=0, pin=None, interface="auto")
    monkeypatch.delenv("GLIBC_TUNABLES", raising=False)
    for case in (
        live.TestUnloadAfterFinalize().test_unload_and_load_again,
        live.TestUnloadAfterFinalize().test_unload_with_an_idle_thread,
    ):
        with pytest.raises(RuntimeError, match="stop here"):
            case(config)
    ours = {"GLIBC_TUNABLES": live.SHOW_USE_OF_FREED_MEMORY} if sys.platform == "linux" else {}
    assert given == [ours] * 2
    monkeypatch.setenv("GLIBC_TUNABLES", "glibc.malloc.arena_max=1")
    with pytest.raises(RuntimeError, match="stop here"):
        live.TestUnloadAfterFinalize().test_unload_with_an_idle_thread(config)
    assert given[-1] == {}, "the user's own settings stay"
