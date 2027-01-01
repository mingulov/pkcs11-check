"""Who gets the signals of a program, with a native module that takes some of them."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.testcases import test_signal_handlers as handlers
from tests.test_native_contract_fixture import contract_fixture_so as contract_fixture_so
from tests.test_unload_at_exit import leaves_the_memory as leaves_the_memory
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
_POSIX = pytest.mark.skipif(sys.platform == "win32", reason="Windows has no sigaction")


def _judge(module: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> tuple[str, list[str]]:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", mode)
    config: Any = SimpleNamespace(module=module, slot=0, pin=None, interface="auto")
    clear_notes()
    result = outcome(lambda: handlers.test_the_program_keeps_its_signal_handlers(config))
    return result, [each.description for each in get_notes()]


@_POSIX
def test_a_module_that_leaves_the_signals_alone(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _judge(contract_fixture_so, monkeypatch, "random") == ("pass", [])


@_POSIX
def test_a_module_that_gives_them_back(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, (told,) = _judge(contract_fixture_so, monkeypatch, "random-signals")
    assert result == "pass"
    assert "after C_Initialize: SIGPIPE, SIGSEGV: another handler" in told
    assert "after C_Finalize: all as before" in told
    assert told.endswith("The program had a handler of its own for SIGPIPE")


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux tells what is mapped")
def test_a_handler_without_code(leaves_the_memory: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = _judge(leaves_the_memory, monkeypatch, "random-signals-stay")
    assert result == "fail"
    (told,) = C.get_records()
    assert (told.reason, told.kind) == ("self_contradiction", "lifecycle")
    assert "SIGPIPE, SIGSEGV" in told.summary


def test_a_handler_that_stays_is_named() -> None:
    clear_notes()
    line = '{"SIGPIPE": "nobody"}'
    when = (handlers.AFTER_INITIALIZE, handlers.AFTER_CALLS, handlers.AFTER_FINALIZE)
    output = "".join(f'SIGNALS:{{"when": "{each}", "changed": {line}}}\n' for each in when)
    assert outcome(lambda: handlers._judge(output)) == "pass"
    (told,) = [each.description for each in get_notes()]
    assert "C_Finalize does not change that" in told


def test_a_probe_without_a_result() -> None:
    assert outcome(lambda: handlers._judge("")) == "fail"
