"""The time of a short call is a note, and nothing may be lost while an application waits."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_HANDLE_INVALID,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases import test_call_time
from pkcs11_check.testcases._probes import runner
from tests._scripted_objects import Attributes, ObjectStore, session, ulong


class _Module(ObjectStore):
    """``lost`` names what is gone after the wait."""

    seconds = 0.040

    def __init__(self, lost: str = "") -> None:
        super().__init__()
        self.lost, self.waited = lost, 0.0
        self.data: bytes | None = None
        self.now = 0.0
        self.asked = 0

    def sleep(self, seconds: float) -> None:
        self.waited += seconds
        if self.lost == "object":
            self.objects.clear()
        if self.lost == "operation":
            self.data = None

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        kind = {int(CKA_CLASS): ulong(int(CKO_SECRET_KEY))}
        return super().add(attributes | kind, out, operation)

    def C_GetSessionInfo(self, _session: int, info: Any) -> int:  # noqa: N802
        self.asked += 1
        self.now += self.seconds if self.asked != 50 else 0.7
        if self.waited and self.lost == "session":
            return int(CKR_SESSION_HANDLE_INVALID)
        if self.waited and self.lost == "connection":
            return int(CKR_DEVICE_ERROR)
        out = self.waited and self.lost == "login"
        info._obj.state = int(CKS_RW_PUBLIC_SESSION if out else CKS_RW_USER_FUNCTIONS)
        return int(CKR_OK)

    def C_DigestInit(self, _session: int, _mechanism: Any) -> int:  # noqa: N802
        self.data = b""
        return int(CKR_OK)

    def C_DigestUpdate(self, _session: int, data: Any, size: int) -> int:  # noqa: N802
        if self.data is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.data += bytes(data[:size])
        return int(CKR_OK)

    def C_DigestFinal(self, _session: int, out: Any, size: Any) -> int:  # noqa: N802
        if self.data is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if self.lost == "data":
            self.data = self.data[8:]
        digest = hashlib.sha256(self.data).digest()
        out[: len(digest)] = digest
        size._obj.value = len(digest)
        return int(CKR_OK)

    def C_GetAttributeValue(self, session: int, handle: int, *args: Any) -> int:  # noqa: N802
        if handle not in self.objects:
            return int(CKR_OBJECT_HANDLE_INVALID)
        return super().C_GetAttributeValue(session, handle, *args)


def test_the_median_and_the_slowest_call_are_a_note(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module()
    monkeypatch.setattr(test_call_time, "perf_counter", lambda: module.now)
    compliance.clear_notes()
    test_call_time.test_time_of_a_short_call(session(module))
    (note,) = compliance.get_notes()
    assert "median 40.00 ms, slowest 700.00 ms" in note.description
    assert module.asked == 100


@pytest.mark.parametrize(
    ("seconds", "timeout", "calls"), [(2.0, 120.0, 12), (2.0, None, 15), (50.0, 120.0, 1)]
)
def test_a_slow_module_makes_fewer_calls(
    monkeypatch: pytest.MonkeyPatch, seconds: float, timeout: float | None, calls: int
) -> None:
    module = _Module()
    module.seconds = seconds
    monkeypatch.setattr(test_call_time, "perf_counter", lambda: module.now)
    monkeypatch.setattr(runner, "_test_timeout", timeout)
    monkeypatch.setattr(runner, "_test_started", None)
    compliance.clear_notes()
    test_call_time.test_time_of_a_short_call(session(module))
    (note,) = compliance.get_notes()
    assert module.asked == calls and note.description.startswith(f"{calls} calls of")


def test_the_calls_around_the_wait_need_their_time_too(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module()
    module.seconds = 6.0
    monkeypatch.setattr(test_call_time, "perf_counter", lambda: module.now)
    assert "--timeout 210" in _wait(module, monkeypatch)
    assert module.waited == 0 and not module.objects


def _wait(module: _Module, monkeypatch: pytest.MonkeyPatch, seconds: int = 90) -> str:
    monkeypatch.setattr(test_call_time, "sleep", module.sleep)
    monkeypatch.setattr(runner, "_test_timeout", 180.0)
    classification.clear()
    config = SimpleNamespace(idle_seconds=seconds)
    try:
        test_call_time.test_nothing_is_lost_while_the_application_waits(session(module), config)
    except pytest.fail.Exception:
        return classification.get_records()[-1].reason
    except pytest.skip.Exception as skipped:
        return str(skipped)
    return ""


def test_a_module_that_keeps_all_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module()
    assert _wait(module, monkeypatch) == ""
    assert module.waited == 90 and not module.objects


@pytest.mark.parametrize(
    ("lost", "reason"),
    [
        ("session", "self_contradiction"),
        ("connection", "self_contradiction"),
        ("login", "wrong_result"),
        ("object", "self_contradiction"),
        ("operation", "self_contradiction"),
        ("data", "wrong_result"),
    ],
)
def test_what_is_lost_is_a_fault(monkeypatch: pytest.MonkeyPatch, lost: str, reason: str) -> None:
    assert _wait(_Module(lost), monkeypatch) == reason


def test_it_waits_only_if_asked_and_if_there_is_time(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module()
    assert "idle_seconds" in _wait(module, monkeypatch, seconds=0)
    assert "--timeout" in _wait(module, monkeypatch, seconds=170)
    assert module.waited == 0 and not module.objects
