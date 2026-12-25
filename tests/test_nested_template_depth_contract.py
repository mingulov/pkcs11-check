"""Verdict contracts of the deeply nested attribute template test.

The production test and its probe body run against a scripted module that really follows
the nested pointers: any answer to a well-formed template must pass, and a crash, a hang
or a module that no longer searches afterwards must fail.
"""

from __future__ import annotations

import contextlib
import ctypes
import io
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import rv
from pkcs11_check.raw.rv import ObjectCall
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_WRAP_TEMPLATE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_nested_template_enforcement_extended as subject
from pkcs11_check.testcases._probes import nested_template_depth as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER


class _CrashError(BaseException):
    pass


class _HangError(BaseException):
    pass


def _depth(entry: Any) -> int:
    """Follow the nested arrays with the lengths the caller declared."""
    if entry.type != CKA_WRAP_TEMPLATE:
        return 0
    assert entry.ulValueLen == ctypes.sizeof(CK_ATTRIBUTE)
    return 1 + _depth(ctypes.cast(entry.pValue, ctypes.POINTER(CK_ATTRIBUTE))[0])


class _Module:
    def __init__(self, *bugs: str, refusal: int | None = None, limit: int = 1000) -> None:
        self.bugs, self.refusal, self.limit = set(bugs), refusal, limit
        self.searching = False
        self.objects: set[int] = set()
        self.seen: list[int] = []
        self.broken = False

    def _read(self, depth: int) -> int:
        """Answer one call that carries a template nested *depth* levels."""
        self.seen.append(depth)
        if depth > self.limit:
            if "crash" in self.bugs:
                raise _CrashError
            if "hang" in self.bugs:
                raise _HangError
            if "broken_after" in self.bugs:
                self.broken = True
                return int(CKR_DEVICE_ERROR)
            if "search_stays_active" in self.bugs:
                self.searching = True
                return int(CKR_TEMPLATE_INCONSISTENT)
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        return int(CKR_OK) if self.refusal is None else self.refusal

    def C_FindObjectsInit(self, _sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        if "no_search" in self.bugs:
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        if self.broken:
            return int(CKR_DEVICE_ERROR)
        if self.searching:
            return int(CKR_OPERATION_ACTIVE)
        rv = self._read(_depth(tmpl[0])) if count else int(CKR_OK)
        if rv == CKR_OK:
            self.searching = True
        return rv

    def C_FindObjects(self, _sh: int, _found: Any, _room: int, number: Any) -> int:  # noqa: N802
        number._obj.value = 0
        return int(CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        if not self.searching:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.searching = "final_keeps_search" in self.bugs
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        rv = self._read(_depth(tmpl[count - 1]))
        if rv == CKR_OK:
            self.objects.add(7)
            out._obj.value = 7
        return rv

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.objects.remove(handle)
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _run(
    monkeypatch: pytest.MonkeyPatch, module: _Module, depth: int, *, plain: int = int(CKR_OK)
) -> str:
    """Run the test; ``plain`` is the answer to an AES key without a nested template."""

    def run_probe(_name: str, extra: dict[str, Any], **_kw: Any) -> ProbeResult:
        out, rc, err = io.StringIO(), 0, ""
        context = ProbeContext(module, 1, 0, lambda: None, "fake")  # type: ignore[arg-type]
        with contextlib.redirect_stdout(out):
            try:
                probe._main(context, extra)
            except _CrashError:
                rc = -11
            except _HangError:
                rc, err = 124, SUBPROCESS_TIMEOUT_MARKER
        return ProbeResult(rc, out.getvalue(), err)

    monkeypatch.setattr(subject, "run_probe", run_probe)
    config = SimpleNamespace(module="fake", slot=0, pin=None)
    taken = {"C_CreateObject": lambda *_a: plain, "C_DestroyObject": lambda *_a: int(CKR_OK)}
    session: Any = SimpleNamespace(raw=SimpleNamespace(**taken), sh=1)
    try:
        subject.TestDeeplyNestedTemplates().test_nested_template_depth(config, depth, session)
    except pytest.fail.Exception as exc:
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    assert not module.objects
    return "pass"


def test_a_module_that_takes_no_key_at_all_shows_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    refusal = int(CKR_TEMPLATE_INCONSISTENT)
    assert _run(monkeypatch, _Module(refusal=refusal), 8, plain=refusal) == "xfail"


@pytest.mark.parametrize(("worked_before", "verdict"), [(False, "pass"), (True, "fail")])
def test_a_module_without_a_search_still_creates_the_object(
    monkeypatch: pytest.MonkeyPatch, worked_before: bool, verdict: str
) -> None:
    module = _Module()
    answers = module.C_FindObjectsInit
    calls: list[int] = []

    def search(*args: Any) -> int:
        calls.append(1)
        if worked_before and len(calls) == 1:
            return answers(*args)
        return int(CKR_FUNCTION_NOT_SUPPORTED)

    monkeypatch.setattr(module, "C_FindObjectsInit", search)
    assert _run(monkeypatch, module, 8) == verdict
    assert module.seen.count(8) == (2 if worked_before else 1), "the object was not created"


@pytest.mark.parametrize("depth", [1, 8, 80])
@pytest.mark.parametrize(
    "refusal",
    [None, CKR_ATTRIBUTE_TYPE_INVALID, CKR_TEMPLATE_INCONSISTENT, CKR_DEVICE_ERROR],
    ids=str,
)
def test_any_answer_passes(
    monkeypatch: pytest.MonkeyPatch, depth: int, refusal: int | None
) -> None:
    module = _Module(refusal=None if refusal is None else int(refusal))
    assert _run(monkeypatch, module, depth) == "pass"
    # The module received the requested depth, in the search and in the new object.
    assert module.seen == [depth] * (3 if refusal is None else 2)


def test_a_depth_limit_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Module(limit=5), 80) == "pass"


@pytest.mark.parametrize("bug", ["crash", "hang", "broken_after", "search_stays_active"])
def test_defects_fail(monkeypatch: pytest.MonkeyPatch, bug: str) -> None:
    assert _run(monkeypatch, _Module(bug, limit=5), 8) == "fail"


@pytest.mark.parametrize("call", [0, 1, 2], ids=["search", "create", "search_with_object"])
def test_a_crash_in_any_of_the_calls_fails(monkeypatch: pytest.MonkeyPatch, call: int) -> None:
    module = _Module()
    read = module._read

    def crash_on(depth: int) -> int:
        if len(module.seen) == call:
            raise _CrashError
        return read(depth)

    monkeypatch.setattr(module, "_read", crash_on)
    assert _run(monkeypatch, module, 8) == "fail"


def test_a_search_that_cannot_be_ended_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Module("final_keeps_search"), 8) == "fail"


def test_a_crash_is_reported_as_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Module("crash", limit=5), 8) == "fail"
    assert C.get_records()[-1].reason == "crash"


@pytest.mark.parametrize(
    ("worked", "verdict"),
    [
        (None, "pass"),  # it never had a search, so it is no worse than before
        (ObjectCall("C_FindObjectsInit"), "pass"),
        (ObjectCall("C_FindObjectsInit", session=(-1, True, None)), "fail"),
        (ObjectCall("C_FindObjectsInit", object_class=0, session=(-1, True, None)), "fail"),
        (ObjectCall("C_FindObjectsInit", object_class=0, session=(-1, False, None)), "pass"),
    ],
)
def test_a_search_that_worked_in_an_earlier_test_is_lost(
    monkeypatch: pytest.MonkeyPatch, worked: ObjectCall | None, verdict: str
) -> None:
    """The probe is another process: what the module accepted before is known in the parent."""
    notes: list[dict[str, str]] = []
    monkeypatch.setattr(rv, "ever_accepted", {worked} - {None})
    monkeypatch.setattr(rv, "_request_log", None)
    rv.share_requests(notes.append)
    assert _run(monkeypatch, _Module("no_search"), 8) == verdict
    # Nobody here knows of an earlier file: the end of the run compares it.
    assert verdict == "fail" or sum(rv.ASSUMED_NEVER in note for note in notes) == 2
