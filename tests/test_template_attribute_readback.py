# ruff: noqa: N802 - the functions of a module
"""Reading a template attribute back: modules with one fault each, and right ones."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_template_attribute_readback as subject
from pkcs11_check.testcases._probes import template_attribute as probe
from pkcs11_check.testcases._probes.session import ProbeContext
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, outcome
from tests.test_vendor_code_sites import gives

NO_SKIP_OR_XFAIL = True

UNKNOWN = probe.UNKNOWN
TOO_SMALL = int(ck.CKR_BUFFER_TOO_SMALL)
INCONSISTENT = int(ck.CKR_TEMPLATE_INCONSISTENT)
_ENTRY = ctypes.sizeof(ck.CK_ATTRIBUTE)
Pairs = list[tuple[int, bytes]]


def _entries(template: Any, count: int) -> dict[int, Any]:
    return {int(template[index].type): template[index] for index in range(count)}


class Module:
    def __init__(self, fault: str = "", code: int = 0) -> None:
        self.fault, self.code = fault, code
        self.kept: dict[int, dict[int, Pairs]] = {}
        self.destroyed: list[int] = []
        self.own = ctypes.create_string_buffer(64)

    def _create(self, template: Any, count: int, out: Any) -> int:
        if self.fault == "refuses the key":
            return self.code
        handle = 10 + len(self.kept)
        self.kept[handle] = {}
        for kind, entry in _entries(template, count).items():
            if kind in {int(each) for each in subject.ATTRIBUTES.values()}:
                array = ctypes.cast(entry.pValue, ctypes.POINTER(ck.CK_ATTRIBUTE))
                inner = _entries(array, entry.ulValueLen // _ENTRY)
                self.kept[handle][kind] = [
                    (each, ctypes.string_at(given.pValue, given.ulValueLen))
                    for each, given in inner.items()
                ]
        out._obj.value = handle
        return 0

    def C_GenerateKey(self, _s: int, _m: Any, template: Any, count: int, out: Any) -> int:
        return self._create(template, count, out)

    def C_GenerateKeyPair(self, _s: int, _m: Any, *arguments: Any) -> int:
        public, public_count, private, private_count, out, private_out = arguments
        return self._create(public, public_count, out) or self._create(
            private, private_count, private_out
        )

    def C_DestroyObject(self, _session: int, handle: int) -> int:
        self.destroyed.append(handle)
        return 0

    def C_GetAttributeValue(self, _s: int, handle: int, asked: Any, _count: int) -> int:
        outer = asked[0]
        pairs = self.kept[handle][int(outer.type)]
        if not outer.pValue:
            if self.fault == "refuses the length":
                return self.code
            outer.ulValueLen = (len(pairs) + (self.fault == "wrong size")) * _ENTRY
            return 0
        array = ctypes.cast(outer.pValue, ctypes.POINTER(ck.CK_ATTRIBUTE))
        room = outer.ulValueLen // _ENTRY
        if room < len(pairs):
            return self._no_room(outer, array, room, pairs)
        outer.ulValueLen = len(pairs) * _ENTRY
        if self.fault == "copies its pointers":
            for index, (kind, value) in enumerate(pairs):
                array[index].type, array[index].ulValueLen = kind, len(value)
                array[index].pValue = ctypes.addressof(self.own)
            return 0
        rv = self._fill(array, pairs)
        if rv and self.fault == "forgets an entry":
            outer.ulValueLen -= _ENTRY
        if rv and self.fault == "knows no length after an error":
            outer.ulValueLen = UNKNOWN
        return rv

    def _no_room(self, outer: Any, array: Any, room: int, pairs: Pairs) -> int:
        if self.fault == "writes behind the array":
            array[room].type = pairs[room][0]
        if self.fault == "takes the short array":
            outer.ulValueLen = len(pairs) * _ENTRY
            return 0
        if self.fault == "fills the short array":
            return self._fill(array, pairs[:room])
        outer.ulValueLen = UNKNOWN
        return self.code if self.fault == "short array" else TOO_SMALL

    def _fill(self, array: Any, pairs: Pairs) -> int:
        rv = 0
        for index, (kind, value) in enumerate(pairs):
            entry = array[index]
            if self.fault != "tells no types":
                entry.type = kind
            if self.fault == "swaps a boolean" and value == b"\1":
                value = b"\0"
            if self.fault == "true is 255" and value == b"\1":
                value = b"\xff"
            if not entry.pValue:
                entry.ulValueLen = len(value)
                others = any(array[each].pValue for each in range(len(pairs)))
                if self.fault == "careful" and others:
                    entry.ulValueLen, rv = UNKNOWN, TOO_SMALL
            elif entry.ulValueLen < len(value):
                rv = TOO_SMALL
                if self.fault == "writes anyway":
                    ctypes.memmove(entry.pValue, value, len(value))
                if self.fault == "says it is good":
                    rv = 0
                if self.fault != "tells no length":
                    entry.ulValueLen = len(value) if self.fault == "tells the size" else UNKNOWN
                if self.fault == "stops early":
                    return rv
            else:
                ctypes.memmove(entry.pValue, value, len(value))
                entry.ulValueLen = len(value)
        return rv


@pytest.fixture(autouse=True)
def _the_name_comes_first(monkeypatch: pytest.MonkeyPatch) -> None:
    """So that something is left after the entry without room."""
    order = sorted(probe.INNER.items(), key=lambda item: item[0] != ck.CKA_ID)
    monkeypatch.setattr(probe, "INNER", dict(order))


def _run(module: Module, name: str, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> str:
    def run(_probe: str, parameters: dict[str, Any], **_options: Any) -> Any:
        context = ProbeContext(
            raw=module,  # type: ignore[arg-type]
            sh=1,
            slot_id=0,
            cleanup=lambda: None,
            module_path="",
        )
        probe._main(context, parameters)
        printed = capsys.readouterr().out
        return SimpleNamespace(returncode=0, stdout=printed, stderr="", observation=None)

    monkeypatch.setattr(subject, "run_probe", run)
    monkeypatch.setattr(subject, "skip_unless_mechanism_flag", gives(None))
    config = SimpleNamespace(module="module", slot=0, pin=None)
    test = subject.TestTemplateAttributeReadback().test_read_back
    return outcome(lambda: test(config, None, name))


@pytest.mark.parametrize("name", subject.ATTRIBUTES)
@pytest.mark.parametrize(("fault", "wanted"), [("", "pass"), ("copies its pointers", "fail")])
def test_each_attribute(
    name: str, fault: str, wanted: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    module = Module(fault)
    assert _run(module, name, monkeypatch, capsys) == wanted
    assert sorted(module.destroyed) == sorted(module.kept)


@pytest.mark.parametrize(
    ("fault", "code", "wanted"),
    [
        ("refuses the key", int(ck.CKR_ATTRIBUTE_TYPE_INVALID), "skip"),
        ("refuses the key", int(ck.CKR_GENERAL_ERROR), "xfail"),
        ("refuses the key", UNDEFINED, "fail"),
        ("refuses the length", int(ck.CKR_ATTRIBUTE_TYPE_INVALID), "xfail"),
        ("refuses the length", VENDOR, "xfail"),
        ("refuses the length", int(ck.CKR_GENERAL_ERROR), "fail"),
        ("refuses the length", UNDEFINED, "fail"),
        ("wrong size", 0, "fail"),
        ("tells no types", 0, "fail"),
        ("swaps a boolean", 0, "fail"),
        ("true is 255", 0, "pass"),
        # A value that has no room.
        ("writes anyway", 0, "fail"),
        ("says it is good", 0, "fail"),
        ("tells no length", 0, "xfail"),
        ("stops early", 0, "xfail"),
        ("tells the size", 0, "pass"),
        ("careful", 0, "xfail"),
        ("forgets an entry", 0, "fail"),
        ("knows no length after an error", 0, "pass"),
        # An array that has no room for the last entry.
        ("writes behind the array", 0, "fail"),
        ("takes the short array", 0, "fail"),
        ("fills the short array", 0, "fail"),
        ("short array", INCONSISTENT, "pass"),
        ("short array", int(ck.CKR_ARGUMENTS_BAD), "xfail"),
        ("short array", UNDEFINED, "fail"),
    ],
)
def test_one_fault(
    fault: str, code: int, wanted: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    assert _run(Module(fault, code), "CKA_WRAP_TEMPLATE", monkeypatch, capsys) == wanted


def test_the_report_names_the_step(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    assert _run(Module("copies its pointers"), "CKA_WRAP_TEMPLATE", monkeypatch, capsys) == "fail"
    summaries = [str(record.summary) for record in C.get_records()]
    asked = "CKA_WRAP_TEMPLATE asked for the types and lengths inside"
    assert f"{asked}: the pointer for CKA_ID was replaced" in summaries


def test_a_crash_and_a_missing_result(monkeypatch: pytest.MonkeyPatch) -> None:
    died = SimpleNamespace(returncode=-11, stdout="AT:small\n", stderr="", observation=None)
    monkeypatch.setattr(subject, "run_probe", gives(died))
    monkeypatch.setattr(subject, "skip_unless_mechanism_flag", gives(None))
    config = SimpleNamespace(module="module", slot=0, pin=None)
    test = subject.TestTemplateAttributeReadback().test_read_back
    assert outcome(lambda: test(config, None, "CKA_WRAP_TEMPLATE")) == "fail"
    assert outcome(lambda: subject.judge("CKA_WRAP_TEMPLATE", "")) == "fail"


@pytest.mark.parametrize("name", sorted(subject._OF_THE_DRAFT))
def test_a_module_that_does_not_know_the_new_number(
    name: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    """It may take a template with an unknown attribute; only reading it tells."""
    module = Module("refuses the length", int(ck.CKR_ATTRIBUTE_TYPE_INVALID))
    assert _run(module, name, monkeypatch, capsys) == "skip"
    assert not C.get_records()
    assert _run(module, name.removesuffix(" of the draft"), monkeypatch, capsys) == "xfail"


def test_the_new_numbers_differ_only_in_the_mark() -> None:
    for name in subject._OF_THE_DRAFT:
        published = int(subject.ATTRIBUTES[name.removesuffix(" of the draft")])
        assert int(subject.ATTRIBUTES[name]) == published | int(ck.CKF_ARRAY_ATTRIBUTE)
