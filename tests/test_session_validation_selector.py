"""Offline v3.2 selector contract: only the returned word is a bitmap.

Its bits are the ones that the validation objects of the token name.
"""

from __future__ import annotations

import sys
from ctypes import cast, memmove, sizeof, string_at
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_FLAGS,
    CK_FLAGS_PTR,
    CK_UNAVAILABLE_INFORMATION,
    CKA_VALIDATION_FLAG,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKS_LAST_VALIDATION_OK,
)
from pkcs11_check.testcases import test_session_validation_flags as probe

_NAME = "C_GetSessionValidationFlags"


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    _named(monkeypatch, [])


def _named(monkeypatch: pytest.MonkeyPatch, objects: list[dict[int, Any]]) -> None:
    """Give the token these validation objects."""
    monkeypatch.setattr(probe, "find_objects_exhaustive", lambda *_a: list(range(len(objects))))
    monkeypatch.setattr(probe, "read_attributes", lambda _raw, _sh, h, _types, **_: objects[h])


def _invoke(
    calls: list[tuple[int, int]],
    *,
    offered: bool = True,
    rv: int = CKR_OK,
    bits: int | None = 0,
) -> None:
    def get_flags(session: int, selector: int, out: Any) -> int:
        calls.append((session, int(getattr(selector, "value", selector))))
        if rv == CKR_OK and bits is not None:
            cast(out, CK_FLAGS_PTR)[0] = bits
        return rv

    raw = SimpleNamespace(
        available_function_names=lambda: {_NAME} if offered else set(),
        C_GetSessionValidationFlags=get_flags,
    )
    case = probe.TestSessionValidationFlags()
    case.test_get_session_validation_flags_returns_flags(SimpleNamespace(raw=raw, sh=17))


@pytest.mark.parametrize("bits", [0, 4, 13])
def test_probe_requests_last_operation_flags(monkeypatch: pytest.MonkeyPatch, bits: int) -> None:
    # Validate what the caller sent even if a permissive module returns CKR_OK.
    calls: list[tuple[int, int]] = []
    _named(monkeypatch, [{CKA_VALIDATION_FLAG: 5}, {}, {CKA_VALIDATION_FLAG: 8}])
    _invoke(calls, bits=bits)
    assert int(CKS_LAST_VALIDATION_OK) == 1  # OASIS 3.2 OS pkcs11t.h
    assert calls == [(17, int(CKS_LAST_VALIDATION_OK))]


def test_no_entry_point_is_not_an_operation() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(pytest.skip.Exception):
        _invoke(calls, offered=False)
    assert not calls


def test_advertised_stub_is_not_approval() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(pytest.skip.Exception):
        _invoke(calls, rv=CKR_FUNCTION_NOT_SUPPORTED)
    assert len(calls) == 1


def test_other_query_error_stays_observable() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(CkrAssertionError) as err:
        _invoke(calls, rv=CKR_GENERAL_ERROR)
    assert err.value.rv == CKR_GENERAL_ERROR
    assert len(calls) == 1


def test_flags_that_were_never_written_are_a_failure() -> None:
    calls: list[tuple[int, int]] = []
    with pytest.raises(pytest.fail.Exception, match="without writing"):
        _invoke(calls, bits=None)
    assert len(calls) == 2  # two patterns, so that neither can be a value of the module
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")


@pytest.mark.parametrize("pattern", [0xA5, 0x5A])
def test_flags_equal_to_a_pattern_are_no_missing_write(
    monkeypatch: pytest.MonkeyPatch, pattern: int
) -> None:
    value = int.from_bytes(bytes([pattern]) * sizeof(CK_FLAGS))
    _named(monkeypatch, [{CKA_VALIDATION_FLAG: value}])
    _invoke([], bits=value)
    assert not classification.get_records()


@pytest.mark.parametrize(
    ("bits", "objects"),
    [
        (1, []),
        ((1 << 32) - 1, [{CKA_VALIDATION_FLAG: 1}]),
        (3, [{CKA_VALIDATION_FLAG: 1}, {}]),
    ],
)
def test_bits_that_no_validation_names_are_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, bits: int, objects: list[dict[int, Any]]
) -> None:
    _named(monkeypatch, objects)
    expected = "mapping is incomplete" if {} in objects else "no CKO_VALIDATION object"
    with pytest.raises(pytest.xfail.Exception, match=expected):
        _invoke([], bits=bits)
    records = classification.get_records()
    assert len(records) == 1 + objects.count({})  # an object without its flag is named too
    assert {(each.reason, each.kind) for each in records} == {("honest_deviation", "metadata")}


class _Module:
    """Session flags ``bits``; each validation object answers its flag read in one way.

    An object is ``("writes", value)``, ``("partial", value, bytes written)``, ``("nothing",)``,
    ``("fill",)`` for a genuine value equal to what the first read found in the buffer, or
    ``("refuses",)``. All but the last claim a whole CK_FLAGS with CKR_OK.
    """

    def __init__(self, bits: int, *objects: tuple[Any, ...]) -> None:
        self.bits = bits
        self.objects = objects
        self.genuine: bytes | None = None

    def available_function_names(self) -> set[str]:
        return {_NAME, "C_GetAttributeValue"}

    def C_GetSessionValidationFlags(self, _sh: int, _selector: int, out: Any) -> int:  # noqa: N802
        cast(out, CK_FLAGS_PTR)[0] = self.bits
        return CKR_OK

    def C_GetAttributeValue(self, _sh: int, handle: int, tmpl: Any, _n: int) -> int:  # noqa: N802
        how = self.objects[handle]
        attribute = tmpl[0]
        if how[0] == "refuses":
            attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION
            return CKR_ATTRIBUTE_TYPE_INVALID
        if attribute.pValue:
            width = sizeof(CK_FLAGS)
            if how[0] in ("writes", "partial"):
                data = how[1].to_bytes(width, sys.byteorder)
                memmove(attribute.pValue, data, how[2] if how[0] == "partial" else width)
            elif how[0] == "fill":
                self.genuine = self.genuine or string_at(attribute.pValue, width)
                memmove(attribute.pValue, self.genuine, width)
        attribute.ulValueLen = sizeof(CK_FLAGS)
        return CKR_OK


def _run_reader(monkeypatch: pytest.MonkeyPatch, module: _Module) -> str:
    """Run the case on the real attribute reader; the message of its xfail, or ''."""
    monkeypatch.setattr(probe, "read_attributes", read_attributes)
    monkeypatch.setattr(
        probe, "find_objects_exhaustive", lambda *_a: list(range(len(module.objects)))
    )
    case = probe.TestSessionValidationFlags()
    try:
        case.test_get_session_validation_flags_returns_flags(SimpleNamespace(raw=module, sh=17))
    except pytest.xfail.Exception as exc:
        return str(exc)
    return ""


def _unproved() -> list[Any]:
    return [r for r in classification.get_records() if (r.detail or {}).get("unproved_delivery")]


@pytest.mark.parametrize("how", [("nothing",), ("partial", 1, 2)], ids=["nothing", "partial"])
def test_a_flag_that_was_not_delivered_names_no_bit(
    monkeypatch: pytest.MonkeyPatch, how: tuple[Any, ...]
) -> None:
    message = _run_reader(monkeypatch, _Module(1, how))
    assert "mapping is incomplete" in message and "1 of 1" in message
    assert len(_unproved()) == 1


def test_a_delivered_value_equal_to_the_fill_names_its_bits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe_module = _Module(1, ("fill",))
    _run_reader(monkeypatch, probe_module)
    assert probe_module.genuine is not None
    value = int.from_bytes(probe_module.genuine, sys.byteorder)
    classification.clear()
    module = _Module(value & -value, ("fill",))
    assert not _run_reader(monkeypatch, module)
    assert not classification.get_records()


def test_a_named_bit_keeps_the_record_of_the_other_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert not _run_reader(monkeypatch, _Module(1, ("nothing",), ("writes", 1)))
    assert len(_unproved()) == 1
    assert len(classification.get_records()) == 1


@pytest.mark.parametrize(
    ("objects", "incomplete"),
    [
        ((("writes", 1), ("writes", 4)), False),
        ((("writes", 0),), False),
        ((("writes", 1), ("nothing",)), True),
        ((("writes", 1), ("refuses",)), True),
    ],
)
def test_an_unnamed_bit_says_whether_the_mapping_is_complete(
    monkeypatch: pytest.MonkeyPatch, objects: tuple[tuple[Any, ...], ...], incomplete: bool
) -> None:
    message = _run_reader(monkeypatch, _Module(3, *objects))
    assert message
    assert ("mapping is incomplete" in message) is incomplete
    assert ("no CKO_VALIDATION object" in message) is not incomplete


@pytest.mark.parametrize("bits", [1, 5])
def test_delivered_flags_leave_no_record(monkeypatch: pytest.MonkeyPatch, bits: int) -> None:
    assert not _run_reader(monkeypatch, _Module(bits, ("writes", 1), ("writes", 4)))
    assert not classification.get_records()
