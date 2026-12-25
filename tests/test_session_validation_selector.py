"""Offline v3.2 selector contract: only the returned word is a bitmap.

Its bits are the ones that the validation objects of the token name.
"""

from __future__ import annotations

from ctypes import cast, sizeof
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_FLAGS,
    CK_FLAGS_PTR,
    CKA_VALIDATION_FLAG,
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
    monkeypatch.setattr(probe, "read_attributes", lambda _raw, _sh, h, _types: objects[h])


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
    with pytest.raises(pytest.xfail.Exception, match="no CKO_VALIDATION object"):
        _invoke([], bits=bits)
    records = classification.get_records()
    assert len(records) == 1 + objects.count({})  # an object without its flag is named too
    assert {(each.reason, each.kind) for each in records} == {("honest_deviation", "metadata")}
