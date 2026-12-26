"""A module that accepts a MAC of another length must fail, whatever else it does."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw import rv, types_std
from pkcs11_check.raw.types_std import (
    CK_ULONG_PTR,
    CKA_KEY_TYPE,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_POLY1305,
    CKK_SHA256_HMAC,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_SESSION_COUNT,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.ckr import test_ckr_verify as subject

NO_SKIP_OR_XFAIL = True
_MACS = {mac.name: mac for mac in subject._MACS}


class _Module:
    """Verifies correctly, except for the given behaviour."""

    def __init__(self, mac: Any, behaviour: str = "") -> None:
        self.mac, self.behaviour = mac, behaviour
        self.active: dict[int, bytes] = {}
        self.sessions = [1]
        self.tried: list[int] = []
        self.updates = 0
        self.key_types: list[int] = []

    def C_CreateObject(self, _session: int, template: Any, count: int, handle: Any) -> int:
        if not count:  # The test asks first whether objects can be created at all.
            return int(CKR_TEMPLATE_INCOMPLETE)
        types = {int(template[i].type): template[i].pValue for i in range(count)}
        self.key_types.append(ctypes.cast(types[int(CKA_KEY_TYPE)], CK_ULONG_PTR)[0])
        if self.behaviour == "generic key" and self.key_types[-1] != CKK_GENERIC_SECRET:
            return int(CKR_TEMPLATE_INCONSISTENT)
        handle._obj.value = 7
        return int(CKR_OK)

    def C_DestroyObject(self, *_args: Any) -> int:
        return int(CKR_OK)

    def C_OpenSession(self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any) -> int:
        if self.behaviour == "active, accepts, one session":
            return int(CKR_SESSION_COUNT)
        self.sessions.append(len(self.sessions) + 1)
        out._obj.value = self.sessions[-1]
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:
        self.sessions.remove(session)
        return int(CKR_OK)

    def C_VerifyInit(self, session: int, _mechanism: Any, _key: int) -> int:
        if self.behaviour == "init":
            return int(CKR_MECHANISM_INVALID)
        if self.behaviour == "init later" and self.tried:
            return int(CKR_KEY_FUNCTION_NOT_PERMITTED)
        if session in self.active:
            return int(CKR_OPERATION_ACTIVE)
        self.active[session] = b""
        return int(CKR_OK)

    def C_VerifyUpdate(self, session: int, data: Any, size: int) -> int:
        self.updates += 1
        self.active[session] += ctypes.string_at(data, size)
        return int(CKR_OK)

    def C_VerifyFinal(self, session: int, tag: Any, size: int) -> int:
        right = self.mac.tag(self.mac.key, self.active[session])
        self.tried.append(size)
        if self.behaviour == "reads a whole tag":  # whatever the caller declared
            size = len(right)
        given = ctypes.string_at(tag, size)
        rv = self._answer(given, right)
        if not (self.behaviour.startswith("active") and rv != CKR_OK):
            del self.active[session]
        return rv

    def C_Verify(self, session: int, data: Any, size: int, tag: Any, tag_size: int) -> int:
        self.active[session] = ctypes.string_at(data, size)
        return self.C_VerifyFinal(session, tag, tag_size)

    def _answer(self, given: bytes, right: bytes) -> int:
        if self.behaviour == "rejects all":
            return int(CKR_SIGNATURE_INVALID)
        if self.behaviour == "active, accepts, one session" and len(given) == len(right) - 1:
            return int(CKR_OK)
        if self.behaviour == "invalid, then undefined":
            answers = {1: CKR_OK, 2: CKR_SIGNATURE_INVALID}
            return int(answers.get(len(self.tried), 0x7777))
        if self.behaviour == "prefix" and given and right.startswith(given):
            return int(CKR_OK)
        if self.behaviour == "empty" and not given:
            return int(CKR_OK)
        if self.behaviour == "longer" and given.startswith(right):
            return int(CKR_OK)
        if len(given) != len(right):
            invalid = {"invalid": CKR_SIGNATURE_INVALID, "other": CKR_DATA_LEN_RANGE}
            return int(invalid.get(self.behaviour, CKR_SIGNATURE_LEN_RANGE))
        return int(CKR_OK if given == right else CKR_SIGNATURE_INVALID)


def _run(behaviour: str = "", *, name: str = "SHA256_HMAC", multipart: bool = False) -> _Module:
    module = _Module(_MACS[name], behaviour)
    session = SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism_flag=lambda *_args: True)
    try:
        subject.TestVerifyErrors().test_mac_with_another_length(
            session, False, _MACS[name], multipart
        )
    finally:
        assert module.sessions == [1]  # Nothing is left open.
    return module


_BOTH = pytest.mark.parametrize("multipart", [False, True])


def test_the_key_types_are_those_of_the_standard() -> None:
    types = {name: mac.key_types for name, mac in _MACS.items()}
    assert types.pop("AES_CMAC") == (CKK_AES,)
    assert types.pop("POLY1305") == (CKK_POLY1305,)
    for name, (own, generic) in types.items():
        assert (own, generic) == (getattr(types_std, f"CKK_{name}"), CKK_GENERIC_SECRET)


@_BOTH
@pytest.mark.parametrize("name", list(_MACS))
def test_a_correct_module_passes(name: str, multipart: bool) -> None:
    module = _run(name=name, multipart=multipart)
    size = module.tried[0]
    assert module.tried == [size, size - 1, 8, 1, 0, size + 1]
    assert module.updates == (12 if multipart else 0)
    assert module.key_types == [_MACS[name].key_types[0]]


@_BOTH
@pytest.mark.parametrize(
    ("behaviour", "kind", "accepted"),
    [
        ("prefix", "crypto", "without its last byte, first eight bytes, first byte"),
        ("empty", "crypto", "empty"),
        ("longer", "policy", "with one more byte"),
    ],
)
def test_an_accepted_tag_fails(behaviour: str, kind: str, accepted: str, multipart: bool) -> None:
    with pytest.raises(pytest.fail.Exception, match=f"wrong length was accepted: {accepted}$"):
        _run(behaviour, multipart=multipart)
    record = get_records()[-1]
    assert (record.reason, record.kind) == ("accepted_invalid", kind)
    assert record.operation == ("C_VerifyFinal" if multipart else "C_Verify")


@_BOTH
@pytest.mark.parametrize("name", list(_MACS))
def test_a_module_that_reads_past_the_declared_length_is_found(name: str, multipart: bool) -> None:
    accepted = "without its last byte, first eight bytes, first byte, empty, with one more byte"
    with pytest.raises(pytest.fail.Exception, match=f"wrong length was accepted: {accepted}$"):
        _run("reads a whole tag", name=name, multipart=multipart)


@_BOTH
@pytest.mark.parametrize("behaviour", ["invalid", "other", "init", "init later"])
def test_a_clean_refusal_is_only_a_deviation(behaviour: str, multipart: bool) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(behaviour, multipart=multipart)
    judged = "C_VerifyFinal" if multipart else "C_Verify"
    assert get_records()[-1].operation == ("C_VerifyInit" if "init" in behaviour else judged)


def test_a_refused_correct_tag_is_a_wrong_result() -> None:
    with pytest.raises(pytest.fail.Exception, match="rejected a control"):
        _run("rejects all")


@_BOTH
def test_an_operation_that_stays_active_fails_and_hides_no_length(
    monkeypatch: pytest.MonkeyPatch, multipart: bool
) -> None:
    tried: list[int] = []
    real = _Module.C_VerifyFinal

    def final(self: _Module, session: int, tag: Any, size: int) -> int:
        tried.append(size)
        return real(self, session, tag, size)

    monkeypatch.setattr(_Module, "C_VerifyFinal", final)
    with pytest.raises(pytest.fail.Exception, match="left the operation active"):
        _run("active", multipart=multipart)
    assert tried == [32, 31, 8, 1, 0, 33]
    record = get_records()[-1]
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert record.operation == ("C_VerifyFinal" if multipart else "C_Verify")
    assert record.actual_ckr == "CKR_SIGNATURE_LEN_RANGE"


@_BOTH
def test_no_free_session_hides_no_accepted_tag(multipart: bool) -> None:
    with pytest.raises(pytest.fail.Exception, match="was accepted: without its last byte$"):
        _run("active, accepts, one session", multipart=multipart)


@_BOTH
def test_an_undefined_answer_wins_over_a_deviation(multipart: bool) -> None:
    with pytest.raises(pytest.fail.Exception, match="MAC_of_another_length.*0x0*7777"):
        _run("invalid, then undefined", multipart=multipart)


def test_a_generic_key_is_the_second_choice() -> None:
    assert _run("generic key").key_types == [int(CKK_SHA256_HMAC), int(CKK_GENERIC_SECRET)]


def test_a_refused_key_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    missing = lambda *_args: int(CKR_FUNCTION_NOT_SUPPORTED)  # noqa: E731
    monkeypatch.setattr(_Module, "C_GenerateKey", missing, raising=False)
    monkeypatch.setattr(rv, "ever_accepted", set())
    monkeypatch.setattr(
        _Module, "C_CreateObject", lambda *_args: int(CKR_KEY_FUNCTION_NOT_PERMITTED)
    )
    with pytest.raises(pytest.xfail.Exception, match="the key was refused"):
        _run()
    monkeypatch.setattr(_Module, "C_CreateObject", missing)
    with pytest.raises(rv.CkrAssertionError) as refused:  # the plugin makes a skip of it
        _run()
    assert refused.value.missing is not None and not refused.value.accepted_before
