"""A module that made a key and then says that its handle is none contradicts itself."""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import record_as
from pkcs11_check.raw import known_state, recipes
from pkcs11_check.raw import rv as raw_rv
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.types_std import (
    CK_KMAC_PARAMS,
    CK_MECHANISM,
    CKA_PRIVATE,
    CKA_VERIFY,
    CKM_ECDSA,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases._well_formed import fail_if_start_contradicts
from tests._scripted_objects import ObjectStore, through_the_call_layer

P256 = bytes.fromhex("06082a8648ce3d030107")
POINT = b"\4" + bytes(64)
UNKNOWN = [int(CKR_KEY_HANDLE_INVALID), int(CKR_OBJECT_HANDLE_INVALID)]


class _Forgets(ObjectStore):
    """Takes every object, and answers the start of a verification with ``answer``."""

    answer = int(CKR_KEY_HANDLE_INVALID)

    def C_VerifyInit(self, _session: int, _mechanism: Any, _key: int) -> int:  # noqa: N802
        return self.answer

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_Logout(self, _session: int) -> int:  # noqa: N802
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(raw_rv, "ever_accepted", type(raw_rv.ever_accepted)())
    monkeypatch.setattr(raw_rv, "_request_log", None)
    known_state.forget_everything()
    classification.clear()
    yield
    known_state.forget_everything()
    classification.clear()
    raw_rv.last_call.seen = None


def _key(raw: Any, **more: Any) -> int:
    return recipes.import_ec_public_key(
        raw, 1, ec_params=P256, ec_point=POINT, attrs={CKA_VERIFY: True}, **more
    )


def _start(raw: Any, key: int) -> int:
    return int(raw.C_VerifyInit(1, mech_simple(CKM_ECDSA).byref(), key))


def _as_error(raw: Any, key: int) -> str:
    """The record of a test that wants CKR_OK and calls a refusal "not operational"."""
    rv = _start(raw, key)
    try:
        raw_rv.expect_rv(rv, CKR_OK, operation="C_VerifyInit")
    except raw_rv.CkrAssertionError as exc:
        record = record_as("not_operational", label="verify", actual=exc.rv)
        return f"{record.outcome} {record.reason}: {record.summary}"
    raise AssertionError("the module took the key")


def _as_number(raw: Any, key: int) -> str:
    """The same for a test that reads the code itself."""
    record = record_as(
        "not_operational", label="verify", operation="C_VerifyInit", actual=_start(raw, key)
    )
    return f"{record.outcome} {record.reason}: {record.summary}"


def _as_start(raw: Any, key: int) -> str:
    """The same for a test that asks for a contradiction first."""
    rv = _start(raw, key)
    try:
        fail_if_start_contradicts(rv, "C_VerifyInit", "CKM_ECDSA", label="verify")
    except pytest.fail.Exception as exc:
        return f"fail self_contradiction: {exc}"
    return "nothing"


JUDGES: list[Callable[[Any, int], str]] = [_as_error, _as_number, _as_start]


@pytest.mark.parametrize("judge", JUDGES)
@pytest.mark.parametrize("answer", UNKNOWN)
def test_the_module_does_not_know_the_key_that_it_just_made(
    judge: Callable[[Any, int], str], answer: int
) -> None:
    module = _Forgets()
    module.answer = answer
    raw = through_the_call_layer(module)

    told = judge(raw, _key(raw))

    assert told.startswith("fail self_contradiction: ")
    assert "the module returned the handle of that key before" in told


@pytest.mark.parametrize("judge", [_as_error, _as_number])
def test_another_refusal_of_the_key_stays_an_expected_failure(
    judge: Callable[[Any, int], str],
) -> None:
    module = _Forgets()
    module.answer = int(CKR_KEY_TYPE_INCONSISTENT)
    raw = through_the_call_layer(module)

    assert judge(raw, _key(raw)).startswith("xfail not_operational: ")


def _destroyed(raw: Any) -> int:
    key = _key(raw)
    assert raw.C_DestroyObject(1, key) == CKR_OK
    return key


def _never_made(_raw: Any) -> int:
    return 4711


def _private_after_a_logout(raw: Any) -> int:
    key = recipes.import_ec_public_key(
        raw, 1, ec_params=P256, ec_point=POINT, attrs={CKA_VERIFY: True, CKA_PRIVATE: True}
    )
    assert raw.C_Logout(1) == CKR_OK
    return key


def _private_after_another_login(raw: Any) -> int:
    key = _private_after_a_logout(raw)
    assert raw.C_Login(1, CKU_USER, None, 0) == CKR_OK
    return key


@pytest.mark.parametrize("judge", [_as_error, _as_number])
@pytest.mark.parametrize(
    "make", [_destroyed, _never_made, _private_after_a_logout, _private_after_another_login]
)
def test_a_handle_that_is_gone_is_no_contradiction(
    judge: Callable[[Any, int], str], make: Callable[[Any], int]
) -> None:
    raw = through_the_call_layer(_Forgets())

    assert judge(raw, make(raw)).startswith("xfail not_operational: ")


def _kmac(key: int) -> Any:
    params = CK_KMAC_PARAMS(hKey=key)
    packed = PackedMechanism(
        CK_MECHANISM(
            CKM_ECDSA, ctypes.cast(ctypes.byref(params), ctypes.c_void_p), ctypes.sizeof(params)
        ),
        storage=params,
        params=params,
    )
    return packed.byref()


def _not_packed_here(_key: int) -> Any:
    params = CK_KMAC_PARAMS()
    return ctypes.byref(
        CK_MECHANISM(
            CKM_ECDSA, ctypes.cast(ctypes.byref(params), ctypes.c_void_p), ctypes.sizeof(params)
        )
    )


@pytest.mark.parametrize(
    ("mechanism", "other", "outcome"),
    [(_kmac, 4711, "xfail"), (_not_packed_here, 0, "xfail"), (_kmac, 0, "fail")],
)
def test_the_unknown_handle_may_be_the_one_in_the_parameter(
    mechanism: Callable[[int], Any], other: int, outcome: str
) -> None:
    raw = through_the_call_layer(_Forgets())
    rv = int(raw.C_VerifyInit(1, mechanism(other), _key(raw)))

    record = record_as("not_operational", label="verify", operation="C_VerifyInit", actual=rv)

    assert record.outcome == outcome


def test_a_check_that_the_handle_is_refused_is_no_contradiction() -> None:
    """A test that expects this code does not call it a missing feature."""
    raw = through_the_call_layer(_Forgets())
    record = record_as("nonspec_reject", label="verify", actual=_start(raw, _key(raw)))

    assert record.outcome == "xfail"


def test_a_call_in_between_does_not_hide_what_has_to_be_judged() -> None:
    raw = through_the_call_layer(_Forgets())
    rv = _start(raw, _key(raw))

    with raw_rv.last_call.kept():
        assert raw.C_FindObjectsFinal(1) == CKR_OK
        assert not raw_rv.lost_a_key(rv)

    assert raw_rv.lost_a_key(rv, "C_VerifyInit")
    assert not raw_rv.lost_a_key(rv, "C_SignInit")
