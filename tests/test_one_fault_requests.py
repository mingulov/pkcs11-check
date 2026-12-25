"""A request with one fault: whatever a module looks at first, only that fault can be refused.

The modules here look at the fault under test last. If the request has a second fault, they
refuse that one, which is right, and what they do with the first one stays unseen.
"""

from __future__ import annotations

import contextlib
import ctypes
import io
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import arithmetic_overflow
from pkcs11_check.testcases.ckr import (
    test_ckr_kem,
    test_ckr_keygen,
    test_ckr_sign,
    test_ckr_verify,
)
from pkcs11_check.testcases.security import test_arithmetic_overflow

KEYGEN = test_ckr_keygen.TestGenerateKeyPairErrors
#: The function under test, the test, and the right answer to its one fault.
REQUESTS = [
    ("C_GenerateKeyPair", KEYGEN.test_bad_rsa_size_zero, ck.CKR_ATTRIBUTE_VALUE_INVALID),
    ("C_GenerateKeyPair", KEYGEN.test_bad_rsa_size_tiny, ck.CKR_ATTRIBUTE_VALUE_INVALID),
    ("C_GenerateKeyPair", KEYGEN.test_mechanism_invalid, ck.CKR_MECHANISM_INVALID),
    (
        "C_SignInit",
        test_ckr_sign.TestSignInitErrors.test_mechanism_invalid,
        ck.CKR_MECHANISM_INVALID,
    ),
    (
        "C_VerifyInit",
        test_ckr_verify.TestVerifyInitErrors.test_mechanism_invalid,
        ck.CKR_MECHANISM_INVALID,
    ),
    (
        "C_EncapsulateKey",
        test_ckr_kem.TestEncapsulateKeyErrors.test_mechanism_invalid,
        ck.CKR_MECHANISM_INVALID,
    ),
    (
        "C_DecapsulateKey",
        test_ckr_kem.TestDecapsulateKeyErrors.test_mechanism_invalid,
        ck.CKR_MECHANISM_INVALID,
    ),
]


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _generates(answer: int) -> Callable[..., int]:
    """C_GenerateKeyPair that wants the public exponent, as before PKCS#11 v2.40."""

    def generate(_sh: int, _mechanism: Any, public: Any, count: int, *_rest: Any) -> int:
        given = {public[at].type for at in range(count)}
        if not {ck.CKA_MODULUS_BITS, ck.CKA_PUBLIC_EXPONENT} <= given:
            return int(ck.CKR_TEMPLATE_INCOMPLETE)
        return answer

    return generate


def _uses(answer: int, made_by: int) -> Callable[..., int]:
    """A function that looks first whether its key, from ``made_by``, fits the mechanism."""

    def use(_sh: int, mechanism: Any, *_rest: Any) -> int:
        fits = mechanism._obj.mechanism == made_by
        return answer if fits else int(ck.CKR_KEY_TYPE_INCONSISTENT)

    return use


def _outcome(test: Callable[[], None]) -> str:
    try:
        test()
    except pytest.xfail.Exception:  # before the failure, which is its base class
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "pass"


@pytest.fixture
def verdict(monkeypatch: pytest.MonkeyPatch) -> Callable[..., str]:
    """Run a test against a module that answers ``answer`` to its one fault."""

    def run(function: str, test: Any, answer: int) -> str:
        monkeypatch.setattr(test_ckr_kem, "_generate_ml_kem_keypair", lambda *_a: (1, 2))
        for module in (test_ckr_sign, test_ckr_verify):
            monkeypatch.setattr(module, "gen_rsa_keypair_or_xfail", lambda *_a: (1, 2))
        kem = function in ("C_EncapsulateKey", "C_DecapsulateKey")
        made_by = ck.CKM_ML_KEM_KEY_PAIR_GEN if kem else ck.CKM_RSA_PKCS_KEY_PAIR_GEN
        generates = function == "C_GenerateKeyPair"
        call = _generates(int(answer)) if generates else _uses(int(answer), int(made_by))
        raw = SimpleNamespace(**{function: call, "C_DestroyObject": lambda *_a: int(ck.CKR_OK)})
        session = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
        return _outcome(lambda: test(None, session, False))

    return run


one_fault = pytest.mark.parametrize(
    ("function", "test", "right"), REQUESTS, ids=[each[1].__qualname__ for each in REQUESTS]
)


@one_fault
def test_the_right_answer_passes(verdict: Any, function: str, test: Any, right: int) -> None:
    assert verdict(function, test, right) == "pass"


@one_fault
def test_an_accepted_fault_fails(verdict: Any, function: str, test: Any, right: int) -> None:
    assert verdict(function, test, ck.CKR_OK) == "fail"
    assert C.get_records()[-1].reason == "accepted_invalid"


OBJECT = 7


class Objects:
    """Looks at the object and the attribute before the length, and answers ``answer`` to that."""

    def __init__(self, answer: int) -> None:
        self.answer, self.alive = int(answer), False

    def C_CreateObject(self, _sh: int, _template: Any, count: int, new: Any) -> int:  # noqa: N802
        if count == 1:  # the request of the test itself, with the bad length
            return self.answer
        new._obj.value, self.alive = OBJECT, True
        return int(ck.CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        assert handle == OBJECT
        self.alive = False
        return int(ck.CKR_OK)

    def C_GetAttributeValue(self, _sh: int, handle: int, _attr: Any, _n: int) -> int:  # noqa: N802
        return self.answer if handle == OBJECT else int(ck.CKR_OBJECT_HANDLE_INVALID)

    def C_SetAttributeValue(self, _sh: int, handle: int, attr: Any, _n: int) -> int:  # noqa: N802
        if handle != OBJECT:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        changes = attr[0].type == ck.CKA_LABEL
        return self.answer if changes else int(ck.CKR_ATTRIBUTE_READ_ONLY)


@pytest.mark.parametrize(
    ("function", "answer", "expected"),
    [
        ("C_CreateObject", ck.CKR_ATTRIBUTE_VALUE_INVALID, "pass"),
        ("C_CreateObject", ck.CKR_OK, "fail"),
        ("C_SetAttributeValue", ck.CKR_ATTRIBUTE_VALUE_INVALID, "pass"),
        ("C_SetAttributeValue", ck.CKR_OK, "fail"),
        ("C_SetAttributeValue", ck.CKR_OBJECT_HANDLE_INVALID, "xfail"),
        # The buffer is as long as the call says, so the module may well fill it.
        ("C_GetAttributeValue", ck.CKR_OK, "pass"),
        ("C_GetAttributeValue", ck.CKR_ARGUMENTS_BAD, "pass"),
        ("C_GetAttributeValue", ck.CKR_OBJECT_HANDLE_INVALID, "xfail"),
        ("C_GetAttributeValue", 0x1234, "fail"),
    ],
)
def test_an_impossible_value_length_belongs_to_a_real_object(
    monkeypatch: pytest.MonkeyPatch, function: str, answer: int, expected: str
) -> None:
    raw = Objects(answer)
    buffer = (ctypes.c_ubyte * 8)()
    region = SimpleNamespace(ptr=ctypes.cast(buffer, ctypes.c_void_p), honest=True)
    monkeypatch.setattr(
        arithmetic_overflow, "_demand_readable_or_hostile", lambda _n: (region, buffer)
    )

    def probe(_name: str, params: dict[str, Any], **_given: Any) -> SimpleNamespace:
        ctx: Any = SimpleNamespace(raw=raw, sh=1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            arithmetic_overflow._main(ctx, params)
        return SimpleNamespace(returncode=0, stdout=out.getvalue(), stderr="")

    monkeypatch.setattr(test_arithmetic_overflow, "run_probe", probe)
    monkeypatch.setattr(test_arithmetic_overflow, "pin_from_config", lambda _config: None)
    cls = test_arithmetic_overflow.TestAttributeValueLenOverflow
    assert (
        _outcome(
            lambda: cls().test_attribute_value_len_overflow(SimpleNamespace(module="m"), function)
        )
        == expected
    )
    assert not raw.alive
