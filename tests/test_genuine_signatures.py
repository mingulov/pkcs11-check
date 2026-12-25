"""A module that calls a genuine signature invalid gives a wrong result, whatever else it refuses.

An unsupported hash, salt length, exponent or key size has codes of its own, and those stay
expected failures. The vectors with a wrong signature are judged as before.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _genuine_data as genuine
from pkcs11_check.testcases import _genuine_step as genuine_step
from tests.test_genuine_data import verdict

NO_SKIP_OR_XFAIL = True

_WRONG = ("fail", "wrong_result")
_INVALID = int(ck.CKR_SIGNATURE_INVALID)
_LENGTH = int(ck.CKR_SIGNATURE_LEN_RANGE)
#: What a correct module says of a hash, a salt, an exponent or a key that it does not take.
_LIMITS = [
    int(ck.CKR_MECHANISM_INVALID),
    int(ck.CKR_MECHANISM_PARAM_INVALID),
    int(ck.CKR_KEY_TYPE_INCONSISTENT),
]
_RS: Any = SimpleNamespace(
    raw=object(),
    sh=1,
    slot_id=0,
    has_mechanism=lambda _name: True,
    has_mechanism_flag=lambda _mechanism, _flag: True,
)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _never(*_args: Any, **_kwargs: Any) -> Any:
    raise RuntimeError("a genuine signature needs no probe")


# --- The shared rule ------------------------------------------------------------------------


def test_a_verified_signature_leaves_no_record() -> None:
    genuine.require_verified(True, mechanism=ck.CKM_ECDSA)
    assert C.get_records() == []


def test_a_refused_signature_is_a_wrong_result_with_function_and_reason() -> None:
    assert verdict(lambda: genuine.require_verified(False, mechanism=ck.CKM_ECDSA)) == _WRONG
    record = C.get_records()[-1]
    assert (record.kind, record.operation, record.mechanism) == ("crypto", "C_Verify", "CKM_ECDSA")
    assert record.actual_ckr == "CKR_SIGNATURE_INVALID or CKR_SIGNATURE_LEN_RANGE"
    assert (
        record.summary
        == "CKM_ECDSA: C_Verify called the signature from C_Sign of this module invalid"
    )


def test_the_caller_can_name_the_vector() -> None:
    assert (
        verdict(
            lambda: genuine.require_verified(
                False,
                mechanism=ck.CKM_ECDSA,
                label="tc1",
                operation="C_VerifyFinal",
                made_by="RFC 6979",
                source="file.json",
                vector_id="tc1",
            )
        )
        == _WRONG
    )
    record = C.get_records()[-1]
    assert record.summary == "tc1: C_VerifyFinal called the signature from RFC 6979 invalid"
    assert (record.source, record.vector_id) == ("file.json", "tc1")


@pytest.mark.parametrize("code", [_INVALID, _LENGTH])
@pytest.mark.parametrize(
    "function",
    ["C_VerifySignatureInit", "C_VerifySignatureUpdate", "C_VerifySignature", "C_VerifyMessage"],
)
def test_a_step_with_a_genuine_signature(function: str, code: int) -> None:
    step = lambda: genuine_step.step_accepted(  # noqa: E731
        _RS, code, function, int(ck.CKM_ECDSA), "a genuine signature"
    )
    assert verdict(step) == _WRONG
    record = C.get_records()[-1]
    assert (record.operation, record.mechanism) == (function, "CKM_ECDSA")
