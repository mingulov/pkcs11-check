"""A module that does not sign a message of some length has a limit, not a wrong result.

CKR_DATA_LEN_RANGE from C_Sign is an expected failure for every list of codes that a test has.
The same code for other work, and other codes for a signature, keep their verdict.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from _pytest.outcomes import XFailed

from pkcs11_check import classification
from pkcs11_check.raw import known_state, operations, rv
from pkcs11_check.raw.recipes import sign_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_SHA256_RSA_PKCS,
    CKR_DATA_LEN_RANGE,
    CKR_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases._signature_policy import xfail_if_op_not_operational
from pkcs11_check.testcases._unjudged_refusal import _says_no
from pkcs11_check.testcases.acvp import test_acvp_ecdsa, test_acvp_mldsa, test_acvp_rsa
from pkcs11_check.testcases.conftest import xfail_if_known_ckr
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_siggen as rsa_siggen
from tests._scripted_objects import through_the_call_layer

JUDGES: dict[str, Callable[[AssertionError], object]] = {
    "ML-DSA": lambda exc: test_acvp_mldsa._xfail_if_mldsa_runtime_reject(exc, "sign"),
    "RSA": lambda exc: test_acvp_rsa._xfail_rsa_siggen_runtime_reject(exc, "SHA256_RSA_PKCS"),
    "ECDSA": lambda exc: test_acvp_ecdsa._handle_unsupported_curve(exc, "P-256"),
    "RSA vectors": lambda exc: xfail_if_known_ckr(
        exc, rsa_siggen._RSA_PRIVATE_IMPORT_RUNTIME_REJECT_CKRS, "sign"
    ),
    "round trip": lambda exc: xfail_if_op_not_operational(exc, "sign"),
}


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _judge(name: str, operation: str, rv: int) -> None:
    try:
        raise CkrAssertionError("refused", int(rv), operation)
    except CkrAssertionError as exc:
        JUDGES[name](exc)


@pytest.mark.parametrize("operation", ["C_Sign", "C_SignUpdate", "C_SignFinal"])
@pytest.mark.parametrize("name", JUDGES)
def test_a_refused_length_is_an_expected_failure(name: str, operation: str) -> None:
    with pytest.raises(XFailed, match="length"):
        _judge(name, operation, CKR_DATA_LEN_RANGE)
    (record,) = classification.get_records()
    assert (record.reason, record.actual_ckr) == ("not_operational", "CKR_DATA_LEN_RANGE")


@pytest.mark.parametrize("name", JUDGES)
@pytest.mark.parametrize(
    ("operation", "rv"),
    [
        ("C_SignInit", CKR_DATA_LEN_RANGE),
        ("C_Encrypt", CKR_DATA_LEN_RANGE),
        ("C_GenerateKeyPair", CKR_DATA_LEN_RANGE),
        ("C_Sign", CKR_KEY_HANDLE_INVALID),
    ],
)
def test_nothing_else_is_excused(name: str, operation: str, rv: int) -> None:
    with pytest.raises(CkrAssertionError):
        _judge(name, operation, rv)
    assert classification.get_records() == []


def test_a_request_that_need_not_work_keeps_its_own_list() -> None:
    with pytest.raises(CkrAssertionError):
        try:
            raise CkrAssertionError("refused", int(CKR_DATA_LEN_RANGE), "C_Sign")
        except CkrAssertionError as exc:
            xfail_if_known_ckr(exc, (), "sign", genuine=False)


class _Signer:
    """It signs messages of up to ``most`` bytes, and answers another one with ``refusal``."""

    def __init__(self) -> None:
        self.most = 64

    def C_SignInit(self, *_arguments: Any) -> int:  # noqa: N802
        return 0

    def C_Sign(self, _session: int, _data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        if size > self.most:
            return int(CKR_DATA_LEN_RANGE)
        length._obj.value = 8
        if out:
            ctypes.memset(out, 1, 8)
        return 0


@pytest.fixture(name="signer")
def _signer() -> Iterator[_Signer]:
    def forget() -> None:
        rv.ever_accepted.clear()
        rv.most_data.clear()
        known_state.forget_everything()
        operations.forget_operations()
        rv.last_call.seen = rv.last_call.work = None

    forget()
    yield _Signer()
    forget()


@pytest.mark.parametrize(
    ("worked", "most", "size", "excused"),
    [
        (None, 64, 65, True),
        (30, 64, 65, True),  # less data worked: that is a limit
        (64, 64, 65, True),
        (64, 32, 64, False),  # it did as much before
        (64, 32, 40, False),
    ],
)
def test_a_limit_is_no_contradiction_to_a_shorter_message(
    signer: _Signer, worked: int | None, most: int, size: int, excused: bool
) -> None:
    raw = through_the_call_layer(signer)
    known_state.key_facts[5] = ("RSA", 2048)
    if worked is not None:
        assert sign_single(raw, 1, 5, CKM_SHA256_RSA_PKCS, bytes(worked))
    signer.most = most
    with pytest.raises(CkrAssertionError) as refused:
        sign_single(raw, 1, 5, CKM_SHA256_RSA_PKCS, bytes(size))
    assert _says_no(refused.value) is excused
