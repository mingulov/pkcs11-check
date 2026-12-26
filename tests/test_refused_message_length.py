"""A module that does not sign a message of some length has a limit, not a wrong result.

CKR_DATA_LEN_RANGE from C_Sign is an expected failure for every list of codes that a test has.
The same code for other work, and other codes for a signature, keep their verdict.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

import pytest
from _pytest.outcomes import XFailed

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DATA_LEN_RANGE, CKR_KEY_HANDLE_INVALID
from pkcs11_check.testcases._signature_policy import xfail_if_op_not_operational
from pkcs11_check.testcases.acvp import test_acvp_ecdsa, test_acvp_mldsa, test_acvp_rsa
from pkcs11_check.testcases.conftest import xfail_if_known_ckr
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_siggen as rsa_siggen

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
