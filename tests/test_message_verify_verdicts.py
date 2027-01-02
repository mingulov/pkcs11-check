"""Verdicts of the message-based signature tests."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_message_crypto as tmc


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


class _Raw:
    """Every verification call answers ``rv``."""

    def __init__(self, rv: int) -> None:
        self.rv = rv

    def C_MessageVerifyInit(self, *_args: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_MessageVerifyFinal(self, *_args: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_VerifyMessageBegin(self, *_args: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_VerifyMessage(self, *_args: Any) -> int:  # noqa: N802
        return self.rv

    def C_VerifyMessageNext(self, *args: Any) -> int:  # noqa: N802
        return ck.CKR_OK if args[-2] is None else self.rv


def _verify(rv: int, multipart: bool, *, expect_valid: bool) -> bool:
    rs = SimpleNamespace(raw=_Raw(rv), sh=1)
    if multipart:
        return tmc._message_verify_multipart(
            rs, 2, 1, [b"a", b"b"], b"sig", expect_valid=expect_valid
        )
    return tmc._message_verify(rs, 2, 1, b"ab", b"sig", expect_valid=expect_valid)


shapes = pytest.mark.parametrize("multipart", [False, True], ids=["single", "multipart"])


@shapes
@pytest.mark.parametrize("rv", [ck.CKR_SIGNATURE_INVALID, ck.CKR_SIGNATURE_LEN_RANGE])
def test_a_rejected_valid_signature_fails(multipart: bool, rv: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="rejected a valid signature"):
        _verify(rv, multipart, expect_valid=True)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")


@shapes
def test_another_refusal_of_a_valid_signature_stays_xfail(multipart: bool) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _verify(ck.CKR_FUNCTION_FAILED, multipart, expect_valid=True)


@shapes
@pytest.mark.parametrize(
    "rv",
    [
        ck.CKR_DEVICE_REMOVED,
        ck.CKR_HOST_MEMORY,
        ck.CKR_OPERATION_NOT_INITIALIZED,
        0x1234,
    ],
)
def test_a_fault_is_no_refusal_of_a_wrong_signature(multipart: bool, rv: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="answered a wrong signature with"):
        _verify(rv, multipart, expect_valid=False)
    (record,) = classification.get_records()
    assert record.reason == "self_contradiction"


def _run_test(monkeypatch: pytest.MonkeyPatch, name: str, rv: int, verified: bool) -> None:
    for attr, value in {
        "_require_message_functions": lambda *_a: None,
        "_require_message_flags": lambda *_a: None,
        "gen_rsa_keypair": lambda *_a: (1, 2),
        "destroy_quietly": lambda *_a: None,
        "sign_single": lambda *_a: b"\x01" * 256,
        "_message_sign": lambda *_a: b"\x01" * 256,
        "_message_sign_multipart": lambda *_a: b"\x01" * 256,
        "verify_single": lambda *_a: verified,
    }.items():
        monkeypatch.setattr(tmc, attr, value)
    rs = SimpleNamespace(
        raw=_Raw(rv), sh=1, has_mechanism=lambda _n: True, has_mechanism_flag=lambda *_a: True
    )
    getattr(tmc.TestMessageSignVerify(), name)(rs)


@pytest.mark.parametrize(
    "name", ["test_message_verify_bad_signature", "test_message_verify_multipart_bad_signature"]
)
def test_an_accepted_wrong_signature_is_named(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="accepted a wrong signature"):
        _run_test(monkeypatch, name, ck.CKR_OK, True)
    (record,) = classification.get_records()
    assert record.reason == "accepted_invalid"


@pytest.mark.parametrize(
    "name", ["test_message_sign_verify_roundtrip", "test_message_sign_multipart"]
)
def test_a_wrong_message_signature_is_named(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="does not verify"):
        _run_test(monkeypatch, name, ck.CKR_OK, False)
