"""Regression tests for the PKCS#11 v3 VerifySignature API tests."""

from __future__ import annotations

from ctypes import cast
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.recipes import RSAUsage
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_PTR,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKF_VERIFY,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_RSA_PKCS,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import _unjudged_refusal, test_verify_signature
from tests._skip_assert import assert_skips


class _VerifySignatureRaw:
    def __init__(self) -> None:
        self.updated: list[bytes] = []
        self.verified: tuple[int, int, bytes] | None = None
        self.finalized = 0

    def available_function_names(self) -> set[str]:
        return {"C_VerifySignatureInit", "C_VerifySignatureUpdate", "C_VerifySignatureFinal"}

    def C_VerifySignatureInit(  # noqa: N802
        self,
        _session: int,
        mechanism: Any,
        key: int,
        signature: Any,
        signature_len: int,
    ) -> int:
        code = int(cast(mechanism, CK_MECHANISM_PTR).contents.mechanism)
        self.verified = code, key, bytes(signature[:signature_len])
        return int(CKR_OK)

    def C_VerifySignatureUpdate(  # noqa: N802
        self,
        _session: int,
        data: Any,
        data_len: int,
    ) -> int:
        self.updated.append(bytes(data[:data_len]))
        return int(CKR_OK)

    def C_VerifySignatureFinal(self, _session: int) -> int:  # noqa: N802
        self.finalized += 1
        return int(CKR_OK)


class _WrongSignatureRaw(_VerifySignatureRaw):
    def C_VerifySignature(self, _session: int, _data: object, _data_len: int) -> int:  # noqa: N802
        return int(CKR_DEVICE_ERROR)


def _multipart_session() -> SimpleNamespace:
    return SimpleNamespace(
        raw=_VerifySignatureRaw(),
        sh=1,
        has_mechanism=lambda name: name in {"SHA256_RSA_PKCS", "RSA_PKCS_KEY_PAIR_GEN"},
        has_mechanism_flag=lambda _m, _f: True,
    )


def test_verify_signature_multipart_uses_single_shot_signature_setup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = _multipart_session()
    signature = b"\x01" * 256
    generate, sign = Mock(return_value=(10, 11)), Mock(return_value=signature)
    monkeypatch.setattr(test_verify_signature, "gen_rsa_keypair", generate)
    monkeypatch.setattr(test_verify_signature, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_verify_signature, "sign_single", sign)
    monkeypatch.setattr(
        test_verify_signature,
        "sign_multipart",
        lambda *_args: pytest.fail("signature setup should use single-shot signing"),
        raising=False,
    )

    try:
        test_verify_signature.TestVerifySignatureRoundtrip().test_verify_signature_multipart(rs)
    except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
        pytest.fail(f"multipart control did not run: {exc}")

    generate.assert_called_once_with(rs.raw, rs.sh, 2048, usage=RSAUsage.SIGN)
    assert rs.raw.updated == [b"chunk one ", b"chunk two ", b"chunk three"]
    assert [len(part) for part in rs.raw.updated] == [10, 10, 11]
    sign.assert_called_once_with(rs.raw, rs.sh, 11, CKM_SHA256_RSA_PKCS, b"".join(rs.raw.updated))
    assert rs.raw.verified == (CKM_SHA256_RSA_PKCS, 10, signature)
    assert rs.raw.finalized == 1


@pytest.mark.parametrize(
    "missing",
    [
        "C_VerifySignatureInit",
        "C_VerifySignatureUpdate",
        "C_VerifySignatureFinal",
        "RSA_PKCS_KEY_PAIR_GEN",
        "SHA256_RSA_PKCS",
        "CKF_GENERATE_KEY_PAIR",
        "CKF_SIGN",
        "CKF_VERIFY",
    ],
)
def test_verify_signature_multipart_requires_each_prerequisite(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    rs = _multipart_session()
    # Raw RSA alone is deliberately available; it is not a multipart fallback.
    rs.has_mechanism = lambda name: name != missing
    methods = rs.raw.available_function_names() - {missing}
    rs.raw.available_function_names = lambda: methods
    flags = {
        "CKF_GENERATE_KEY_PAIR": (CKM_RSA_PKCS_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR),
        "CKF_SIGN": (CKM_SHA256_RSA_PKCS, CKF_SIGN),
        "CKF_VERIFY": (CKM_SHA256_RSA_PKCS, CKF_VERIFY),
    }
    rs.has_mechanism_flag = lambda mech, flag: (mech, flag) != flags.get(missing)
    monkeypatch.setattr(
        test_verify_signature,
        "gen_rsa_keypair",
        lambda *_a, **_kw: pytest.fail("unexpected key setup"),
    )
    test = test_verify_signature.TestVerifySignatureRoundtrip().test_verify_signature_multipart
    if missing.startswith("C_Verify"):
        # CKF_VERIFY promises these functions.
        with pytest.raises(pytest.xfail.Exception, match=missing):
            test(rs)
        rs.has_mechanism_flag = lambda _mech, _flag: False
    assert_skips(test, rs, match=missing)


def test_verify_signature_multipart_setup_error_is_not_missing_verify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = _multipart_session()
    rs.has_mechanism = lambda _name: True
    released: list[int] = []
    error = CkrAssertionError("sign setup", int(CKR_OPERATION_NOT_INITIALIZED), "C_Sign")
    monkeypatch.setattr(test_verify_signature, "gen_rsa_keypair", Mock(return_value=(10, 11)))
    monkeypatch.setattr(test_verify_signature, "sign_single", Mock(side_effect=error))
    monkeypatch.setattr(
        test_verify_signature, "destroy_quietly", lambda _r, _s, key: released.append(key)
    )

    try:
        with pytest.raises(CkrAssertionError) as caught:
            test_verify_signature.TestVerifySignatureRoundtrip().test_verify_signature_multipart(rs)
    except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
        pytest.fail(f"setup error was hidden: {exc}")
    assert caught.value is error
    assert rs.raw.verified is None
    assert released == [10, 11]


def test_verify_signature_wrong_sig_device_error_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _WrongSignatureRaw()
    rs = SimpleNamespace(
        raw=raw,
        sh=1,
        has_mechanism=lambda name: name == "RSA_PKCS",
        has_mechanism_flag=lambda _m, _f: True,
    )
    monkeypatch.setattr(test_verify_signature, "gen_rsa_keypair", lambda *_args: (10, 11))
    monkeypatch.setattr(test_verify_signature, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        test_verify_signature.TestVerifySignatureRoundtrip().test_verify_signature_wrong_sig(rs)


_INIT, _VERIFY = "C_VerifySignatureInit", "C_VerifySignature"
_UPDATE, _FINAL = "C_VerifySignatureUpdate", "C_VerifySignatureFinal"


def _genuine(monkeypatch: pytest.MonkeyPatch, test: str, answers: dict[str, int]) -> None:
    """Run ``test`` on a module that gives ``answers``, and CKR_OK for every other call."""
    calls = {
        name: lambda *_args, rv=int(answers.get(name, CKR_OK)): rv
        for name in (_INIT, _VERIFY, _UPDATE, _FINAL)
    }
    rs = SimpleNamespace(
        raw=SimpleNamespace(available_function_names=lambda: set(calls), **calls),
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _m, _f: True,
    )
    monkeypatch.setattr(test_verify_signature, "gen_rsa_keypair", lambda *_a, **_k: (10, 11))
    monkeypatch.setattr(test_verify_signature, "sign_single", lambda *_a, **_k: b"\x01" * 256)
    monkeypatch.setattr(test_verify_signature, "destroy_quietly", lambda *_args: None)
    getattr(test_verify_signature.TestVerifySignatureRoundtrip(), test)(rs)


_SINGLE, _PARTS = "test_verify_signature_single_shot", "test_verify_signature_multipart"


@pytest.mark.parametrize("test", [_SINGLE, _PARTS])
def test_a_mechanism_that_is_not_offered_there_is_no_failure(
    monkeypatch: pytest.MonkeyPatch, test: str
) -> None:
    """No flag speaks for C_VerifySignatureInit, so the common rule judges the refusal."""
    with pytest.raises(CkrAssertionError) as caught:
        _genuine(monkeypatch, test, {_INIT: int(CKR_MECHANISM_INVALID)})
    assert caught.value.operation == _INIT
    verdict = _unjudged_refusal.judge(caught.value, lambda _mechanism: True)
    assert verdict is not None
    assert verdict[0] == "xfail"
    assert _INIT in verdict[1]


@pytest.mark.parametrize(
    ("test", "function"), [(_SINGLE, _VERIFY), (_PARTS, _UPDATE), (_PARTS, _FINAL)]
)
def test_a_later_step_names_its_function(
    monkeypatch: pytest.MonkeyPatch, test: str, function: str
) -> None:
    """A clean refusal is an expected failure, and a genuine signature is never invalid."""
    expected = {
        int(CKR_FUNCTION_NOT_SUPPORTED): ("not_operational", "xfail"),
        int(CKR_SIGNATURE_INVALID): ("wrong_result", "fail"),
        int(CKR_OPERATION_NOT_INITIALIZED): ("self_contradiction", "fail"),
        0x1234: ("self_contradiction", "fail"),
    }
    if function == _UPDATE:  # so a module may say that it takes data only as a whole
        expected[int(CKR_OPERATION_NOT_INITIALIZED)] = ("not_operational", "xfail")
    seen = {}
    for rv in expected:
        classification.clear()
        with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
            _genuine(monkeypatch, test, {function: rv})
        (record,) = classification.get_records()
        assert record.operation == function
        seen[rv] = (record.reason, record.outcome)
    classification.clear()
    assert seen == expected
