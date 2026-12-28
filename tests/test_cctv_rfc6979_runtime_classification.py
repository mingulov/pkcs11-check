"""Regression tests for CCTV RFC6979 setup and expected-mismatch classification."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_GENERAL_ERROR
from pkcs11_check.testcases import test_cctv_rfc6979 as cctv
from tests._skip_assert import assert_runs, assert_xfails


class _EcdsaSession:
    raw = object()
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True


def test_rfc6979_public_import_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError("Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR))

    # Batch 3b: the public-key site now negotiates storage shapes via
    # import_ec_public_key_negotiated -- patch that name (stale-pin reconciliation).
    monkeypatch.setattr(cctv, "import_ec_public_key_negotiated", _import_reject)
    monkeypatch.setattr(
        cctv.pytest,
        "skip",
        lambda message: pytest.fail(f"unexpected skip: {message}"),
    )

    with pytest.raises(pytest.xfail.Exception, match="P-256 public-key import is not operational"):
        cctv.test_rfc6979_ecdsa_verify(_EcdsaSession())


def test_rfc6979_private_import_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError("Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(cctv, "provision_ec_private_key", _import_reject)
    monkeypatch.setattr(
        cctv.pytest,
        "skip",
        lambda message: pytest.fail(f"unexpected skip: {message}"),
    )

    with pytest.raises(pytest.xfail.Exception, match="P-256 private-key import is not operational"):
        cctv.test_rfc6979_ecdsa_sign_deterministic(_EcdsaSession(), None)


_PRIVATE_KEY = ec.derive_private_key(int.from_bytes(cctv._PRIV_D, "big"), ec.SECP256R1())


def _random_der(message: bytes = cctv._MSG) -> bytes:
    return _PRIVATE_KEY.sign(message, ec.ECDSA(hashes.SHA256()))


def _raw(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _sign_gives(monkeypatch: pytest.MonkeyPatch, signature: bytes) -> None:
    classification.clear()
    monkeypatch.setattr(cctv, "provision_ec_private_key", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(cctv, "sign_single", lambda *_args, **_kwargs: signature)
    monkeypatch.setattr(cctv, "destroy_quietly", lambda *_args: None)
    cctv.test_rfc6979_ecdsa_sign_deterministic(_EcdsaSession(), None)


def test_rfc6979_expected_signature_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_runs(_sign_gives, monkeypatch, cctv._EXPECTED_SIG)
    assert not classification.get_records()


def test_rfc6979_random_nonce_is_no_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """PKCS#11 allows a random nonce, so another signature that verifies only gets a note."""
    signature = _raw(_random_der())
    assert signature != cctv._EXPECTED_SIG
    compliance.clear_notes()
    assert_runs(_sign_gives, monkeypatch, signature)
    assert not classification.get_records()
    (said,) = compliance.get_notes()
    assert "random nonce" in said.description


def test_rfc6979_der_signature_that_verifies_is_an_encoding_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert_xfails(_sign_gives, monkeypatch, _random_der(), match="DER")
    (record,) = classification.get_records()
    assert record.reason == "honest_deviation"


@pytest.mark.parametrize(
    "signature",
    [
        _raw(_random_der(b"other data")),
        _random_der(b"other data"),
        cctv._EXPECTED_SIG[:-1] + bytes([cctv._EXPECTED_SIG[-1] ^ 1]),
        cctv._EXPECTED_SIG[32:] + cctv._EXPECTED_SIG[:32],
        cctv._EXPECTED_SIG[:-1],
        cctv._EXPECTED_SIG + bytes(1),
        bytes(64),
        b"wrong",
        b"",
    ],
    ids=[
        "other data",
        "other data in DER",
        "last bit",
        "s and r",
        "one byte short",
        "one byte more",
        "zeros",
        "garbage",
        "empty",
    ],
)
def test_rfc6979_signature_that_does_not_verify_is_a_wrong_result(
    signature: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(pytest.fail.Exception, match="does not verify"):
        _sign_gives(monkeypatch, signature)
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation) == ("wrong_result", "crypto", "C_Sign")
    classification.clear()
