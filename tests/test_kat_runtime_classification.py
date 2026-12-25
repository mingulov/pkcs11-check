"""Regression tests for standalone KAT runtime-result classification."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_kat
from tests._skip_assert import assert_skips


@pytest.fixture(autouse=True)
def _no_records() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _session() -> SimpleNamespace:
    return SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)


def test_sha_kat_empty_digest_runtime_reject_is_visible_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _digest_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("Unexpected CK_RV CKR_ARGUMENTS_BAD", int(CKR_ARGUMENTS_BAD))

    monkeypatch.setattr(test_kat, "digest_single", _digest_reject)

    with pytest.raises(pytest.xfail.Exception, match="SHA256 KAT digest rejected"):
        test_kat.TestSHA256KAT().test_sha256_kat(
            _session(),
            {
                "msg": "",
                "digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
        )


def test_sha_kat_missing_digest_mechanism_is_counted_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        test_kat,
        "digest_single",
        lambda *_args, **_kwargs: pytest.fail("digest should not be called"),
    )
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: False)

    assert_skips(
        test_kat.TestSHA256KAT().test_sha256_kat,
        rs,
        {
            "msg": "",
            "digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
        match="CKM_SHA256 not supported",
    )


def test_aes_kat_missing_ecb_mechanism_is_counted_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        test_kat,
        "import_secret_key",
        lambda *_args, **_kwargs: pytest.fail("AES key import should not be called"),
    )
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: False)

    assert_skips(test_kat._import_aes_key, rs, b"\x00" * 16, match="CKM_AES_ECB not supported")


def test_aes_kat_import_reject_is_visible_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_TEMPLATE_INCONSISTENT",
            int(CKR_TEMPLATE_INCONSISTENT),
        )

    monkeypatch.setattr(test_kat, "import_secret_key", _import_reject)

    with pytest.raises(pytest.xfail.Exception, match="AES_ECB KAT key import rejected"):
        test_kat._import_aes_key(_session(), b"\x00" * 16)


def test_aes_kat_encrypt_runtime_reject_is_visible_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _encrypt_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_INVALID",
            int(CKR_MECHANISM_INVALID),
        )

    monkeypatch.setattr(test_kat, "_import_aes_key", lambda _rs, _key_bytes: 123)
    monkeypatch.setattr(test_kat, "destroy_quietly", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(test_kat, "encrypt_single", _encrypt_reject)

    with pytest.raises(pytest.xfail.Exception, match="AES_ECB KAT encrypt rejected"):
        test_kat.TestAESECBKAT().test_aes_ecb_encrypt_kat(
            _session(),
            {
                "key": "00" * 16,
                "plaintext": "00" * 16,
                "ciphertext": "00" * 16,
            },
        )


def test_aes_kat_decrypt_runtime_reject_is_visible_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _decrypt_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_INVALID",
            int(CKR_MECHANISM_INVALID),
        )

    monkeypatch.setattr(test_kat, "_import_aes_key", lambda _rs, _key_bytes: 123)
    monkeypatch.setattr(test_kat, "destroy_quietly", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(test_kat, "decrypt_single", _decrypt_reject)

    with pytest.raises(pytest.xfail.Exception, match="AES_ECB KAT decrypt rejected"):
        test_kat.TestAESECBKAT().test_aes_ecb_decrypt_kat(
            _session(),
            {
                "key": "00" * 16,
                "plaintext": "00" * 16,
                "ciphertext": "00" * 16,
            },
        )


_DIGESTS = [
    (test_kat.TestSHA1KAT().test_sha1_kat, "CKM_SHA_1"),
    (test_kat.TestSHA224KAT().test_sha224_kat, "CKM_SHA224"),
    (test_kat.TestSHA256KAT().test_sha256_kat, "CKM_SHA256"),
    (test_kat.TestSHA384KAT().test_sha384_kat, "CKM_SHA384"),
    (test_kat.TestSHA512KAT().test_sha512_kat, "CKM_SHA512"),
]
_CIPHERS = [
    (test_kat.TestAESECBKAT().test_aes_ecb_encrypt_kat, "C_Encrypt"),
    (test_kat.TestAESECBKAT().test_aes_ecb_decrypt_kat, "C_Decrypt"),
]
_CASES = [
    *((test, "C_Digest", mechanism) for test, mechanism in _DIGESTS),
    *((test, operation, "CKM_AES_ECB") for test, operation in _CIPHERS),
]
_VECTOR = {
    "msg": "00",
    "digest": "11" * 16,
    "key": "00" * 32,
    "plaintext": "11" * 16,
    "ciphertext": "11" * 16,
}


@pytest.mark.parametrize(("test", "operation", "mechanism"), _CASES)
def test_the_module_has_to_accept_a_published_vector(
    monkeypatch: pytest.MonkeyPatch, test: Any, operation: str, mechanism: str
) -> None:
    """The vector is right, so the call is declared as one that has to work."""

    def _answer(*_args: Any, **_kwargs: Any) -> bytes:
        assert classification.current_claimed_op() == operation
        return bytes.fromhex("11" * 16)

    def _refuse(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("refused", int(CKR_MECHANISM_INVALID))

    monkeypatch.setattr(test_kat, "import_secret_key", lambda *_args, **_kwargs: 123)
    monkeypatch.setattr(test_kat, "destroy_quietly", lambda *_args: None)
    for name in ("digest_single", "encrypt_single", "decrypt_single"):
        monkeypatch.setattr(test_kat, name, _answer)
    test(_session(), _VECTOR)
    assert classification.current_claimed_op() == operation
    assert not classification.get_records()

    for name in ("digest_single", "encrypt_single", "decrypt_single"):
        monkeypatch.setattr(test_kat, name, _refuse)
    with pytest.raises(pytest.xfail.Exception):
        test(_session(), _VECTOR)
    (record,) = classification.get_records()
    assert (record.operation, record.mechanism) == (operation, mechanism)


@pytest.mark.parametrize(("test", "_operation"), _CIPHERS)
def test_a_refused_key_is_no_refused_cipher(
    monkeypatch: pytest.MonkeyPatch, test: Any, _operation: str
) -> None:
    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError("refused", int(CKR_TEMPLATE_INCONSISTENT))

    monkeypatch.setattr(test_kat, "import_secret_key", _import_reject)
    with pytest.raises(pytest.xfail.Exception):
        test(_session(), _VECTOR)
    (record,) = classification.get_records()
    assert not record.operation and classification.current_claimed_op() is None
