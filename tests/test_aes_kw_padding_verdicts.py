"""Verdicts of the AES-KW padding tests against a module that is simulated here."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_VALUE,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases import test_aes_kw_padding as kw


class _Session:
    raw = object()
    sh = 1

    @staticmethod
    def has_mechanism(_name: str) -> bool:
        return False

    @staticmethod
    def has_mechanism_flag(_name: Any, _flag: int) -> bool:
        return True


def _pad(data: bytes) -> bytes:
    return data + bytes(-len(data) % 8)


@pytest.fixture(autouse=True)
def _module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kw, "provision_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(kw, "provision_rsa_private_key", lambda *_a, **_k: 8)
    monkeypatch.setattr(kw, "destroy_quietly", lambda *_a: None)


def _wraps(monkeypatch: pytest.MonkeyPatch, result: bytes | int) -> None:
    def _wrap(*_a: Any, **_k: Any) -> bytes:
        if isinstance(result, int):
            raise CkrAssertionError("C_WrapKey failed", result)
        return result

    monkeypatch.setattr(kw, "wrap_key", _wrap)


_SECRET_BLOB = aes_key_wrap(kw.KEK_VALUE, _pad(kw.SECRET_VALUE))


def _secret() -> None:
    kw.TestAesKeyWrapPadding().test_wrap_secret_key_of_unaligned_length(_Session(), None)


def _private() -> None:
    kw.TestAesKeyWrapPadding().test_wrap_private_key_of_unaligned_length(_Session(), None)


def test_the_fixed_key_needs_padding() -> None:
    assert len(kw.RSA_PKCS8) % 8 != 0
    assert len(kw.SECRET_VALUE) == 20


def test_correct_wraps_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _wraps(monkeypatch, _SECRET_BLOB)
    _secret()
    _wraps(monkeypatch, aes_key_wrap(kw.KEK_VALUE, _pad(kw.RSA_PKCS8)))
    _private()


@pytest.mark.parametrize("run", [_secret, _private])
def test_clean_refusal_is_an_expected_failure(monkeypatch: pytest.MonkeyPatch, run: Any) -> None:
    _wraps(monkeypatch, int(CKR_KEY_SIZE_RANGE))
    with pytest.raises(pytest.xfail.Exception):
        run()


@pytest.mark.parametrize("code", [0x1234, int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR)])
@pytest.mark.parametrize("run", [_secret, _private])
def test_an_answer_that_is_no_refusal_fails(
    monkeypatch: pytest.MonkeyPatch, run: Any, code: int
) -> None:
    _wraps(monkeypatch, code)
    with pytest.raises(pytest.fail.Exception):
        run()


@pytest.mark.parametrize(
    "blob",
    [
        aes_key_wrap(kw.KEK_VALUE, kw.SECRET_VALUE + b"\x04" * 4),  # other padding
        aes_key_wrap(kw.KEK_VALUE, kw.SECRET_VALUE[:16]),  # cut short
        bytes(32),
    ],
)
def test_wrong_secret_blob_fails(monkeypatch: pytest.MonkeyPatch, blob: bytes) -> None:
    _wraps(monkeypatch, blob)
    with pytest.raises(pytest.fail.Exception):
        _secret()


@pytest.mark.parametrize(
    "blob",
    [
        aes_key_wrap(kw.KEK_VALUE, kw.RSA_PKCS8[: len(kw.RSA_PKCS8) // 8 * 8]),  # cut short
        aes_key_wrap(kw.KEK_VALUE, kw.RSA_PKCS8 + b"\x01" * (-len(kw.RSA_PKCS8) % 8)),
        aes_key_wrap(kw.KEK_VALUE, _pad(kw.RSA_PKCS8) + bytes(8)),  # one block too many
        aes_key_wrap(bytes(32), _pad(kw.RSA_PKCS8)),  # not under our key
    ],
)
def test_wrong_private_blob_fails(monkeypatch: pytest.MonkeyPatch, blob: bytes) -> None:
    _wraps(monkeypatch, blob)
    with pytest.raises(pytest.fail.Exception):
        _private()


def test_generated_secret_runs_without_an_import_path(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_path(*_a: Any, **_k: Any) -> int:
        pytest.skip("no import path")

    value = bytes(range(100, 120))
    monkeypatch.setattr(kw, "provision_secret_key", _no_path)
    monkeypatch.setattr(kw, "gen_aes_key_or_xfail", lambda *_a, **_k: 3)
    monkeypatch.setattr(kw, "gen_secret_or_xfail", lambda *_a, **_k: 4)
    monkeypatch.setattr(
        kw,
        "read_attributes",
        lambda _r, _s, handle, _a: {CKA_VALUE: kw.KEK_VALUE if handle == 3 else value},
    )
    _wraps(monkeypatch, aes_key_wrap(kw.KEK_VALUE, _pad(value)))
    _secret()
    _wraps(monkeypatch, bytes(40))  # wrong length for 20 bytes
    with pytest.raises(pytest.fail.Exception):
        _secret()


def test_unwrap_of_a_padded_private_key(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bytes] = []

    def _unwrap(*_a: Any, **kwargs: Any) -> int:
        seen.append(kwargs["wrapped_key"])
        return 9

    modulus = [kw.RSA_NUMBERS.public_numbers.n.to_bytes(256, "big")]
    monkeypatch.setattr(kw, "unwrap_key_for_mechanism_roundtrip", _unwrap)
    monkeypatch.setattr(kw, "read_attributes", lambda *_a: {kw.CKA_MODULUS: modulus[0]})
    test = kw.TestAesKeyWrapPadding().test_unwrap_padded_private_key
    test(_Session(), None)
    assert seen == [aes_key_wrap(kw.KEK_VALUE, _pad(kw.RSA_PKCS8))]
    modulus[0] = bytes(256)
    with pytest.raises(pytest.fail.Exception):
        test(_Session(), None)
