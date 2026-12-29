"""Raw RSA, the signature of an empty message and the parameters of PSS are really compared."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from functools import cache
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_MESSAGE_SIGN,
    CKK_RSA,
    CKM_RSA_PKCS_PSS,
    CKM_RSA_X_509,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS,
    CKR_OK,
)
from pkcs11_check.testcases import _signature_schemes, test_errors, test_interop
from pkcs11_check.testcases import test_crossverify_extended as crossverify
from pkcs11_check.testcases import test_mech_encrypt as mech_encrypt
from pkcs11_check.testcases._signature_schemes import Scheme
from pkcs11_check.testcases._usable_sizes import RSA, sized
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig

_SIZE = 256


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


@cache
def _host_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 8 * _SIZE)


def _records() -> list[tuple[Any, ...]]:
    return [(each.reason, each.operation, each.outcome) for each in classification.get_records()]


# -- C_Decrypt with CKM_RSA_X_509

_PLAIN = b"\x00\xab" * 16


def _roundtrip(monkeypatch: pytest.MonkeyPatch, plain: bytes, cipher: bytes) -> None:
    config = MechConfig(key_type=int(CKK_RSA), vector_file="", input_constraint="raw_block")
    entry = MechEntry(
        mech_id=int(CKM_RSA_X_509),
        mech_name="RSA_X_509",
        flags=0,
        min_key_size=2048,
        max_key_size=2048,
        config=config,
    )
    pair = sized(RSA, 8 * _SIZE, (1, 2))
    monkeypatch.setattr(mech_encrypt, "generate_key_for_encrypt", lambda *_args: pair)
    monkeypatch.setattr(mech_encrypt, "get_test_plaintext_bytes", lambda: _PLAIN)
    monkeypatch.setattr(mech_encrypt, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_encrypt, "encrypt_single", lambda *_a, **_k: cipher)
    monkeypatch.setattr(mech_encrypt, "decrypt_single", lambda *_a, **_k: plain)
    monkeypatch.setattr(mech_encrypt, "destroy_quietly", lambda *_args: None)
    rs: Any = SimpleNamespace(raw=object(), sh=1)
    mech_encrypt.TestMechEncryptRoundtrip().test_roundtrip(rs, entry)


def test_raw_rsa_that_gives_the_whole_block_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _roundtrip(monkeypatch, _PLAIN.rjust(_SIZE, b"\x00"), b"c" * _SIZE)
    assert _records() == []


@pytest.mark.parametrize("size", [len(_PLAIN) - 1, len(_PLAIN), _SIZE - 1, _SIZE + 1])
def test_raw_rsa_with_the_right_value_in_another_length_is_a_deviation(
    monkeypatch: pytest.MonkeyPatch, size: int
) -> None:
    """PKCS#11 v3.2, X.509 (raw) RSA: the decryption gives exactly k bytes."""
    with pytest.raises(XFailed):
        _roundtrip(monkeypatch, _PLAIN.lstrip(b"\x00").rjust(size, b"\x00"), b"c" * _SIZE)
    assert _records() == [("honest_deviation", "C_Decrypt", "xfail")]


def test_a_raw_rsa_ciphertext_of_another_length_is_a_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(XFailed):
        _roundtrip(monkeypatch, _PLAIN.rjust(_SIZE, b"\x00"), b"c" * (_SIZE - 1))
    assert _records() == [("honest_deviation", "C_Encrypt", "xfail")]


@pytest.mark.parametrize("plain", [b"\x01" * _SIZE, _PLAIN + bytes(_SIZE - len(_PLAIN)), b""])
def test_another_value_is_a_wrong_result(monkeypatch: pytest.MonkeyPatch, plain: bytes) -> None:
    with pytest.raises(Failed):
        _roundtrip(monkeypatch, plain, b"c" * _SIZE)
    assert _records() == [("wrong_result", "C_Decrypt", "fail")]


# -- C_Sign of an empty message


def _sign_nothing(monkeypatch: pytest.MonkeyPatch, signature: bytes, named: int) -> None:
    def sign(_sh: int, _data: Any, _size: int, out: Any, length: Any) -> int:
        length = ctypes.cast(length, ctypes.POINTER(CK_ULONG)).contents
        if out is None:
            length.value = named
        else:
            assert length.value >= len(signature)
            ctypes.memmove(out, signature, len(signature))
            length.value = len(signature)
        return int(CKR_OK)

    raw = SimpleNamespace(C_SignInit=lambda *_args: int(CKR_OK), C_Sign=sign)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
    pair = sized(RSA, 8 * _SIZE, (1, 2))
    monkeypatch.setattr(test_errors, "_gen_rsa_keypair_or_xfail", lambda *_a, **_k: pair)
    monkeypatch.setattr(test_errors, "destroy_quietly", lambda *_a, **_k: None)
    numbers = _host_key().public_key().public_numbers()
    told = [number.to_bytes(_SIZE, "big") for number in (numbers.n, numbers.e)]
    monkeypatch.setattr(_signature_schemes, "_told", lambda *_args: told)
    test_errors.TestEmptyInputs().test_sign_empty_data(rs)


def _of_nothing() -> bytes:
    return _host_key().sign(b"", padding.PKCS1v15(), hashes.SHA256())


@pytest.mark.parametrize("named", [_SIZE, _SIZE + 1, _SIZE + 64])
def test_a_length_query_may_name_a_little_more(monkeypatch: pytest.MonkeyPatch, named: int) -> None:
    """PKCS#11 v3.2, section 5.2: it "may somewhat exceed the precise number of bytes needed"."""
    _sign_nothing(monkeypatch, _of_nothing(), named)
    assert _records() == []


def test_a_length_query_far_above_is_a_deviation(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(XFailed):
        _sign_nothing(monkeypatch, _of_nothing(), 1 << 40)
    assert _records() == [("honest_deviation", "C_Sign", "xfail")]


@pytest.mark.parametrize(
    "signature",
    [
        bytes(_SIZE),
        _host_key().sign(b"\x00", padding.PKCS1v15(), hashes.SHA256()),
        _of_nothing()[:-1],
    ],
    ids=["zeros", "of-other-data", "short"],
)
def test_a_wrong_signature_of_nothing_is_found(
    monkeypatch: pytest.MonkeyPatch, signature: bytes
) -> None:
    with pytest.raises(Failed):
        _sign_nothing(monkeypatch, signature, _SIZE)
    assert _records() == [("wrong_result", "C_Sign", "fail")]


# -- the parameters of RSA-PSS

_PSS = [CKM_SHA256_RSA_PKCS_PSS, CKM_SHA512_RSA_PKCS_PSS, CKM_RSA_PKCS_PSS]


def _pss(scheme: int, data: bytes, *, salt: int | None = None, mgf: Any = None) -> bytes:
    digest: hashes.HashAlgorithm = hashes.SHA256()
    if scheme == CKM_SHA512_RSA_PKCS_PSS:
        digest = hashes.SHA512()
    padded = padding.PSS(padding.MGF1(mgf or digest), digest.digest_size if salt is None else salt)
    hashed = utils.Prehashed(digest) if scheme == CKM_RSA_PKCS_PSS else digest
    return _host_key().sign(data, padded, hashed)


def _message_test(monkeypatch: pytest.MonkeyPatch, scheme: int, **parameters: Any) -> None:
    """`test_each_message_gets_its_own_signature` with a module that signs with ``parameters``."""
    from pkcs11_check.testcases import test_signature_families as families

    def sign(_s: int, _p: Any, _pl: int, data: Any, size: int, out: Any, length: Any) -> int:
        made = _pss(scheme, ctypes.string_at(data, size), **parameters)
        ctypes.memmove(out, made, len(made))
        length._obj.value = len(made)
        return int(CKR_OK)

    raw = SimpleNamespace(
        C_MessageSignInit=lambda *_args: int(CKR_OK),
        C_SignMessage=sign,
        C_MessageSignFinal=lambda *_args: int(CKR_OK),
        available_function_names=lambda: {
            "C_MessageSignInit",
            "C_SignMessage",
            "C_MessageSignFinal",
        },
    )
    rs = SimpleNamespace(
        raw=raw,
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda each, flag: each == scheme and flag == CKF_MESSAGE_SIGN,
    )
    pair = sized(RSA, 8 * _SIZE, (1, 2))
    monkeypatch.setattr(_signature_schemes, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: pair)
    numbers = _host_key().public_key().public_numbers()
    told = [number.to_bytes(_SIZE, "big") for number in (numbers.n, numbers.e)]
    monkeypatch.setattr(_signature_schemes, "_told", lambda *_args: told)
    signer = _signature_schemes.Signer().use(rs, lambda: 1)
    families.TestMessageSignatures().test_each_message_gets_its_own_signature(signer, "RSA_PSS")


@pytest.mark.parametrize("scheme", _PSS, ids=lambda scheme: Scheme(int(scheme)).name)
def test_a_message_signature_with_the_asked_parameters_passes(
    monkeypatch: pytest.MonkeyPatch, scheme: int
) -> None:
    _message_test(monkeypatch, scheme)
    assert _records() == []


@pytest.mark.parametrize("scheme", _PSS, ids=lambda scheme: Scheme(int(scheme)).name)
@pytest.mark.parametrize(
    "parameters",
    [{"salt": 0}, {"salt": 20}, {"mgf": hashes.SHA1()}],  # nosec B303
    ids=["no-salt", "short-salt", "mgf1-sha1"],
)
def test_a_message_signature_with_other_parameters_is_a_deviation(
    monkeypatch: pytest.MonkeyPatch, scheme: int, parameters: dict[str, Any]
) -> None:
    with pytest.raises(XFailed):
        _message_test(monkeypatch, scheme, **parameters)
    assert _records() == [("honest_deviation", "C_SignMessage", "xfail")]


@pytest.mark.parametrize(
    "test",
    [
        crossverify.TestRSAPSSCrossVerify().test_rsa_pss_sign_p11_verify_crypto,
        test_interop.TestRSAInterop().test_rsa_pss_sign_p11_verify_crypto,
    ],
    ids=["crossverify", "interop"],
)
@pytest.mark.parametrize(
    ("parameters", "verdict"),
    [
        ({}, None),
        ({"salt": 0}, "honest_deviation"),
        ({"mgf": hashes.SHA1()}, "honest_deviation"),  # nosec B303
        ({"other": True}, "wrong_result"),
    ],
    ids=["asked", "no-salt", "mgf1-sha1", "other-data"],
)
def test_the_parameters_of_a_plain_signature(
    monkeypatch: pytest.MonkeyPatch, test: Any, parameters: dict[str, Any], verdict: str | None
) -> None:
    module = crossverify if "crossverify" in test.__func__.__module__ else test_interop
    asked = dict(parameters)
    other = asked.pop("other", False)

    def sign(_raw: Any, _sh: int, _key: int, scheme: int, data: bytes, **_kwargs: Any) -> bytes:
        return _pss(scheme, b"another message" if other else data, **asked)

    pair = sized(RSA, 8 * _SIZE, (1, 2))
    monkeypatch.setattr(module, "gen_rsa_keypair", lambda *_a, **_k: pair)
    monkeypatch.setattr(module, "sign_single", sign)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a, **_k: None)
    public = _host_key().public_key()
    monkeypatch.setattr(module, "read_rsa_public_key_or_xfail", lambda *_a, **_k: public)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    if verdict is None:
        test(rs)
        assert _records() == []
        return
    with pytest.raises((Failed, XFailed)):
        test(rs)
    assert [record[:2] for record in _records()] == [(verdict, "C_Sign")]
