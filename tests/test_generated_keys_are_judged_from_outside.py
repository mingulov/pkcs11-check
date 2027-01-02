"""A generated key pair is judged by its results, and not only by "the module says it works".

Two handles are no sign that both sides of ML-KEM have the same secret, and a signature that
only the module itself accepts is no sign that it fits the public key that it gives.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal, _fill_pattern
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _local_verify, _rsa_export
from pkcs11_check.testcases.acvp import test_acvp_mlkem, test_acvp_rsa_keygen
from tests._skip_assert import assert_runs

_PUBLIC, _PRIVATE, _SENT, _RECEIVED = 11, 12, 13, 14


@pytest.fixture(autouse=True)
def _clean() -> Any:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


class _Session:
    raw: Any = object()
    sh = 1
    slot_id = 0

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _mechanism: Any, _flag: int) -> bool:
        return True


def _values(**given: bytes | int | None) -> Callable[..., AttrReadResult]:
    """Answers a read of CKA_VALUE: bytes, a refusal code, or None for no value and no code."""

    def read(_raw: Any, _sh: int, handle: int, _wanted: Any, **_kwargs: Any) -> AttrReadResult:
        value = given["sent" if handle == _SENT else "received"]
        result = AttrReadResult()
        if value in (ck.CKR_ATTRIBUTE_SENSITIVE, ck.CKR_ATTRIBUTE_TYPE_INVALID):
            result.refusals[ck.CKA_VALUE] = AttrRefusal(ckr=int(value))
        elif isinstance(value, int):
            raise CkrAssertionError("no value", value)
        elif value is not None:
            result[ck.CKA_VALUE] = value
        return result

    return read


def _run_kem(
    monkeypatch: pytest.MonkeyPatch, sent: bytes | int | None, received: bytes | int | None
) -> None:
    answers = {
        "gen_keypair": (_PUBLIC, _PRIVATE),
        "encapsulate_key": (_SENT, b"ciphertext"),
        "decapsulate_key": _RECEIVED,
        "skip_duplicate_pkcs11_input": None,
        "destroy_quietly": None,
    }
    for name, answer in answers.items():
        monkeypatch.setattr(test_acvp_mlkem, name, lambda *_a, answer=answer, **_k: answer)
    monkeypatch.setattr(_local_verify, "read_attributes", _values(sent=sent, received=received))
    vec = {"param_set": "ML-KEM-512", "parameter_set": ck.CKP_ML_KEM_512}
    test_acvp_mlkem.TestMlKemKeyGen().test_mlkem_keygen(_Session(), "made:tc1", vec)


def test_the_same_secret_on_both_sides_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_runs(_run_kem, monkeypatch, bytes(range(32)), bytes(range(32)))
    assert not classification.get_records()
    assert not compliance.get_notes()


@pytest.mark.parametrize(
    ("sent", "received", "told"),
    [
        (bytes(range(32)), bytes(32), "shared-secret agreement"),
        (bytes(range(32)), bytes(range(31)), "shared-secret agreement"),
        (bytes(16), bytes(16), "16 bytes, and not 32"),
        (b"", b"", "0 bytes, and not 32"),
    ],
)
def test_another_secret_is_a_wrong_result(
    sent: bytes, received: bytes, told: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(pytest.fail.Exception, match=told):
        _run_kem(monkeypatch, sent, received)
    (record,) = classification.get_records()
    assert record.reason == "wrong_result"


@pytest.mark.parametrize(
    ("answer", "reasons"),
    [
        (int(ck.CKR_ATTRIBUTE_SENSITIVE), {"sanctioned_refusal"}),
        (int(ck.CKR_FUNCTION_NOT_SUPPORTED), set()),
        (int(ck.CKR_ATTRIBUTE_TYPE_INVALID), {"not_operational"}),
        (None, {"not_operational"}),
    ],
)
@pytest.mark.parametrize("side", ["sent", "received", "both"])
def test_a_secret_that_cannot_be_read_is_not_compared(
    side: str, answer: int | None, reasons: set[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A secret may be sensitive. That a key has no value is a deviation, and is recorded."""
    secret = bytes(range(32))
    sent = secret if side == "received" else answer
    received = secret if side == "sent" else answer
    assert_runs(_run_kem, monkeypatch, sent, received)
    (note,) = compliance.get_notes()
    assert "not compared" in note.description
    assert note.test_id.endswith("test_mlkem_keygen")
    assert {record.reason for record in classification.get_records()} == reasons


def test_an_error_of_the_module_in_that_read_is_not_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        _run_kem(monkeypatch, int(ck.CKR_DEVICE_ERROR), bytes(32))


_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _sign(key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def _run_rsa(monkeypatch: pytest.MonkeyPatch, test: str, signs_with: rsa.RSAPrivateKey) -> None:
    """A module that gives the public key of ``_RSA_KEY`` and verifies with the other one."""

    def verify(_raw: Any, _sh: int, _key: int, _mech: int, data: bytes, signature: bytes) -> bool:
        try:
            signs_with.public_key().verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            return False
        return True

    def read(*_args: Any, **_kwargs: Any) -> AttrReadResult:
        numbers = _RSA_KEY.public_key().public_numbers()
        result = AttrReadResult()
        result[ck.CKA_MODULUS] = numbers.n.to_bytes(256, "big")
        result[ck.CKA_PUBLIC_EXPONENT] = numbers.e.to_bytes(3, "big")
        return result

    module = test_acvp_rsa_keygen
    monkeypatch.setattr(module, "gen_rsa_keypair", lambda *_a, **_k: (_PUBLIC, _PRIVATE))
    monkeypatch.setattr(module, "sign_single", lambda *args: _sign(signs_with, args[4]))
    monkeypatch.setattr(module, "verify_single", verify)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(module, "require_keygen_key_size", lambda *_a, **_k: None)
    monkeypatch.setattr(module, "skip_duplicate_pkcs11_input", lambda *_a: None)
    limits = {"min_key_size": 1024, "max_key_size": 4096}
    monkeypatch.setattr(module, "get_mechanism_info", lambda *_a: limits)
    monkeypatch.setattr(_rsa_export, "read_attributes", read)
    if test == "by size":
        module.TestRsaKeyGenBySize().test_rsa_keygen_by_size(_Session(), 2048)
    else:
        module.TestRsaKeyGen().test_rsa_keygen_basic(_Session(), "made:tc1", {"modulo": 2048})


@pytest.mark.parametrize("test", ["by size", "vector"])
def test_an_rsa_signature_fits_the_public_key_of_the_token(
    test: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert_runs(_run_rsa, monkeypatch, test, _RSA_KEY)
    assert not classification.get_records()
    with pytest.raises(pytest.fail.Exception, match="does not verify with the public key"):
        _run_rsa(monkeypatch, test, _OTHER_KEY)
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation) == ("wrong_result", "crypto", "C_Sign")


class _RawWithOneValue:
    """C_GetAttributeValue of an object with one value, of which only a part may arrive."""

    def __init__(self, value: bytes, arrives: int) -> None:
        self.value, self.arrives = value, arrives

    def C_GetAttributeValue(self, _sh: int, _handle: int, template: Any, _count: int) -> int:  # noqa: N802
        if template[0].pValue:
            ctypes.memmove(template[0].pValue, self.value, self.arrives)
        template[0].ulValueLen = len(self.value)
        return int(ck.CKR_OK)


def _value_like_the_fill(size: int) -> bytes:
    """Any long value has bytes that are the same as in the untouched buffer. So does this one."""
    buffer = (ctypes.c_ubyte * size)()
    _fill_pattern(buffer, size, alternate=False)
    return bytes(b if i % 100 == 0 else b ^ 0x5A for i, b in enumerate(bytes(buffer)))


@pytest.mark.parametrize("size", [32, 1312, 2592])
def test_a_key_value_with_bytes_like_the_empty_buffer_is_read(size: int) -> None:
    session, value = _Session(), _value_like_the_fill(size)
    session.raw = _RawWithOneValue(value, size)
    assert _local_verify.read_value_if_given(session, _PUBLIC, label="key") == value
    assert classification.get_records() == []


def test_a_key_value_that_arrives_in_part_is_not_used() -> None:
    session = _Session()
    session.raw = _RawWithOneValue(_value_like_the_fill(1312), 1000)
    assert _local_verify.read_value_if_given(session, _PUBLIC, label="key") is None
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.outcome) == ("not_operational", "metadata", "xfail")


class _RawThatHidesTheValue:
    """C_GetAttributeValue that says the value is sensitive."""

    def C_GetAttributeValue(self, _sh: int, _handle: int, template: Any, _count: int) -> int:  # noqa: N802
        template[0].ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
        return int(ck.CKR_ATTRIBUTE_SENSITIVE)


@pytest.mark.parametrize(
    ("secret", "reason"), [(True, "sanctioned_refusal"), (False, "not_operational")]
)
def test_only_a_secret_may_be_sensitive(secret: bool, reason: str) -> None:
    session = _Session()
    session.raw = _RawThatHidesTheValue()
    given = _local_verify.read_value_if_given(session, _PUBLIC, label="key", secret=secret)
    assert given is None
    (record,) = classification.get_records()
    assert record.reason == reason
