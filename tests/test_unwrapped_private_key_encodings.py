"""Private keys in the encodings that PKCS #8 and RFC 8410 allow, unwrapped by a module."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EC_PARAMS,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases import test_aes_kw_padding as padding

_KEK = bytes(range(16))


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _another(key: Any) -> Any:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return ed25519.Ed25519PrivateKey.generate()
    if isinstance(key, x25519.X25519PrivateKey):
        return x25519.X25519PrivateKey.generate()
    return ec.generate_private_key(ec.SECP256R1())


class _Host:
    """Unwraps with ``cryptography``; ``fault`` is what it does wrong."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, fault: Any = None) -> None:
        self.fault = fault
        self.keys: dict[int, Any] = {}
        self.blobs: list[bytes] = []
        for name in ("unwrap_key", "sign_single", "derive_key", "readable_value"):
            monkeypatch.setattr(padding, name, getattr(self, name))
        monkeypatch.setattr(padding, "known_wrapping_key", lambda *_a, **_k: (99, _KEK))
        monkeypatch.setattr(padding, "destroy_quietly", lambda *_a: None)

    def unwrap_key(self, _raw: Any, _sh: int, _kek: int, blob: bytes, _m: int, attrs: Any) -> int:
        if isinstance(self.fault, int):
            raise CkrAssertionError("refused", self.fault, "C_UnwrapKey")
        assert CKA_EC_PARAMS not in attrs
        plain = aes_key_unwrap_with_padding(_KEK, blob)
        self.blobs.append(plain)
        key: Any = serialization.load_der_private_key(plain, password=None)
        if self.fault == "another key":
            key = _another(key)
        self.keys[len(self.keys) + 1] = key
        return len(self.keys)

    def sign_single(self, _r: Any, _s: int, key: int, _m: int, data: bytes, **_k: Any) -> bytes:
        private = self.keys[key]
        if isinstance(private, ed25519.Ed25519PrivateKey):
            return private.sign(data)
        r, s = decode_dss_signature(private.sign(data, ec.ECDSA(Prehashed(hashes.SHA256()))))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def derive_key(self, _r: Any, _s: int, key: int, *_a: Any, **_k: Any) -> int:
        point = x25519.X25519PublicKey.from_public_bytes(bytes([9]) + bytes(31))
        self.keys[1000] = self.keys[key].exchange(point)
        return 1000

    def readable_value(self, _rs: Any, key: int, _what: str) -> bytes:
        return bytes(self.keys[key])


def _session() -> Any:
    return SimpleNamespace(
        raw=None,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda *_args: True,
    )


_TEST = padding.TestWrappedEcPrivateKey()


@pytest.mark.parametrize("encoding", list(padding._EC_ENCODINGS))
def test_an_ec_key_in_each_encoding(monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
    host = _Host(monkeypatch)
    _TEST.test_unwrapped_key_signs(_session(), None, encoding)
    assert host.blobs == [padding._EC_ENCODINGS[encoding]]


def test_the_encodings_differ_only_in_their_optional_parts() -> None:
    plain = padding._EC_ENCODINGS["plain"]
    assert len(set(padding._EC_ENCODINGS.values())) == len(padding._EC_ENCODINGS)
    for encoded in padding._EC_ENCODINGS.values():
        key: Any = serialization.load_der_private_key(encoded, password=None)
        assert key.private_numbers() == padding._EC_KEY.private_numbers()
    assert b"\xa0" in padding._EC_ENCODINGS["with-attributes"][len(plain) - 1 :]


@pytest.mark.parametrize("encoding", list(padding._EC_ENCODINGS))
def test_a_refused_or_another_ec_key(monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
    _Host(monkeypatch, int(CKR_ATTRIBUTE_TYPE_INVALID))
    with pytest.raises(pytest.xfail.Exception):
        _TEST.test_unwrapped_key_signs(_session(), None, encoding)
    _Host(monkeypatch, "another key")
    with pytest.raises(pytest.fail.Exception):
        _TEST.test_unwrapped_key_signs(_session(), None, encoding)


@pytest.mark.parametrize("curve", ["ed25519", "x25519"])
def test_a_key_of_rfc_8410(monkeypatch: pytest.MonkeyPatch, curve: str) -> None:
    host = _Host(monkeypatch)
    _TEST.test_key_in_the_encoding_of_rfc_8410(_session(), None, curve)
    assert host.blobs[0][-34:-32] == b"\x04\x20"

    for code in (CKR_KEY_TYPE_INCONSISTENT, CKR_WRAPPED_KEY_INVALID):
        _Host(monkeypatch, int(code))
        with pytest.raises(pytest.skip.Exception):
            _TEST.test_key_in_the_encoding_of_rfc_8410(_session(), None, curve)

    _Host(monkeypatch, "another key")
    with pytest.raises(pytest.fail.Exception):
        _TEST.test_key_in_the_encoding_of_rfc_8410(_session(), None, curve)
