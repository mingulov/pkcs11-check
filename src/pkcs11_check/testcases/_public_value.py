"""What a public key shows in CKA_VALUE when its key type does not define that attribute.

PKCS#11 has no CKA_VALUE in the tables of the RSA, EC, Edwards and Montgomery public keys, and
no sentence that forbids one either. So the attribute itself is a deviation; what makes it a
defect is its content: private data, or another public key.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any, Literal

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519

from pkcs11_check.raw.der import _der_decode_length

#: "public": data of this public key. "private": data of its private key, or a private key.
#: "other": a public key, but not this one. "undecided": none of these can be shown.
Content = Literal["public", "private", "other", "undecided"]

_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
_SPKI = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

#: Length of a raw key -> the public key that a raw private key of this length gives.
_FROM_PRIVATE: dict[str, dict[int, Callable[[bytes], Any]]] = {
    "edwards": {
        32: lambda raw: ed25519.Ed25519PrivateKey.from_private_bytes(raw).public_key(),
        57: lambda raw: ed448.Ed448PrivateKey.from_private_bytes(raw).public_key(),
    },
    "montgomery": {
        32: lambda raw: x25519.X25519PrivateKey.from_private_bytes(raw).public_key(),
        56: lambda raw: x448.X448PrivateKey.from_private_bytes(raw).public_key(),
    },
}
_FROM_PUBLIC: dict[str, dict[int, Callable[[bytes], Any]]] = {
    "edwards": {
        32: ed25519.Ed25519PublicKey.from_public_bytes,
        57: ed448.Ed448PublicKey.from_public_bytes,
    },
    "montgomery": {
        32: x25519.X25519PublicKey.from_public_bytes,
        56: x448.X448PublicKey.from_public_bytes,
    },
}

#: Search for private data inside the value only up to this length.
_SEARCHED = 4096


def _loaded(load: Callable[..., Any], *args: Any) -> Any | None:
    """The key that ``load`` finds in the bytes, or None."""
    try:
        return load(*args)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None


def _unwrapped(blob: bytes) -> bytes | None:
    """The content of a DER OCTET STRING or BIT STRING that fills ``blob``."""
    if len(blob) < 2 or blob[0] not in (0x03, 0x04):
        return None
    try:
        length, start = _der_decode_length(blob, 1)
    except ValueError:
        return None
    if start + length != len(blob):
        return None
    content = blob[start:]
    if blob[0] == 0x04:
        return content
    return content[1:] if content[:1] == b"\x00" else None


def _windows(blob: bytes, size: int) -> Iterator[bytes]:
    for start in range(min(len(blob), _SEARCHED) - size + 1):
        yield blob[start : start + size]


def _holds_private_key(blob: bytes) -> bool:
    """Whether the bytes are a DER private key, whoever it belongs to."""
    return _loaded(serialization.load_der_private_key, blob, None) is not None


def judge_rsa_value(value: bytes, modulus: bytes | None, exponent: bytes | None) -> Content:
    """Judge the CKA_VALUE of an RSA public key by its modulus and public exponent."""
    if _holds_private_key(value):
        return "private"
    if not modulus or not exponent:
        return "undecided"
    n, e = int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")
    number = int.from_bytes(value, "big")
    if value and number in (n, e):
        return "public"
    key = _loaded(serialization.load_der_public_key, value)
    if key is not None:
        same = isinstance(key, rsa.RSAPublicKey) and key.public_numbers() == rsa.RSAPublicNumbers(
            e, n
        )
        return "public" if same else "other"
    # A prime factor may stand alone or inside a structure.
    prime = (n.bit_length() + 15) // 16
    if any(
        1 < factor < n and n % factor == 0
        for factor in (int.from_bytes(part, "big") for part in _windows(value, prime))
    ):
        return "private"
    if 1 < number < n and pow(pow(2, e, n), number, n) == 2:
        return "private"  # the private exponent
    return "undecided"


def _judge_p256(value: bytes, point: bytes) -> Content:
    curve = ec.SECP256R1()
    decode = ec.EllipticCurvePublicKey.from_encoded_point
    key: Any | None = None
    for form in (point, _unwrapped(point)):
        if key is None and form:
            key = _loaded(decode, curve, form)
    if key is None:
        return "undecided"
    numbers = key.public_numbers()

    def is_scalar(part: bytes) -> bool:
        found = _loaded(ec.derive_private_key, int.from_bytes(part, "big"), curve)
        return found is not None and found.public_key().public_numbers() == numbers

    if any(is_scalar(part) for part in _windows(value, 32)):
        return "private"
    if len(value) < 32 and is_scalar(value):
        return "private"  # leading zero bytes left out
    coordinates = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    if value == coordinates:
        return "public"
    for form in (value, _unwrapped(value)):
        shown = _loaded(decode, curve, form) if form else None
        if shown is not None:
            return "public" if shown.public_numbers() == numbers else "other"
    return _judge_spki(value, key)


def _judge_spki(value: bytes, key: Any) -> Content:
    shown = _loaded(serialization.load_der_public_key, value)
    if shown is None:
        return "undecided"
    return "public" if shown.public_bytes(*_SPKI) == key.public_bytes(*_SPKI) else "other"


def judge_ec_value(family: str, value: bytes, point: bytes | None) -> Content:
    """Judge the CKA_VALUE of a public key of an EC family by its CKA_EC_POINT.

    ``family``: "ec" (P-256), "edwards" or "montgomery". The private key need not be readable:
    the public point is calculated from the value and compared.
    """
    if _holds_private_key(value):
        return "private"
    if not point:
        return "undecided"
    if family == "ec":
        return _judge_p256(value, point)
    raw = point if len(point) in _FROM_PUBLIC[family] else _unwrapped(point)
    if raw is None or len(raw) not in _FROM_PUBLIC[family]:
        return "undecided"
    size = len(raw)
    from_private = _FROM_PRIVATE[family][size]

    def is_private(part: bytes) -> bool:
        found = _loaded(from_private, part)
        return found is not None and found.public_bytes(*_RAW) == raw

    if any(is_private(part) for part in _windows(value, size)):
        return "private"
    if value == raw:
        return "public"
    inner = _unwrapped(value)
    if inner is not None and len(inner) == size:
        return "public" if inner == raw else "other"
    key = _loaded(_FROM_PUBLIC[family][size], raw)
    return "undecided" if key is None else _judge_spki(value, key)
