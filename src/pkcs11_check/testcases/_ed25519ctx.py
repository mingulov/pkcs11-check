"""Check an Ed25519ctx signature (RFC 8032, section 5.1).

``cryptography`` has only plain Ed25519. PKCS#11 selects Ed25519ctx with a mechanism parameter
whose ``phFlag`` is false, and the context may be empty, so a module can answer with a signature
of this scheme. Only public values come in here: nothing needs a constant time.
"""

from __future__ import annotations

import hashlib

type Point = tuple[int, int]

ORDER = 2**252 + 27742317777372353535851937790883648493
_P = 2**255 - 19
_D = -121665 * pow(121666, -1, _P) % _P
_ROOT_OF_MINUS_1 = pow(2, (_P - 1) // 4, _P)
_DOMAIN = b"SigEd25519 no Ed25519 collisions"


def add(left: Point, right: Point) -> Point:
    """Add two points of the twisted Edwards curve edwards25519."""
    (x1, y1), (x2, y2) = left, right
    product = _D * x1 * x2 * y1 * y2 % _P
    return (
        (x1 * y2 + x2 * y1) * pow(1 + product, -1, _P) % _P,
        (y1 * y2 + x1 * x2) * pow(1 - product, -1, _P) % _P,
    )


def multiply(scalar: int, point: Point) -> Point:
    result: Point = (0, 1)
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def _number(encoded: bytes) -> int:
    return int.from_bytes(encoded, "little")  # spec-mandated-le: RFC 8032 section 5.1


def encode(point: Point) -> bytes:
    x, y = point
    return (y | (x & 1) << 255).to_bytes(32, "little")


def decode(encoded: bytes) -> Point | None:
    """The point, or None if these bytes are the encoding of no point."""
    value = _number(encoded)
    sign, y = value >> 255, value & ((1 << 255) - 1)
    if len(encoded) != 32 or y >= _P:
        return None
    square = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(square, (_P + 3) // 8, _P)
    if (x * x - square) % _P:
        x = x * _ROOT_OF_MINUS_1 % _P
    if (x * x - square) % _P or (x == 0 and sign):
        return None
    return (_P - x if x & 1 != sign else x), y


_BASE = decode((4 * pow(5, -1, _P) % _P).to_bytes(32, "little"))
assert _BASE is not None
BASE: Point = _BASE


def valid_ed25519ctx(public: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    """Whether this is a signature of the message with exactly this context, maybe empty."""
    key, commitment = decode(public), decode(signature[:32])
    answer = _number(signature[32:])
    if key is None or commitment is None or len(signature) != 64 or answer >= ORDER:
        return False
    prefix = _DOMAIN + bytes((0, len(context))) + context
    digest = hashlib.sha512(prefix + signature[:32] + public + message).digest()
    challenge = _number(digest) % ORDER
    return multiply(answer, BASE) == add(commitment, multiply(challenge, key))
