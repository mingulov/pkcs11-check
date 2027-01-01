"""CKA_PUBLIC_KEY_INFO against the public key that the other attributes give.

PKCS#11 v3.2, sections 4.9 and 4.10: it is the DER encoding of SubjectPublicKeyInfo, for the public
key and for "the associated public key" of a private one. It "MAY be empty", and if it is set it
"MUST be consistent with the underlying private key data". The key in it is compared and not the
whole encoding, because a point may be compressed and the parameters of an RSA key may be absent.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from asn1crypto.core import (  # type: ignore[import-untyped]
    Integer,
    ObjectIdentifier,
    Sequence,
)

from pkcs11_check.raw.der import decode_ec_point
from pkcs11_check.raw.types_std import (
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_VALUE,
    CKK_DH,
    CKK_DSA,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_EC_MONTGOMERY,
    CKK_RSA,
    CKK_X9_42_DH,
)

_BIT_STRING = 3
_RSA_OIDS = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"}
_EC_OID = "1.2.840.10045.2.1"
#: How the DER of 1.3.101.110 to 113 begins. The curve is the algorithm there (RFC 8410).
_RFC_8410 = b"\x06\x03\x2b\x65"

#: Reads an attribute of the public key, or gives None if the module does not show it.
type Read = Callable[[int], bytes | None]


def _as_point(value: bytes) -> bytes:
    """The point itself: CKA_EC_POINT has it in an OCTET STRING, or as it is for some curves."""
    try:
        return decode_ec_point(value)
    except ValueError:
        return value


def _same_point(one: bytes, other: bytes) -> bool:
    """Equal, or the same point of a Weierstrass curve with one of the two compressed."""
    short, long = sorted((one, other), key=len)
    size = len(short) - 1
    if len(long) != 2 * size + 1 or long[:1] != b"\x04" or short[0] not in (2, 3):
        return one == other
    return short[1:] == long[1 : size + 1] and short[0] == 2 + long[-1] % 2


def _parts(info: bytes) -> tuple[str, bytes, bytes]:
    """The OID of the algorithm, its parameters and the key. ValueError if it is no such DER."""
    outer = Sequence.load(info, strict=True)
    if len(outer) != 2 or outer[1].tag != _BIT_STRING or outer[1].contents[:1] != b"\0":
        raise ValueError("it is not a sequence of an algorithm and a whole number of key bytes")
    algorithm = Sequence.load(outer[0].dump(), strict=True)
    oid = ObjectIdentifier.load(algorithm[0].dump(), strict=True)
    return oid.dotted, algorithm[1].dump() if len(algorithm) > 1 else b"", outer[1].contents[1:]


def _other_number(given: int, own: bytes | None, name: str) -> str:
    return f"the {name} is another one" if own and int.from_bytes(own, "big") != given else ""


def _rsa_difference(oid: str, key: bytes, read: Read) -> str:
    if oid not in _RSA_OIDS:
        return f"the algorithm is {oid} and not RSA"
    numbers = Sequence.load(key, strict=True)
    for place, attribute, name in (
        (0, CKA_MODULUS, "modulus"),
        (1, CKA_PUBLIC_EXPONENT, "public exponent"),
    ):
        given = Integer.load(numbers[place].dump(), strict=True).native
        if fault := _other_number(given, read(int(attribute)), name):
            return fault
    return ""


def difference(info: bytes, key_type: int, read: Read) -> str:
    """Why ``info`` is not the public key that ``read`` shows, or "" if nothing says so."""
    try:
        oid, parameters, key = _parts(info)
        if key_type == CKK_RSA:
            return _rsa_difference(oid, key, read)
        if key_type in (CKK_DSA, CKK_DH, CKK_X9_42_DH):  # RFC 3279, 2.3.2 and 2.3.3
            number = Integer.load(key, strict=True).native
            return _other_number(number, read(int(CKA_VALUE)), "key")
    except (TypeError, ValueError, IndexError, KeyError) as exc:
        return f"it is no DER encoding of a SubjectPublicKeyInfo ({str(exc).splitlines()[0]})"
    if key_type not in (CKK_EC, CKK_EC_EDWARDS, CKK_EC_MONTGOMERY):
        own = read(int(CKA_VALUE))
        return "the key is another one" if own is not None and own != key else ""
    curve, point = read(int(CKA_EC_PARAMS)), read(int(CKA_EC_POINT))
    if key_type == CKK_EC and oid != _EC_OID:
        return f"the algorithm is {oid} and not EC"
    if key_type == CKK_EC and curve is not None and curve != parameters:
        return "the curve is another one"
    if (
        curve is not None
        and curve.startswith(_RFC_8410)
        and ObjectIdentifier.load(curve).dotted != oid
    ):
        return f"the algorithm is {oid} and not the curve of the key"
    if point is not None and not _same_point(_as_point(point), key):
        return "the point is another one"
    return ""


def shows_the_key(key_type: int, read: Read) -> bool:
    """Whether the public key shows itself, so that there is something to compare with."""
    of_type: dict[int, Any] = {int(CKK_RSA): CKA_MODULUS} | dict.fromkeys(
        map(int, (CKK_EC, CKK_EC_EDWARDS, CKK_EC_MONTGOMERY)), CKA_EC_POINT
    )
    return bool(read(int(of_type.get(key_type, CKA_VALUE))))
