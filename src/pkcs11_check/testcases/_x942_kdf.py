"""The two key derivation functions of ANSI X9.42, as PKCS#11 has them with SHA-1.

ANSI X9.42 is not public. NIST publishes values for the concatenation (ACVP, kdf-components
ansix9.42), and RFC 2631 describes the other one, with values. `concatenation` and `asn1` give all
of these.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable

from asn1crypto.core import (  # type: ignore[import-untyped]
    ObjectIdentifier,
    OctetString,
    Sequence,
)

#: The algorithm that a key of so many bytes is for: AES key wrap.
_AES_WRAP = {16: "2.16.840.1.101.3.4.1.5", 32: "2.16.840.1.101.3.4.1.45"}


class _KeySpecificInfo(Sequence):  # type: ignore[misc]
    _fields = [("algorithm", ObjectIdentifier), ("counter", OctetString)]


class _OtherInfo(Sequence):  # type: ignore[misc]
    _fields = [
        ("keyInfo", _KeySpecificInfo),
        ("partyAInfo", OctetString, {"explicit": 0, "optional": True}),
        ("suppPubInfo", OctetString, {"explicit": 2}),
    ]


def asn1_other_info(length: int, *, algorithm: str | None = None, count: int = 1) -> bytes:
    """The OtherInfo of CKD_SHA1_KDF_ASN1 for a key of ``length`` bytes (RFC 2631, 2.1.2).

    The caller of the module sends it with the counter 1, and the function counts on in it.
    """
    key_info = {
        "algorithm": algorithm or _AES_WRAP[length],
        "counter": count.to_bytes(4, "big"),
    }
    bits = (length * 8).to_bytes(4, "big")
    return bytes(_OtherInfo({"keyInfo": key_info, "suppPubInfo": bits}).dump())


def _blocks(secret: bytes, length: int, data: Callable[[int], bytes]) -> bytes:
    """SHA-1 over the secret and the data of each block, counted from 1."""
    blocks = (
        hashlib.sha1(secret + data(count), usedforsecurity=False)
        for count in range(1, length // 20 + 2)
    )
    return b"".join(block.digest() for block in blocks)[:length]


def concatenation(secret: bytes, other_info: bytes, length: int) -> bytes:
    """The key of CKD_SHA1_KDF_CONCATENATE: a counter of four bytes before the other data."""
    return _blocks(secret, length, lambda count: count.to_bytes(4, "big") + other_info)


def asn1(secret: bytes, length: int, *, algorithm: str | None = None) -> bytes:
    """The key of CKD_SHA1_KDF_ASN1 with the data of `asn1_other_info`."""
    return _blocks(
        secret, length, lambda count: asn1_other_info(length, algorithm=algorithm, count=count)
    )
