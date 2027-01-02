"""Published domain parameters for a key pair of DSA or DH, so that no test generates its own."""

from __future__ import annotations

from pkcs11_check.raw.types_std import (
    CKA,
    CKA_BASE,
    CKA_PRIME,
    CKA_SUBPRIME,
    CKK_DH,
    CKK_DSA,
    CKK_X9_42_DH,
)
from pkcs11_check.testcases import _dsa_fixture as dsa
from pkcs11_check.testcases._dh_fixture import DH_GEN, DH_PRIME_2048
from pkcs11_check.testcases._x942_positive_fixture import X942_GEN, X942_PRIME_2048, X942_SUBPRIME

_DSA = {
    1024: (dsa.DSA_1024_P, dsa.DSA_1024_Q, dsa.DSA_1024_G),
    2048: (dsa.DSA_2048_P, dsa.DSA_2048_Q, dsa.DSA_2048_G),
    3072: (dsa.DSA_3072_P, dsa.DSA_3072_Q, dsa.DSA_3072_G),
}


def dsa_domain(bits: int) -> dict[CKA, bytes]:
    """The domain parameters for a DSA key of 1024, 2048 or 3072 bits."""
    return dict(zip((CKA_PRIME, CKA_SUBPRIME, CKA_BASE), _DSA[bits], strict=True))


def known_domain(key_type: int, largest: int | None = None) -> dict[CKA, bytes]:
    """The domain parameters as attributes of the public key, or nothing for other types.

    ``largest``: the limit that the module names, in bits. Below 2048 a DSA key has the old size.
    """
    if key_type == CKK_DSA:
        return dsa_domain(1024 if largest and largest < 2048 else 2048)
    if key_type == CKK_DH:
        return {CKA_PRIME: DH_PRIME_2048, CKA_BASE: DH_GEN}
    if key_type == CKK_X9_42_DH:
        return {CKA_PRIME: X942_PRIME_2048, CKA_BASE: X942_GEN, CKA_SUBPRIME: X942_SUBPRIME}
    return {}
