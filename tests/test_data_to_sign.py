"""The data that the general tests sign with a mechanism is data that the mechanism takes."""

from __future__ import annotations

from pkcs11_check.raw.types_std import CKM_DSA
from pkcs11_check.testcases._x931 import data_to_sign
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY


def test_dsa_without_a_hash_gets_a_digest() -> None:
    """PKCS#11 v3.2, 6.2.11, table 59: 20, 28, 32, 48 or 64 bytes, so a module refuses others."""
    for message in (b"one message of an operation", b"hello pkcs11 sign test" * 2):
        assert len(data_to_sign(MECHANISM_REGISTRY[CKM_DSA], message)) in {20, 28, 32, 48, 64}
