"""A base key for the tests that derive with HKDF and want to see something else."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pkcs11_check.raw.recipes import gen_secret_key, import_secret_key
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKM_GENERIC_SECRET_KEY_GEN,
)


def hkdf_base_function(rs: Any) -> str:
    """The function with which `make_hkdf_base` makes the key."""
    return "C_GenerateKey" if rs.has_mechanism("GENERIC_SECRET_KEY_GEN") else "C_CreateObject"


def make_hkdf_base(rs: Any, attrs: Mapping[Any, Any]) -> int:
    """A base key that HKDF with SHA-256 has to take: a generic secret of 32 bytes.

    PKCS#11 v3.2 section 6.62.3 allows no AES key there, and only the length of the hash.
    """
    if hkdf_base_function(rs) == "C_CreateObject":
        return import_secret_key(rs.raw, rs.sh, CKK_GENERIC_SECRET, bytes(range(32)), attrs)
    wanted = {CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_VALUE_LEN: 32, **attrs}
    return gen_secret_key(rs.raw, rs.sh, CKM_GENERIC_SECRET_KEY_GEN, wanted)
