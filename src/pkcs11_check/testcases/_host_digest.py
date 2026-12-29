"""Compare a digest of the module with the one of this computer."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.types_std import (
    CKM_BLAKE2B_160,
    CKM_BLAKE2B_256,
    CKM_BLAKE2B_384,
    CKM_BLAKE2B_512,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
)
from pkcs11_check.testcases.conftest import assert_correct

_HOST: dict[int, Callable[[bytes], Any]] = {
    int(CKM_SHA_1): lambda data: hashlib.sha1(data, usedforsecurity=False),
    int(CKM_SHA224): hashlib.sha224,
    int(CKM_SHA256): hashlib.sha256,
    int(CKM_SHA384): hashlib.sha384,
    int(CKM_SHA512): hashlib.sha512,
    int(CKM_BLAKE2B_160): lambda data: hashlib.blake2b(data, digest_size=20),
    int(CKM_BLAKE2B_256): lambda data: hashlib.blake2b(data, digest_size=32),
    int(CKM_BLAKE2B_384): lambda data: hashlib.blake2b(data, digest_size=48),
    int(CKM_BLAKE2B_512): lambda data: hashlib.blake2b(data, digest_size=64),
}


def require_digest(digest: bytes, data: bytes, mechanism: int = CKM_SHA256) -> None:
    """Fail unless ``digest`` is the digest of ``data``. A wrong length is a wrong digest too."""
    name = ckm_name(int(mechanism))
    assert_correct(
        actual=digest,
        expected=_HOST[int(mechanism)](data).digest(),
        label=f"{name} of {len(data)} bytes",
        operation="C_Digest",
        mechanism=name,
    )
