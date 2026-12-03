"""Both BLAKE2b-HMAC oracles compute HMAC, not keyed BLAKE2b (fw#120).

``test_blake2.py`` computes ``CKM_BLAKE2B_*_HMAC`` as HMAC over BLAKE2b
(the mechanism's name, its key type, and real providers agree), while
``test_mech_message.py`` computed keyed BLAKE2b: a module can match only
one, and FreeHSM fails the message cases. The message oracle now reuses
the shared HMAC reference, consistent by construction; this pins it to
the HMAC construction against stdlib over the registry cases, and pins
the shared reference itself against drift.
"""

from __future__ import annotations

import hashlib
import hmac
from functools import partial

from pkcs11_check.testcases.test_blake2 import _blake2b_hmac_reference
from pkcs11_check.testcases.test_mech_message import (
    _BLAKE2_MESSAGE_CASES,
    _blake2_message_expected,
)

_VECTORS = (
    (b"key-16-bytes----", b""),
    (b"key-16-bytes----", b"abc"),
    (b"k" * 32, b"d" * 64),
    (b"k" * 64, b"d" * 131),
)


def _stdlib_hmac_blake2b(key: bytes, data: bytes, digest_size: int) -> bytes:
    return hmac.new(key, data, partial(hashlib.blake2b, digest_size=digest_size)).digest()


def test_message_oracle_is_hmac() -> None:
    """fw#120: the message oracle must equal stdlib HMAC (truncated iff general)."""
    for case in _BLAKE2_MESSAGE_CASES:
        mac_len = 8 if case.general else case.digest_size
        for key, data in _VECTORS:
            want = _stdlib_hmac_blake2b(key, data, case.digest_size)[:mac_len]
            assert _blake2_message_expected(case, data, key) == want, case.name


def test_blake2_oracle_matches_stdlib_hmac() -> None:
    """Characterization: the winning oracle stays stdlib-faithful (anti-drift)."""
    for size in (20, 28, 32, 48, 64):
        for key, data in _VECTORS:
            assert _blake2b_hmac_reference(key, data, size) == _stdlib_hmac_blake2b(key, data, size)
