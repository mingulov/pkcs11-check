"""The keys for tests that compare a wrapped key with another implementation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import encrypt_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_WRAP,
    CKK_AES,
    CKM_AES_ECB,
)
from pkcs11_check.testcases._generated_iv import PATTERN, aes_key_with_value, key_with_value
from pkcs11_check.testcases._generated_key import readable_key
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._usable_sizes import aes_len
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail

HOST_KEY = bytes(range(0x30, 0x50))


@dataclass
class WrapKeys:
    """The keys that all tests of one file use, and what the module took with them."""

    wrapping: int
    wrapping_value: bytes | None
    ordinary: int
    ordinary_value: bytes | None
    #: A key of the host for the module to open. It has the size of the ordinary key.
    host_key: bytes
    #: By mechanism name: the ordinary key, wrapped without associated data.
    sealed: dict[str, Any] = field(default_factory=dict)


class KeyStore:
    """Makes the keys once for each session: they end with it."""

    def __init__(self, sessions: Any) -> None:
        self._sessions = sessions
        self._made: tuple[int, WrapKeys] | None = None

    def keys(self, rs: Any) -> WrapKeys:
        session = self._sessions.reopen_count
        if self._made is None or self._made[0] != session:
            self._made = (session, _make_keys(rs))
        return self._made[1]


def _make_keys(rs: Any) -> WrapKeys:
    attrs = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True}
    purpose = "wrapping key"
    wrapping, wrapping_value = key_with_value(
        rs,
        CKK_AES,
        attrs,
        purpose,
        lambda: gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose=purpose),
    )
    sensitive = {CKA_TOKEN: False, CKA_EXTRACTABLE: True}
    ordinary, value = aes_key_with_value(
        rs,
        128,
        lambda size: readable_key(rs, key_type=CKK_AES, size=size, attrs={CKA_TOKEN: False}),
        lambda: gen_aes_key_or_xfail(rs, 128, attrs=sensitive, purpose="key to wrap"),
    )
    host_key = HOST_KEY[: len(value) if value else aes_len(ordinary)]
    return WrapKeys(wrapping, wrapping_value, ordinary, value, host_key)


def value_or_cipher(rs: Any, key: int, value: bytes) -> tuple[bytes, bytes] | None:
    """What the module and the host have for the same key: its value, else one block with it.

    None if the module gives neither.
    """
    told = read_value_if_given(rs, key, label="unwrapped key", secret=True)
    if told is not None:
        return told, value
    if not rs.has_mechanism("AES_ECB"):
        return None
    try:
        block = encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, PATTERN + bytes(4))
    except CkrAssertionError as exc:
        if not is_clean_refusal(exc):
            raise
        return None
    context = Cipher(algorithms.AES(value), modes.ECB()).encryptor()  # nosec B305
    return block, context.update(PATTERN + bytes(4))


def check_same_key(rs: Any, wrapped: int, opened: int, mechanism: str) -> None:
    """Fail if the key that came out of C_UnwrapKey is another one than the key that went in."""
    value = read_value_if_given(rs, wrapped, label="key to wrap", secret=True)
    compared = None if value is None else value_or_cipher(rs, opened, value)
    if compared is None:
        note(
            f"{mechanism}: the module gives neither key, so nobody knows whether the unwrapped "
            "one is the same",
            ComplianceLevel.STANDARD,
        )
    elif compared[0] != compared[1]:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{mechanism}: unwrapped key",
            operation="C_UnwrapKey",
            mechanism=mechanism,
            expected=compared[1],
            actual=compared[0],
            summary=f"{mechanism}: the unwrapped key is another one than the wrapped key",
        )
