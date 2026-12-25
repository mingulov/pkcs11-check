"""New secret keys of a token that does not tell their value.

A test that compares secrets asks for a key with ``CKA_SENSITIVE`` false. A token may have a
rule against that and refuse the template. Then it is asked again without the attribute, and
two keys are compared by what they compute: an encrypted block, or an HMAC. The first refusal
decides this for all later keys, and a token that takes the template gets no additional calls.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import sign_single, told_attribute
from pkcs11_check.raw.rv import CkrAssertionError, ever_accepted, is_refusal, note_kind_accepted
from pkcs11_check.raw.types_std import (
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKM_SHA256_HMAC,
    CKM_SHA384_HMAC,
    CKM_SHA512_HMAC,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._negotiation import TEMPLATE_SHAPE_REJECTS

_REFUSED = (*TEMPLATE_SHAPE_REJECTS, CKR_ATTRIBUTE_VALUE_INVALID)
_SHOWS = ("a new secret key", "with a value to read")
_HIDES = ("a new secret key", "only without CKA_SENSITIVE")

_HMACS: dict[str, tuple[int, str]] = {
    "SHA256_HMAC": (int(CKM_SHA256_HMAC), "sha256"),
    "SHA384_HMAC": (int(CKM_SHA384_HMAC), "sha384"),
    "SHA512_HMAC": (int(CKM_SHA512_HMAC), "sha512"),
}
_BLOCK = b"compared secrets"


def hides_values() -> bool:
    """Whether the token takes no template for a secret key that anybody can read."""
    return _HIDES in ever_accepted


def new_secret[T](
    attrs: Mapping[int, Any], make: Callable[[Mapping[int, Any]], T]
) -> tuple[T, Mapping[int, Any]]:
    """``make(attrs)`` for a new secret key, and the template that the token took.

    Only a template that asks for CKA_SENSITIVE false has another form. That one asks for the
    use that `look_at` needs, because the token need not allow it by itself.
    """
    if attrs.get(CKA_SENSITIVE) is not False:
        return make(attrs), attrs
    hidden = {k: v for k, v in attrs.items() if k not in (CKA_SENSITIVE, CKA_EXTRACTABLE)}
    use = CKA_ENCRYPT if attrs.get(CKA_KEY_TYPE) == CKK_AES else CKA_SIGN
    refused: CkrAssertionError | None = None
    if not hides_values():
        try:
            made = make(attrs)
        except CkrAssertionError as exc:
            if exc.rv not in _REFUSED or _SHOWS in ever_accepted:
                raise
            refused = exc
        else:
            note_kind_accepted(_SHOWS)
            return made, attrs
    for other in ({**hidden, use: True}, hidden):
        try:
            made = make(other)
        except CkrAssertionError as exc:
            if exc.rv not in _REFUSED:
                raise
            refused = refused or exc
            continue
        if note_kind_accepted(_HIDES):
            note(
                "the token refuses CKA_SENSITIVE false for a new secret key, so the tests compare "
                "such keys by what they compute",
                ComplianceLevel.STANDARD,
            )
        return made, other
    assert refused is not None
    raise refused


@dataclass(frozen=True)
class HiddenSecret:
    """What a key shows that keeps its value: its length, and an output that depends on it."""

    length: int | None = field(compare=False)
    output: bytes
    _of: Callable[[bytes], bytes] = field(compare=False, repr=False)

    def expected(self, value: bytes) -> bytes:
        """The output of a key with ``value``, from another implementation."""
        return self._of(value)


def look_at(rs: Any, key: int) -> HiddenSecret:
    """Let ``key``, an AES key or a generic secret, compute something; skip if it cannot."""
    length = told_attribute(rs.raw, rs.sh, key, CKA_VALUE_LEN)
    try:
        if told_attribute(rs.raw, rs.sh, key, CKA_KEY_TYPE) == CKK_AES:
            cipher = block_cipher_or_skip(rs)
            mode = modes.CBC(cipher.iv) if cipher.iv else modes.ECB()  # nosec B305

            def encrypt(value: bytes) -> bytes:
                context = Cipher(algorithms.AES(value), mode).encryptor()
                return context.update(_BLOCK) + context.finalize()

            return HiddenSecret(length, cipher.encrypt(rs, key, _BLOCK), encrypt)
        listed = next((name for name in _HMACS if rs.has_mechanism(name)), None)
        if listed is None:
            pytest.skip(f"not compared: the token has none of {', '.join(_HMACS)}")
        mechanism, digest = _HMACS[listed]
        return HiddenSecret(
            length,
            sign_single(rs.raw, rs.sh, key, mechanism, _BLOCK),
            lambda value: hmac.new(value, _BLOCK, getattr(hashlib, digest)).digest(),
        )
    except CkrAssertionError as exc:
        if exc.rv != CKR_KEY_FUNCTION_NOT_PERMITTED and not is_refusal(exc.rv):
            raise
        pytest.skip(
            "not compared: the token tells neither the value of the new key nor what it "
            f"computes ({exc.called or exc.operation}: {exc})"
        )
