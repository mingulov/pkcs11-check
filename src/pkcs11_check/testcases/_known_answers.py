"""Shared parts of the tests that compare a derived key with a published value."""

from __future__ import annotations

import hmac
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKK_SHA3_224_HMAC,
    CKK_SHA3_256_HMAC,
    CKK_SHA3_384_HMAC,
    CKK_SHA3_512_HMAC,
    CKK_SHA224_HMAC,
    CKK_SHA256_HMAC,
    CKK_SHA384_HMAC,
    CKK_SHA512_HMAC,
    CKK_SHA_1_HMAC,
    CKM_SHA3_224_HMAC,
    CKM_SHA3_256_HMAC,
    CKM_SHA3_384_HMAC,
    CKM_SHA3_512_HMAC,
    CKM_SHA224_HMAC,
    CKM_SHA256_HMAC,
    CKM_SHA384_HMAC,
    CKM_SHA512_HMAC,
    CKM_SHA_1_HMAC,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._generated_key import import_refused
from pkcs11_check.testcases._genuine_data import may_be_refused
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.data import DATA_DIR, load_json_cached

#: The HMAC and its key type for each hash, by the name that ACVP gives the hash.
HMAC_OF: dict[str, tuple[int, int]] = {
    "SHA-1": (CKM_SHA_1_HMAC, CKK_SHA_1_HMAC),
    "SHA2-224": (CKM_SHA224_HMAC, CKK_SHA224_HMAC),
    "SHA2-256": (CKM_SHA256_HMAC, CKK_SHA256_HMAC),
    "SHA2-384": (CKM_SHA384_HMAC, CKK_SHA384_HMAC),
    "SHA2-512": (CKM_SHA512_HMAC, CKK_SHA512_HMAC),
    "SHA3-224": (CKM_SHA3_224_HMAC, CKK_SHA3_224_HMAC),
    "SHA3-256": (CKM_SHA3_256_HMAC, CKK_SHA3_256_HMAC),
    "SHA3-384": (CKM_SHA3_384_HMAC, CKK_SHA3_384_HMAC),
    "SHA3-512": (CKM_SHA3_512_HMAC, CKK_SHA3_512_HMAC),
}

_READABLE: dict[int, Any] = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}

_REFUSALS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


@contextmanager
def optional_choice(choice: str | None, *, is_mechanism: bool = False) -> Iterator[None]:
    """A skip if the request inside is refused because of a value that a token need not take.

    ``choice`` names this value of the parameter, of a mechanism that other tests use with a
    value that each token must take. No module can announce it, and for
    CKR_MECHANISM_PARAM_INVALID the standard says: "Which parameter values are supported by a
    given mechanism can vary from token to token." Some tokens say CKR_ARGUMENTS_BAD, "a rather
    generic error code", and mean the same.

    ``is_mechanism``: the value is a mechanism itself, such as a hash. CKR_MECHANISM_INVALID fits
    too then, "if an unknown mechanism was specified", although the outer mechanism worked before.
    """
    refusals = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)
    try:
        yield
    except CkrAssertionError as exc:
        if is_mechanism and exc.rv == CKR_MECHANISM_INVALID:
            refused = not exc.contradicts
        else:
            refused = exc.rv in refusals and not exc.accepted_before
        if choice is not None and refused:
            pytest.skip(f"the token does not take {choice}: {ckr_name(exc.rv)}")
        raise


def hash_choice(name: str, mechanism: Any) -> str | None:
    """The hash as a choice for `optional_choice`: each token of a derivation takes SHA-256."""
    return None if name == "SHA2-256" else f"{name} for {mechanism}"


@contextmanager
def without_an_answer(label: str, *more: int, choice: str | None = None) -> Iterator[None]:
    """An expected failure if the module refuses the request inside, for it gave no wrong answer.

    For one of several choices of a mechanism, such as a hash. The module may take the others,
    so the common rule for refusals does not judge this one. ``more`` are codes that also mean a
    refusal at this place.

    ``choice`` as in `optional_choice`.
    """
    try:
        with optional_choice(choice):
            yield
    except AssertionError as exc:
        xfail_if_known_ckr(exc, (*_REFUSALS, *more), f"{label} is refused")
        raise


#: The refusals that fit a request for more bytes than HKDF gives: 255 times the hash.
HKDF_TOO_LONG_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
)

#: The codes that can mean the length of the base key.
_ABOUT_THE_KEY = frozenset(
    {CKR_ARGUMENTS_BAD, CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT, CKR_MECHANISM_PARAM_INVALID}
)


@contextmanager
def hkdf_base_key(size: int, hash_size: int) -> Iterator[None]:
    """A skip if the module refuses to derive from a key of ``size`` bytes that HKDF may refuse.

    PKCS#11 v3.0 to v3.2, HKDF derive: "the length must be the size of the underlying hash
    function". RFC 5869 takes every length and so do most modules, so an answer is compared, but
    a refusal is no deviation. A code that cannot mean the key goes on to the caller, and so
    does every refusal of a key of ``hash_size`` bytes.
    """
    try:
        yield
    except CkrAssertionError as exc:
        if size == hash_size or exc.rv not in _ABOUT_THE_KEY or exc.accepted_before:
            raise
        may_be_refused(exc)
        pytest.skip(
            f"the token refuses a base key of {size} bytes ({ckr_name(exc.rv)}): the standard asks "
            f"for the length of the hash, {hash_size} bytes"
        )


def nonce_choice(mechanism: int, bits: int) -> str | None:
    """The ``choice`` of `without_an_answer` for a nonce of ``bits`` bits with ChaCha20.

    The standard has three variants: "64 for original, 96 for IETF and 192 for xchacha20". A
    module with the mechanism should take the one of the IETF, the others are extras.
    """
    return None if bits == 96 else f"a nonce of {bits} bits for {ckm_name(mechanism)}"


def prf_plus(name: str, key: bytes, data: bytes, length: int) -> bytes:
    """RFC 7296, section 2.13, with the HMAC of the hash ``name``."""
    output = block = b""
    number = 1
    while len(output) < length:
        block = hmac.digest(key, block + data + bytes([number]), name)
        output += block
        number += 1
    return output[:length]


def acvp_selection(name: str) -> list[dict[str, Any]]:
    """The rows of one file that ``scripts/select_acvp_vectors.py`` made."""
    rows: list[dict[str, Any]] = load_json_cached(DATA_DIR / "acvp_selection" / f"{name}.json")[
        "vectors"
    ]
    return rows


def value_of(row: dict[str, Any], name: str) -> bytes:
    return bytes.fromhex(row[f"{name}_hex"])


def import_base_key(
    rs: Any, value: bytes, key_type: int = CKK_GENERIC_SECRET, *, signs: bool = False
) -> int:
    """A key to derive from, of ``key_type`` or else a generic secret.

    Some modules take the key of an HMAC only as a generic secret, others only typed.
    """
    attrs = {**_READABLE, CKA_DERIVE: True}
    if signs:
        attrs[CKA_SIGN] = True
    try:
        return import_secret_key_negotiated(rs, key_type, value, attrs=attrs)
    except AssertionError as exc:
        if key_type == CKK_GENERIC_SECRET or not import_refused(exc):
            raise
    return import_secret_key_negotiated(rs, CKK_GENERIC_SECRET, value, attrs=attrs)


def derived_key_attrs(size: int | None) -> dict[int, Any]:
    """The template of a readable generic secret with ``size`` bytes, if the size is not fixed."""
    attrs: dict[int, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        **_READABLE,
    }
    if size is not None:
        attrs[CKA_VALUE_LEN] = size
    return attrs


def check_key_value(
    rs: Any,
    key: int,
    expected: bytes,
    *,
    mechanism: str,
    part: str = "derived key",
    source: str,
    vector_id: str,
    operation: str = "C_DeriveKey",
    as_compared: Callable[[bytes], bytes] = bytes,
) -> None:
    """Compare CKA_VALUE of ``key`` with ``expected``; a value that is not given is recorded.

    ``as_compared`` takes the bits away that the comparison leaves out.
    """
    label = f"{mechanism}: {part}"
    value = attr_or_record(
        read_attributes(rs.raw, rs.sh, key, [CKA_VALUE]),
        CKA_VALUE,
        label=label,
        reason="not_operational",
        inherit_mechanism=False,
    )
    if value is MISSING_ATTRIBUTE:
        return
    assert_correct(
        actual=as_compared(value),
        expected=as_compared(expected),
        label=label,
        operation=operation,
        mechanism=mechanism,
        source=source,
        vector_id=vector_id,
    )


def check_derivation(
    rs: Any,
    derive: Callable[[], int],
    expected: bytes,
    *,
    mechanism: str,
    source: str,
    vector_id: str,
) -> None:
    """Derive a key and compare its value with the published one."""
    key = derive()
    try:
        check_key_value(rs, key, expected, mechanism=mechanism, source=source, vector_id=vector_id)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
