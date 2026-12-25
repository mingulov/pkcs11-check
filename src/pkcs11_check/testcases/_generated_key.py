"""A generated secret key for a test that only needs some key, where the import was refused.

Import stays the first choice, so that a module which imports keys sees the same
calls as before. Only a clean refusal of the import leads to C_GenerateKey with
the same key type, size and attributes, and the report says so. A device error, an
undefined code or a refusal of something accepted earlier stays what it was. So
does the refusal of the import if the generation is cleanly refused too.

A test of C_CreateObject or of a fixed value imports directly and does not use this.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Mapping
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.pack import mech_simple, template
from pkcs11_check.raw.recipes import (
    _note_key,
    describe_request,
    destroy_quietly,
    pack_attrs,
    told_attribute,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv, refusal_name
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_ALLOWED_MECHANISMS,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_CHACHA20,
    CKK_DES3,
    CKK_GENERIC_SECRET,
    CKK_SHA224_HMAC,
    CKK_SHA256_HMAC,
    CKK_SHA384_HMAC,
    CKK_SHA512_HMAC,
    CKK_SHA_1_HMAC,
    CKM_AES_KEY_GEN,
    CKM_CHACHA20_KEY_GEN,
    CKM_DES3_KEY_GEN,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA224_KEY_GEN,
    CKM_SHA256_HMAC,
    CKM_SHA256_KEY_GEN,
    CKM_SHA384_KEY_GEN,
    CKM_SHA512_KEY_GEN,
    CKM_SHA_1_KEY_GEN,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._import_negotiation import create_object_negotiated
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal, refuses_import

_KEYGEN = {
    int(key_type): int(mechanism)
    for key_type, mechanism in (
        (CKK_AES, CKM_AES_KEY_GEN),
        (CKK_CHACHA20, CKM_CHACHA20_KEY_GEN),
        (CKK_GENERIC_SECRET, CKM_GENERIC_SECRET_KEY_GEN),
        (CKK_DES3, CKM_DES3_KEY_GEN),
        (CKK_SHA_1_HMAC, CKM_SHA_1_KEY_GEN),
        (CKK_SHA224_HMAC, CKM_SHA224_KEY_GEN),
        (CKK_SHA256_HMAC, CKM_SHA256_KEY_GEN),
        (CKK_SHA384_HMAC, CKM_SHA384_KEY_GEN),
        (CKK_SHA512_HMAC, CKM_SHA512_KEY_GEN),
    )
}

#: Extra attributes and key types of an HMAC-SHA256 key, in the order to try. Some modules need
#: the list of allowed mechanisms, others refuse it.
HMAC_SHA256_FORMS: tuple[tuple[dict[int, Any], int], ...] = tuple(
    itertools.product(
        ({CKA_ALLOWED_MECHANISMS: [CKM_SHA256_HMAC]}, {}), (CKK_SHA256_HMAC, CKK_GENERIC_SECRET)
    )
)

#: Printed by a probe process that used a generated key, followed by the code of the refusal.
_PROBE_PREFIX = "GENERATED_KEY:"
#: Printed instead if that key has a wrong size: the mechanism, the size and the size asked for.
_SIZE_PREFIX = "GENERATED_KEY_SIZE:"


class _WrongSizeError(Exception):
    """C_GenerateKey made a key of another size: the mechanism, the size and the one asked for."""

    def __init__(self, mechanism: int, made: int, size: int) -> None:
        super().__init__(mechanism, made, size)
        self.found = (mechanism, made, size)


def import_refused(exc: BaseException) -> bool:
    """Whether ``exc`` is a clean refusal of an import, which another route may answer."""
    return (
        isinstance(exc, CkrAssertionError)
        and exc.operation == "C_CreateObject"
        and is_clean_refusal(exc)
    )


def _import(import_key: Callable[[], int]) -> int:
    """``import_key()``, with a missing C_CreateObject as the refusal that it is.

    The negotiated import skips the test then. That is too early here: a generated key may do.
    """
    try:
        return import_key()
    except pytest.skip.Exception as skipped:
        refusal = skipped.__context__
        if not isinstance(refusal, CkrAssertionError) or refusal.operation != "C_CreateObject":
            raise
    raise refusal


def _note(rv: int) -> None:
    text = (
        f"C_CreateObject refused an object that this test only needs ({refusal_name(rv)}): "
        "it used a generated key instead"
    )
    _note_once(text)


def _note_once(text: str) -> None:
    if all(each.description != text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD, reference="PKCS#11 C_CreateObject")


def _generate(raw: Any, sh: int, key_type: int, size: int, attrs: Mapping[Any, Any]) -> int | None:
    """Generate the key, or return None if there is no way or it is cleanly refused."""
    mechanism = _KEYGEN.get(int(key_type))
    if mechanism is None:
        return None
    asked = {k: v for k, v in attrs.items() if k not in (CKA_CLASS, CKA_VALUE, CKA_VALUE_LEN)}
    asked[CKA_KEY_TYPE] = key_type
    if int(key_type) not in (int(CKK_DES3), int(CKK_CHACHA20)):  # the type fixes the length
        asked[CKA_VALUE_LEN] = size
    packed = template(*pack_attrs(asked))
    mech = mech_simple(mechanism)
    key = CK_OBJECT_HANDLE(0)
    try:
        rv = raw.C_GenerateKey(sh, mech.byref(), packed.ptr, packed.count, byref(key))
        request = ("C_GenerateKey", mechanism, describe_request(asked))
        expect_rv(rv, CKR_OK, operation="C_GenerateKey", request=request)
    except CkrAssertionError as exc:
        if is_clean_refusal(exc):
            return None
        raise
    _note_key("C_GenerateKey", key.value, asked, object_class=CKO_SECRET_KEY)
    if CKA_VALUE_LEN in asked:
        made: Any = None
        try:
            made = told_attribute(raw, sh, key.value, CKA_VALUE_LEN)
        except CkrAssertionError:
            destroy_quietly(raw, sh, key.value)
            raise
        # A module that does not tell the length proves nothing about it.
        if isinstance(made, int):
            _check_size(raw, sh, key.value, mechanism, size, made)
    return key.value


def _check_size(raw: Any, sh: int, key: int, mechanism: int, size: int, made: int) -> None:
    """Give up the generated key if it has another size than it was asked for with."""
    if made != size:
        destroy_quietly(raw, sh, key)
        raise _WrongSizeError(mechanism, made, size)


def _report_size(mechanism: int, made: int, size: int) -> None:
    fail_as(
        "wrong_result",
        kind="metadata",
        label="generated key size",
        operation="C_GenerateKey",
        mechanism=MECHANISM_NAMES.get(mechanism, f"0x{mechanism:08x}"),
        expected=f"{size} bytes",
        actual=f"{made} bytes",
        summary=f"C_GenerateKey made a key of {made} bytes, but was asked for {size}",
    )


def _generate_readable(
    raw: Any, sh: int, key_type: int, size: int, attrs: Mapping[Any, Any]
) -> tuple[int, bytes] | None:
    """Generate a key whose value can be read. None if the module does not give that."""
    wanted = {**attrs, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
    key = _generate(raw, sh, key_type, size, wanted)
    if key is None:
        return None
    given = False
    try:
        value = told_attribute(raw, sh, key, CKA_VALUE)
        given = isinstance(value, bytes) and bool(value)
    finally:
        if not given:
            destroy_quietly(raw, sh, key)
    if not isinstance(value, bytes) or not value:
        return None
    _check_size(raw, sh, key, _KEYGEN[int(key_type)], size, len(value))
    return key, value


def generated_instead(
    rs: Any,
    exc: BaseException,
    *,
    key_type: int,
    size: int,
    attrs: Mapping[Any, Any] | None = None,
    session: int | None = None,
) -> int | None:
    """For an import that ended with ``exc``: a generated key, or None to keep the verdict."""
    if not isinstance(exc, CkrAssertionError) or not import_refused(exc):
        return None
    sh = rs.sh if session is None else session
    try:
        key = _generate(rs.raw, sh, key_type, size, attrs or {})
    except _WrongSizeError as wrong:
        _report_size(*wrong.found)
        raise
    if key is not None:
        _note(exc.rv)
    return key


def readable_key(
    rs: Any, *, key_type: int, size: int, attrs: Mapping[Any, Any] | None = None
) -> tuple[int, bytes] | None:
    """A generated key and its value, or None if the module does not give that."""
    try:
        return _generate_readable(rs.raw, rs.sh, key_type, size, attrs or {})
    except _WrongSizeError as wrong:
        _report_size(*wrong.found)
        raise


def readable_instead(
    rs: Any,
    exc: BaseException,
    *,
    key_type: int,
    size: int,
    attrs: Mapping[Any, Any] | None = None,
) -> tuple[int, bytes] | None:
    """Like `generated_instead`, for a test that compares with its own calculation."""
    if not isinstance(exc, CkrAssertionError) or not import_refused(exc):
        return None
    made = readable_key(rs, key_type=key_type, size=size, attrs=attrs)
    if made is not None:
        _note(exc.rv)
    return made


def secret_key_or_generate(
    rs: Any,
    import_key: Callable[[], int],
    *,
    key_type: int,
    size: int,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """The handle from ``import_key``, or of a generated key if the import was refused."""
    try:
        return _import(import_key)
    except CkrAssertionError as exc:
        key = generated_instead(rs, exc, key_type=key_type, size=size, attrs=attrs)
        if key is None:
            raise
        return key


def secret_key_with_known_value(
    rs: Any,
    import_key: Callable[[], int],
    *,
    key_type: int,
    value: bytes,
    attrs: Mapping[Any, Any] | None = None,
) -> tuple[int, bytes]:
    """Like `secret_key_or_generate`, for a test that compares with its own calculation.

    Returns the handle and the value of the key: ``value``, or what the module tells
    of the key it generated.
    """
    try:
        return _import(import_key), value
    except CkrAssertionError as exc:
        made = readable_instead(rs, exc, key_type=key_type, size=len(value), attrs=attrs)
        if made is None:
            raise
        return made


def secret_key_for_mechanism(
    rs: Any, mechanism: int, key_type: int, value: bytes, attrs: Mapping[Any, Any]
) -> tuple[int, bytes]:
    """A key for ``mechanism`` and its value, for a test that compares with its own calculation.

    It asks for a key that allows only ``mechanism``. A module that refuses the list gets the
    same request without it. Then a generated key is the next choice, again in both forms.
    """
    refused: CkrAssertionError | None = None
    plain = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: key_type, CKA_VALUE: value}
    forms: tuple[Mapping[Any, Any], ...] = (
        {**attrs, CKA_ALLOWED_MECHANISMS: [mechanism]},  # some modules need the list
        attrs,
    )
    for form in forms:
        try:
            wanted = {**plain, **form}
            key = _import(lambda: create_object_negotiated(rs, wanted, purpose="secret key import"))
        except CkrAssertionError as exc:
            if not import_refused(exc):
                raise
            refused = refused or exc
        else:
            if refused is not None:
                _note_once(
                    f"C_CreateObject refused CKA_ALLOWED_MECHANISMS ({refusal_name(refused.rv)}): "
                    "the test does not need the list and used a key without it"
                )
            return key, value
    assert refused is not None
    for form in forms:
        made = readable_instead(rs, refused, key_type=key_type, size=len(value), attrs=form)
        if made is not None:
            return made
    raise refused


def _announce(rv: int) -> None:
    print(f"{_PROBE_PREFIX}{int(rv)}", flush=True)


def _end_probe(wrong: _WrongSizeError) -> NoReturn:
    """The parent reports the size; the probe has no key to go on with."""
    print(_SIZE_PREFIX + ":".join(str(int(each)) for each in wrong.found), flush=True)
    raise SystemExit(0)


def probe_generated_instead(
    rv: int,
    raw: Any,
    sh: int,
    *,
    key_type: int,
    size: int,
    attrs: Mapping[Any, Any] | None = None,
) -> int | None:
    """For a probe process whose C_CreateObject returned ``rv``: a generated key, or None."""
    if not refuses_import(rv):
        return None
    try:
        key = _generate(raw, sh, key_type, size, attrs or {})
    except _WrongSizeError as wrong:
        _end_probe(wrong)
    if key is not None:
        _announce(rv)
    return key


def probe_readable_instead(
    rv: int,
    raw: Any,
    sh: int,
    *,
    key_type: int,
    size: int,
    attrs: Mapping[Any, Any] | None = None,
) -> tuple[int, bytes] | None:
    """Like `probe_generated_instead`, with the value of the key."""
    if not refuses_import(rv):
        return None
    try:
        made = _generate_readable(raw, sh, key_type, size, attrs or {})
    except _WrongSizeError as wrong:
        _end_probe(wrong)
    if made is not None:
        _announce(rv)
    return made


def probe_secret_key_or_generate(
    raw: Any,
    sh: int,
    import_key: Callable[[], int],
    *,
    key_type: int,
    size: int,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """`secret_key_or_generate` for a probe process, which tells its parent."""
    try:
        return _import(import_key)
    except CkrAssertionError as exc:
        if not import_refused(exc):
            raise
        key = probe_generated_instead(exc.rv, raw, sh, key_type=key_type, size=size, attrs=attrs)
        if key is None:
            raise
        return key


def take_generated_key_of_probe(stdout: str) -> str:
    """Note what a probe process replaced. Returns its output without those lines."""
    kept = []
    for line in stdout.splitlines(keepends=True):
        if line.startswith(_SIZE_PREFIX):
            mechanism, made, size = map(int, line.removeprefix(_SIZE_PREFIX).split(":"))
            _report_size(mechanism, made, size)
        code = line.strip().removeprefix(_PROBE_PREFIX)
        if line.startswith(_PROBE_PREFIX) and code.isdigit():
            _note(int(code))
        else:
            kept.append(line)
    return "".join(kept)
