"""Does a module create a secret key with and without CKA_VALUE_LEN?

The length of a secret key follows from CKA_VALUE, and PKCS#11 v3.2 (Table 13 footnote 2,
Tables 103 and 105) says that CKA_VALUE_LEN must not be given with C_CreateObject. Some
modules ask for it all the same. Each request is one call here, never followed by another
try. Other tests import their keys with a helper that changes a refused template and goes
on, so a key derivation or a MAC can pass while the refusal is reported here.
"""

from __future__ import annotations

import ctypes
from collections.abc import Mapping
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import template
from pkcs11_check.raw.recipes import destroy_quietly, import_call, pack_attrs, read_attributes
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ObjectCall,
    SizeAsked,
    ckr_name,
    gives_no_reason,
    is_standard_ckr,
    is_undefined_ckr,
    is_vendor_defined_ckr,
    note_object_call,
)
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._announced_sizes import may_be_about_the_size, never_offered
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._unjudged_refusal import missing_call, skip_missing
from pkcs11_check.testcases.conftest import is_refusal_without_a_reason, skip_refused

_KEY_TYPES = {"generic_secret": CKK_GENERIC_SECRET, "aes": CKK_AES}
_AES_MECHANISMS = (
    "AES_KEY_GEN",
    "AES_ECB",
    "AES_CBC",
    "AES_CTR",
    "AES_GCM",
    "AES_CCM",
    "AES_CMAC",
    "AES_KEY_WRAP",
)
_VALUE = bytes(range(32))
_OTHER_LENGTH = 16
#: Section 4.1.1, rules 3, 5 and 6. A false length is also a wrong value (rule 2).
_REFUSES_LENGTH = frozenset({int(CKR_TEMPLATE_INCONSISTENT), int(CKR_ATTRIBUTE_READ_ONLY)})
_REFUSES_FALSE_LENGTH = _REFUSES_LENGTH | {int(CKR_ATTRIBUTE_VALUE_INVALID)}
_REF = "PKCS#11 v3.2 · 4.1.1 · Table 13 footnote 2 · Tables 103 and 105"
_COMMON: dict[str, Any] = {"mechanism": None, "inherit_mechanism": False, "spec_ref": _REF}


def _call(rs: Any, key_type: int, length: int | None) -> tuple[int, int, ObjectCall]:
    """One C_CreateObject call. Returns the code, the handle and what it was about."""
    attrs: dict[Any, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_VALUE: _VALUE,
    }
    if length is not None:
        attrs[CKA_VALUE_LEN] = length
    packed = template(*pack_attrs(attrs))
    handle = CK_OBJECT_HANDLE(0)
    rv = int(rs.raw.C_CreateObject(rs.sh, packed.ptr, packed.count, ctypes.byref(handle)))
    return rv, int(handle.value), import_call(rs.sh, attrs)


def _create(rs: Any, key_type: int, length: int | None) -> tuple[int, int]:
    """The request that a test is about."""
    rv, handle, call = _call(rs, key_type, length)
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        skip_missing("the module does not implement C_CreateObject", missing_call(call))
    if rv == CKR_OK:
        note_object_call(call)
    if rv != CKR_OK and not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label="secret key template",
            operation="C_CreateObject",
            actual=rv,
            summary=f"C_CreateObject returned the undefined code {ckr_name(rv)}",
            **_COMMON,
        )
    return rv, handle


def _read_and_destroy(rs: Any, handle: int, label: str) -> Mapping[Any, Any]:
    try:
        return read_attributes(rs.raw, rs.sh, handle, [CKA_VALUE, CKA_VALUE_LEN])
    except CkrAssertionError as error:
        if error.rv == CKR_OBJECT_HANDLE_INVALID:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation="C_CreateObject",
                actual=error.rv,
                summary=f"{label}: CKR_OK, but there is no object with the new handle",
                **_COMMON,
            )
        xfail_as(
            "not_operational",
            label=label,
            operation="C_GetAttributeValue",
            actual=error.rv,
            summary=f"{label} was accepted, but the new key cannot be read ({ckr_name(error.rv)})",
            mechanism=None,
            inherit_mechanism=False,
            spec_ref=_REF,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def _judge_key(found: Mapping[Any, Any], label: str) -> None:
    """The key must have the given value and its length. A missing one is recorded."""
    value = attr_or_record(found, CKA_VALUE, label=label, inherit_mechanism=False)
    length = attr_or_record(found, CKA_VALUE_LEN, label=label, inherit_mechanism=False)
    if value is not MISSING_ATTRIBUTE and value != _VALUE:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_CreateObject",
            summary=f"{label}: the new key has another value than the template",
            detail={"length": len(value) if isinstance(value, bytes) else None},
            **_COMMON,
        )
    if length is not MISSING_ATTRIBUTE and length != len(_VALUE):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            summary=f"{label}: CKA_VALUE_LEN is {length} for a key of {len(_VALUE)} bytes",
            mechanism=None,
            inherit_mechanism=False,
            spec_ref=_REF,
        )


def _answer(rs: Any, key_type: int, length: int | None) -> int:
    """The code for another template, for comparison only: another test judges it."""
    rv, handle, _ = _call(rs, key_type, length)
    if rv == CKR_OK:
        destroy_quietly(rs.raw, rs.sh, handle)
    return rv


def _skip_if_refused_anyway(label: str, reason: str, *codes: int) -> None:
    """Skip, but an undefined code among ``codes`` fails, and an error of the module or one
    without a reason is an expected failure."""
    worst = max(
        codes,
        key=lambda rv: (
            is_undefined_ckr(rv),
            is_refusal_without_a_reason(rv) or gives_no_reason(rv),
        ),
    )
    skip_refused(worst, reason, label=label, operation="C_CreateObject")


def _skip_if_no_such_size(rs: Any, key_type: int, rv: int) -> None:
    """Skip if ``rv`` may be about the size of the key and the token announces only others."""
    asked = SizeAsked("C_CreateObject", None, key_type, 8 * len(_VALUE))
    if may_be_about_the_size(asked.function, rv) and (text := never_offered(rs, asked)):
        pytest.skip(text)


def _judge_refusal(label: str, rv: int, allowed: frozenset[int]) -> None:
    """The only difference to an accepted template is the length, so the code must fit."""
    if rv not in allowed:
        xfail_as(
            "nonspec_reject",
            label=label,
            operation="C_CreateObject",
            actual=rv,
            summary=f"{label} was refused with {ckr_name(rv)}, which does not say why",
            **_COMMON,
        )
    classify(
        "sanctioned_refusal",
        label=label,
        operation="C_CreateObject",
        actual=rv,
        summary=f"{label} was refused with {ckr_name(rv)}",
        **_COMMON,
    )


def _need_key_type(rs: Any, name: str) -> int:
    if name == "aes" and not any(map(rs.has_mechanism, _AES_MECHANISMS)):
        pytest.skip("the module has no AES mechanism")
    return int(_KEY_TYPES[name])


@pytest.mark.parametrize("name", list(_KEY_TYPES))
def test_create_without_value_len(p11_raw_session: Any, name: str) -> None:
    """The template of the standard must work, and the module finds the length itself."""
    rs = p11_raw_session
    key_type = _need_key_type(rs, name)
    label = f"{name}: C_CreateObject without CKA_VALUE_LEN"
    rv, handle = _create(rs, key_type, None)
    if rv != CKR_OK:
        other = _answer(rs, key_type, len(_VALUE))
        if other != CKR_OK:
            _skip_if_no_such_size(rs, key_type, rv)
        text = "accepted" if other == CKR_OK else f"refused too ({ckr_name(other)})"
        xfail_as(
            "not_operational",
            label=label,
            operation="C_CreateObject",
            expected=CKR_OK,
            actual=rv,
            summary=f"{label} was refused with {ckr_name(rv)}; with it, it was {text}",
            **_COMMON,
        )
    _judge_key(_read_and_destroy(rs, handle, label), label)


@pytest.mark.parametrize("name", list(_KEY_TYPES))
def test_create_with_the_true_value_len(p11_raw_session: Any, name: str) -> None:
    """The older template: both answers are allowed, and the answer is reported.

    Section 4.1.1 rule 6: a value that the function would set itself can be accepted or
    refused. Accepting it says nothing about the template of the standard.
    """
    rs = p11_raw_session
    key_type = _need_key_type(rs, name)
    label = f"{name}: C_CreateObject with the true CKA_VALUE_LEN"
    rv, handle = _create(rs, key_type, len(_VALUE))
    if rv == CKR_OK:
        _judge_key(_read_and_destroy(rs, handle, label), label)
        note(f"{label} was accepted", ComplianceLevel.NOT_RECOMMENDED, _REF)
        return
    other = _answer(rs, key_type, None)
    if other != CKR_OK:
        _skip_if_refused_anyway(
            label, "the module refuses this key without CKA_VALUE_LEN too", rv, other
        )
    _judge_refusal(label, rv, _REFUSES_LENGTH)


@pytest.mark.parametrize("name", list(_KEY_TYPES))
def test_create_with_a_false_value_len(p11_raw_session: Any, name: str) -> None:
    """A length that contradicts CKA_VALUE must not change the key."""
    rs = p11_raw_session
    key_type = _need_key_type(rs, name)
    label = f"{name}: C_CreateObject with a false CKA_VALUE_LEN"
    rv, handle = _create(rs, key_type, _OTHER_LENGTH)
    if rv == CKR_OK:
        _judge_key(_read_and_destroy(rs, handle, label), label)
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=label,
            operation="C_CreateObject",
            actual=rv,
            summary=f"{label} was accepted; the wrong length was ignored",
            **_COMMON,
        )
    others = (_answer(rs, key_type, None), _answer(rs, key_type, len(_VALUE)))
    if CKR_OK not in others:
        _skip_if_refused_anyway(
            label, "the module refuses this key without a false length too", rv, *others
        )
    _judge_refusal(label, rv, _REFUSES_FALSE_LENGTH)
