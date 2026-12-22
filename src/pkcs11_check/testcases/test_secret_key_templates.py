"""Which C_CreateObject templates for a secret key a module takes.

The length of a secret key follows from CKA_VALUE, and PKCS#11 v3.2 (Table 13 footnote 2,
Table 103) says that CKA_VALUE_LEN must not be given with C_CreateObject. Some modules
ask for it all the same. Other tests import their keys with a helper that tries more than
one template, so that they can go on; what a module does with each template is judged here,
and only here. A key derivation or a MAC can thus pass while the template is reported.
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import template
from pkcs11_check.raw.recipes import destroy_quietly, pack_attrs, read_attributes
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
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
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)

_KEY_TYPES = {"generic_secret": CKK_GENERIC_SECRET, "aes": CKK_AES}
_VALUE = bytes(range(32))
_OTHER_LENGTH = 16
_REF = "PKCS#11 v3.2 · Table 13 footnote 2 · Table 103"
_COMMON: dict[str, Any] = {"mechanism": None, "inherit_mechanism": False, "spec_ref": _REF}


def _create(rs: Any, key_type: int, length: int | None) -> tuple[int, int]:
    """One C_CreateObject call, and never another try. Returns the code and the handle."""
    attrs = {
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
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip("the module does not implement C_CreateObject")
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
    return rv, int(handle.value)


def _read_and_destroy(rs: Any, handle: int, label: str) -> dict[Any, Any]:
    try:
        return dict(read_attributes(rs.raw, rs.sh, handle, [CKA_VALUE, CKA_VALUE_LEN]))
    except CkrAssertionError as error:
        xfail_as(
            "not_operational",
            label=label,
            operation="C_GetAttributeValue",
            actual=error.rv,
            summary=f"{label}: the new key cannot be read ({ckr_name(error.rv)})",
            **_COMMON,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def _judge_key(found: dict[Any, Any], label: str) -> None:
    """The key must have the value that was given, and the length of that value."""
    value, length = found.get(CKA_VALUE), found.get(CKA_VALUE_LEN)
    if value is not None and value != _VALUE:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_CreateObject",
            summary=f"{label}: the new key has another value than the template",
            detail={"length": len(value) if isinstance(value, bytes) else None},
            **_COMMON,
        )
    if length is not None and length != len(_VALUE):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            summary=f"{label}: CKA_VALUE_LEN is {length} for a key of {len(_VALUE)} bytes",
            **_COMMON,
        )
    if value is None or length is None:
        missing = "CKA_VALUE" if value is None else "CKA_VALUE_LEN"
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            summary=f"{label}: {missing} of the new key is not available",
            **_COMMON,
        )


def _need_key_type(rs: Any, name: str) -> int:
    if name == "aes" and not rs.has_mechanism("AES_KEY_GEN"):
        pytest.skip("CKM_AES_KEY_GEN not supported")
    return int(_KEY_TYPES[name])


@pytest.mark.parametrize("name", list(_KEY_TYPES))
def test_create_without_value_len(p11_raw_session: Any, name: str) -> None:
    """The template of the standard must work, and the module finds the length itself."""
    rs = p11_raw_session
    label = f"{name}: C_CreateObject without CKA_VALUE_LEN"
    rv, handle = _create(rs, _need_key_type(rs, name), None)
    if rv != CKR_OK:
        xfail_as(
            "not_operational",
            label=label,
            operation="C_CreateObject",
            expected=CKR_OK,
            actual=rv,
            summary=f"{label} was refused with {ckr_name(rv)}",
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
    label = f"{name}: C_CreateObject with the true CKA_VALUE_LEN"
    rv, handle = _create(rs, _need_key_type(rs, name), len(_VALUE))
    if rv == CKR_OK:
        _judge_key(_read_and_destroy(rs, handle, label), label)
        note(f"{label} was accepted", ComplianceLevel.NOT_RECOMMENDED, _REF)
        return
    classify(
        "sanctioned_refusal",
        label=label,
        operation="C_CreateObject",
        actual=rv,
        summary=f"{label} was refused with {ckr_name(rv)}",
        **_COMMON,
    )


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
    for length in (None, len(_VALUE)):
        control, handle = _create(rs, key_type, length)
        if control == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, handle)
            return
    pytest.skip("the module refuses this key with a true length too")
