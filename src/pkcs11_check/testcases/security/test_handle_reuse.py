"""Handle reuse after destroy tests.

Verifies that using a destroyed object handle returns proper CKR errors,
not crashes or undefined behavior.

Reference: rep11.md - stale handles after C_DestroyObject + reuse.
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_LABEL,
    CKA_WRAP,
    CKM_AES_KEY_WRAP,
    CKM_SHA256_RSA_PKCS,
    CKR_OK,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._closed_value import bytes_written
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._error_tuples import HANDLE_ERRORS
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._own_objects import is_free_or_ours, new_label
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._well_formed import DATA_OBJECT
from pkcs11_check.testcases._wrong_refusal import (
    fail_if_done,
    fail_if_it_happened,
    made_with_label,
    refuses_the_request,
)
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    is_known_error,
    skip_if_data_objects_unsupported,
    skip_unless_mechanism,
)

pytestmark = pytest.mark.security


def _aes_handle_reuse_key(rs: Any, *, attrs: dict[Any, Any] | None = None) -> int:
    return gen_aes_key_or_xfail(rs, 128, attrs=attrs, purpose="handle-reuse setup")


def _object_to_destroy(rs: Any, label: str | bytes) -> int:
    """A key, or a data object if the token generates no AES keys."""
    if rs.has_mechanism("AES_KEY_GEN"):
        return _aes_handle_reuse_key(rs, attrs={CKA_LABEL: label})
    skip_if_data_objects_unsupported(rs)
    return create_object(rs.raw, rs.sh, {**DATA_OBJECT, CKA_LABEL: label})


def _destroy_object(raw: Any, sh: int, handle: int) -> None:
    expect_rv(raw.C_DestroyObject(sh, handle), CKR_OK)


def _destroyed_key_to_change(rs: Any) -> int | None:
    """The handle of a destroyed object, or None if somebody else's object has the number now."""
    label = new_label()
    key = _object_to_destroy(rs, label)
    _destroy_object(rs.raw, rs.sh, key)
    return key if is_free_or_ours(rs.raw, rs.sh, key, (label,), "a destroyed object") else None


def _assert_destroyed_handle_error(
    rv: int, operation: str, expected: tuple[int, ...] = HANDLE_ERRORS
) -> None:
    # lifecycle use-after-destroy 3-way classification. The object was already
    # destroyed (the prior C_DestroyObject was asserted to return CKR_OK), so
    # the operation must reject the stale handle:
    #   CKR_OK              -> fail (use-after-destroy: the op succeeded),
    #   rv in HANDLE_ERRORS -> pass (spec-correct handle rejection),
    #   other clean reject  -> xfail (rejected, but with a non-handle code).
    classify_negative_rv(
        rv,
        expected,
        label=f"{operation} on a destroyed object handle (use-after-destroy)",
    )


def _label_bytes(rs: Any, key: int) -> str:
    written = bytes_written(rs, key, CKA_LABEL)
    return f"it wrote {written} bytes of CKA_LABEL" if written else ""


def _assert_read_destroyed_handle_fails(rs: Any, key: int) -> None:
    try:
        read_attributes(rs.raw, rs.sh, key, [CKA_LABEL])
    except AssertionError as exc:
        if is_known_error(exc, HANDLE_ERRORS):
            return
        if isinstance(exc, CkrAssertionError):
            if refuses_the_request(exc.rv):
                fail_if_it_happened(
                    exc.rv,
                    function="C_GetAttributeValue",
                    label="C_GetAttributeValue on a destroyed object handle",
                    kind="lifecycle",
                    happened=lambda: _label_bytes(rs, key),
                )
            classify_rv_validity_or_none(
                exc.rv,
                label="C_GetAttributeValue on a destroyed object handle",
                operation="C_GetAttributeValue",
                kind="lifecycle",
            )
            if refuses_the_request(exc.rv):
                classify_negative_rv(
                    exc.rv,
                    HANDLE_ERRORS,
                    label="C_GetAttributeValue on a destroyed object handle",
                    operation="C_GetAttributeValue",
                    kind="lifecycle",
                )
        raise
    classify(
        "self_contradiction",
        kind="lifecycle",
        label="C_GetAttributeValue on a destroyed object handle (use-after-destroy)",
        operation="C_GetAttributeValue",
        inherit_mechanism=False,
        summary="C_GetAttributeValue succeeded with destroyed handle",
    )


class TestHandleReuseAfterDestroy:
    """Use destroyed object handles - must get CKR error, not crash."""

    def test_get_attribute_after_destroy(self, p11_raw_session: Any) -> None:
        """Reading attribute from destroyed key must fail cleanly."""
        rs = p11_raw_session
        key = _object_to_destroy(rs, "handle-reuse-1")
        _destroy_object(rs.raw, rs.sh, key)
        _assert_read_destroyed_handle_fails(rs, key)

    def test_encrypt_after_destroy(self, p11_raw_session: Any) -> None:
        """Encrypting with destroyed key must fail cleanly."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = _aes_handle_reuse_key(rs, attrs={CKA_ENCRYPT: True})
        _destroy_object(rs.raw, rs.sh, key)

        # Attempt C_EncryptInit with destroyed handle
        mech = cipher.packed()
        rv = rs.raw.C_EncryptInit(rs.sh, mech.byref(), key)
        _assert_destroyed_handle_error(rv, "C_EncryptInit")

    def test_sign_after_destroy(self, p11_raw_session: Any) -> None:
        """Signing with destroyed RSA key must fail cleanly."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        _destroy_object(rs.raw, rs.sh, priv)

        try:
            # Attempt C_SignInit with destroyed handle
            mech = mech_simple(CKM_SHA256_RSA_PKCS)
            rv = rs.raw.C_SignInit(rs.sh, mech.byref(), priv)
            _assert_destroyed_handle_error(rv, "C_SignInit")
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)

    def test_wrap_after_destroy(self, p11_raw_session: Any) -> None:
        """Wrapping with destroyed key must fail cleanly."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("AES_KEY_WRAP not supported")
        wrap_key = _aes_handle_reuse_key(rs, attrs={CKA_WRAP: True})
        target = _aes_handle_reuse_key(rs, attrs={CKA_EXTRACTABLE: True})
        _destroy_object(rs.raw, rs.sh, wrap_key)

        try:
            # Attempt C_WrapKey with destroyed wrapping key
            mech = mech_simple(CKM_AES_KEY_WRAP)
            buf = (ctypes.c_ubyte * 256)()
            buf_len = CK_ULONG(256)
            rv = rs.raw.C_WrapKey(rs.sh, mech.byref(), wrap_key, target, buf, byref(buf_len))
            _assert_destroyed_handle_error(
                rv, "C_WrapKey", (CKR_WRAPPING_KEY_HANDLE_INVALID, *HANDLE_ERRORS)
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, target)

    def test_double_destroy(self, p11_raw_session: Any) -> None:
        """Destroying an already-destroyed key must fail cleanly."""
        rs = p11_raw_session
        if (key := _destroyed_key_to_change(rs)) is None:
            return

        # Second destroy should return an error, not crash
        rv = rs.raw.C_DestroyObject(rs.sh, key)
        _assert_destroyed_handle_error(rv, "C_DestroyObject")

    def test_set_attribute_after_destroy(self, p11_raw_session: Any) -> None:
        """Setting attribute on destroyed object must fail cleanly."""
        rs = p11_raw_session
        if (key := _destroyed_key_to_change(rs)) is None:
            return

        # Attempt C_SetAttributeValue on destroyed handle
        from pkcs11_check.raw.pack import attr_string, template

        tmpl = template(attr_string(CKA_LABEL, "new-label"))
        rv = rs.raw.C_SetAttributeValue(rs.sh, key, tmpl.ptr, tmpl.count)

        def changed() -> str:
            now = read_or_none(rs.raw, rs.sh, key, CKA_LABEL)
            return "the destroyed key has the new label" if now == b"new-label" else ""

        fail_if_done(
            rv,
            HANDLE_ERRORS,
            function="C_SetAttributeValue",
            label="C_SetAttributeValue with a destroyed handle",
            happened=changed,
        )
        _assert_destroyed_handle_error(rv, "C_SetAttributeValue")

    def test_copy_after_destroy(self, p11_raw_session: Any) -> None:
        """Copying a destroyed object must fail cleanly."""
        rs = p11_raw_session
        if (key := _destroyed_key_to_change(rs)) is None:
            return

        from pkcs11_check.raw.pack import attr_bytes, template
        from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE

        tmpl = template(attr_bytes(CKA_LABEL, own := new_label()))
        new_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_CopyObject(rs.sh, key, tmpl.ptr, tmpl.count, byref(new_h))
        fail_if_done(
            rv,
            HANDLE_ERRORS,
            function="C_CopyObject",
            label="C_CopyObject with a destroyed handle",
            happened=lambda: made_with_label(rs, own),
        )
        _assert_destroyed_handle_error(rv, "C_CopyObject")
