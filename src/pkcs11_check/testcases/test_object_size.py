"""C_GetObjectSize tests.

Tests that the module reports reasonable object sizes for various
key types and data objects, or returns CK_UNAVAILABLE_INFORMATION.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import create_object, destroy_quietly, get_object_size
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_INFORMATION_SENSITIVE,
)
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._size_limit import large_request
from pkcs11_check.testcases._usable_sizes import gen_aes_key
from pkcs11_check.testcases._well_formed import skip_missing_function
from pkcs11_check.testcases.conftest import (
    gen_rsa_keypair_or_xfail,
    require_operational_aes_keygen,
    skip_if_data_objects_unsupported,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.keymgmt, pytest.mark.key_is_a_means]

CK_UNAVAILABLE = CK_UNAVAILABLE_INFORMATION

_OBJECT_SIZE_RUNTIME_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
)


def _safe_get_size(raw: Any, sh: int, handle: int) -> int | None:
    """Get object size, returning None if not supported or not meaningful.

    Per PKCS#11 spec, C_GetObjectSize MAY return CK_UNAVAILABLE_INFORMATION
    (~0) or 0 to indicate the size is not available or not meaningful for
    the object type. Both are treated as "not supported" here. A module without the function
    is skipped, unless the function worked before.
    """
    try:
        size = get_object_size(raw, sh, handle)
    except CkrAssertionError as exc:
        if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
            skip_missing_function("C_GetObjectSize")
        if exc.rv == CKR_INFORMATION_SENSITIVE:
            # The example of PKCS#11 v3.2, section 5.7.5, expects this answer.
            pytest.skip("C_GetObjectSize: the size of this object is sensitive")
        xfail_if_known_ckr(
            exc,
            _OBJECT_SIZE_RUNTIME_REJECT_RVS,
            "C_GetObjectSize rejected a valid object handle",
        )
        raise  # unreachable
    if size == CK_UNAVAILABLE or size == 0:
        return None
    return size


def _judge_larger(large: str, large_size: int, small: str, small_size: int) -> None:
    """Fail if the larger object has the smaller size.

    The standard leaves the precise meaning of the size open. A token may take the same
    room for every object, so equal sizes only get a note.
    """
    text = f"C_GetObjectSize: {large} {large_size}, {small} {small_size}"
    assert large_size >= small_size, f"{text}: the larger object must not be the smaller one"
    if large_size == small_size:
        note(
            f"{text}: the size does not depend on the content",
            ComplianceLevel.VENDOR,
            test_id="C_GetObjectSize",
        )


class TestObjectSize:
    """Test C_GetObjectSize."""

    def test_aes_key_has_size(self, p11_raw_session: Any) -> None:
        """AES key reports a size (or CK_UNAVAILABLE_INFORMATION)."""
        rs = p11_raw_session
        require_operational_aes_keygen(rs)
        key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            size = _safe_get_size(rs.raw, rs.sh, key)

            if size is None:
                pytest.skip("C_GetObjectSize not supported (returns CK_UNAVAILABLE_INFORMATION)")

            # AES-256 key is at minimum 32 bytes of material
            assert size >= 32, f"AES-256 object size {size} suspiciously small"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_rsa_key_larger_than_aes(self, p11_raw_session: Any) -> None:
        """RSA-2048 key must not be smaller than AES-256 key."""
        rs = p11_raw_session
        require_operational_aes_keygen(rs)
        aes_key = gen_aes_key(rs.raw, rs.sh, 256)
        try:
            aes_size = _safe_get_size(rs.raw, rs.sh, aes_key)
        finally:
            destroy_quietly(rs.raw, rs.sh, aes_key)

        if aes_size is None:
            pytest.skip("C_GetObjectSize not supported (returns 0 or CK_UNAVAILABLE_INFORMATION)")

        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            rsa_size = _safe_get_size(rs.raw, rs.sh, priv)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

        if rsa_size is None:
            pytest.skip(
                "C_GetObjectSize not supported for RSA (returns 0 or CK_UNAVAILABLE_INFORMATION)"
            )

        _judge_larger("RSA-2048 private key", rsa_size, "AES-256 key", aes_size)

    def test_data_object_size_scales(self, p11_raw_session: Any) -> None:
        """Larger CKO_DATA objects must not report smaller sizes."""
        rs = p11_raw_session
        skip_if_data_objects_unsupported(rs)

        def size_with(length: int) -> int | None:
            data = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: new_object_label(),
                    CKA_VALUE: b"x" * length,
                    CKA_TOKEN: False,
                },
            )
            try:
                return _safe_get_size(rs.raw, rs.sh, data)
            finally:
                destroy_quietly(rs.raw, rs.sh, data)

        small_size = size_with(100)
        large_size = large_request(size_with, 10000, "C_CreateObject", small=100)
        if small_size is None or large_size is None:
            pytest.skip("C_GetObjectSize not supported")

        _judge_larger("10KB data object", large_size, "100B data object", small_size)
