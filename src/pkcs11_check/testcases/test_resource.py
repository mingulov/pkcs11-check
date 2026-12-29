"""Memory, handle, and resource safety tests.

Tests for leaks, exhaustion, use-after-destroy, and cleanup behavior.
These help catch bugs that only manifest under sustained load.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.core.memory_use import resident_bytes
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import (
    destroy_object,
    destroy_quietly,
    digest_single,
    find_objects,
    read_attributes,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._further_session import check_session_count_refusal
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._many_objects import many_objects
from pkcs11_check.testcases._own_objects import is_free_or_ours, new_label
from pkcs11_check.testcases._timed_rounds import timed_rounds
from pkcs11_check.testcases.conftest import (
    assert_no_module_fault,
    classify_negative_rv,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    get_pin_bytes,
    is_known_error,
    skip_unless_mechanism,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.stress

_RESOURCE_OPERATION_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _get_rss_mb() -> float:
    """Get current process RSS in megabytes."""
    used = resident_bytes()
    if used is None:
        pytest.skip("this system does not tell how much memory a process uses")
    return used / (1024 * 1024)


def _aes_resource_key(rs: Any, *, attrs: dict[Any, Any] | None = None) -> int:
    return gen_aes_key_or_xfail(rs, 128, attrs=attrs, purpose="resource/stress setup")


def _open_extra_session_or_skip(raw: Any, slot_id: int, flags: int) -> int:
    from pkcs11_check.raw.bootstrap import open_session as raw_open_session

    try:
        return raw_open_session(raw, slot_id, flags)
    except AssertionError as exc:
        if is_known_error(exc, (CKR_SESSION_COUNT,)):
            check_session_count_refusal(raw, slot_id, flags=flags)
            pytest.skip(
                "Cannot open additional session required by resource test: "
                f"{ckr_name(int(CKR_SESSION_COUNT))}"
            )
        raise


def _digest_or_xfail(rs: Any, data: bytes) -> bytes:
    skip_unless_mechanism(rs, "SHA256")
    try:
        return digest_single(rs.raw, rs.sh, CKM_SHA256, data)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _RESOURCE_OPERATION_REJECT_RVS, "SHA256 digest rejected")
    raise


def _encrypt_or_xfail(rs: Any, key: int, data: bytes) -> bytes:
    cipher = block_cipher_or_skip(rs)
    try:
        return cipher.encrypt(rs, key, data)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _RESOURCE_OPERATION_REJECT_RVS, f"{cipher.name} encrypt rejected")
    raise


def _decrypt_or_xfail(rs: Any, key: int, data: bytes) -> bytes:
    cipher = block_cipher_or_skip(rs)
    try:
        return cipher.decrypt(rs, key, data)
    except AssertionError as exc:
        xfail_if_known_ckr(exc, _RESOURCE_OPERATION_REJECT_RVS, f"{cipher.name} decrypt rejected")
    raise


class TestMemoryLeaks:
    """Check for memory leaks during repeated operations."""

    def test_key_generation_no_leak(self, p11_raw_session: Any) -> None:
        """Generate and destroy 1000 keys - RSS should not grow significantly."""
        rs = p11_raw_session
        rss_before = _get_rss_mb()
        for done in timed_rounds(1000, "generate and destroy a key"):
            key = _aes_resource_key(rs)
            destroy_quietly(rs.raw, rs.sh, key)
        rss_after = _get_rss_mb()
        growth = rss_after - rss_before
        assert growth < 50, f"RSS grew by {growth:.1f}MB during {done + 1} key gen/destroy cycles"

    @pytest.mark.slow
    def test_encrypt_cycle_no_leak(self, p11_raw_session: Any) -> None:
        """1000 encrypt/decrypt cycles - RSS should not grow significantly."""
        rs = p11_raw_session
        block_cipher_or_skip(rs)
        key = _aes_resource_key(rs)
        plaintext = b"leak test data!!"  # 16 bytes
        try:
            rss_before = _get_rss_mb()
            for done in timed_rounds(1000, "encrypt and decrypt"):
                ct = _encrypt_or_xfail(rs, key, plaintext)
                _decrypt_or_xfail(rs, key, ct)
            rss_after = _get_rss_mb()
            growth = rss_after - rss_before
            assert growth < 50, f"RSS grew by {growth:.1f}MB during {done + 1} encrypt cycles"
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_digest_cycle_no_leak(self, p11_raw_session: Any) -> None:
        """1000 digest operations - no leak."""
        rs = p11_raw_session
        data = b"X" * 256  # a leak shows with any length, and a token may refuse more
        rss_before = _get_rss_mb()
        for done in timed_rounds(1000, "digest"):
            _digest_or_xfail(rs, data)
        rss_after = _get_rss_mb()
        growth = rss_after - rss_before
        assert growth < 50, f"RSS grew by {growth:.1f}MB during {done + 1} digest cycles"


def _check_destroyed_key_code(refused: CkrAssertionError, usual: str) -> None:
    _judge_destroyed_key(refused.rv, refused.called or usual)


def _judge_destroyed_key(rv: int, operation: str) -> None:
    assert_no_module_fault(rv, f"{operation} with a destroyed key", of_bad_request=True)
    classify_negative_rv(
        rv,
        (CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID),
        label=f"{operation} with a destroyed key",
        operation=operation,
    )


class TestUseAfterDestroy:
    """Verify that using destroyed objects fails cleanly (no crash)."""

    def test_encrypt_after_destroy(self, p11_raw_session: Any) -> None:
        """Using a destroyed key for encryption must fail, not crash."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = _aes_resource_key(rs)
        destroy_object(rs.raw, rs.sh, key)
        # Raw C_EncryptInit with destroyed handle should return error CKR
        with pytest.raises(CkrAssertionError) as refused:
            cipher.encrypt(rs, key, b"0123456789abcdef")
        _check_destroyed_key_code(refused.value, "C_EncryptInit")

    def test_sign_after_destroy(self, p11_raw_session: Any) -> None:
        """Using a destroyed key for signing must fail, not crash."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        destroy_object(rs.raw, rs.sh, priv)
        with pytest.raises(CkrAssertionError) as refused:
            sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"data")
        _check_destroyed_key_code(refused.value, "C_SignInit")
        destroy_quietly(rs.raw, rs.sh, pub)

    def test_double_destroy(self, p11_raw_session: Any) -> None:
        """Destroying an already-destroyed object must fail cleanly."""
        rs = p11_raw_session
        label = new_label()
        key = _aes_resource_key(rs, attrs={CKA_LABEL: label})
        first = rs.raw.C_DestroyObject(rs.sh, key)
        if first != CKR_OK:
            assert_no_module_fault(first, "C_DestroyObject")
            xfail_as(
                "not_operational",
                label="C_DestroyObject",
                operation="C_DestroyObject",
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=first,
                summary=f"the module does not destroy its own key: {ckr_name(first)}",
            )
        if is_free_or_ours(rs.raw, rs.sh, key, (label,), "a destroyed key"):
            _judge_destroyed_key(rs.raw.C_DestroyObject(rs.sh, key), "C_DestroyObject")

    def test_read_attribute_after_destroy(self, p11_raw_session: Any) -> None:
        """Reading attributes of destroyed object must fail cleanly."""
        from pkcs11_check.raw.recipes import read_attributes

        rs = p11_raw_session
        key = _aes_resource_key(rs, attrs={CKA_LABEL: "destroy-attr"})
        destroy_object(rs.raw, rs.sh, key)
        with pytest.raises(CkrAssertionError) as refused:
            read_attributes(rs.raw, rs.sh, key, [CKA_LABEL])
        _check_destroyed_key_code(refused.value, "C_GetAttributeValue")


class TestSessionChurn:
    """Test rapid session open/close cycles."""

    @pytest.mark.slow
    def test_rapid_session_cycles(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Open and close 100 sessions rapidly - no leak or crash."""
        from pkcs11_check.raw.bootstrap import (
            close_session_quietly,
            login_user,
        )
        from pkcs11_check.raw.types_std import (
            CKF_RW_SESSION,
            CKF_SERIAL_SESSION,
            CKU_USER,
        )

        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)

        rss_before = _get_rss_mb()
        for done in timed_rounds(100, "open and close a session"):
            flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
            sh = _open_extra_session_or_skip(rs.raw, rs.slot_id, flags)
            if pin_bytes is not None:
                login_user(rs.raw, sh, CKU_USER, pin_bytes)
            close_session_quietly(rs.raw, sh)
        rss_after = _get_rss_mb()
        growth = rss_after - rss_before
        assert growth < 50, f"RSS grew by {growth:.1f}MB during {done + 1} session cycles"


class TestBulkOperations:
    """Test creating many objects simultaneously."""

    def test_100_keys_coexist(self, p11_raw_session: Any) -> None:
        """Create up to 100 keys, verify all exist, then destroy all."""
        rs = p11_raw_session

        prefix = new_label().decode()

        def make(index: int) -> int:
            return _aes_resource_key(rs, attrs={CKA_LABEL: f"{prefix}-{index:03d}"})

        with many_objects(rs, 100, make) as keys:
            first = keys[0]
            found = find_objects(
                rs.raw,
                rs.sh,
                template_from_dict({CKA_CLASS: CKO_SECRET_KEY}),
            )
            assert len(found) >= len(keys)
            # Other objects count too, so a lost one shows only by its name. The module may give
            # it another handle in a search.
            if lost := {f"{prefix}-{i:03d}" for i, key in enumerate(keys) if key not in found}:
                unnamed = False
                for handle in found:
                    if handle in keys:
                        continue
                    name = attr_or_record(
                        read_attributes(rs.raw, rs.sh, handle, [CKA_LABEL]),
                        CKA_LABEL,
                        label="label of another secret key",
                        optional_if_absent=True,
                    )
                    if name is MISSING_ATTRIBUTE:
                        unnamed = True  # it may be the lost one
                    else:
                        lost.discard(name)
                assert unnamed or not lost, f"not found: {sorted(lost)}"

        # Verify cleanup
        found = find_objects(
            rs.raw,
            rs.sh,
            template_from_dict({CKA_LABEL: f"{prefix}-000"}),
        )
        if first in found:  # the module may have no C_DestroyObject, which says so here
            destroy_object(rs.raw, rs.sh, first)
        assert len(found) == 0
