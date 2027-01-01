"""Concurrent session attack tests.

Verifies that PKCS#11 modules handle multiple sessions safely:
- Two sessions operating on the same object concurrently
- Create/destroy races
- Object visibility across concurrent sessions
- Session isolation of session objects

Note: PKCS#11 login is per-token (not per-session). A second session
opened while logged in on the same token shares the login state.
We open the second session RW without re-logging.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    open_session,
)
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_object,
    destroy_quietly,
    find_objects,
    find_objects_if_offered,
    output_bytes,
    read_attributes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CK_INVALID_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import BlockCipher, block_cipher_or_skip
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._further_session import open_alongside
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import data_object_needed
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    skip_if_data_objects_unsupported,
    skip_if_token_write_protected,
)

pytestmark = pytest.mark.security


def _open_second_session(rs: Any, *, read_only_ok: bool = True) -> int:
    """Open a second session, login is already active at token level.

    A read-only one will do for a test that only reads in it.
    """
    return open_alongside(rs, read_only_ok=read_only_ok, opener=open_session)


@contextmanager
def _removed_on_failure(rs: Any, made: int) -> Iterator[None]:
    """Destroy the object made so far when there is no second session."""
    try:
        yield
    except BaseException:
        destroy_quietly(rs.raw, rs.sh, made)
        raise


def _in_two_parts(
    rs: Any,
    session: int,
    cipher: BlockCipher,
    key: int,
    between: Callable[[], object] = lambda: None,
) -> tuple[int, bytes]:
    """Encrypt two blocks, one with each call. The first code that is not CKR_OK ends it."""
    mechanism = cipher.packed()
    rv = int(rs.raw.C_EncryptInit(session, mechanism.byref(), key))
    out = b""
    for step in range(3):
        if rv != CKR_OK:
            return rv, out
        if step == 1:
            between()
        buffer, size = (ctypes.c_ubyte * 48)(), CK_ULONG(48)
        if step < 2:
            function = "C_EncryptUpdate"
            block = to_ubyte_buf(bytes([step + 1]) * 16)
            rv = int(rs.raw.C_EncryptUpdate(session, block, 16, buffer, byref(size)))
        else:
            function = "C_EncryptFinal"
            rv = int(rs.raw.C_EncryptFinal(session, buffer, byref(size)))
        if rv == CKR_OK:
            out += output_bytes(function, buffer, size.value)
    return rv, out


def _mistakes(rs: Any, cipher: BlockCipher, key: int) -> Iterator[str]:
    """Two requests with a mistake in the session of the test. Gives the refused ones."""
    mechanism = cipher.packed()
    rv = int(rs.raw.C_EncryptInit(rs.sh, mechanism.byref(), CK_INVALID_HANDLE))
    if rv != CKR_OK:
        yield f"C_EncryptInit without a key ({ckr_name(rv)})"
    if int(rs.raw.C_DecryptInit(rs.sh, mechanism.byref(), key)) != CKR_OK:
        return
    buffer, size = (ctypes.c_ubyte * 48)(), CK_ULONG(48)
    rv = int(rs.raw.C_Decrypt(rs.sh, to_ubyte_buf(bytes(15)), 15, buffer, byref(size)))
    if rv != CKR_OK:
        yield f"C_Decrypt of 15 bytes ({ckr_name(rv)})"


class TestConcurrentSessions:
    """Two sessions operating concurrently on the same token."""

    def test_two_sessions_see_same_token_object(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Object created in session A with TOKEN=True is visible in session B."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        label = new_object_label().encode()

        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_TOKEN: True, CKA_LABEL: label},
        )

        # Open a second session (already logged in at token level)
        with _removed_on_failure(rs, key):
            sh2 = _open_second_session(rs)
        try:
            tmpl = template(attr_bytes(CKA_LABEL, label))
            found = find_objects(rs.raw, sh2, tmpl)
            assert len(found) >= 1, "Token object not visible in concurrent session"
        finally:
            close_session_quietly(rs.raw, sh2)

        # Cleanup
        destroy_quietly(rs.raw, rs.sh, key)

    def test_destroy_in_one_session_reflected_in_other(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Destroying a token object in session A is reflected in session B."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        label = new_object_label().encode()

        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_TOKEN: True, CKA_LABEL: label},
        )

        with _removed_on_failure(rs, key):
            sh2 = _open_second_session(rs)
        try:
            # Visible in s2
            tmpl = template(attr_bytes(CKA_LABEL, label))
            found = find_objects(rs.raw, sh2, tmpl)
            assert len(found) >= 1

            # Destroy in s1
            destroy_object(rs.raw, rs.sh, key)

            # Should be gone in s2
            tmpl2 = template(attr_bytes(CKA_LABEL, label))
            found = find_objects(rs.raw, sh2, tmpl2)
            assert len(found) == 0, "Destroyed object still visible in other session"
        finally:
            close_session_quietly(rs.raw, sh2)

    def test_use_key_from_concurrent_session(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Token key created in session A can be used for crypto in session B."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        cipher = block_cipher_or_skip(rs)

        label = new_object_label().encode()
        plaintext = b"concurrent-test!" * 2  # 32 bytes

        key = gen_aes_key_or_xfail(
            rs,
            256,
            attrs={
                CKA_TOKEN: True,
                CKA_LABEL: label,
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
            },
        )

        with _removed_on_failure(rs, key):
            sh2 = _open_second_session(rs)
        try:
            tmpl = template(attr_bytes(CKA_LABEL, label))
            keys = find_objects_if_offered(rs.raw, sh2, tmpl)
            if keys is None:  # the handle is good in every session
                keys = [key]
            assert len(keys) >= 1
            key2 = keys[0]

            ct = cipher.encrypt(rs, key2, plaintext, session=sh2)
            pt = cipher.decrypt(rs, key2, ct, session=sh2)
            assert pt == plaintext
        finally:
            close_session_quietly(rs.raw, sh2)

        # Cleanup
        destroy_quietly(rs.raw, rs.sh, key)


class TestRefusedRequestElsewhere:
    """An ordinary mistake in one session is no matter of another session."""

    def test_an_operation_goes_on_after_a_refused_request(self, p11_raw_session: Any) -> None:
        """Session B encrypts in two parts. Between them, session A gets refusals."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(rs, 256, attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True})
        with _removed_on_failure(rs, key):
            other = _open_second_session(rs)
        try:
            rv, expected = _in_two_parts(rs, other, cipher, key)
            if rv != CKR_OK:
                classify_rv_validity_or_none(
                    rv,
                    label=f"{cipher.name} in two parts",
                    operation="C_EncryptUpdate",
                    kind="lifecycle",
                )
                pytest.skip(f"{cipher.name} in two parts does not work here: {ckr_name(rv)}")
            refused: list[str] = []
            rv, result = _in_two_parts(
                rs, other, cipher, key, lambda: refused.extend(_mistakes(rs, cipher, key))
            )
            if not refused:
                pytest.skip("no request was refused")
            told = f"{', '.join(refused)} in one session"
            if rv != CKR_OK:
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="refused request and the operation of another session",
                    operation="C_EncryptUpdate",
                    mechanism=f"CKM_{cipher.name}",
                    expected=(CKR_OK,),
                    actual=rv,
                    summary=f"{told} ended the encryption of another session: {ckr_name(rv)}",
                )
            if result != expected:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="refused request and the operation of another session",
                    operation="C_EncryptUpdate",
                    mechanism=f"CKM_{cipher.name}",
                    summary=f"after {told}, the encryption of another session gave another result "
                    f"than before: {result.hex()}, expected {expected.hex()}",
                )
        finally:
            close_session_quietly(rs.raw, other)
            destroy_quietly(rs.raw, rs.sh, key)


class TestConcurrentObjectCreation:
    """Test rapid object creation/destruction across sessions."""

    def test_rapid_create_destroy_cycle(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Create and immediately destroy objects in rapid succession - no leak."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        labels: list[bytes] = []
        for i in range(20):
            label = new_object_label().encode()
            labels.append(label)
            key = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_TOKEN: True, CKA_LABEL: label},
            )
            destroy_object(rs.raw, rs.sh, key)

        # Verify none leaked
        for label in labels:
            tmpl = template(attr_bytes(CKA_LABEL, label))
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) == 0, f"Object '{label!r}' leaked after destroy"

    def test_create_in_both_sessions_no_conflict(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Creating objects in two concurrent sessions doesn't cause conflicts."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)

        label_a = new_object_label().encode()
        label_b = new_object_label().encode()

        key_a = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_TOKEN: True, CKA_LABEL: label_a},
        )

        with _removed_on_failure(rs, key_a):
            sh2 = _open_second_session(rs, read_only_ok=False)
        try:
            key_b = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_TOKEN: True, CKA_LABEL: label_b},
                sh=sh2,
            )

            # Both should be visible in both sessions
            tmpl_a = template(attr_bytes(CKA_LABEL, label_a))
            found_a = find_objects(rs.raw, sh2, tmpl_a)
            tmpl_b = template(attr_bytes(CKA_LABEL, label_b))
            found_b = find_objects(rs.raw, rs.sh, tmpl_b)
            assert len(found_a) >= 1
            assert len(found_b) >= 1

            destroy_quietly(rs.raw, sh2, key_b)
        finally:
            close_session_quietly(rs.raw, sh2)

        destroy_quietly(rs.raw, rs.sh, key_a)


class TestConcurrentDataObjects:
    """Test CKO_DATA objects across concurrent sessions."""

    def test_data_object_visible_across_sessions(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """CKO_DATA with TOKEN=True visible in concurrent session."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        skip_if_data_objects_unsupported(rs)
        label = new_object_label().encode()

        data: dict[Any, Any] = {CKA_CLASS: CKO_DATA, CKA_LABEL: label, CKA_VALUE: b"shared-data"}
        with data_object_needed():
            obj = create_object(rs.raw, rs.sh, {**data, CKA_TOKEN: True})

        with _removed_on_failure(rs, obj):
            sh2 = _open_second_session(rs)
        try:
            tmpl = template(attr_bytes(CKA_LABEL, label))
            found = find_objects(rs.raw, sh2, tmpl)
            assert len(found) >= 1
            attrs = read_attributes(rs.raw, sh2, found[0], [CKA_VALUE])
            value = attr_or_record(
                attrs,
                CKA_VALUE,
                label="CKA_VALUE:cross-session-data-visibility",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if value is not MISSING_ATTRIBUTE:
                assert value == b"shared-data"
        finally:
            close_session_quietly(rs.raw, sh2)

        # Cleanup
        destroy_quietly(rs.raw, rs.sh, obj)
