"""Token (persistent) object tests.

All other tests use TOKEN: False (session objects). These tests verify
that TOKEN: True objects persist across session close/reopen and have
correct visibility semantics.

Tests that create persistent objects are marked @destructive. The check that a
session object disappears stores nothing and runs by default.
"""

from __future__ import annotations

from contextlib import ExitStack
from typing import Any

import pytest

from pkcs11_check.classification import raise_for_record, record_as
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    login_user,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
)
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_labeled,
    destroy_quietly,
    encrypt_single,
    find_objects,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_TOKEN,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_AES_ECB,
    CKU_USER,
)
from pkcs11_check.testcases._asked_attributes import must_be_as_asked
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._further_session import open_in_place
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._usable_sizes import gen_aes_key
from pkcs11_check.testcases.conftest import (
    classify_lifecycle_effect,
    classify_lifecycle_refusal,
    gen_aes_key_or_xfail,
    get_pin_bytes,
    lifecycle_refusal_record,
    require_key_handle,
)

pytestmark = [pytest.mark.keymgmt]


def _has_label(raw: Any, session: int, handle: int, label: str) -> bool:
    """Whether the object has our label; a label that cannot be read is recorded, not ours."""
    try:
        attrs = read_attributes(raw, session, handle, [CKA_LABEL])
    except CkrAssertionError as exc:
        lifecycle_refusal_record(int(exc.rv), operation="C_GetAttributeValue")
        return False
    found = attr_or_record(
        attrs, CKA_LABEL, label="C_FindObjects:CKA_LABEL readback", inherit_mechanism=False
    )
    return found is not MISSING_ATTRIBUTE and bool(found == label)


class TestTokenObjectLifecycle:
    """Create, find, use, and destroy persistent token objects."""

    @pytest.mark.destructive
    def test_create_token_aes_key(self, p11_raw_session: Any) -> None:
        """AES key with TOKEN=True is created and findable."""
        rs = p11_raw_session
        label = new_object_label()
        key_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_LABEL: label, CKA_TOKEN: True},
        )
        try:
            assert key_h != 0
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_TOKEN])
            token = attr_or_record(
                attrs,
                CKA_TOKEN,
                label="CKA_TOKEN:token-AES-key",
                reason="honest_deviation",
                inherit_mechanism=False,
            )
            if token is not MISSING_ATTRIBUTE:
                must_be_as_asked(token, CKA_TOKEN, True)

            # Findable by label
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    @pytest.mark.destructive
    def test_token_object_survives_session(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Token object created in one session is visible in a new session."""
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        label = new_object_label()

        # Session 1: create
        s1 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            login_user(rs.raw, s1, CKU_USER, pin_bytes)
            gen_aes_key(rs.raw, s1, 256, attrs={CKA_LABEL: label, CKA_TOKEN: True})
        finally:
            close_session_quietly(rs.raw, s1)

        # Session 2: find
        s2 = raw_open_session(rs.raw, rs.slot_id, flags)
        try:
            login_user(rs.raw, s2, CKU_USER, pin_bytes)
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, s2, tmpl)
            assert len(found) >= 1, f"Token object '{label}' not found in new session"

            # Cleanup
            destroy_labeled(rs.raw, s2, found, label)
        finally:
            close_session_quietly(rs.raw, s2)

    @pytest.mark.destructive
    def test_token_key_usable_across_sessions(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Token key created in session A can encrypt in session B."""
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        label = new_object_label()
        plaintext = b"persistent key!!"  # 16 bytes

        # Session 1: create + encrypt
        s1 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            login_user(rs.raw, s1, CKU_USER, pin_bytes)
            key1_h = gen_aes_key(
                rs.raw,
                s1,
                256,
                attrs={
                    CKA_LABEL: label,
                    CKA_TOKEN: True,
                    CKA_ENCRYPT: True,
                    CKA_DECRYPT: True,
                },
            )
            ct = encrypt_single(rs.raw, s1, key1_h, CKM_AES_ECB, plaintext)
        finally:
            close_session_quietly(rs.raw, s1)

        # Session 2: find + decrypt
        s2 = raw_open_session(rs.raw, rs.slot_id, flags)
        try:
            login_user(rs.raw, s2, CKU_USER, pin_bytes)
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, s2, tmpl)
            assert len(found) >= 1
            key2_h = found[0]
            pt = decrypt_single(rs.raw, s2, key2_h, CKM_AES_ECB, ct)
            assert pt == plaintext

            destroy_labeled(rs.raw, s2, [key2_h], label)
        finally:
            close_session_quietly(rs.raw, s2)

    def test_session_object_not_visible_after_close(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Session object (TOKEN=False) disappears when session closes."""
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        label = new_object_label()

        # Session 1: create session object
        s1 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            login_user(rs.raw, s1, CKU_USER, pin_bytes)
            key = require_key_handle(
                gen_aes_key_or_xfail(rs, 256, attrs={CKA_LABEL: label, CKA_TOKEN: False}, sh=s1)
            )
            # Visible in same session
            tmpl = template_from_dict({CKA_LABEL: label})
            assert len(find_objects(rs.raw, s1, tmpl)) >= 1
        except BaseException:
            close_session_quietly(rs.raw, s1)
            raise
        classify_lifecycle_refusal(int(rs.raw.C_CloseSession(s1)), operation="C_CloseSession")

        # Session 2: should NOT be visible
        s2 = raw_open_session(rs.raw, rs.slot_id, flags)
        try:
            login_user(rs.raw, s2, CKU_USER, pin_bytes)
            found = find_objects(rs.raw, s2, tmpl)
            survivors = [handle for handle in found if _has_label(rs.raw, s2, handle, label)]
            # The label alone does not prove that an object is ours to delete.
            if key in survivors:
                destroy_quietly(rs.raw, s2, key)
            wrong_search = None
            if len(survivors) < len(found):
                wrong_search = record_as(
                    "wrong_result",
                    label="C_FindObjects by CKA_LABEL",
                    operation="C_FindObjects",
                    inherit_mechanism=False,
                    summary=f"C_FindObjects returned {len(found) - len(survivors)} object(s) "
                    "with another label or an unreadable one",
                )
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=bool(survivors),
                label="session object survived C_CloseSession",
            )
            if wrong_search is not None:
                raise_for_record(wrong_search)
        finally:
            close_session_quietly(rs.raw, s2)

    @pytest.mark.destructive
    def test_destroy_token_object(self, p11_raw_session: Any) -> None:
        """Destroying a token object removes it permanently."""
        rs = p11_raw_session
        label = new_object_label()
        key_h = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_LABEL: label, CKA_TOKEN: True},
        )
        destroy_quietly(rs.raw, rs.sh, key_h)

        tmpl = template_from_dict({CKA_LABEL: label})
        found = find_objects(rs.raw, rs.sh, tmpl)
        assert len(found) == 0


class TestTokenObjectAttributes:
    """Verify attributes of token objects."""

    @pytest.mark.destructive
    def test_token_flag_readable(self, p11_raw_session: Any) -> None:
        """CKA_TOKEN attribute is True for token objects, False for session."""
        rs = p11_raw_session
        label_tok = new_object_label()
        label_ses = new_object_label()

        with ExitStack() as cleanup:
            tok_key_h = gen_aes_key(
                rs.raw,
                rs.sh,
                256,
                attrs={CKA_LABEL: label_tok, CKA_TOKEN: True},
            )
            cleanup.callback(destroy_quietly, rs.raw, rs.sh, tok_key_h)
            ses_key_h = gen_aes_key(
                rs.raw,
                rs.sh,
                256,
                attrs={CKA_LABEL: label_ses},
            )
            cleanup.callback(destroy_quietly, rs.raw, rs.sh, ses_key_h)

            tok_attrs = read_attributes(rs.raw, rs.sh, tok_key_h, [CKA_TOKEN])
            ses_attrs = read_attributes(rs.raw, rs.sh, ses_key_h, [CKA_TOKEN])
            tok_token = attr_or_record(
                tok_attrs,
                CKA_TOKEN,
                label="CKA_TOKEN:token-object",
                reason="honest_deviation",
                inherit_mechanism=False,
            )
            ses_token = attr_or_record(
                ses_attrs,
                CKA_TOKEN,
                label="CKA_TOKEN:session-object",
                reason="honest_deviation",
                inherit_mechanism=False,
            )
            if tok_token is not MISSING_ATTRIBUTE:
                must_be_as_asked(tok_token, CKA_TOKEN, True)
            if ses_token is not MISSING_ATTRIBUTE:
                must_be_as_asked(ses_token, CKA_TOKEN, False)
