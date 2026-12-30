"""Session info tests.

Tests C_GetSessionInfo to verify session state, flags,
and login status are correctly reported.
"""

from __future__ import annotations

from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    login_user,
)
from pkcs11_check.raw.bootstrap import (
    open_session as _raw_open_session,
)
from pkcs11_check.raw.pack import (
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import get_session_info
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKO_SECRET_KEY,
    CKR_SESSION_COUNT,
    CKR_SESSION_READ_ONLY,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import (
    check_session_count_refusal,
    key_of_read_only_session,
)
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._usable_sizes import AES, normal_size
from pkcs11_check.testcases._wrong_refusal import fail_if_done, made_with_label
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    gen_aes_key_or_xfail,
    get_pin_bytes,
    is_known_error,
    skip_unless_mechanism,
)

pytestmark = pytest.mark.access


def raw_open_session(raw: Any, slot_id: int, flags: int, *, exact: bool = False) -> int:
    """Open an extra session required by session-info tests."""
    try:
        return _raw_open_session(raw, slot_id, flags, exact=exact)
    except AssertionError as exc:
        if is_known_error(exc, (CKR_SESSION_COUNT,)):
            check_session_count_refusal(raw, slot_id, flags=flags)
            pytest.skip(
                "Cannot open additional session required by session-info test: "
                f"{ckr_name(int(CKR_SESSION_COUNT))}"
            )
        raise


class TestSessionInfo:
    """Test C_GetSessionInfo via raw PKCS#11 calls."""

    def test_a_second_session_is_refused_only_with_a_limit(self, p11_raw_session: Any) -> None:
        """CKR_SESSION_COUNT contradicts a token info that declares no practical limit."""
        rs = p11_raw_session
        for flags in (CKF_SERIAL_SESSION | CKF_RW_SESSION, CKF_SERIAL_SESSION):
            try:
                test_sh = _raw_open_session(rs.raw, rs.slot_id, flags)
            except AssertionError as exc:
                if not is_known_error(exc, (CKR_SESSION_COUNT,)):
                    raise
                check_session_count_refusal(rs.raw, rs.slot_id, flags=flags, about_limits=True)
            else:
                close_session_quietly(rs.raw, test_sh)
                return

    def test_rw_session_is_rw(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/W session reports correct state."""
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = raw_open_session(rs.raw, rs.slot_id, flags, exact=True)
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is not None:
            login_user(rs.raw, test_sh, CKU_USER, pin_bytes)
        try:
            is_rw = bool(get_session_info(rs.raw, test_sh)["flags"] & CKF_RW_SESSION)
            assert is_rw is True, "C_GetSessionInfo calls a read-write session read-only"
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_ro_session_is_not_rw(self, p11_raw_session: Any, p11_config: Any) -> None:
        """R/O session reports read-only state."""
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION
        test_sh = raw_open_session(rs.raw, rs.slot_id, flags)
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is not None:
            login_user(rs.raw, test_sh, CKU_USER, pin_bytes)
        try:
            is_rw = bool(get_session_info(rs.raw, test_sh)["flags"] & CKF_RW_SESSION)
            assert is_rw is False, "C_GetSessionInfo calls a read-only session read-write"
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_session_has_token(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Session is associated with a token -- generate a session key."""
        rs = p11_raw_session
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        test_sh = raw_open_session(rs.raw, rs.slot_id, flags)
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is not None:
            login_user(rs.raw, test_sh, CKU_USER, pin_bytes)
        try:
            key_h = gen_aes_key_or_xfail(rs, 128, sh=test_sh)
            assert key_h != 0
            rs.raw.C_DestroyObject(test_sh, key_h)
        finally:
            close_session_quietly(rs.raw, test_sh)

    def test_ro_session_cannot_generate_token_objects(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """R/O session cannot create TOKEN=True objects, but it can create the others."""
        rs = p11_raw_session
        skip_unless_mechanism(rs, "AES_KEY_GEN")
        flags = CKF_SERIAL_SESSION
        test_sh = raw_open_session(rs.raw, rs.slot_id, flags)
        pin_bytes = get_pin_bytes(p11_config)
        # F-007: login_user raises unless the login holds, so reaching the
        # probe with a PIN proves authentication -- the precondition for
        # claiming the R/O restriction was the deciding condition.
        logged_in = False
        if pin_bytes is not None:
            login_user(rs.raw, test_sh, CKU_USER, pin_bytes)
            logged_in = True
        try:
            # TOKEN=True object must be rejected on RO session
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, normal_size(rs, AES, 128) // 8),
                attr_bool(CKA_TOKEN, True),
                attr_bytes(CKA_LABEL, own := new_label()),
            )
            mech = mech_simple(CKM_AES_KEY_GEN)
            key_h = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_GenerateKey(test_sh, mech.byref(), tmpl.ptr, tmpl.count, byref(key_h))
            # F-007: without a PIN, CKR_USER_NOT_LOGGED_IN is a legitimate
            # deciding condition alongside the R/O restriction; when
            # authenticated, only the R/O restriction decides. The
            # SO-login-specific CKR_SESSION_READ_ONLY_EXISTS is never an
            # acceptable pass here -- it stays a visible deviation (xfail).
            expected = (
                (CKR_SESSION_READ_ONLY,)
                if logged_in
                else (CKR_SESSION_READ_ONLY, CKR_USER_NOT_LOGGED_IN)
            )
            fail_if_done(
                rv,
                expected,
                function="C_GenerateKey",
                label="C_GenerateKey with CKA_TOKEN=True on a read-only session",
                happened=lambda: made_with_label(rs, own, CKA_TOKEN),
            )
            classify_negative_rv(
                rv,
                expected,
                label="C_GenerateKey with CKA_TOKEN=True on a read-only session",
            )

            # A session object must be possible there, or the refusal was about every key.
            session_key_h = key_of_read_only_session(rs, test_sh)
            assert session_key_h != 0, "C_GenerateKey returned CKR_OK and the handle 0"
            rs.raw.C_DestroyObject(test_sh, session_key_h)
        finally:
            close_session_quietly(rs.raw, test_sh)
