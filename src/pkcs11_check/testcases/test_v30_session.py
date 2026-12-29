"""Tests for C_LoginUser (v3.0+) and context-specific login.

C_LoginUser is a PKCS#11 v3.0 extension to C_Login that additionally accepts
a username string.  It is used to authenticate as a named user rather than
one of the fixed CKU_USER / CKU_SO roles.

CKU_CONTEXT_SPECIFIC (user type 2) is used after a normal CKU_USER login to
re-authenticate before using a CKA_ALWAYS_AUTHENTICATE private key.  The
PKCS#11 spec requires context-specific re-auth immediately before each
CKM_* operation on such a key.

Source: PKCS#11 v3.0 Sec.5.5  C_Login / C_LoginUser
        PKCS#11 v2.40 Sec.11.6 (CKU_CONTEXT_SPECIFIC semantics)
"""

from __future__ import annotations

import hashlib
from ctypes import byref, c_ubyte
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    login_user_with_name,
    logout_quietly,
    usual_flags,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
)
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    digest_single,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CK_UTF8CHAR,
    CKF_DIGEST,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RO_PUBLIC_SESSION,
    CKS_RW_PUBLIC_SESSION,
    CKU_CONTEXT_SPECIFIC,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import open_in_place
from pkcs11_check.testcases._login_state import (
    USER_STATES,
    judge_wrong_pin,
    logged_out,
    login_after_logout,
    logout_after_login,
    require_state,
    skip_at_pin_reader,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._so_login import guard_user_lockout
from pkcs11_check.testcases._subprocess_preamble import pin_from_config, wrong_pin_like
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_lifecycle_effect,
    classify_negative_rv,
    fail_for_a_vendor_code,
    gen_aes_key_or_xfail,
    is_refusal_without_a_reason,
)

pytestmark = [pytest.mark.access]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pin_bytes(p11_config: Any) -> bytes | None:
    """Return the PIN as bytes, or None if not configured."""
    if p11_config.pin is None:
        return None
    encoded: bytes = p11_config.pin.get_secret_value().encode("utf-8")
    return encoded


def _raw_login(raw: Any, sh: int, user_type: int, pin: bytes) -> int:
    """Call C_Login and return the raw CKR."""
    pin_buf = (CK_UTF8CHAR * len(pin))(*pin)
    return int(raw.C_Login(sh, user_type, pin_buf, len(pin)))


def _raw_login_user(
    raw: Any,
    sh: int,
    user_type: int,
    pin: bytes,
    username: bytes,
) -> int:
    """Call C_LoginUser and return the raw CKR."""
    pin_buf = (CK_UTF8CHAR * len(pin))(*pin)
    user_buf = (CK_UTF8CHAR * len(username))(*username) if username else None
    user_len = len(username) if username else 0
    return int(raw.C_LoginUser(sh, user_type, pin_buf, len(pin), user_buf, user_len))


def _raw_logout(raw: Any, sh: int) -> int:
    """Call C_Logout and return the raw CKR."""
    return int(raw.C_Logout(sh))


# ---------------------------------------------------------------------------
# C_LoginUser tests
# ---------------------------------------------------------------------------

_CONTEXT_OK = {CKR_OK, CKR_USER_ALREADY_LOGGED_IN}
_LOGIN_REJECT = {
    CKR_USER_TYPE_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_PIN_INCORRECT,
}


def _classify_unexpected_login_rv(rv: int, label: str) -> None:
    """Keep undefined CK_RVs hard while retaining visible clean-reject xfails."""
    if not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
        classify_negative_rv(rv, (), label=label)


def _skip_login_user_not_implemented() -> None:
    """Skip: C_LoginUser is an optional v3.0 function with no mechanism
    parameter. A module may list a non-null C_LoginUser pointer in its
    function table (passing the ``available_function_names()`` guard) yet
    stub the call with CKR_FUNCTION_NOT_SUPPORTED -- that is capability
    absence, not a deviation, so it is a skip, not an xfail.
    """
    pytest.skip("Module exposes C_LoginUser but returns CKR_FUNCTION_NOT_SUPPORTED (stub)")


def _handle_cancel_rv(rv: int, label: str) -> None:
    """Classify a C_SessionCancel result without hiding unknown return codes."""
    if rv == CKR_OK:
        return
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        # C_SessionCancel is an optional v3.0 function with no mechanism
        # parameter: a module may expose a non-null function-table pointer yet
        # stub the call with CKR_FUNCTION_NOT_SUPPORTED. That is capability
        # absence, not a deviation -- skip, not xfail (the caller's own
        # available_function_names() guard cannot catch a stub implementation).
        pytest.skip("Module exposes v3.0 interface but C_SessionCancel returns FNS (stub)")
    classify_negative_rv(rv, (), label=label)


def _judge_login_user(rs: Any, rv: int, sh: int, label: str, *, named: bool) -> None:
    """One set of answers for every C_LoginUser with the right PIN, nobody logged in.

    ``named``: a user name was given; a token without named users may refuse it. An
    undefined CK_RV fails, any other refusal is an expected failure. After CKR_OK, and
    after CKR_USER_ALREADY_LOGGED_IN, the session state has to read as logged in.
    """
    if rv in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
        require_state(rs, sh, USER_STATES, label=f"{label}: login state after {ckr_name(rv)}")
    if rv == CKR_OK:
        return
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        _skip_login_user_not_implemented()
    if named and rv in _LOGIN_REJECT:
        return
    _classify_unexpected_login_rv(rv, label)
    xfail_as(
        "not_operational",
        label=label,
        operation="C_LoginUser",
        actual=rv,
        summary=f"{label}: C_LoginUser returned an unexpected clean CKR: {ckr_name(rv)}",
    )


# A module may count a refused empty user name as a wrong try. So one refusal is all a
# process sends: the further tests judge the same answer.
_EMPTY_NAME_REFUSED: int | None = None


def _login_with_empty_name(rs: Any, sh: int, pin: bytes) -> int:
    """C_LoginUser with an empty user name, sent again only after it was accepted."""
    if _EMPTY_NAME_REFUSED is not None:
        return _EMPTY_NAME_REFUSED
    rv = _raw_login_user(rs.raw, sh, CKU_USER, pin, b"")
    _remember_empty_name_refusal(rv)
    return rv


def _remember_empty_name_refusal(rv: int) -> None:
    global _EMPTY_NAME_REFUSED
    if rv not in (CKR_OK, CKR_FUNCTION_NOT_SUPPORTED):
        _EMPTY_NAME_REFUSED = rv


#: What a module says that looks at the state of the login before the user name.
_ABOUT_THE_STATE = frozenset(
    {
        CKR_OK,
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_OPERATION_NOT_INITIALIZED,
        CKR_USER_ALREADY_LOGGED_IN,
        CKR_USER_NOT_LOGGED_IN,
    }
)


_A_WRONG_TRY = frozenset({CKR_PIN_INCORRECT, CKR_PIN_INVALID, CKR_PIN_LEN_RANGE, CKR_PIN_LOCKED})


def _login_user_while_logged_in(
    rs: Any, p11_config: Any, sh: int, user_type: int, pin: bytes
) -> int:
    """C_LoginUser with an empty user name, which the state of the login alone has to refuse.

    A module that looks at the name first may count this as a wrong try, like one with nobody
    logged in. So one refusal is enough here too, and a good login follows one about the PIN.
    """
    if _EMPTY_NAME_REFUSED is not None:
        pytest.skip(
            "C_LoginUser refused the right PIN with an empty user name before "
            f"({ckr_name(_EMPTY_NAME_REFUSED)}), and may count another one as a wrong try"
        )
    guard_user_lockout(rs, p11_config, require_pristine=True)
    rv = _raw_login_user(rs.raw, sh, user_type, pin, b"")
    if rv not in _ABOUT_THE_STATE:
        _remember_empty_name_refusal(rv)
    if rv in _A_WRONG_TRY:
        with logged_out(rs, pin, sh=sh):
            pass
    return rv


class TestCLoginUser:
    """C_LoginUser (v3.0+) exercises the username parameter path.

    C_LoginUser extends C_Login with a (pUsername, ulUsernameLen) pair.
    On v2.40 modules the function does not exist in the function list.
    """

    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_empty_username_user_type(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_LoginUser with empty username string exercises the v3.0 code path.

        The PKCS#11 spec allows pUsername / ulUsernameLen = NULL / 0 to mean
        "default user".  Most tokens accept this and treat it identically to
        C_Login(CKU_USER).

        Expected outcomes (all acceptable):
        - CKR_OK - module treats it as a normal user login.
        - CKR_FUNCTION_NOT_SUPPORTED - module exposes v3.0 interface but
          didn't implement C_LoginUser (unusual but legal).
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured - cannot exercise C_LoginUser")

        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("C_LoginUser not in module function list")

        # With the user logged in, the module refuses before it looks at the name.
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _login_with_empty_name(rs, rs.sh, pin)
            _judge_login_user(rs, rv, rs.sh, "C_LoginUser", named=False)

    @pytest.mark.destructive
    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_wrong_pin(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_LoginUser with a wrong PIN -> CKR_PIN_INCORRECT, as for C_Login."""
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured: no good login would follow the wrong one")
        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("C_LoginUser not in module function list")
        if _EMPTY_NAME_REFUSED is not None:
            pytest.skip("C_LoginUser refuses the right PIN with an empty user name")

        skip_at_pin_reader(rs)
        wrong = wrong_pin_like(pin)
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _raw_login_user(rs.raw, rs.sh, CKU_USER, wrong, b"")
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                _skip_login_user_not_implemented()
            judge_wrong_pin(rs, rv, (CKR_PIN_INCORRECT,), label="C_LoginUser with a wrong PIN")

    def test_c_login_user_not_available_on_v240(
        self,
        p11_raw_session: Any,
        p11_interface_version: str,
    ) -> None:
        """C_LoginUser is not in the function list on a v2.40 module.

        This test only runs if the negotiated version is exactly 2.40.
        """
        if p11_interface_version != "2.40":
            pytest.skip("This test is specifically for v2.40 modules")

        rs = p11_raw_session
        assert "C_LoginUser" not in rs.raw.available_function_names(), (
            "C_LoginUser should not be in the v2.40 function list"
        )

    @pytest.mark.destructive
    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_non_empty_username(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_LoginUser with a non-empty username does not crash the module.

        Tokens that implement named users accept a username string.  Tokens
        that only support the traditional CKU_USER role will reject with
        CKR_USER_TYPE_INVALID, CKR_FUNCTION_NOT_SUPPORTED, or similar.
        The important property is that the module returns a well-formed CKR
        rather than crashing or hanging.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured - cannot exercise C_LoginUser")

        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("C_LoginUser not in module function list")

        # With the user logged in, the module refuses before it looks at the name.
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _raw_login_user(rs.raw, rs.sh, CKU_USER, pin, b"user")
            _judge_login_user(rs, rv, rs.sh, "C_LoginUser", named=True)

    @pytest.mark.destructive
    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_utf8_multibyte_username(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_LoginUser with a multi-byte UTF-8 username does not crash.

        PKCS#11 v3.2, 5.6.9, defines pUsername as CK_UTF8CHAR_PTR — UTF-8 encoded.
        Multi-byte sequences are valid input.  Modules may not implement
        named users, but must at least return a defined CKR.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured - cannot exercise C_LoginUser")
        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("C_LoginUser not in module function list")

        # "用户" = "user" in Chinese; 6 bytes of UTF-8 from 2 code points
        username = "用户".encode()
        # With the user logged in, the module refuses before it looks at the name.
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _raw_login_user(rs.raw, rs.sh, CKU_USER, pin, username)
            _judge_login_user(rs, rv, rs.sh, "C_LoginUser:utf8-username", named=True)

    @pytest.mark.destructive
    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_long_username(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """A long username (1024 bytes) must not crash the module.

        Spec doesn't bound the length; modules that copy into a fixed
        buffer without bounds-checking would segfault here.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured - cannot exercise C_LoginUser")
        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("C_LoginUser not in module function list")

        username = b"u" * 1024
        # With the user logged in, the module refuses before it looks at the name.
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _raw_login_user(rs.raw, rs.sh, CKU_USER, pin, username)
            _judge_login_user(rs, rv, rs.sh, "C_LoginUser:long-username", named=True)

    @pytest.mark.destructive
    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_username_with_embedded_nul(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Username containing an embedded NUL byte is handled as length-prefixed.

        Spec §5.5 uses (pUsername, ulUsernameLen) so NUL bytes within
        the string are valid.  A module that calls strlen() on
        pUsername would truncate at the NUL — buggy but not security-
        critical.  A crash here is the real finding.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured - cannot exercise C_LoginUser")
        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("C_LoginUser not in module function list")

        username = b"user\x00admin"  # 10 bytes, embedded NUL at index 4
        # With the user logged in, the module refuses before it looks at the name.
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _raw_login_user(rs.raw, rs.sh, CKU_USER, pin, username)
            _judge_login_user(rs, rv, rs.sh, "C_LoginUser:embedded-nul-username", named=True)


# ---------------------------------------------------------------------------
# CKU_CONTEXT_SPECIFIC tests (C_Login type 2)
# ---------------------------------------------------------------------------


class TestContextSpecificLogin:
    """CKU_CONTEXT_SPECIFIC (user type 2) exercises the reaffirm-credentials path.

    Context-specific login re-authenticates the user immediately before an
    operation on a CKA_ALWAYS_AUTHENTICATE key.  Without a key that has that
    attribute set, calling C_Login(CKU_CONTEXT_SPECIFIC) outside an active
    operation returns CKR_OPERATION_NOT_INITIALIZED.

    These tests verify:
    1. C_Login with user_type=2 is callable.
    2. The module returns a well-formed CKR (not a crash).
    """

    def test_context_specific_login_without_active_op(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """CKU_CONTEXT_SPECIFIC login without an active op returns CKR_OPERATION_NOT_INITIALIZED.

        Source: PKCS#11 v2.40 Sec.11.6 C_Login error table --
        CKR_OPERATION_NOT_INITIALIZED if there is no active operation for
        which re-authentication is required.

        CKR_USER_NOT_LOGGED_IN is not in the spec's C_Login return list for
        this context, so it is a failure-like nonspec_reject deviation, never
        canonical. CKR_FUNCTION_NOT_SUPPORTED (module does not implement
        context-specific login at all) stays a not_operational deviation.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured - cannot test context-specific login")

        # p11_raw_session is already logged in as CKU_USER.
        rv = _raw_login(rs.raw, rs.sh, CKU_CONTEXT_SPECIFIC, pin)
        if rv == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="CKU_CONTEXT_SPECIFIC:no-active-op",
                operation="C_Login",
                actual=rv,
                summary=(
                    "Module accepted CKU_CONTEXT_SPECIFIC login without an active "
                    "operation - spec requires CKR_OPERATION_NOT_INITIALIZED"
                ),
            )
        elif rv == CKR_OPERATION_NOT_INITIALIZED:
            pass  # Correct per spec.
        elif rv == CKR_USER_NOT_LOGGED_IN:
            # Not canonical: CKR_USER_NOT_LOGGED_IN is not in the spec's C_Login
            # return list for improper context-specific login. Failure-like.
            xfail_as(
                "nonspec_reject",
                kind="lifecycle",
                label="CKU_CONTEXT_SPECIFIC:no-active-op",
                operation="C_Login",
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=rv,
                summary=(
                    "CKU_CONTEXT_SPECIFIC login without an active operation returned "
                    "CKR_USER_NOT_LOGGED_IN; spec requires CKR_OPERATION_NOT_INITIALIZED"
                ),
            )
        elif rv == CKR_FUNCTION_NOT_SUPPORTED:
            xfail_as(
                "not_operational",
                label="CKU_CONTEXT_SPECIFIC",
                operation="C_Login",
                actual=rv,
                summary=(
                    "Module does not support CKU_CONTEXT_SPECIFIC login "
                    "(CKR_FUNCTION_NOT_SUPPORTED)"
                ),
            )
        else:
            _classify_unexpected_login_rv(rv, "CKU_CONTEXT_SPECIFIC")
            xfail_as(
                "not_operational",
                label="CKU_CONTEXT_SPECIFIC",
                operation="C_Login",
                actual=rv,
                summary=(
                    f"C_Login(CONTEXT_SPECIFIC) returned an unexpected clean CKR: {ckr_name(rv)}"
                ),
            )

    def test_context_specific_login_uses_c_login(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """CKU_CONTEXT_SPECIFIC login uses C_Login (not C_LoginUser) on v3.0+.

        Verification: calling C_Login directly with CKU_CONTEXT_SPECIFIC
        must return a well-formed CKR (not crash).
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")

        rv = _raw_login(rs.raw, rs.sh, CKU_CONTEXT_SPECIFIC, pin)
        if rv == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="CKU_CONTEXT_SPECIFIC:no-active-op",
                operation="C_Login",
                actual=rv,
                summary="Module accepted CKU_CONTEXT_SPECIFIC without active operation",
            )
        elif rv == CKR_OPERATION_NOT_INITIALIZED:
            pass  # Correct.
        elif rv == CKR_USER_NOT_LOGGED_IN:
            # Not canonical: CKR_USER_NOT_LOGGED_IN is not in the spec's C_Login
            # return list for improper context-specific login. Failure-like.
            xfail_as(
                "nonspec_reject",
                kind="lifecycle",
                label="CKU_CONTEXT_SPECIFIC:no-active-op",
                operation="C_Login",
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=rv,
                summary=(
                    "CKU_CONTEXT_SPECIFIC login without an active operation returned "
                    "CKR_USER_NOT_LOGGED_IN; spec requires CKR_OPERATION_NOT_INITIALIZED"
                ),
            )
        elif rv == CKR_FUNCTION_NOT_SUPPORTED:
            xfail_as(
                "not_operational",
                label="CKU_CONTEXT_SPECIFIC",
                operation="C_Login",
                actual=rv,
                summary="Module does not support CKU_CONTEXT_SPECIFIC login",
            )
        else:
            _classify_unexpected_login_rv(rv, "CKU_CONTEXT_SPECIFIC")
            xfail_as(
                "not_operational",
                label="CKU_CONTEXT_SPECIFIC",
                operation="C_Login",
                actual=rv,
                summary=(
                    f"context-specific login returned an unexpected clean CKR: {ckr_name(rv)}"
                ),
            )

    @pytest.mark.needs_function("C_LoginUser")
    def test_context_specific_via_c_login_user(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_LoginUser with CKU_CONTEXT_SPECIFIC and empty username is also rejected.

        This verifies that the C_LoginUser code path is exercised for
        CKU_CONTEXT_SPECIFIC - and that the module rejects it for the same
        reason (no active operation), not due to a crash.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")

        if "C_LoginUser" not in rs.raw.available_function_names():
            xfail_as(
                "not_operational",
                label="C_LoginUser:absent-on-v3",
                operation="C_LoginUser",
                summary=(
                    "Module does not expose v3.0 function list for C_LoginUser "
                    "(unexpected on a v3.0+ negotiated interface)"
                ),
            )

        rv = _login_user_while_logged_in(rs, p11_config, rs.sh, CKU_CONTEXT_SPECIFIC, pin)
        if rv == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="CKU_CONTEXT_SPECIFIC:no-active-op-via-loginuser",
                operation="C_LoginUser",
                actual=rv,
                summary=(
                    "Module accepted CKU_CONTEXT_SPECIFIC via C_LoginUser without "
                    "an active operation - spec requires CKR_OPERATION_NOT_INITIALIZED"
                ),
            )
        elif rv == CKR_OPERATION_NOT_INITIALIZED:
            pass  # Correct per spec.
        elif rv == CKR_USER_NOT_LOGGED_IN:
            # Not canonical: CKR_USER_NOT_LOGGED_IN is not in the spec's C_Login
            # return list for improper context-specific login. Failure-like.
            xfail_as(
                "nonspec_reject",
                kind="lifecycle",
                label="CKU_CONTEXT_SPECIFIC:no-active-op-via-loginuser",
                operation="C_LoginUser",
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=rv,
                summary=(
                    "CKU_CONTEXT_SPECIFIC login via C_LoginUser without an active "
                    "operation returned CKR_USER_NOT_LOGGED_IN; spec requires "
                    "CKR_OPERATION_NOT_INITIALIZED"
                ),
            )
        elif rv == CKR_FUNCTION_NOT_SUPPORTED:
            _skip_login_user_not_implemented()
        else:
            _classify_unexpected_login_rv(rv, "CKU_CONTEXT_SPECIFIC")
            xfail_as(
                "not_operational",
                label="CKU_CONTEXT_SPECIFIC",
                operation="C_LoginUser",
                actual=rv,
                summary=(
                    f"context-specific login returned an unexpected clean CKR: {ckr_name(rv)}"
                ),
            )


# ---------------------------------------------------------------------------
# Login / logout cycle
# ---------------------------------------------------------------------------


class TestLoginLogoutCycle:
    """Basic login/logout cycle verification for v3.0+ modules.

    These tests open their own sessions to ensure a clean login state and to
    verify that C_LoginUser round-trips correctly.
    """

    def test_normal_login_logout(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Normal CKU_USER login and logout cycle works on a v3.0+ module."""
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")

        # Open a fresh session for this test.
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        sh2 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with logged_out(rs, pin, sh=sh2):
                login_after_logout(rs, sh2, pin)

                # Verify the session is functional after login.
                key = gen_aes_key_or_xfail(rs, 128, sh=sh2)
                assert key != 0, "generate_key returned 0 after login"
                destroy_quietly(rs.raw, sh2, key)

                logout_after_login(rs, sh2)
                # sh2 is of the kind that this token gives to every test.
                writes = usual_flags(rs.slot_id) & CKF_RW_SESSION
                public = CKS_RW_PUBLIC_SESSION if writes else CKS_RO_PUBLIC_SESSION
                require_state(rs, sh2, (int(public),), label="state after C_Logout")
        finally:
            close_session_quietly(rs.raw, sh2)

    @pytest.mark.destructive  # one more try on a module that counts an empty user name
    @pytest.mark.needs_function("C_LoginUser")
    def test_c_login_user_then_logout(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_LoginUser login followed by C_Logout is a clean round-trip.

        After a successful C_LoginUser, C_Logout must succeed (CKR_OK).
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")

        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("Module does not implement C_LoginUser (not in function list)")

        guard_user_lockout(rs, p11_config, require_pristine=True)
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        sh2 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            with logged_out(rs, pin, sh=sh2):
                rv = _login_with_empty_name(rs, sh2, pin)
                _judge_login_user(rs, rv, sh2, "C_LoginUser:positive-login", named=False)
                logout_after_login(rs, sh2)
        finally:
            close_session_quietly(rs.raw, sh2)

    @pytest.mark.needs_function("C_LoginUser")
    def test_double_login_rejected(self, p11_raw_session: Any, p11_config: Any) -> None:
        """A second CKU_USER login on an already-logged-in session is rejected.

        The PKCS#11 spec requires CKR_USER_ALREADY_LOGGED_IN when C_Login or
        C_LoginUser is called again after a successful login.

        Source: PKCS#11 v3.0 Sec.5.5 C_LoginUser error table.
        """
        rs = p11_raw_session
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")

        if "C_LoginUser" not in rs.raw.available_function_names():
            pytest.skip("Module does not implement C_LoginUser (not in function list)")

        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        sh2 = open_in_place(rs, flags, opener=raw_open_session)
        try:
            # First login.
            rv = _raw_login(rs.raw, sh2, CKU_USER, pin)
            assert rv in (  # audit-ok: positive-op login idempotency
                CKR_OK,
                CKR_USER_ALREADY_LOGGED_IN,
            ), f"First C_Login failed: {ckr_name(rv)}"

            # Second login via C_LoginUser must be rejected.
            rv2 = _login_user_while_logged_in(rs, p11_config, sh2, CKU_USER, pin)
            if rv2 == CKR_USER_ALREADY_LOGGED_IN:
                pass  # Correct per spec.
            elif rv2 == CKR_OK:
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="C_LoginUser:double-login",
                    operation="C_LoginUser",
                    actual=rv2,
                    summary=(
                        "Module accepted a second C_LoginUser login without "
                        "intervening logout - spec requires "
                        "CKR_USER_ALREADY_LOGGED_IN"
                    ),
                )
            elif rv2 == CKR_FUNCTION_NOT_SUPPORTED:
                _skip_login_user_not_implemented()
            else:
                fail_for_a_vendor_code(
                    rv2,
                    CKR_USER_ALREADY_LOGGED_IN,
                    label="C_LoginUser:double-login",
                    operation="C_LoginUser",
                )
                _classify_unexpected_login_rv(rv2, "C_LoginUser:double-login")
                xfail_as(
                    "not_operational",
                    label="C_LoginUser:double-login",
                    operation="C_LoginUser",
                    actual=rv2,
                    summary=(
                        f"second C_LoginUser returned an unexpected clean CKR: {ckr_name(rv2)}"
                    ),
                )
        finally:
            _raw_logout(rs.raw, sh2)
            close_session_quietly(rs.raw, sh2)


# ---------------------------------------------------------------------------
# C_SessionCancel tests (v3.0+)
# ---------------------------------------------------------------------------


def _end_digest(rs: Any) -> None:
    out = (c_ubyte * 32)()
    rs.raw.C_DigestFinal(rs.sh, out, byref(CK_ULONG(len(out))))


def _skip_if_not_cancellable(cancel_rv: int) -> None:
    """The code that a module must return for an operation that it cannot cancel: no fault."""
    if cancel_rv == CKR_OPERATION_CANCEL_FAILED:
        pytest.skip(
            "Module reports it cannot cancel the active digest (CKR_OPERATION_CANCEL_FAILED)"
        )


def _run_cancel_after_digest_probe(p11_config: Any, *, cancel_flags: int) -> tuple[int, str, str]:
    """Run the ``v30_session`` cancel-after-digest probe and return (rc, stdout, stderr).

    The child (``_probes/v30_session.py``) loads the module via raw ctypes, negotiates the
    v3.0 interface exactly as the legacy inline script did, then drives
    C_DigestInit -> C_DigestUpdate -> C_SessionCancel(cancel_flags) and looks at what became
    of the digest; its docstring has the protocol.  The raw CDLL path has no RawPKCS11
    coverage wrapper, so coverage routes to the raw accumulator (``coverage="raw"``).  The PIN
    travels only via ``_P11CHECK_PIN`` (I3); the slot index is
    the positional index into the discovered slot list (legacy ``p11_config.slot`` semantics).
    """
    slot_index = p11_config.slot if p11_config.slot is not None else 0
    result = run_probe(
        "v30_session",
        {
            "module_path": str(p11_config.module),
            "probe": "cancel_after_digest_init",
            "slot_index": slot_index,
            "cancel_flags": cancel_flags,
        },
        pin=pin_from_config(p11_config),
        coverage="raw",
        interface=getattr(p11_config, "interface", "auto"),
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def _cancel_probe_markers(p11_config: Any, *, cancel_flags: int) -> dict[str, int]:
    """Run the cancel-after-digest probe; return its markers up to the effect of the cancel.

    Handles the shared early outs (dead subprocess, digest unsupported,
    cancel unavailable/stub) via skip. ``:OK`` becomes CKR_OK, ``:0x...`` the code, and
    RIGHT and WRONG become 1 and 0. Malformed markers fail loud. Cancel-RV classification
    stays with the caller: the two legs treat CKR_OPERATION_CANCEL_FAILED differently (fw#125).
    """
    rc, stdout, stderr = _run_cancel_after_digest_probe(p11_config, cancel_flags=cancel_flags)
    assert_subprocess_completed(
        rc,
        stdout,
        stderr,
        context="C_DigestInit/C_SessionCancel subprocess",
    )

    if "CANCEL:NOT_AVAILABLE" in stdout:
        pytest.skip(
            "C_SessionCancel not available in module function list - "
            "module may not support v3.0 at the raw API level"
        )

    if "CANCEL:NOT_SUPPORTED" in stdout:
        # Capability absence (see _handle_cancel_rv) -- skip, not xfail.
        pytest.skip("Module exposes v3.0 interface but C_SessionCancel returns FNS (stub)")

    words = {"OK": int(CKR_OK), "RIGHT": 1, "WRONG": 0}
    markers: dict[str, int] = {}
    for part in stdout.split():
        tag, colon, value = part.partition(":")
        if not colon or tag not in _CANCEL_MARKERS:
            continue
        try:
            markers[tag] = words[value] if value in words else int(value, 16)
        except ValueError as exc:
            raise AssertionError(f"Malformed cancel probe result: {part!r}") from exc

    if "INIT" in markers:
        if markers["INIT"] in (CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_INVALID):
            pytest.skip(f"C_DigestInit not supported: {ckr_name(markers['INIT'])}")
        classify_negative_rv(
            markers["INIT"],
            (),
            label="C_DigestInit before C_SessionCancel",
            operation="C_DigestInit",
            mechanism="CKM_SHA256",
        )
    if "BEFORE" in markers:
        classify_negative_rv(
            markers["BEFORE"],
            (),
            label="C_DigestUpdate before C_SessionCancel",
            operation="C_DigestUpdate",
            mechanism="CKM_SHA256",
        )
    # Missing markers mean the child broke protocol (harness failure),
    # not a provider verdict -- fail loud via assert.
    assert "CANCEL" in markers, f"Expected a CANCEL marker, got: {stdout!r}"
    return markers


_CANCEL_MARKERS = frozenset(
    {"INIT", "BEFORE", "CANCEL", "UPDATE", "REDIGEST", "MORE", "FINAL", "RESULT", "CONTROL"}
)


def _judge_digest_after_cancel(markers: dict[str, int], label: str, wrong: str) -> None:
    """Judge the digest that had to be right after a cancel that returned CKR_OK.

    ``wrong`` says what a wrong or missing hash means, if the same digest without a cancel
    was right.
    """
    assert "RESULT" in markers, f"Expected a RESULT marker, got: {markers!r}"
    if markers["RESULT"]:
        return
    assert "CONTROL" in markers, f"Expected a CONTROL marker, got: {markers!r}"
    refused = [
        rv for tag in ("UPDATE", "MORE", "FINAL") if (rv := markers.get(tag, int(CKR_OK))) != CKR_OK
    ]
    if not markers["CONTROL"]:
        xfail_as(
            "not_operational",
            label=label,
            operation="C_DigestFinal",
            mechanism="CKM_SHA256",
            actual=refused[0] if refused else None,
            summary=(
                f"{label}: a digest in several parts is not right without a cancel either, "
                "so the effect of the cancel is unproven"
            ),
        )
    if refused and is_refusal_without_a_reason(refused[0]):
        classify_negative_rv(refused[0], (), label=label, operation="C_DigestUpdate")
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label=label,
        operation="C_SessionCancel",
        actual=refused[0] if refused else None,
        summary=f"{label}: {wrong}"
        + (f" ({ckr_name(refused[0])})" if refused else " (wrong hash)"),
    )


@pytest.mark.needs_function("C_SessionCancel")
class TestSessionCancel:
    """C_SessionCancel (v3.0+) cancels active cryptographic operations.

    C_SessionCancel is a PKCS#11 v3.0 extension that terminates the active
    operations selected by its flags (CK_MECHANISM_INFO bits); with no
    flags set the session state is not modified.

    Source: PKCS#11 v3.0 Sec. 5.6.5  C_SessionCancel
    """

    def test_cancel_with_no_active_operation(self, p11_raw_session: Any) -> None:
        """C_SessionCancel with no active operation returns CKR_OK.

        The PKCS#11 v3.0 spec states that C_SessionCancel with flags=0
        modifies nothing.  When no operation is in progress,
        a conformant module must still return CKR_OK.

        Source: PKCS#11 v3.0 Sec. 5.6.5 - no CKR error defined for the case
        where no operation is active; the call is a no-op that returns CKR_OK.
        """
        rs = p11_raw_session
        if "C_SessionCancel" not in rs.raw.available_function_names():
            pytest.skip(
                "C_SessionCancel not in module function list - not available on this module"
            )
        rv = rs.raw.C_SessionCancel(rs.sh, 0)
        _handle_cancel_rv(rv, "C_SessionCancel")
        # CKR_OK means success.

    def test_cancel_leaves_session_usable(self, p11_raw_session: Any) -> None:
        """After C_SessionCancel the session can be used for a new operation.

        A digest that has got data is cancelled, and the next one is the hash of its own data.
        Without SHA-256 only a cancel on an idle session is left.
        """
        rs = p11_raw_session
        if "C_SessionCancel" not in rs.raw.available_function_names():
            pytest.skip(
                "C_SessionCancel not in module function list - not available on this module"
            )
        if not rs.has_mechanism("SHA256"):
            _handle_cancel_rv(rs.raw.C_SessionCancel(rs.sh, 0), "C_SessionCancel")
            return
        dropped, data = to_ubyte_buf(b"dropped"), b"pkcs11-cancel-test"
        rv = rs.raw.C_DigestInit(rs.sh, mech_simple(CKM_SHA256).byref())
        expect_rv(rv, CKR_OK, operation="C_DigestInit")
        rv = rs.raw.C_DigestUpdate(rs.sh, dropped, len(dropped))
        expect_rv(rv, CKR_OK, operation="C_DigestUpdate")
        rv = rs.raw.C_SessionCancel(rs.sh, int(CKF_DIGEST))
        if rv != CKR_OK:  # the digest may go on, so it is ended for the tests that follow
            _end_digest(rs)
        _skip_if_not_cancellable(rv)
        _handle_cancel_rv(rv, "C_SessionCancel")
        try:
            digest = digest_single(rs.raw, rs.sh, CKM_SHA256, data)
        except CkrAssertionError as exc:
            if exc.rv != CKR_OPERATION_ACTIVE:
                raise
            _end_digest(rs)
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=True,
                label="C_SessionCancel(CKF_DIGEST) returned CKR_OK but the digest is still active",
            )
            raise
        assert_correct(
            actual=digest,
            expected=hashlib.sha256(data).digest(),
            label="C_SessionCancel: digest after it",
            operation="C_Digest",
            mechanism="CKM_SHA256",
        )

    def test_cancel_with_flags_zero(self, p11_raw_session: Any) -> None:
        """C_SessionCancel(flags=0) on an idle session returns CKR_OK (fw#125).

        Per spec (v3.0 Sec. 5.6.5) no flags set leaves session state
        unmodified, so on an idle session the call is a no-op returning
        CKR_OK.  This test explicitly passes the value to exercise the
        flags parameter path.
        """
        rs = p11_raw_session
        if "C_SessionCancel" not in rs.raw.available_function_names():
            pytest.skip(
                "C_SessionCancel not in module function list - not available on this module"
            )
        rv = rs.raw.C_SessionCancel(rs.sh, 0)
        _handle_cancel_rv(rv, "C_SessionCancel")

    def test_cancel_digest_flag_after_digest_init_subprocess(
        self,
        p11_config: Any,
    ) -> None:
        """C_SessionCancel(CKF_DIGEST) ends an active digest and leaves nothing of it (fw#125).

        A digest gets data and is cancelled with the CK_MECHANISM_INFO digest bit. More data
        must then be refused, and a new digest must be the hash of its own data only. The
        subprocess isolates us from potential module state corruption.

        Source: PKCS#11 v3.0 Sec. 5.6.5 - flags selects mechanism-info
        operation bits to cancel; after C_SessionCancel, the session may
        be used for new operations without a C_Finalize/C_Initialize cycle.
        """
        label = "C_SessionCancel(CKF_DIGEST)"
        markers = _cancel_probe_markers(p11_config, cancel_flags=int(CKF_DIGEST))
        cancel_rv = markers["CANCEL"]
        _skip_if_not_cancellable(cancel_rv)  # the probe ends there
        if cancel_rv != CKR_OK:
            _handle_cancel_rv(cancel_rv, "C_SessionCancel:digest-flag")
        assert "UPDATE" in markers, f"Expected an UPDATE marker, got: {markers!r}"
        redigest_rv = markers.get("REDIGEST", int(CKR_OK))
        if markers["UPDATE"] == CKR_OK or redigest_rv == CKR_OPERATION_ACTIVE:
            # An active digest contradicts the cancel: it survived a call that claimed CKR_OK.
            seen = (
                "C_DigestUpdate still worked"
                if markers["UPDATE"] == CKR_OK
                else "second C_DigestInit -> CKR_OPERATION_ACTIVE"
            )
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=True,
                label=f"{label} returned CKR_OK but did not cancel the active digest ({seen})",
            )
        if redigest_rv != CKR_OK:
            # The fresh init failed on its own (e.g. CKR_DEVICE_ERROR, legal
            # per §5.12.1). Preserve the init error without inferring
            # old-digest survival (codex #131).
            if not is_standard_ckr(redigest_rv) and not is_vendor_defined_ckr(redigest_rv):
                classify_negative_rv(
                    redigest_rv,
                    (),
                    label=f"{label} fresh re-init",
                    kind="lifecycle",
                )
            xfail_as(
                "not_operational",
                label=f"{label} fresh re-init",
                operation="C_DigestInit",
                actual=redigest_rv,
                summary=(
                    f"{label} returned CKR_OK but the fresh "
                    f"C_DigestInit failed ({ckr_name(redigest_rv)}); cancel outcome "
                    "unproven -- fresh-init error, not proof the digest survived"
                ),
            )
        _judge_digest_after_cancel(
            {tag: rv for tag, rv in markers.items() if tag != "UPDATE"},
            f"{label}: the next digest",
            "after CKR_OK the next digest is not the hash of its own data",
        )
        classify_negative_rv(
            markers["UPDATE"],
            (CKR_OPERATION_NOT_INITIALIZED,),
            label=f"{label}: C_DigestUpdate after it",
            operation="C_DigestUpdate",
            mechanism="CKM_SHA256",
        )

    def test_cancel_flags_zero_leaves_digest_active_subprocess(
        self,
        p11_config: Any,
    ) -> None:
        """C_SessionCancel(flags=0) leaves an active digest as it is (fw#125).

        A digest gets data, C_SessionCancel is called with no flags, and the digest gets the
        rest. Its result must be the hash of all the data. A module that ended or changed the
        digest modified session state that it was told to leave alone. A second C_DigestInit
        is no proof: a module may let it replace an active digest, cancel or not. The
        subprocess isolates us from potential module state corruption.

        Source: PKCS#11 v3.0 Sec. 5.6.5 - "If no flags are set, the session
        state will not be modified and CKR_OK will be returned".
        """
        markers = _cancel_probe_markers(p11_config, cancel_flags=0)
        if markers["CANCEL"] != CKR_OK:
            _handle_cancel_rv(markers["CANCEL"], "C_SessionCancel:flags-0")
        _judge_digest_after_cancel(
            markers,
            "C_SessionCancel(flags=0) during a digest",
            "it returned CKR_OK but ended or changed the active digest",
        )


@pytest.mark.needs_function("C_LoginUser")
class TestLoginUserWithNameRecipe:
    """Tests exercising the login_user_with_name() bootstrap recipe."""

    @pytest.mark.destructive  # one more try on a module that counts an empty user name
    def test_login_user_with_name_empty_username(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """login_user_with_name with empty username behaves like C_Login.

        Observed deviation: some modules return CKR_OPERATION_NOT_INITIALIZED when
        C_LoginUser is called on an already-logged-in session, instead of
        CKR_USER_ALREADY_LOGGED_IN or CKR_OK.
        """
        rs = p11_raw_session
        if not hasattr(rs.raw, "C_LoginUser"):
            pytest.skip("C_LoginUser not available (v2.40 module)")
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            rv = _EMPTY_NAME_REFUSED
            if rv is None:
                try:
                    login_user_with_name(rs.raw, rs.sh, CKU_USER, pin)
                    require_state(rs, rs.sh, USER_STATES, label="C_LoginUser: login state")
                    logout_quietly(rs.raw, rs.sh)
                    return
                except CkrAssertionError as exc:
                    rv = exc.rv
                    _remember_empty_name_refusal(rv)
            _judge_login_user(rs, rv, rs.sh, "C_LoginUser", named=False)

    @pytest.mark.destructive
    def test_login_user_with_name_nonempty_username(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """login_user_with_name with non-empty username.

        Most current PKCS#11 providers ignore the username field.
        This test is future-ready for modules that support named users.
        """
        rs = p11_raw_session
        if not hasattr(rs.raw, "C_LoginUser"):
            pytest.skip("C_LoginUser not available (v2.40 module)")
        pin = _pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")
        guard_user_lockout(rs, p11_config, require_pristine=True)
        with logged_out(rs, pin):
            try:
                login_user_with_name(rs.raw, rs.sh, CKU_USER, pin, username=b"testuser")
                require_state(rs, rs.sh, USER_STATES, label="C_LoginUser: login state")
                logout_quietly(rs.raw, rs.sh)
            except CkrAssertionError as exc:
                _judge_login_user(rs, exc.rv, rs.sh, "C_LoginUser:recipe-named", named=True)
