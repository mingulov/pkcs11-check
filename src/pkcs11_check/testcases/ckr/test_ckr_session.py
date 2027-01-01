"""CKR compliance tests for session management functions.

Covers C_OpenSession, C_CloseSession, C_Login, C_Logout.

Source: PKCS#11 v3.2-5.6.8.
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.bootstrap import close_session_quietly, usual_flags
from pkcs11_check.raw.bootstrap import open_session as _raw_open_session
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CK_NOTIFY,
    CK_SESSION_INFO,
    CK_ULONG,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_SESSION_COUNT,
    CKR_SESSION_PARALLEL_NOT_SUPPORTED,
    CKR_SESSION_READ_WRITE_SO_EXISTS,
    CKR_SLOT_ID_INVALID,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import (
    check_session_count_refusal,
    further_or_own_session,
)
from pkcs11_check.testcases._login_state import (
    judge_second_login,
    judge_wrong_pin,
    log_out,
    logged_out,
    skip_at_pin_reader,
)
from pkcs11_check.testcases._so_login import guard_user_lockout, so_session
from pkcs11_check.testcases._subprocess_preamble import pin_from_config, wrong_pin_like
from pkcs11_check.testcases._wrong_refusal import judge_refused_call
from pkcs11_check.testcases.conftest import (
    is_known_error,
)

pytestmark = pytest.mark.access


def open_session(raw: Any, slot_id: int, flags: int) -> int:
    """Open an extra session required by session-error tests."""
    try:
        return _raw_open_session(raw, slot_id, flags)
    except AssertionError as exc:
        if is_known_error(exc, (CKR_SESSION_COUNT,)):
            check_session_count_refusal(raw, slot_id, flags=flags)
            pytest.skip(
                "Cannot open additional session required by session-error test: "
                f"{ckr_name(int(CKR_SESSION_COUNT))}"
            )
        raise


def _opened(rs: Any, session: int) -> str:
    """`Look` for a session that a refused C_OpenSession opened."""
    if not session or rs.raw.C_GetSessionInfo(session, ctypes.byref(CK_SESSION_INFO())) != CKR_OK:
        return ""  # nothing, or some other number
    close_session_quietly(rs.raw, session)
    return "the session exists"


def _ask_for_session(rs: Any, flags: int) -> tuple[int, int]:
    """The answer of C_OpenSession, and the handle that it gave."""
    session = CK_ULONG(0)
    rv = rs.raw.C_OpenSession(rs.slot_id, int(flags), None, CK_NOTIFY(), ctypes.byref(session))
    return int(rv), int(session.value)


def _require_further_session(rs: Any, flags: int) -> None:
    """The same call without the mistake works, so a refusal is about the mistake."""
    close_session_quietly(rs.raw, open_session(rs.raw, rs.slot_id, flags))


class TestOpenSessionErrors:
    """Error conditions for C_OpenSession (Sec.5.6.1)."""

    def test_invalid_slot_id(self, p11_raw_session: Any) -> None:
        """C_OpenSession with invalid slot -> CKR_SLOT_ID_INVALID."""
        rs = p11_raw_session
        bad_slot = 0xDEADBEEF
        sh = CK_ULONG(0)
        rv = rs.raw.C_OpenSession(
            bad_slot,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION),
            None,
            CK_NOTIFY(),
            ctypes.byref(sh),
        )
        if rv == CKR_SESSION_COUNT:
            pytest.skip(
                "Cannot open additional session required by invalid-slot test: "
                f"{ckr_name(int(CKR_SESSION_COUNT))}"
            )
        judge_refused_call(
            rv,
            (CKR_SLOT_ID_INVALID,),
            label="C_OpenSession with an invalid slot",
            function="C_OpenSession",
            happened=lambda: _opened(rs, sh.value),
        )

    def test_without_the_serial_flag(self, p11_raw_session: Any) -> None:
        """v3.2, 5.6.1: "the CKF_SERIAL_SESSION bit MUST always be set; if a call to C_OpenSession
        does not have this bit set, the call should return unsuccessfully with the error code
        CKR_SESSION_PARALLEL_NOT_SUPPORTED". A session all the same harms nobody."""
        rs = p11_raw_session
        function, label = "C_OpenSession", "C_OpenSession without CKF_SERIAL_SESSION"
        flags = usual_flags(rs.slot_id)
        _require_further_session(rs, flags)
        rv, session = _ask_for_session(rs, flags & ~CKF_SERIAL_SESSION)
        if rv == CKR_OK:
            close_session_quietly(rs.raw, session)
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label=label,
                operation=function,
                inherit_mechanism=False,
                expected=CKR_SESSION_PARALLEL_NOT_SUPPORTED,
                actual=rv,
                summary=f"{label} returned CKR_OK",
            )
        judge_refused_call(
            rv,
            (CKR_SESSION_PARALLEL_NOT_SUPPORTED,),
            label=label,
            function=function,
            happened=lambda: _opened(rs, session),
        )

    @pytest.mark.destructive
    def test_read_only_beside_the_security_officer(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """v3.2, 5.6.1: with an R/W SO session, "any attempt to open a R/O session with the token
        fails with error code CKR_SESSION_READ_WRITE_SO_EXISTS"."""
        rs = p11_raw_session
        _require_further_session(rs, CKF_SERIAL_SESSION)
        with so_session(rs, p11_config):
            rv, session = _ask_for_session(rs, CKF_SERIAL_SESSION)
            if rv == CKR_OK:
                close_session_quietly(rs.raw, session)
            judge_refused_call(
                rv,
                (CKR_SESSION_READ_WRITE_SO_EXISTS,),
                label="C_OpenSession for a read-only session while the SO is logged in",
                function="C_OpenSession",
                happened=lambda: _opened(rs, session),
            )


class TestLoginErrors:
    """Error conditions for C_Login (Sec.5.6.7)."""

    def test_wrong_pin(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Wrong PIN -> CKR_PIN_INCORRECT.

        The only wrong try of a default run. It needs a configured PIN, so that a good
        login follows, and a token whose flags show no earlier try after a good login.
        """
        rs = p11_raw_session
        pin = pin_from_config(p11_config)
        if pin is None:
            pytest.skip("No PIN configured: no good login would follow the wrong one")
        skip_at_pin_reader(rs)
        # A further session where the token has one; login state is shared anyway.
        with further_or_own_session(
            rs, opener=_raw_open_session, closer=close_session_quietly
        ) as sh:
            guard_user_lockout(rs, p11_config, require_pristine=True)
            wrong_pin = wrong_pin_like(pin)
            pin_buf = (ctypes.c_ubyte * len(wrong_pin))(*wrong_pin)
            # With the user logged in, the module refuses before it looks at the PIN.
            with logged_out(rs, pin.encode("utf-8")):
                rv = rs.raw.C_Login(sh, CKU_USER, pin_buf, len(wrong_pin))
                # CKR_OK means that the module accepted a wrong PIN -> fail;
                # a non-spec reject code -> xfail; CKR_PIN_INCORRECT -> pass.
                judge_wrong_pin(rs, rv, (CKR_PIN_INCORRECT,), label="C_Login with a wrong PIN")

    def test_already_logged_in(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Double login -> CKR_USER_ALREADY_LOGGED_IN, and the login stays.

        PKCS#11 v3.2: CKR_USER_ALREADY_LOGGED_IN "indicates that the specified user
        cannot be logged into the session, because it is already logged into the
        session". CKR_USER_ANOTHER_ALREADY_LOGGED_IN names another user.
        """
        rs = p11_raw_session
        pin = pin_from_config(p11_config)
        if pin is None:
            pytest.skip("No PIN configured")
        # Already logged in via fixture; try to login again
        pin_bytes = pin.encode("utf-8")
        pin_buf = (ctypes.c_ubyte * len(pin_bytes))(*pin_bytes)
        rv = rs.raw.C_Login(rs.sh, CKU_USER, pin_buf, len(pin_bytes))
        judge_second_login(
            rs, rv, CKR_USER_ALREADY_LOGGED_IN, sh=rs.sh, label="second C_Login(USER)"
        )


@pytest.mark.login_state
class TestLogoutErrors:
    """Error conditions for C_Logout (Sec.5.6.8)."""

    def test_logout_when_not_logged_in(self, p11_raw_session: Any) -> None:
        """Logout without login -> CKR_USER_NOT_LOGGED_IN."""
        rs = p11_raw_session
        # Open a fresh R/O session without login
        sh = open_session(
            rs.raw,
            rs.slot_id,
            CKF_SERIAL_SESSION,  # R/O, no RW flag
        )
        try:
            # F-005: login state is token-wide and the fixture may already
            # have logged in, so establish the logged-out state first with a
            # settling logout (OK = was logged in, now out; NOT_LOGGED_IN =
            # already out). Safe: this fixture is function-scoped and its
            # teardown logout tolerates the logged-out state.
            log_out(rs, sh)
            rv = rs.raw.C_Logout(sh)
            if rv == CKR_USER_NOT_LOGGED_IN:
                return
            # Any other clean code (including CKR_OK: some modules do not
            # error on logout without login) is a recorded deviation --
            # never a silent pass, never a provider-bug fail.
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label="C_Logout without login",
                expected=int(CKR_USER_NOT_LOGGED_IN),
                actual=int(rv),
                summary=(f"C_Logout without login returned {ckr_name(rv)} (tolerated deviation)"),
            )
        finally:
            close_session_quietly(rs.raw, sh)
