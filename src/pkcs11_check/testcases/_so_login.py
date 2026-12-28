"""SO (Security Officer) login helpers: PIN resolution, lockout safety, session dance.

Design: ws docs/superpowers/specs/2026-07-17-so-login-cka-trusted-design.md (roadmap #11).

Lockout policy (two-tier):

- No SO login is sent without a configured SO PIN (--p11-so-pin /
  P11TEST_SO_PIN): the user PIN is never tried as SO PIN, a wrong try can lock
  the SO PIN for good.
- ANY SO login attempt is refused (skip) when CKF_SO_PIN_FINAL_TRY or
  CKF_SO_PIN_LOCKED is set in CK_TOKEN_INFO.flags, or
  CKF_PROTECTED_AUTHENTICATION_PATH: somebody would have to enter the PIN at the token.
  It is also refused if C_GetTokenInfo does not give the flags.
- ``require_pristine=True`` (deliberate wrong-PIN probes) also refuses on
  CKF_SO_PIN_COUNT_LOW.
- After one CKR_PIN_INCORRECT the failure is cached for the rest of this
  subprocess, so a wrong PIN is attempted at most once per isolated test file
  (each wrong attempt burns one SO retry-counter step on a real token).

The SO PIN value itself never appears in any message (PIN-handling rule).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, logout_quietly
from pkcs11_check.raw.bootstrap import open_session as raw_open_session
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CK_UTF8CHAR,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_SO_PIN_COUNT_LOW,
    CKF_SO_PIN_FINAL_TRY,
    CKF_SO_PIN_LOCKED,
    CKF_USER_PIN_COUNT_LOW,
    CKF_USER_PIN_FINAL_TRY,
    CKF_USER_PIN_LOCKED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_COUNT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import check_session_count_refusal
from pkcs11_check.testcases._login_state import log_out
from pkcs11_check.testcases._subprocess_preamble import pin_from_config

# Per-subprocess cache: once the resolved SO PIN was rejected with
# CKR_PIN_INCORRECT, no further SO login is attempted in this process.
_SO_PIN_REJECTED = False

#: Errors of the device or the library: they are no answer to the question.
NO_SO_PIN = (
    "No SO PIN configured (P11TEST_SO_PIN or --so-pin); the user PIN is not tried as SO PIN, "
    "a wrong try can lock the SO PIN"
)


def resolve_so_pin(p11_config: Any) -> tuple[bytes | None, bool]:
    """Resolve the SO PIN as ``(pin_bytes, explicit)``; ``(None, False)`` when not configured.

    There is no guess: an SO PIN that is not configured is not sent. An empty one means
    "not configured", as for the user PIN.
    """
    so_pin = getattr(p11_config, "so_pin", None)
    if so_pin is None:
        return None, False
    value = so_pin.get_secret_value() if hasattr(so_pin, "get_secret_value") else str(so_pin)
    return (value.encode("utf-8"), True) if value else (None, False)


def _judge_token_info(rv: int) -> None:
    """Fail if C_GetTokenInfo, whose flags show the tries left for a PIN, returned no CK_RV."""
    if is_undefined_ckr(rv):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label="C_GetTokenInfo before a login",
            operation="C_GetTokenInfo",
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary=f"C_GetTokenInfo returned the undefined code {ckr_name(rv)}",
        )


def flags_before_a_pin(raw: Any, slot_id: int) -> int:
    """The flags of the token, which show the tries left for a PIN.

    If they cannot be read, a wrong PIN could be the last try. So the test ends here, before it
    sends one, and a failure of C_GetTokenInfo is recorded.
    """
    info = CK_TOKEN_INFO()
    rv = raw.C_GetTokenInfo(slot_id, byref(info))
    _judge_token_info(rv)
    if rv == CKR_OK:
        return int(info.flags)
    end_without_flags(rv)


def end_without_flags(rv: int) -> NoReturn:
    """C_GetTokenInfo returned ``rv`` before a PIN, so the test sends none and ends."""
    unknown = "the tries left are not known, so no PIN is sent"
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"C_GetTokenInfo is not supported: {unknown}")
    xfail_as(
        "not_operational",
        label="C_GetTokenInfo before a PIN",
        operation="C_GetTokenInfo",
        mechanism=None,
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=rv,
        summary=f"C_GetTokenInfo returned {ckr_name(rv)}: {unknown}",
    )


def guard_so_lockout(
    raw: Any, slot_id: int, *, explicit: bool, require_pristine: bool = False
) -> None:
    """Refuse (skip) an SO login attempt that risks walking the token to SO lockout."""
    if _SO_PIN_REJECTED:
        pytest.skip(
            "SO PIN already rejected once in this process (CKR_PIN_INCORRECT); "
            "not retrying (lockout safety)"
        )
    flags = flags_before_a_pin(raw, slot_id)
    if flags & CKF_PROTECTED_AUTHENTICATION_PATH:
        pytest.skip("the token takes the SO PIN at its own reader")
    if flags & CKF_SO_PIN_LOCKED:
        pytest.skip("SO PIN is locked (CKF_SO_PIN_LOCKED); refusing any SO login attempt")
    if flags & CKF_SO_PIN_FINAL_TRY:
        pytest.skip(
            "SO PIN retry counter at final try (CKF_SO_PIN_FINAL_TRY); "
            "refusing any SO login attempt"
        )
    if flags & CKF_SO_PIN_COUNT_LOW and (require_pristine or not explicit):
        pytest.skip("SO PIN retry counter low (CKF_SO_PIN_COUNT_LOW); refusing to spend an attempt")


def guard_user_lockout(rs: Any, p11_config: Any, *, require_pristine: bool = False) -> None:
    """Skip a deliberate wrong user PIN that would lock the PIN, or meets a locked one.

    ``require_pristine``: also skip on CKF_USER_PIN_COUNT_LOW. After a good login, which
    the caller has done, it says that the token did not reset the counter.

    A locked PIN is proven with the right one, which costs no try: if that logs in, the
    token claims something that is not true, and this must not hide what a wrong PIN does.

    If the flags cannot be read, no try is spent.
    """

    before = flags_before_a_pin(rs.raw, rs.slot_id)
    if before & CKF_USER_PIN_LOCKED:
        pin = pin_from_config(p11_config)
        if pin is None:
            pytest.skip("the user PIN is locked")
        rs.raw.C_Logout(rs.sh)
        try:
            login_user(rs.raw, rs.sh, CKU_USER, pin.encode("utf-8"))
        except CkrAssertionError as exc:
            if exc.rv not in (CKR_PIN_LOCKED, CKR_USER_ALREADY_LOGGED_IN):
                raise
            pytest.skip(f"the user PIN is locked: the right one gets {ckr_name(exc.rv)}")
        before = flags_before_a_pin(rs.raw, rs.slot_id)
        if before & CKF_USER_PIN_LOCKED:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="CKF_USER_PIN_LOCKED",
                operation="C_GetTokenInfo",
                mechanism=None,
                inherit_mechanism=False,
                summary="C_GetTokenInfo reports CKF_USER_PIN_LOCKED before and after a login "
                "with the user PIN that returned CKR_OK",
            )
    if before & CKF_USER_PIN_FINAL_TRY:
        pytest.skip("the user PIN has one try left; not spending it on a wrong PIN")
    if require_pristine and before & CKF_USER_PIN_COUNT_LOW:
        pytest.skip(
            "CKF_USER_PIN_COUNT_LOW is set after a good login: the token did not reset its "
            "counter; not spending a try"
        )


def note_so_pin_refused() -> None:
    """A probe got a refusal of the configured SO PIN: this process does not send it again."""
    global _SO_PIN_REJECTED
    _SO_PIN_REJECTED = True


def so_pin_refused() -> bool:
    return _SO_PIN_REJECTED


def skip_if_so_pin_rejected(rv: int, *, explicit: bool) -> None:
    """On CKR_PIN_INCORRECT: cache the rejection process-wide, then skip."""
    global _SO_PIN_REJECTED
    if rv == CKR_PIN_INCORRECT:
        _SO_PIN_REJECTED = True
        if explicit:
            pytest.skip(
                "configured SO PIN rejected (CKR_PIN_INCORRECT); "
                "check --p11-so-pin / P11TEST_SO_PIN"
            )
        pytest.skip("SO PIN differs from user PIN on this module")


def _session_of_the_test(rs: Any, *, rw: bool) -> int:
    """The session of the test, for an SO login where the token has no other; or skip."""
    sh = getattr(rs, "sh", None)
    info = CK_SESSION_INFO()
    if (
        rw
        and sh is not None
        and rs.raw.C_GetSessionInfo(sh, byref(info)) == CKR_OK
        and info.flags & CKF_RW_SESSION
    ):
        return int(sh)
    pytest.skip("no further session for the security officer login")


def xfail_without_officer(rv: int | None) -> None:
    """Expected failure if the answer to an SO login says that the token has no such user."""
    if rv == CKR_USER_TYPE_INVALID:
        xfail_as(
            "not_operational",
            label="security officer login",
            operation="C_Login",
            actual=rv,
            mechanism=None,
            inherit_mechanism=False,
        )


@contextmanager
def so_session(rs: Any, p11_config: Any, *, rw: bool = True) -> Iterator[int]:
    """Open a session and authenticate as CKU_SO; logout + close on exit.

    Where the token has no further session, the read/write session of the test (``rs.sh``)
    serves: it is logged out first and after the block, as the user is in any case, and it
    is not closed.

    Skips (never fails) on: no PIN configured, no session that can serve, lockout gate, SO PIN
    rejected (cached process-wide), another user already logged in. A token with no
    SO user (CKR_USER_TYPE_INVALID) xfails. Any other non-OK C_Login CK_RV is a
    real finding and propagates via expect_rv.
    """
    pin_bytes, explicit = resolve_so_pin(p11_config)
    if pin_bytes is None:
        pytest.skip(NO_SO_PIN)
    guard_so_lockout(rs.raw, rs.slot_id, explicit=explicit)
    flags = CKF_SERIAL_SESSION | (CKF_RW_SESSION if rw else 0)
    # Clear any stale token-level login so C_Login(CKU_SO) starts from a known state.
    own = False
    try:
        pre_sh = raw_open_session(rs.raw, rs.slot_id, flags)
    except CkrAssertionError as exc:
        if exc.rv != CKR_SESSION_COUNT:
            raise
        check_session_count_refusal(rs.raw, rs.slot_id, flags=flags)
        own, sh = True, _session_of_the_test(rs, rw=rw)
        log_out(rs, sh)
    else:
        try:
            log_out(rs, pre_sh)
        finally:
            close_session_quietly(rs.raw, pre_sh)
        sh = raw_open_session(rs.raw, rs.slot_id, flags)
    try:
        pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
        rv = rs.raw.C_Login(sh, CKU_SO, pin_buf, len(pin_bytes))
        skip_if_so_pin_rejected(rv, explicit=explicit)
        if rv in (CKR_USER_ALREADY_LOGGED_IN, CKR_USER_ANOTHER_ALREADY_LOGGED_IN):
            pytest.skip("Another user already logged in on this token")
        xfail_without_officer(rv)
        expect_rv(rv, CKR_OK)
        yield sh
    finally:
        logout_quietly(rs.raw, sh)
        if not own:
            close_session_quietly(rs.raw, sh)
