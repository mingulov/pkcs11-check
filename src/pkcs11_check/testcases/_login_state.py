"""The login state of the token, for the tests that are about a login.

PKCS#11 v3.2: "all sessions an application has with a token have a shared login state". The
session fixtures log the user in, so a test about a login either asks for a second one and
judges the refusal, or logs out first. A token without ``CKF_LOGIN_REQUIRED`` need not keep
track of a login, so an answer that shows that it does not is a skip there, not a finding.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.bootstrap import login_user
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CK_UTF8CHAR,
    CKF_LOGIN_REQUIRED,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_USER_PIN_INITIALIZED,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.raw.without_login import MAY_NEED_A_LOGIN
from pkcs11_check.testcases.conftest import assert_no_module_fault, classify_negative_rv

USER_STATES = (int(CKS_RO_USER_FUNCTIONS), int(CKS_RW_USER_FUNCTIONS))
NEEDS_NO_LOGIN = "the token needs no login (CKF_LOGIN_REQUIRED not set)"


def _token_flags(rs: Any) -> int | None:
    read = getattr(rs.raw, "C_GetTokenInfo", None)
    info = CK_TOKEN_INFO()
    if read is None or read(rs.slot_id, byref(info)) != CKR_OK:
        return None
    return int(info.flags)


def login_required(rs: Any) -> bool:
    flags = _token_flags(rs)
    return flags is None or bool(flags & CKF_LOGIN_REQUIRED)  # unreadable allows nothing


def skip_if_a_login_is_wanted(rs: Any, exc: CkrAssertionError) -> None:
    """Skip if the token wants a login for what a test asked for after a logout.

    The standard leaves that to the token (CKF_LOGIN_REQUIRED), and lists the code even for
    digests and random numbers.
    """
    function = exc.called or exc.operation
    if exc.rv != CKR_USER_NOT_LOGGED_IN or function not in MAY_NEED_A_LOGIN:
        return
    if (_token_flags(rs) or 0) & CKF_LOGIN_REQUIRED:
        pytest.skip(f"the token wants a login for {function}")


def skip_at_pin_reader(rs: Any) -> None:
    """Skip a wrong-PIN test where the user enters the PIN at the token's own reader.

    With CKF_PROTECTED_AUTHENTICATION_PATH the token may ignore the PIN of the call, so
    neither answer says what the module does with a wrong PIN.
    """
    if (_token_flags(rs) or 0) & CKF_PROTECTED_AUTHENTICATION_PATH:
        pytest.skip("the token takes the PIN at its own reader")


def require_state(rs: Any, sh: int, states: tuple[int, ...], *, label: str) -> None:
    """Fail when ``C_GetSessionInfo`` reports a state other than one of ``states``."""
    info = CK_SESSION_INFO()
    expect_rv(rs.raw.C_GetSessionInfo(sh, byref(info)), CKR_OK)
    if int(info.state) not in states:
        if not login_required(rs):
            pytest.skip(f"{NEEDS_NO_LOGIN}: the session state reads {int(info.state)}")
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation="C_GetSessionInfo",
            mechanism=None,
            inherit_mechanism=False,
            expected=f"session state {' or '.join(str(int(state)) for state in states)}",
            actual=f"session state {int(info.state)}",
            summary=f"{label}: the session state reads {int(info.state)}",
        )


def judge_second_login(
    rs: Any, rv: int, expected: int, *, sh: int, label: str, operation: str = "C_Login"
) -> None:
    """Judge a login asked for while the user is logged in; the login must stay."""
    if rv != expected and rv in (CKR_OK, CKR_USER_TYPE_INVALID, CKR_PIN_INCORRECT):
        if not login_required(rs):
            pytest.skip(f"{NEEDS_NO_LOGIN}: {operation} returned {ckr_name(rv)}")
    if rv != CKR_OK:
        require_state(rs, sh, USER_STATES, label=f"{label}: login state afterwards")
    classify_negative_rv(rv, (expected,), label=label, operation=operation)


def judge_wrong_pin(
    rs: Any,
    rv: int,
    expected: tuple[int, ...],
    *,
    label: str,
    user_type: int = CKU_USER,
) -> None:
    """Judge a login with a wrong PIN, asked for while nobody is logged in.

    The caller has a configured PIN. CKF_LOGIN_REQUIRED says whether "some cryptographic
    functions" need a login; it does not allow a login with a PIN that does not match
    (CKR_PIN_INCORRECT). So a token with an initialized user PIN must not accept one, and
    the flag says nothing about the security officer.
    """
    if user_type == CKU_USER and rv in (CKR_OK, CKR_USER_TYPE_INVALID):
        flags = _token_flags(rs)
        has_user_pin = rv == CKR_OK and flags is not None and flags & CKF_USER_PIN_INITIALIZED
        if flags is not None and not flags & CKF_LOGIN_REQUIRED and not has_user_pin:
            pytest.skip(f"{NEEDS_NO_LOGIN}: C_Login returned {ckr_name(rv)}")
    assert_no_module_fault(rv, label)
    classify_negative_rv(rv, expected, label=label, operation="C_Login")


def login_after_logout(rs: Any, sh: int, pin: bytes, *, user_type: int = CKU_USER) -> None:
    """``C_Login`` after a ``C_Logout``: it must log in, not find a login."""
    pin_buf = (CK_UTF8CHAR * len(pin))(*pin)
    rv = rs.raw.C_Login(sh, user_type, pin_buf, len(pin))
    if rv in (CKR_USER_ALREADY_LOGGED_IN, CKR_USER_TYPE_INVALID) and not login_required(rs):
        pytest.skip(f"{NEEDS_NO_LOGIN}: C_Login returned {ckr_name(rv)}")
    if rv == CKR_USER_ALREADY_LOGGED_IN:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="C_Login after C_Logout",
            operation="C_Login",
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary="C_Logout returned CKR_OK, but the next C_Login finds the user logged in",
        )
    expect_rv(rv, CKR_OK)


def logout_after_login(rs: Any, sh: int) -> None:
    """``C_Logout`` after a ``C_Login`` that returned CKR_OK: there is a login to end."""
    rv = rs.raw.C_Logout(sh)
    if rv == CKR_USER_NOT_LOGGED_IN and not login_required(rs):
        pytest.skip(f"{NEEDS_NO_LOGIN}: C_Logout returned {ckr_name(rv)}")
    expect_rv(rv, CKR_OK)


@contextmanager
def logged_out(rs: Any, pin: bytes | None, *, sh: int | None = None) -> Iterator[None]:
    """Nobody is logged in during the block; the user is again afterwards, also after a failure.

    A C_Logout that the module refuses is judged here. Logging the user in again also
    resets the user's retry counter that a wrong user PIN in the block may have moved; it
    does not reset the security officer's (see ``officer_login_after``).
    """
    session = rs.sh if sh is None else sh
    rv = rs.raw.C_Logout(session)
    if rv != CKR_USER_NOT_LOGGED_IN:
        classify_negative_rv(rv, (CKR_OK,), label="C_Logout", allow_ok=True, operation="C_Logout")
    try:
        yield
    finally:
        if pin is not None:
            primary = sys.exception()
            try:
                rs.raw.C_Logout(session)  # whatever the block logged in
                login_user(rs.raw, session, CKU_USER, pin)
            except AssertionError as exc:
                if primary is None:
                    raise
                primary.add_note(f"logging the user in again also failed: {exc}")


@contextmanager
def officer_login_after(rs: Any, sh: int, so_pin: bytes) -> Iterator[None]:
    """A good SO login follows the block, also after a failure; only it resets the SO counter.

    Use inside ``logged_out``: ``sh`` must be a read/write session with nobody logged in.
    """
    try:
        yield
    finally:
        primary = sys.exception()
        try:
            rs.raw.C_Logout(sh)  # whatever the block logged in
            pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
            rv = rs.raw.C_Login(sh, CKU_SO, pin_buf, len(so_pin))
            if rv != CKR_USER_TYPE_INVALID:  # a token without an SO has no counter to reset
                expect_rv(rv, CKR_OK)
                rs.raw.C_Logout(sh)
        except AssertionError as exc:
            if primary is None:
                raise
            primary.add_note(f"the SO login after the wrong SO PIN also failed: {exc}")
