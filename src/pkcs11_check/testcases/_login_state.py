"""The login state of the token, for the tests that are about a login.

PKCS#11 v3.2: "all sessions an application has with a token have a shared login state". The
session fixtures log the user in, so a test about a login either asks for a second one and
judges the refusal, or logs out first. A token without ``CKF_LOGIN_REQUIRED`` need not keep
track of a login, so an answer that shows that it does not is a skip there, not a finding.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from ctypes import byref
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, record_as, xfail_as
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    login_user,
    logout_quietly,
    open_session,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CK_UTF8CHAR,
    CKF_LOGIN_REQUIRED,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_USER_PIN_INITIALIZED,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.raw.without_login import random_never_worked
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._side_question import note_fault
from pkcs11_check.testcases.conftest import (
    assert_no_module_fault,
    classify_negative_rv,
    fail_for_a_vendor_code,
)
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

USER_STATES = (int(CKS_RO_USER_FUNCTIONS), int(CKS_RW_USER_FUNCTIONS))
PUBLIC_STATES = (int(CKS_RO_PUBLIC_SESSION), int(CKS_RW_PUBLIC_SESSION))
NEEDS_NO_LOGIN = "the token needs no login (CKF_LOGIN_REQUIRED not set)"


def _token_flags(rs: Any) -> int | None:
    read = getattr(rs.raw, "C_GetTokenInfo", None)
    info = CK_TOKEN_INFO()
    if read is None:
        return None
    if (rv := int(read(rs.slot_id, byref(info)))) != CKR_OK:
        note_fault(rv, "C_GetTokenInfo", "whether the token needs a login")
        return None
    return int(info.flags)


def login_required(rs: Any) -> bool:
    flags = _token_flags(rs)
    return flags is None or bool(flags & CKF_LOGIN_REQUIRED)  # unreadable allows nothing


def skip_if_open_to_all(rs: Any, what: str) -> None:
    """Skip after a public session did ``what``, if the token needs no login.

    Only a token that sets CKF_LOGIN_REQUIRED says that a session without a login has fewer
    rights. Call this where the test would otherwise fail, so that a token without the flag
    that does protect its private objects still passes.
    """
    if not login_required(rs):
        pytest.skip(f"{NEEDS_NO_LOGIN}: {what}")


def log_out(rs: Any, sh: int) -> None:
    """End the login, for a test of what a session without a login sees or may do.

    A refused C_Logout ends the test here, with the common verdict: the user is still logged
    in, so nothing that follows is about a public session. It is no error if nobody was logged
    in. Where the test is not about that, call ``C_Logout`` itself for the cleanup.
    """
    judge_logout(rs, sh, int(rs.raw.C_Logout(sh)))


def judge_logout(rs: Any, sh: int, rv: int) -> None:
    """Judge ``rv`` of C_Logout. If it says that nobody is logged in, ``sh`` must agree.

    All sessions share the login state, so ``sh`` may be another one than that of the call. A
    module that does not tell the state is judged by the tests of C_GetSessionInfo.
    """
    if rv != CKR_USER_NOT_LOGGED_IN:
        expect_rv(rv, CKR_OK, operation="C_Logout")
    read = getattr(rs.raw, "C_GetSessionInfo", None)
    info = CK_SESSION_INFO()
    if read is None:
        return
    if (told := int(read(sh, byref(info)))) != CKR_OK:
        note_fault(told, "C_GetSessionInfo", "for the state after a logout")
        return
    if int(info.state) in PUBLIC_STATES:
        return
    if not login_required(rs):
        return  # such a token may read as logged in at any time
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label="login state after C_Logout",
        operation="C_Logout",
        mechanism=None,
        inherit_mechanism=False,
        expected="a public session",
        actual=f"session state {int(info.state)}",
        summary=f"C_Logout returned {ckr_name(rv)} and the login is still in place: the session "
        f"state reads {int(info.state)}",
    )


def skip_if_random_wants_a_login(rs: Any, rv: int, p11_config: Any) -> None:
    """Skip if the token gives nobody random numbers without a login.

    The standard leaves that to the token (CKF_LOGIN_REQUIRED), and lists the code for
    C_GenerateRandom. ``rv`` is what a session got after a logout. Every other session without
    a login must get the same: a new one, one in a process where nobody was ever logged in,
    and those of the other tests. Otherwise it is the logout that broke something.
    """
    if rv != CKR_USER_NOT_LOGGED_IN or not (_token_flags(rs) or 0) & CKF_LOGIN_REQUIRED:
        return
    fresh = open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
    try:
        again = rs.raw.C_GenerateRandom(fresh, (CK_BYTE * 4)(), 4)
        same = again == rv and random_never_worked(fresh)
    finally:
        close_session_quietly(rs.raw, fresh)
    if not same:
        return
    context = "C_GenerateRandom where nobody was logged in"
    result = run_probe(
        "random_length",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "which": "generate",
            "length": 4,
        },
        pin=None,
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=context,
        observation=result.observation,
    )
    if f"GENRAND_RV:0x{rv:08x}" in result.stdout.splitlines():
        pytest.skip("the token wants a login for C_GenerateRandom")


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
    if expected == CKR_USER_ALREADY_LOGGED_IN:
        fail_for_a_vendor_code(rv, expected, label=label, operation=operation)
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
    assert_no_module_fault(rv, label, of_bad_request=True)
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
    expect_rv(rv, CKR_OK, operation="C_Logout")


@contextmanager
def logged_out(rs: Any, pin: bytes | None, *, sh: int | None = None) -> Iterator[None]:
    """Nobody is logged in during the block; the user is again afterwards, also after a failure.

    A C_Logout that the module refuses is judged here. Logging the user in again also
    resets the user's retry counter that a wrong user PIN in the block may have moved; it
    does not reset the security officer's (see ``officer_login_after``).
    """
    session = rs.sh if sh is None else sh
    log_out(rs, session)
    try:
        yield
    finally:
        if pin is not None:
            primary = sys.exception()
            try:
                logout_quietly(rs.raw, session)  # whatever the block logged in
                login_user(rs.raw, session, CKU_USER, pin)
            except AssertionError as exc:
                if primary is None:
                    raise
                primary.add_note(f"logging the user in again also failed: {exc}")


def fail_if_private_without_login(rs: Any, found: Sequence[int]) -> None:
    """Fail if a search while nobody was logged in ``found`` private objects."""
    if not found:
        return
    skip_if_open_to_all(rs, "a search without a login finds private objects")
    fail_as(
        "self_contradiction",
        kind="policy",
        label="private object in a public session",
        operation="C_FindObjects",
        inherit_mechanism=False,
        expected="no private object",
        actual=f"{len(found)} object(s)",
        summary="a search without a login found an object with CKA_PRIVATE=CK_TRUE",
    )


def note_if_a_pin_protects_nothing(rs: Any, found: Sequence[int]) -> None:
    """Record that a token with a user PIN showed private objects to a session without a login.

    ``fail_if_private_without_login`` makes such a test a skip if CKF_LOGIN_REQUIRED is not set.
    The PIN says that somebody meant to protect something, so one test leaves a note.
    """
    flags = _token_flags(rs)
    if not found or flags is None or flags & CKF_LOGIN_REQUIRED:
        return
    if flags & CKF_USER_PIN_INITIALIZED:
        record_as(
            "honest_deviation",
            kind="policy",
            label="a user PIN without CKF_LOGIN_REQUIRED",
            operation="C_FindObjects",
            inherit_mechanism=False,
            expected="CKF_LOGIN_REQUIRED, or no private object without a login",
            actual=f"{len(found)} private object(s) without a login",
            summary="the token has a user PIN, but does not set CKF_LOGIN_REQUIRED, and a search "
            "without a login finds private objects: the PIN does not protect them",
        )


def xfail_hidden_session_object() -> NoReturn:
    """A search in another session does not find a session object that it may see.

    PKCS#11: all sessions of an application have access to its session objects. Each test about
    it ends here, so that the report has one cause for all of them.
    """
    label = "session object of another session of the same application"
    xfail_as(
        "honest_deviation",
        label=label,
        operation="C_FindObjects",
        inherit_mechanism=False,
        expected="the object",
        actual="no object",
        summary=f"{label}: a search does not find it, but all sessions share the session objects",
    )


@contextmanager
def used_without_login(rs: Any, pin: bytes | None) -> Iterator[None]:
    """`logged_out` for a function that the token may keep for a user who is logged in.

    CKF_LOGIN_REQUIRED says that there are such functions, but not which. Without a PIN the
    run itself judges the refusal, see `pkcs11_check.raw.without_login`.
    """
    with logged_out(rs, pin):
        try:
            yield
        except CkrAssertionError as exc:
            refused = pin is not None and exc.rv == CKR_USER_NOT_LOGGED_IN
            if refused and (_token_flags(rs) or 0) & CKF_LOGIN_REQUIRED:
                pytest.skip(f"the token wants a login for {exc.called or exc.operation}")
            raise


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
            logout_quietly(rs.raw, sh)  # whatever the block logged in
            pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
            rv = rs.raw.C_Login(sh, CKU_SO, pin_buf, len(so_pin))
            if rv != CKR_USER_TYPE_INVALID:  # a token without an SO has no counter to reset
                expect_rv(rv, CKR_OK)
                logout_quietly(rs.raw, sh)
        except AssertionError as exc:
            if primary is None:
                raise
            primary.add_note(f"the SO login after the wrong SO PIN also failed: {exc}")
