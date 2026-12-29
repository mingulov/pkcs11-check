"""Profile-only call scope and ownership checks for optional USER authentication."""

from __future__ import annotations

import ctypes
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING

from pkcs11_check.core.characterization.shard_scope import public_profile_credentials
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.report_log import iter_report_log_records
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw.bootstrap import close_session_quietly, logout_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.session_evidence import read_session_samples
from pkcs11_check.raw.types_std import (
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKU_USER,
)

if TYPE_CHECKING:
    import pytest

    from pkcs11_check.raw.api import RawPKCS11

PROFILE_USER_PYTEST_OPTION = "--p11-profile-user-auth"
PROFILE_USER_SETUP_FAILURE = "pkcs11_profile_user_setup_failed"
#: The module refused a call before C_Login, so the case used no try of the PIN.
PROFILE_NO_SESSION = "pkcs11_profile_no_session"
_PROFILE_USER: ContextVar[bool] = ContextVar("pkcs11_profile_user", default=False)
_OWNED_USER: ContextVar[bool] = ContextVar("pkcs11_profile_owned_user", default=False)


class ProfileAuthenticationError(ValueError):
    """The dedicated RO authentication or cleanup could not be verified."""


class ProfileSessionError(ValueError):
    """The module refused a call that comes before C_Login."""


@contextmanager
def profile_user_credentials(pin: str | None) -> Iterator[None]:
    """The CLI delegates a normal USER PIN via existing environment transport."""
    with public_profile_credentials():
        if pin:
            os.environ["P11TEST_PIN"] = pin
        token = _PROFILE_USER.set(bool(pin))
        try:
            yield
        finally:
            _PROFILE_USER.reset(token)


def native_profile_user() -> bool:
    """Only the in-process profile entry point arms the stricter login probe."""
    return _PROFILE_USER.get()


def profile_user_fixture_enabled(config: pytest.Config) -> bool:
    """Only the explicit native pytest option can enable fixture authentication."""
    return bool(config.getoption(PROFILE_USER_PYTEST_OPTION, default=False)) and (
        PROFILE_USER_PYTEST_OPTION in config.invocation_params.args
    )


def profile_user_setup_unverified(path: Path, target: str) -> bool:
    """Stop when the setup of a case of this worker failed or no valid phase survived.

    A case that got no session did not reach its login, so it does not stop the others.
    """
    verified: set[str] = set()
    expected = testcases_tail(target)
    whole_file = "::" not in target
    try:
        for row in iter_report_log_records(path):
            nodeid = row.get("nodeid")
            if (
                row.get("$report_type") == "TestReport"
                and row.get("when") == "setup"
                and isinstance(nodeid, str)
                and (case := testcases_tail(nodeid))
                and expected == (case.partition("::")[0] if whole_file else case)
            ):
                # A call failure or crash after a valid setup is not itself
                # an authentication failure. A completed skip is terminal.
                fine = row.get("outcome") in ("passed", "skipped") or (
                    [PROFILE_NO_SESSION, True] in (row.get("user_properties") or [])
                )
                if case in verified or not fine:
                    return True
                verified.add(case)
    except OSError:
        return True
    return not verified


@contextmanager
def profile_user_measurement(authenticated: bool) -> Iterator[None]:
    """Mark observations only while a verified, owned session is in use."""
    token = _OWNED_USER.set(authenticated)
    try:
        yield
    finally:
        _OWNED_USER.reset(token)


def profile_user_authenticated() -> bool:
    return _OWNED_USER.get()


def require_profile_ro_state(
    raw: RawPKCS11, sh: int, slot_id: int, *, authenticated: bool, disposable: bool = False
) -> None:
    """Stop unless the module reports the session that was asked for.

    On a ``disposable`` target only another slot of the module stops the profile: some modules
    report every session as read/write or as logged in, name a slot that does not exist, or
    have no C_GetSessionInfo. The session-state probe records that, and the operations can
    still be measured.
    """
    if "C_GetSessionInfo" not in raw.available_function_names():
        if disposable:
            return
        raise ProfileAuthenticationError(
            "Cannot verify profile RO session: the module has no C_GetSessionInfo."
        )
    try:
        observed = read_session_samples(raw, sh, required=("slot_id", "state", "flags")).fields
    except CkrAssertionError as exc:
        if disposable and exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
            return
        raise ProfileAuthenticationError(
            f"Cannot verify profile RO session: C_GetSessionInfo returned 0x{exc.rv:08x}."
        ) from None
    if disposable:
        reported = observed["slot_id"]
        if reported == slot_id or reported not in bootstrap.get_slot_ids(raw, token_present=False):
            return
    state = CKS_RO_USER_FUNCTIONS if authenticated else CKS_RO_PUBLIC_SESSION
    flags = observed["flags"]
    if (
        flags is None
        or observed["slot_id"] != slot_id
        or observed["state"] != state
        or bool(flags & CKF_RW_SESSION)
        or not flags & CKF_SERIAL_SESSION
    ):
        kind = "USER-authenticated" if authenticated else "public"
        raise ProfileAuthenticationError(
            f"Profile did not get the selected {kind} RO serial session."
        )


def attempt_profile_user_login(
    raw: RawPKCS11, sh: int, slot_id: int, pin: bytes, *, disposable: bool = False
) -> int:
    """One attempt on a freshly verified RO public session; no retry or promotion."""
    require_profile_ro_state(raw, sh, slot_id, authenticated=False, disposable=disposable)
    if not pin:
        raise ProfileAuthenticationError("Profile USER authentication has no configured PIN.")
    size = len(pin)
    buf = (ctypes.c_ubyte * size).from_buffer_copy(pin)
    del pin
    try:
        return int(raw.C_Login(sh, int(CKU_USER), buf, size))
    finally:
        ctypes.memset(buf, 0, size)


def cleanup_profile_session(
    raw: RawPKCS11,
    sh: int,
    *,
    owns_login: bool,
    record: Callable[[str, int | None], None] | None = None,
) -> None:
    """Always attempt close; only logout after this session's own CKR_OK login.

    A module without C_Logout keeps nothing open: to close the last session of an application
    ends its login as well.
    """

    def finish(action: str, operation: Callable[[RawPKCS11, int], int | None]) -> None:
        rv = None
        try:
            rv = operation(raw, sh)
        finally:
            if record is not None:
                record(action, rv)
        if rv != CKR_OK and (action, rv) != ("logout", CKR_FUNCTION_NOT_SUPPORTED):
            detail = "no confirmed return" if rv is None else f"return 0x{rv:08x}"
            raise ProfileAuthenticationError(f"Profile session {action}: {detail}.")

    if not owns_login or "C_Logout" not in raw.available_function_names():
        finish("close_session", close_session_quietly)
        return
    try:
        finish("logout", logout_quietly)
    except BaseException:
        try:
            finish("close_session", close_session_quietly)
        except ProfileAuthenticationError:
            pass  # Both outcomes are recorded; do not mask the logout failure.
        raise
    else:
        finish("close_session", close_session_quietly)
