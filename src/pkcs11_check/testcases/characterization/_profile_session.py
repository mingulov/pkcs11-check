"""Shared fixture lifetime for dedicated native profiling sessions."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.profile_auth import (
    PROFILE_NO_SESSION,
    PROFILE_ONE_LOGIN_PYTEST_OPTION,
    PROFILE_USER_SETUP_FAILURE,
    KeptLogin,
    ProfileAuthenticationError,
    ProfileSessionError,
    attempt_profile_user_login,
    cleanup_profile_session,
    profile_user_measurement,
    require_profile_ro_state,
)
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import (
    RawSession,
    _open_or_reinit,
    _open_raw_session,
    _record_fixture_cleanup,
)
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.recipes import consume_session_reopen_request
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKR_OK, CKR_SESSION_COUNT

#: A case of this process could not verify its login. No later one may use up another try.
_LOGIN_FAILED: pytest.StashKey[bool] = pytest.StashKey()
#: A case of this process had a session, so the module worked at that time.
_HAD_A_SESSION: pytest.StashKey[bool] = pytest.StashKey()
#: The login that the cases of this process share, only with ``--login once``.
_KEPT_LOGIN: pytest.StashKey[KeptLogin] = pytest.StashKey()


def _kept_login(request: pytest.FixtureRequest) -> KeptLogin | None:
    if not request.config.getoption(PROFILE_ONE_LOGIN_PYTEST_OPTION, default=False):
        return None
    if _KEPT_LOGIN not in request.config.stash:
        kept = request.config.stash[_KEPT_LOGIN] = KeptLogin()
        # Added after the fixture of the module, so it runs before that one ends the module.
        request.session.addfinalizer(kept.end)
    return request.config.stash[_KEPT_LOGIN]


@contextmanager
def profile_ro_session(
    module: P11Module,
    cfg: P11TestConfig,
    *,
    authenticated: bool,
    disposable: bool,
    fixture_name: str,
    request: pytest.FixtureRequest,
) -> Iterator[RawSession]:
    """Fresh RO serial only; never escalate or borrow USER state.

    On a ``disposable`` target, a module that an earlier case broke is initialized again. The
    trusted application of OP-TEE, for example, can end in one case, and all calls fail then
    until the next C_Initialize. No PIN is used up by that: it comes before the login.
    """
    opened = None
    kept = None
    owns_login = False
    yielded = False
    try:
        if authenticated and request.config.stash.get(_LOGIN_FAILED, False):
            raise ProfileAuthenticationError(
                "The login of an earlier case could not be verified, so it was not tried again."
            )
        stash = request.config.stash

        def open_one() -> tuple[RawPKCS11, int, int, bool]:
            if disposable and stash.get(_HAD_A_SESSION, False):
                return _open_or_reinit(
                    module, cfg, public_only=True, recover_ambiguous_bootstrap_general_error=True
                )
            return _open_raw_session(module, cfg, public_only=True)

        kept = _kept_login(request) if authenticated else None
        try:
            opened = open_one()
        except CkrAssertionError as exc:
            if kept is None or exc.rv != CKR_SESSION_COUNT or not kept.end():
                raise
            opened = open_one()  # the token allows only one session
        stash[_HAD_A_SESSION] = True
        raw, sh, slot_id, logged_in = opened
        if logged_in:
            raise ProfileAuthenticationError("Profile cannot borrow an authenticated session.")
        if kept is not None and kept.is_logged_in(raw, sh, slot_id, module.reinit_count):
            owns_login = True
        elif authenticated:
            if kept is not None:
                kept.before_login(raw, sh, slot_id)
            rv = attempt_profile_user_login(
                raw,
                sh,
                slot_id,
                cfg.pin.get_secret_value().encode("utf-8", "surrogateescape")
                if cfg.pin is not None
                else b"",
                disposable=disposable,
            )
            if rv != CKR_OK:
                raise ProfileAuthenticationError(f"Profile USER login returned {ckr_name(rv)}.")
            owns_login = True
        require_profile_ro_state(raw, sh, slot_id, authenticated=owns_login, disposable=disposable)
        bootstrap = dict(raw.call_log)
        raw.reset_call_log()
        raw.reset_used_mechanisms()
        with profile_user_measurement(owns_login):
            yielded = True
            yield RawSession(raw, sh, slot_id, bootstrap_call_counts=bootstrap)
    except Exception as exc:
        if authenticated and opened is None and isinstance(exc, CkrAssertionError):
            request.node.user_properties.append((PROFILE_NO_SESSION, True))
            raise ProfileSessionError(
                "The case got no session: "
                f"{exc.called or exc.operation or 'a call'} returned {ckr_name(exc.rv)}."
            ) from None
        if authenticated and not yielded:
            request.config.stash[_LOGIN_FAILED] = True
            request.node.user_properties.append((PROFILE_USER_SETUP_FAILURE, True))
            if not isinstance(exc, ProfileAuthenticationError):
                raise ProfileAuthenticationError(
                    "Profile USER session setup could not be verified."
                ) from None
        raise
    finally:
        consume_session_reopen_request()

        def cleanup_record(action: str, rv: int | None) -> None:
            _record_fixture_cleanup(action, rv, fixture_name=fixture_name)

        if opened is not None:
            if owns_login and kept is not None:
                owns_login = not kept.keep(opened[0], opened[1], opened[2], module.reinit_count)
            cleanup_profile_session(
                opened[0], opened[1], owns_login=owns_login, record=cleanup_record
            )
