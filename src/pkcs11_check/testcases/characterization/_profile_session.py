"""Shared fixture lifetime for dedicated native profiling sessions."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.profile_auth import (
    PROFILE_USER_SETUP_FAILURE,
    ProfileAuthenticationError,
    attempt_profile_user_login,
    cleanup_profile_session,
    profile_user_measurement,
    require_profile_ro_state,
)
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession, _open_raw_session, _record_fixture_cleanup
from pkcs11_check.raw.recipes import consume_session_reopen_request
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import CKR_OK

#: A case of this process could not verify its login. No later one may use up another try.
_LOGIN_FAILED: pytest.StashKey[bool] = pytest.StashKey()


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
    """Fresh RO serial only; never reopen, escalate or borrow USER state."""
    opened = None
    owns_login = False
    yielded = False
    try:
        if authenticated and request.config.stash.get(_LOGIN_FAILED, False):
            raise ProfileAuthenticationError(
                "The login of an earlier case could not be verified, so it was not tried again."
            )
        opened = _open_raw_session(module, cfg, public_only=True)
        raw, sh, slot_id, logged_in = opened
        if logged_in:
            raise ProfileAuthenticationError("Profile cannot borrow an authenticated session.")
        if authenticated:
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
            cleanup_profile_session(
                opened[0], opened[1], owns_login=owns_login, record=cleanup_record
            )
