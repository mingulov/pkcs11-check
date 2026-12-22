"""Private owned USER fixture for the two explicit disposable ordinary cases."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, cast

from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.core.characterization.profile_auth import (
    ProfileAuthenticationError,
    attempt_profile_user_login,
    cleanup_profile_session,
    profile_user_fixture_enabled,
    require_profile_ro_state,
)
from pkcs11_check.core.cleanup_evidence import (
    CLEANUP_EVIDENCE_ENV,
    KIND_SESSION_CLOSE,
    cleanup_sidecar_for,
    record_cleanup_intent,
    record_cleanup_outcome,
)
from pkcs11_check.core.private_target_attestation import (
    _STAMP,
    TargetAttestation,
    verify_target_attestation,
)
from pkcs11_check.core.target_runtime import (
    TARGET_ATTEST_NONCE_ENV,
    TARGET_ATTEST_PATH_ENV,
    ChildTarget,
    read_child_target,
    require_request_module,
)
from pkcs11_check.fixtures import RawSession, _open_raw_session
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_OK

if TYPE_CHECKING:
    import pytest

    from pkcs11_check.config import P11TestConfig
    from pkcs11_check.core.loader import P11Module
    from pkcs11_check.raw.api import RawPKCS11

_USER_LOGOUT = "independent_user_logout"


def _worker_ticket(request: pytest.FixtureRequest) -> tuple[ChildTarget, TargetAttestation]:
    if not profile_user_fixture_enabled(request.config):
        raise ProfileAuthenticationError("Independent USER work needs explicit authorization.")
    try:
        binding = read_child_target(os.environ)
        cwd = Path.cwd()
        path = cwd / "target-attestation.json"
        stamp = _STAMP.fullmatch(os.environ.get(TARGET_ATTEST_NONCE_ENV, ""))
        if (
            binding is None
            or binding[0].module is None
            or os.environ.get(TARGET_ATTEST_PATH_ENV) != str(path)
            or stamp is None
            or os.environ.get(CLEANUP_EVIDENCE_ENV)
            != str(cleanup_sidecar_for(cwd / "report.jsonl"))
        ):
            raise ValueError
        nonce, dev, ino = stamp.groups()
        return binding, TargetAttestation(path, nonce, (int(dev), int(ino)), binding[1])
    except (OSError, ValueError):
        raise ProfileAuthenticationError("Independent USER work needs a bound worker.") from None


def _record_exact_cleanup(kind: str, rv: int | None) -> bool:
    exact = rv if type(rv) is int else None
    okay = exact == CKR_OK
    record_cleanup_outcome(kind, rv=exact, outcome="ok" if okay else "error")
    return okay


def _close_owned(raw: RawPKCS11, handle: int, *, owns_login: bool) -> None:
    logout_ok, close_ok = not owns_login, False

    def observe(action: str, rv: int | None) -> None:
        nonlocal logout_ok, close_ok
        if action == "logout":
            logout_ok = _record_exact_cleanup(_USER_LOGOUT, rv)
            # The stock helper always attempts close after its logout result.
            # Do not claim a close intent if a child never returns from logout.
            record_cleanup_intent(KIND_SESSION_CLOSE)
        elif action == "close_session":
            close_ok = _record_exact_cleanup(KIND_SESSION_CLOSE, rv)

    with counted_bucket("setup_teardown"):
        record_cleanup_intent(_USER_LOGOUT if owns_login else KIND_SESSION_CLOSE)
        try:
            cleanup_profile_session(raw, handle, owns_login=owns_login, record=observe)
        except ProfileAuthenticationError:
            raise
        except Exception:
            raise ProfileAuthenticationError(
                "Independent USER cleanup was not confirmed."
            ) from None
        if not (logout_ok and close_ok):
            raise ProfileAuthenticationError("Independent USER cleanup was not confirmed.")


@contextmanager
def _owned_user_session(request: pytest.FixtureRequest) -> Iterator[RawSession]:
    """Open and prove one owned RO serial USER session, with no retry or promotion."""
    binding, ticket = _worker_ticket(request)
    cfg = cast("P11TestConfig", request.getfixturevalue("p11_config"))
    if cfg.pin is None or not cfg.pin.get_secret_value() or cfg.so_pin is not None:
        raise ProfileAuthenticationError("Independent USER work requires USER-only credentials.")
    try:
        require_request_module(binding[0], cfg.module, cfg.interface)
        if type(cfg.slot) is not int or cfg.slot != binding[1].slot_index:
            raise ValueError
        # Resolve the stock fixture only after the opt-in/configuration gate;
        # it publishes the checked live target into the parent's issued ticket.
        module = cast("P11Module", request.getfixturevalue("p11_module"))
        verify_target_attestation(ticket)
        if module.bound_slot != (binding[1].slot_index, binding[1].raw_id):
            raise ValueError
    except (OSError, ValueError):
        raise ProfileAuthenticationError("Independent USER target was not confirmed.") from None

    opened = None
    owns_login = False
    try:
        try:
            with counted_bucket("session_provisioning"):
                opened = _open_raw_session(module, cfg, public_only=True)
                raw, handle, slot, logged_in = opened
                if type(slot) is not int or slot != binding[1].raw_id or logged_in is not False:
                    raise ProfileAuthenticationError(
                        "Independent USER session target was not confirmed."
                    )
                # This stock helper proves the public state before attempting login.
                rv = attempt_profile_user_login(
                    raw, handle, slot, cfg.pin.get_secret_value().encode("utf-8", "surrogateescape")
                )
                if type(rv) is not int:
                    raise ProfileAuthenticationError(
                        "Independent USER login return was not confirmed."
                    )
                if rv != CKR_OK:
                    raise ProfileAuthenticationError(f"Independent USER login returned 0x{rv:08x}.")
                owns_login = True
                require_profile_ro_state(raw, handle, slot, authenticated=True)
        except ProfileAuthenticationError:
            raise
        except CkrAssertionError as exc:
            raise ProfileAuthenticationError(
                f"Independent USER session setup returned 0x{exc.rv:08x}."
            ) from None
        except Exception:
            # An unexpected native wrapper error can carry argument details.
            raise ProfileAuthenticationError(
                "Independent USER session setup was not confirmed."
            ) from None
        bootstrap = dict(raw.call_log)
        raw.reset_call_log()
        raw.reset_used_mechanisms()
        yield RawSession(raw, handle, slot, bootstrap_call_counts=bootstrap)
    finally:
        if opened is not None:
            _close_owned(opened[0], opened[1], owns_login=owns_login)
