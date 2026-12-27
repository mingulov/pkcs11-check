"""Slot re-initialization tests.

Tests C_Finalize + C_Initialize cycle to verify the module
returns to a clean state and can operate normally afterward.

Only temporary session keys are made, so the tests run by default. Each test
leaves the library initialized, because without isolation later tests share
the same process.
"""

from __future__ import annotations

import time
from collections.abc import Generator
from contextlib import contextmanager
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, raise_for_record, record_as, xfail_as
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw import write_protection
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    get_slot_ids,
    login_user,
    resolve_slot_id,
)
from pkcs11_check.raw.bootstrap import open_session as raw_open_session
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_SESSION_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_TOKEN,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
    CKU_USER,
)
from pkcs11_check.testcases.conftest import (
    classify_lifecycle_refusal,
    classify_negative_rv,
    gen_aes_key_or_xfail,
    get_pin_bytes,
    lifecycle_refusal_record,
    require_key_handle,
)

pytestmark = [pytest.mark.access]

#: Half of the usual limit of a test, so that a slow module does not look like one that hangs.
_MOST_SECONDS = stretched(90.0)


def _ensure_initialized(raw: Any) -> None:
    """Initialize the library again unless it already is; any other answer is an error."""
    expect_rv(
        int(raw.C_Initialize(None)),
        CKR_OK,
        CKR_CRYPTOKI_ALREADY_INITIALIZED,
        operation="C_Initialize",
    )


@pytest.fixture(autouse=True)
def _restore_initialization(p11_module: Any) -> Generator[None]:
    """Give the library back initialized, as later tests in this process expect."""
    yield
    _ensure_initialized(p11_module.raw)


def _initialize(raw: Any, *, or_already: bool = False) -> None:
    """Initialize the library and report a refusal.

    ``or_already`` accepts a library that is running. Without it, the caller has
    just finalized the library with success, so a running one is a contradiction.
    """
    rv = int(raw.C_Initialize(None))
    if rv != CKR_CRYPTOKI_ALREADY_INITIALIZED:
        classify_lifecycle_refusal(rv, operation="C_Initialize")
    elif not or_already:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="C_Finalize",
            operation="C_Finalize",
            summary="C_Finalize returned CKR_OK, but the library is still initialized: "
            "the next C_Initialize returned CKR_CRYPTOKI_ALREADY_INITIALIZED",
        )


@contextmanager
def _then_finalize(raw: Any) -> Generator[None]:
    """Finalize after the block and report a refusal; a problem in the block comes first."""
    try:
        yield
    except BaseException:
        lifecycle_refusal_record(int(raw.C_Finalize(None)), operation="C_Finalize")
        raise
    classify_lifecycle_refusal(int(raw.C_Finalize(None)), operation="C_Finalize")


def _check_session_info(raw: Any, session: int, slot_id: int, *, logged_in: bool) -> None:
    """Require C_GetSessionInfo to describe the session that was just opened."""
    info = CK_SESSION_INFO()
    classify_lifecycle_refusal(
        int(raw.C_GetSessionInfo(session, byref(info))), operation="C_GetSessionInfo"
    )
    kinds = CKF_SERIAL_SESSION | CKF_RW_SESSION
    if write_protection.is_known(slot_id):
        kind, flags = "read-only", int(CKF_SERIAL_SESSION)
        user, public = CKS_RO_USER_FUNCTIONS, CKS_RO_PUBLIC_SESSION
    else:
        kind, flags = "read/write", int(kinds)
        user, public = CKS_RW_USER_FUNCTIONS, CKS_RW_PUBLIC_SESSION
    # A token that needs no login may report the user state without one.
    states = {int(user)} | (set() if logged_in else {int(public)})
    if info.slotID != slot_id or info.flags & kinds != flags or info.state not in states:
        fail_as(
            "wrong_result",
            label="C_GetSessionInfo",
            operation="C_GetSessionInfo",
            summary=f"C_GetSessionInfo returned slot {info.slotID}, state {info.state}, flags "
            f"0x{info.flags:x} for a {kind} session on slot {slot_id} "
            f"({'logged in' if logged_in else 'not logged in'})",
        )


@contextmanager
def _report_refusal(operation: str) -> Generator[None]:
    """Report a refused setup call under its own name."""
    try:
        yield
    except CkrAssertionError as exc:
        classify_lifecycle_refusal(int(exc.rv), operation=operation)
        raise


def _open_working_session(raw: Any, p11_config: Any) -> int:
    """Open a session, log in when a PIN is set, and show that the session works."""
    from pkcs11_check.fixtures import RawSession

    with _report_refusal("C_GetSlotList"):
        slots = get_slot_ids(raw)
    slot_id = resolve_slot_id(slots, p11_config.slot)
    with _report_refusal("C_OpenSession"):
        sh = raw_open_session(raw, slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
    if sh == 0:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="C_OpenSession",
            operation="C_OpenSession",
            summary="C_OpenSession returned CKR_OK with session handle 0, which is never valid",
        )
    pin_bytes = get_pin_bytes(p11_config)
    if pin_bytes is not None:
        with _report_refusal("C_Login"):
            login_user(raw, sh, CKU_USER, pin_bytes)
    _check_session_info(raw, sh, slot_id, logged_in=pin_bytes is not None)
    rs = RawSession(raw, sh, slot_id)
    if rs.has_mechanism("AES_KEY_GEN"):
        key = gen_aes_key_or_xfail(rs, 128, attrs={CKA_TOKEN: False})
        destroy_quietly(raw, sh, require_key_handle(key))
    return sh


def _check_stale_session(raw: Any, session: int) -> None:
    """A session opened before C_Finalize must be rejected after re-initialization."""
    classify_negative_rv(
        int(raw.C_GetSessionInfo(session, byref(CK_SESSION_INFO()))),
        (CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED),
        label="C_GetSessionInfo with a session from before C_Finalize",
        kind="lifecycle",
        operation="C_GetSessionInfo",
    )


def _require_not_initialized_answer(raw: Any) -> None:
    """Report a finalized module that does not say it is not initialized.

    Recovery recognizes a restarted provider by that answer. A module that
    answers something else, such as success with no slots, never shows the
    state the recovery check needs.
    """
    count = CK_ULONG(int(CK_UNAVAILABLE_INFORMATION))
    rv = int(raw.C_GetSlotList(1, None, byref(count)))
    if rv == CKR_CRYPTOKI_NOT_INITIALIZED:
        return
    label = "C_GetSlotList after C_Finalize"
    if rv == CKR_OK and count.value == CK_UNAVAILABLE_INFORMATION:
        fail_as(
            "wrong_result",
            label=label,
            operation="C_GetSlotList",
            expected=CKR_CRYPTOKI_NOT_INITIALIZED,
            actual=rv,
            summary=f"{label} returned CKR_OK but did not write the slot count",
        )
    if not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetSlotList",
            expected=CKR_CRYPTOKI_NOT_INITIALIZED,
            actual=rv,
            summary=f"{label} returned the undefined value {ckr_name(rv)}",
        )
    answer = f"{ckr_name(rv)} with {count.value} slot(s)" if rv == CKR_OK else ckr_name(rv)
    xfail_as(
        "honest_deviation" if rv == CKR_OK else "nonspec_reject",
        label=label,
        operation="C_GetSlotList",
        expected=CKR_CRYPTOKI_NOT_INITIALIZED,
        actual=rv,
        summary=f"{label} returned {answer}; expected CKR_CRYPTOKI_NOT_INITIALIZED",
    )


class TestReinitialize:
    """Test finalize/initialize cycle."""

    def test_reinitialize_and_use(self, p11_config: Any) -> None:
        """Module works normally after finalize + initialize cycle."""
        module_path = p11_config.module
        if hasattr(module_path, "get_secret_value"):
            module_path = module_path.get_secret_value()

        # Load and initialize
        raw = RawPKCS11.from_lib(str(module_path), interface=p11_config.interface)
        _initialize(raw, or_already=True)

        with _then_finalize(raw):
            close_session_quietly(raw, _open_working_session(raw, p11_config))

        # Re-initialize
        _initialize(raw)
        with _then_finalize(raw):
            close_session_quietly(raw, _open_working_session(raw, p11_config))

    def test_finalize_closes_sessions(self, p11_config: Any) -> None:
        """After finalize, previously opened sessions are invalid."""
        module_path = p11_config.module
        if hasattr(module_path, "get_secret_value"):
            module_path = module_path.get_secret_value()

        raw = RawPKCS11.from_lib(str(module_path), interface=p11_config.interface)
        _initialize(raw, or_already=True)

        sh = _open_working_session(raw, p11_config)
        classify_lifecycle_refusal(int(raw.C_Finalize(None)), operation="C_Finalize")

        # After finalize, using the old session should fail
        _initialize(raw)
        with _then_finalize(raw):
            _check_stale_session(raw, sh)

    def test_harness_recovers_lost_init_at_bootstrap(self, p11_config: Any) -> None:
        """Harness auto-recovery for the proxy/provider-restart aftermath.

        When a proxied provider crashes and the proxy restarts, the surviving
        client library returns ``CKR_CRYPTOKI_NOT_INITIALIZED`` until re-init.
        The session-bootstrap recovery (``fixtures._open_or_reinit``) must
        re-initialize and hand back a *usable* session so subsequent tests in
        the file are not cascaded. Regression for that recovery path (the unit
        logic is covered by ``tests/test_reinit_recovery.py``; this proves it on
        a real module). Leaves the library initialized on exit.
        """
        from pkcs11_check.core.loader import load_module
        from pkcs11_check.fixtures import _open_or_reinit
        from pkcs11_check.raw.bootstrap import logout_quietly

        module = load_module(p11_config.module, interface=p11_config.interface)

        # Clean path: open succeeds with no re-init.
        raw0, sh0, _slot0, li0 = _open_or_reinit(module, p11_config)
        if li0:
            logout_quietly(raw0, sh0)
        close_session_quietly(raw0, sh0)
        assert module.reinit_count == 0

        # De-initialize the library -- the proxy/provider-restart aftermath.
        classify_lifecycle_refusal(int(module.raw.C_Finalize(None)), operation="C_Finalize")
        _require_not_initialized_answer(module.raw)

        # Recovery must re-initialize and return a working session.
        raw, sh, slot, logged_in = _open_or_reinit(module, p11_config)
        try:
            assert module.reinit_count == 1
            _check_session_info(raw, sh, slot, logged_in=logged_in)
        finally:
            if logged_in:
                logout_quietly(raw, sh)
            close_session_quietly(raw, sh)

    @pytest.mark.stress
    def test_repeated_initialize_then_finalize(self, p11_config: Any) -> None:
        """10000x C_Initialize with no interleaved finalize -- init exhaustion.

        The module must tolerate repeated initialization (``CKR_OK`` once, then
        ``CKR_CRYPTOKI_ALREADY_INITIALIZED``) without leaking fds/handles/memory,
        exhausting, or crashing, and must still operate after one ``C_Finalize``.
        Repeated ``CKR_OK`` is reported as a deviation. A module that is slow gets fewer calls.

        Runs in-process: under ``--isolation auto`` a crash kills only this
        unit's subprocess and is recorded as the finding (see AGENTS.md
        execution model). Marked ``@stress`` so it runs only in the stress lane.
        """
        module_path = p11_config.module
        if hasattr(module_path, "get_secret_value"):
            module_path = module_path.get_secret_value()

        raw = RawPKCS11.from_lib(str(module_path), interface=p11_config.interface)
        _initialize(raw, or_already=True)
        accepted = calls = 0
        deviation = None
        end = time.monotonic() + _MOST_SECONDS
        with _then_finalize(raw):
            for i in range(1, 10000):
                if calls and time.monotonic() > end:
                    break
                calls = i
                rv = int(raw.C_Initialize(None))
                accepted += rv == CKR_OK
                assert rv in (  # audit-ok: positive-op init idempotency
                    CKR_OK,
                    CKR_CRYPTOKI_ALREADY_INITIALIZED,
                ), f"C_Initialize #{i} returned {ckr_name(rv)}"
            # Recorded now, so that a later problem cannot hide it.
            if accepted:
                deviation = record_as(
                    "honest_deviation",
                    kind="lifecycle",
                    label="C_Initialize while already initialized",
                    operation="C_Initialize",
                    expected=CKR_CRYPTOKI_ALREADY_INITIALIZED,
                    actual=CKR_OK,
                    summary=f"C_Initialize while already initialized returned CKR_OK "
                    f"for {accepted} of {calls} calls; expected CKR_CRYPTOKI_ALREADY_INITIALIZED",
                )

        # The module must still operate after the churn.
        _initialize(raw)
        with _then_finalize(raw):
            close_session_quietly(raw, _open_working_session(raw, p11_config))
        if deviation is not None:
            raise_for_record(deviation)
