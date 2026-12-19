"""Slot re-initialization tests.

Tests C_Finalize + C_Initialize cycle to verify the module
returns to a clean state and can operate normally afterward.

Only temporary session keys are made, so the tests run by default. Each test
leaves the library initialized, because without isolation later tests share
the same process.
"""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    get_slot_ids,
    login_user,
)
from pkcs11_check.raw.bootstrap import open_session as raw_open_session
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.recipes import destroy_quietly, gen_aes_key
from pkcs11_check.raw.rv import ckr_name, expect_rv, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_AES_KEY_GEN,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKU_USER,
)
from pkcs11_check.testcases.conftest import classify_negative_rv, get_pin_bytes

pytestmark = [pytest.mark.access]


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
    """Give the library back initialized; ``p11_module`` finalizes it when the session ends."""
    yield
    _ensure_initialized(p11_module.raw)


@contextmanager
def _then_finalize(raw: Any) -> Generator[None]:
    """Finalize after the block; a refusal is an error unless the block failed first."""
    try:
        yield
    except BaseException:
        raw.C_Finalize(None)
        raise
    expect_rv(int(raw.C_Finalize(None)), CKR_OK, operation="C_Finalize")


def _check_stale_session(raw: Any, session: int) -> None:
    """A session opened before C_Finalize must be rejected after re-initialization."""
    attributes = template_from_dict({CKA_VALUE_LEN: 16, CKA_TOKEN: False})
    mechanism = mech_simple(CKM_AES_KEY_GEN)
    key = CK_OBJECT_HANDLE(0)
    rv = int(
        raw.C_GenerateKey(session, mechanism.byref(), attributes.ptr, attributes.count, byref(key))
    )
    if rv == CKR_OK:
        destroy_quietly(raw, session, key.value)
    classify_negative_rv(
        rv,
        (CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED),
        label="C_GenerateKey with a session from before C_Finalize",
        kind="lifecycle",
        operation="C_GenerateKey",
        mechanism="CKM_AES_KEY_GEN",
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
        pin_bytes = get_pin_bytes(p11_config)

        # Load and initialize
        raw = RawPKCS11.from_lib(str(module_path), interface=p11_config.interface)
        rv = raw.C_Initialize(None)
        assert rv in (  # audit-ok: positive-op init idempotency
            CKR_OK,
            CKR_CRYPTOKI_ALREADY_INITIALIZED,
        )

        with _then_finalize(raw):
            slots = get_slot_ids(raw)
            slot_idx = p11_config.slot if p11_config.slot is not None else 0
            slot_id = slots[slot_idx] if slot_idx < len(slots) else slots[0]
            flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
            sh = raw_open_session(raw, slot_id, flags)
            if pin_bytes is not None:
                login_user(raw, sh, CKU_USER, pin_bytes)
            key = gen_aes_key(raw, sh, 128, attrs={CKA_TOKEN: False})
            assert key != 0
            destroy_quietly(raw, sh, key)
            close_session_quietly(raw, sh)

        # Re-initialize
        rv = raw.C_Initialize(None)
        expect_rv(rv, CKR_OK)
        with _then_finalize(raw):
            slots = get_slot_ids(raw)
            slot_id = slots[slot_idx] if slot_idx < len(slots) else slots[0]
            sh = raw_open_session(raw, slot_id, flags)
            if pin_bytes is not None:
                login_user(raw, sh, CKU_USER, pin_bytes)
            key = gen_aes_key(raw, sh, 128, attrs={CKA_TOKEN: False})
            assert key != 0
            destroy_quietly(raw, sh, key)
            close_session_quietly(raw, sh)

    def test_finalize_closes_sessions(self, p11_config: Any) -> None:
        """After finalize, previously opened sessions are invalid."""
        module_path = p11_config.module
        if hasattr(module_path, "get_secret_value"):
            module_path = module_path.get_secret_value()
        pin_bytes = get_pin_bytes(p11_config)

        raw = RawPKCS11.from_lib(str(module_path), interface=p11_config.interface)
        rv = raw.C_Initialize(None)
        assert rv in (  # audit-ok: positive-op init idempotency
            CKR_OK,
            CKR_CRYPTOKI_ALREADY_INITIALIZED,
        )

        slots = get_slot_ids(raw)
        slot_idx = p11_config.slot if p11_config.slot is not None else 0
        slot_id = slots[slot_idx] if slot_idx < len(slots) else slots[0]
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        sh = raw_open_session(raw, slot_id, flags)
        if pin_bytes is not None:
            login_user(raw, sh, CKU_USER, pin_bytes)

        # Generate a key to prove session works
        key = gen_aes_key(raw, sh, 128, attrs={CKA_TOKEN: False})
        assert key != 0
        destroy_quietly(raw, sh, key)

        expect_rv(int(raw.C_Finalize(None)), CKR_OK, operation="C_Finalize")

        # After finalize, using the old session should fail
        expect_rv(raw.C_Initialize(None), CKR_OK)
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
        from pkcs11_check.fixtures import RawSession, _open_or_reinit
        from pkcs11_check.raw.bootstrap import logout_quietly

        module = load_module(p11_config.module, interface=p11_config.interface)

        # Clean path: open succeeds with no re-init.
        raw0, sh0, _slot0, li0 = _open_or_reinit(module, p11_config)
        if li0:
            logout_quietly(raw0, sh0)
        close_session_quietly(raw0, sh0)
        assert module.reinit_count == 0

        # De-initialize the library -- the proxy/provider-restart aftermath.
        expect_rv(int(module.raw.C_Finalize(None)), CKR_OK, operation="C_Finalize")
        _require_not_initialized_answer(module.raw)

        # Recovery must re-initialize and return a working session.
        raw, sh, slot_id, logged_in = _open_or_reinit(module, p11_config)
        try:
            assert module.reinit_count == 1
            assert len(RawSession(raw, sh, slot_id).generate_random(128)) == 16
        finally:
            if logged_in:
                logout_quietly(raw, sh)
            close_session_quietly(raw, sh)

    @pytest.mark.stress
    def test_repeated_initialize_then_finalize(self, p11_config: Any) -> None:
        """10000x C_Initialize with no interleaved finalize -- init exhaustion.

        The module must tolerate repeated initialization (``CKR_OK`` once, then
        ``CKR_CRYPTOKI_ALREADY_INITIALIZED``) without leaking fds/handles/memory,
        exhausting, or crashing. A single ``C_Finalize`` collects/undoes the
        accumulated init at the end; the module must still operate afterward.

        Runs in-process: under ``--isolation auto`` a crash kills only this
        unit's subprocess and is recorded as the finding (see AGENTS.md
        execution model). Marked ``@stress`` so it runs only in the stress lane.
        """
        module_path = p11_config.module
        if hasattr(module_path, "get_secret_value"):
            module_path = module_path.get_secret_value()

        raw = RawPKCS11.from_lib(str(module_path), interface=p11_config.interface)
        assert int(raw.C_Initialize(None)) in (CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED)
        with _then_finalize(raw):  # one finalize undoes the accumulated init
            for i in range(1, 10000):
                rv = int(raw.C_Initialize(None))
                # Idempotent C_Initialize: ALREADY_INITIALIZED expected; CKR_OK tolerated.
                assert rv in (  # audit-ok: positive-op init idempotency
                    CKR_OK,
                    CKR_CRYPTOKI_ALREADY_INITIALIZED,
                ), f"C_Initialize #{i} returned {ckr_name(rv)}"

        # The module must still operate after the churn.
        expect_rv(raw.C_Initialize(None), CKR_OK)
        with _then_finalize(raw):
            slots = get_slot_ids(raw)
            slot_idx = p11_config.slot if p11_config.slot is not None else 0
            slot_id = slots[slot_idx] if slot_idx < len(slots) else slots[0]
            flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
            sh = raw_open_session(raw, slot_id, flags)
            pin_bytes = get_pin_bytes(p11_config)
            if pin_bytes is not None:
                login_user(raw, sh, CKU_USER, pin_bytes)
            key = gen_aes_key(raw, sh, 128, attrs={CKA_TOKEN: False})
            assert key != 0
            destroy_quietly(raw, sh, key)
            close_session_quietly(raw, sh)
