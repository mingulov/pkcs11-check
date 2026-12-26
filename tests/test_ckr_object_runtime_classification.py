"""Runtime classification meta-tests for ckr/test_ckr_object policy + lifecycle.

policy -- sensitive value read (test_sensitive_value): claimed = key reports
CKA_SENSITIVE=True; violated = CKA_VALUE actually readable -> fail.

lifecycle -- use-after-destroy and read-only setattr: claimed_success = the prior
op (destroy / setattr) returned CKR_OK; effect_observed = the contradicting
effect (tagged object survives / value actually changed) -> fail. Honest decline
(prior op did not claim success) -> xfail. No contradiction -> pass.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw import recipes as raw_recipes
from pkcs11_check.raw.rv import CkrAssertionError, ObjectCall
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases.ckr import test_ckr_object
from tests._replaced_read import replace_read


def _assert_real_fail(excinfo: pytest.ExceptionInfo[Failed]) -> None:
    assert not isinstance(excinfo.value, XFailed)


# --- policy: sensitive value read -----------------------------------------


def _run_sensitive(monkeypatch: pytest.MonkeyPatch, *, claimed: bool, readable: bool) -> None:
    monkeypatch.setattr(raw_recipes, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_object, "destroy_quietly", lambda *_a, **_k: None)

    def _read(_raw: object, _sh: object, _h: object, attrs: list[int]) -> dict:
        if CKA_SENSITIVE in attrs:
            return {CKA_SENSITIVE: True} if claimed else {CKA_SENSITIVE: False}
        if CKA_VALUE in attrs:
            return {CKA_VALUE: b"\x00" * 32} if readable else {}
        return {}

    replace_read(monkeypatch, test_ckr_object, _read)
    test_ckr_object.TestGetAttributeErrors().test_sensitive_value(
        SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda n: True)
    )


def test_sensitive_claimed_readable_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as ei:
        _run_sensitive(monkeypatch, claimed=True, readable=True)
    _assert_real_fail(ei)


def test_sensitive_not_claimed_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_sensitive(monkeypatch, claimed=False, readable=True)


def test_sensitive_protected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_sensitive(monkeypatch, claimed=True, readable=False)


def test_sensitive_missing_readback_but_value_readable_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F7 claim-sweep regression: gen_aes_key_or_xfail() raises/xfails unless the
    module accepted CKA_SENSITIVE=True, so a missing readback must not
    downgrade a proven CKA_VALUE leak to xfail."""
    monkeypatch.setattr(raw_recipes, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_object, "destroy_quietly", lambda *_a, **_k: None)

    def _read(_raw: object, _sh: object, _h: object, attrs: list[int]) -> dict:
        if CKA_SENSITIVE in attrs:
            return {}
        if CKA_VALUE in attrs:
            return {CKA_VALUE: b"\x00" * 32}
        return {}

    replace_read(monkeypatch, test_ckr_object, _read)

    with pytest.raises(Failed) as ei:
        test_ckr_object.TestGetAttributeErrors().test_sensitive_value(
            SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda n: True)
        )
    _assert_real_fail(ei)


# --- lifecycle: use-after-destroy (C_GetAttributeValue) -----------------------


def _run_destroyed_handle(
    monkeypatch: pytest.MonkeyPatch,
    *,
    getattr_rv: int,
    destroy_rv: int = int(CKR_OK),
    session_rv: int = int(CKR_OK),
) -> None:
    monkeypatch.setattr(raw_recipes, "gen_aes_key", lambda *_a, **_k: 1)
    raw = SimpleNamespace(
        C_DestroyObject=lambda *_a, **_k: int(destroy_rv),
        C_GetSessionInfo=lambda *_a, **_k: int(session_rv),
        C_GetAttributeValue=lambda *_a, **_k: int(getattr_rv),
    )
    test_ckr_object.TestGetAttributeErrors().test_destroyed_handle(
        SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda n: True)
    )


def test_destroyed_handle_read_succeeds_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    # CKR_OK on a destroyed handle = use-after-destroy -> fail.
    with pytest.raises(Failed) as ei:
        _run_destroyed_handle(monkeypatch, getattr_rv=int(CKR_OK))
    _assert_real_fail(ei)


def test_destroyed_handle_object_handle_invalid_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    # Spec-correct rejection -> pass. This is the real softhsm2 behavior that
    # previously surfaced as a false positive (read_attributes re-raised the
    # correct CKR_OBJECT_HANDLE_INVALID as a setup error).
    _run_destroyed_handle(monkeypatch, getattr_rv=int(CKR_OBJECT_HANDLE_INVALID))


def test_destroyed_handle_session_handle_invalid_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    # F-004: a SESSION_HANDLE_INVALID verdict on the read is unverifiable
    # (session premise unproven) -> xfail, never pass.
    with pytest.raises(pytest.xfail.Exception):
        _run_destroyed_handle(monkeypatch, getattr_rv=int(CKR_SESSION_HANDLE_INVALID))


def test_destroyed_handle_other_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_destroyed_handle(monkeypatch, getattr_rv=int(CKR_FUNCTION_FAILED))


def test_destroyed_handle_destroy_declined_read_ok_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-004: destroy declined -> destruction not established -> xfail, never fail.

    A stale-handle factory collision (destroy declined, read on the live
    original handle succeeds) must not fail a healthy provider.
    """
    with pytest.raises(pytest.xfail.Exception):
        _run_destroyed_handle(
            monkeypatch,
            getattr_rv=int(CKR_OK),
            destroy_rv=int(CKR_FUNCTION_FAILED),
        )


def test_destroyed_handle_destroy_declined_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-004: destroy declined -> no use-after-destroy claim even on reject."""
    with pytest.raises(pytest.xfail.Exception):
        _run_destroyed_handle(
            monkeypatch,
            getattr_rv=int(CKR_OBJECT_HANDLE_INVALID),
            destroy_rv=int(CKR_FUNCTION_FAILED),
        )


def test_destroyed_handle_session_dead_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-004: session liveness unproven -> xfail, never pass."""
    with pytest.raises(pytest.xfail.Exception):
        _run_destroyed_handle(
            monkeypatch,
            getattr_rv=int(CKR_OBJECT_HANDLE_INVALID),
            session_rv=int(CKR_SESSION_HANDLE_INVALID),
        )


# --- lifecycle: copy destroyed handle -----------------------------------------


def _run_copy_destroyed(monkeypatch: pytest.MonkeyPatch, *, destroy_rv: int, copy_rv: int) -> None:
    monkeypatch.setattr(raw_recipes, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_object, "destroy_quietly", lambda *_a, **_k: None)

    def _copy(_sh: object, _src: object, _ptr: object, _cnt: object, out_ref: object) -> int:
        if int(copy_rv) == int(CKR_OK):
            out_ref._obj.value = 99  # produced a new object
        return int(copy_rv)

    raw = SimpleNamespace(
        C_DestroyObject=lambda *_a, **_k: int(destroy_rv),
        C_CopyObject=_copy,
        C_GetAttributeValue=lambda *_a: int(CKR_OBJECT_HANDLE_INVALID),
    )
    test_ckr_object.TestCopyObjectErrors().test_copy_destroyed_handle(
        SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda n: True)
    )


def test_copy_destroyed_succeeds_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as ei:
        _run_copy_destroyed(monkeypatch, destroy_rv=int(CKR_OK), copy_rv=int(CKR_OK))
    _assert_real_fail(ei)


def test_copy_destroyed_rejected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_copy_destroyed(monkeypatch, destroy_rv=int(CKR_OK), copy_rv=int(CKR_OBJECT_HANDLE_INVALID))


def test_copy_destroyed_destroy_declined_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_copy_destroyed(monkeypatch, destroy_rv=int(CKR_FUNCTION_FAILED), copy_rv=int(CKR_OK))


# --- lifecycle: double destroy ------------------------------------------------


def _run_double_destroy(monkeypatch: pytest.MonkeyPatch, *, first_rv: int, survives: bool) -> None:
    monkeypatch.setattr(raw_recipes, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_object, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_ckr_object,
        "find_objects",
        lambda *_a, **_k: [1] if survives else [],
    )
    raw = SimpleNamespace(
        C_DestroyObject=lambda *_a, **_k: int(first_rv),
        C_SetAttributeValue=lambda *_a, **_k: int(CKR_OK),
    )
    test_ckr_object.TestDestroyObjectErrors().test_destroy_already_destroyed(
        SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda n: True)
    )


def test_double_destroy_survives_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as ei:
        _run_double_destroy(monkeypatch, first_rv=int(CKR_OK), survives=True)
    _assert_real_fail(ei)


def test_double_destroy_gone_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_double_destroy(monkeypatch, first_rv=int(CKR_OK), survives=False)


def test_double_destroy_first_declined_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_double_destroy(monkeypatch, first_rv=int(CKR_FUNCTION_FAILED), survives=False)


def test_a_module_without_destroy_is_told_by_the_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    """The plugin judges it: not a deviation of the second call, which never came."""
    with pytest.raises(CkrAssertionError) as refused:
        _run_double_destroy(monkeypatch, first_rv=int(CKR_FUNCTION_NOT_SUPPORTED), survives=True)
    assert refused.value.missing == ObjectCall("C_DestroyObject")


# --- lifecycle: read-only setattr (CKA_CLASS) ---------------------------------


def _run_setattr(monkeypatch: pytest.MonkeyPatch, *, setattr_rv: int, changed: bool) -> None:
    monkeypatch.setattr(test_ckr_object, "create_object", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_object, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_ckr_object, "skip_unless_create_object_supported", lambda *_a, **_k: None
    )
    replace_read(
        monkeypatch,
        test_ckr_object,
        lambda *_a, **_k: {CKA_CLASS: CKO_SECRET_KEY if changed else CKO_DATA},
    )
    raw = SimpleNamespace(C_SetAttributeValue=lambda *_a, **_k: int(setattr_rv))
    test_ckr_object.TestSetAttributeErrors().test_set_readonly_class(
        SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda n: True)
    )


def test_setattr_changed_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as ei:
        _run_setattr(monkeypatch, setattr_rv=int(CKR_OK), changed=True)
    _assert_real_fail(ei)


def test_setattr_noop_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_setattr(monkeypatch, setattr_rv=int(CKR_OK), changed=False)


def test_setattr_rejected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    told: list[str | None] = ["", "CKA_CLASS reads as 4 now", None]
    monkeypatch.setattr(test_ckr_object, "told_as_number", lambda *_a: told.pop(0))
    _run_setattr(monkeypatch, setattr_rv=int(CKR_FUNCTION_FAILED), changed=False)
    for reason in ("had an effect all the same: CKA_CLASS", "could not be checked"):
        with pytest.raises(Failed, match=reason):
            _run_setattr(monkeypatch, setattr_rv=int(CKR_FUNCTION_FAILED), changed=False)


def test_sensitive_readback_absent_is_recorded_as_policy_kind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKA_SENSITIVE absence (no CKR at all, not just False) still feeds the
    claimed/violated policy oracle: gen_aes_key_or_xfail() already proved
    creation-time acceptance of CKA_SENSITIVE=True, so `claimed` falls back to
    True regardless of the readback. The absence itself must therefore be
    recorded kind="policy" (it corroborates the same oracle as a present
    readback would), not the helper's kind="metadata" default.
    """
    from pkcs11_check import classification as C  # noqa: N812

    monkeypatch.setattr(raw_recipes, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_object, "destroy_quietly", lambda *_a, **_k: None)

    def _read(_raw: object, _sh: object, _h: object, attrs: list[int]) -> dict:
        return {}

    replace_read(monkeypatch, test_ckr_object, _read)
    test_ckr_object.TestGetAttributeErrors().test_sensitive_value(
        SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda n: True)
    )

    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].kind == "policy"
