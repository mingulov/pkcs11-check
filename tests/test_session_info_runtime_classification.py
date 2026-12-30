"""Runtime classification meta-tests for test_session_info R/O keygen (F-007).

``test_ro_session_cannot_generate_token_objects`` must condition its oracle
on authentication: only when logged in can it claim the read-only
restriction (CKR_SESSION_READ_ONLY) was the deciding condition. Without a
PIN, CKR_USER_NOT_LOGGED_IN is a legitimate deciding condition. The
SO-login-specific CKR_SESSION_READ_ONLY_EXISTS is never an acceptable
pass for a user-context R/O probe -- it is a deviation (xfail).
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_READ_ONLY,
    CKR_SESSION_READ_ONLY_EXISTS,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import conftest
from pkcs11_check.testcases import test_session_info as tsi
from pkcs11_check.testcases import test_session_state_machine as state_tests


def _session_key(rv: int) -> Callable[..., int]:
    def generate(*_a: object, **_k: object) -> int:
        expect_rv(rv, CKR_OK)
        return 1

    return generate


def _run_ro_token_keygen(
    monkeypatch: pytest.MonkeyPatch,
    *,
    pin: bytes | None,
    keygen_rv: int,
    session_key_rv: int = int(CKR_OK),
) -> None:
    monkeypatch.setattr(tsi, "raw_open_session", lambda *_a, **_k: 7)
    monkeypatch.setattr(tsi, "made_with_label", lambda *_a: "")
    monkeypatch.setattr(tsi, "get_pin_bytes", lambda *_a, **_k: pin)
    monkeypatch.setattr(tsi, "login_user", lambda *_a, **_k: None)
    monkeypatch.setattr(conftest, "gen_aes_key_or_xfail", _session_key(session_key_rv))
    monkeypatch.setattr(tsi, "close_session_quietly", lambda *_a, **_k: None)
    raw = SimpleNamespace(
        C_GenerateKey=lambda *_a, **_k: int(keygen_rv),
        C_DestroyObject=lambda *_a, **_k: int(CKR_OK),
    )
    tsi.TestSessionInfo().test_ro_session_cannot_generate_token_objects(
        SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=lambda n: True),
        SimpleNamespace(),
    )


def test_ro_keygen_logged_in_so_code_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-007: SO-specific READ_ONLY_EXISTS is a deviation, never a pass."""
    with pytest.raises(pytest.xfail.Exception):
        _run_ro_token_keygen(monkeypatch, pin=b"1234", keygen_rv=int(CKR_SESSION_READ_ONLY_EXISTS))


def test_ro_keygen_logged_in_not_logged_in_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-007: NOT_LOGGED_IN while authenticated contradicts the login -> xfail."""
    with pytest.raises(pytest.xfail.Exception):
        _run_ro_token_keygen(monkeypatch, pin=b"1234", keygen_rv=int(CKR_USER_NOT_LOGGED_IN))


def test_ro_keygen_logged_in_ok_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-007: TOKEN object created on an R/O session is a real bypass -> fail."""
    with pytest.raises(Failed) as ei:
        _run_ro_token_keygen(monkeypatch, pin=b"1234", keygen_rv=int(CKR_OK))
    assert not isinstance(ei.value, XFailed)


def test_ro_keygen_anonymous_ok_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-007: bypass fails even without authentication."""
    with pytest.raises(Failed) as ei:
        _run_ro_token_keygen(monkeypatch, pin=None, keygen_rv=int(CKR_OK))
    assert not isinstance(ei.value, XFailed)


def test_ro_keygen_logged_in_read_only_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_ro_token_keygen(monkeypatch, pin=b"1234", keygen_rv=int(CKR_SESSION_READ_ONLY))


def test_ro_keygen_anonymous_not_logged_in_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-007: without a PIN, NOT_LOGGED_IN is a legitimate deciding condition."""
    _run_ro_token_keygen(monkeypatch, pin=None, keygen_rv=int(CKR_USER_NOT_LOGGED_IN))


def test_ro_keygen_anonymous_read_only_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_ro_token_keygen(monkeypatch, pin=None, keygen_rv=int(CKR_SESSION_READ_ONLY))


def test_a_refused_session_object_is_a_clean_deviation(monkeypatch: pytest.MonkeyPatch) -> None:
    """The standard makes only token objects read-only. The other question is asked before."""
    read_only = int(CKR_SESSION_READ_ONLY)
    with pytest.raises(pytest.xfail.Exception, match="refuses a session object in a read-only"):
        _run_ro_token_keygen(
            monkeypatch, pin=b"1234", keygen_rv=read_only, session_key_rv=read_only
        )
    with pytest.raises(Failed) as failed:
        _run_ro_token_keygen(
            monkeypatch, pin=b"1234", keygen_rv=int(CKR_OK), session_key_rv=read_only
        )
    assert not isinstance(failed.value, XFailed)


@pytest.mark.parametrize("rv", [CKR_USER_NOT_LOGGED_IN, CKR_SESSION_HANDLE_INVALID])
def test_another_answer_to_a_session_object_is_not_excused(
    rv: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(CkrAssertionError):
        _run_ro_token_keygen(
            monkeypatch,
            pin=b"1234",
            keygen_rv=int(CKR_SESSION_READ_ONLY),
            session_key_rv=int(rv),
        )


def test_the_state_test_judges_it_in_the_same_way(monkeypatch: pytest.MonkeyPatch) -> None:
    answer = int(CKR_SESSION_READ_ONLY)
    monkeypatch.setattr(conftest, "gen_aes_key_or_xfail", lambda *_a, **_k: expect_rv(answer, 0))
    for name in ("_login_user_raw", "_logout_safe", "close_session_quietly"):
        monkeypatch.setattr(state_tests, name, lambda *_a, **_k: None)
    monkeypatch.setattr(state_tests, "get_pin_bytes", lambda _config: b"1234")
    monkeypatch.setattr(state_tests, "open_in_place", lambda *_a, **_k: 7)
    test = state_tests.TestROvsRWSessionState().test_ro_session_can_create_session_objects
    with pytest.raises(pytest.xfail.Exception, match="refuses a session object in a read-only"):
        test(SimpleNamespace(raw=None, sh=1, slot_id=0), None)
