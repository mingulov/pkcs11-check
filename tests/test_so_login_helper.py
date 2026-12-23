"""Meta-tests for the SO-login helper: PIN resolution, lockout gate, rejection cache."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_SESSION_HANDLE_PTR,
    CKF_SO_PIN_COUNT_LOW,
    CKF_SO_PIN_FINAL_TRY,
    CKF_SO_PIN_LOCKED,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKU_SO,
)
from pkcs11_check.testcases import _so_login
from tests._skip_assert import assert_skips


class _FakeRaw:
    """Serves C_GetTokenInfo flags; records C_Login calls."""

    def __init__(
        self, *, token_flags: int = 0, info_rv: int = int(CKR_OK), login_rv: int = int(CKR_OK)
    ) -> None:
        self.token_flags = token_flags
        self.info_rv = info_rv
        self.login_rv = login_rv
        self.info_calls = 0
        self.login_calls: list[int] = []
        self.logout_calls = 0

    def C_GetTokenInfo(self, _slot_id: int, info_ref: Any) -> int:  # noqa: N802
        self.info_calls += 1
        info_ref._obj.flags = self.token_flags
        return self.info_rv

    def C_OpenSession(  # noqa: N802
        self, _slot_id: int, _flags: int, _app: Any, _notify: Any, session: Any
    ) -> int:
        session_ptr = ctypes.cast(session, CK_SESSION_HANDLE_PTR)
        session_ptr[0] = 41
        return int(CKR_OK)

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_Login(self, _sh: int, user_type: int, _pin: Any, _pin_len: int) -> int:  # noqa: N802
        self.login_calls.append(user_type)
        return self.login_rv

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.logout_calls += 1
        return int(CKR_OK)


def _cfg(*, so_pin: str | None = None, pin: str | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        so_pin=SecretStr(so_pin) if so_pin is not None else None,
        pin=SecretStr(pin) if pin is not None else None,
    )


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", False)


class TestResolveSoPin:
    def test_explicit_so_pin_wins(self) -> None:
        assert _so_login.resolve_so_pin(_cfg(so_pin="so123", pin="u456")) == (b"so123", True)

    def test_falls_back_to_user_pin_guess(self) -> None:
        assert _so_login.resolve_so_pin(_cfg(pin="u456")) == (b"u456", False)

    def test_none_when_no_pins(self) -> None:
        assert _so_login.resolve_so_pin(_cfg()) == (None, False)

    def test_config_without_so_pin_attr_falls_back(self) -> None:
        cfg = SimpleNamespace(pin=SecretStr("u456"))
        assert _so_login.resolve_so_pin(cfg) == (b"u456", False)


class TestGuardSoLockout:
    @pytest.mark.parametrize("explicit", [True, False])
    def test_locked_always_skips(self, explicit: bool) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_LOCKED))
        assert_skips(
            _so_login.guard_so_lockout, raw, 0, explicit=explicit, match="CKF_SO_PIN_LOCKED"
        )

    @pytest.mark.parametrize("explicit", [True, False])
    def test_final_try_always_skips(self, explicit: bool) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_FINAL_TRY))
        assert_skips(
            _so_login.guard_so_lockout, raw, 0, explicit=explicit, match="CKF_SO_PIN_FINAL_TRY"
        )

    def test_count_low_skips_the_guess(self) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_COUNT_LOW))
        assert_skips(
            _so_login.guard_so_lockout, raw, 0, explicit=False, match="CKF_SO_PIN_COUNT_LOW"
        )

    def test_count_low_lets_explicit_proceed(self) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_COUNT_LOW))
        _so_login.guard_so_lockout(raw, 0, explicit=True)  # no skip

    def test_count_low_skips_explicit_when_pristine_required(self) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_COUNT_LOW))
        assert_skips(
            _so_login.guard_so_lockout,
            raw,
            0,
            explicit=True,
            require_pristine=True,
            match="CKF_SO_PIN_COUNT_LOW",
        )

    def test_clean_flags_proceed(self) -> None:
        _so_login.guard_so_lockout(_FakeRaw(token_flags=0), 0, explicit=False)  # no skip

    def test_token_info_error_does_not_gate(self) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_LOCKED), info_rv=int(CKR_GENERAL_ERROR))
        _so_login.guard_so_lockout(raw, 0, explicit=False)  # gate is a safety net only

    def test_rejection_cache_short_circuits_before_token_info(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_so_login, "_SO_PIN_REJECTED", True)
        raw = _FakeRaw()
        assert_skips(_so_login.guard_so_lockout, raw, 0, explicit=True, match="already rejected")
        assert raw.info_calls == 0


class TestSkipIfSoPinRejected:
    def test_ok_rv_is_a_no_op(self) -> None:
        _so_login.skip_if_so_pin_rejected(int(CKR_OK), explicit=True)
        assert _so_login._SO_PIN_REJECTED is False

    def test_guess_rejection_keeps_historical_message(self) -> None:
        assert_skips(
            _so_login.skip_if_so_pin_rejected,
            int(CKR_PIN_INCORRECT),
            explicit=False,
            match="SO PIN differs from user PIN",
        )
        assert _so_login._SO_PIN_REJECTED is True

    def test_explicit_rejection_names_the_config_knob(self) -> None:
        assert_skips(
            _so_login.skip_if_so_pin_rejected,
            int(CKR_PIN_INCORRECT),
            explicit=True,
            match="configured SO PIN rejected",
        )
        assert _so_login._SO_PIN_REJECTED is True


class TestSoSession:
    def test_happy_path_yields_handle_and_logs_out(self) -> None:
        raw = _FakeRaw()
        rs = SimpleNamespace(raw=raw, slot_id=0)
        with _so_login.so_session(rs, _cfg(so_pin="so123")) as sh:
            assert sh == 41
        assert raw.login_calls == [int(CKU_SO)]
        assert raw.logout_calls >= 2  # clear-stale-login logout + final logout

    def test_no_pin_at_all_skips(self) -> None:
        rs = SimpleNamespace(raw=_FakeRaw(), slot_id=0)

        def _enter() -> None:
            with _so_login.so_session(rs, _cfg()):
                pass

        assert_skips(_enter, match="No PIN configured")

    def test_pin_incorrect_skips_and_caches(self) -> None:
        raw = _FakeRaw(login_rv=int(CKR_PIN_INCORRECT))
        rs = SimpleNamespace(raw=raw, slot_id=0)

        def _enter() -> None:
            with _so_login.so_session(rs, _cfg(so_pin="so123")):
                pass

        assert_skips(_enter, match="configured SO PIN rejected")
        # second use in the same process: skipped by the cache, no extra C_Login
        assert_skips(_enter, match="already rejected")
        assert raw.login_calls == [int(CKU_SO)]

    def test_another_user_logged_in_skips(self) -> None:
        raw = _FakeRaw(login_rv=int(CKR_USER_ANOTHER_ALREADY_LOGGED_IN))
        rs = SimpleNamespace(raw=raw, slot_id=0)

        def _enter() -> None:
            with _so_login.so_session(rs, _cfg(pin="u456")):
                pass

        assert_skips(_enter, match="Another user already logged in")

    @pytest.mark.parametrize(
        ("rv", "outcome"),
        [(CKR_USER_TYPE_INVALID, pytest.xfail.Exception), (CKR_FUNCTION_FAILED, CkrAssertionError)],
    )
    def test_login_refusals(self, rv: int, outcome: type[BaseException]) -> None:
        raw = _FakeRaw(login_rv=int(rv))
        rs = SimpleNamespace(raw=raw, slot_id=0)
        C.clear()
        with pytest.raises(outcome):
            with _so_login.so_session(rs, _cfg(so_pin="so123")):
                pass
        assert raw.logout_calls >= 2
        if outcome is pytest.xfail.Exception:
            record = C.get_records()[-1]
            assert (record.reason, record.operation) == ("not_operational", "C_Login")
        C.clear()

    def test_lockout_flag_blocks_before_any_login(self) -> None:
        raw = _FakeRaw(token_flags=int(CKF_SO_PIN_LOCKED))
        rs = SimpleNamespace(raw=raw, slot_id=0)

        def _enter() -> None:
            with _so_login.so_session(rs, _cfg(so_pin="so123")):
                pass

        assert_skips(_enter, match="CKF_SO_PIN_LOCKED")
        assert raw.login_calls == []
