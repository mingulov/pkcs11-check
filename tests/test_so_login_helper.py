"""Meta-tests for the SO-login helper: PIN resolution, lockout gate, rejection cache."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_SESSION_HANDLE_PTR,
    CKF_PROTECTED_AUTHENTICATION_PATH,
    CKF_RW_SESSION,
    CKF_SO_PIN_COUNT_LOW,
    CKF_SO_PIN_FINAL_TRY,
    CKF_SO_PIN_LOCKED,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKU_SO,
)
from pkcs11_check.testcases import _so_login
from tests._skip_assert import assert_skips
from tests.test_limited_sessions import FIXTURE_SESSION, LimitedToken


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

    def test_the_user_pin_is_not_tried_as_so_pin(self) -> None:
        assert _so_login.resolve_so_pin(_cfg(pin="u456")) == (None, False)

    def test_none_when_no_pins(self) -> None:
        assert _so_login.resolve_so_pin(_cfg()) == (None, False)

    def test_config_without_so_pin_attr_has_none(self) -> None:
        cfg = SimpleNamespace(pin=SecretStr("u456"))
        assert _so_login.resolve_so_pin(cfg) == (None, False)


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

    @pytest.mark.parametrize("explicit", [True, False])
    def test_a_pin_reader_always_skips(self, explicit: bool) -> None:
        raw = _FakeRaw(token_flags=int(CKF_PROTECTED_AUTHENTICATION_PATH))
        assert_skips(_so_login.guard_so_lockout, raw, 0, explicit=explicit, match="its own reader")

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

    def test_token_info_error_ends_the_test_before_a_pin(self) -> None:
        raw = _FakeRaw(token_flags=0, info_rv=int(CKR_GENERAL_ERROR))
        with pytest.raises(pytest.xfail.Exception, match="C_GetTokenInfo"):
            _so_login.guard_so_lockout(raw, 0, explicit=False)

    def test_undefined_token_info_code_fails(self) -> None:
        with pytest.raises(pytest.fail.Exception, match="C_GetTokenInfo") as caught:
            _so_login.guard_so_lockout(_FakeRaw(info_rv=0x1234), 0, explicit=True)
        assert not isinstance(caught.value, pytest.xfail.Exception)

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

    @pytest.mark.parametrize("pin", [None, "u456"])
    def test_no_so_pin_skips_without_a_login(self, pin: str | None) -> None:
        raw = _FakeRaw()
        rs = SimpleNamespace(raw=raw, slot_id=0)

        def _enter() -> None:
            with _so_login.so_session(rs, _cfg(pin=pin)):
                pass

        assert_skips(_enter, match="No SO PIN configured")
        assert raw.login_calls == []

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
            with _so_login.so_session(rs, _cfg(so_pin="so123")):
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


class _LimitedSoToken(LimitedToken):
    """One session at a time; records logins and logouts with the session used."""

    def __init__(self, most: int = 1, **kwargs: Any) -> None:
        super().__init__(most, **kwargs)
        self.events: list[tuple[str, int]] = []

    def C_Login(self, session: int, user_type: int, _pin: Any, _len: int) -> int:  # noqa: N802
        assert session in self.sessions, "login in a closed session"
        self.events.append(("so" if user_type == CKU_SO else "user", session))
        return int(CKR_OK)

    def C_Logout(self, session: int) -> int:  # noqa: N802
        self.events.append(("logout", session))
        return int(CKR_OK)

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        if session not in self.sessions:
            return int(CKR_SESSION_HANDLE_INVALID)
        info._obj.flags = CKF_RW_SESSION if self.sessions[session] else 0
        return int(CKR_OK)


def _rs(token: LimitedToken) -> Any:
    return SimpleNamespace(raw=token, sh=FIXTURE_SESSION, slot_id=0)


@contextmanager
def _no_skip() -> Iterator[None]:
    try:
        yield
    except pytest.skip.Exception as exc:
        raise AssertionError(f"skipped: {exc}") from exc


class TestSoSessionWithoutAFurtherSession:
    @pytest.mark.parametrize(("most", "most_rw"), [(1, None), (9, 1)], ids=["max", "max-rw"])
    def test_logs_the_officer_into_the_session_of_the_test(
        self, most: int, most_rw: int | None
    ) -> None:
        token = _LimitedSoToken(most, most_rw=most_rw)
        with _no_skip(), _so_login.so_session(_rs(token), _cfg(so_pin="so123")) as sh:
            assert sh == FIXTURE_SESSION
        # The user is logged out first, as on any token, and the officer at the end.
        assert token.events == [
            ("logout", FIXTURE_SESSION),
            ("so", FIXTURE_SESSION),
            ("logout", FIXTURE_SESSION),
        ]
        assert token.closed == []

    def test_a_refused_officer_login_still_logs_out_and_keeps_the_session(self) -> None:
        token = _LimitedSoToken()
        token.C_Login = lambda *_args: int(CKR_FUNCTION_FAILED)  # type: ignore[method-assign]
        with pytest.raises(CkrAssertionError):
            with _no_skip(), _so_login.so_session(_rs(token), _cfg(so_pin="so123")):
                pass
        assert token.events[-1] == ("logout", FIXTURE_SESSION)
        assert token.closed == []

    @pytest.mark.parametrize("case", ["read-only", "closed"])
    def test_skips_when_the_session_of_the_test_cannot_serve(self, case: str) -> None:
        token = _LimitedSoToken(fixture_rw=False)
        if case == "closed":
            token.sessions = {99: True}  # another session holds the only place

        def _enter() -> None:
            with _so_login.so_session(_rs(token), _cfg(so_pin="so123")):
                pass

        assert_skips(_enter, match="no further session")
        assert token.events == []

    def test_a_token_with_room_is_left_as_before(self) -> None:
        token = _LimitedSoToken(9)
        with _so_login.so_session(_rs(token), _cfg(so_pin="so123")) as sh:
            assert sh != FIXTURE_SESSION
        assert token.opens == 2
        assert FIXTURE_SESSION not in token.closed
