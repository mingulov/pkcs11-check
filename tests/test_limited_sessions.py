"""Session tests on tokens that allow few sessions, or only read-only ones.

A small token model stands in for the module: it counts its sessions and refuses more
than it allows. A correct token must never get a failure or an expected failure here.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_EFFECTIVELY_INFINITE,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKF_RW_SESSION,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases import test_session_exhaustion as tse
from tests._skip_assert import assert_skips, assert_xfails

OK = int(CKR_OK)
SESSION_COUNT = int(CKR_SESSION_COUNT)
UNKNOWN = int(CK_UNAVAILABLE_INFORMATION)
INFINITE = int(CK_EFFECTIVELY_INFINITE)
FIXTURE_SESSION = 7


@pytest.fixture(autouse=True)
def _clean_records() -> Any:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


class LimitedToken:
    """A token with one open session, the one of the test fixture."""

    def __init__(
        self,
        most: int | None,
        most_rw: int | None = None,
        *,
        says: tuple[int, int] | None = None,
        refusal: int = SESSION_COUNT,
        leaks: bool = False,
        fixture_rw: bool = True,
    ) -> None:
        self.most, self.most_rw, self.says = most, most_rw, says
        self.refusal, self.leaks = refusal, leaks
        self.sessions = {FIXTURE_SESSION: fixture_rw}
        self.leaked = 0
        self.opens = 0
        self.closed: list[int] = []

    def _writers(self) -> int:
        return sum(self.sessions.values())

    def C_OpenSession(  # noqa: N802
        self, _slot: int, flags: int, _app: object, _notify: object, handle: Any
    ) -> int:
        self.opens += 1
        writer = bool(flags & CKF_RW_SESSION)
        if writer and self.most_rw == 0:
            return int(CKR_TOKEN_WRITE_PROTECTED)
        if self.most is not None and len(self.sessions) + self.leaked >= self.most:
            return self.refusal
        if writer and self.most_rw is not None and self._writers() >= self.most_rw:
            return self.refusal
        new = 100 + self.opens
        self.sessions[new] = writer
        ctypes.cast(handle, ctypes.POINTER(CK_ULONG)).contents.value = new
        return OK

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self.closed.append(session)
        if self.sessions.pop(session, None) is None:
            return int(CKR_SESSION_HANDLE_INVALID)
        self.leaked += self.leaks
        return OK

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        token = ctypes.cast(info, ctypes.POINTER(CK_TOKEN_INFO)).contents
        most = UNKNOWN if self.most is None else self.most
        most_rw = most if self.most_rw is None else self.most_rw
        token.ulMaxSessionCount, token.ulMaxRwSessionCount = self.says or (most, most_rw)
        token.ulSessionCount = len(self.sessions) + self.leaked
        token.ulRwSessionCount = self._writers() + self.leaked
        return OK


def _run(monkeypatch: pytest.MonkeyPatch, token: LimitedToken, name: str) -> list[int]:
    """Run one test of the file; return the sessions in which a key was made."""
    keys: list[int] = []

    def make_key(_rs: Any, _bits: int, *, sh: int) -> int:
        assert sh in token.sessions, "the key must be made in an open session"
        keys.append(sh)
        return 41

    monkeypatch.setattr(tse, "gen_aes_key_or_xfail", make_key)
    rs: Any = SimpleNamespace(raw=token, sh=FIXTURE_SESSION, slot_id=0)
    if name in ("test_open_many_sessions", "test_session_close_frees_resources"):
        getattr(tse.TestSessionExhaustion(), name)(rs, SimpleNamespace(pin=None))
    else:
        getattr(tse.TestAdvertisedSessionLimits(), name)(rs)
    return keys


def _pass(monkeypatch: pytest.MonkeyPatch, token: LimitedToken, name: str) -> list[int]:
    """Like ``_run``, but a skip or an expected failure is an error of this test too."""
    try:
        return _run(monkeypatch, token, name)
    except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
        raise AssertionError(f"{name} did not pass: {type(exc).__name__}: {exc}") from exc


def _only_the_fixture_session_is_open(token: LimitedToken) -> bool:
    return list(token.sessions) == [FIXTURE_SESSION] and FIXTURE_SESSION not in token.closed


ALL = (
    "test_open_many_sessions",
    "test_session_close_frees_resources",
    "test_session_limit_matches_advertised_maxima",
    "test_session_capacity_returns_after_close",
)


@pytest.mark.parametrize("says", [None, (UNKNOWN, UNKNOWN)], ids=["declared", "unavailable"])
@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize("most", [2, 3])
def test_a_correct_token_with_few_sessions_passes(
    monkeypatch: pytest.MonkeyPatch, most: int, name: str, says: tuple[int, int] | None
) -> None:
    token = LimitedToken(most, says=says)
    _pass(monkeypatch, token, name)
    assert classification.get_records() == []
    assert _only_the_fixture_session_is_open(token)


@pytest.mark.parametrize("says", [None, (UNKNOWN, UNKNOWN)], ids=["declared", "unavailable"])
@pytest.mark.parametrize("name", ALL)
def test_a_correct_token_with_one_session_is_never_blamed(
    monkeypatch: pytest.MonkeyPatch, name: str, says: tuple[int, int] | None
) -> None:
    token = LimitedToken(1, says=says)
    if name in ("test_session_close_frees_resources", "test_session_capacity_returns_after_close"):
        skipped = assert_skips(_run, monkeypatch, token, name)
        assert "no second session" in str(skipped)
    else:
        _pass(monkeypatch, token, name)
    assert classification.get_records() == []
    assert _only_the_fixture_session_is_open(token)


def test_the_only_session_must_still_work_after_the_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _pass(monkeypatch, LimitedToken(1), "test_open_many_sessions") == [FIXTURE_SESSION]


@pytest.mark.parametrize(
    "token",
    [LimitedToken(4, 1), LimitedToken(4, 0, fixture_rw=False)],
    ids=["one-writer", "read-only"],
)
@pytest.mark.parametrize(
    "name",
    [
        "test_open_many_sessions",
        "test_session_close_frees_resources",
        "test_session_capacity_returns_after_close",
    ],
)
def test_read_only_sessions_are_used_where_no_writer_fits(
    monkeypatch: pytest.MonkeyPatch, name: str, token: LimitedToken
) -> None:
    fresh = LimitedToken(token.most, token.most_rw, fixture_rw=token.sessions[FIXTURE_SESSION])
    _pass(monkeypatch, fresh, name)
    assert classification.get_records() == []
    assert fresh.closed, "more sessions were possible, so some must have been opened"
    assert _only_the_fixture_session_is_open(fresh)


def test_the_limit_of_a_write_protected_token_is_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    name = "test_session_limit_matches_advertised_maxima"
    token = LimitedToken(4, 0, fixture_rw=False)
    _pass(monkeypatch, token, name)
    assert len(token.closed) == 3
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, LimitedToken(4, 0, says=(9, 0), fixture_rw=False), name)


def test_limit_with_another_clean_code_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = LimitedToken(3, refusal=int(CKR_GENERAL_ERROR))
    assert_xfails(_run, monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert [record.reason for record in classification.get_records()] == ["nonspec_reject"]
    assert _only_the_fixture_session_is_open(token)


@pytest.mark.parametrize(
    "says",
    [(9, 9), (INFINITE, INFINITE), (9, INFINITE), (9, UNKNOWN)],
    ids=["later", "unlimited", "writers-unlimited", "writers-unavailable"],
)
def test_limit_that_contradicts_the_token_info_fails(
    monkeypatch: pytest.MonkeyPatch, says: tuple[int, int]
) -> None:
    """In the last case a refused read-only session proves that all sessions are meant."""
    token = LimitedToken(3, says=says)
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")
    assert _only_the_fixture_session_is_open(token)


def test_an_undeclared_maximum_for_writers_may_explain_the_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = LimitedToken(9, 3, says=(9, UNKNOWN))
    _pass(monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert classification.get_records() == []
    assert any("does not declare" in note.description for note in compliance.get_notes())
    assert _only_the_fixture_session_is_open(token)


def test_unlimited_token_out_of_memory_is_not_a_contradiction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = LimitedToken(3, says=(INFINITE, INFINITE), refusal=int(CKR_HOST_MEMORY))
    assert_xfails(_run, monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert [record.reason for record in classification.get_records()] == ["nonspec_reject"]


def test_closed_sessions_that_still_count_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    token = LimitedToken(5, leaks=True)
    with pytest.raises(pytest.fail.Exception, match="closed"):
        _run(monkeypatch, token, "test_session_close_frees_resources")
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert _only_the_fixture_session_is_open(token)


def test_a_session_is_closed_when_its_login_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object) -> None:
        raise CkrAssertionError("login", int(CKR_GENERAL_ERROR), "C_Login")

    monkeypatch.setattr(tse, "login_user", refuse)
    token = LimitedToken(5)
    pin = SimpleNamespace(get_secret_value=lambda: "1234")
    rs: Any = SimpleNamespace(raw=token, sh=FIXTURE_SESSION, slot_id=0)
    with pytest.raises(CkrAssertionError):
        tse.TestSessionExhaustion().test_session_close_frees_resources(rs, SimpleNamespace(pin=pin))
    assert _only_the_fixture_session_is_open(token)
