"""Tests that open a further session, on a token that has none to give.

The token model of ``test_limited_sessions`` stands in for the module. A token with a real
limit is never blamed. One that refuses a session below its own declared maximum is.
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_GENERAL_ERROR,
    CKR_PIN_INCORRECT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import _further_session as further
from pkcs11_check.testcases import (
    test_access,
    test_concurrent_sessions,
    test_pin,
    test_session_info,
)
from pkcs11_check.testcases import test_finalize_live_threads as finalize
from pkcs11_check.testcases._probes.runner import ProbeResult
from tests._skip_assert import assert_skips
from tests.test_limited_sessions import FIXTURE_SESSION, INFINITE, UNKNOWN, LimitedToken

RO = int(CKF_SERIAL_SESSION)
RW = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)

# Declarations that do not explain the refusal of a second session.
ODD = [(5, 5), (INFINITE, INFINITE)]
ODD_IDS = ["declares-more", "declares-no-limit"]


@pytest.fixture(autouse=True)
def _clean_records() -> Any:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


class Token(LimitedToken):
    """Counts the reads of the token info; a user is logged in."""

    reads = 0

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        self.reads += 1
        return super().C_GetTokenInfo(slot, info)

    def C_Login(self, session: int, *_args: object) -> int:  # noqa: N802
        assert session in self.sessions, "login in a closed session"
        return int(CKR_USER_ALREADY_LOGGED_IN)


def _rs(token: Token) -> Any:
    return SimpleNamespace(raw=token, sh=FIXTURE_SESSION, slot_id=0)


def _only_noted() -> None:
    """A test about something else leaves the judgement to the test about the limits."""
    assert classification.get_records() == []
    notes = [each.description for each in compliance.get_notes()]  # one for each kind of session
    assert notes and all("CKR_SESSION_COUNT, but the token declares" in each for each in notes)


def _only_own(token: Token) -> None:
    assert list(token.sessions) == [FIXTURE_SESSION]
    assert FIXTURE_SESSION not in token.closed


@pytest.mark.parametrize("says", [None, (UNKNOWN, UNKNOWN)], ids=["declared", "unavailable"])
def test_a_token_with_one_session_lends_the_session_of_the_test(
    says: tuple[int, int] | None,
) -> None:
    token = Token(1, says=says)
    with further.further_or_own_session(_rs(token)) as sh:
        assert sh == FIXTURE_SESSION
    _only_own(token)
    assert classification.get_records() == []


def test_a_further_session_is_closed_after_a_failure() -> None:
    token = Token(3)
    with pytest.raises(RuntimeError), further.further_or_own_session(_rs(token)) as sh:
        assert sh != FIXTURE_SESSION
        raise RuntimeError
    _only_own(token)
    assert token.reads == 0, "the token info is read only after a refusal"


@pytest.mark.parametrize(
    "open_one",
    [
        lambda rs: further.further_or_own_session(rs).__enter__(),
        further.open_alongside,
        further.open_in_place,
    ],
    ids=["own", "alongside", "in-place"],
)
def test_any_other_code_keeps_its_verdict(open_one: Callable[[Any], object]) -> None:
    token = Token(1, refusal=int(CKR_GENERAL_ERROR))
    with pytest.raises(CkrAssertionError) as caught:
        open_one(_rs(token))
    assert caught.value.rv == int(CKR_GENERAL_ERROR)
    assert token.reads == 0
    _only_own(token)


@pytest.mark.parametrize("says", ODD, ids=ODD_IDS)
def test_an_odd_refusal_is_noted_and_the_test_goes_on(says: tuple[int, int]) -> None:
    token = Token(1, says=says)
    with further.further_or_own_session(_rs(token)) as sh:
        assert sh == FIXTURE_SESSION
    assert_skips(further.open_alongside, _rs(token))
    _only_own(token)
    _only_noted()


def _judge_limits(token: Token) -> None:
    test_session_info.TestSessionInfo().test_a_second_session_is_refused_only_with_a_limit(
        _rs(token)
    )
    _only_own(token)


def test_the_test_about_the_limits_judges_a_token_that_declares_none() -> None:
    with pytest.raises(pytest.fail.Exception, match="CKR_SESSION_COUNT"):
        _judge_limits(Token(1, says=(INFINITE, INFINITE)))
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")
    assert record.operation == "C_OpenSession"


@pytest.mark.parametrize(
    "token",
    [Token(9), Token(1), Token(9, 1), Token(1, says=(5, 5)), Token(1, says=(UNKNOWN, UNKNOWN))],
    ids=["many", "one", "one-writer", "shared", "unknown"],
)
def test_the_test_about_the_limits_accepts_every_possible_refusal(token: Token) -> None:
    _judge_limits(token)
    assert classification.get_records() == []


def test_an_unknown_count_may_have_reached_the_maximum() -> None:
    class NoCount(Token):
        def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
            rv = super().C_GetTokenInfo(slot, info)
            info._obj.ulSessionCount = info._obj.ulRwSessionCount = UNKNOWN
            return rv

    further.check_session_count_refusal(NoCount(9), 0, flags=RW)
    assert classification.get_records() == []


def test_the_writer_maximum_does_not_explain_a_read_only_refusal() -> None:
    token = Token(9, 1)
    further.check_session_count_refusal(token, 0, flags=RW)
    assert compliance.get_notes() == []
    further.check_session_count_refusal(token, 0, flags=RO)
    assert len(compliance.get_notes()) == 1


def test_the_finding_can_be_sent_to_another_process() -> None:
    token = Token(1, says=(INFINITE, INFINITE))
    flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
    with pytest.raises(pytest.fail.Exception):
        further.check_session_count_refusal(token, 0, flags=flags, about_limits=True)
    (record,) = classification.get_records()
    assert record.detail is not None and type(record.detail["flags"]) is int


def test_a_reader_is_used_where_no_second_writer_fits() -> None:
    token = Token(4, 1)
    rs = _rs(token)
    sh = further.open_alongside(rs, read_only_ok=True)
    assert token.sessions[sh] is False
    token.C_CloseSession(sh)
    assert_skips(further.open_alongside, rs)
    _only_own(token)


def test_the_session_of_the_test_makes_room() -> None:
    token = Token(1)
    rs = _rs(token)
    sh = further.open_in_place(rs)
    assert token.closed == [FIXTURE_SESSION]
    assert rs.sh == sh
    assert further.own_session_replaced(rs)
    token.C_CloseSession(sh)
    again = further.open_in_place(rs)
    token.C_CloseSession(again)
    assert token.sessions == {}


def test_two_sessions_are_skipped_where_only_one_fits() -> None:
    token = Token(1)
    rs = _rs(token)
    first = further.open_in_place(rs)
    skipped = assert_skips(further.open_in_place, rs, held=1)
    assert further.NO_FURTHER_SESSION in str(skipped)
    assert list(token.sessions) == [first]


def test_two_sessions_fit_a_token_with_two_after_making_room() -> None:
    token = Token(2)
    rs = _rs(token)
    first = further.open_in_place(rs)
    second = further.open_in_place(rs, RO, held=1)
    assert sorted(token.sessions) == sorted([first, second])
    assert token.closed == [FIXTURE_SESSION]


NO_PIN = SimpleNamespace(pin=None)
PIN_TESTS = [
    (test_pin.TestWrongPIN, "test_wrong_pin_does_not_reveal_objects"),
    (test_pin.TestPINEdgeCases, "test_very_long_pin"),
]


@pytest.mark.parametrize(("cls", "name"), PIN_TESTS)
def test_pin_tests_run_in_the_only_session(
    monkeypatch: pytest.MonkeyPatch, cls: type, name: str
) -> None:
    class PinToken(Token):  # refuses every PIN
        def C_Login(self, *_a: Any) -> int:  # noqa: N802
            return int(CKR_PIN_INCORRECT)

        def C_Logout(self, _sh: int) -> int:  # noqa: N802
            return int(CKR_USER_NOT_LOGGED_IN)

    monkeypatch.setattr(test_pin, "find_objects", lambda *_a: [])
    token = PinToken(1)
    getattr(cls(), name)(_rs(token), NO_PIN)
    _only_own(token)
    assert classification.get_records() == []


def _concurrent(monkeypatch: pytest.MonkeyPatch, token: Token) -> list[int]:
    destroyed: list[int] = []
    module = test_concurrent_sessions
    monkeypatch.setattr(module, "skip_if_token_write_protected", lambda *_a: None)
    monkeypatch.setattr(module, "gen_aes_key_or_xfail", lambda *_a, **_k: 41)
    monkeypatch.setattr(module, "destroy_quietly", lambda _r, _s, key: destroyed.append(key))
    try:
        module.TestConcurrentSessions().test_two_sessions_see_same_token_object(_rs(token), None)
    finally:
        assert destroyed == [41], "the token object must not stay"
        _only_own(token)
    return destroyed


def test_a_test_about_two_sessions_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_skips(_concurrent, monkeypatch, Token(1))
    assert classification.get_records() == []


@pytest.mark.parametrize("says", ODD, ids=ODD_IDS)
def test_a_test_about_two_sessions_notes_an_odd_refusal(
    monkeypatch: pytest.MonkeyPatch, says: tuple[int, int]
) -> None:
    assert_skips(_concurrent, monkeypatch, Token(1, says=says))
    _only_noted()


def test_an_earlier_skip_stays_only_for_a_possible_refusal() -> None:
    skipped = assert_skips(test_access.raw_open_session, Token(1), 0, RW)
    assert "CKR_SESSION_COUNT" in str(skipped)
    assert compliance.get_notes() == []
    assert_skips(test_access.raw_open_session, Token(1, says=(5, 5)), 0, RW)
    _only_noted()


def _child(workers: int, fit: int, *, extra: str = "", rc: int = 0) -> ProbeResult:
    """A leg of which only ``fit`` workers get a session."""
    lines = [f"WORKERS:{workers}"]
    lines += [f"WORKER_FAILED:{i}:open_session:0x000000b1" for i in range(fit, workers)]
    lines += [f"WORKER_FAILED:{i}:digest:BrokenBarrierError" for i in range(fit) if fit < workers]
    lines.append(extra)
    return ProbeResult(returncode=rc, stdout="\n".join(lines), stderr="")


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (_child(4, 1), 1),
        (_child(16, 3), 3),
        (_child(4, 4), None),
        (_child(4, 0), None),
        (_child(4, 1, extra="WORKER_FAILED:0:digest:0x00000005"), None),
        (_child(4, 1, extra="WORKER_CRASH:0:digest:0xc0000005"), None),
        (_child(4, 1, extra="CLEANUP_FAILED:close:0x00000005"), None),
        (_child(4, 1, rc=-11), None),
        (_child(4, 4, extra="WORKER_FAILED:first:open_session:0x000000b1"), None),
    ],
    ids=["one", "three", "all", "none", "other-failure", "crash", "cleanup", "died", "first"],
)
def test_only_refused_sessions_shrink_a_finalize_leg(
    result: ProbeResult, expected: int | None
) -> None:
    workers = 16 if expected == 3 else 4
    assert finalize.sessions_the_workers_got(result, workers=workers) == expected


def _finalize(monkeypatch: pytest.MonkeyPatch, token: Token) -> list[int]:
    legs: list[int] = []
    judged: list[int] = []

    def run_probe(_name: str, params: dict[str, Any], **_kwargs: object) -> ProbeResult:
        legs.append(params["workers"])
        return _child(params["workers"], 1)

    monkeypatch.setattr(finalize, "run_probe", run_probe)
    monkeypatch.setattr(finalize, "pin_from_config", lambda _config: None)
    monkeypatch.setattr(
        finalize, "_verdict_from_result", lambda _r, **kwargs: judged.append(kwargs["workers"])
    )
    config = SimpleNamespace(module="m", slot=0)
    finalize._run_finalize_case(
        config, workers=4, join_first=False, context="c", token=lambda: (token, 0)
    )
    assert judged == legs[-1:]
    return legs


def test_a_finalize_leg_uses_the_sessions_there_are(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _finalize(monkeypatch, Token(1)) == [4, 1]
    assert any("instead of 4" in note.description for note in compliance.get_notes())


def test_a_finalize_leg_notes_an_odd_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    _finalize(monkeypatch, Token(9, says=(INFINITE, INFINITE)))
    assert classification.get_records() == []
    assert any("no practical limit" in note.description for note in compliance.get_notes())
