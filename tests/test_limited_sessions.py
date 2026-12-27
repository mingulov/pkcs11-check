"""Session tests on tokens that allow few sessions, or only one operation in each.

A small token model stands in for the module: it counts its sessions and refuses more
than it allows. A correct token must never get a failure or an expected failure here.
The second part has a session model for the tests in which two threads share a session.
"""

from __future__ import annotations

import ctypes
import hashlib
import threading
import time
from collections.abc import Iterator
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
    CKR_CANT_LOCK,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases import test_session_exhaustion as tse
from pkcs11_check.testcases import test_session_op_race as race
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


@pytest.mark.parametrize("again", [FIXTURE_SESSION, 101], ids=["of the test", "of another one"])
def test_a_handle_of_a_session_that_is_still_open_fails(
    monkeypatch: pytest.MonkeyPatch, again: int
) -> None:
    """Two sessions cannot have one handle: the end of one would end the other."""

    class Repeats(LimitedToken):
        def C_OpenSession(  # noqa: N802
            self, slot: int, flags: int, app: object, notify: object, handle: Any
        ) -> int:
            rv = super().C_OpenSession(slot, flags, app, notify, handle)
            if self.opens == 5:
                self.sessions.pop(105)
                ctypes.cast(handle, ctypes.POINTER(CK_ULONG)).contents.value = again
            return rv

    token = Repeats(None)
    with pytest.raises(pytest.fail.Exception, match="still open"):
        _run(monkeypatch, token, "test_open_many_sessions")
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("self_contradiction", "C_OpenSession")
    assert _only_the_fixture_session_is_open(token)
    assert len(token.closed) == len(set(token.closed)) == 4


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


def test_only_the_limit_for_read_only_sessions_counts_on_a_write_protected_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    judged: list[dict[str, Any]] = []
    monkeypatch.setattr(tse, "_judge_session_exhaustion", lambda **seen: judged.append(seen))
    name = "test_session_limit_matches_advertised_maxima"
    for _ in range(2):  # found out in the test, and known before
        token = LimitedToken(4, 0, says=(UNKNOWN, 1), fixture_rw=False)
        _run(monkeypatch, token, name)
        assert (judged[-1]["policy"].max_rw, judged[-1]["read_only_refused"]) == (None, True)
        assert judged[-1]["own_opens"] == 3
    assert token.opens == 4, "a known write protection costs no further call"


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


@pytest.mark.parametrize("most", [100, 256, 1000])
def test_the_limit_is_reached_where_the_token_announces_it(
    monkeypatch: pytest.MonkeyPatch, most: int
) -> None:
    token = LimitedToken(most)
    _pass(monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert token.opens == most
    assert _only_the_fixture_session_is_open(token)


@pytest.mark.parametrize("says", [(20, 20), (300, 300), (300, 0)])
def test_more_sessions_than_announced_are_a_deviation(
    monkeypatch: pytest.MonkeyPatch, says: tuple[int, int]
) -> None:
    token = LimitedToken(None, says=says)
    with pytest.raises(pytest.xfail.Exception, match="more sessions than advertised"):
        _run(monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert _only_the_fixture_session_is_open(token)


@pytest.mark.parametrize("says", [(5000, 5000), (0, 0)])
def test_a_limit_out_of_reach_is_not_tried(
    monkeypatch: pytest.MonkeyPatch, says: tuple[int, int]
) -> None:
    token = LimitedToken(None, says=says)
    with pytest.raises(pytest.skip.Exception, match="no refusal"):
        _run(monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert token.opens == 100


def test_a_wrong_count_shows_no_early_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    token = LimitedToken(127, says=(128, 128), refusal=int(CKR_FUNCTION_FAILED))
    known = token.C_GetTokenInfo

    def counts_nothing(slot: int, info: Any) -> int:
        rv = known(slot, info)
        ctypes.cast(info, ctypes.POINTER(CK_TOKEN_INFO)).contents.ulSessionCount = 0
        ctypes.cast(info, ctypes.POINTER(CK_TOKEN_INFO)).contents.ulRwSessionCount = 0
        return rv

    monkeypatch.setattr(token, "C_GetTokenInfo", counts_nothing)
    with pytest.raises(pytest.xfail.Exception, match="does not report correctly"):
        _run(monkeypatch, token, "test_session_limit_matches_advertised_maxima")


def test_a_slow_module_is_not_kept_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tse, "_BEYOND_THE_CAP_SECONDS", -1.0)
    token = LimitedToken(500)
    with pytest.raises(pytest.skip.Exception, match="no refusal"):
        _run(monkeypatch, token, "test_session_limit_matches_advertised_maxima")
    assert token.opens == 100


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


# --- two threads in one session ---------------------------------------------------


class SharedSession:
    """One session that digests. ``fault`` acts on an operation that two threads met in."""

    def __init__(self, fault: str = "") -> None:
        self.fault = fault
        self.data: bytes | None = None
        self.crossed = False  # in the current operation
        self.pairs = 0
        self.release = threading.Event()
        self._inside = 0
        self._lock = threading.Lock()

    def _enter(self) -> None:
        with self._lock:
            self._inside += 1
            self.crossed = self.crossed or self._inside > 1
        time.sleep(0.002)  # long enough for the other thread to come in

    def _leave(self) -> None:
        with self._lock:
            self._inside -= 1

    def _init(self) -> int:
        self._enter()
        try:
            if self.crossed and self.fault == "hang":
                self.release.wait()
            if self.crossed and self.fault == "both refused":
                return int(CKR_FUNCTION_FAILED)
            with self._lock:
                if self.data is None:
                    self.data = b""
                    return OK
            if self.fault == "never refuses" or (self.crossed and self.fault == "both accepted"):
                return OK
            return int(CKR_FUNCTION_FAILED if self.fault == "other code" else CKR_OPERATION_ACTIVE)
        finally:
            self._leave()

    def C_DigestInit(self, _session: int, _mechanism: object) -> int:  # noqa: N802
        return self._init()

    def C_SignInit(self, _session: int, _mechanism: object, _key: int) -> int:  # noqa: N802
        return self._init()

    def C_DigestUpdate(self, _session: int, data: Any, _size: int) -> int:  # noqa: N802
        self._enter()
        self._leave()
        if self.data is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.data += bytes(data)
        return OK

    def C_DigestFinal(self, _session: int, out: Any, size: Any) -> int:  # noqa: N802
        data, self.data = self.data, None
        crossed, self.crossed = self.crossed, False
        self.pairs += crossed
        if data is None or (crossed and self.fault == "lost"):
            return int(CKR_OPERATION_NOT_INITIALIZED)
        result = bytearray(hashlib.sha256(data).digest())
        if crossed and self.fault == "wrong digest":
            result[0] ^= 1
        ctypes.memmove(out, bytes(result), len(result))
        size._obj.value = len(result)
        return OK

    def C_Digest(self, _s: int, data: Any, _size: int, out: Any, size: Any) -> int:  # noqa: N802
        if self.data is not None:
            self.data = bytes(data)
        return self.C_DigestFinal(0, out, size)


@pytest.fixture
def _no_hang_left() -> Iterator[None]:
    yield
    race._hung.clear()


RACES = ("test_digest_init_race", "test_digest_init_then_sign_init_other_thread")


def _race(module: SharedSession, name: str) -> None:
    rs: Any = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda wanted: wanted == "SHA256")
    getattr(race.TestSameSessionInitRace(), name)(rs)


@pytest.mark.parametrize("name", RACES)
def test_a_correct_shared_session_passes(name: str) -> None:
    module = SharedSession()
    _race(module, name)
    assert module.pairs >= race.OVERLAPS
    assert classification.get_records() == []


@pytest.mark.parametrize("name", RACES)
@pytest.mark.parametrize(
    ("fault", "reason"),
    [("wrong digest", "wrong_result"), ("lost", "self_contradiction")],
)
def test_an_accepted_operation_must_give_its_result(name: str, fault: str, reason: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="C_DigestInit returned|C_SignInit returned"):
        _race(SharedSession(fault), name)
    (record,) = classification.get_records()
    assert record.reason == reason
    assert record.detail is not None
    assert len(record.detail["calls"]) == 2


@pytest.mark.parametrize("name", RACES)
def test_a_second_operation_after_the_first_call_returned_fails(name: str) -> None:
    """No threads overlap here, so the standard gives no freedom."""
    with pytest.raises(pytest.fail.Exception, match="was active"):
        _race(SharedSession("never refuses"), name)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("accepted_invalid", "lifecycle")


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("both accepted", "honest_deviation"),
        ("other code", "nonspec_reject"),
    ],
)
@pytest.mark.parametrize("name", RACES)
def test_what_the_standard_leaves_open_is_a_deviation(name: str, fault: str, reason: str) -> None:
    assert_xfails(_race, SharedSession(fault), name)
    (record,) = classification.get_records()
    assert record.reason == reason


def test_a_session_that_refuses_both_threads_and_stays_blocked_fails() -> None:
    with pytest.raises(pytest.fail.Exception, match="blocked after both"):
        _race(SharedSession("both refused"), "test_digest_init_race")


@pytest.mark.parametrize("name", RACES)
def test_calls_that_never_overlap_do_not_pass(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    together = race._run_threads

    def one_after_the_other(*work: Any, first_leads: bool = False) -> list[race.Call]:
        return [together(item)[0] for item in work]  # whatever first_leads says

    monkeypatch.setattr(race, "_run_threads", one_after_the_other)
    monkeypatch.setattr(race, "MAX_PAIRS", 3)
    skipped = assert_skips(_race, SharedSession(), name)
    assert "never overlapped in 3 attempts" in str(skipped)


@pytest.mark.usefixtures("_no_hang_left")
def test_a_call_that_hangs_is_reported_in_bounded_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(race, "HANG_SECONDS", 0.5)
    module = SharedSession("hang")
    try:
        with pytest.raises(pytest.fail.Exception, match="did not return within 0.5 s"):
            _race(module, "test_digest_init_race")
    finally:
        module.release.set()
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("crash", "lifecycle")
    assert race._hung


@pytest.mark.usefixtures("_no_hang_left")
def test_a_hang_of_one_thread_alone_is_reported_too(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(race, "HANG_SECONDS", 0.5)
    module = SharedSession("hang")
    module.crossed = True  # as if an earlier test had left the module in this state
    try:
        with pytest.raises(pytest.fail.Exception, match="C_DigestInit did not return"):
            _race(module, "test_digest_init_race")
    finally:
        module.release.set()


class Library:
    """Records how the library is initialized."""

    def __init__(self, answer: int = OK) -> None:
        self.answer = answer
        self.calls: list[str] = []

    def C_Initialize(self, args: Any) -> int:  # noqa: N802
        self.calls.append("plain" if args is None else f"flags {args._obj.flags}")
        return OK if args is None else self.answer

    def C_Finalize(self, _reserved: None) -> int:  # noqa: N802
        self.calls.append("finalize")
        return OK


def _announce(module: Any) -> Iterator[str | None]:
    return iter(race.threads_announced.__wrapped__(module))  # type: ignore[attr-defined]


def test_the_library_is_told_about_threads_and_then_restored() -> None:
    raw = Library()
    steps = _announce(SimpleNamespace(raw=raw, owns_initialization=True))
    assert next(steps) is None
    assert raw.calls == ["finalize", "flags 2"]
    assert next(steps, "end") == "end"
    assert raw.calls == ["finalize", "flags 2", "finalize", "plain"]


def test_a_library_that_cannot_lock_is_not_raced() -> None:
    raw = Library(int(CKR_CANT_LOCK))
    steps = _announce(SimpleNamespace(raw=raw, owns_initialization=True))
    assert "CKR_CANT_LOCK" in str(next(steps))
    assert raw.calls == ["finalize", "flags 2", "plain"]


@pytest.mark.usefixtures("_no_hang_left")
def test_a_library_with_a_hanging_call_is_left_alone() -> None:
    raw = Library()
    module = SimpleNamespace(raw=raw, owns_initialization=True)
    steps = _announce(module)
    next(steps)
    race._hung.append("C_DigestInit")
    assert next(steps, "end") == "end"
    assert raw.calls == ["finalize", "flags 2"]
    assert module.owns_initialization is False
