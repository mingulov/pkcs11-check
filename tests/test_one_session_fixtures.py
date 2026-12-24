"""The session of a test file and the session of a single test, on a token that allows one.

Some files have tests of both kinds. The session of the file stays open between its tests,
so a token with one session has none left for a test that wants its own.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance, fixtures
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_OK, CKR_SESSION_COUNT, CKR_TOKEN_NOT_PRESENT

SLOT = 3


class SmallToken:
    """Counts its sessions and refuses more than it allows."""

    def __init__(self, most: int, refusal: int = int(CKR_SESSION_COUNT)) -> None:
        self.most, self.refusal = most, refusal
        self.open: list[int] = []
        self.asked = self.last = 0
        self.call_log: dict[str, int] = {}

    def start(self, _module: Any, _config: Any, **_how: Any) -> tuple[Any, int, int, bool]:
        self.asked += 1
        if len(self.open) >= self.most:
            raise CkrAssertionError("C_OpenSession", rv=self.refusal)
        self.last += 1
        self.open.append(self.last)
        return self, self.last, SLOT, False

    def end(self, _raw: Any, sh: int, _logged_in: bool, **_how: Any) -> None:
        self.open.remove(sh)

    def C_GetSessionInfo(self, sh: int, _info: Any) -> int:  # noqa: N802
        return int(CKR_OK) if sh in self.open else 0xB3

    def reset_call_log(self) -> None: ...

    def reset_used_mechanisms(self) -> None: ...


@pytest.fixture
def small(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    def make(most: int, refusal: int = int(CKR_SESSION_COUNT)) -> tuple[SmallToken, Any]:
        token = SmallToken(most, refusal)
        monkeypatch.setattr(fixtures, "_open_raw_session", token.start)
        monkeypatch.setattr(fixtures, "_teardown_session", token.end)
        monkeypatch.setattr(fixtures, "_apply_rv_trace", lambda *_a: None)
        return token, SimpleNamespace(raw=token)

    compliance.clear_notes()
    yield make
    compliance.clear_notes()


def session_of_the_file(module: Any) -> Iterator[Any]:
    return fixtures._p11_module_session_holder.__wrapped__(module, object())


def session_of_the_test(module: Any, *, public_only: bool = False) -> Iterator[Any]:
    return fixtures._raw_session_lifetime(module, object(), public_only=public_only)  # type: ignore[arg-type]


@pytest.mark.parametrize("public_only", [False, True])
def test_a_test_gets_its_own_session_although_the_file_has_one(
    small: Any, public_only: bool
) -> None:
    token, module = small(1)
    of_file = session_of_the_file(module)
    holder = next(of_file)
    first = holder.get_session()[0]

    of_test = session_of_the_test(module, public_only=public_only)
    assert token.open == [next(of_test).sh] != [first]
    of_test.close()
    assert token.open == []

    again = holder.get_session()[0]
    assert token.open == [again], "the next test of the file gets a new session"
    of_file.close()
    assert token.open == []


def test_a_token_with_room_is_not_asked_more_often(small: Any) -> None:
    token, module = small(2)
    of_file = session_of_the_file(module)
    kept = next(of_file).get_session()[0]
    of_test = session_of_the_test(module)
    next(of_test)
    assert kept in token.open and token.asked == 2
    of_test.close()
    of_file.close()


def test_a_refusal_for_another_reason_stays_the_finding(small: Any) -> None:
    token, module = small(1, int(CKR_TOKEN_NOT_PRESENT))
    of_file = session_of_the_file(module)
    kept = next(of_file).get_session()[0]
    with pytest.raises(CkrAssertionError) as refused:
        next(session_of_the_test(module))
    assert refused.value.rv == int(CKR_TOKEN_NOT_PRESENT)
    assert token.open == [kept] and token.asked == 2
    of_file.close()


def test_a_refusal_with_no_session_of_the_file_stays_the_finding(small: Any) -> None:
    token, module = small(0)
    with pytest.raises(CkrAssertionError):
        next(session_of_the_test(module))
    of_file = session_of_the_file(module)
    next(of_file)  # not opened yet
    with pytest.raises(CkrAssertionError):
        next(session_of_the_test(module))
    of_file.close()
    with pytest.raises(CkrAssertionError):
        next(session_of_the_test(module))
    assert token.asked == 3


def test_a_token_that_declares_more_sessions_gets_a_note(small: Any) -> None:
    token, module = small(1)

    def token_info(_slot: int, info: Any) -> int:
        info._obj.ulMaxSessionCount = info._obj.ulMaxRwSessionCount = 0  # no practical limit
        return int(CKR_OK)

    token.C_GetTokenInfo = token_info
    of_file = session_of_the_file(module)
    next(of_file).get_session()
    of_test = session_of_the_test(module)
    next(of_test)
    of_test.close()
    of_file.close()
    assert ["no practical limit" in each.description for each in compliance.get_notes()] == [True]


def test_a_token_that_refuses_even_then_is_asked_once_more_only(small: Any) -> None:
    token, module = small(1)
    of_file = session_of_the_file(module)
    next(of_file).get_session()
    token.most = 0  # the closed session still counts
    with pytest.raises(CkrAssertionError) as refused:
        next(session_of_the_test(module))
    assert refused.value.rv == int(CKR_SESSION_COUNT) and token.asked == 3
    of_file.close()
