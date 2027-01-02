"""Several attempts in one test: all are made and judged, and the worst verdict wins."""

from __future__ import annotations

import itertools
from collections.abc import Callable
from typing import Any

import pytest
import pytest_timeout

from pkcs11_check import compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_ECB,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
)
from pkcs11_check.testcases._attempts import Attempts, worst
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal, judge


def _refusal(rv: int = int(CKR_KEY_SIZE_RANGE), *, clean: bool = True) -> CkrAssertionError:
    exc = CkrAssertionError("refused", rv, "C_EncryptInit")
    exc.wanted_ok = clean
    exc.mechanism = int(CKM_AES_ECB)
    return exc


#: From the worst to the best.
_ENDS: dict[str, Callable[[], BaseException]] = {
    "failure": lambda: pytest.fail.Exception("accepted"),
    "refusal": _refusal,
    "deviation": lambda: pytest.xfail.Exception("a poor code"),
    "skip": lambda: pytest.skip.Exception("no key"),
}


def _try(*ends: BaseException | None, what: str = "keys") -> list[int]:
    made = []
    with Attempts(what) as attempts:
        for number, end in enumerate(ends):
            with attempts.one(f"key {number}"):
                made.append(number)
                if end is not None:
                    raise end
    return made


@pytest.mark.parametrize("names", list(itertools.product(_ENDS, repeat=2)), ids="-".join)
def test_the_worst_end_wins_in_either_order(names: tuple[str, str]) -> None:
    ends = [_ENDS[name]() for name in names]
    with pytest.raises(BaseException) as caught:  # noqa: PT011 - each kind
        _try(*ends)
    order = list(_ENDS)
    assert caught.value is ends[names.index(min(names, key=order.index))]


@pytest.mark.parametrize("error", [TypeError("x"), AssertionError("x"), _refusal(clean=False)])
def test_any_other_error_is_a_failure(error: Exception) -> None:
    for ends in ((error, _refusal()), (_refusal(), error), (error, pytest.skip.Exception("no"))):
        with pytest.raises(type(error)) as caught:
            _try(*ends)
        assert caught.value is error


@pytest.mark.parametrize("name", ["failure", "refusal", "deviation"])
def test_an_attempt_that_works_hides_nothing(name: str) -> None:
    for place in (0, 1):
        ends: list[BaseException | None] = [None, None]
        ends[place] = _ENDS[name]()
        with pytest.raises(type(ends[place])):
            _try(*ends)
    assert _try(None, None) == [0, 1]


def test_a_skip_is_only_said_if_another_attempt_was_judged() -> None:
    compliance.clear_notes()
    assert _try(None, pytest.skip.Exception("no such key")) == [0, 1]
    (told,) = compliance.get_notes()
    assert "only key 0 was tried" in told.description
    assert "no such key" in told.description
    compliance.clear_notes()
    with pytest.raises(pytest.skip.Exception, match="first"):
        _try(pytest.skip.Exception("first"), pytest.skip.Exception("second"))
    assert not compliance.get_notes()


def test_a_skip_counts_if_every_attempt_is_needed() -> None:
    compliance.clear_notes()
    for ends in ((None, pytest.skip.Exception("no")), (pytest.skip.Exception("no"), None)):
        with pytest.raises(pytest.skip.Exception, match="no"):
            _try(*ends, what="")
    assert not compliance.get_notes()


def test_what_ends_the_test_between_two_attempts_hides_nothing() -> None:
    def run(kept: str, later: BaseException) -> None:
        with Attempts("keys") as attempts:
            with attempts.one("first"):
                raise _ENDS[kept]()
            raise later

    with pytest.raises(pytest.fail.Exception, match="accepted"):
        run("failure", pytest.skip.Exception("no session"))
    with pytest.raises(pytest.skip.Exception, match="no session"):
        run("skip", pytest.skip.Exception("no session"))
    with pytest.raises(TypeError):
        run("deviation", TypeError("x"))


@pytest.mark.parametrize("end", [KeyboardInterrupt(), pytest.exit.Exception("stop"), OSError("x")])
def test_an_interrupt_or_a_crash_ends_it_at_once(end: BaseException) -> None:
    """ctypes raises OSError for an access violation on Windows: the module is broken then."""
    made = []
    with pytest.raises(type(end)), Attempts("keys") as attempts:
        for number in range(2):
            with attempts.one(str(number)):
                made.append(number)
                raise end
    assert made == [0]


def test_a_refusal_keeps_its_own_history() -> None:
    """`is_clean_refusal` looks at what came before, and another attempt did not."""
    first, second = _refusal(), pytest.xfail.Exception("a poor code")
    with pytest.raises(CkrAssertionError) as caught:
        _try(second, first)
    assert caught.value.__context__ is None
    assert is_clean_refusal(caught.value)
    with pytest.raises(CkrAssertionError) as after_an_error, Attempts("keys") as attempts:
        with attempts.one("one"):
            try:
                raise TypeError("x")
            except TypeError:
                raise _refusal() from None
    assert isinstance(after_an_error.value.__context__, TypeError)


def test_what_ended_before_the_attempt_is_not_its_history() -> None:
    """The attempts can be made while the end of the test is handled, and that is no cause."""
    first = _refusal()
    with pytest.raises(CkrAssertionError) as caught, Attempts("keys") as attempts:
        try:
            raise TypeError("the end of the test")
        except TypeError:
            with attempts.one("one"):
                raise first
            with attempts.one("two"):
                try:
                    raise _refusal(int(CKR_MECHANISM_INVALID))
                except CkrAssertionError:
                    raise _refusal() from None
    assert caught.value is first and first.__context__ is None
    assert is_clean_refusal(first)
    assert isinstance(first.also[0].__context__, CkrAssertionError)


@pytest.mark.parametrize("name", ["failure", "refusal", "deviation"])
def test_a_missing_function_is_like_a_skip(name: str) -> None:
    """The plugin makes a skip of it, so it must not stand in front of an answer."""
    for turned in (False, True):
        answer = _ENDS[name]()
        ends = [answer, AttributeError("C_SignFinal not available in this module")]
        with pytest.raises(type(answer)) as caught:
            _try(*(reversed(ends) if turned else ends))
        assert caught.value is answer
    with pytest.raises(AttributeError, match="not available"):
        _try(None, AttributeError("C_SignFinal not available in this module"), what="")


def test_a_missing_function_in_a_cleanup_does_not_hide_a_failure() -> None:
    gone = AttributeError("C_SignFinal not available in this module")
    with pytest.raises(AttributeError) as caught, Attempts("keys") as attempts:
        with attempts.one("one"):
            try:
                pytest.fail("a wrong answer")
            finally:
                raise gone
        with attempts.one("two"):
            pytest.xfail("a deviation")
    assert caught.value is gone and isinstance(gone.__context__, pytest.fail.Exception)


def test_nothing_is_tried_after_the_time_limit() -> None:
    made = []
    limit = pytest.fail.Exception(pytest_timeout.PYTEST_FAILURE_MESSAGE % 2.0)
    with pytest.raises(pytest.fail.Exception) as caught, Attempts("keys") as attempts:
        for number in range(2):
            with attempts.one(str(number)):
                made.append(number)
                raise limit
    assert made == [0] and caught.value is limit


@pytest.mark.parametrize("turned", [False, True])
def test_each_refusal_gets_its_verdict(turned: bool) -> None:
    """One is a skip, as the token does not offer it. The other one is a deviation."""
    ends = [_refusal(int(CKR_MECHANISM_INVALID)), _refusal(int(CKR_KEY_SIZE_RANGE))]
    with pytest.raises(CkrAssertionError) as caught:
        _try(*(reversed(ends) if turned else ends))
    verdict: Any = judge(caught.value, lambda _mechanism: False)
    assert verdict[0] == "xfail"
    assert "CKR_KEY_SIZE_RANGE" in verdict[1]


def test_worst_of_nothing_is_nothing() -> None:
    assert worst([]) is None
