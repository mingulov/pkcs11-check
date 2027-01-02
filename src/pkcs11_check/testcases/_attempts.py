"""Several attempts in one test: what the module answered to one is judged whatever ends the next.

A loop that only keeps the answers and judges them at its end loses them if one attempt ends the
test. Inside `Attempts.one` an attempt may end in any way, the others are still made, and the
worst verdict of all is the result of the test.
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Iterator, Sequence
from types import TracebackType

import pytest

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.verdict_code import hides_a_finding, is_missing_function
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal

#: How an attempt can end. An interrupt is no answer of the module.
_ENDS = (Exception, pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception)
#: After these nothing more is tried. OSError is an access violation on Windows.
_STOPS = (OSError, pytest.exit.Exception)


def _ends_all(exc: BaseException) -> bool:
    """Whether nothing more may be tried. The time limit of the test is over only once."""
    at_limit = isinstance(exc, pytest.fail.Exception) and "from pytest-timeout" in str(exc)
    return at_limit or isinstance(exc, _STOPS) or not isinstance(exc, _ENDS)


def _is_skip(end: BaseException) -> bool:
    """The plugin makes a skip of a function that the module does not have.

    Not if a cleanup missed it while a worse end was on its way.
    """
    missing = is_missing_function(end) and not hides_a_finding(end)
    return missing or isinstance(end, pytest.skip.Exception)


def _cut_history(end: BaseException, outer: BaseException | None) -> None:
    """What was being handled before the attempt is not what led to its end."""
    while end.__context__ is not None and end.__context__ is not outer:
        end = end.__context__
    end.__context__ = None


def _rank(end: BaseException) -> int:
    """0 is the worst. The plugin makes a deviation or a skip of a clean refusal."""
    if _is_skip(end):
        return 3
    if isinstance(end, pytest.xfail.Exception):
        return 2
    return 1 if is_clean_refusal(end) else 0


def worst(ends: Sequence[BaseException]) -> BaseException | None:
    """The end that decides the test, the first one of equals. None if there is none.

    A clean refusal takes the other ones along, as the plugin has to judge each.
    """
    chosen = min(ends, key=_rank, default=None)
    if isinstance(chosen, CkrAssertionError) and is_clean_refusal(chosen):
        chosen.also = tuple(
            end for end in ends if isinstance(end, CkrAssertionError) and end is not chosen
        )
    return chosen


class Attempts:
    """``with Attempts() as attempts``, and each attempt in ``with attempts.one()``.

    What ends the test outside of `one` is one more end: nothing is tried after it, and a worse one
    before it still wins. One attempt may be enough, as for one of several keys. Then ``what``
    says "CKM_X: of the wrong keys", and a skip of the others is only noted if one was judged.
    """

    def __init__(self, what: str = "", *, reference: str = "") -> None:
        self._what, self._reference = what, reference
        self._ends: list[BaseException] = []
        self._judged: list[str] = []
        self._skipped: list[BaseException] = []

    def __enter__(self) -> Attempts:
        return self

    @contextlib.contextmanager
    def one(self, name: str = "") -> Iterator[None]:
        outer = sys.exception()
        try:
            yield
        except _ENDS as exc:
            if _ends_all(exc):
                raise
            _cut_history(exc, outer)
            if _is_skip(exc):
                self._skipped.append(exc)
                return
            self._ends.append(exc)
        self._judged.append(name)

    def __exit__(
        self,
        _kind: type[BaseException] | None,
        exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        if exc is not None and _ends_all(exc):
            return
        between: list[BaseException] = [] if exc is None else [exc]
        if self._what and self._judged and self._skipped:
            text = f"{self._what}, only {', '.join(self._judged)} was tried. {self._skipped[0]}"
            note(text, ComplianceLevel.STANDARD, reference=self._reference)
        else:
            between += self._skipped
        end = worst([*self._ends, *between])
        if end is None or end is exc:
            return
        context = end.__context__
        try:
            raise end
        finally:
            end.__context__ = context  # the other attempts are not what led to it
