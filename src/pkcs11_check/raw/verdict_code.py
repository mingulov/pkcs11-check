"""Which return code a test, or a probe process, ended with."""

from __future__ import annotations

import ast
import linecache
import re
import traceback
from typing import Any, NamedTuple

from .rv import CkrAssertionError, ckr_name


class End(NamedTuple):
    #: The error that names the code.
    error: BaseException
    code: str
    #: The codes that the test asked for, if its verdict names them.
    expected: tuple[str, ...] = ()
    #: The function that a verdict is about, if it names one.
    function: str | None = None


#: Verdicts about what the module did, not about what it refused.
_ABOUT_AN_EFFECT = frozenset({"accepted_invalid", "crash", "oracle", "wrong_result"})


def ended_with(exc: BaseException | None) -> End | None:
    """The code that an error or the test's own verdict is about, or None.

    None as well if there is a finding that would be lost with the verdict, see
    `hides_a_finding`.
    """
    while exc is not None:
        if (end := _named_by(exc)) is not None:
            return None if hides_a_finding(end.error, end.code) else end
        if not _is_skip(exc):
            return None  # a finding without a code: it may be about another call
        exc = exc.__context__
    return None


def _named_by(exc: BaseException) -> End | None:
    if isinstance(exc, CkrAssertionError):
        return End(exc, ckr_name(int(exc.rv)))
    record = getattr(exc, "_pkcs11_check_classification", None)
    code = code_of(record)
    if code is None:
        return None
    return End(
        exc,
        code,
        tuple(getattr(record, "expected_ckr", None) or ()),
        getattr(record, "operation", None),
    )


def code_of(record: Any) -> str | None:
    """The code that a verdict of a test is about, or None."""
    reason, code = getattr(record, "reason", None), getattr(record, "actual_ckr", None)
    if record is None or reason in _ABOUT_AN_EFFECT:
        return None
    # Some of these verdicts only have a text that ends with the code, maybe in brackets.
    if code is None and reason == "not_operational":
        said = re.search(r"\b(CKR_\w+)\)?$", record.summary or "")
        code = said and said[1]
    return code


def hides_a_finding(exc: BaseException, code: str | None = None) -> bool:
    """Whether ``exc`` was raised while a finding was on its way, as a cleanup may do.

    The finding is then only in the context of ``exc``. Harmless are ``code`` itself, a skip,
    a function that the module does not have, and whatever the test caught to take another
    route.
    """
    earlier, seen = exc.__context__, {id(exc)}
    while earlier is not None and id(earlier) not in seen:
        if isinstance(earlier, CkrAssertionError):
            harmless = ckr_name(earlier.rv) == code
        else:
            harmless = _is_skip(earlier) or is_missing_function(earlier)
        if not harmless and not _was_caught(earlier, exc):
            return True
        seen.add(id(earlier))
        earlier = earlier.__context__
    return False


def _was_caught(earlier: BaseException, exc: BaseException) -> bool:
    """Whether an ``except`` took ``earlier`` for good, and ``exc`` came up in there.

    Python gives ``exc`` the same context in a ``finally``, at the end of a ``with``, and in
    an ``except`` that raises ``earlier`` again: then ``earlier`` was still on its way.
    """
    came = earlier.__traceback__  # it begins in the function that handles ``earlier``
    lines = {id(frame): line for frame, line in traceback.walk_tb(exc.__traceback__)}
    line = came and lines.get(id(came.tb_frame))
    if came is None or line is None:
        return False
    try:
        tree = ast.parse("".join(linecache.getlines(came.tb_frame.f_code.co_filename)))
    except SyntaxError:
        return False
    for tried in ast.walk(tree):
        if not isinstance(tried, ast.Try) or not _has_line(tried.body, came.tb_lineno):
            continue
        for handler in tried.handlers:
            if _has_line(handler.body, line):
                raised = [each for each in ast.walk(handler) if isinstance(each, ast.Raise)]
                return not any(
                    each.lineno > line
                    and (each.exc is None or getattr(each.exc, "id", None) == handler.name)
                    for each in raised
                )
    return False


def _has_line(block: list[ast.stmt], line: int) -> bool:
    return block[0].lineno <= line <= (block[-1].end_lineno or 0)


def is_missing_function(exc: BaseException) -> bool:
    """Whether the call layer raised ``exc`` for a function that the module does not have."""
    return isinstance(exc, AttributeError) and bool(
        re.fullmatch(r"C_[A-Za-z0-9_]+ not available in this module", str(exc))
    )


def _is_skip(exc: BaseException) -> bool:
    import pytest

    return isinstance(exc, pytest.skip.Exception)


__all__ = ["End", "code_of", "ended_with", "hides_a_finding", "is_missing_function"]
