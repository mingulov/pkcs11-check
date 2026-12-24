"""Which return code a test, or a probe process, ended with."""

from __future__ import annotations

import re
from typing import NamedTuple

from .rv import CkrAssertionError, ckr_name, is_refusal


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
    reason, code = getattr(record, "reason", None), getattr(record, "actual_ckr", None)
    if record is None or reason in _ABOUT_AN_EFFECT:
        return None
    # Some of these verdicts only have a text that ends with the code, maybe in brackets.
    if code is None and reason == "not_operational":
        said = re.search(r"\b(CKR_\w+)\)?$", record.summary or "")
        code = said and said[1]
    if code is None:
        return None
    return End(exc, code, tuple(record.expected_ckr or ()), record.operation)


def hides_a_finding(exc: BaseException, code: str | None = None) -> bool:
    """Whether ``exc`` was raised while a finding was on its way, as a cleanup may do.

    The finding is then only in the context of ``exc``. Harmless are a skip, a refusal or
    ``code`` itself, and a function that the module does not have: a test may take another
    route after them.
    """
    earlier, seen = exc.__context__, {id(exc)}
    while earlier is not None and id(earlier) not in seen:
        if isinstance(earlier, CkrAssertionError):
            harmless = is_refusal(earlier.rv) or ckr_name(earlier.rv) == code
        else:
            harmless = _is_skip(earlier) or is_missing_function(earlier)
        if not harmless:
            return True
        seen.add(id(earlier))
        earlier = earlier.__context__
    return False


def is_missing_function(exc: BaseException) -> bool:
    """Whether the call layer raised ``exc`` for a function that the module does not have."""
    return isinstance(exc, AttributeError) and bool(
        re.fullmatch(r"C_[A-Za-z0-9_]+ not available in this module", str(exc))
    )


def _is_skip(exc: BaseException) -> bool:
    import pytest

    return isinstance(exc, pytest.skip.Exception)


__all__ = ["End", "ended_with", "hides_a_finding", "is_missing_function"]
