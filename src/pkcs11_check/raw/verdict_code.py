"""Which return code a test, or a probe process, ended with."""

from __future__ import annotations

import re
from typing import NamedTuple

from .rv import CkrAssertionError, ckr_name


class End(NamedTuple):
    #: The error that names the code.
    error: BaseException
    code: str
    #: The codes that the test asked for, if its verdict names them.
    expected: tuple[str, ...] = ()
    #: The function that a verdict is about, if it names one.
    function: str | None = None


def ended_with(exc: BaseException | None) -> End | None:
    """The code that an error or the test's own verdict is about, or None."""
    while exc is not None:
        if isinstance(exc, CkrAssertionError):
            return End(exc, ckr_name(int(exc.rv)))
        record = getattr(exc, "_pkcs11_check_classification", None)
        code = getattr(record, "actual_ckr", None)
        # What a probe process reports about its setup is a text that ends with the code.
        if code is None and (said := re.search(r"\bCKR_\w+$", getattr(record, "summary", ""))):
            code = said[0]
        if code is not None:
            expected = tuple(getattr(record, "expected_ckr", None) or ())
            return End(exc, code, expected, getattr(record, "operation", None))
        if isinstance(exc, AssertionError) or not isinstance(exc, _outcomes()):
            return None
        exc = exc.__context__  # a verdict that does not name the code it is about
    return None


def _outcomes() -> tuple[type[BaseException], ...]:
    import pytest

    return (pytest.fail.Exception, pytest.skip.Exception, pytest.xfail.Exception)


__all__ = ["End", "ended_with"]
