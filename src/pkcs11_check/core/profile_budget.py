"""Optional monotonic allowance for a profile's existing isolated worker loop."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from time import monotonic

_DEADLINE: ContextVar[float | None] = ContextVar("pkcs11_profile_deadline", default=None)


class ProfileBudgetExpiredError(Exception):
    """The allowance expired before a worker launched; not a native timeout."""


def budget_deadline(seconds: int) -> float:
    return monotonic() + seconds


def seconds_remaining(deadline: float | None = None) -> float | None:
    if deadline is None:
        deadline = _DEADLINE.get()
    return None if deadline is None else deadline - monotonic()


@contextmanager
def profile_deadline(deadline: float | None) -> Iterator[None]:
    """Bind the allowance to in-process delegation, never to ambient env."""
    token = _DEADLINE.set(deadline)
    try:
        yield
    finally:
        _DEADLINE.reset(token)
