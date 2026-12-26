"""Optional monotonic allowance for a profile's existing isolated worker loop."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from time import monotonic

_DEADLINE: ContextVar[float | None] = ContextVar("pkcs11_profile_deadline", default=None)
_PROFILE: ContextVar[bool] = ContextVar("pkcs11_profile_run", default=False)


class ProfileBudgetExpiredError(Exception):
    """The allowance expired before a worker launched; not a native timeout."""


def budget_deadline(seconds: int) -> float:
    return monotonic() + seconds


def seconds_remaining(deadline: float | None = None) -> float | None:
    if deadline is None:
        deadline = _DEADLINE.get()
    return None if deadline is None else deadline - monotonic()


def is_profile_run() -> bool:
    """Whether ``profile`` started this run, with or without an allowance."""
    return _PROFILE.get()


@contextmanager
def profile_deadline(deadline: float | None) -> Iterator[None]:
    """Bind the allowance to in-process delegation, never to ambient env."""
    token, profile = _DEADLINE.set(deadline), _PROFILE.set(True)
    try:
        yield
    finally:
        _PROFILE.reset(profile)
        _DEADLINE.reset(token)
