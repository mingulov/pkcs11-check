"""Tell the reader of a run which listed mechanisms no test called, and which never worked.

A mechanism that the module lists and no test called was not checked at all. Of one that was
refused in every call only the refusal was checked; the reason can also be a mistake in the
tests. The data is in ``coverage.json``; the end of the text output names both. Only a run of
the whole suite says it: a selection of tests leaves most mechanisms out on purpose.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rich.console import Console

_NAMES_SAID = 20
_whole_suite = False


def set_whole_suite(whole: bool) -> None:
    """Say whether the running command runs every test case."""
    global _whole_suite
    _whole_suite = whole


def whole_suite() -> bool:
    return _whole_suite


def describe_never_called(coverage: Mapping[str, Any] | None, *, saved: bool) -> str | None:
    """The mechanisms in ``coverage`` that no test called. ``saved``: coverage.json has them."""
    names = _names(coverage, "not_invoked_names")
    return _describe(names, "that no test called", coverage, saved=saved)


def describe_always_refused(coverage: Mapping[str, Any] | None, *, saved: bool) -> str | None:
    """The listed mechanisms with calls of which none succeeded, so none was really checked."""
    listed = set(_names(coverage, "available_names")) & set(_names(coverage, "invoked_names"))
    refused = sorted(listed - set(_names(coverage, "accepted_names")))
    return _describe(refused, "that it refused in every call", coverage, saved=saved)


def _names(coverage: Mapping[str, Any] | None, key: str) -> list[str]:
    return list(((coverage or {}).get("mechanism_coverage") or {}).get(key) or ())


def _describe(
    names: list[str], what: str, coverage: Mapping[str, Any] | None, *, saved: bool
) -> str | None:
    if not names:
        return None
    count = f"{len(names)} mechanism{'' if len(names) == 1 else 's'}"
    lost = ""
    if coverage is not None and coverage.get("incomplete"):
        lost = " (calls of test processes that ended early are not known)"
    said = ", ".join(names[:_NAMES_SAID])
    if more := len(names[_NAMES_SAID:]):
        where = (
            ", see coverage.json" if saved else " (--output json saves every name in coverage.json)"
        )
        said += f" and {more} more{where}"
    return f"The token lists {count} {what}{lost}: {said}."


def announce_never_called(coverage: Mapping[str, Any] | None, *, saved: bool) -> None:
    """Print both lines, after a run of the whole suite that has something to say."""
    if not _whole_suite:
        return
    for describe in (describe_never_called, describe_always_refused):
        if text := describe(coverage, saved=saved):
            Console(stderr=True).print(
                f"Note: {text}", style="yellow", highlight=False, markup=False, soft_wrap=True
            )


__all__ = [
    "announce_never_called",
    "describe_always_refused",
    "describe_never_called",
    "set_whole_suite",
    "whole_suite",
]
