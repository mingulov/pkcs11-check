"""Tell the reader of a run which listed mechanisms no test called.

A mechanism that the module lists and no test called was not checked at all. The data is in
``coverage.json``; the end of the text output names it. Only a run of the whole suite says it:
a selection of tests leaves most mechanisms out on purpose.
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
    mechanisms = (coverage or {}).get("mechanism_coverage") or {}
    names = list(mechanisms.get("not_invoked_names") or ())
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
    return f"The token lists {count} that no test called{lost}: {said}."


def announce_never_called(coverage: Mapping[str, Any] | None, *, saved: bool) -> None:
    """Print the line, after a run of the whole suite that has something to say."""
    if _whole_suite and (text := describe_never_called(coverage, saved=saved)):
        Console(stderr=True).print(
            f"Note: {text}", style="yellow", highlight=False, markup=False, soft_wrap=True
        )


__all__ = ["announce_never_called", "describe_never_called", "set_whole_suite", "whole_suite"]
