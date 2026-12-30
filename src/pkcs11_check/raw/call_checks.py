"""What the memory checks did for each call, for a program that decides after every call.

A return value says what the module answers. The memory checks of `red_zones` say what it did to
the memory of the caller. Two calls can both return CKR_OK, and only one of them was looked at. ::

    with call_checks.observe() as seen:
        rv = raw.C_Digest(session, data, len(data), out, byref(length))
    [call] = seen.calls
    if rv == CKR_OK and call.checks["written"].state == "done" and not call.findings:
        ...

Only calls through `RawPKCS11` in this thread are seen, not those of a probe process. Nothing is
taken away from the test: `red_zones.take_findings` still gives each finding once.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, get_args

if TYPE_CHECKING:
    from .red_zones import Finding

#: `outputs`: a write in front of a buffer of the caller, or behind it.
#: `inputs`: a change of what the module only has to read.
#: `written`: output that the module reports and did not write.
#: `neighbours`: a read or a write in the page next to the data.
Name = Literal["outputs", "inputs", "written", "neighbours"]
NAMES: tuple[Name, ...] = get_args(Name)

#: `done`: all of the call was looked at. `partly`: some of it was not, see the reasons.
#: `left out`: none of it was. `nothing`: the call has nothing for this check.
#: `off`: not switched on, or this system cannot do it. `unknown`: the call did not come back, or
#: it was no call of a module.
State = Literal["done", "partly", "left out", "nothing", "off", "unknown"]


class Check(NamedTuple):
    state: State
    reasons: tuple[str, ...] = ()


@dataclass
class CallChecks:
    """One call. It is complete when the call has returned."""

    #: The place of the call in the observation, from 1. An observation inside another one goes on
    #: with the numbers of the outer one, so that a call has the same number in both.
    number: int
    function: str
    #: None: the call did not return.
    rv: int | None = None
    #: What the module did in this call.
    findings: tuple[Finding, ...] = ()
    #: What is about an earlier call, and was seen after this one: the module used memory that it
    #: had to leave alone since then.
    late: tuple[Finding, ...] = ()
    _done: set[Name] = field(default_factory=set, repr=False)
    _off: set[Name] = field(default_factory=set, repr=False)
    _reasons: dict[Name, list[str]] = field(default_factory=dict, repr=False)
    _unknown: str = field(default="", repr=False)

    @property
    def checks(self) -> dict[Name, Check]:
        return {name: self._check(name) for name in NAMES}

    def record(self) -> dict[str, Any]:
        """All of it for JSON. No values, addresses or handles are in it."""
        return {
            "number": self.number,
            "function": self.function,
            "rv": self.rv,
            "checks": {
                name: {"state": check.state, "reasons": list(check.reasons)}
                for name, check in self.checks.items()
            },
            "findings": [each._asdict() for each in self.findings],
            "late": [each._asdict() for each in self.late],
        }

    def _check(self, name: Name) -> Check:
        reasons = tuple(self._reasons.get(name, ()))
        if self._unknown or self.rv is None:
            return Check("unknown", (self._unknown,) if self._unknown else ())
        if name in self._off:
            return Check("off")
        if name in self._done:
            return Check("partly" if reasons else "done", reasons)
        return Check("left out", reasons) if reasons else Check("nothing")

    # -- what `red_zones` tells --------------------------------------------------------------
    def did(self, *names: Name) -> None:
        self._done.update(names)

    def is_off(self, name: Name) -> None:
        self._off.add(name)

    def left_out(self, why: str, names: tuple[Name, ...] = NAMES) -> None:
        for name in names:
            known = self._reasons.setdefault(name, [])
            if why not in known:
                known.append(why)

    def is_unknown(self, why: str) -> None:
        self._unknown = why

    def found(self, finding: Finding) -> None:
        if finding.how in ("read later", "wrote later"):
            self.late += (finding,)
        else:
            self.findings += (finding,)


@dataclass
class Observation:
    """The calls since `observe`, in their order."""

    calls: list[CallChecks] = field(default_factory=list)
    #: How many calls came after the last one that is kept.
    not_kept: int = 0


_local = threading.local()


@contextmanager
def observe(most: int = 1000) -> Iterator[Observation]:
    """Note for each call what the memory checks did, at most for the first ``most`` calls."""
    outer: tuple[tuple[Observation, int], ...] = getattr(_local, "observers", ())
    if not outer:
        _local.count = 0
    seen = Observation()
    _local.observers = (*outer, (seen, most))
    try:
        yield seen
    finally:
        _local.observers = outer


def is_observing() -> bool:
    return bool(getattr(_local, "observers", ()))


def begin(function: str) -> CallChecks | None:
    """The notes for a call that comes now. None: nobody wants them."""
    if not (observers := getattr(_local, "observers", ())):
        return None
    _local.count += 1
    call = CallChecks(_local.count, function)
    for seen, most in observers:
        if len(seen.calls) < most:
            seen.calls.append(call)
        else:
            seen.not_kept += 1
    return call


__all__ = ["NAMES", "CallChecks", "Check", "Observation", "is_observing", "observe"]
