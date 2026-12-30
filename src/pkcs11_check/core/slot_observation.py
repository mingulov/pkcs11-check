"""Watch what a client can see when one token leaves its slot and comes back.

``C_WaitForSlotEvent`` is asked without blocking, for a limited time. After each event the slots
are read again, and only a change that the slots show confirms it. PKCS#11 v3.2 section 5.5.4
gives each slot one flag, so several changes can share an event, and the order among slots means
nothing. The token is followed by what it says about itself and never by its position, which
another token can get. No session is opened, and nothing here names a serial number.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from ctypes import byref
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from pkcs11_check.core.target_binding import read_token
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError, get_slot_ids
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_SLOT_ID,
    CK_SLOT_INFO,
    CKF_DONT_BLOCK,
    CKF_TOKEN_PRESENT,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_NO_EVENT,
    CKR_OK,
    CKR_TOKEN_NOT_PRESENT,
)

REPORT_VERSION = 1
_FUNCTION = "C_WaitForSlotEvent"
_POLL_SECONDS = 0.5
#: No module is likely to use this number for a slot.
_UNWRITTEN = CK_SLOT_ID(0x9E3779B97F4A7C15).value


class Outcome(StrEnum):
    CONFIRMED = "target event confirmed"
    CHANGED = "inventory changed without an event"
    UNCLEAR = "event without a visible change"
    UNRELATED = "unrelated event"
    NO_EVENT = "no event seen"
    UNSUPPORTED = "unsupported"
    REFUSED = "refused"
    AMBIGUOUS = "ambiguous identity"


class What(StrEnum):
    LEFT = "the token left this slot"
    ARRIVED = "the token is in this slot"
    SAME = "the token is in this slot as before; it may have left and come back"
    AT_START = "this event was there before the watch began, and nothing has changed"
    ANOTHER = "another token is in the slot where the token was"
    OTHER_SLOT = "a slot without the token"
    UNKNOWN_SLOT = "the module returned a slot that it does not list"
    UNREADABLE = "the module does not say which token is in this slot"


@dataclass(frozen=True)
class Slot:
    """One slot. ``token`` is a name within one observation, such as ``token 1``."""

    slot_id: int
    present: bool
    token: str | None = None
    #: Why a token that is there has no name.
    refused: str | None = None


@dataclass(frozen=True)
class Event:
    seconds: float
    slot_id: int
    what: What


@dataclass
class Report:
    outcome: Outcome = Outcome.NO_EVENT
    detail: str = ""
    target: str | None = None
    before: list[Slot] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    after: list[Slot] = field(default_factory=list)
    came_back: bool = False
    #: Where the token is in the list of slots with a token, which is what ``--slot`` counts.
    position_before: int | None = None
    position_after: int | None = None

    def as_json(self) -> dict[str, Any]:
        return {"version": REPORT_VERSION, **asdict(self)}


class _Tokens:
    """Names for the tokens that were seen. The same content gets the same name."""

    def __init__(self) -> None:
        self._names: dict[str, str] = {}
        self.with_serial: set[str] = set()

    def name(self, identity: str, serial: str) -> str:
        name = self._names.setdefault(identity, f"token {len(self._names) + 1}")
        if serial:
            self.with_serial.add(name)
        return name


def _read_slots(raw: Any, tokens: _Tokens) -> list[Slot]:
    slots = []
    for slot_id in get_slot_ids(raw, token_present=False):
        info = CK_SLOT_INFO()
        rv = int(raw.C_GetSlotInfo(slot_id, byref(info)))
        if rv != CKR_OK:
            slots.append(Slot(slot_id, False, refused=f"C_GetSlotInfo returned {ckr_name(rv)}"))
            continue
        if not info.flags & CKF_TOKEN_PRESENT:
            slots.append(Slot(slot_id, False))
            continue
        read = read_token(raw, slot_id, with_slot_info=False)
        refusal = next((rv for rv in read.token_ckrs if rv != CKR_OK), None)
        if refusal == CKR_TOKEN_NOT_PRESENT:
            slots.append(Slot(slot_id, False))
        elif refusal is not None:
            slots.append(
                Slot(slot_id, True, refused=f"C_GetTokenInfo returned {ckr_name(refusal)}")
            )
        elif read.identity is None or read.changed:
            slots.append(Slot(slot_id, True, refused="the token information is not usable"))
        else:
            serial = read.observation.fields.get("serial", "")
            slots.append(Slot(slot_id, True, tokens.name(read.identity, serial)))
    return slots


def _position(slots: list[Slot], target: str | None) -> int | None:
    present = [each.token for each in slots if each.present]
    return present.index(target) if target is not None and target in present else None


def _what(target: str, was: Slot | None, now: Slot | None) -> What:
    if was is None and now is None:
        return What.UNKNOWN_SLOT
    if now is not None and now.refused is not None:
        return What.UNREADABLE
    had, has = was is not None and was.token == target, now is not None and now.token == target
    if has:
        return What.SAME if had else What.ARRIVED
    return What.LEFT if had else What.OTHER_SLOT


def observe(
    raw: Any,
    slot_id: int,
    seconds: float,
    *,
    tell: Callable[[Event], None] = lambda _: None,
    ready: Callable[[Slot], None] = lambda _: None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Report:
    """Follow the token in ``slot_id`` for so many seconds, or until it left and came back."""
    tokens, report = _Tokens(), Report()
    report.before = report.after = slots = _read_slots(raw, tokens)
    home = next((each for each in slots if each.slot_id == slot_id), None)
    if home is None or home.token is None:
        report.outcome = Outcome.AMBIGUOUS
        report.detail = (home and home.refused) or "the slot has no token now"
        return report
    target = report.target = home.token
    report.position_before = report.position_after = _position(slots, target)
    if target not in tokens.with_serial:
        report.outcome = Outcome.AMBIGUOUS
        report.detail = "the token shows no serial number, so another one could look the same"
        return report

    def is_ambiguous() -> bool:
        if sum(each.token == target for each in slots) < 2:
            return False
        report.outcome = Outcome.AMBIGUOUS
        report.detail = "two slots show the same label, serial number, manufacturer and model"
        return True

    if is_ambiguous():
        return report
    if _FUNCTION not in raw.available_function_names():
        report.outcome = Outcome.UNSUPPORTED
        report.detail = f"{_FUNCTION} is not in the function list"
        return report
    ready(home)

    #: What each slot had when its last event was explained.
    explained = {each.slot_id: each for each in slots}
    #: Slots with an event that the slots do not explain yet, and when it was.
    waiting: dict[int, float] = {}
    begun, refused, left, readable = clock(), "", False, True
    #: Events that the module has at once, before anybody can move a token. Each slot has one flag.
    at_start = len(slots)

    def refresh() -> None:
        nonlocal slots, readable
        try:
            slots, readable = _read_slots(raw, tokens), True
        except (CkrAssertionError, UnconfirmedSlotListError):
            readable = False  # the list can change while it is read; the next round reads again

    def explain(at_the_end: bool = False) -> None:
        nonlocal left
        now = {each.slot_id: each for each in slots}
        for number, when in list(waiting.items()):
            was = explained.get(number)
            what = _what(target, was, now.get(number))
            if at_start and was is not None and was == now.get(number):
                what = What.AT_START
            if what is What.UNREADABLE and not at_the_end:
                continue
            here = now.get(number)
            if what is What.OTHER_SLOT and number == slot_id and here and here.present:
                what = What.ANOTHER
            del waiting[number]
            if here is None:
                explained.pop(number, None)
            elif what is not What.UNREADABLE:
                explained[number] = here
            left = left or what is What.LEFT
            event = Event(round(when, 1), number, what)
            report.events.append(event)
            tell(event)

    while True:
        found = CK_SLOT_ID(_UNWRITTEN)
        rv = int(raw.C_WaitForSlotEvent(CKF_DONT_BLOCK, byref(found), None))
        if rv == CKR_OK:
            waiting.setdefault(found.value, clock() - begun)
        elif rv != CKR_NO_EVENT:
            refused = ckr_name(rv)
            break
        if waiting:
            refresh()
            if readable:
                if is_ambiguous():
                    break
                explain()
        at_start = at_start - 1 if report.events and report.events[-1].what is What.AT_START else 0
        if at_start > 0:
            continue
        came_back = left and any(event.what is What.ARRIVED for event in report.events)
        if (came_back and _position(slots, target) is not None) or clock() - begun >= seconds:
            break
        sleep(_POLL_SECONDS)

    refresh()
    report.after = slots
    if not readable:
        report.detail = "the slots could not be read at the end"
    if report.outcome is Outcome.AMBIGUOUS or is_ambiguous():
        return report
    explain(at_the_end=True)
    report.position_after = _position(slots, target)
    _conclude(report, explained, refused, missing=rv == CKR_FUNCTION_NOT_SUPPORTED)
    return report


def _conclude(report: Report, explained: dict[int, Slot], refused: str, *, missing: bool) -> None:
    kinds = {event.what for event in report.events} - {What.AT_START}
    now = {each.slot_id: each for each in report.after}
    unexplained = [n for n in explained | now if explained.get(n) != now.get(n)]
    report.came_back = What.LEFT in kinds and report.position_after is not None
    if What.LEFT in kinds or What.ARRIVED in kinds:
        report.outcome = Outcome.CONFIRMED
    elif missing and not kinds:
        report.outcome = Outcome.UNSUPPORTED
    elif refused:
        report.outcome = Outcome.REFUSED
    elif unexplained:
        report.outcome = Outcome.CHANGED
    elif kinds & {What.SAME, What.UNREADABLE}:
        report.outcome = Outcome.UNCLEAR
    elif kinds:
        report.outcome = Outcome.UNRELATED
    notes = [report.detail] if report.detail else []
    if refused:
        notes.append(f"{_FUNCTION} returned {refused}")
    if unexplained:
        listed = ", ".join(map(str, unexplained))
        notes.append(f"changed without an event of its own: slot ID {listed}")
    if What.LEFT in kinds and not report.came_back:
        notes.append("the token did not come back while this command watched")
    if What.UNKNOWN_SLOT in kinds:
        notes.append(f"{_FUNCTION} returned CKR_OK with a slot that is not in the list of slots")
    report.detail = "; ".join(notes)
