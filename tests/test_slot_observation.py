"""``slot-events`` with a scripted module of two slots. No reader and no real token."""

from __future__ import annotations

import ctypes
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.cli import slot_events_cmd
from pkcs11_check.cli.info_cmd import InfoQueryCrashError, InfoQueryError
from pkcs11_check.core.slot_observation import Outcome, Report, What, observe
from pkcs11_check.core.time_factor import slow_module_advice
from pkcs11_check.raw import types_std as ck

A, B = 70, 71
CARD, OTHER, SOFT = b"SERIAL-CARD", b"SERIAL-OTHER", b"SERIAL-SOFT"


@dataclass
class _Readers:
    """Two slots, and what happens before each poll."""

    cards: dict[int, bytes | None] = field(default_factory=lambda: {A: CARD, B: SOFT})
    script: list[Callable[[_Readers], None]] = field(default_factory=list)
    #: One flag for each slot, as the standard says.
    flags: dict[int, None] = field(default_factory=dict)
    answer: int = int(ck.CKR_NO_EVENT)
    unreadable: set[int] = field(default_factory=set)
    polls: int = 0
    wait_flags: set[int] = field(default_factory=set)
    now: float = 0.0
    names: frozenset[str] = frozenset({"C_WaitForSlotEvent"})

    def put(self, slot: int, card: bytes | None, *, event: bool = True) -> None:
        self.cards[slot] = card
        if event:
            self.flags[slot] = None

    def available_function_names(self) -> set[str]:
        return set(self.names)

    def C_GetSlotList(self, present: int, room: Any, count: Any) -> int:  # noqa: N802
        slots = [slot for slot, card in self.cards.items() if card is not None or not present]
        if room is not None:
            for place, slot in enumerate(slots):
                room[place] = slot
        count._obj.value = len(slots)
        return 0

    def C_GetSlotInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(ck.CKF_TOKEN_PRESENT) if self.cards[slot] is not None else 0
        return 0

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        card = self.cards[slot]
        if card is None:
            return int(ck.CKR_TOKEN_NOT_PRESENT)
        if slot in self.unreadable:
            return int(ck.CKR_TOKEN_NOT_RECOGNIZED)
        told = info._obj if hasattr(info, "_obj") else info.contents
        for name, value in (("label", b"card"), ("serialNumber", card), ("model", b"m")):
            size = getattr(type(told), name).size
            where = ctypes.addressof(told) + getattr(type(told), name).offset
            ctypes.memmove(where, value.ljust(size), size)
        where = ctypes.addressof(told) + type(told).manufacturerID.offset
        ctypes.memmove(where, b"maker".ljust(32), 32)
        told.flags = 0
        return 0

    def C_WaitForSlotEvent(self, flags: int, slot: Any, _reserved: Any) -> int:  # noqa: N802
        self.wait_flags.add(int(flags))
        if self.polls < len(self.script):
            self.script[self.polls](self)
        self.polls += 1
        if not self.flags:
            return self.answer
        slot._obj.value = next(iter(self.flags))
        del self.flags[slot._obj.value]
        return 0


def _sleep(readers: _Readers) -> Callable[[float], None]:
    def sleep(seconds: float) -> None:
        readers.now += seconds

    return sleep


def _watch(readers: _Readers, slot: int = A, seconds: float = 5) -> Report:
    return observe(readers, slot, seconds, clock=lambda: readers.now, sleep=_sleep(readers))


def _kinds(report: Report) -> list[tuple[int, What]]:
    return [(each.slot_id, each.what) for each in report.events]


def test_a_card_leaves_and_comes_back() -> None:
    readers = _Readers(script=[lambda r: r.put(A, None), lambda r: r.put(A, CARD)])
    report = _watch(readers)
    assert report.outcome is Outcome.CONFIRMED and report.came_back
    assert _kinds(report) == [(A, What.LEFT), (A, What.ARRIVED)]
    assert readers.polls == 2 and readers.wait_flags == {int(ck.CKF_DONT_BLOCK)}


def test_no_serial_number_is_in_the_report() -> None:
    readers = _Readers(script=[lambda r: r.put(A, OTHER)])
    text = json.dumps(_watch(readers).as_json())
    assert "SERIAL" not in text and json.loads(text)["version"] == 1


def test_the_card_is_followed_when_the_order_of_the_slots_changes() -> None:
    def reorder(readers: _Readers) -> None:
        readers.cards = {B: SOFT, A: None}
        readers.put(A, CARD)

    report = _watch(_Readers(script=[lambda r: r.put(A, None), reorder]))
    assert report.came_back and (report.position_before, report.position_after) == (0, 1)


def test_the_card_comes_back_in_the_other_reader() -> None:
    readers = _Readers(
        cards={A: CARD, B: None}, script=[lambda r: r.put(A, None), lambda r: r.put(B, CARD)]
    )
    report = _watch(readers)
    assert _kinds(report) == [(A, What.LEFT), (B, What.ARRIVED)] and report.came_back


def test_two_events_in_any_order_are_both_explained() -> None:
    def swap(readers: _Readers) -> None:
        readers.put(B, CARD)
        readers.put(A, SOFT)

    report = _watch(_Readers(script=[swap]))
    assert _kinds(report) == [(B, What.ARRIVED), (A, What.LEFT)]
    assert report.outcome is Outcome.CONFIRMED and report.came_back


def test_two_changes_before_a_poll_are_not_called_confirmed() -> None:
    def out_and_in(readers: _Readers) -> None:
        readers.put(A, None)
        readers.put(A, CARD)

    report = _watch(_Readers(script=[out_and_in]))
    assert report.outcome is Outcome.UNCLEAR and _kinds(report) == [(A, What.SAME)]


def test_a_different_card_is_not_the_one_that_left() -> None:
    script = [lambda r: r.put(A, None), lambda r: r.put(A, OTHER)]
    report = _watch(_Readers(script=script))
    assert _kinds(report) == [(A, What.LEFT), (A, What.ANOTHER)]
    assert not report.came_back and "did not come back" in report.detail


def test_a_quiet_token_shows_no_event_and_the_time_is_kept() -> None:
    readers = _Readers()
    report = _watch(readers, B)
    assert report.outcome is Outcome.NO_EVENT and not report.events
    assert readers.now == 5


def test_an_event_of_the_other_slot_is_unrelated() -> None:
    report = _watch(_Readers(script=[lambda r: r.put(B, None)]))
    assert report.outcome is Outcome.UNRELATED and _kinds(report) == [(B, What.OTHER_SLOT)]


def test_a_change_without_an_event_is_told_apart() -> None:
    report = _watch(_Readers(script=[lambda r: r.put(A, None, event=False)]))
    assert report.outcome is Outcome.CHANGED and str(A) in report.detail


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        (ck.CKR_FUNCTION_NOT_SUPPORTED, Outcome.UNSUPPORTED),
        (ck.CKR_GENERAL_ERROR, Outcome.REFUSED),
    ],
)
def test_an_error_ends_the_watch_at_once(answer: int, outcome: Outcome) -> None:
    readers = _Readers(answer=int(answer))
    report = _watch(readers)
    assert report.outcome is outcome and readers.polls == 1 and "returned CKR_" in report.detail


def test_a_missing_function_is_not_called() -> None:
    readers = _Readers(names=frozenset())
    assert _watch(readers).outcome is Outcome.UNSUPPORTED and not readers.polls


@pytest.mark.parametrize(
    "cards", [{A: CARD, B: CARD}, {A: b"", B: SOFT}, {A: None, B: SOFT}], ids=str
)
def test_an_ambiguous_token_is_not_watched(cards: dict[int, bytes | None]) -> None:
    readers = _Readers(cards=cards)
    report = _watch(readers)
    assert report.outcome is Outcome.AMBIGUOUS and report.detail and not readers.polls


def test_a_second_token_with_the_same_identity_stops_the_watch() -> None:
    readers = _Readers(script=[lambda r: r.put(B, CARD)])
    assert _watch(readers).outcome is Outcome.AMBIGUOUS and readers.polls == 1


def test_a_slot_that_is_not_listed_is_named() -> None:
    report = _watch(_Readers(script=[lambda r: r.flags.update({99: None})]))
    assert _kinds(report) == [(99, What.UNKNOWN_SLOT)] and "not in the list" in report.detail


def test_a_card_that_cannot_be_read_yet_is_read_again() -> None:
    def back(readers: _Readers) -> None:
        readers.unreadable.add(A)
        readers.put(A, CARD)

    script = [lambda r: r.put(A, None), back, lambda r: r.unreadable.clear()]
    report = _watch(_Readers(script=script))
    assert _kinds(report) == [(A, What.LEFT), (A, What.ARRIVED)] and report.came_back


@pytest.mark.parametrize("changes", [True, False])
def test_the_command_says_what_it_saw(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    changes: bool,
) -> None:
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    script = [lambda r: r.put(A, None), lambda r: r.put(A, CARD)] if changes else []
    report = _watch(_Readers(script=script))
    module = tmp_path / "module.so"
    module.write_bytes(b"")
    monkeypatch.setattr(slot_events_cmd, "_run_isolated", lambda *_, **__: report)
    arguments = ["slot-events", "--module", str(module), "--output", "json"]
    result = PlainCliRunner().invoke(app, arguments)
    assert result.exit_code == (0 if changes else 1), result.output
    assert json.loads(result.stdout)["outcome"] == report.outcome


def test_a_crash_in_the_last_call_does_not_take_the_result_away(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    (module := tmp_path / "m.so").touch()
    report = _watch(_Readers(script=[lambda r: r.put(A, None), lambda r: r.put(A, CARD)]))

    def crash(*_a: Any, observe: Callable[[str, Any], None], **_k: Any) -> Report:
        observe("report", report)
        raise InfoQueryCrashError(-11)

    monkeypatch.setattr(slot_events_cmd, "_run_isolated", crash)
    result = PlainCliRunner().invoke(app, ["slot-events", "--module", str(module)])
    assert result.exit_code == 3
    assert "Slots before" in result.output and "The token came back" in result.output
    assert "C_Finalize" in result.output and "crashed" in result.output


def test_the_text_of_a_hang_in_the_last_call_is_not_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    (module := tmp_path / "m.so").touch()
    report = _watch(_Readers(script=[lambda r: r.put(A, None), lambda r: r.put(A, CARD)]))
    said = f"module query timed out after 45s; {slow_module_advice()}"

    def hang(*_a: Any, observe: Callable[[str, Any], None], **_k: Any) -> Report:
        observe("report", report)
        raise InfoQueryError(said)

    monkeypatch.setattr(slot_events_cmd, "_run_isolated", hang)
    result = PlainCliRunner().invoke(app, ["slot-events", "--module", str(module)])
    assert result.exit_code == 3
    assert f"{said}. This was in C_Finalize" in result.output


def test_the_result_is_told_before_the_last_call(monkeypatch: pytest.MonkeyPatch) -> None:
    told: list[str] = []
    raw = SimpleNamespace(C_Finalize=lambda _none: told.append("C_Finalize"))
    monkeypatch.setattr(slot_events_cmd, "load_module", lambda *_a, **_k: SimpleNamespace(raw=raw))
    monkeypatch.setattr(slot_events_cmd, "slot_positions", lambda _raw: [A])
    monkeypatch.setattr(slot_events_cmd, "choose_slot", lambda *_a: (0, A))
    monkeypatch.setattr(slot_events_cmd, "observe", lambda *_a, **_k: "the report")
    monkeypatch.setattr(slot_events_cmd, "_progress", lambda kind, _payload: told.append(kind))
    assert slot_events_cmd._watch("m.so", "auto", 0, None, 5) == "the report"
    assert told == ["report", "C_Finalize"]
