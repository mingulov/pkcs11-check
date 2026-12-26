"""`info --compare-interfaces`: which listed interface is called, and what each step says.

The modules here have real function tables whose functions are Python callbacks. So a call
through a table that was not selected is seen.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import interface_comparison as comparison
from pkcs11_check.core.interface_comparison import Outcome, Selector
from pkcs11_check.core.loader import InterfaceDiscovery, P11Module
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import _FUNCTION_TYPES, function_list_header_size
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES
from tests._plain_cli_runner import PlainCliRunner

OK, FAILED = int(ck.CKR_OK), int(ck.CKR_FUNCTION_FAILED)
LOGIN = int(ck.CKR_USER_NOT_LOGGED_IN)
STANDARD = b"PKCS 11"
SHA256 = "SHA256"
PASSED, NOT_TRIED, AMBIGUOUS = Outcome.PASSED, Outcome.NOT_TRIED, Outcome.AMBIGUOUS


class Table:
    """A function list of a small correct module; ``answers`` replaces return values."""

    def __init__(self, version: tuple[int, int], **answers: Any) -> None:
        self.answers = answers
        self.calls: list[str] = []
        pointer = ctypes.sizeof(ctypes.c_void_p)
        size = function_list_header_size() + pointer * (max(FUNCTION_INDICES.values()) + 1)
        self.memory = ctypes.create_string_buffer(size)
        self.memory[0], self.memory[1] = bytes([version[0]]), bytes([version[1]])
        self.functions = []
        for name in dir(self):
            if name.startswith("C_") and name not in answers.get("without", ()):
                function = _FUNCTION_TYPES[name](self._counted(name))
                self.functions.append(function)
                place = function_list_header_size() + pointer * FUNCTION_INDICES[name]
                address = ctypes.cast(function, ctypes.c_void_p).value
                ctypes.c_void_p.from_buffer(self.memory, place).value = address

    @property
    def address(self) -> int:
        return ctypes.addressof(self.memory)

    def _counted(self, name: str) -> Callable[..., int]:
        def call(*args: Any) -> int:
            self.calls.append(name)
            refusal = self.answers.get(name)
            return int(getattr(self, name)(*args) if refusal is None else refusal)

        return call

    def C_Initialize(self, _: Any) -> int:  # noqa: N802
        return OK

    def C_Finalize(self, _: Any) -> int:  # noqa: N802
        return OK

    def C_GetSlotList(self, _present: int, out: Any, count: Any) -> int:  # noqa: N802
        slots = self.answers.get("slots", (7,))
        if out:
            for place, slot in enumerate(slots):
                out[place] = slot
        count[0] = len(slots)
        return OK

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info = ctypes.cast(info, ctypes.POINTER(ck.CK_TOKEN_INFO)).contents
        serial = self.answers.get("serial", b"000731")
        for member in ("label", "manufacturerID", "model", "serialNumber"):
            field = getattr(info, member)
            ctypes.memset(field, 0x20, len(field))
            ctypes.memmove(field, serial, len(serial))
        info.flags = ck.CKF_TOKEN_INITIALIZED
        return OK

    def C_OpenSession(self, _slot: int, flags: int, _a: Any, _n: Any, out: Any) -> int:  # noqa: N802
        assert flags == ck.CKF_SERIAL_SESSION, "a read-only session"
        out[0] = 5
        return OK

    def C_CloseSession(self, _: int) -> int:  # noqa: N802
        return OK

    def C_DigestInit(self, _session: int, _mechanism: Any) -> int:  # noqa: N802
        return OK

    def C_Digest(self, _s: int, data: Any, length: int, out: Any, room: Any) -> int:  # noqa: N802
        value = hashlib.sha256(ctypes.string_at(data, length)).digest()
        value = self.answers.get("digest", value)
        ctypes.memmove(out, value, len(value))
        room[0] = len(value)
        return OK


class Exports:
    """What the library exports, before anything is initialized."""

    def __init__(
        self,
        *entries: tuple[bytes, Table, int],
        legacy: Table | None = None,
        gives: Callable[[Any], tuple[bytes, Table, int] | int | None] | None = None,
        partial: bool = False,
    ) -> None:
        self.entries, self.legacy, self.partial = entries, legacy, partial
        self.gives = gives or self._right_one
        self.asked: list[tuple[bytes, tuple[int, int], int]] = []
        self.kept: list[Any] = []
        self.fills = 0

    def available_function_names(self) -> set[str]:
        return {"C_GetInterfaceList"} if self.entries else set()

    def _right_one(self, asked: Any) -> tuple[bytes, Table, int] | int | None:
        name, version, flags = asked
        for entry in self.entries:
            its_version = (entry[1].memory[0][0], entry[1].memory[1][0])
            if (entry[0], its_version) == (name, version) and entry[2] & flags == flags:
                return entry
        return int(ck.CKR_ARGUMENTS_BAD)

    def _fill(self, place: Any, entry: tuple[bytes, Table, int]) -> None:
        text = ctypes.create_string_buffer(entry[0])
        for each in self.kept:
            if each.value == entry[0]:
                text = each
        self.kept.append(text)
        place.pInterfaceName = ctypes.addressof(text)
        place.pFunctionList = entry[1].address
        place.flags = entry[2]

    def C_GetInterfaceList(self, out: Any, count: Any) -> int:  # noqa: N802
        if out is not None:
            self.fills += 1
            entries = self.entries[: len(self.entries) - (self.partial and self.fills % 2 == 0)]
            for place, entry in enumerate(entries):
                self._fill(out[place], entry)
        count._obj.value = len(self.entries)
        return OK

    def C_GetInterface(self, name: Any, version: Any, out: Any, flags: int) -> int:  # noqa: N802
        asked = (ctypes.string_at(name), (version._obj.major, version._obj.minor), flags)
        self.asked.append(asked)
        given = self.gives(asked)
        if isinstance(given, int):
            return given
        if given is not None:
            interface = ck.CK_INTERFACE()
            self._fill(interface, given)
            self.kept.append(SimpleNamespace(value=None, interface=interface))
            out._obj.contents = interface
        return OK

    def C_GetFunctionList(self, out: Any) -> int:  # noqa: N802
        if self.legacy is None:
            raise AttributeError("C_GetFunctionList")
        ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p))[0] = self.legacy.address
        return OK


def _discovery(exports: Exports) -> InterfaceDiscovery:
    return P11Module(Path("module"), exports).inspect_interfaces()  # type: ignore[arg-type]


def _row(
    exports: Exports,
    selector: Selector | None,
    *,
    reference: str | None = None,
    slot: int | None = 0,
    digest: str | None = SHA256,
) -> tuple[dict[str, Outcome], dict[str, str], comparison.Progress]:
    progress = comparison.Progress()
    comparison.exercise(exports, selector, slot, digest, reference, progress.observe)
    steps = progress.steps()
    assert [each.name for each in steps] == list(comparison.STEPS)
    return {e.name: e.outcome for e in steps}, {e.name: e.detail for e in steps}, progress


def _all(outcome: Outcome) -> dict[str, Outcome]:
    return dict.fromkeys(comparison.STEPS, outcome)


V32 = (3, 2)


def _three_flags() -> tuple[Exports, Table, Table]:
    first, second = Table(V32), Table(V32)
    return Exports((STANDARD, first, 0), (STANDARD, second, 1)), first, second


def test_one_entry_is_selected_and_used_step_by_step() -> None:
    table = Table(V32)
    exports = Exports((STANDARD, table, 1))
    outcomes, _, progress = _row(exports, Selector(STANDARD, V32, 1))
    assert outcomes == _all(PASSED)
    assert progress.identity
    assert exports.asked == [(STANDARD, V32, 1)]
    assert table.calls == [
        "C_Initialize",
        "C_GetSlotList",
        "C_GetSlotList",
        "C_GetSlotList",
        "C_GetTokenInfo",
        "C_GetTokenInfo",
        "C_OpenSession",
        "C_DigestInit",
        "C_Digest",
        "C_CloseSession",
        "C_Finalize",
    ]


def test_the_other_entry_of_one_version_is_never_called() -> None:
    """Flags 0 allow any interface, so the module may give entry 1 for entry 2."""
    first, second = Table(V32), Table(V32)
    exports = Exports((STANDARD, first, 1), (STANDARD, second, 0))
    assert _row(exports, Selector(STANDARD, V32, 1))[0] == _all(PASSED)
    assert first.calls and not second.calls
    first.calls.clear()
    outcomes, details, _ = _row(exports, Selector(STANDARD, V32, 0))
    assert outcomes == _all(NOT_TRIED) | {"look-up": AMBIGUOUS}
    assert "gives entry 1" in details["look-up"]
    assert not first.calls and not second.calls


def test_both_entries_of_one_version_are_selected_by_their_flags() -> None:
    exports, first, second = _three_flags()
    for flags, used, unused in ((0, first, second), (1, second, first)):
        assert _row(exports, Selector(STANDARD, V32, flags))[0] == _all(PASSED)
        assert used.calls and not unused.calls
        used.calls.clear()


@pytest.mark.parametrize(
    ("flags", "wanted"),
    [((0, 1), [None, None]), ((0, None), [None, "flags"]), ((0, 0), ["same name", "same name"])],
)
def test_what_the_list_alone_says(flags: tuple[int | None, ...], wanted: list[str | None]) -> None:
    seen = InterfaceDiscovery(
        "returned", (OK,), 2, 2, (("PKCS 11", 3, 2),) * 2, flags, (STANDARD,) * 2, (1, 2)
    )
    answers = comparison.selectors(seen)
    assert len(answers) == 2
    for number, (answer, words) in enumerate(zip(answers, wanted, strict=True)):
        if words is None:
            assert answer == Selector(STANDARD, V32, flags[number])
        else:
            assert isinstance(answer, comparison.Step)
            assert answer.outcome is AMBIGUOUS and words in answer.detail


def test_a_partial_list_and_a_vendor_layout_are_not_tried() -> None:
    entries = (("PKCS 11", 3, 2), ("Vendor", 3, 2), ("PKCS 11", 9, 9), ("PKCS 11 ", 3, 2))
    names = (STANDARD, b"Vendor", STANDARD, STANDARD + b" ")
    seen = InterfaceDiscovery("returned", (OK,), 4, 4, entries, (0,) * 4, names, (1, 2, 3, 4))
    first, *others = comparison.selectors(seen)
    assert isinstance(first, Selector)
    assert [each.outcome for each in others] == [NOT_TRIED] * 3  # type: ignore[union-attr]
    seen = InterfaceDiscovery("partial", (OK,), 5, 4, entries, (0,) * 4, names, (1, 2, 3, 4))
    assert comparison.selectors(seen)[0].outcome is AMBIGUOUS  # type: ignore[union-attr]


def test_a_list_that_is_partial_now_is_ambiguous() -> None:
    table = Table(V32)
    exports = Exports((STANDARD, table, 0), (b"Vendor", Table(V32), 0), partial=True)
    outcomes, _, _ = _row(exports, Selector(STANDARD, V32, 0))
    assert outcomes["look-up"] is AMBIGUOUS and not table.calls and not exports.asked


def test_an_entry_that_the_list_no_longer_has() -> None:
    table = Table(V32)
    outcomes, details, _ = _row(Exports((STANDARD, table, 0)), Selector(STANDARD, V32, 1))
    assert outcomes["look-up"] is AMBIGUOUS and "changed" in details["look-up"]
    assert not table.calls


@pytest.mark.parametrize(
    ("gives", "outcome", "words"),
    [
        (lambda _: int(ck.CKR_ARGUMENTS_BAD), Outcome.FAILED, "CKR_ARGUMENTS_BAD"),
        (lambda _: None, Outcome.FAILED, "no interface"),
        (lambda _: (STANDARD, Table((3, 0)), 1), Outcome.FAILED, "version 3.0"),
        (lambda _: (b"Vendor", Table(V32), 1), Outcome.FAILED, "another name"),
        (lambda _: (STANDARD, Table(V32), 0), Outcome.FAILED, "flags 0x0"),
        (lambda _: (STANDARD, Table(V32), 1), AMBIGUOUS, "not in the list"),
    ],
)
def test_a_wrong_answer_to_the_request(gives: Any, outcome: Outcome, words: str) -> None:
    table = Table(V32)
    outcomes, details, _ = _row(
        Exports((STANDARD, table, 1), gives=gives), Selector(STANDARD, V32, 1)
    )
    assert outcomes == _all(NOT_TRIED) | {"look-up": outcome}
    assert words in details["look-up"]
    assert not table.calls


@pytest.mark.parametrize(
    ("answers", "step", "outcome", "words", "later"),
    [
        ({"C_Initialize": FAILED}, "initialization", "failed", "CKR_FUNCTION_FAILED", NOT_TRIED),
        ({"C_GetTokenInfo": FAILED}, "same token", "failed", "CKR_FUNCTION_FAILED", NOT_TRIED),
        ({"C_GetSlotList": FAILED}, "same token", "failed", "CKR_FUNCTION_FAILED", NOT_TRIED),
        ({"slots": ()}, "same token", "failed", "no token", NOT_TRIED),
        ({"serial": b"other"}, "same token", "failed", "another token", NOT_TRIED),
        ({"serial": b"\xff"}, "same token", "unknown", "label", PASSED),
        ({"C_OpenSession": FAILED}, "digest", "failed", "C_OpenSession", None),
        ({"C_DigestInit": FAILED}, "digest", "failed", "C_DigestInit", None),
        ({"C_OpenSession": LOGIN}, "digest", "unknown", "no login", None),
        ({"C_OpenSession": ck.CKR_SESSION_COUNT}, "digest", "unknown", "no free session", None),
        ({"C_DigestInit": LOGIN}, "digest", "unknown", "C_DigestInit returned", None),
        ({"C_Digest": LOGIN}, "digest", "unknown", "no login", None),
        ({"C_DigestInit": ck.CKR_OPERATION_NOT_VALIDATED}, "digest", "unknown", "policy", None),
        ({"C_Initialize": LOGIN}, "initialization", "failed", "NOT_LOGGED_IN", NOT_TRIED),
        ({"digest": b"\0" * 32}, "digest", "failed", "another value", None),
        ({"digest": b"\0" * 20}, "digest", "failed", "another value", None),
        ({"without": ("C_Digest",)}, "digest", "failed", "no function C_Digest", None),
        ({"C_CloseSession": FAILED}, "clean-up", "failed", "C_CloseSession", None),
        ({"C_Finalize": FAILED}, "clean-up", "failed", "C_Finalize", None),
    ],
)
def test_each_step_has_a_result_of_its_own(
    answers: dict[str, Any], step: str, outcome: str, words: str, later: Outcome | None
) -> None:
    good = _row(Exports(legacy=Table((2, 40))), None)[2].identity
    table = Table(V32, **answers)
    outcomes, details, _ = _row(
        Exports((STANDARD, table, 0)), Selector(STANDARD, V32, 0), reference=good
    )
    assert outcomes[step] == outcome and words in details[step]
    if later is not None:
        assert outcomes["digest"] is later
    others = {k: v for k, v in outcomes.items() if k not in (step, "digest")}
    initialized = step != "initialization"
    assert others["look-up"] is PASSED
    if initialized:
        assert others.get("clean-up", PASSED) is PASSED
        assert table.calls[-1] == "C_Finalize"
    else:
        assert others["clean-up"] is NOT_TRIED and table.calls == ["C_Initialize"]


def test_what_is_not_offered_is_not_tried() -> None:
    table = Table(V32)
    exports, selector = Exports((STANDARD, table, 0)), Selector(STANDARD, V32, 0)
    outcomes, details, _ = _row(exports, selector, digest=None)
    assert outcomes == _all(PASSED) | {"digest": NOT_TRIED}
    assert "C_OpenSession" not in table.calls and "SHA-256" in details["digest"]
    outcomes, _, _ = _row(exports, selector, slot=None)
    assert outcomes == _all(PASSED) | {"same token": NOT_TRIED, "digest": NOT_TRIED}


def test_the_legacy_function_list_is_a_row_of_its_own() -> None:
    table, legacy = Table(V32), Table((2, 40))
    exports = Exports((STANDARD, table, 0), legacy=legacy)
    assert _row(exports, None)[0] == _all(PASSED)
    assert legacy.calls and not table.calls and not exports.asked and not exports.fills
    outcomes, details, _ = _row(Exports((STANDARD, table, 0)), None)
    assert outcomes["look-up"] is Outcome.FAILED and "not exported" in details["look-up"]


# --- the command ----------------------------------------------------------------------------


def _info(*flags: int | None, slots: bool = True) -> info_cmd.ModuleInfo:
    number = len(flags)
    seen = InterfaceDiscovery(
        "returned" if flags else "not_available",
        (OK,),
        number,
        number,
        (("PKCS 11", 3, 2),) * number,
        flags,
        (STANDARD,) * number,
        tuple(range(1, number + 1)),
    )
    empty = info_cmd.SlotInfo(0, "", False, None, None, ())
    slot = info_cmd.SlotInfo(1, "token", True, None, None, ((SHA256, "0", "0"),))
    names = ("PKCS 11 v3.2",) * number
    return info_cmd.ModuleInfo("m", "3.2", names, (empty, slot) if slots else (), seen)


def _command(
    monkeypatch: pytest.MonkeyPatch,
    info: info_cmd.ModuleInfo,
    *options: str,
    tables: dict[int | None, Table] | None = None,
) -> tuple[int, str, list[tuple[Any, ...]]]:
    started: list[tuple[Any, ...]] = []
    tables = tables or {}

    def isolated(fn: Any, *args: Any, observe: Any = None, **_: Any) -> Any:
        if fn is info_cmd._collect_module_info:
            return info
        _path, selector, slot, digest, reference = args
        started.append(args[1:])
        flags = None if selector is None else selector.flags
        table = tables.get(flags) or Table(V32 if selector else (2, 40), slots=(3, 4))
        exports = Exports((STANDARD, table, flags or 0), legacy=table)
        comparison.exercise(exports, selector, slot, digest, reference, observe)
        return None

    monkeypatch.setattr(info_cmd, "_run_isolated", isolated)
    result = PlainCliRunner().invoke(app, ["info", "--module", __file__, *options])
    return result.exit_code, " ".join(result.output.split()), started


def test_nothing_is_compared_without_the_option(monkeypatch: pytest.MonkeyPatch) -> None:
    code, text, started = _command(monkeypatch, _info(0, 1))
    assert code == 0 and not started
    assert "comparison" not in text.lower()


def test_each_entry_has_a_process_and_the_token_of_the_first_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, text, started = _command(monkeypatch, _info(0, 1), "--compare-interfaces")
    assert code == 0, text
    assert [each[0] for each in started] == [
        None,
        Selector(STANDARD, V32, 0),
        Selector(STANDARD, V32, 1),
    ]
    assert {each[1] for each in started} == {1} and {each[2] for each in started} == {SHA256}
    assert started[0][3] is None and started[1][3] == started[2][3] is not None
    assert text.count("digest: passed") == 3
    assert "Function list of C_GetFunctionList" in text
    assert "000731" not in text


@pytest.mark.parametrize("flags", [(0, None), (0, 0)])
def test_an_entry_without_a_test_stays_visible(
    monkeypatch: pytest.MonkeyPatch, flags: tuple[int | None, ...]
) -> None:
    code, text, started = _command(monkeypatch, _info(*flags), "--compare-interfaces")
    ambiguous = 1 if None in flags else 2
    assert code == 0 and len(started) == 3 - ambiguous
    assert text.count("look-up: ambiguous") == ambiguous
    assert text.count("every other step: not tried") == ambiguous
    assert "2. PKCS 11 v3.2" in text


def test_a_module_with_the_function_list_only(monkeypatch: pytest.MonkeyPatch) -> None:
    code, text, started = _command(monkeypatch, _info(), "--compare-interfaces")
    assert code == 0 and [each[0] for each in started] == [None]
    assert "No other row: no interface was listed" in text


def test_a_failed_step_gives_exit_code_3(monkeypatch: pytest.MonkeyPatch) -> None:
    tables: dict[int | None, Table] = {1: Table(V32, slots=(3, 4), digest=b"\0" * 32)}
    code, text, started = _command(monkeypatch, _info(0, 1), "--compare-interfaces", tables=tables)
    assert code == 3 and len(started) == 3
    assert "digest: failed" in text and "clean-up: passed" in text


def test_no_initialized_token(monkeypatch: pytest.MonkeyPatch) -> None:
    code, text, started = _command(monkeypatch, _info(0, slots=False), "--compare-interfaces")
    assert code == 0 and {each[1:3] for each in started} == {(None, None)}
    assert text.count("same token: not tried") == 2


def dies(_path: str, _selector: Any, _slot: Any, _digest: Any, how: str | None) -> None:
    info_cmd._progress("step", comparison.Step("look-up", PASSED, "fixture"))
    info_cmd._progress("begin", "initialization")
    if how == "exit":
        os._exit(17)
    if how == "hang":
        time.sleep(60)
    raise ValueError("fixture stopped")


@pytest.mark.parametrize(
    ("how", "words"),
    [("exit", "exit code 17"), ("hang", "timed out"), ("raise", "fixture stopped")],
)
def test_a_process_that_ends_early_costs_only_its_own_row(
    monkeypatch: pytest.MonkeyPatch, how: str, words: str
) -> None:
    monkeypatch.setattr(info_cmd, "_exercise_interface", dies)
    monkeypatch.setattr(info_cmd, "_COMPARISON_TIMEOUT", 4.0 if how == "hang" else 60.0)
    steps = info_cmd._compare_one("module", None, 0, SHA256, how).steps()
    assert [each.outcome for each in steps] == [PASSED, Outcome.FAILED, *[NOT_TRIED] * 3]
    assert words in steps[1].detail
