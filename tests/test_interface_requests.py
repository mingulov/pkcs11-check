"""C_GetInterface and C_GetInterfaceList: faulty modules, and right ones of each version."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_interface_requests as requests
from pkcs11_check.testcases._probes import interface_requests as probe
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, outcome

NO_SKIP_OR_XFAIL = True
OK, ARGUMENTS_BAD = int(ck.CKR_OK), int(ck.CKR_ARGUMENTS_BAD)
STANDARD = probe.STANDARD_NAME


class Module:
    """It offers interfaces ``(name, version)`` and answers ``refusal`` if none fits."""

    def __init__(
        self,
        *offered: tuple[bytes, tuple[int, int]],
        refusal: int = ARGUMENTS_BAD,
        fault: str = "",
    ) -> None:
        self.refusal, self.fault = refusal, fault
        self.lists = [ck.CK_VERSION(*version) for _name, version in offered]
        self.names = [ctypes.create_string_buffer(name) for name, _version in offered]
        self.offered = offered
        self.entries = (ck.CK_INTERFACE * len(offered))()
        for number, entry in enumerate(self.entries):
            self._fill(entry, number)

    def _fill(self, entry: Any, number: int) -> None:
        if self.fault != "no name":
            entry.pInterfaceName = ctypes.addressof(self.names[number])
        if self.fault != "no function list":
            entry.pFunctionList = ctypes.addressof(self.lists[number])

    def get_interface(self, name: Any, version: Any, out: Any, _flags: int) -> int:
        wanted = None if name is None else ctypes.string_at(name)
        number = (version.contents.major, version.contents.minor) if version else None
        for place, (its_name, its_version) in enumerate(self.offered):
            if self.fault == "any name" or wanted in (None, its_name):
                if self.fault == "any version" or number in (None, its_version):
                    out._obj.contents = self.entries[place]
                    return OK
        return OK if self.fault == "null" else self.refusal

    def get_list(self, room: Any, count: Any) -> int:
        places, count._obj.value = count._obj.value, len(self.entries)
        if not room:
            return OK
        enough = places >= len(self.entries)
        if self.fault == "keeps the count":
            count._obj.value = places
        written = self.entries if enough or self.fault == "writes all" else []
        if self.fault == "writes what fits":  # allowed: nothing is written behind the list
            written = list(self.entries)[:places]
        for number, entry in enumerate(written):
            room[number] = entry
        if self.fault == "says ok" or enough:
            return OK
        return self.refusal if self.fault == "other code" else int(ck.CKR_BUFFER_TOO_SMALL)


V240, V30, V32 = ((STANDARD, version) for version in ((2, 40), (3, 0), (3, 2)))
OWN = (b"Vendor Example", (1, 0))


def _run(
    ask: Callable[[Any], None],
    judge: Callable[[str], None],
    function: Any,
    capsys: pytest.CaptureFixture[str],
) -> str:
    ask(function)
    output = capsys.readouterr().out
    return outcome(lambda: judge(output))


def _interfaces(module: Module, capsys: pytest.CaptureFixture[str]) -> str:
    return _run(probe.ask_for_interfaces, requests.judge_interfaces, module.get_interface, capsys)


def _lists(module: Module, capsys: pytest.CaptureFixture[str]) -> str:
    return _run(probe.ask_for_lists, requests.judge_lists, module.get_list, capsys)


@pytest.mark.parametrize("offered", [(V240,), (V30, V240), (V32, V30, V240, OWN), (OWN, V32), ()])
@pytest.mark.parametrize("refusal", [ARGUMENTS_BAD, int(ck.CKR_FUNCTION_FAILED), VENDOR])
def test_a_right_answer(capsys: pytest.CaptureFixture[str], offered: Any, refusal: int) -> None:
    assert _interfaces(Module(*offered, refusal=refusal), capsys) == "pass"


@pytest.mark.parametrize(
    ("fault", "words"),
    [
        ("null", "request for version 9.9: CKR_OK, but the pointer to the interface is NULL"),
        ("any version", "version 9.9: CKR_OK, but the function list has the version 3.0"),
        ("any name", "unknown name: CKR_OK, but the interface has the name b'PKCS 11'"),
        ("no name", "anything: CKR_OK, but the interface has no name"),
        ("no function list", "anything: CKR_OK, but the interface has no function list"),
    ],
)
def test_a_wrong_interface(capsys: pytest.CaptureFixture[str], fault: str, words: str) -> None:
    assert _interfaces(Module(V30, V240, fault=fault), capsys) == "fail"
    assert words in str(C.get_records()[-1].summary)


def test_a_module_that_offers_only_240_and_gives_no_pointer(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _interfaces(Module(V240, fault="null"), capsys) == "fail"
    assert "request for version 3.0" in str(C.get_records()[-1].summary)
    assert "request for version 2.40" not in str(C.get_records()[-1].summary)


def test_a_module_that_refuses_every_request(capsys: pytest.CaptureFixture[str]) -> None:
    before = len(get_notes())
    assert _interfaces(Module(V30), capsys) == "pass"
    assert len(get_notes()) == before
    assert _interfaces(Module(), capsys) == "pass"
    (told,) = get_notes()[before:]
    assert "refuses every request" in str(told)


@pytest.mark.parametrize(
    ("ask", "judge", "function", "mark"),
    [
        (probe.ask_for_interfaces, requests.judge_interfaces, "get_interface", "INTERFACE:"),
        (probe.ask_for_lists, requests.judge_lists, "get_list", "LIST:"),
    ],
)
@pytest.mark.parametrize("lost", ["the last", "all"])
def test_an_answer_that_is_missing(
    capsys: pytest.CaptureFixture[str], ask: Any, judge: Any, function: str, mark: str, lost: str
) -> None:
    ask(getattr(Module(V30, V240), function))
    lines = capsys.readouterr().out.splitlines()
    places = [number for number, line in enumerate(lines) if line.startswith(mark)]
    for number in reversed(places[-1:] if lost == "the last" else places):
        del lines[number]
    assert outcome(lambda: judge("\n".join(lines))) == "fail"
    assert C.get_records()[-1].reason == "probe_incomplete"


def test_an_undefined_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert _interfaces(Module(V240, refusal=UNDEFINED), capsys) == "fail"


@pytest.mark.parametrize("fault", ["", "writes what fits"])
@pytest.mark.parametrize("offered", [(V240,), (V30, V240), (V32, V30, V240, OWN)])
def test_a_right_list(capsys: pytest.CaptureFixture[str], offered: Any, fault: str) -> None:
    assert _lists(Module(*offered, fault=fault), capsys) == "pass"


@pytest.mark.parametrize(
    ("fault", "wanted", "words"),
    [
        ("writes all", "fail", "list with 1 places for 2 interfaces: 2 entries written"),
        ("says ok", "fail", "list with 0 places for 2 interfaces: CKR_OK"),
        ("keeps the count", "fail", "list with 5 places for 2 interfaces: CKR_OK, and the number"),
        ("no name", "fail", "2 entries without a name"),
        ("other code", "xfail", "CKR_ARGUMENTS_BAD, not CKR_BUFFER_TOO_SMALL"),
    ],
)
def test_a_wrong_list(
    capsys: pytest.CaptureFixture[str], fault: str, wanted: str, words: str
) -> None:
    assert _lists(Module(V30, V240, fault=fault), capsys) == wanted
    assert words in str(C.get_records()[-1].summary)


@pytest.mark.parametrize(
    ("lines", "wanted"),
    [
        ("ABSENT", "skip"),
        (f"COUNT:0x{int(ck.CKR_FUNCTION_NOT_SUPPORTED):08x}:0", "skip"),
        (f"COUNT:0x{ARGUMENTS_BAD:08x}:0", "xfail"),
        (f"COUNT:0x{UNDEFINED:08x}:0", "fail"),
        ("COUNT:0x00000000:0", "fail"),
        ("COUNT:0x00000000:123456789", "fail"),
    ],
)
def test_no_list_at_all(lines: str, wanted: str) -> None:
    assert outcome(lambda: requests.judge_lists(lines)) == wanted
