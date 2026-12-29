"""What the interpreter does with the values that the calls return."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw import red_zones
from pkcs11_check.raw import types_std as std
from pkcs11_check.raw.api import _FUNCTION_TYPES
from pkcs11_check.scenario import interpreter
from pkcs11_check.scenario.interpreter import (
    MAX_TOKEN_OBJECTS,
    Interpreter,
    Outcome,
    Settings,
)
from pkcs11_check.scenario.plan import make_plan
from pkcs11_check.scenario.runner import objects_left
from tests._scenario_module import PIN, SECRET, SLOTS, ScenarioModule
from tests.test_scenario_reader import OPEN, SESSION, document, pair

FIRST = '<Object value="${Object.Object[0]}"/>'
SLOT_LIST = pair(
    "C_GetSlotList",
    '<TokenPresent value="true"/><SlotList/>',
    '<SlotList length="1"/>',
) + pair(
    "C_GetSlotList",
    '<TokenPresent value="true"/><SlotList length="1"/>',
    '<SlotList><SlotID value="${SlotList.SlotID[0]}"/></SlotList>',
)
OPEN_FIRST = pair(
    "C_OpenSession",
    '<SlotID value="${SlotList.SlotID[0]}"/><Flags value="SERIAL_SESSION RW_SESSION"/>',
    SESSION,
)


def search(label: str, answer: str = FIRST, length: int = 1) -> str:
    template = f'<Template><Attribute type="LABEL" value="{label}"/></Template>'
    return (
        pair("C_FindObjectsInit", SESSION + template)
        + pair(
            "C_FindObjects", f'{SESSION}<Object length="{length}"/>', f"<Object>{answer}</Object>"
        )
        + pair("C_FindObjectsFinal", SESSION)
    )


def read_label(expected: str, handle: str = FIRST) -> str:
    template = '<Template><Attribute type="LABEL" {}/></Template>'
    return pair(
        "C_GetAttributeValue",
        SESSION + handle + template.format('length="64"'),
        template.format(f'value="{expected}"'),
    )


def sign(value: str = "05" * 8, length: str = 'length="64"') -> str:
    mechanism = '<Mechanism><Type value="SHA256_RSA_PKCS"/></Mechanism>'
    key = '<Key value="${Object.Object[0]}"/>'
    return pair("C_SignInit", SESSION + mechanism + key) + pair(
        "C_Sign",
        f'{SESSION}<Data value="00"/><Signature {length}/>',
        f'<Signature value="{value}"/>',
    )


def session_info(state: str = "RW_PUBLIC_SESSION") -> str:
    return pair(
        "C_GetSessionInfo",
        SESSION,
        f'<SessionInfo><SlotID value="${{SlotList.SlotID[0]}}"/><State value="{state}"/>'
        '<Flags value="SERIAL_SESSION|RW_SESSION"/><DeviceError value="0"/></SessionInfo>',
    )


def run(module: ScenarioModule, *steps: str, **settings: Any) -> list[tuple[str, Outcome]]:
    chosen: dict[str, Any] = {"slot_id": SLOTS[0], "pin": PIN} | settings
    done: list[tuple[str, Outcome]] = []
    plan = make_plan(document(*steps))
    Interpreter(module, plan, Settings(**chosen), lambda *_: None).run(
        lambda step, outcome: done.append((step.function, outcome))
    )
    return done


def statuses(done: list[tuple[str, Outcome]]) -> set[str]:
    return {outcome.status for _, outcome in done}


def test_a_repeated_name_has_the_value_of_the_last_search() -> None:
    module = ScenarioModule()
    done = run(module, OPEN, search("public"), read_label("public"), search("private"), sign())
    assert statuses(done) == {"passed"}
    assert module.calls("C_GetAttributeValue")[0][1] == 1001
    assert module.calls("C_SignInit")[0][2] == 2002


def test_an_empty_search_never_leaves_the_handle_of_an_earlier_one() -> None:
    module = ScenarioModule()
    module.searches = [[1001], []]
    done = run(module, OPEN, search("public"), search("private"), sign())
    assert done[-1][0] == "C_FindObjects"
    assert done[-1][1].status == "incomplete"
    assert module.calls("C_SignInit") == []


def test_an_empty_search_takes_the_value_away_also_if_the_file_expects_nothing() -> None:
    module = ScenarioModule()
    module.searches = [[1001], []]
    done = run(module, OPEN, search("public"), search("private", answer=""), sign())
    assert done[-1] == ("C_SignInit", done[-1][1])
    assert done[-1][1].status == "incomplete"
    assert "step 6 (C_FindObjects) did not return it" in done[-1][1].reason
    assert module.calls("C_SignInit") == []


def test_a_name_of_the_file_loses_its_value_with_an_empty_search() -> None:
    module = ScenarioModule()
    module.searches = [[1001, 1002], [2002]]
    two = '<Object value="${A}"/><Object value="${B}"/>'
    done = run(
        module,
        OPEN,
        search("x", two, 2),
        search("x", two, 2),
        read_label("x", '<Object value="${B}"/>'),
    )
    assert done[-1][1].status == "incomplete"
    assert module.calls("C_GetAttributeValue") == []


def last_search(done: list[tuple[str, Outcome]]) -> str:
    return [outcome.status for name, outcome in done if name == "C_FindObjects"][-1]


def test_a_search_that_misses_an_object_of_the_scenario_failed() -> None:
    module = ScenarioModule()
    module.searches = [[]]
    assert statuses(run(module, OPEN, create(), search("made here"))) == {"passed", "failed"}


def test_a_search_for_something_else_than_the_objects_of_the_scenario_is_incomplete() -> None:
    change, relabel = destroy("${Key}"), change_label("${Key}")
    copied = copy('<Template><Attribute type="LABEL" value="copy"/></Template>', "${Key}")
    close = pair("C_CloseSession", SESSION) + OPEN
    for steps, label, status in (
        ((create(),), "other", "incomplete"),
        ((create(), change), "made here", "incomplete"),
        ((create(), relabel), "made here", "incomplete"),
        ((create(), relabel), "new", "failed"),
        ((create(), copied), "copy", "failed"),
        ((create(), close), "made here", "incomplete"),
    ):
        module = ScenarioModule()
        module.searches = [[]]
        done = run(module, OPEN, *steps, search(label))
        assert (label, last_search(done)) == (label, status)


def test_a_stored_object_has_to_be_found_after_its_session() -> None:
    close = pair("C_CloseSession", SESSION) + OPEN
    for steps, status in (
        ((create(token="true"), close), "failed"),
        # Without a login a private object is not found, and that is right.
        ((login(), create(token="true", private="true"), close), "incomplete"),
        ((login(), create(token="true", private="true"), close, login()), "failed"),
        # Nobody knows which object this was.
        ((create(token="true"), close, search("x"), destroy("${Object.Object[0]}")), "incomplete"),
    ):
        module = ScenarioModule()
        module.searches = [[1001], []] if "C_FindObjects" in str(steps) else [[]]
        done = run(module, OPEN, *steps, search("made here"), destructive=True)
        assert last_search(done) == status


def made_and_destroyed(token: str = "false", answer: str = "") -> tuple[str, ...]:
    return OPEN, create(token=token), destroy("${Key}"), search("made here", answer)


def still_found(is_token: bytes = b"\0") -> ScenarioModule:
    """A module that says the object is destroyed, and finds it after that."""
    module = ScenarioModule()
    module.searches = [[5001]]
    module.attributes = {int(std.CKA_TOKEN): is_token}
    return module


def test_an_object_that_is_found_after_it_was_destroyed_is_a_failure() -> None:
    last = run(still_found(), *made_and_destroyed())
    found = dict(last)["C_FindObjects"]
    assert found.status == "failed"
    assert found.differences == [
        {
            "item": "number of Object elements",
            "expected": "0",
            "observed": "1; the scenario destroyed this object before",
        }
    ]


def test_a_search_that_finds_more_than_the_file_says_shows_it() -> None:
    # A token object with these attributes can be one that an earlier run left there.
    stored = still_found(is_token=b"\1")
    others = ScenarioModule()
    others.searches = [[1001]]
    for module, steps in (
        (stored, made_and_destroyed(token="true")),
        (still_found(is_token=b"\1"), made_and_destroyed()),
        (others, (OPEN, search("x", ""))),
    ):
        found = dict(run(module, *steps, destructive=True))["C_FindObjects"]
        assert (found.status, len(found.variations)) == ("passed", 1)
    assert len(others.calls("C_GetAttributeValue")) == 0


def test_an_exact_comparison_counts_the_objects_of_a_search() -> None:
    for found, answer, status in (
        ([1001], "", "failed"),
        ([1001], FIRST, "passed"),
        ([1001, 1002], FIRST, "failed"),
    ):
        module = ScenarioModule()
        module.searches = [found]
        done = run(module, OPEN, search("x", answer, length=2), exact=True)
        assert (found, last_search(done)) == (found, status)


def test_another_object_of_the_scenario_can_be_the_one_that_is_found() -> None:
    first, second = create(), create("Other")
    module = still_found()
    module.searches = [[5002]]
    done = run(module, OPEN, first, second, destroy("${Key}"), search("made here", ""))
    assert last_search(done) == "passed"
    # Nobody knows the label of this one.
    copied = copy("<Template/>", "${Key}").replace("made here", "x")
    done = run(still_found(), OPEN, first, copied, destroy("${Key}"), search("made here", ""))
    assert last_search(done) == "passed"


def test_a_response_without_the_list_says_nothing_about_it() -> None:
    steps = search("x").replace(f"<Object>{FIRST}</Object>", "")
    module = ScenarioModule()
    module.searches = [[1001]]
    assert dict(run(module, OPEN, steps, exact=True))["C_FindObjects"].variations == []


@pytest.mark.parametrize("rv", ["OK", "FUNCTION_NOT_SUPPORTED"])
def test_a_write_next_to_the_buffer_is_a_failure_whatever_the_module_answers(rv: str) -> None:
    code = int(getattr(std, f"CKR_{rv}"))

    def generate(_: int, out: Any, length: int) -> int:
        for place in range(length + 2):
            out[place] = 0x5A
        return code

    native = _FUNCTION_TYPES["C_GenerateRandom"](generate)

    class Beside(ScenarioModule):
        def _GenerateRandom(self, *arguments: Any) -> int:  # noqa: N802
            return red_zones.call("C_GenerateRandom", native, arguments, None)

    red_zones.forget_everything()
    ask = pair("C_GenerateRandom", f'{SESSION}<RandomData length="16"/>')
    last = run(Beside(), OPEN, ask)[-1][1]
    assert last.status == "failed"
    assert "memory" in last.reason
    assert "2 bytes" in last.differences[-1]["observed"]
    assert red_zones.take_findings() == []


def test_the_rest_of_a_search_does_not_miss_what_was_found_before() -> None:
    module = ScenarioModule()
    module.searches = [[5001], []]
    parts = search("made here").split("<C_FindObjectsFinal>")[0]
    again = "<C_FindObjects>" + parts.split("<C_FindObjects>")[1]
    assert run(module, OPEN, create(), parts + again)[-1][1].status == "incomplete"


def test_a_key_of_a_pair_is_known_by_its_class() -> None:
    keys = (
        '<PublicKeyTemplate/><PrivateKeyTemplate><Attribute type="ID" value="01"/>'
        "</PrivateKeyTemplate>"
    )
    made = pair("C_GenerateKeyPair", SESSION + GENERATE + keys)
    find = search("x").replace(
        '<Attribute type="LABEL" value="x"/>',
        '<Attribute type="CLASS" value="KIND_KEY"/><Attribute type="ID" value="01"/>',
    )
    for kind, status in (("PRIVATE", "failed"), ("PUBLIC", "incomplete")):
        module = ScenarioModule()
        module.searches = [[]]
        assert last_search(run(module, OPEN, made, find.replace("KIND", kind))) == status


def test_the_slot_of_a_session_is_compared_with_the_one_it_was_opened_on() -> None:
    assert statuses(run(ScenarioModule(), SLOT_LIST, OPEN_FIRST, session_info())) == {"passed"}
    module = ScenarioModule()
    module._OpenSession = lambda *a: setattr(a[-1]._obj, "value", 41) or 0  # type: ignore[method-assign]
    module.session_slot = SLOTS[1]
    last = run(module, SLOT_LIST, OPEN_FIRST, session_info())[-1][1]
    assert last.status == "failed"
    assert last.differences == [{"item": "SessionInfo.SlotID", "expected": "7", "observed": "9"}]


def test_only_the_changed_expectation_fails() -> None:
    done = run(ScenarioModule(), SLOT_LIST, OPEN_FIRST, session_info("RW_USER_FUNCTIONS"))
    assert [outcome.status for _, outcome in done] == ["passed", "passed", "passed", "failed"]
    assert done[-1][1].differences == [
        {
            "item": "SessionInfo.State",
            "expected": "RW_USER_FUNCTIONS",
            "observed": "RW_PUBLIC_SESSION",
        }
    ]


def test_the_selected_slot_is_the_first_of_the_list_and_the_real_length_is_used() -> None:
    module = ScenarioModule()
    done = run(module, SLOT_LIST, OPEN_FIRST, slot_id=SLOTS[1])
    assert statuses(done) == {"passed"}  # The file asks for one entry; the module has two.
    assert module.calls("C_OpenSession")[0][0] == SLOTS[1]


def test_no_work_is_done_on_another_token() -> None:
    module = ScenarioModule()
    other = OPEN.replace('SlotID value="7"', 'SlotID value="9"')
    close = pair("C_CloseAllSessions", '<SlotID value="9"/>')
    for step in (other, close):
        assert run(module, step)[-1][1].status == "incomplete"
    assert module.log == []
    # Questions stay possible.
    look = pair("C_GetSlotInfo", '<SlotID value="9"/>')
    assert run(module, look)[-1][1].status == "passed"


def test_another_return_value_ends_the_scenario_and_the_module_is_finalized() -> None:
    module = ScenarioModule()
    module.returns["C_FindObjectsInit"] = int(std.CKR_DEVICE_ERROR)
    done = run(module, pair("C_Initialize"), OPEN, search("x"))
    assert done[-1][0] == "C_FindObjectsInit"
    assert done[-1][1].differences[0]["observed"] == "CKR_DEVICE_ERROR"
    assert module.log[-1][0] == "C_Finalize"


def test_an_expected_error_is_a_pass() -> None:
    module = ScenarioModule()
    module.returns["C_Logout"] = int(std.CKR_USER_NOT_LOGGED_IN)
    done = run(module, OPEN, pair("C_Logout", SESSION, rv="USER_NOT_LOGGED_IN"))
    assert statuses(done) == {"passed"}


def test_an_absent_function_and_an_absent_mechanism_are_skipped() -> None:
    module = ScenarioModule()
    module.absent = {"C_GetSessionInfo"}
    assert run(module, SLOT_LIST, OPEN_FIRST, session_info())[-1][1].status == "skipped"
    module = ScenarioModule()
    module.returns["C_SignInit"] = int(std.CKR_MECHANISM_INVALID)
    assert run(module, OPEN, search("x"), sign())[-1][1].status == "skipped"
    module = ScenarioModule()
    module.returns["C_SignInit"] = int(std.CKR_MECHANISM_INVALID)
    module.mechanisms.append(int(std.CKM_SHA256_RSA_PKCS))
    assert run(module, OPEN, search("x"), sign())[-1][1].status == "failed"


def test_a_length_larger_than_the_buffer_is_a_failure() -> None:
    module = ScenarioModule()
    module.claimed_length = 4096
    last = run(module, OPEN, search("x"), sign())[-1][1]
    assert last.status == "failed"
    assert {"item": "Signature (length)", "expected": "at most 64, the size of the buffer",
            "observed": "4096"} in last.differences  # fmt: skip


@pytest.mark.parametrize(
    ("size", "status", "reason"),
    [
        (1 << 25, "incomplete", "more than this command allows"),
        (1 << 31, "failed", "a length that no caller could use"),
    ],
)
def test_a_length_of_the_module_does_not_take_the_memory(
    size: int, status: str, reason: str
) -> None:
    module = ScenarioModule()
    module.claimed_length = size
    ask = pair("C_Sign", f'{SESSION}<Data value="00"/><Signature/>', '<Signature length="8"/>')
    last = run(module, OPEN, search("x"), ask, sign(length='length="${Signature.length}"'))[-1][1]
    assert last.status == status
    assert reason in last.reason
    assert (str(size) in str(last.differences)) == (status == "failed")
    assert len(module.calls("C_Sign")) == 1


@pytest.mark.parametrize("expected", ["OK", "OPERATION_NOT_INITIALIZED"])
@pytest.mark.parametrize("worked_before", [False, True])
def test_a_missing_function_is_no_failure_unless_it_worked_before(
    expected: str, worked_before: bool
) -> None:
    digest = f'{SESSION}<Data value="00"/><Digest length="32"/>'
    module = ScenarioModule()
    codes = [int(std.CKR_OK)] * worked_before + [int(std.CKR_FUNCTION_NOT_SUPPORTED)]
    module._Digest = lambda *_: codes.pop(0)  # type: ignore[attr-defined]
    steps = [pair("C_Digest", digest)] * worked_before + [pair("C_Digest", digest, "", expected)]
    last = run(module, OPEN, *steps)[-1][1]
    assert last.status == ("failed" if worked_before else "skipped")
    assert "CKR_FUNCTION_NOT_SUPPORTED" in last.reason + str(last.differences)


@pytest.mark.parametrize(("exact", "status"), [(False, "passed"), (True, "failed")])
def test_a_value_that_may_vary_fails_only_in_an_exact_comparison(exact: bool, status: str) -> None:
    template = '<Template><Attribute type="VALUE" {}/></Template>'
    read = pair(
        "C_GetAttributeValue",
        SESSION + FIRST + template.format('length="64"'),
        template.format(f'value="{"00" * 32}"'),
    )
    last = run(ScenarioModule(), OPEN, search("x"), read, exact=exact)[-1][1]
    assert last.status == status
    row = (last.differences or last.variations)[0]
    assert row["observed"] == "32 bytes, not shown; first difference at byte 0"


def test_one_common_entry_of_a_mechanism_list_is_enough() -> None:
    def listed(*names: str) -> str:
        entries = "".join(f'<Type value="{name}"/>' for name in names)
        return pair(
            "C_GetMechanismList",
            '<SlotID value="7"/><MechanismList length="8"/>',
            f"<MechanismList>{entries}</MechanismList>",
        )

    assert run(ScenarioModule(), listed("AES_ECB", "DES_ECB"))[-1][1].status == "passed"
    assert run(ScenarioModule(), listed("DES_ECB"))[-1][1].status == "failed"


def mechanism_list(entries: str, length: str = 'length="8"', rv: str = "OK") -> str:
    return pair(
        "C_GetMechanismList",
        f'<SlotID value="7"/><MechanismList {length}/>',
        f"<MechanismList>{entries}</MechanismList>",
        rv,
    )


def test_an_exact_comparison_wants_every_mechanism_in_any_order() -> None:
    both = '<Type value="AES_ECB"/><Type value="SHA256"/>'
    assert run(ScenarioModule(), mechanism_list(both), exact=True)[-1][1].status == "passed"
    mixed = mechanism_list(both + '<Type value="DES_ECB"/>')
    last = run(ScenarioModule(), mixed, exact=True)[-1][1]
    assert last.status == "failed"
    assert [row["expected"] for row in last.differences] == ["DES_ECB"]


NOT_RETURNED = [("a value", "not returned")]


def not_returned(outcome: Outcome) -> bool:
    found = [(row["expected"], row["observed"]) for row in outcome.differences]
    return outcome.status == "failed" and set(found) == set(NOT_RETURNED)


@pytest.mark.parametrize("entry", ["SHA256", "DES_ECB"])
@pytest.mark.parametrize(
    ("length", "rv"),
    [("", "OK"), ('length="1"', "BUFFER_TOO_SMALL"), ('length="8"', "HOST_MEMORY")],
)
def test_an_entry_of_a_list_that_was_not_returned_is_no_match(
    entry: str, length: str, rv: str
) -> None:
    module = ScenarioModule()
    if rv == "HOST_MEMORY":
        module.returns["C_GetMechanismList"] = int(std.CKR_HOST_MEMORY)
    assert not_returned(run(module, mechanism_list(f'<Type value="{entry}"/>', length, rv))[-1][1])


def test_a_refused_call_returns_no_structure_and_no_attributes() -> None:
    module = ScenarioModule()
    module.returns = dict.fromkeys(
        ("C_GetSessionInfo", "C_GetAttributeValue"), int(std.CKR_DEVICE_ERROR)
    )
    # The buffers of the call hold only zeros, which the module did not write.
    info = '<SessionInfo><State value="RO_PUBLIC_SESSION"/></SessionInfo>'
    state = pair("C_GetSessionInfo", SESSION, info, "DEVICE_ERROR")
    template = '<Template><Attribute type="ID" {}/></Template>'
    read = pair(
        "C_GetAttributeValue",
        SESSION + '<Object value="0"/>' + template.format('length="2"'),
        template.format('value="0000"'),
        "DEVICE_ERROR",
    )
    done = run(module, OPEN, state, read)
    assert [not_returned(outcome) for _, outcome in done] == [False, True, True]
    # The return value alone is still what the file expects.
    plain = pair("C_GetSessionInfo", SESSION, rv="DEVICE_ERROR")
    assert statuses(run(module, OPEN, plain)) == {"passed"}


def test_the_other_attributes_of_a_refused_read_are_returned() -> None:
    """The standard: these return codes are no errors, every attribute was processed."""
    module = ScenarioModule()

    def read(_s: int, _o: int, attributes: Any, _n: int) -> int:
        attributes[0].ulValueLen = std.CK_UNAVAILABLE_INFORMATION
        std.ctypes.memmove(attributes[1].pValue, b"public", 6)
        attributes[1].ulValueLen = 6
        return int(std.CKR_ATTRIBUTE_SENSITIVE)

    module._GetAttributeValue = read  # type: ignore[assignment, method-assign]
    names = '<Attribute type="VALUE" length="32"/><Attribute type="LABEL" length="32"/>'
    ask = SESSION + FIRST + f"<Template>{names}</Template>"
    answer = '<Template><Attribute type="LABEL" value="{}"/></Template>'
    make = data_object('<Attribute type="LABEL" value="${Template.Attribute[1]}"/>')
    for label, status in (("public", "passed"), ("other", "failed")):
        module.searches = [[1001]]
        step = pair("C_GetAttributeValue", ask, answer.format(label), "ATTRIBUTE_SENSITIVE")
        done = run(module, OPEN, search("x"), step, make)
        assert [outcome.status for _, outcome in done[-2:]] == [status, "passed"]


def test_the_length_of_a_refused_call_is_used_in_the_next_one() -> None:
    small = mechanism_list("", 'length="1"', "BUFFER_TOO_SMALL")
    again = mechanism_list('<Type value="SHA256"/>', 'length="${MechanismList.length}"')
    assert statuses(run(ScenarioModule(), small, again)) == {"passed"}


def test_a_refused_read_leaves_the_length_that_an_earlier_call_gave() -> None:
    template = '<Template><Attribute type="VALUE" {}/></Template>'
    unavailable = int(std.CK_UNAVAILABLE_INFORMATION)

    class Strict(ScenarioModule):
        def _GetAttributeValue(self, s: int, o: int, attributes: Any, n: int) -> int:  # noqa: N802
            if attributes[0].pValue and attributes[0].ulValueLen < len(SECRET):
                attributes[0].ulValueLen = unavailable
                return int(std.CKR_BUFFER_TOO_SMALL)
            return super()._GetAttributeValue(s, o, attributes, n)

    def read(length: str, rv: str = "OK") -> str:
        return pair("C_GetAttributeValue", SESSION + FIRST + template.format(length), rv=rv)

    steps = (read(""), read('length="1"', "BUFFER_TOO_SMALL"))
    done = run(
        Strict(), OPEN, search("x"), *steps, read('length="${Template.Attribute[0].length}"')
    )
    assert statuses(done) == {"passed"}


def test_an_impossible_length_of_an_output_is_a_failure() -> None:
    module = ScenarioModule()
    module.claimed_length = int(std.CK_UNAVAILABLE_INFORMATION)
    last = run(module, OPEN, search("x"), sign())[-1][1]
    assert "Signature (length)" in [row["item"] for row in last.differences]
    ask = pair("C_Sign", f'{SESSION}<Data value="00"/><Signature/>')
    assert run(module, OPEN, search("x"), ask)[-1][1].status == "failed"


def test_an_attribute_without_a_value_is_no_impossible_length() -> None:
    module = ScenarioModule()

    def read(_s: int, _o: int, attributes: Any, _n: int) -> int:
        attributes[0].ulValueLen = std.CK_UNAVAILABLE_INFORMATION
        return 0

    module._GetAttributeValue = read  # type: ignore[assignment, method-assign]
    template = '<Template><Attribute type="VALUE" length="{}"/></Template>'
    step = pair(
        "C_GetAttributeValue",
        SESSION + FIRST + template.format(32),
        template.format("UnavailableInformation"),
    )
    assert run(module, OPEN, search("x"), step)[-1][1].status == "passed"


def test_a_search_that_returns_no_valid_handle_is_a_failure() -> None:
    module = ScenarioModule()
    module.searches = [[1001, 0]]
    two = '<Object value="${A}"/><Object value="${B}"/>'
    found = dict(run(module, OPEN, search("x", two, 2)))["C_FindObjects"]
    assert found.differences == [
        {"item": "Object.Object[1]", "expected": "a handle", "observed": "CK_INVALID_HANDLE"}
    ]


@pytest.mark.parametrize("exact", [False, True])
def test_the_number_of_objects_can_be_expected_without_their_handles(exact: bool) -> None:
    steps = search("x", length=3).replace(f"<Object>{FIRST}</Object>", '<Object length="2"/>')
    for found, status, rows in (
        ([1001, 1002], "passed", 0),
        ([1001], "failed" if exact else "passed", 1),
        ([1001, 1002, 1003], "failed" if exact else "passed", 1),
        ([], "incomplete", 0),
    ):
        module = ScenarioModule()
        module.searches = [found]
        last = dict(run(module, OPEN, steps, exact=exact))["C_FindObjects"]
        assert (last.status, len(last.differences + last.variations)) == (status, rows)
    # A name takes the number, whatever it is.
    module = ScenarioModule()
    named = steps.replace('<Object length="2"/>', '<Object length="${N}"/>')
    last = dict(run(module, OPEN, named, exact=exact))["C_FindObjects"]
    assert (last.status, last.variations) == ("passed", [])


def test_a_name_of_an_earlier_search_stays_when_the_next_answer_does_not_name_it() -> None:
    """A search is asked until it finds nothing more, and then its objects are used."""
    module = ScenarioModule()
    module.searches = [[1001], []]
    key = '<Object value="${Key}"/>'
    parts = search("public", key).split("<C_FindObjectsFinal>")
    more = pair("C_FindObjects", f'{SESSION}<Object length="1"/>', "<Object/>")
    steps = f"{parts[0]}{more}<C_FindObjectsFinal>{parts[1]}"
    assert statuses(run(module, OPEN, steps, read_label("public", key))) == {"passed"}


def test_blanks_at_the_end_of_a_label_count_in_an_exact_comparison() -> None:
    for label, wanted, exact, status in (
        (b"local", "local ", False, "passed"),
        (b"local", "local ", True, "failed"),
        (b"local ", "local", True, "failed"),
        (b"local ", "local ", True, "passed"),
        # A file cannot write a zero byte.
        (b"local\0", "local", True, "passed"),
    ):
        module = ScenarioModule()
        module.labels[1001] = label
        last = run(module, OPEN, search("x"), read_label(wanted), exact=exact)[-1][1]
        assert (label, wanted, last.status) == (label, wanted, status)
    # The standard fills this one with blanks.
    info = pair(
        "C_GetTokenInfo",
        '<SlotID value="7"/>',
        f'<TokenInfo><Label value="{PIN.decode()}"/></TokenInfo>',
    )
    assert statuses(run(ScenarioModule(), info, exact=True)) == {"passed"}


def test_token_objects_that_a_scenario_leaves_are_removed() -> None:
    module = ScenarioModule()
    template = '<Template><Attribute type="TOKEN" value="{}"/></Template>'
    steps = [
        pair("C_CreateObject", SESSION + template.format(each), '<Object value="${Object}"/>')
        for each in ("true", "false")
    ]
    run(module, pair("C_Initialize"), OPEN, *steps, destructive=True)
    assert [arguments[1] for arguments in module.calls("C_DestroyObject")] == [5001]


def test_a_refused_pin_is_no_failure_of_the_module() -> None:
    login = pair("C_Login", SESSION + '<UserType value="USER"/><Pin value="${Pin}"/>')
    module = ScenarioModule()
    assert run(module, OPEN, login)[-1][1].status == "passed"
    assert run(module, OPEN, login, pin=b"wrong")[-1][1].status == "incomplete"


# ---- what a file from somebody else must not do ----------------------------------------

INCORRECT = int(std.CKR_PIN_INCORRECT)


def login(user: str = "USER", rv: str = "OK", pin: str = '<Pin value="${Pin}"/>') -> str:
    return pair("C_Login", f'{SESSION}<UserType value="{user}"/>{pin}', rv=rv)


@pytest.mark.parametrize("rv", ["PIN_INCORRECT", "PIN_LEN_RANGE", "PIN_LOCKED"])
def test_an_expected_refusal_of_the_pin_is_not_repeated(rv: str) -> None:
    module = ScenarioModule()
    module.returns["C_Login"] = int(getattr(std, f"CKR_{rv}"))
    done = run(module, OPEN, *[login(rv=rv)] * 3)
    assert [outcome.status for _, outcome in done] == ["passed", "passed", "incomplete"]
    assert len(module.calls("C_Login")) == 1


@pytest.mark.parametrize("second", ["CONTEXT_SPECIFIC", "0x1"])
def test_other_logins_with_the_refused_pin_are_not_made(second: str) -> None:
    module = ScenarioModule()
    module.returns["C_Login"] = INCORRECT
    run(module, OPEN, login(rv="PIN_INCORRECT"), login(second, "PIN_INCORRECT", "<Pin/>"))
    assert len(module.calls("C_Login")) == 1
    change = pair(
        "C_SetPIN",
        SESSION + '<OldPin value="${Pin}"/><NewPin value="${Pin}"/>',
        rv="PIN_INCORRECT",
    )
    module.log.clear()
    run(module, OPEN, login(rv="PIN_INCORRECT"), change, destructive=True)
    assert module.calls("C_SetPIN") == []


def test_a_refused_user_pin_does_not_stop_the_security_officer() -> None:
    module = ScenarioModule()
    module.returns["C_Login"] = INCORRECT
    steps = (login(rv="PIN_INCORRECT"), login("SO", "PIN_INCORRECT"))
    assert statuses(run(module, OPEN, *steps, so_pin=b"officer")) == {"passed"}
    sent = [bytes(arguments[2]) for arguments in module.calls("C_Login")]
    assert sent == [PIN, b"officer"]


def test_a_refusal_is_told_before_the_next_call() -> None:
    notes: list[dict[str, Any]] = []
    module = ScenarioModule()
    module.returns["C_Login"] = INCORRECT
    settings = Settings(slot_id=SLOTS[0], pin=PIN)
    plan = make_plan(document(OPEN, login(rv="PIN_INCORRECT")))
    runner = Interpreter(module, plan, settings, lambda *_: None, notes.append)
    runner.run(lambda step, _: notes.append({"finished": step.function}))
    assert notes == [
        {"finished": "C_OpenSession"},
        {"pin_tried": "USER"},
        {"finished": "C_Login"},
    ]


def test_a_login_is_told_before_its_call_and_taken_back_after_it() -> None:
    order: list[Any] = []
    module = ScenarioModule()
    module._Login = lambda *_: order.append("called") or 0  # type: ignore[method-assign, func-returns-value]
    settings = Settings(slot_id=SLOTS[0], pin=PIN)
    plan = make_plan(document(OPEN, login()))
    # The line before the call stays the last one, because it names the step of a crash.
    Interpreter(module, plan, settings, lambda *a: order.append(a[1]), order.append).run(
        lambda *_: None
    )
    assert order[1:5] == [{"pin_tried": "USER"}, "C_Login", "called", {"pin_usable": "USER"}]


NO_CHECK = (
    "USER_ALREADY_LOGGED_IN", "USER_ANOTHER_ALREADY_LOGGED_IN", "SESSION_HANDLE_INVALID",
    "CRYPTOKI_NOT_INITIALIZED", "USER_TYPE_INVALID",
)  # fmt: skip
PIN_CHANGE = '<OldPin value="${Pin}"/><NewPin value="${Pin}"/>'


@pytest.mark.parametrize("user", ["USER", "CONTEXT_SPECIFIC"])
@pytest.mark.parametrize(
    ("rv", "calls"),
    [("FUNCTION_FAILED", 1), ("GENERAL_ERROR", 1), ("0x80000005", 1), *((c, 2) for c in NO_CHECK)],
)
def test_a_login_is_repeated_only_if_the_pin_was_surely_not_checked(
    user: str, rv: str, calls: int
) -> None:
    module = ScenarioModule()
    code = int(rv, 16) if rv.startswith("0x") else int(getattr(std, f"CKR_{rv}"))
    module.returns["C_Login"] = code
    done = run(module, OPEN, *[login(user, rv)] * 2)
    assert len(module.calls("C_Login")) == calls
    assert done[-1][1].status == ("passed" if calls == 2 else "incomplete")


@pytest.mark.parametrize(
    ("function", "pins"), [("C_SetPIN", PIN_CHANGE), ("C_InitPIN", '<Pin value="${Pin}"/>')]
)
def test_a_pin_change_that_did_not_work_stops_the_logins(function: str, pins: str) -> None:
    module = ScenarioModule()
    module.returns[function] = int(std.CKR_FUNCTION_FAILED)
    change = pair(function, SESSION + pins, rv="FUNCTION_FAILED")
    assert run(module, OPEN, change, login(), destructive=True)[-1][1].status == "incomplete"
    assert module.calls("C_Login") == []


def test_a_login_that_was_not_made_blocks_nothing() -> None:
    assert not any("pin_tried" in note for note in notes_of(ScenarioModule(), OPEN, login("SO")))


def test_the_pin_change_of_the_security_officer_gets_his_pin() -> None:
    module = ScenarioModule()
    module.returns["C_Login"] = 0
    change = pair("C_SetPIN", SESSION + '<OldPin value="${Pin}"/><NewPin value="${Pin}"/>')
    run(module, OPEN, login("SO"), change, so_pin=b"officer", destructive=True)
    assert bytes(module.calls("C_SetPIN")[0][1]) == b"officer"


def test_no_context_login_while_the_security_officer_is_logged_in() -> None:
    module = ScenarioModule()
    module.returns["C_Login"] = 0
    done = run(module, OPEN, login("SO"), login("CONTEXT_SPECIFIC"), so_pin=b"officer")
    assert done[-1][1].status == "incomplete"
    assert len(module.calls("C_Login")) == 1


def create(name: str = "Key", token: str = "false", private: str = "false") -> str:
    template = (
        f'<Template><Attribute type="TOKEN" value="{token}"/>'
        f'<Attribute type="PRIVATE" value="{private}"/>'
        '<Attribute type="LABEL" value="made here"/></Template>'
    )
    return pair("C_CreateObject", SESSION + template, f'<Object value="${{{name}}}"/>')


def destroy(name: str) -> str:
    return pair("C_DestroyObject", f'{SESSION}<Object value="{name}"/>')


def change_label(name: str) -> str:
    template = '<Template><Attribute type="LABEL" value="new"/></Template>'
    return pair("C_SetAttributeValue", f'{SESSION}<Object value="{name}"/>{template}')


@pytest.mark.parametrize("change", [destroy, change_label])
def test_an_object_that_was_found_is_changed_only_with_destructive(change: Any) -> None:
    handle = "${Object.Object[0]}"
    module = ScenarioModule()
    last = run(module, OPEN, search("x"), change(handle))[-1]
    assert last[1].status == "incomplete"
    assert "--destructive" in last[1].reason
    assert module.calls(last[0]) == []
    allowed = run(ScenarioModule(), OPEN, search("x"), change(handle), destructive=True)
    assert statuses(allowed) == {"passed"}


@pytest.mark.parametrize("token", ["true", "false"])
def test_an_object_of_the_scenario_can_be_changed_and_destroyed_once(token: str) -> None:
    module = ScenarioModule()
    steps = (create(token=token), change_label("${Key}"), destroy("${Key}"))
    done = run(module, OPEN, *steps, destructive=token == "true")
    assert statuses(done) == {"passed"}
    # Its number can belong to another object now.
    again = run(module, OPEN, create(), destroy("${Key}"), destroy("${Key}"))
    assert again[-1][1].status == "incomplete"


@pytest.mark.parametrize(
    "between",
    [
        pair("C_CloseSession", SESSION) + OPEN,
        pair("C_CloseAllSessions", '<SlotID value="7"/>') + OPEN,
        pair("C_Finalize") + pair("C_Initialize") + OPEN,
    ],
)
def test_a_handle_that_ended_is_no_object_of_the_scenario(between: str) -> None:
    module = ScenarioModule()
    done = run(module, OPEN, create(), between, destroy("${Key}"))
    assert done[-1][1].status == "incomplete"
    assert module.calls("C_DestroyObject") == []


def test_a_private_object_ends_with_the_logout() -> None:
    logout = pair("C_Logout", SESSION)
    for private, status in (("true", "incomplete"), ("false", "passed")):
        steps = (login(), create(private=private), logout, destroy("${Key}"))
        assert run(ScenarioModule(), OPEN, *steps)[-1][1].status == status


def left(module: ScenarioModule, *steps: str) -> list[dict[str, Any]]:
    return objects_left(notes_of(module, *steps))


def notes_of(module: ScenarioModule, *steps: str) -> list[dict[str, Any]]:
    notes: list[dict[str, Any]] = []
    settings = Settings(slot_id=SLOTS[0], pin=PIN, destructive=True)
    plan = make_plan(document(*steps))
    Interpreter(module, plan, settings, lambda *_: None, notes.append).run(lambda *_: None)
    return notes


def test_token_objects_that_stay_are_named() -> None:
    named = [{"step": 2, "call": "C_CreateObject", "item": "Object", "label": "'made here'"}]
    close = pair("C_CloseSession", SESSION)
    assert left(ScenarioModule(), OPEN, create(token="true"), close) == named
    module = ScenarioModule()
    module.returns["C_DestroyObject"] = int(std.CKR_DEVICE_ERROR)
    assert left(module, OPEN, create(token="true")) == named
    # Stopped early, with the session still open: it is destroyed.
    module = ScenarioModule()
    module.returns["C_FindObjectsInit"] = int(std.CKR_DEVICE_ERROR)
    assert left(module, OPEN, create(token="true"), search("x")) == []
    assert len(module.calls("C_DestroyObject")) == 1
    assert left(ScenarioModule(), OPEN, create(), close) == []


def test_the_state_of_an_operation_goes_back_to_the_module() -> None:
    module = ScenarioModule()

    def state(_: int, out: Any, length: Any) -> int:
        out[:3] = [1, 2, 3]
        length._obj.value = 3
        return 0

    module._GetOperationState = state  # type: ignore[attr-defined]
    back = (
        SESSION + '<OperationState value="${OperationState}"/><EncryptionKey value="0"/>'
        '<AuthenticationKey value="0"/>'
    )
    read = pair("C_GetOperationState", SESSION + '<OperationState length="64"/>')
    assert statuses(run(module, OPEN, read, pair("C_SetOperationState", back))) == {"passed"}
    assert bytes(module.calls("C_SetOperationState")[0][1]) == b"\x01\x02\x03"


# ---- objects on the token ----------------------------------------------------------------

STORED = '<Template><Attribute type="TOKEN" value="{}"/></Template>'
KEY = '<Key value="${Key}"/>'
GENERATE = '<Mechanism><Type value="AES_KEY_GEN"/></Mechanism>'


def copy(template: str = "<Template/>", handle: str = "${Object.Object[0]}") -> str:
    text = f'{SESSION}<Object value="{handle}"/>{template}'
    return pair("C_CopyObject", text, '<NewObject value="${Copy}"/>')


def test_a_token_object_that_is_known_only_at_run_time_needs_the_option() -> None:
    read = '<Template><Attribute type="PRIVATE" {}/></Template>'
    asked = SESSION + FIRST + read.format('length="1"')
    flag = pair("C_GetAttributeValue", asked, read.format('value="${B}"'))
    make = pair("C_GenerateKey", SESSION + GENERATE + STORED.format("${B}"), KEY)
    for value, stored in ((b"\x01", True), (b"\x00", False)):
        for destructive in (False, True):
            module = ScenarioModule()
            module.attributes[int(std.CKA_PRIVATE)] = value
            last = run(module, OPEN, search("x"), flag, make, destructive=destructive)[-1][1]
            allowed = destructive or not stored
            assert last.status == ("passed" if allowed else "incomplete")
            assert ("--destructive" in last.reason) is not allowed
            assert bool(module.calls("C_GenerateKey")) is allowed


def test_a_copy_is_where_its_original_is() -> None:
    # The original was found, so it can be on the token.
    for template, status in (("<Template/>", "incomplete"), (STORED.format("false"), "passed")):
        module = ScenarioModule()
        assert run(module, OPEN, search("x"), copy(template))[-1][1].status == status
        assert bool(module.calls("C_CopyObject")) is (status == "passed")
    assert statuses(run(ScenarioModule(), OPEN, create(), copy(handle="${Key}"))) == {"passed"}


def test_the_number_of_token_objects_has_a_limit() -> None:
    module = ScenarioModule()
    steps = [create(token="true"), destroy("${Key}")] * (MAX_TOKEN_OBJECTS + 1)
    last = run(module, OPEN, *steps, destructive=True)[-1][1]
    assert last.status == "incomplete"
    assert str(MAX_TOKEN_OBJECTS) in last.reason
    assert len(module.calls("C_CreateObject")) == MAX_TOKEN_OBJECTS


def test_each_token_object_is_told_once() -> None:
    notes = notes_of(ScenarioModule(), OPEN, *[create(token="true")] * 50)
    assert len(notes) == 100  # Made, and removed at the end.
    assert max(len(str(note)) for note in notes) < 200


def test_a_new_token_has_no_object_of_the_scenario() -> None:
    init = '<SlotID value="7"/><Pin value="${Pin}"/><Label value="x"/>'
    settings = Settings(SLOTS[0], PIN, PIN, destructive=True)
    notes: list[dict[str, Any]] = []
    close = pair("C_CloseSession", SESSION)
    plan = make_plan(document(OPEN, create(token="true"), close, pair("C_InitToken", init)))
    Interpreter(ScenarioModule(), plan, settings, lambda *_: None, notes.append).run(
        lambda *_: None
    )
    assert objects_left(notes) == []


NESTED = '<Template><Attribute type="{}">{}</Attribute></Template>'
TOKEN = '<Attribute type="TOKEN" value="{}"/>'
MECHANISM = '<Mechanism><Type value="AES_ECB"/></Mechanism>'
#: How each function makes a key from another one, and the template that the other key can have.
FROM_KEY = {
    "C_UnwrapKey": ("UnwrappingKey", "<WrappedKey/>", "", "UNWRAP_TEMPLATE"),
    "C_UnwrapKeyAuthenticated": (
        "UnwrappingKey", "<WrappedKey/>", "<AssociatedData/>", "UNWRAP_TEMPLATE",
    ),
    "C_DeriveKey": ("BaseKey", "", "", "DERIVE_TEMPLATE"),
    "C_EncapsulateKey": ("PublicKey", "", "<Ciphertext/>", "ENCAPSULATE_TEMPLATE"),
    "C_DecapsulateKey": ("PrivateKey", "", "<Ciphertext/>", "DECAPSULATE_TEMPLATE"),
}  # fmt: skip


def from_key(function: str, handle: str = "${Key}", template: str = "<Template/>") -> str:
    name, before, after, _ = FROM_KEY[function]
    text = f'{SESSION}{MECHANISM}<{name} value="{handle}"/>{before}{template}{after}'
    return pair(function, text, '<Key value="${New}"/>')


def key_with(template: str) -> str:
    return pair("C_GenerateKey", SESSION + GENERATE + template, KEY)


def last_of(*steps: str, destructive: bool = False) -> tuple[str, ScenarioModule]:
    module = ScenarioModule()
    return run(module, OPEN, *steps, destructive=destructive)[-1][1].status, module


@pytest.mark.parametrize("function", FROM_KEY)
def test_a_template_in_the_key_can_put_the_new_object_on_the_token(function: str) -> None:
    nested = key_with(NESTED.format(FROM_KEY[function][3], TOKEN.format("true")))
    status, module = last_of(nested, from_key(function))
    assert status == "incomplete"
    assert module.calls(function) == []
    status, module = last_of(nested, from_key(function), destructive=True)
    assert status == "passed"
    # Only the new object: the key with the template is one of the session.
    assert [arguments[1] for arguments in module.calls("C_DestroyObject")] == [5002]
    explicit = from_key(function, template=STORED.format("false"))
    assert last_of(nested, explicit)[0] == "passed"


@pytest.mark.parametrize("function", FROM_KEY)
def test_a_key_without_such_a_template_stores_nothing(function: str) -> None:
    kind = FROM_KEY[function][3]
    for template in ("<Template/>", NESTED.format(kind, TOKEN.format("false")),
                     NESTED.format(kind, '<Attribute type="ENCRYPT" value="true"/>')):  # fmt: skip
        assert last_of(key_with(template), from_key(function))[0] == "passed"


@pytest.mark.parametrize("function", FROM_KEY)
def test_nobody_knows_the_templates_of_a_key_that_was_found(function: str) -> None:
    found = "${Object.Object[0]}"
    module = ScenarioModule()
    last = run(module, OPEN, search("x"), from_key(function, found))[-1][1]
    assert last.status == "incomplete"
    assert "--destructive" in last.reason
    assert "CKA_TOKEN" in last.reason
    explicit = from_key(function, found, STORED.format("false"))
    assert last_of(search("x"), explicit)[0] == "passed"


def test_a_template_stays_with_the_key() -> None:
    nested = NESTED.format("UNWRAP_TEMPLATE", TOKEN.format("true"))
    deeper = NESTED.format(
        "UNWRAP_TEMPLATE", f'<Attribute type="DERIVE_TEMPLATE">{TOKEN.format("true")}</Attribute>'
    )
    later = pair("C_SetAttributeValue", f'{SESSION}<Object value="${{Key}}"/>{nested}')
    unwrap, plain = from_key("C_UnwrapKey"), key_with("<Template/>")
    session = STORED.format("false")
    child = from_key("C_UnwrapKey", template=session)
    for steps in (
        (plain, later, unwrap),
        (key_with(nested), copy(handle="${Key}"), from_key("C_UnwrapKey", "${Copy}")),
        (plain, copy(nested, "${Key}"), from_key("C_UnwrapKey", "${Copy}")),
        (key_with(deeper), child, from_key("C_DeriveKey", "${New}")),
    ):
        assert last_of(*steps)[0] == "incomplete"
    assert last_of(plain, child, from_key("C_DeriveKey", "${New}"))[0] == "passed"


def test_a_token_that_is_a_name_in_such_a_template_can_be_true() -> None:
    read = '<Template><Attribute type="PRIVATE" {}/></Template>'
    asked = SESSION + FIRST + read.format('length="1"')
    flag = pair("C_GetAttributeValue", asked, read.format('value="${B}"'))
    module = ScenarioModule()
    module.attributes[int(std.CKA_PRIVATE)] = b"\x00"
    nested = key_with(NESTED.format("DERIVE_TEMPLATE", TOKEN.format("${B}")))
    done = run(module, OPEN, search("x"), flag, nested, from_key("C_DeriveKey"))
    assert done[-1][1].status == "incomplete"


# ---- what the report shows ---------------------------------------------------------------


def read_value(name: str, handle: str = FIRST) -> str:
    template = '<Template><Attribute type="VALUE" {}/></Template>'
    return pair(
        "C_GetAttributeValue",
        SESSION + handle + template.format('length="64"'),
        template.format(f'value="${{{name}}}"'),
    )


def data_object(attributes: str) -> str:
    template = f'<Template><Attribute type="CLASS" value="DATA"/>{attributes}</Template>'
    return pair("C_CreateObject", SESSION + template, '<Object value="${Object}"/>')


def rows(done: list[tuple[str, Outcome]]) -> list[dict[str, str]]:
    return [row for _, outcome in done for row in (*outcome.differences, *outcome.variations)]


HIDDEN = "32 bytes, not shown"


@pytest.mark.parametrize("name", ["K", "Template.Attribute[0]"])
@pytest.mark.parametrize("kind", ["LABEL", "ID"])
def test_a_key_value_stays_hidden_in_another_attribute(name: str, kind: str) -> None:
    module = ScenarioModule()
    module.labels = {1001: SECRET, 5001: SECRET}
    write = data_object(f'<Attribute type="{kind}" value="${{{name}}}"/>')
    template = f'<Template><Attribute type="{kind}" {{}}/></Template>'
    read = pair(
        "C_GetAttributeValue",
        SESSION + '<Object value="${Object}"/>' + template.format('length="64"'),
        template.format('value="78"'),
    )
    steps = (search("x"), read_value("K"), write, read)
    row = rows(run(module, OPEN, *steps))[0]
    assert row["observed"] == HIDDEN
    assert row["expected"] in ("2 bytes, not shown", "1 bytes, not shown")
    # Nothing hidden was written: it is shown.
    module.searches, module.next_handle = [[1001]], 5000
    plain = data_object('<Attribute type="LABEL" value="x"/>')
    shown = rows(run(module, OPEN, search("x"), read_value("K"), plain, read))[0]
    assert shown["observed"] != HIDDEN


def test_a_hidden_value_is_hidden_where_it_is_only_compared() -> None:
    template = '<Template><Attribute type="ID"{0}/><Attribute type="LABEL"{0}/></Template>'
    both = pair(
        "C_GetAttributeValue",
        SESSION + FIRST + template.format(' length="64"'),
        '<Template><Attribute type="LABEL" value="${K}"/></Template>',
    )
    row = rows(run(ScenarioModule(), OPEN, search("x"), read_value("K"), both))[0]
    assert row["expected"] == HIDDEN
    assert row["observed"] == "6 bytes, not shown"


def test_what_is_made_of_a_hidden_value_is_hidden() -> None:
    module = ScenarioModule()

    def digest(_s: int, _d: Any, _n: int, out: Any, length: Any) -> int:
        out[:4] = [1, 2, 3, 4]
        length._obj.value = 4
        return 0

    module._Digest = digest  # type: ignore[attr-defined]

    def made(value: str) -> str:
        text = f'{SESSION}<Data value="{value}"/><Digest length="64"/>'
        return pair("C_Digest", text, '<Digest value="00000000"/>')

    hidden = run(module, OPEN, search("x"), read_value("K"), made("${K}"))
    assert rows(hidden)[0]["observed"] == "4 bytes, not shown; first difference at byte 0"
    assert rows(run(module, OPEN, made("00")))[0]["observed"] == "01020304 (4 bytes)"
    key = pair("C_DigestKey", SESSION + '<Key value="${Object.Object[0]}"/>')
    module.searches = [[1001]]
    assert "not shown" in rows(run(module, OPEN, search("x"), key, made("00")))[0]["observed"]


@pytest.mark.parametrize("label", [b"0correct-horse1", PIN])
def test_a_row_with_the_pin_shows_no_text_at_all(label: bytes) -> None:
    module = ScenarioModule()
    module.labels[1001] = label
    row = rows(run(module, OPEN, search("x"), read_label("0correct-h")))[0]
    assert (row["expected"], row["observed"]) == ("not shown", "not shown")
    # In the text of the file, which could try each PIN.
    row = rows(run(ScenarioModule(), OPEN, search("x"), read_label("1 correct-horse 2")))[0]
    assert (row["expected"], row["observed"]) == ("not shown", "not shown")


def test_a_pin_at_the_end_of_a_long_text_is_not_cut() -> None:
    module = ScenarioModule()
    module.labels[1001] = b"x" * 74 + PIN
    read = read_label("y").replace('length="64"', 'length="99"')
    assert rows(run(module, OPEN, search("x"), read))[0]["observed"] == "not shown"


def test_the_label_of_a_token_object_with_the_pin_is_not_shown() -> None:
    made = create(token="true").replace("made here", f"a {PIN.decode()}")
    close = pair("C_CloseSession", SESSION)
    assert left(ScenarioModule(), OPEN, made, close)[0]["label"] == "not shown"


# ---- the memory that a file can take -----------------------------------------------------


def random(name: str, length: int = 1 << 19) -> str:
    return pair(
        "C_GenerateRandom",
        f'{SESSION}<RandomData length="{length}"/>',
        f'<RandomData value="${{{name}}}"/>',
    )


@pytest.mark.parametrize(
    "step",
    [
        data_object('<Attribute type="LABEL" value="${R}"/>' * 9),
        data_object(
            "<Attribute type='WRAP_TEMPLATE'>"
            + '<Attribute type="LABEL" value="${R}"/>' * 9
            + "</Attribute>"
        ),
    ],
)
def test_the_input_of_a_call_is_counted(step: str) -> None:
    module = ScenarioModule()
    last = run(module, OPEN, random("R"), step)[-1][1]
    assert last.status == "incomplete"
    assert "than this command allows" in last.reason
    assert not module.calls("C_CreateObject")


def test_the_bytes_of_all_names_have_a_limit() -> None:
    module = ScenarioModule()
    done = run(module, OPEN, *[random(f"R{n}") for n in range(80)])
    assert done[-1][1].status == "incomplete"
    assert "names hold more bytes" in done[-1][1].reason
    assert len(module.calls("C_GenerateRandom")) < 40
    # The same name again takes no more memory.
    assert statuses(run(ScenarioModule(), OPEN, *[random("R")] * 80)) == {"passed"}


def test_all_calls_together_have_a_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(interpreter, "MAX_SCENARIO_MEMORY", 3 << 19)
    done = run(ScenarioModule(), OPEN, *[random("R")] * 5)
    assert [outcome.status for _, outcome in done] == ["passed"] * 4 + ["incomplete"]


# ---- the lengths that the module gave ----------------------------------------------------


def ask(handle: str) -> str:
    template = '<Template><Attribute type="VALUE"{}/></Template>'
    return pair(
        "C_GetAttributeValue",
        f'{SESSION}<Object value="${{{handle}}}"/>' + template.format(""),
        template.format(' length="64"'),
    )


def test_a_measured_length_is_for_the_next_call_with_the_same_object() -> None:
    def sizes(*steps: str) -> list[int]:
        module = ScenarioModule()
        module.searches = [[1001, 1002]]
        two = '<Object value="${A}"/><Object value="${B}"/>'
        run(module, OPEN, search("x", two, 2), *steps)
        return module.asked

    first, second = (read_value("V", f'<Object value="${{{name}}}"/>') for name in "AB")
    # The value has 32 bytes, the file says 64.
    assert sizes(ask("A"), first) == [0, 32]
    assert sizes(ask("A"), second) == [0, 64]
    assert sizes(ask("A"), first, first) == [0, 32, 64]
    assert sizes(ask("A"), second, first) == [0, 64, 64]


def test_a_list_gets_room_for_all_its_entries() -> None:
    def listed(rv: str) -> str:
        return pair(
            "C_GetMechanismList",
            '<SlotID value="7"/><MechanismList length="1"/>',
            '<MechanismList><Type value="SHA256"/></MechanismList>' if rv == "OK" else "",
            rv,
        )

    assert statuses(run(ScenarioModule(), listed("OK"))) == {"passed"}
    # A file that wants this answer gets the buffer that it describes.
    assert statuses(run(ScenarioModule(), listed("BUFFER_TOO_SMALL"))) == {"passed"}


def test_an_object_that_a_change_puts_on_the_token_is_named() -> None:
    change = pair(
        "C_SetAttributeValue", f'{SESSION}<Object value="${{Key}}"/>{STORED.format("true")}'
    )
    close = pair("C_CloseSession", SESSION)
    assert [each["step"] for each in left(ScenarioModule(), OPEN, create(), change, close)] == [2]


def test_an_object_that_can_have_become_private_ends_with_the_logout() -> None:
    def change(attribute: str, rv: str) -> str:
        template = f"<Template>{attribute}</Template>"
        return pair("C_SetAttributeValue", f'{SESSION}<Object value="${{Key}}"/>{template}', rv=rv)

    private = '<Attribute type="PRIVATE"{}/>'
    label = '<Attribute type="LABEL" value="new"/>'
    for attribute, rv, status in (
        (private.format(' value="true"'), "OK", "incomplete"),
        # A refused call can have changed a part.
        (private.format(' value="true"'), "ATTRIBUTE_READ_ONLY", "incomplete"),
        (private.format(""), "OK", "incomplete"),
        (private.format(' value="false"'), "OK", "passed"),
        (label, "OK", "passed"),
    ):
        module = ScenarioModule()
        module.returns["C_SetAttributeValue"] = int(getattr(std, f"CKR_{rv}"))
        steps = (login(), create(), change(attribute, rv), pair("C_Logout", SESSION))
        done = run(module, OPEN, *steps, destroy("${Key}"))
        assert (attribute, rv, done[-1][1].status) == (attribute, rv, status)
        assert (("C_DestroyObject", 5001) in [(n, a[1]) for n, a in module.log if len(a) > 1]) is (
            status == "passed"
        )


def test_a_copy_is_private_if_its_original_is() -> None:
    logout = pair("C_Logout", SESSION)
    both = '<Attribute type="PRIVATE" value="true"/><Attribute type="PRIVATE" value="false"/>'
    for private, template, status in (
        ("false", "<Template/>", "passed"),
        ("true", "<Template/>", "incomplete"),
        ("false", '<Template><Attribute type="PRIVATE" value="true"/></Template>', "incomplete"),
        # Nobody knows which of two a module takes.
        ("false", f"<Template>{both}</Template>", "incomplete"),
    ):
        steps = (login(), create(private=private), copy(template, "${Key}"), logout)
        done = run(ScenarioModule(), OPEN, *steps, destroy("${Copy}"))
        assert (private, template, done[-1][1].status) == (private, template, status)
