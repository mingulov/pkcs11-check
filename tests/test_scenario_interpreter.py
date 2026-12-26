"""What the interpreter does with the values that the calls return."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw import types_std as std
from pkcs11_check.scenario.interpreter import Interpreter, Outcome, Settings
from pkcs11_check.scenario.plan import make_plan
from tests._scenario_module import PIN, SLOTS, ScenarioModule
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
    chosen: dict[str, Any] = {"slot_id": SLOTS[0], "token_slots": SLOTS, "pin": PIN} | settings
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


def test_a_search_that_misses_an_object_of_the_scenario_failed() -> None:
    module = ScenarioModule()
    module.searches = [[]]
    create = pair(
        "C_CreateObject",
        SESSION + '<Template><Attribute type="CLASS" value="DATA"/></Template>',
        '<Object value="${Object}"/>',
    )
    assert statuses(run(module, OPEN, create, search("x"))) == {"passed", "failed"}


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
    assert run(module, other)[-1][1].status == "incomplete"
    assert module.log == []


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


def test_a_length_of_the_module_does_not_take_the_memory() -> None:
    module = ScenarioModule()
    module.claimed_length = 1 << 31
    ask = pair("C_Sign", f'{SESSION}<Data value="00"/><Signature/>', '<Signature length="8"/>')
    last = run(module, OPEN, search("x"), ask, sign(length='length="${Signature.length}"'))[-1][1]
    assert last.status == "incomplete"
    assert "more than this command allows" in last.reason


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


def test_token_objects_that_a_scenario_leaves_are_removed() -> None:
    module = ScenarioModule()
    template = '<Template><Attribute type="TOKEN" value="{}"/></Template>'
    steps = [
        pair("C_CreateObject", SESSION + template.format(each), '<Object value="${Object}"/>')
        for each in ("true", "false")
    ]
    run(module, pair("C_Initialize"), OPEN, *steps)
    assert [arguments[1] for arguments in module.calls("C_DestroyObject")] == [5001]


def test_a_refused_pin_is_no_failure_of_the_module() -> None:
    login = pair("C_Login", SESSION + '<UserType value="USER"/><Pin value="${Pin}"/>')
    module = ScenarioModule()
    assert run(module, OPEN, login)[-1][1].status == "passed"
    assert run(module, OPEN, login, pin=b"wrong")[-1][1].status == "incomplete"
