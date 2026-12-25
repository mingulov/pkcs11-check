"""What the tests of handles, closed sessions and attributes given twice find.

Every fault here has a neighbour that the standard allows, and that no test may fail.
"""

from __future__ import annotations

import inspect
import itertools
import json
from collections.abc import Iterator
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from pydantic import SecretStr

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, open_session
from pkcs11_check.testcases import (
    _block_cipher,
    test_conflicting_attributes,
    test_object_handles,
    test_operations_after_close,
)
from pkcs11_check.testcases._own_objects import DATA
from tests._handle_module import MECHANISMS, PIN, SLOT, HandleModule

CONFIG = SimpleNamespace(pin=SecretStr(PIN.decode()), module="fake", slot=0)
HANDLES, CLOSED, TWICE = (
    test_object_handles,
    test_operations_after_close,
    test_conflicting_attributes,
)
Case = tuple[type, str, dict[str, Any]]


def _parameters(function: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """(the part of the test ID, the arguments) for every combination of the parameters."""
    axes = []
    for mark in getattr(function, "pytestmark", ()):
        if mark.name == "parametrize":
            names, values = mark.args[:2]
            names = (names,) if isinstance(names, str) else names
            ids = mark.kwargs.get("ids") or [str(each) for each in values]
            rows = [each if len(names) > 1 else (each,) for each in values]
            axes.append(
                [(i, dict(zip(names, row, strict=True))) for i, row in zip(ids, rows, strict=True)]
            )
    for chosen in itertools.product(*axes):
        given = {name: value for _, each in chosen for name, value in each.items()}
        yield "-".join(part for part, _ in chosen), given


def _cases(module: ModuleType) -> Iterator[tuple[str, Case]]:
    for cls in vars(module).values():
        if isinstance(cls, type) and cls.__name__.startswith("Test"):
            for name, function in vars(cls).items():
                if name.startswith("test_"):
                    for part, given in _parameters(function):
                        yield f"{name}[{part}]" if part else name, (cls, name, given)


CASES = {module: dict(_cases(module)) for module in (HANDLES, CLOSED, TWICE)}


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    _block_cipher.reset_block_cipher_choice()
    yield
    _block_cipher.reset_block_cipher_choice()
    recipes.consume_session_reopen_request()
    classification.clear()
    clear_notes()


def _session(module: HandleModule) -> SimpleNamespace:
    sh = open_session(module, SLOT, 6)
    login_user(module, sh, int(ck.CKU_USER), PIN)
    return SimpleNamespace(
        raw=module,
        sh=sh,
        slot_id=SLOT,
        has_mechanism=lambda name: name in MECHANISMS,
        has_mechanism_flag=lambda name, _flag: name in MECHANISMS,
    )


def _run(monkeypatch: pytest.MonkeyPatch, mode: str, case: Case) -> tuple[str, str]:
    """(outcome, text) of one test with a new module."""
    module = HandleModule(mode)

    def probe(_name: str, extra: dict[str, Any], **_: Any) -> SimpleNamespace:
        kind = ck.CKO_DATA if extra["kind"] == DATA else ck.CKO_SECRET_KEY
        new = [bytes.fromhex(each) for each in extra["new"]]
        done = module.swap(bytes.fromhex(extra["old"]), new, int(kind))
        out = f"RESULT:{json.dumps(done)}\n"
        return SimpleNamespace(returncode=0, stdout=out, stderr="", observation=None)

    monkeypatch.setattr(test_object_handles, "run_probe", probe)
    cls, name, given = case
    rs = _session(module)
    known = {
        "rs": rs,
        "p11_raw_session": rs,
        "p11_module_session": rs,
        "p11_config": CONFIG,
        "makers": test_conflicting_attributes._Makers(),
    }
    wants = inspect.signature(getattr(cls, name)).parameters
    classification.clear()
    clear_notes()
    try:
        getattr(cls(), name)(**{each: known[each] for each in wants if each in known}, **given)
    except (Failed, XFailed, Skipped) as error:
        return {Failed: "failed", XFailed: "xfailed", Skipped: "skipped"}[type(error)], str(error)
    finally:
        close_session_quietly(module, rs.sh)
    return "passed", ""


def _others(
    monkeypatch: pytest.MonkeyPatch, mode: str, tests: ModuleType, expected: str = "passed"
) -> dict[str, tuple[str, str]]:
    """The tests of a file that end in another way than ``expected``."""
    results = {name: _run(monkeypatch, mode, case) for name, case in CASES[tests].items()}
    return {name: found for name, found in results.items() if found[0] != expected}


@pytest.mark.parametrize("tests", CASES, ids=lambda module: module.__name__.rsplit(".", 1)[-1])
def test_a_correct_module_passes_every_test(
    monkeypatch: pytest.MonkeyPatch, tests: ModuleType
) -> None:
    assert _others(monkeypatch, "", tests) == {}


_OLD = "test_an_old_handle_reaches_no_new_object"
_LIVE = "test_a_new_object_never_gets_the_handle_of_a_live_one"
TWICE_TEST = "test_the_object_does_not_contradict_itself"
_REPLACED = "test_an_old_handle_does_not_reach_the_object_in_its_place"
_NO_NEW = "and no new object has this handle"
_FUNCTIONS = (
    *("create", "copy", "generate", "public", "private"),
    *("derive", "unwrap", "encapsulate", "decapsulate"),
)

#: (fault, the test that has to find it, a part of its text)
FAULTS = [
    ("the count is the handle", HANDLES, _LIVE, "still has that nobody destroyed"),
    *(
        ("only the place counts", HANDLES, f"{_OLD}[{how}]", f"{_NO_NEW}")
        for how in ("destroy", "logout", "close", "close-all")
    ),
    ("only the place: read", HANDLES, f"{_OLD}[destroy]", "(C_GetAttributeValue): it reached the"),
    ("only the place: key", HANDLES, f"{_OLD}[destroy]", "the result is that of the secret key"),
    ("only the place: change", HANDLES, f"{_OLD}[destroy]", "was changed"),
    ("a dead object: read", HANDLES, f"{_OLD}[destroy]", "the dead object can still be read"),
    ("a dead object: key", HANDLES, f"{_OLD}[destroy]", "the result is that of no new secret key"),
    ("C_Logout leaves private objects", HANDLES, f"{_OLD}[logout]", "ended with C_Logout still"),
    ("only the place counts", HANDLES, f"{_REPLACED}[key]", "works with the secret key"),
    ("only the place: read", HANDLES, f"{_REPLACED}[data]", "which another process made"),
    *(
        ("only the place: parameter", HANDLES, f"test_a_mechanism_parameter[{how}]", "the new key")
        for how in ("hkdf-salt-key", "key-to-concatenate", "ecmqv-second-key")
    ),
    ("a dead object: parameter", HANDLES, "test_a_mechanism_parameter[hkdf-salt-key]", "dead key"),
    *(
        ("only the place: saved operation", HANDLES, f"test_a_saved_operation[{name}]", "another")
        for name in ("Sign", "Encrypt")
    ),
    *(
        (f"a closed session leaves {name}", CLOSED, f"{test}[{name}]", "returned CKR_OK")
        for name in (*CLOSED._OPERATIONS, *CLOSED._MESSAGES)
        for test in ("test_c_close_session", "test_c_close_all_sessions")
    ),
    (
        "a closed session leaves Digest",
        CLOSED,
        "test_c_close_session[Digest]",
        "the digest of the data of the closed session",
    ),
    *(
        ("C_CloseAllSessions leaves operations", CLOSED, f"test_c_close_all_sessions[{name}]", "OK")
        for name in (*CLOSED._OPERATIONS, *CLOSED._MESSAGES)
    ),
    *(
        (
            "another key after C_Logout",
            CLOSED,
            f"test_a_result_after_logout_is_the_right_one[{name}]",
            "with another result",
        )
        for name in ("Sign", "Encrypt", "Decrypt")
    ),
    *(
        (f"{name} twice", TWICE, f"{TWICE_TEST}[{function}-{part}]", text)
        for function in _FUNCTIONS
        for name, part, text in (
            ("CKA_TOKEN", "token", "after its session was closed"),
            ("CKA_PRIVATE", "private", "a search without a login"),
            ("CKA_CLASS", "class", "but a search finds it with"),
        )
        # No copy may name a class at all.
        if (function, part) != ("copy", "class")
    ),
    *(
        (
            "read-only rule and CKA_TOKEN twice",
            TWICE,
            f"{TWICE_TEST}[{function}-token]",
            "a read-only session made a token object",
        )
        for function in _FUNCTIONS
    ),
]


@pytest.mark.parametrize(
    ("fault", "tests", "name", "text"), FAULTS, ids=[f"{each[0]}-{each[2]}" for each in FAULTS]
)
def test_a_fault_is_found(
    monkeypatch: pytest.MonkeyPatch, fault: str, tests: ModuleType, name: str, text: str
) -> None:
    outcome, said = _run(monkeypatch, fault, CASES[tests][name])
    assert (outcome, text in said) == ("failed", True), said
    records = [each for each in classification.get_records() if each.outcome == "fail"]
    assert records
    for record in records:
        assert record.reason in ("self_contradiction", "wrong_result")
        assert record.mechanism is None


#: What the standard allows: no test fails because of it.
LEGAL = [
    "numbers used again",
    "room for three",
    "one session",
    "operations go on after C_Logout",
    "the saved state has the key",
    "a dead object in another process",
]


@pytest.mark.parametrize("tests", [HANDLES, CLOSED], ids=["handles", "closed"])
@pytest.mark.parametrize("mode", LEGAL)
def test_what_the_standard_allows_is_no_fault(
    monkeypatch: pytest.MonkeyPatch, mode: str, tests: ModuleType
) -> None:
    others = _others(monkeypatch, mode, tests)
    assert {name: found for name, found in others.items() if found[0] != "skipped"} == {}


def test_an_equal_number_is_noted_and_not_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    case = CASES[HANDLES][f"{_OLD}[destroy]"]
    assert _run(monkeypatch, "numbers used again", case) == ("passed", "")
    assert any("handle number reused" in each.description for each in get_notes())


def test_an_object_that_another_process_destroyed_may_go_on_here(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = CASES[HANDLES][f"{_REPLACED}[key]"]
    assert _run(monkeypatch, "a dead object in another process", case) == ("passed", "")
    assert any("can still be used here" in each.description for each in get_notes())


@pytest.mark.parametrize("which", ["first", "last"])
def test_one_value_that_counts_everywhere_is_only_a_deviation(
    monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    """The object is what it says, so nobody is misled: no failure."""
    others = _others(monkeypatch, f"duplicates: the {which} counts", TWICE, "xfailed")
    assert others == {}
