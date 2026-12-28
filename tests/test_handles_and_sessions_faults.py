"""What the tests of handles, closed sessions and attributes given twice find.

Every fault here has a neighbour that the standard allows, and that no test may fail.
"""

from __future__ import annotations

import inspect
import itertools
import json
import sys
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
from pkcs11_check.raw.rv import Asked, last_call, note_accepted
from pkcs11_check.testcases import (
    _block_cipher,
    _own_objects,
    _provisioning,
    test_conflicting_attributes,
    test_object_handles,
    test_operations_after_close,
)
from pkcs11_check.testcases._own_objects import DATA
from tests._handle_module import (
    MECHANISMS,
    PIN,
    SLOT,
    HandleModule,
    UserKeysModule,
    _bytes,
    _Object,
)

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


def _run(monkeypatch: pytest.MonkeyPatch, mode: str | HandleModule, case: Case) -> tuple[str, str]:
    """(outcome, text) of one test with a new module, or with the given one."""
    module = HandleModule(mode) if isinstance(mode, str) else mode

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
    _provisioning._PROFILE_CACHE.clear()  # The session of an earlier module had the same number.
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
_NEW = "test_the_handle_names_the_object_of_the_template"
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
    (
        "C_CreateObject gives the handle of the other half",
        HANDLES,
        f"{_NEW}[private-EC]",
        "is the handle of an object with CKA_CLASS CKO_PUBLIC_KEY, not CKO_PRIVATE_KEY",
    ),
    (
        "C_CreateObject makes another type of key",
        HANDLES,
        f"{_NEW}[secret-AES]",
        "with CKA_KEY_TYPE CKK_DES3, not CKK_AES",
    ),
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
    "the saved state has the key, and no other is taken",
    "a dead object in another process",
]


@pytest.mark.parametrize("tests", [HANDLES, CLOSED, TWICE], ids=["handles", "closed", "twice"])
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


class _KeysArePrivate(HandleModule):
    """No secret or private key with CKA_PRIVATE = FALSE. Its calls are recorded as real ones."""

    def _store(
        self, sh: int, wanted: Any, count: Any, made: Any, own: Any, classes: Any = ()
    ) -> int:
        given = {int(each.type): _bytes(each.pValue, each.ulValueLen) for each in wanted[:count]}
        kind = int.from_bytes((own | given)[int(ck.CKA_CLASS)], sys.byteorder)
        is_public = given.get(int(ck.CKA_PRIVATE)) == b"\x00"
        if is_public and kind in (int(ck.CKO_SECRET_KEY), int(ck.CKO_PRIVATE_KEY)):
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        return super()._store(sh, wanted, count, made, own, classes)

    def __getattribute__(self, name: str) -> Any:
        function = super().__getattribute__(name)
        if name not in ("C_GenerateKey", "C_GenerateKeyPair", "C_CreateObject"):
            return function

        def recorded(sh: int, *args: Any) -> int:
            asked = Asked(name, None if name == "C_CreateObject" else int(ck.CKM_AES_KEY_GEN))
            if (rv := function(sh, *args)) == 0:
                note_accepted(asked)
            last_call.seen = asked, rv
            return rv

        return recorded


def test_a_module_that_takes_one_of_the_two_values_only_is_not_blamed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = {
        name: _run(monkeypatch, _KeysArePrivate(), case) for name, case in CASES[TWICE].items()
    }
    skipped = {name for name, (outcome, _) in results.items() if outcome == "skipped"}
    assert {outcome for outcome, _ in results.values()} == {"passed", "skipped"}, results
    assert skipped and all("private" in name.lower() for name in skipped)
    assert all("refuses one value for" in results[name][1] for name in skipped)


@pytest.mark.parametrize("mode", ["", "duplicates: the first counts"])
@pytest.mark.parametrize("tests", [HANDLES, CLOSED, TWICE], ids=["handles", "closed", "twice"])
def test_no_test_touches_a_key_of_the_user_that_has_the_number_of_a_dead_object(
    monkeypatch: pytest.MonkeyPatch, tests: ModuleType, mode: str
) -> None:
    """A login gives the freed numbers to the private keys that it makes visible."""
    for name, case in CASES[tests].items():
        module = UserKeysModule(mode)
        outcome, said = _run(monkeypatch, module, case)
        assert outcome == ("xfailed" if mode and tests is TWICE else "passed"), (name, said)
        assert not module.user_lost_something(), name


def test_a_number_that_a_key_of_the_user_has_now_is_noted(monkeypatch: pytest.MonkeyPatch) -> None:
    case = CASES[HANDLES][f"{_OLD}[logout]"]
    assert _run(monkeypatch, UserKeysModule(), case) == ("passed", "")
    assert any("not of this test has the number" in each.description for each in get_notes())


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [(ck.CKR_FUNCTION_FAILED, "passed"), (ck.CKR_DEVICE_ERROR, "xfailed"), (0x7777, "failed")],
)
@pytest.mark.parametrize("name", [f"{_OLD}[destroy]", "test_a_saved_operation[Sign]"])
def test_a_handle_of_which_nothing_is_known_is_not_used(
    monkeypatch: pytest.MonkeyPatch, name: str, rv: int, outcome: str
) -> None:
    """The answer to the question whose it is gets its verdict, and nothing else is called."""

    class Unknown(HandleModule):
        def C_GetAttributeValue(self, sh: int, handle: int, *args: Any) -> int:  # noqa: N802
            found = super().C_GetAttributeValue(sh, handle, *args)
            return found if handle in self.objects else int(rv)

        def _find(self, handle: Any, use: str) -> Any:
            number = int(getattr(handle, "value", None) or handle or 0)
            assert use == "read" or number in self.objects, use
            return super()._find(handle, use)

    assert _run(monkeypatch, Unknown(), CASES[HANDLES][name])[0] == outcome


class _HidesLabels(HandleModule):
    hides_labels = True

    def C_GetAttributeValue(self, sh: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        if self.mode == "handles move" and len(self.dead) > 3 and handle in self.objects:
            same = [
                number
                for number, each in self.objects.items()
                if each.object_class == self.objects[handle].object_class
            ]
            handle = same[same.index(handle) - 1]
        return super().C_GetAttributeValue(sh, handle, wanted, n)


@pytest.mark.parametrize("tests", CASES, ids=lambda module: module.__name__.rsplit(".", 1)[-1])
def test_a_module_that_shows_no_labels_is_not_blamed(
    monkeypatch: pytest.MonkeyPatch, tests: ModuleType
) -> None:
    for name, case in CASES[tests].items():
        module = _HidesLabels()
        assert _run(monkeypatch, module, case) == ("passed", ""), name
        assert not [each for each in module.objects.values() if each.session is None], name


def test_a_private_key_that_shows_nothing_is_noted_as_not_compared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _run(monkeypatch, _HidesLabels(), CASES[HANDLES][_LIVE]) == ("passed", "")
    (said,) = (each.description for each in get_notes() if "not compared" in each.description)
    assert "private key" in said


def test_handles_that_change_their_objects_are_found_without_labels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome, said = _run(monkeypatch, _HidesLabels("handles move"), CASES[HANDLES][_LIVE])
    assert outcome == "failed" and ("the content of" in said or "another content" in said)


@pytest.mark.parametrize("function", _FUNCTIONS)
def test_an_answer_counts_also_where_the_token_gives_no_further_session(
    monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    class OneSession(HandleModule):
        def C_OpenSession(self, *args: Any) -> int:  # noqa: N802
            return int(ck.CKR_SESSION_COUNT) if self.sessions else super().C_OpenSession(*args)

    case = CASES[TWICE][f"{TWICE_TEST}[{function}-token]"]
    assert _run(monkeypatch, OneSession("CKA_TOKEN twice"), case)[0] == "xfailed"
    assert [each.reason for each in classification.get_records()] == ["honest_deviation"]
    assert _run(monkeypatch, OneSession(), case) == ("passed", "")
    assert any("no further session" in each.description for each in get_notes())


class _EmptyLabels(HandleModule):
    """Correct, but every CKA_LABEL is empty."""

    def C_GetAttributeValue(self, sh: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        rv = super().C_GetAttributeValue(sh, handle, wanted, n)
        if rv == 0 and int(wanted[0].type) == ck.CKA_LABEL:
            wanted[0].ulValueLen = 0
        return rv


class _DeadWithoutLabel(HandleModule):
    """A dead object still answers and can be used, and its label is empty."""

    def _find(self, handle: Any, use: str) -> Any:
        if (found := super()._find(handle, use)) is not None:
            return found
        found = self.dead.get(int(getattr(handle, "value", None) or handle or 0))
        if found is not None:
            assert use == "read", "nobody knows whose object that is"
            found.attributes[int(ck.CKA_LABEL)] = b""
        return found


@pytest.mark.parametrize("tests", CASES, ids=lambda module: module.__name__.rsplit(".", 1)[-1])
def test_a_module_with_empty_labels_is_not_blamed(
    monkeypatch: pytest.MonkeyPatch, tests: ModuleType
) -> None:
    for name, case in CASES[tests].items():
        assert _run(monkeypatch, _EmptyLabels(), case) == ("passed", ""), name


@pytest.mark.parametrize(
    "name",
    [
        *(f"{_OLD}[{how}]" for how in ("destroy", "logout", "close", "close-all")),
        "test_a_mechanism_parameter[hkdf-salt-key]",
        "test_a_mechanism_parameter[ecmqv-second-key]",
        "test_a_saved_operation[Sign]",
    ],
)
def test_a_dead_object_that_answers_without_a_label_is_found(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    outcome, said = _run(monkeypatch, _DeadWithoutLabel(), CASES[HANDLES][name])
    assert outcome == "failed" and "no object without a label" in said


@pytest.mark.parametrize("name", [f"{_OLD}[destroy]", "test_a_saved_operation[Sign]"])
@pytest.mark.parametrize("moves", [False, True])
def test_the_number_may_be_that_of_an_object_without_a_label(
    monkeypatch: pytest.MonkeyPatch, name: str, moves: bool
) -> None:
    """Also where a search gives every object a new handle."""

    class Unlabelled(_DeadWithoutLabel):
        def C_FindObjects(self, sh: int, room: Any, most: int, count: Any) -> int:  # noqa: N802
            found = self.sessions[sh].active["search"][0]
            for place, handle in enumerate(found if moves else ()):
                self.objects[new := self._new_handle()] = self.objects.pop(handle)
                found[place] = new
            return super().C_FindObjects(sh, room, most, count)

    module = Unlabelled()
    kind = bytes(ck.CK_ULONG(int(ck.CKO_SECRET_KEY)))
    users = _Object(None, False, kind, {int(ck.CKA_LABEL): b"", int(ck.CKA_CLASS): kind})
    module.objects[77] = users
    assert _run(monkeypatch, module, CASES[HANDLES][name]) == ("passed", "")
    assert any("handle number reused" in each.description for each in get_notes())
    assert any(each is users for each in module.objects.values())


def test_a_slow_module_with_many_objects_is_not_asked_for_every_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = HandleModule()
    rs = _session(module)
    _own_objects.OwnObjects(rs).make((DATA,))
    assert _own_objects.is_of_nobody(module, rs.sh, 9999, int(ck.CKR_OK), b"")
    monkeypatch.setattr(_own_objects, "_MOST_SECONDS", -1.0)
    assert not _own_objects.is_of_nobody(module, rs.sh, 9999, int(ck.CKR_OK), b"")


def test_a_hardware_feature_is_not_in_a_search_for_everything() -> None:
    class Clock(HandleModule):
        def C_GetAttributeValue(self, sh: int, handle: int, *args: Any) -> int:  # noqa: N802
            self.objects[9] = clock
            rv = super().C_GetAttributeValue(sh, handle, *args)
            del self.objects[9]
            return rv

    kind = bytes(ck.CK_ULONG(int(ck.CKO_HW_FEATURE)))
    clock = _Object(None, False, kind, {int(ck.CKA_CLASS): kind})
    module = Clock()
    rs = _session(module)
    assert not _own_objects.is_free_or_ours(module, rs.sh, 9, (b"mine",), "a destroyed key")
    assert any("handle number reused" in each.description for each in get_notes())


@pytest.mark.parametrize("kind", [ck.CKO_PRIVATE_KEY, ck.CKO_PUBLIC_KEY, ck.CKO_SECRET_KEY])
def test_a_live_object_that_loses_its_label_is_found(
    monkeypatch: pytest.MonkeyPatch, kind: int
) -> None:
    class Empties(HandleModule):
        def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
            rv = super().C_DestroyObject(sh, handle)
            wanted = bytes(ck.CK_ULONG(int(kind)))
            next(o for o in self.objects.values() if o.object_class == wanted).attributes = {}
            return rv

        def _init(self, sh: int, name: str, *key: int) -> int:
            empty = key and not self.objects[key[0]].attributes
            return int(ck.CKR_KEY_HANDLE_INVALID) if empty else super()._init(sh, name, *key)

    outcome, said = _run(monkeypatch, Empties(), CASES[HANDLES][_LIVE])
    assert outcome == "failed" and "the module shows the label of such an object" in said


def test_an_object_that_a_second_search_does_not_give_is_not_named() -> None:
    """Without labels, a search that ignores its template would name an object of the user."""

    class Once(HandleModule):
        hides_labels = True
        once = False

        def C_FindObjectsInit(self, sh: int, wanted: Any, n: int) -> int:  # noqa: N802
            rv = super().C_FindObjectsInit(sh, wanted, 0 if self.once else n)
            if self.once:
                found = self.sessions[sh].active["search"][0]
                found[:] = [each for each in found if each not in self.given]
                self.given |= set(found)
            return rv

    module = Once()
    module.given = set()
    rs = _session(module)
    (mine,) = _own_objects.OwnObjects(rs).make((DATA,))
    assert _own_objects.named(module, rs.sh, mine.label) == [mine.handle]
    module.once = True
    assert _own_objects.named(module, rs.sh, mine.label) == []


@pytest.mark.parametrize("hides", [False, True])
def test_only_an_object_with_the_label_is_named(hides: bool) -> None:
    """A search that ignores its template also finds the objects of the user."""

    class Ignores(HandleModule):
        hides_labels = hides
        ignores = False

        def C_FindObjectsInit(self, sh: int, wanted: Any, n: int) -> int:  # noqa: N802
            return super().C_FindObjectsInit(sh, wanted, 0 if self.ignores else n)

    module = Ignores()
    rs = _session(module)
    objects = _own_objects.OwnObjects(rs)
    mine, _ = objects.make((DATA, DATA))
    assert _own_objects.named(module, rs.sh, mine.label) == [mine.handle]
    module.ignores = True
    assert _own_objects.named(module, rs.sh, mine.label) == ([] if hides else [mine.handle])
