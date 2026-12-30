"""A token that refuses read/write sessions still gets every test that a reader can run.

The model below stands in for a module, behind the real call layer. What needs a write is
skipped with one reason; a write that the token wrongly accepts, and every fault, must stay
a failure.
"""

from __future__ import annotations

import ctypes
import json
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import fixtures, plugin
from pkcs11_check._plugin_report_attach import _attach_classification_to_report
from pkcs11_check.cli import doctor_cmd
from pkcs11_check.core._jsonl_extract import announce_run_limits, postprocess_jsonl_to_unified
from pkcs11_check.core._report_writers import write_junit_from_results_payload
from pkcs11_check.core.doctor_probe import LoginProbe, probe_login
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw import known_state, write_protection
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.key_arguments import NEW_HANDLE_ARGS
from pkcs11_check.raw.pack import (
    attr_bool,
    mech_bytes,
    mech_simple,
    mech_ssl3_key_mat,
    mech_tls12_key_mat,
    mech_wtls_key_mat,
    template,
)
from pkcs11_check.raw.recipes import create_object, set_attributes
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv, last_call
from pkcs11_check.report.render import render_provider
from pkcs11_check.testcases import mechanism_helpers
from pkcs11_check.testcases._probes import runner
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases.conftest import classify_negative_rv
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from pkcs11_check.testcases.test_sp800_108_kdf import _additional_derived_keys

SLOT = 5
OK = int(ck.CKR_OK)
PROTECTED = int(ck.CKR_TOKEN_WRITE_PROTECTED)
READ_ONLY_SESSION = int(ck.CKR_SESSION_READ_ONLY)
READ_ONLY = int(ck.CKF_SERIAL_SESSION)
READ_WRITE = int(ck.CKF_SERIAL_SESSION | ck.CKF_RW_SESSION)
OLD_TOKEN_OBJECT = 900


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    resets = (C.clear, known_state.forget_everything, write_protection.forget_everything)
    for reset in resets:
        reset()
    last_call.seen = None
    yield
    for reset in resets:
        reset()
    last_call.seen = None


class Token:
    """``writer``: the answer to a read/write session; ``write``: the one to any write."""

    def __init__(
        self,
        writer: int = PROTECTED,
        write: int = PROTECTED,
        *,
        reader: int = OK,
        session_object: int = OK,
        flag: bool = True,
    ) -> None:
        self.writer, self.write, self.reader = writer, write, reader
        self.session_object, self.flag = session_object, flag
        self.calls: list[tuple[str, int]] = []
        self.handles = 0
        self.old: int | None = OLD_TOKEN_OBJECT
        raw = object.__new__(RawPKCS11)
        raw.__dict__.update(
            _funcs={name: getattr(self, name) for name in dir(type(self)) if name.startswith("C_")},
            _lib=None,
            _call_log=defaultdict(int),
            _call_log_ok=defaultdict(int),
            _used_mechanisms=set(),
            _mechanism_counts=Counter(),
            _rv_trace=None,
            _rv_trace_total=0,
        )
        self.raw: Any = raw

    def _new(self, output: Any) -> int:
        self.handles += 1
        output._obj.value = self.handles
        return OK

    def C_OpenSession(self, slot: int, flags: int, _app: Any, _notify: Any, out: Any) -> int:  # noqa: N802
        self.calls.append(("C_OpenSession", int(flags)))
        answer = self.writer if flags & ck.CKF_RW_SESSION else self.reader
        return answer or self._new(out)

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        self.calls.append(("C_GetTokenInfo", 0))
        info._obj.flags = int(ck.CKF_WRITE_PROTECTED) if self.flag else 0
        return OK

    def _answer(self, attributes: Any, count: int) -> int:
        wants_token = any(
            each.type == ck.CKA_TOKEN and ctypes.string_at(each.pValue, 1) != b"\0"
            for each in attributes[:count]
        )
        return self.write if wants_token else self.session_object

    def C_CreateObject(self, _sh: int, attributes: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._answer(attributes, count) or self._new(out)

    def C_SetAttributeValue(self, _sh: int, _object: int, attributes: Any, count: int) -> int:  # noqa: N802
        return self._answer(attributes, count)

    def C_FindObjects(self, _sh: int, out: Any, _most: int, count: Any) -> int:  # noqa: N802
        out[0], count._obj.value = self.old or 0, int(self.old is not None)
        return OK

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        return self.write if handle == self.old else self.session_object

    def _make(self, *args: Any) -> int:
        for out in args:
            if isinstance(getattr(out, "_obj", None), ck.CK_OBJECT_HANDLE):
                self._new(out)
        return OK

    C_CopyObject = C_GenerateKey = C_GenerateKeyPair = _make
    C_DeriveKey = C_UnwrapKey = C_UnwrapKeyAuthenticated = _make
    C_EncapsulateKey = C_DecapsulateKey = _make

    def _end(self, *_args: Any) -> int:
        return OK

    C_CloseSession = C_CloseAllSessions = C_Finalize = _end

    def the_old_object_goes_and_its_number_is_free(self) -> None:
        self.handles, self.old = OLD_TOKEN_OBJECT - 1, None

    def C_SetPIN(self, *_args: Any) -> int:  # noqa: N802
        return self.write

    def C_InitToken(self, *_args: Any) -> int:  # noqa: N802
        return self.write

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        return self.write


def _data(token: bool) -> dict[Any, Any]:
    return {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_TOKEN: token, ck.CKA_VALUE: b"x"}


def _item(*offered: int) -> Any:
    """A test of the checker, on a token that offers these mechanisms."""
    session = SimpleNamespace(
        advertised_mechanism_id=lambda each: each if each in offered else None
    )
    return SimpleNamespace(
        stash=pytest.Stash(),
        path=Path("testcases/test_x.py"),
        nodeid="testcases/test_x.py::t",
        funcargs={"p11_raw_session": session},
        location=("testcases/test_x.py", 1, "t"),
        # The report of a run of the checker is made with the short traceback.
        config=SimpleNamespace(
            getoption=lambda name, default=None: "short" if name == "tbstyle" else default,
            stash=pytest.Stash(),
        ),
    )


def _run(body: Callable[[], object], when: Any = "call", item: Any = None) -> Any:
    """What the report hook makes of a phase of a test with this body."""
    item = item or _item()
    outcome: Any = "passed"
    longrepr: Any = None
    caught: BaseException | None = None
    try:
        body()
    except pytest.skip.Exception as exc:
        caught, outcome, longrepr = exc, "skipped", ("f.py", 1, f"Skipped: {exc}")
    except pytest.xfail.Exception as exc:
        caught, outcome = exc, "skipped"
    except (Exception, pytest.fail.Exception) as exc:
        caught, outcome, longrepr = exc, "failed", f"the failure itself: {exc}"
    report = pytest.TestReport(item.nodeid, item.location, {}, outcome, longrepr, when)
    if isinstance(caught, pytest.xfail.Exception):
        report.wasxfail = str(caught)
    call: Any = SimpleNamespace(
        excinfo=caught and pytest.ExceptionInfo.from_exception(caught), when=when
    )
    with pytest.MonkeyPatch.context() as patch:
        # Off in the meta-tests, which would get the records of their models themselves.
        patch.setattr(plugin, "_attach_classification_to_report", _attach_classification_to_report)
        hook = plugin.pytest_runtest_makereport(item, call)
        next(hook)
        with pytest.raises(StopIteration):
            hook.send(SimpleNamespace(get_result=lambda: report))
    return report


def _attached(report: Any) -> list[dict[str, Any]]:
    """The records that the report has, as every later step reads them."""
    found = [value for key, value in report.user_properties if key == "pkcs11_classification"]
    assert len(found) < 2
    return found[0] if found else []


def _skipped(report: Any) -> bool:
    return report.outcome == "skipped" and not hasattr(report, "wasxfail")


# -- the session --------------------------------------------------------------------------


def test_a_usual_token_gets_one_call_and_nothing_else() -> None:
    token = Token(writer=OK)
    before = token.raw._call
    for _ in range(3):
        open_session(token.raw, SLOT, READ_WRITE)
    assert token.calls == [("C_OpenSession", READ_WRITE)] * 3
    assert token.raw._call == before and not write_protection.is_known(SLOT)


def test_a_write_protected_token_is_asked_once_per_process() -> None:
    token = Token()
    for _ in range(3):
        open_session(token.raw, SLOT, READ_WRITE)
    assert token.calls == [
        ("C_OpenSession", READ_WRITE),
        ("C_GetTokenInfo", 0),
        *[("C_OpenSession", READ_ONLY)] * 3,
    ]
    assert write_protection.is_known(SLOT) and not write_protection.is_known(SLOT + 1)


@pytest.mark.parametrize(
    "code",
    [ck.CKR_DEVICE_ERROR, ck.CKR_SESSION_READ_ONLY, ck.CKR_SESSION_COUNT, 0x1234],
    ids=str,
)
def test_any_other_refusal_stays_what_it_was(code: int) -> None:
    token = Token(writer=int(code))
    report = _run(lambda: open_session(token.raw, SLOT, READ_WRITE), "setup")
    assert report.outcome == "failed" and token.calls == [("C_OpenSession", READ_WRITE)]


@pytest.mark.parametrize("code", [PROTECTED, int(ck.CKR_DEVICE_ERROR)])
def test_a_refused_read_only_session_is_a_failure(code: int) -> None:
    """Only read/write sessions may be refused because of the write protection."""
    token = Token(reader=code)
    for _ in range(2):
        assert _run(lambda: open_session(token.raw, SLOT, READ_WRITE), "setup").outcome == "failed"
        write_protection.end_of_test()


def test_a_read_only_session_is_not_changed() -> None:
    token = Token()
    open_session(token.raw, SLOT, READ_ONLY)
    assert token.calls == [("C_OpenSession", READ_ONLY)] and not write_protection.is_known()


def test_the_fixtures_get_the_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.slot_positions", lambda raw: [SLOT])
    monkeypatch.setattr(fixtures, "_apply_rv_trace", lambda raw, config: None)
    module: Any = SimpleNamespace(raw=token.raw)
    config: Any = SimpleNamespace(slot=0, pin=None)
    fixtures._open_raw_session(module, config)
    assert token.calls[-1] == ("C_OpenSession", READ_ONLY)


# -- what needs a write -------------------------------------------------------------------


def _new_token_object(token: Token, sh: int) -> None:
    create_object(token.raw, sh, _data(True))


def _find(token: Token, sh: int) -> int:
    found, count = (ck.CK_OBJECT_HANDLE * 4)(), ck.CK_ULONG(0)
    token.raw.C_FindObjects(sh, found, 4, ctypes.byref(count))
    return int(found[0])


def _destroy(token: Token, sh: int, handle: int) -> None:
    expect_rv(token.raw.C_DestroyObject(sh, handle), ck.CKR_OK)


def _change_old_object(token: Token, sh: int) -> None:
    _destroy(token, sh, _find(token, sh))


def _move_to_token(token: Token, sh: int) -> None:
    key = create_object(token.raw, sh, _data(False))
    set_attributes(token.raw, sh, key, {ck.CKA_TOKEN: True})


def _change_pin(token: Token, sh: int) -> None:
    expect_rv(token.raw.C_SetPIN(sh, None, 0, None, 0), ck.CKR_OK)


def _new_writer(token: Token, sh: int) -> None:
    open_session(token.raw, SLOT, READ_WRITE, exact=True)


def _init_token(token: Token, sh: int) -> None:
    expect_rv(token.raw.C_InitToken(SLOT, None, 0, None), ck.CKR_OK)


OBJECT_WRITES = [_new_token_object, _change_old_object, _move_to_token]
WRITES = [*OBJECT_WRITES, _change_pin, _new_writer, _init_token]


@pytest.mark.parametrize("write", WRITES)
@pytest.mark.parametrize("when", ["setup", "call"])
def test_what_needs_a_write_is_skipped(write: Callable[..., None], when: str) -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    report = _run(lambda: write(token, sh), when)
    assert _skipped(report)
    assert report.longrepr[2].startswith("Skipped: the token is write-protected (C_")
    assert not C.get_records()


@pytest.mark.parametrize("write", [*OBJECT_WRITES, _change_pin])
def test_the_session_may_be_the_reason_too(write: Callable[..., None]) -> None:
    token = Token(write=READ_ONLY_SESSION)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    assert _skipped(_run(lambda: write(token, sh)))


@pytest.mark.parametrize("write", [*OBJECT_WRITES, _change_pin, _init_token])
@pytest.mark.parametrize("code", [ck.CKR_DEVICE_ERROR, ck.CKR_FUNCTION_FAILED, 0x1234], ids=str)
def test_a_fault_stays_a_failure(write: Callable[..., None], code: int) -> None:
    token = Token(write=int(code))
    sh = open_session(token.raw, SLOT, READ_WRITE)
    assert _run(lambda: write(token, sh)).outcome == "failed"


@pytest.mark.parametrize("write", [*OBJECT_WRITES, _change_pin])
def test_an_accepted_write_fails_a_test_that_would_pass(write: Callable[..., None]) -> None:
    token = Token(write=OK)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    report = _run(lambda: write(token, sh))
    assert report.outcome == "failed" and "read-only session" in report.longrepr
    (record,) = C.get_records()
    assert record.reason == "accepted_invalid" and record.operation in report.longrepr


@pytest.mark.parametrize("wants_token", [True, False])
def test_a_probe_may_pass_a_pointer_and_a_wrong_count(wants_token: bool) -> None:
    token = Token(session_object=PROTECTED)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    flag = ctypes.c_ubyte(wants_token)
    template = (ck.CK_ATTRIBUTE * 1)(ck.CK_ATTRIBUTE(ck.CKA_TOKEN, ctypes.addressof(flag), 1))
    pointer = ctypes.cast(template, ctypes.POINTER(ck.CK_ATTRIBUTE))
    monstrous = 2**31
    token.raw._funcs["C_CreateObject"] = lambda *_args: READ_ONLY_SESSION

    def body() -> None:
        expect_rv(token.raw.C_CreateObject(sh, pointer, monstrous, None), ck.CKR_OK)

    assert _skipped(_run(body)) is wants_token


@pytest.mark.parametrize("wishes", [(True, False), (False, True)])
@pytest.mark.parametrize("answer", [OK, PROTECTED])
def test_two_different_wishes_for_the_token_say_nothing(
    wishes: tuple[bool, bool], answer: int
) -> None:
    """The module may follow either: a session object is no write, and a refusal is right."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    flags = [ctypes.c_ubyte(each) for each in wishes]
    template = (ck.CK_ATTRIBUTE * 2)(
        *(ck.CK_ATTRIBUTE(ck.CKA_TOKEN, ctypes.addressof(each), 1) for each in flags)
    )
    token.raw._funcs["C_CreateObject"] = lambda *_args: answer

    def body() -> None:
        expect_rv(token.raw.C_CreateObject(sh, template, 2, None), ck.CKR_OK)

    report = _run(body)
    assert report.outcome == "passed" if answer == OK else _skipped(report)
    assert not C.get_records()


def test_a_malformed_wish_for_a_token_object_may_be_refused_as_a_write() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    wrong_length = ck.CK_ULONG(1)
    template = (ck.CK_ATTRIBUTE * 1)(
        ck.CK_ATTRIBUTE(ck.CKA_TOKEN, ctypes.addressof(wrong_length), ctypes.sizeof(wrong_length))
    )
    handle = ck.CK_OBJECT_HANDLE()

    def body() -> None:
        rv = token.raw.C_CreateObject(sh, template, 1, ctypes.byref(handle))
        classify_negative_rv(rv, (ck.CKR_ATTRIBUTE_VALUE_INVALID,), label="overlong CKA_TOKEN")

    assert _skipped(_run(body))


def test_a_writer_that_was_refused_before_contradicts_the_token() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    token.writer = OK
    assert _run(lambda: _new_writer(token, sh)).outcome == "failed"
    assert [record.reason for record in C.get_records()] == ["self_contradiction"]


def test_a_login_may_lift_the_protection() -> None:
    """v3.2 on CKF_WRITE_PROTECTED: a token may change it with the state of the session."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    known_state.logged_in(sh, int(ck.CKU_USER))
    token.writer = OK
    assert _run(lambda: _new_writer(token, sh)).outcome == "passed"


def test_a_token_that_was_initialized_is_asked_again() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    token.write = token.writer = OK
    assert _run(lambda: _init_token(token, sh)).outcome == "passed"
    assert not write_protection.is_known(SLOT)


def test_a_so_login_needs_a_writer() -> None:
    token = Token(write=int(ck.CKR_SESSION_READ_ONLY_EXISTS))
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def login(user: int) -> None:
        expect_rv(token.raw.C_Login(sh, user, None, 0), ck.CKR_OK)

    assert _skipped(_run(lambda: login(int(ck.CKU_SO))))
    write_protection.end_of_test()
    assert _run(lambda: login(int(ck.CKU_USER))).outcome == "failed"


# -- session objects ----------------------------------------------------------------------


def test_a_session_object_refused_for_the_kind_of_session_is_a_failure() -> None:
    """v3.2, C_CreateObject: a read-only session can create session objects."""
    token = Token(session_object=READ_ONLY_SESSION)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    assert _run(lambda: create_object(token.raw, sh, _data(False))).outcome == "failed"


def test_a_token_may_be_protected_against_any_object() -> None:
    """v3.2, CK_TOKEN_INFO: "Creating/modifying/deleting any object on the token"."""
    token = Token(session_object=PROTECTED)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    for on_token in (True, False):
        assert _skipped(_run(lambda: create_object(token.raw, sh, _data(on_token))))
        write_protection.end_of_test()


@pytest.mark.parametrize("make", ["generator", "recipe", "xts"])
def test_the_generators_of_the_registry_tell_the_refusal(
    monkeypatch: pytest.MonkeyPatch, make: str
) -> None:
    token = Token()
    monkeypatch.setitem(token.raw._funcs, "C_GenerateKey", lambda *_: PROTECTED)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    rs = SimpleNamespace(raw=token.raw, sh=sh, slot_id=SLOT, has_mechanism=lambda *_: True)
    name = {"generator": "AES_KEY_GEN", "recipe": "AES_ECB", "xts": "AES_XTS"}[make]
    config = MECHANISM_REGISTRY[int(getattr(ck, f"CKM_{name}"))]
    entry = MechEntry(int(getattr(ck, f"CKM_{name}")), name, 0, 16, 64, config)
    ask = {
        "generator": mechanism_helpers.gen_symmetric_key,
        "recipe": mechanism_helpers.generate_key_from_recipe,
        "xts": mechanism_helpers.generate_key_for_encrypt,
    }[make]
    assert _skipped(_run(lambda: ask(rs, entry, config)))


def test_a_token_that_made_a_session_object_must_make_the_next_one() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    create_object(token.raw, sh, _data(False))
    write_protection.end_of_test()
    token.session_object = PROTECTED
    assert _run(lambda: create_object(token.raw, sh, _data(False))).outcome == "failed"


def test_a_refused_session_object_is_not_hidden_by_a_refused_token_object() -> None:
    token = Token(session_object=READ_ONLY_SESSION)
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body() -> None:
        with pytest.raises(CkrAssertionError):
            create_object(token.raw, sh, _data(True))
        create_object(token.raw, sh, _data(False))

    assert _run(body).outcome == "failed"


def test_an_own_session_object_must_go_away() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    own = create_object(token.raw, sh, _data(False))
    token.session_object = PROTECTED
    report = _run(lambda: expect_rv(token.raw.C_DestroyObject(sh, own), ck.CKR_OK))
    assert report.outcome == "failed"


def test_a_test_of_a_reader_still_passes() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body() -> None:
        create_object(token.raw, sh, _data(False))
        with pytest.raises(CkrAssertionError):
            create_object(token.raw, sh, _data(True))

    assert _run(body).outcome == "passed"


# -- numbers that are given again ---------------------------------------------------------


def _make(token: Token, sh: int, function: str) -> list[int]:
    """Make objects with ``function``, which gives them the next numbers."""
    places = NEW_HANDLE_ARGS[function]
    args: list[Any] = [sh, *[None] * max(places)]
    made = [ck.CK_OBJECT_HANDLE() for _ in places]
    for place, out in zip(places, made, strict=True):
        args[place] = ctypes.byref(out)
    expect_rv(getattr(token.raw, function)(*args), ck.CKR_OK)
    return [out.value for out in made]


def _is_an_own_session_object(token: Token, sh: int, handle: int) -> None:
    """It may be destroyed, and a refusal is a failure like that of any session object."""
    assert _run(lambda: _destroy(token, sh, handle)).outcome == "passed"
    assert not C.get_records()


@pytest.fixture
def _no_template(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Token, "C_CreateObject", Token._make)


@pytest.mark.usefixtures("_no_template")
@pytest.mark.parametrize("refused", [False, True])
@pytest.mark.parametrize("function", sorted(NEW_HANDLE_ARGS))
def test_a_new_object_may_get_the_number_of_an_old_one(function: str, refused: bool) -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    assert _find(token, sh) == OLD_TOKEN_OBJECT
    token.the_old_object_goes_and_its_number_is_free()
    made = _make(token, sh, function)
    assert made[0] == OLD_TOKEN_OBJECT
    token.session_object = PROTECTED if refused else OK
    for handle in made:
        report = _run(lambda handle=handle: _destroy(token, sh, handle))  # type: ignore[misc]
        assert report.outcome == ("failed" if refused else "passed")
        write_protection.end_of_test()
        C.clear()


def _end_of_all_sessions(token: Token, sh: int) -> None:
    token.raw.C_CloseAllSessions(SLOT)


def _end_of_the_last_session(token: Token, sh: int) -> None:
    token.raw.C_CloseSession(sh)


def _end_of_the_module(token: Token, sh: int) -> None:
    token.raw.C_Finalize(None)


@pytest.mark.parametrize(
    "end", [_end_of_all_sessions, _end_of_the_last_session, _end_of_the_module]
)
def test_the_numbers_may_start_again(end: Callable[[Token, int], None]) -> None:
    """v3.2, 3.4: a handle is good for as long as the session exists."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    _find(token, sh)
    assert known_state.was_there_before(OLD_TOKEN_OBJECT)
    end(token, sh)
    assert not known_state.was_there_before(OLD_TOKEN_OBJECT)

    token.the_old_object_goes_and_its_number_is_free()
    again = open_session(token.raw, SLOT, READ_WRITE)
    token.handles = OLD_TOKEN_OBJECT - 1
    own = create_object(token.raw, again, _data(False))
    assert own == OLD_TOKEN_OBJECT
    assert _run(lambda: _destroy(token, again, own)).outcome == "passed"


def test_an_old_object_stays_old_while_the_token_has_a_session() -> None:
    token = Token(write=OK)
    first, second = (open_session(token.raw, SLOT, READ_WRITE) for _ in range(2))
    old = _find(token, first)
    create_object(token.raw, second, _data(False))
    token.raw.C_CloseSession(first)
    report = _run(lambda: _destroy(token, second, old))
    assert report.outcome == "failed" and "C_DestroyObject" in report.longrepr
    assert not known_state.was_there_before(old)  # it is gone, and its number is free


@pytest.mark.parametrize(
    ("attributes", "outcome"),
    [({ck.CKA_TOKEN: False}, "passed"), ({ck.CKA_TOKEN: True}, "failed"), ({}, "failed")],
    ids=["to-the-session", "to-the-token", "like-the-original"],
)
def test_an_old_object_may_be_copied_into_the_session(
    attributes: dict[Any, bool], outcome: str
) -> None:
    """v3.2, C_CopyObject: a read-only session can create session objects."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    old, copy = _find(token, sh), ck.CK_OBJECT_HANDLE()
    wish = template(*[attr_bool(kind, value) for kind, value in attributes.items()])

    def body() -> None:
        rv = token.raw.C_CopyObject(sh, old, wish.ptr, wish.count, ctypes.byref(copy))
        expect_rv(rv, ck.CKR_OK)

    assert _run(body).outcome == outcome
    write_protection.end_of_test()
    C.clear()
    token.raw._funcs["C_CopyObject"] = lambda *_args: PROTECTED
    assert _skipped(_run(body)) is (outcome == "failed")


def test_the_sessions_of_another_token_do_not_count() -> None:
    known_state.session_opened(1, 0, False)
    known_state.session_opened(2, 1, False)
    known_state.objects_found(1, [7])
    known_state.objects_found(2, [8])
    known_state.session_closed(1)
    assert [known_state.was_there_before(handle) for handle in (7, 8)] == [False, True]
    known_state.all_sessions_closed(0)
    assert known_state.was_there_before(8)
    known_state.all_sessions_closed(1)
    assert not known_state.was_there_before(8)


RANDOM = bytes(32)
KEY_MATERIAL = {
    "ssl3": lambda: mech_ssl3_key_mat(ck.CKM_SSL3_KEY_AND_MAC_DERIVE, RANDOM, RANDOM),
    "tls": lambda: mech_ssl3_key_mat(ck.CKM_TLS_KEY_AND_MAC_DERIVE, RANDOM, RANDOM),
    "tls12": lambda: mech_tls12_key_mat(
        ck.CKM_TLS12_KEY_AND_MAC_DERIVE, RANDOM, RANDOM, ck.CKM_SHA256
    ),
    "wtls": lambda: mech_wtls_key_mat(
        ck.CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE, ck.CKM_SHA_1, RANDOM, RANDOM
    ),
}


@pytest.mark.parametrize("found_first", [True, False], ids=["old-number", "new-number"])
@pytest.mark.parametrize("kind", [*KEY_MATERIAL, "additional"])
def test_keys_that_come_back_in_the_mechanism_parameter_are_new(
    kind: str, found_first: bool
) -> None:
    """C_DeriveKey returns up to four handles in a structure, and any number of additional ones."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    if kind == "additional":
        mechanism = mech_bytes(ck.CKM_SP800_108_COUNTER_KDF, b"")
        _array, outputs, keep = _additional_derived_keys(2)
        mechanism._keepalive.extend(keep)
        places = [(each, "value") for each in outputs]
    else:
        mechanism = KEY_MATERIAL[kind]()
        out = mechanism.key_mat_out
        places = [(out, name) for name, _type in out._fields_ if name.startswith("h")]
    if found_first:
        _find(token, sh)
    token.the_old_object_goes_and_its_number_is_free()

    def derive(*_args: Any) -> int:
        for number, (holder, name) in enumerate(places, OLD_TOKEN_OBJECT):
            setattr(holder, name, number)
        return OK

    token.raw._funcs["C_DeriveKey"] = derive
    expect_rv(token.raw.C_DeriveKey(sh, mechanism.byref(), 1, None, 0, None), ck.CKR_OK)
    assert len(places) == {"wtls": 2, "additional": 2}.get(kind, 4)
    for number in range(OLD_TOKEN_OBJECT, OLD_TOKEN_OBJECT + len(places)):
        token.old = number  # what a search returns now
        assert _find(token, sh) == number
        token.old = None
        _is_an_own_session_object(token, sh, number)


def test_only_memory_of_our_own_is_read_after_a_derivation() -> None:
    """A test may give any address in a parameter, and a module may accept it."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    params = ck.CK_SSL3_KEY_MAT_PARAMS(pReturnedKeyMaterial=16)
    wild = ck.CK_MECHANISM(
        ck.CKM_SSL3_KEY_AND_MAC_DERIVE, ctypes.addressof(params), ctypes.sizeof(params)
    )
    key = ck.CK_OBJECT_HANDLE()
    assert token.raw.C_DeriveKey(sh, ctypes.byref(wild), 1, None, 0, ctypes.byref(key)) == OK
    assert known_state.made_here(key.value)


# -- tests that judge the refusal themselves ----------------------------------------------


@pytest.mark.parametrize("reason", ["not_operational", "unclassified"])
def test_the_verdict_of_a_test_about_the_refusal_becomes_the_skip(reason: str) -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body() -> None:
        try:
            create_object(token.raw, sh, _data(True))
        except CkrAssertionError as exc:
            C.classify(reason, label="token object", actual=exc.rv)

    assert _skipped(_run(body)) and not C.get_records()


def test_a_verdict_that_has_the_code_only_in_its_text() -> None:
    """The setup of many probe processes reports a refusal like this."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body(text: str) -> None:
        with pytest.raises(CkrAssertionError):
            create_object(token.raw, sh, _data(True))
        C.xfail_as("not_operational", label="setup", summary=text)

    assert _skipped(_run(lambda: body("token key not operational: CKR_TOKEN_WRITE_PROTECTED")))
    for text in ("not CKR_TOKEN_WRITE_PROTECTED: CKR_DEVICE_ERROR", "no code at all"):
        assert not _skipped(_run(lambda text=text: body(text)))  # type: ignore[misc]


def test_a_skip_because_of_the_refusal_gets_the_common_reason() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body(attrs: dict[int, Any], text: str) -> None:
        try:
            create_object(token.raw, sh, attrs)
        except CkrAssertionError:
            pytest.skip(text)
        pytest.skip("another reason")

    refused = _run(lambda: body(_data(True), "no token object here"))
    assert refused.longrepr[2].startswith("Skipped: the token is write-protected (C_CreateObject")
    assert _run(lambda: body(_data(False), "")).longrepr[2] == "Skipped: another reason"


def test_a_refusal_that_a_test_expects_is_right() -> None:
    """The write protection has the higher priority of the two codes (v3.2, 5.1.6)."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body(expected: tuple[Any, ...]) -> None:
        with pytest.raises(CkrAssertionError) as caught:
            create_object(token.raw, sh, _data(True))
        classify_negative_rv(caught.value.rv, expected, label="token object")

    assert _run(lambda: body((ck.CKR_SESSION_READ_ONLY,))).outcome == "passed"
    write_protection.end_of_test()
    assert _skipped(_run(lambda: body((ck.CKR_TEMPLATE_INCONSISTENT,))))
    write_protection.end_of_test()
    with pytest.raises(pytest.xfail.Exception):  # no write was refused
        classify_negative_rv(PROTECTED, (ck.CKR_SESSION_READ_ONLY,), label="something else")


def test_a_later_fault_keeps_its_own_verdict() -> None:
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body() -> None:
        try:
            create_object(token.raw, sh, _data(True))
        except CkrAssertionError:
            C.classify("wrong_result", label="attributes", actual=int(ck.CKR_DEVICE_ERROR))

    assert _run(body).outcome == "failed"


@pytest.mark.parametrize("own_verdict", [False, True], ids=["raises", "own-verdict"])
@pytest.mark.parametrize(
    ("reason", "outcome", "expected_failure"),
    [("wrong_result", "failed", False), ("honest_deviation", "skipped", True)],
)
def test_what_was_found_before_the_refused_write_stays(
    reason: str, outcome: str, expected_failure: bool, own_verdict: bool
) -> None:
    """Only the verdict about the refusal itself gives way to the skip."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)

    def body() -> None:
        C.record_as(reason, label="a digest", summary="found before the write", actual=OK)
        try:
            create_object(token.raw, sh, _data(True))
        except CkrAssertionError as exc:
            if not own_verdict:
                raise
            C.classify("not_operational", label="token object", actual=exc.rv)

    report = _run(body)
    assert (report.outcome, hasattr(report, "wasxfail")) == (outcome, expected_failure)
    assert "found before the write" in (report.wasxfail if expected_failure else report.longrepr)
    assert [record.reason for record in C.get_records()] == [reason]
    assert [record["reason"] for record in _attached(report)] == [reason]


def test_a_shared_fixture_that_failed_skips_every_test() -> None:
    """pytest raises the same exception again for each test that uses the fixture."""
    token = Token()
    sh = open_session(token.raw, SLOT, READ_WRITE)
    with pytest.raises(CkrAssertionError) as caught:
        create_object(token.raw, sh, _data(True))

    def body() -> None:
        raise caught.value

    for _ in range(2):
        assert _skipped(_run(body, "setup"))
        write_protection.end_of_test()


def test_without_a_write_protected_token_nothing_is_excused() -> None:
    token = Token(writer=OK)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    assert _run(lambda: _new_token_object(token, sh)).outcome == "failed"


# -- an accepted write counts however the test ends ----------------------------------------


def _refused_start(token: Token, sh: int) -> None:
    token.raw._funcs["C_EncryptInit"] = lambda *_args: int(ck.CKR_MECHANISM_INVALID)
    rv = token.raw.C_EncryptInit(sh, mech_simple(ck.CKM_AES_ECB).byref(), 1)
    expect_rv(rv, ck.CKR_OK)


def _missing_function(token: Token, sh: int) -> None:
    token.raw.C_SignInit(sh, None, 1)


def _own_skip(token: Token, sh: int) -> None:
    pytest.skip("not for this token")


def _own_expected_failure(token: Token, sh: int) -> None:
    C.xfail_as("honest_deviation", label="something else")


def _own_failure(token: Token, sh: int) -> None:
    raise AssertionError("a wrong value")


def _refused_write(token: Token, sh: int) -> None:
    token.raw._funcs["C_SetPIN"] = lambda *_args: PROTECTED
    _change_pin(token, sh)


def _nothing(token: Token, sh: int) -> None:
    pass


#: How a phase of a test can end, whether the token offers the mechanism, and what the
#: report says without an accepted write.
ENDS = {
    "passes": (_nothing, False, "passed"),
    "asks-for-what-is-not-offered": (_refused_start, False, "skipped"),
    "asks-for-what-is-offered": (_refused_start, True, "xfailed"),
    "has-no-function": (_missing_function, False, "skipped"),
    "skips": (_own_skip, False, "skipped"),
    "expects-a-failure": (_own_expected_failure, False, "xfailed"),
    "needs-a-write": (_refused_write, False, "skipped"),
    "fails": (_own_failure, False, "failed"),
}


def _accept_a_write(token: Token, sh: int, capsys: Any = None) -> None:
    """With ``capsys`` in a probe process, which tells its parent."""
    if capsys is None:
        create_object(token.raw, sh, _data(True))
        return
    write_protection.tell_parent()
    create_object(token.raw, sh, _data(True))
    write_protection.end_of_test()
    write_protection.state().telling = False
    write_protection.take_from_probe(capsys.readouterr().out)


def _outcome(report: Any) -> str:
    if report.outcome == "skipped" and hasattr(report, "wasxfail"):
        return "xfailed"
    return str(report.outcome)


def _accepted_writes(*reports: Any) -> int:
    records = [record for report in reports for record in _attached(report)]
    return sum(record["reason"] == "accepted_invalid" for record in records)


@pytest.mark.parametrize("end", ENDS)
@pytest.mark.parametrize("when", ["setup", "call"])
def test_how_a_test_without_an_accepted_write_ends(end: str, when: str) -> None:
    ending, offered, outcome = ENDS[end]
    token = Token(write=OK)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    item = _item(*[int(ck.CKM_AES_ECB)] * offered)
    report = _run(lambda: ending(token, sh), when, item)
    assert _outcome(report) == outcome and not _accepted_writes(report)


@pytest.mark.parametrize("probe", [False, True], ids=["here", "in-a-probe"])
@pytest.mark.parametrize(
    ("when", "end"),
    [
        (when, end)
        for when in ("setup", "call", "teardown")
        for end in ENDS
        if (when, end) != ("setup", "passes")  # judged with the test, see the next one
    ],
)
def test_an_accepted_write_counts_however_its_phase_ends(
    when: str, end: str, probe: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    ending, offered, _ = ENDS[end]
    token = Token(write=OK)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    item = _item(*[int(ck.CKM_AES_ECB)] * offered)

    def body() -> None:
        _accept_a_write(token, sh, capsys if probe else None)
        ending(token, sh)

    reports = [_run(body, when, item)]
    if when != "teardown":
        reports.append(_run(lambda: None, "teardown", item))
    assert [_outcome(report) for report in reports] == ["failed", "passed"][: len(reports)]
    # What failed by itself keeps its text; only a teardown judges no refusal.
    if end == "fails" or when != "teardown":
        says = "the failure itself" if end == "fails" else "C_CreateObject changed"
        assert says in str(reports[0].longrepr)
    assert _accepted_writes(*reports) == 1
    assert _run(lambda: None).outcome == "passed"  # the next test starts anew


@pytest.mark.parametrize("end", ENDS)
def test_an_accepted_write_of_the_setup_counts_however_the_test_ends(end: str) -> None:
    ending, offered, _ = ENDS[end]
    token = Token(write=OK)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    item = _item(*[int(ck.CKM_AES_ECB)] * offered)
    setup = _run(lambda: _accept_a_write(token, sh), "setup", item)
    report = _run(lambda: ending(token, sh), "call", item)
    teardown = _run(lambda: None, "teardown", item)
    assert [setup.outcome, report.outcome, teardown.outcome] == ["passed", "failed", "passed"]
    assert _accepted_writes(setup, report, teardown) == 1


# -- probe processes ----------------------------------------------------------------------


def test_a_probe_tells_its_parent(capsys: pytest.CaptureFixture[str]) -> None:
    write_protection.tell_parent()
    token = Token(flag=False)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    print("CKR:0x0")
    with pytest.raises(CkrAssertionError) as caught:
        create_object(token.raw, sh, _data(True))
    write_protection.tell_the_end(caught.value)
    said = capsys.readouterr().out
    write_protection.forget_everything()

    rest = write_protection.take_from_probe(said)
    assert rest.splitlines()[0] == "CKR:0x0" and write_protection.is_known()
    assert not write_protection.is_known(SLOT)  # it may have used another token
    assert write_protection.state().flag_missing
    refusal = write_protection.refused_write_from(rest.replace("CKR:0x0\n", ""))
    assert refusal is not None and write_protection.refused_write_from(rest) is None

    def body() -> None:
        assert refusal is not None
        raise refusal

    assert _skipped(_run(body))


def test_a_probe_reports_an_accepted_write(capsys: pytest.CaptureFixture[str]) -> None:
    write_protection.tell_parent()
    token = Token(write=OK)
    create_object(token.raw, open_session(token.raw, SLOT, READ_WRITE), _data(True))
    said = capsys.readouterr().out
    write_protection.forget_everything()
    assert _run(lambda: write_protection.take_from_probe(said)).outcome == "failed"


@pytest.mark.parametrize("hung_before", [False, True], ids=["usual limit", "short limit"])
def test_the_runner_takes_the_lines_out(monkeypatch: pytest.MonkeyPatch, hung_before: bool) -> None:
    """A probe's lines about writes reach the state of the test and not its output."""
    monkeypatch.setattr(runner, "_test_file", "test_a.py")
    monkeypatch.setattr(runner, "_test_timeout", None)
    monkeypatch.setattr(runner, "_hung_files", {"test_a.py"} if hung_before else set())
    line = write_protection.LINE + json.dumps({"accepted": ["C_CreateObject", False]})
    result = run_probe("_echo", {"module_path": "m.so", "marker": f"before\n{line}\nafter"})
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[:3] == [
        "ECHO_MARKER:before",
        "after",
        "ECHO_PIN_PRESENT:False",
    ]
    assert [(a.function, a.contradicts) for a in write_protection.take_accepted()] == [
        ("C_CreateObject", False)
    ]


# -- doctor and the reports ---------------------------------------------------------------


class LoginToken(Token):
    """For the probe that ``doctor`` and ``test`` start with."""

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        return OK

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        self.calls.append(("C_Login", 0))
        return OK

    def _done(self, *_args: Any) -> int:
        return OK

    C_Logout = C_CloseSession = C_Finalize = _done


def _probe(monkeypatch: pytest.MonkeyPatch, token: LoginToken, pin: bytes = b"1234") -> LoginProbe:
    monkeypatch.setattr(RawPKCS11, "from_lib", classmethod(lambda *_a, **_k: token.raw))
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.slot_positions", lambda *_a, **_k: [SLOT])
    return probe_login(Path("module.so"), "auto", 0, pin)


def _doctor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, probe: LoginProbe, pin: Any) -> None:
    module = tmp_path / "m.so"
    module.write_bytes(b"\x7fELF")
    manifest = CapabilityManifest(
        status="ok",
        module_path="m.so",
        requested_interface="auto",
        interface_version="3.0",
        slot_index=0,
        slot_count=1,
        mechanisms=[],
        token_flags=0,
        error=None,
    )
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", lambda *a, **k: manifest)
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", lambda *a, **k: probe)
    doctor_cmd.doctor_command(module=module, interface="auto", slot=0, pin=pin, timeout=10)


def test_the_login_probe_opens_the_session_that_the_tests_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = LoginToken(writer=OK)
    assert _probe(monkeypatch, token) == LoginProbe("ok")
    assert token.calls == [("C_OpenSession", READ_WRITE), ("C_Login", 0)]


@pytest.mark.parametrize("flag", [True, False])
def test_the_login_probe_finds_the_write_protection(
    monkeypatch: pytest.MonkeyPatch, flag: bool
) -> None:
    probe = _probe(monkeypatch, LoginToken(flag=flag))
    assert (probe.status, probe.write_protected) == ("ok", True)
    assert ("CKF_WRITE_PROTECTED is not set" in probe.detail) is not flag


def test_the_login_probe_reports_any_other_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Most tests need this session, so "All checks passed" would be wrong."""
    probe = _probe(monkeypatch, LoginToken(writer=int(ck.CKR_SESSION_READ_ONLY)))
    assert probe.status == "error" and "CKR_SESSION_READ_ONLY" in probe.detail


def test_without_a_pin_only_the_session_is_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    token = LoginToken()
    assert _probe(monkeypatch, token, b"").write_protected
    assert ("C_Login", 0) not in token.calls


@pytest.mark.parametrize("pin", ["1234", None])
def test_doctor_does_not_call_a_write_protected_token_all_right(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pin: str | None,
) -> None:
    probe = LoginProbe("ok", "the token is write-protected", write_protected=True)
    _doctor(monkeypatch, tmp_path, probe, pin)
    said = " ".join(capsys.readouterr().out.split())
    assert "All checks passed" not in said
    assert "the token is write-protected" in said and "will be skipped" in said


def test_doctor_without_a_pin_still_finds_a_refused_session(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(typer.Exit):
        _doctor(monkeypatch, tmp_path, LoginProbe("error", "C_OpenSession returned x"), None)
    assert "All checks passed" not in capsys.readouterr().out


_UNITS = [
    {"skip_reasons": {"the token is write-protected (C_CreateObject: X)": 3, "no AES": 9}},
    {"skip_reasons": {"the token is write-protected (C_SetPIN: X)": 1}},
    {"skip_reasons": {"the token is write-protected (C_CreateObject: Y)": 2}},
    {},
]


def test_the_run_says_what_was_not_tested(capsys: pytest.CaptureFixture[str]) -> None:
    announce_run_limits(_UNITS, None)
    said = " ".join(capsys.readouterr().err.split())
    assert "the token is write-protected" in said and "6 tests" in said
    assert "C_CreateObject 5, C_SetPIN 1" in said
    announce_run_limits([{"skip_reasons": {"no AES": 9}}, {}], None)
    assert capsys.readouterr().err == ""


def test_a_run_in_one_process_has_the_reasons_of_each_file(tmp_path: Path) -> None:
    log = tmp_path / "report.jsonl"
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": f"{name}::test_{number}",
            "when": "call",
            "outcome": "skipped",
            "longrepr": [name, 1, f"Skipped: {reason}"],
        }
        for name, reasons in (("a.py", ("no AES", "no RSA", "no AES")), ("b.py", ("no AES",)))
        for number, reason in enumerate(reasons)
    ]
    log.write_text("".join(json.dumps(each) + "\n" for each in records), encoding="utf-8")
    units = postprocess_jsonl_to_unified(log, tmp_path / "results.json")["units"]
    assert {unit["target"]: unit.get("skip_reasons") for unit in units} == {
        "a.py": {"no AES": 2, "no RSA": 1},
        "b.py": {"no AES": 1},
    }


def test_the_report_says_what_was_not_tested() -> None:
    assert "6 tests" in render_provider("p", [], units=_UNITS)
    assert "write-protected" not in render_provider("p", [], units=[{}])


def test_the_junit_file_says_what_was_not_tested(tmp_path: Path) -> None:
    for units, said in ((_UNITS, True), ([{}], False)):
        write_junit_from_results_payload(tmp_path / "j.xml", {"units": units})
        assert ("6 tests were skipped" in (tmp_path / "j.xml").read_text(encoding="utf-8")) is said


def test_a_missing_flag_is_part_of_every_reason() -> None:
    token = Token(flag=False)
    sh = open_session(token.raw, SLOT, READ_WRITE)
    report = _run(lambda: _new_token_object(token, sh))
    assert "CKF_WRITE_PROTECTED is not set in its token info" in report.longrepr[2]
    units = [{"skip_reasons": {report.longrepr[2].removeprefix("Skipped: "): 1}}]
    text = write_protection.describe_skips(units)
    assert text is not None and "CKF_WRITE_PROTECTED is not set" in text
    assert "C_CreateObject 1" in text and "1 test was skipped, because it needs" in text
