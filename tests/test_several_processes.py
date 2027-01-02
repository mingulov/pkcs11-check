"""Several processes on one token: each fault, and its legal twin.

A stand-in process is a real worker with a module of its own, but it runs here. All of them share
one token, and a fault is what this token or a module does wrong.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.core import call_counters
from pkcs11_check.raw import red_zones
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKF_RW_SESSION,
    CKF_USER_PIN_COUNT_LOW,
    CKM_AES_ECB,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_CANT_LOCK,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_SESSION_COUNT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_PUBLIC_SESSION,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases import test_several_processes
from pkcs11_check.testcases._probes import several_processes as probe
from pkcs11_check.testcases._probes._process_worker import Current, Worker
from tests._scripted_objects import Attributes, ObjectStore, ulong

_UNDEFINED = 0x7777


class _Token:
    """What all processes share."""

    def __init__(self, fault: str = "", *, most: int = 100) -> None:
        self.fault, self.most = fault, most
        self.objects: dict[int, Attributes] = {}
        self.modules: list[_Module] = []
        self.sessions = 0
        self.last = 1
        self.was_killed = False
        self.pin, self.old_pin, self.wrong_tries, self.flags = b"1234", b"", 0, 0
        self.logins = 0
        #: What a process that still sees a destroyed key gets for it.
        self.destroyed_key_answer = int(CKR_KEY_HANDLE_INVALID)
        self.encryptions = 0
        self.before: dict[int, Attributes] = {}

    def number(self) -> int:
        self.last += 1
        return self.last


class _Module(ObjectStore):
    """The module in one process."""

    def __init__(self, token: _Token) -> None:
        super().__init__()
        self.token, self.objects = token, token.objects
        if self._is("each process has objects of its own"):
            self.objects = {}
        self.is_logged_in = False
        self.sessions: dict[int, int] = {}
        self.stale: Attributes | None = None

    def _is(self, fault: str) -> bool:
        return self.token.fault == fault

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        if self.token.modules:
            if self._is("one process"):
                return int(CKR_CANT_LOCK)
            if self._is("a broken second process"):
                return int(CKR_DEVICE_ERROR)
            if self._is("undefined code for the second"):
                return _UNDEFINED
        if len(self.token.modules) > 3 and self._is("the fifth fails"):
            return int(CKR_GENERAL_ERROR)
        self.token.modules.append(self)
        return int(CKR_OK)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.token.modules.remove(self)
        return int(CKR_OK)

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        empty = len(self.token.modules) > 1 and self._is("no token for the second")
        count._obj.value = 0 if empty else 1
        if slots is not None and not empty:
            slots[0] = 5
        return int(CKR_OK)

    def C_OpenSession(self, _slot: int, flags: int, _a: Any, _n: Any, out: Any) -> int:  # noqa: N802
        if self.token.sessions >= self.token.most:
            return int(CKR_SESSION_COUNT)
        if self.sessions and len(self.token.modules) > 2 and self._is("no session beside others"):
            return int(CKR_FUNCTION_FAILED)
        if self.token.was_killed and self._is("a lock stays"):
            return int(CKR_DEVICE_ERROR)
        out._obj.value = number = self.token.number()
        self.sessions[number] = flags
        self.token.sessions += 1
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        del self.sessions[session]
        self.token.sessions -= 1
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = self.token.flags
        return int(CKR_OK)

    def C_Login(self, _session: int, _user: int, pin: Any, size: int) -> int:  # noqa: N802
        accepted = [self.token.pin, *([self.token.old_pin] if self._is("both PINs") else [])]
        if bytes(pin[:size]) not in accepted:
            self.token.wrong_tries += 1
            return int(CKR_PIN_INCORRECT)
        others = any(module.is_logged_in for module in self.token.modules)
        if others and self._is("one login at a time"):
            return int(CKR_USER_ALREADY_LOGGED_IN)
        if self._is("three users") and sum(m.is_logged_in for m in self.token.modules) == 3:
            return int(CKR_FUNCTION_FAILED)
        if len(self.token.modules) > 2 and self._is("no login beside others"):
            return int(CKR_FUNCTION_FAILED)
        if others and self._is("right PIN is wrong"):
            return int(CKR_PIN_INCORRECT)
        self.is_logged_in = True
        return int(CKR_OK)

    def C_SetPIN(  # noqa: N802
        self, _session: int, old: Any, old_size: int, new: Any, new_size: int
    ) -> int:
        if bytes(old[:old_size]) != self.token.pin:
            self.token.wrong_tries += 1
            return int(CKR_PIN_INCORRECT)
        if self._is("no new PIN") or (self._is("PIN history") and self.token.old_pin):
            return int(CKR_PIN_INVALID)
        self.token.old_pin, self.token.pin = self.token.pin, bytes(new[:new_size])
        return int(CKR_DEVICE_ERROR if self._is("new PIN and an error") else CKR_OK)

    def C_GenerateRandom(self, _session: int, out: Any, size: int) -> int:  # noqa: N802
        if self._is("no numbers for others") and self is not self.token.modules[0]:
            return int(CKR_DEVICE_ERROR)
        if "numbers after a login" in self.token.fault and not self.is_logged_in:
            return int(CKR_USER_NOT_LOGGED_IN)
        same = self.token.fault.startswith("the same") or (
            self._is("two processes in one second") and self in self.token.modules[2:4]
        )
        ctypes.memmove(out, bytes(size) if same else os.urandom(size), size)
        return int(CKR_OK)

    def C_Logout(self, _session: int) -> int:  # noqa: N802
        for module in self.token.modules if self._is("logout of all") else [self]:
            module.is_logged_in = False
        return int(CKR_OK)

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        user = self.is_logged_in
        if self._is("login of all"):
            user = any(module.is_logged_in for module in self.token.modules)
        if self.sessions[session] & CKF_RW_SESSION:
            info._obj.state = int(CKS_RW_USER_FUNCTIONS if user else CKS_RW_PUBLIC_SESSION)
        else:
            info._obj.state = int(CKS_RO_USER_FUNCTIONS if user else CKS_RO_PUBLIC_SESSION)
        return int(CKR_OK)

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        several = len(self.token.modules) > 1
        key = operation == "C_GenerateKey"
        if self._is("no objects") or (key and self._is("no keys")):
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        if self._is("no write after a new PIN") and self.token.pin != b"1234":
            return int(CKR_USER_NOT_LOGGED_IN)
        self._next_handle = self.token.number()
        if several and self._is("refuses, but makes it"):
            super().add(attributes | {int(CKA_CLASS): ulong(int(CKO_SECRET_KEY))}, out, operation)
            return int(CKR_FUNCTION_FAILED)
        kind = {int(CKA_CLASS): ulong(int(CKO_SECRET_KEY))} if key else {}
        return super().add(attributes | kind, out, operation)

    def C_SetAttributeValue(  # noqa: N802
        self, session: int, handle: int, wanted: Any, n: int
    ) -> int:
        if self._is("no new label"):
            return int(CKR_ATTRIBUTE_READ_ONLY)
        rv = super().C_SetAttributeValue(session, handle, wanted, n)
        if len(self.token.modules) > 1 and self._is("damages a changed object"):
            self.objects[handle][int(CKA_LABEL)] = b"?"
        return rv

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self.stale = self.objects.get(handle)
        if len(self.token.modules) > 1 and self._is("destroys nothing"):
            return int(CKR_OK)
        return super().C_DestroyObject(session, handle)

    def matches(self, wanted: Attributes) -> list[int]:
        found = super().matches(wanted)
        if len(self.token.modules) > 1 and self._is("found twice"):
            return found * 2
        if self._is("others see destroyed objects"):
            for module in self.token.modules:
                stale = module.stale
                if module is not self and stale and wanted.items() <= stale.items():
                    return [1]
        return found


class _Process:
    """A worker that does each command at once."""

    def __init__(self, token: _Token) -> None:
        self.token, self.module = token, _Module(token)
        self.worker = Worker(self.module, 0, b"1234", "p11chk-0123456789-", b"8024")
        self.answers: list[dict[str, Any]] = [{"value": "loaded"}]
        self.is_killed = self.is_slow = False

    def tell(self, *command: Any) -> None:
        if len(self.token.modules) > 1 and command[0] == "look":
            if self.token.fault == "crash":
                self.answers.append({"ended": -11})
                return
            if self.token.fault == "hangs":
                self.answers.append({"late": "C_GetTokenInfo", "seconds": 60.0})
                return
            if self.token.fault == "is slow":
                self.is_slow = True
                return
        if command[1:] == (10**6, 3600):
            return  # it works until it is killed
        self.answers.append(self.worker.answer(*command))
        if command[0] == "change_pin" and self.token.fault == "crash after the new PIN":
            if command[2] == "other":
                self.answers[-1] = {"ended": -11}

    def hear(self, until: float) -> dict[str, Any]:
        if self.is_slow:  # its calls return, but there are many
            time.sleep(max(0.0, until - time.monotonic()))
            return {"late": "C_GetTokenInfo", "seconds": 0.1}
        return self.answers.pop(0)

    def kill(self) -> None:
        self.is_killed = True
        if self.module not in self.token.modules:
            return
        self.token.modules.remove(self.module)
        self.token.was_killed = True
        if self.token.fault != "sessions of the dead count":
            self.token.sessions -= len(self.module.sessions)
        if self.token.fault == "all lose their login":
            for module in self.token.modules:
                module.is_logged_in = False


def _run(case: str, token: _Token, limit: float = 60) -> dict[str, Any]:
    processes: list[_Process] = []

    def start() -> _Process:
        processes.append(_Process(token))
        return processes[-1]

    found = probe.run_case(case, start, number=6, rounds=2, seconds=5, limit=limit)
    assert all(process.is_killed for process in processes)
    return found


def _verdict(case: str, result: dict[str, Any]) -> str:
    classification.clear()
    compliance.clear_notes()
    try:
        test_several_processes.judge(case, result)
    except (pytest.fail.Exception, pytest.xfail.Exception):
        raised = classification.strongest_record(classification.get_records())
        assert raised is not None
        return raised.reason
    except pytest.skip.Exception:
        return "skip"
    return ""


@pytest.mark.parametrize("case", list(probe.CASES))
def test_a_correct_token_passes(case: str) -> None:
    token = _Token()
    result = _run(case, token)
    assert _verdict(case, result) == "", result
    assert result["processes"] == 6
    assert not token.objects and not token.modules and not token.sessions
    assert not compliance.get_notes()


@pytest.mark.parametrize("case", list(probe.CASES))
@pytest.mark.parametrize("fault", ["one process", "no token for the second"])
def test_a_module_for_one_process_is_not_judged(case: str, fault: str) -> None:
    assert _verdict(case, _run(case, _Token(fault))) == "skip"


@pytest.mark.parametrize("case", list(probe.CASES))
@pytest.mark.parametrize("most", [0, 1])
def test_a_token_with_a_session_for_one_process_is_not_judged(case: str, most: int) -> None:
    assert _verdict(case, _run(case, _Token(most=most))) == "skip"


@pytest.mark.parametrize("case", list(probe.CASES))
def test_fewer_processes_do_the_work_where_a_token_has_few_sessions(case: str) -> None:
    result = _run(case, _Token(most=4))
    assert _verdict(case, result) == "", result
    assert result["processes"] == 4
    assert "only 4 of" in compliance.get_notes()[0].description


@pytest.mark.parametrize(
    ("case", "fault", "reason"),
    [
        ("login-together", "one login at a time", "self_contradiction"),
        ("login-together", "right PIN is wrong", "self_contradiction"),
        ("login-together", "undefined code for the second", "self_contradiction"),
        ("login-together", "the fifth fails", "self_contradiction"),
        ("login-together", "three users", "self_contradiction"),
        ("own-objects", "three users", "self_contradiction"),
        ("others-log-in", "no login beside others", "self_contradiction"),
        ("login-together", "a broken second process", "not_operational"),
        ("others-log-in", "no session beside others", "self_contradiction"),
        ("others-log-in", "crash", "crash"),
        ("others-log-in", "hangs", "crash"),
        ("others-log-in", "is slow", "probe_incomplete"),
        ("state-of-others", "login of all", "wrong_result"),
        ("state-of-others", "logout of all", "wrong_result"),
        ("own-objects", "destroys nothing", "wrong_result"),
        ("own-objects", "found twice", "wrong_result"),
        ("own-objects", "others see destroyed objects", ""),
        ("own-objects", "damages a changed object", "wrong_result"),
        ("changes-stay", "damages a changed object", "wrong_result"),
        ("changes-stay", "each process has objects of its own", "wrong_result"),
        ("changes-stay", "destroys nothing", "wrong_result"),
        ("random-numbers", "the same start of the generator", "wrong_result"),
        ("random-numbers", "two processes in one second", "wrong_result"),
        ("random-numbers", "no numbers for others", "self_contradiction"),
        ("random-numbers", "numbers after a login", ""),
        ("random-numbers", "the same numbers after a login", "wrong_result"),
        ("one-is-killed", "a lock stays", "self_contradiction"),
        ("one-is-killed", "all lose their login", "wrong_result"),
    ],
)
def test_a_fault_is_found(case: str, fault: str, reason: str) -> None:
    result = _run(case, _Token(fault), limit=1 if fault == "is slow" else 60)
    assert _verdict(case, result) == reason, result


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "_LATE_SECONDS", 0.01)


class _Cached(_Module):
    """Keeps the token in memory from the first login on.

    What differs is how it writes: the whole copy (a fault), or only its own change. And when it
    reads again: never, with the next session, the next login, or after some looks.
    """

    copy: dict[int, Attributes] | None = None
    pin_at_login = b""

    def C_Login(self, session: int, user: int, pin: Any, size: int) -> int:  # noqa: N802
        rv = super().C_Login(session, user, pin, size)
        if rv == CKR_OK and (self.copy is None or self._is("read again at a login")):
            self._load()
        self.token.logins += 1
        if self._is("shown to a new process late"):
            if self.token.logins == 2:
                self.token.before = self.copy or {}
            elif self.token.logins == 3:
                self.copy = self.token.before
        return rv

    def _load(self) -> None:
        self.copy = {handle: dict(told) for handle, told in self.token.objects.items()}
        self.pin_at_login = self.token.pin

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802
        if self.copy is not None and self._is("read again with a session"):
            self._load()
        return super().C_OpenSession(*args)

    def _changes(self) -> None:
        """Before each change: what the token has is what this process remembers."""
        if self.copy is None or self.token.fault not in ("writes all back", "writes objects back"):
            return
        self.token.objects.clear()
        self.token.objects.update(self.copy)
        if self._is("writes all back"):
            self.token.pin = self.pin_at_login

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        self._changes()
        rv = super().add(attributes, out, operation)
        self._remember(out._obj.value)
        return rv

    def _remember(self, handle: int) -> None:
        if self.copy is not None:
            self.copy.pop(handle, None)
            if handle in self.token.objects:
                self.copy[handle] = dict(self.token.objects[handle])

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self._changes()
        rv = super().C_DestroyObject(session, handle)
        self._remember(handle)
        return rv

    def C_SetAttributeValue(  # noqa: N802
        self, session: int, handle: int, wanted: Any, n: int
    ) -> int:
        self._changes()
        rv = super().C_SetAttributeValue(session, handle, wanted, n)
        self._remember(handle)
        return rv

    def C_SetPIN(self, *args: Any) -> int:  # noqa: N802
        rv = super().C_SetPIN(*args)
        self.pin_at_login = self.token.pin
        return rv

    def C_GetMechanismList(self, _slot: int, listed: Any, count: Any) -> int:  # noqa: N802
        count._obj.value = 1
        if listed is not None:
            listed[0] = int(CKM_AES_ECB)
        return int(CKR_OK)

    def C_EncryptInit(self, _session: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        self.token.encryptions += 1
        assert self.copy is not None and key in self.copy
        return self.token.destroyed_key_answer

    def C_Encrypt(self, _s: int, _data: Any, _n: int, _out: Any, size: Any) -> int:  # noqa: N802
        size._obj.value = 16
        return int(CKR_OK)

    def matches(self, wanted: Attributes) -> list[int]:
        seen = self.token.objects if self.copy is None else self.copy
        return [h for h, a in seen.items() if wanted.items() <= a.items()]

    def C_GetAttributeValue(self, session: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        shared, self.objects = self.objects, self.token.objects if self.copy is None else self.copy
        try:
            return super().C_GetAttributeValue(session, handle, wanted, n)
        finally:
            self.objects = shared


def _run_cached(
    case: str, fault: str, *, limit: float = 60, **settings: Any
) -> tuple[_Token, dict[str, Any]]:
    token = _Token(fault)
    for name, value in settings.items():
        setattr(token, name, value)

    def start() -> _Process:
        process = _Process(token)
        process.module = module = _Cached(token)
        process.worker = Worker(module, 0, b"1234", "p11chk-0123456789-", b"8024")
        return process

    return token, probe.run_case(case, start, number=2, rounds=1, seconds=5, limit=limit)


def _run_with(
    case: str, module: type[_Module], *, process: type[_Process] = _Process, **settings: Any
) -> tuple[_Token, dict[str, Any]]:
    token = _Token()
    for name, value in settings.items():
        setattr(token, name, value)

    def start() -> _Process:
        new = process(token)
        new.module = module(token)
        new.worker = Worker(new.module, 0, b"1234", "p11chk-0123456789-", b"8024")
        return new

    return token, probe.run_case(case, start, number=2, rounds=1, seconds=5, limit=60)


def _summary() -> str:
    return classification.get_records()[-1].summary


def _notes() -> str:
    return "; ".join(each.description for each in compliance.get_notes())


def test_a_process_that_writes_its_old_copy_of_the_token_is_found() -> None:
    _, result = _run_cached("changes-stay", "writes objects back")
    assert _verdict("changes-stay", result) == "wrong_result"
    for text in (
        "1 of 3 keys is not there, but the call that made it returned CKR_OK",
        "1 of 3 keys has the old label, but C_SetAttributeValue returned CKR_OK",
        "1 of 1 keys is there, but C_DestroyObject returned CKR_OK",
    ):
        assert text in _summary()


@pytest.mark.parametrize("really", ["the configured one", "the new one"])
def test_a_crash_while_the_pin_is_set_back_leaves_it_unknown(really: str) -> None:
    class Crashes(_Process):
        def tell(self, *command: Any) -> None:
            pin = self.token.pin
            super().tell(*command)
            if command[0] == "change_pin" and command[2] == "configured":
                self.answers[-1] = {"ended": -11}
                if really == "the new one":
                    self.token.pin = pin

    token, result = _run_with("pin-changes", _Module, process=Crashes)
    assert _verdict("pin-changes", result) == "crash"
    assert (result["token_pin"], token.wrong_tries) == ("unknown", 1)


_DEVICE = int(CKR_DEVICE_ERROR)
_ASIDE = {_DEVICE: "not_operational", _UNDEFINED: "self_contradiction"}


@pytest.mark.parametrize("rv", [_DEVICE, _UNDEFINED, int(CKR_ATTRIBUTE_READ_ONLY)])
@pytest.mark.parametrize("case", ["changes-stay", "own-objects", "pin-changes"])
def test_an_error_for_the_new_label_is_no_note(case: str, rv: int) -> None:
    class Module(_Module):
        def C_SetAttributeValue(self, *_args: Any) -> int:  # noqa: N802
            return rv

    token, result = _run_with(case, Module)
    assert _verdict(case, result) == _ASIDE.get(rv, "") and not token.objects, result
    assert ("no label was changed" in _notes()) == (rv not in _ASIDE)


@pytest.mark.parametrize("rv", [_DEVICE, _UNDEFINED, int(CKR_FUNCTION_NOT_SUPPORTED)])
def test_an_error_for_the_key_is_no_note(rv: int) -> None:
    class Module(_Module):
        data_too = True

        def add(self, attributes: Attributes, out: Any, operation: str) -> int:
            if operation == "C_GenerateKey" or not self.data_too:
                return rv if operation == "C_GenerateKey" else int(CKR_FUNCTION_NOT_SUPPORTED)
            return super().add(attributes, out, operation)

    class Nothing(Module):
        data_too = False

    _, result = _run_with("changes-stay", Module)
    assert _verdict("changes-stay", result) == _ASIDE.get(rv, ""), result
    assert ("data objects were used" in _notes()) == (rv not in _ASIDE)
    _, result = _run_with("changes-stay", Nothing)
    assert _verdict("changes-stay", result) == _ASIDE.get(rv, "skip"), result


@pytest.mark.parametrize("rv", [_DEVICE, _UNDEFINED, int(CKR_USER_NOT_LOGGED_IN)])
def test_an_error_for_the_write_after_a_new_pin_is_no_note(rv: int) -> None:
    class Module(_Module):
        def add(self, attributes: Attributes, out: Any, operation: str) -> int:
            return rv if self.token.pin != b"1234" else super().add(attributes, out, operation)

    token, result = _run_with("pin-changes", Module)
    assert _verdict("pin-changes", result) == _ASIDE.get(rv, ""), result
    assert ("could not write" in _notes()) == (rv not in _ASIDE)
    assert token.pin == b"1234"


@pytest.mark.parametrize("rv", [_DEVICE, _UNDEFINED, int(CKR_OK)])
def test_an_error_for_the_way_back_is_no_note(rv: int) -> None:
    class Module(_Module):
        def C_SetPIN(self, *args: Any) -> int:  # noqa: N802
            back = self.token.pin != b"1234"
            answer = super().C_SetPIN(*args)
            return rv if back and answer == CKR_OK else answer

    token, result = _run_with("pin-changes", Module)
    assert _verdict("pin-changes", result) == _ASIDE.get(rv, ""), result
    assert (token.pin, result["token_pin"]) == (b"1234", "configured")


def test_a_worse_error_is_not_hidden_by_an_expected_failure() -> None:
    result = _run_cached("changes-seen", "never read again")[1]
    assert _verdict("changes-seen", result | {"no_new_label": _UNDEFINED}) != ""
    with pytest.raises(pytest.fail.Exception):
        test_several_processes.judge("changes-seen", result | {"no_new_label": _UNDEFINED})


def test_a_destroyed_key_that_still_works_for_good_is_a_failure() -> None:
    token, result = _run_cached(
        "changes-seen", "never read again", destroyed_key_answer=int(CKR_OK)
    )
    assert _verdict("changes-seen", result) == "self_contradiction"
    assert "a key still encrypts" in _summary() and token.encryptions == 1


def test_a_destroyed_key_is_used_only_after_all_ways_to_see_the_change() -> None:
    for fault in ("read again with a session", "read again at a login"):
        token, result = _run_cached("changes-seen", fault, destroyed_key_answer=int(CKR_OK))
        assert _verdict("changes-seen", result) == "" and not token.encryptions
    token, result = _run_cached("changes-seen", "never read again")
    assert _verdict("changes-seen", result) == "honest_deviation" and token.encryptions == 1
    _, result = _run_cached("changes-seen", "never read again", destroyed_key_answer=_UNDEFINED)
    assert _verdict("changes-seen", result) == "self_contradiction"


def test_a_handle_that_shows_no_label_of_ours_is_not_used() -> None:
    class Module(_Cached):
        def C_GetAttributeValue(self, s: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
            if handle not in self.token.objects:
                return int(CKR_OBJECT_HANDLE_INVALID)
            return super().C_GetAttributeValue(s, handle, wanted, n)

    token, result = _run_with(
        "changes-seen", Module, fault="never read again", destroyed_key_answer=int(CKR_OK)
    )
    assert _verdict("changes-seen", result) == "honest_deviation" and not token.encryptions


class _SeesWrong(_Module):
    """The second process gets wrong answers about objects that are right on the token."""

    number = 0
    sessions_opened = 0
    for_good = True

    def C_Initialize(self, args: Any) -> int:  # noqa: N802
        self.number = len(self.token.modules)
        return super().C_Initialize(args)

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802
        self.sessions_opened += 1
        return super().C_OpenSession(*args)

    def is_wrong(self) -> bool:
        return self.number == 1 and (self.for_good or self.sessions_opened == 1)


class _SeesDamaged(_SeesWrong):
    def C_GetAttributeValue(self, session: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        rv = super().C_GetAttributeValue(session, handle, wanted, n)
        if self.is_wrong() and rv == CKR_OK and wanted[0].type == CKA_ID and wanted[0].pValue:
            ctypes.memset(wanted[0].pValue, 0x3F, 1)
        return rv


class _SeesTwice(_SeesWrong):
    def matches(self, wanted: Attributes) -> list[int]:
        return super().matches(wanted) * (2 if self.is_wrong() else 1)


@pytest.mark.parametrize("for_good", [True, False])
@pytest.mark.parametrize(
    ("module", "text"), [(_SeesDamaged, "another content"), (_SeesTwice, "more than once")]
)
@pytest.mark.parametrize("case", ["changes-seen", "changes-stay"])
def test_a_wrong_object_is_no_late_view(
    case: str, module: type[_SeesWrong], text: str, for_good: bool
) -> None:
    kind = type("Module", (module,), {"for_good": for_good})
    _, result = _run_with(case, kind)
    assert _verdict(case, result) == "wrong_result", result
    assert "for a running process" in _summary() and text in _summary()


def test_without_time_for_a_second_look_nothing_is_called_lost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for seconds, verdict in ((9.0, ""), (100.0, "honest_deviation")):
        slept: list[float] = []
        monkeypatch.setattr(probe, "_LATE_SECONDS", seconds)
        monkeypatch.setattr(probe.time, "sleep", slept.append)
        _, result = _run_cached("changes-stay", "shown to a new process late", limit=15)
        assert _verdict("changes-stay", result) == verdict, result
        assert slept == ([seconds] if not verdict else [])
        assert test_several_processes._may_leave(result) == bool(verdict)
    assert "--timeout " in _summary() and "late or lost" in _summary()


def test_few_tries_left_before_the_change_are_a_skip() -> None:
    for fault in ("", "writes all back"):
        token, result = _run_cached("pin-changes", fault, flags=int(CKF_USER_PIN_COUNT_LOW))
        assert _verdict("pin-changes", result) == "skip" and not token.objects
        assert (token.wrong_tries, token.pin, token.old_pin) == (0, b"1234", b"")


def test_the_right_pin_that_is_called_wrong_beside_another_login_is_a_failure() -> None:
    for case in ("changes-stay", "changes-seen", "pin-changes"):
        token = _Token("right PIN is wrong")
        assert _verdict(case, _run(case, token)) == "self_contradiction"
        assert "C_Login returned CKR_PIN_INCORRECT" in _summary() and not token.objects


def test_a_token_in_the_memory_of_each_process_is_a_skip() -> None:
    """The change of the PIN is real there, and it ends with the process that made it."""
    tokens: list[_Token] = []

    def start() -> _Process:
        tokens.append(_Token())
        return _Process(tokens[-1])

    result = probe.run_case("pin-changes", start, number=2, rounds=1, seconds=5, limit=60)
    assert _verdict("pin-changes", result) == "skip", result
    assert "token_pin" not in result and not any(each.wrong_tries for each in tokens)


def test_the_old_pin_is_back_and_nobody_sends_more_than_one_wrong_one() -> None:
    token, result = _run_cached("pin-changes", "writes all back")
    assert _verdict("pin-changes", result) == "wrong_result"
    assert "the token has the old PIN again" in _summary()
    assert (token.pin, token.wrong_tries, result["token_pin"]) == (b"1234", 1, "configured")


@pytest.mark.parametrize(
    ("fault", "when"),
    [
        ("read again with a session", "in a new session"),
        ("read again at a login", "after a new login"),
    ],
)
def test_a_late_view_is_a_note(fault: str, when: str) -> None:
    token, result = _run_cached("changes-seen", fault)
    assert _verdict("changes-seen", result) == "", result
    assert when in _notes() and not token.objects
    for case in ("changes-stay", "own-objects", "pin-changes"):
        token, result = _run_cached(case, fault)
        assert _verdict(case, result) == "" and not _notes(), result
        assert not token.objects


def test_a_change_that_a_new_process_sees_late_is_not_lost() -> None:
    token, result = _run_cached("changes-stay", "shown to a new process late")
    assert _verdict("changes-stay", result) == "" and not token.objects, result
    assert "a new process did not see the changes of others at once" in _notes()


def test_a_view_that_never_changes_is_an_expected_failure_and_nothing_is_lost() -> None:
    token, result = _run_cached("changes-seen", "never read again")
    assert _verdict("changes-seen", result) == "honest_deviation"
    assert "(back, lost, old label)" in _summary() and not token.objects
    _, result = _run_cached("changes-stay", "never read again")
    assert _verdict("changes-stay", result) == "", result


def test_a_running_process_that_sees_less_because_it_is_lost_is_a_failure() -> None:
    """The view of the other one is right then: the token keeps nothing for anybody else."""
    result = _run("changes-seen", _Token("each process has objects of its own"))
    assert _verdict("changes-seen", result) == "wrong_result"
    assert "a new process finds none of the 2 keys" in _summary()


def test_the_object_of_a_refused_call_may_be_there() -> None:
    result = _run("own-objects", _Token("refuses, but makes it"))
    assert _verdict("own-objects", result) == "self_contradiction"
    assert "C_GenerateKey returned CKR_FUNCTION_FAILED" in _summary()
    assert "objects are there although a call refused them" in _notes()


@pytest.mark.parametrize("case", ["changes-stay", "changes-seen", "pin-changes"])
def test_another_way_where_the_token_lacks_something(case: str) -> None:
    for lacks, text in (("no keys", "data objects were used"), ("no new label", "no label was")):
        token = _Token(lacks)
        result = _run(case, token)
        assert _verdict(case, result) == "", result
        assert text in _notes() and not token.objects
    assert _verdict(case, _run(case, _Token("no objects"))) == "skip"
    token = _Token("one login at a time")
    assert _verdict(case, _run(case, token)) == "skip" and not token.objects


def test_a_label_that_cannot_change_does_not_end_the_work_of_several() -> None:
    result = _run("own-objects", _Token("no new label"))
    assert _verdict("own-objects", result) == "", result


def test_both_pins_work() -> None:
    token = _Token("both PINs")
    result = _run("pin-changes", token)
    assert _verdict("pin-changes", result) == "wrong_result"
    assert "takes the old PIN as well" in _summary() and token.pin == b"1234"


@pytest.mark.parametrize(
    ("fault", "known", "wrong_tries"),
    [
        ("", "configured", 1),
        ("no new PIN", "configured", 0),
        ("PIN history", "other", 1),
        ("new PIN and an error", "configured", 1),
        ("crash after the new PIN", "configured", 1),
        ("no write after a new PIN", "configured", 1),
    ],
)
def test_the_configured_pin_is_back_or_its_place_is_told(
    fault: str, known: str, wrong_tries: int
) -> None:
    token = _Token(fault)
    result = _run("pin-changes", token)
    assert (result["token_pin"], token.wrong_tries) == (known, wrong_tries), result
    assert (token.pin == b"1234") == (known == "configured")
    verdict = _verdict("pin-changes", result)
    expected = {"crash after the new PIN": "crash", "new PIN and an error": "not_operational"}
    assert verdict == expected.get(fault, ""), result
    assert ("could not write" in _notes()) == fault.startswith("no write")
    assert ("pin_refused" in result) == (fault in ("no new PIN", "new PIN and an error"))


def test_a_token_that_shows_few_tries_after_the_change_gets_no_wrong_pin() -> None:
    class Module(_Module):
        def C_SetPIN(self, *args: Any) -> int:  # noqa: N802
            self.token.flags = int(CKF_USER_PIN_COUNT_LOW)
            return super().C_SetPIN(*args)

    token, result = _run_with("pin-changes", Module)
    assert _verdict("pin-changes", result) == "" and "was not tried" in _notes()
    assert (token.wrong_tries, token.pin) == (0, b"1234")


def test_the_text_tells_how_many_processes_can_log_in() -> None:
    assert _verdict("login-together", _run("login-together", _Token("three users"))) != ""
    said = classification.get_records()[-1].summary
    assert "at once (3 of 6 could log in), one after the other 3 could and the next one" in said
    assert "got CKR_FUNCTION_FAILED" in said


def test_a_refusal_only_at_the_same_moment_is_told_apart_from_a_limit() -> None:
    result = {"processes": 6, "refused": [["C_Login", 6]], "ended": [], "late": [], "wrong": []}
    assert _verdict("login-together", result | {"served": [4, 6], "one_by_one": [6]}) != ""
    assert "one after the other all 6 could" in classification.get_records()[-1].summary


#: They make too many calls for 80 seconds with 0.8 seconds each.
_LONG = ("own-objects", "changes-stay", "changes-seen", "pin-changes")


class _Clock:
    """Each call takes ``seconds``, and the module serves one process after the other."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, seconds: float) -> None:
        self.now, self.seconds = 0.0, seconds
        monkeypatch.setattr(probe, "time", self)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize("case", list(probe.CASES))
@pytest.mark.parametrize(
    ("seconds", "limit"),
    [(0.001, 80), (0.8, 80), (2.0, 80), (3.5, 200), (3.5, 1500), (10.0, 80), (30.0, 80)],
)
def test_a_slow_module_gets_the_work_that_fits(
    monkeypatch: pytest.MonkeyPatch, case: str, seconds: float, limit: float
) -> None:
    clock, token = _Clock(monkeypatch, seconds), _Token()

    class Slow(_Process):
        def tell(self, *command: Any) -> None:
            before = sum(self.module.call_counts.values())
            super().tell(*command)
            done = sum(self.module.call_counts.values()) - before
            clock.now += seconds * done
            if self.answers:
                self.answers[-1] = self.answers[-1] | {"longest": seconds}

    processes: list[Slow] = []

    def start() -> Slow:
        processes.append(Slow(token))
        processes[-1].module = module = _Counts(token)
        processes[-1].worker = Worker(module, 0, b"1234", "", b"8024")
        return processes[-1]

    found = probe.run_case(case, start, number=10, rounds=2, seconds=10, limit=limit)
    verdict = _verdict(case, found)
    assert verdict in ("", "skip"), found
    assert clock.now <= limit or verdict == "skip"
    if seconds < 0.01:
        assert found["processes"] == 10 and "time_for" not in found
    if (seconds, limit) in ((0.8, 80), (3.5, 1500)) and not (limit == 80 and case in _LONG):
        assert found["processes"] >= 2
    if verdict == "skip":
        assert found["too_slow"] > limit * 0.5
    else:
        assert not token.objects and not token.modules


class _Counts(_Module):
    def __init__(self, token: _Token) -> None:
        super().__init__(token)
        self.call_counts: dict[str, int] = {}

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("C_"):
            counts = object.__getattribute__(self, "call_counts")
            counts[name] = counts.get(name, 0) + 1
        return super().__getattribute__(name)


def test_a_first_process_that_is_only_slow_is_no_fault() -> None:
    token = _Token("is slow")
    for command, seconds, verdict in (("look", 0.4, "skip"), ("look", 21.0, "crash")):

        class Late(_Process):
            def hear(self, until: float, seconds: float = seconds) -> dict[str, Any]:
                if len(self.answers) == 1:
                    return self.answers.pop(0) | {"longest": seconds}
                time.sleep(max(0.0, until - time.monotonic()))
                return {"late": "C_GetTokenInfo", "seconds": seconds}

            def tell(self, *told: Any, command: str = command) -> None:
                if told[0] != command:
                    self.answers.append(self.worker.answer(*told))

        found = probe.run_case(
            "login-together", lambda: Late(token), number=3, rounds=1, seconds=1, limit=0.5
        )
        token.modules.clear()
        assert _verdict("login-together", found) == verdict, found


@pytest.mark.parametrize(("returned", "verdict"), [(0.0, "probe_incomplete"), (0.3, "skip")])
@pytest.mark.parametrize("command", ["loaded", "start"])
def test_only_a_process_of_which_a_call_returned_is_slow(
    returned: float, verdict: str, command: str
) -> None:
    """The library may hang while it loads, or in the very first call."""
    if command == "loaded" and returned:
        return  # no call can return before the library is there
    token = _Token()

    class Late(_Process):
        def hear(self, until: float) -> dict[str, Any]:
            if command == "start" and len(self.answers) == 2:
                return self.answers.pop(0)
            time.sleep(max(0.0, until - time.monotonic()))
            return {"late": "", "seconds": 0.0, "longest": returned}

    found = probe.run_case(
        "login-together", lambda: Late(token), number=3, rounds=1, seconds=1, limit=0.5
    )
    token.modules.clear()
    assert _verdict("login-together", found) == verdict, found
    if command == "loaded":
        assert "did not finish to load" in classification.get_records()[-1].summary


@pytest.mark.parametrize(
    ("seconds", "verdict"), [(0.4, "skip"), (21.0, "crash")], ids=["slow", "hangs"]
)
def test_a_slow_first_call_is_told_apart_from_a_hang(seconds: float, verdict: str) -> None:
    """C_Initialize may need longer than the limit, though the library was loaded in time."""
    token = _Token()

    class Late(_Process):
        def hear(self, until: float) -> dict[str, Any]:
            if self.answers[0] == {"value": "loaded"}:
                return self.answers.pop(0)
            time.sleep(max(0.0, until - time.monotonic()))
            return {"late": "C_Initialize", "seconds": seconds, "longest": 0.0}

    found = probe.run_case(
        "login-together", lambda: Late(token), number=3, rounds=1, seconds=1, limit=0.5
    )
    token.modules.clear()
    assert _verdict("login-together", found) == verdict, found
    if verdict == "skip":
        assert found["too_slow"] > 1.9  # half of it is for one call, twice the time of now


def test_a_worker_in_a_call_tells_what_the_calls_before_took() -> None:
    told: list[dict[str, Any]] = []
    raw = SimpleNamespace(_call=lambda name: told.append(current.told()) or time.sleep(0.01))
    current = Current(raw)
    raw._call("C_Initialize")
    raw._call("C_Login")
    assert [each["call"] for each in told] == ["C_Initialize", "C_Login"]
    assert told[0]["longest"] == 0.0 < 0.01 <= told[1]["longest"]
    assert current.told()["call"] == ""


def test_the_skip_names_a_time_limit_that_is_enough() -> None:
    for case in probe.CASES:
        timeout = test_several_processes._test_timeout_for(case, 200)
        assert timeout * 0.8 * test_several_processes._share(case) * 0.9 >= 200


def test_a_call_that_is_slower_than_the_others_wait_is_no_hang() -> None:
    """20 seconds are a hang only where one process alone waits for less."""
    token = _Token()

    def answers(longest: float, seconds: float) -> dict[str, Any]:
        class Waits(_Process):
            def hear(self, until: float) -> dict[str, Any]:
                if len(token.modules) > 1:
                    return {"late": "C_Login", "seconds": seconds}
                return super().hear(until) | {"longest": longest}

        found = probe.run_case(
            "login-together", lambda: Waits(token), number=3, rounds=1, seconds=1, limit=2
        )
        token.modules.clear()
        return found

    assert _verdict("login-together", answers(0.1, 21.0)) == "crash"
    assert _verdict("login-together", answers(8.0, 21.0)) == "probe_incomplete"


def test_the_sessions_of_a_dead_process_may_count_for_a_while() -> None:
    result = _run("one-is-killed", _Token("sessions of the dead count", most=6))
    assert _verdict("one-is-killed", result) == "honest_deviation"


def test_a_wrong_pin_is_tried_once_by_each_process_and_not_again() -> None:
    """A token locks its PIN after a few wrong ones."""
    token = _Token("right PIN is wrong")
    asked: list[int] = []
    login = _Module.C_Login

    class Counts(_Module):
        def C_Login(self, *args: Any) -> int:  # noqa: N802
            rv = login(self, *args)
            asked.append(rv)
            return rv

    def start() -> _Process:
        process = _Process(token)
        process.module = Counts(token)
        process.worker = Worker(process.module, 0, b"1234", "", b"8024")
        return process

    probe.run_case("login-together", start, number=6, rounds=9, seconds=5, limit=60)
    assert asked.count(int(CKR_PIN_INCORRECT)) == 5


_ECHO = """
import json, os, sys, time
print("noise of the module")
print("ANSWER:" + json.dumps({"value": "loaded"}), flush=True)
for line in sys.stdin:
    command = json.loads(line)
    if command == ["die"]:
        os._exit(7)
    if command == ["how_long"]:
        told = {"call": "C_Login", "seconds": 33.0, "longest": 2.0}
        print("ANSWER:" + json.dumps(told), flush=True)
    elif command != ["silence"]:
        print("no newline at the end of this", end="")
        print("\\nANSWER:" + json.dumps({"value": command}), flush=True)
"""


def test_a_real_process_answers_ends_and_is_asked_what_it_does() -> None:
    process = probe.RealProcess([sys.executable, "-I", "-c", _ECHO])
    try:
        late = time.monotonic() + 60
        assert process.hear(late) == {"value": "loaded"}
        process.tell("look", 1, 2.5)
        assert process.hear(late) == {"value": ["look", 1, 2.5]}
        process.tell("silence")
        late_answer = {"late": "C_Login", "seconds": 33.0, "longest": 2.0}
        assert process.hear(time.monotonic()) == late_answer
        process.tell("look", 3)  # answered just before the question, which is answered late
        time.sleep(0.5)
        process.tell("how_long")
        process._asked += 1
        assert process.hear(late) == {"value": ["look", 3]}
        process.tell("look", 4)
        assert process.hear(late) == {"value": ["look", 4]}
        assert process._asked == 0
        process.tell("die")
        assert process.hear(late) == {"ended": 7}
        process.tell("look")  # nobody hears it, and that is no error here
    finally:
        process.kill()


_COUNTS = """
import json, os, sys
from pkcs11_check.core.call_counters import record_call, record_return

def say(**answer):
    print("ANSWER:" + json.dumps(answer), flush=True)

def call(name, returns=True):
    record_call(name, module="m.so")
    if returns:
        record_return(name, 0, module="m.so")

call("C_Initialize")
say(value="loaded")
for line in sys.stdin:
    (command,) = json.loads(line)
    if command == "die":
        os._exit(7)
    if command == "how_long":
        say(call="C_Login", seconds=33.0)
    else:
        call("C_Login", returns=command != "hang")
        if command != "hang":
            say(value=None)
"""
_LOADED = ["m.so", "C_Initialize", 0, 1]


@pytest.mark.parametrize(
    ("told", "rows", "lost"),
    [
        ([], [_LOADED], 0),
        (["login"], [_LOADED, ["m.so", "C_Login", 0, 1]], 0),
        # Ended in the middle of a call: that it began is known, and no more happened.
        (["login", "hang"], [_LOADED, ["m.so", "C_Login", 0, 1], ["m.so", "C_Login", None, 1]], 0),
        # It ended by itself: what it did is counted, but whether that is all nobody knows.
        (["die"], [_LOADED], 1),
    ],
    ids=["idle", "after-a-call", "in-a-call", "ended"],
)
def test_the_calls_of_a_process_are_counted_when_it_is_ended(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, told: list[str], rows: list[Any], lost: int
) -> None:
    ours = tmp_path / "count-of-the-probe.json"
    monkeypatch.setenv("_P11CHECK_PROBE_SIDECAR", str(ours))
    monkeypatch.setenv("_P11CHECK_PROBE_SEQ", "5")
    monkeypatch.setenv("_P11CHECK_PROBE_PARENT", "a" * 32)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    process = probe.RealProcess([sys.executable, "-u", "-c", _COUNTS])
    try:
        late = time.monotonic() + 60
        process.hear(late)
        for command in told:
            process.tell(command)
            process.hear(time.monotonic() if command == "hang" else late)
        assert not ours.exists(), "a process of the probe wrote where the probe itself counts"
    finally:
        process.kill()
    counted = [row[:4] for row in call_counters.flatten_current()]
    assert (counted, call_counters.probes_lost()) == (rows, lost)
    assert [path for path in tmp_path.iterdir() if path != ours] == []


def test_a_process_that_left_no_counts_is_counted_as_lost() -> None:
    process = probe.RealProcess([sys.executable, "-I", "-c", _ECHO])
    process.hear(time.monotonic() + 60)
    process.kill()
    assert (call_counters.flatten_current(), call_counters.probes_lost()) == ([], 1)


_OVERRUN = """
import os
from pkcs11_check.raw import red_zones
from pkcs11_check.testcases._probes import _process_worker as worker


class Module:
    def _call(self, name, *args):
        os.write(1, b"noise of the module, and no newline")
        text = f"it wrote behind it, {red_zones.environment()}"
        red_zones._add_finding(red_zones.Finding(name, None, "wrote", "argument 4", text, 0))
        return 0

    def __getattr__(self, name):
        return lambda *args: self._call(name, *args)


worker.RawPKCS11.from_lib = lambda path, interface: Module()
worker.main()
"""


def test_what_a_real_process_finds_reaches_the_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """The findings about the memory of a call are lines of the process that made it."""
    monkeypatch.setenv("_P11CHECK_PIN", "1234")
    monkeypatch.setenv(red_zones.WATCH_ENV, "1")
    params = tmp_path / "params.json"
    params.write_text(json.dumps({"module_path": "m.so"}), encoding="utf-8")
    process = probe.RealProcess([sys.executable, "-u", "-c", _OVERRUN, str(params)])
    try:
        late = time.monotonic() + 60
        assert process.hear(late) == {"value": "loaded"}
        process.tell("logout")
        assert process.hear(late)["value"] is None
    finally:
        process.kill()
    said = capfd.readouterr().out
    red_zones.forget_everything()
    assert not red_zones.take_from_probe(said).strip()
    (finding,) = red_zones.take_findings()
    watched = {red_zones.WATCH_ENV: "1"}
    assert (finding.function, finding.text) == ("C_Logout", f"it wrote behind it, {watched}")
