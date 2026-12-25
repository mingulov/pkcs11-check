"""A module whose work another process does: its death must not look like a refusal.

The stand-in has the calls that `probe_main` makes. Its sessions belong to a service, which can
die (each call fails) or be started again (it knows no session from before).
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.types_std import (
    CKF_SERIAL_SESSION,
    CKR_ARGUMENTS_BAD,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases._probes import _survival, session
from tests._scripted_objects import through_the_call_layer

_SLOT = 7


class _Service:
    """The other process: it has the sessions."""

    def __init__(self, *, room: int = 10, closes: bool = True) -> None:
        self.room = room
        self.closes = closes
        self.is_dead = False
        self.is_initialized = False
        self.sessions: set[int] = set()
        self.last = 0
        self.calls: list[str] = []

    def start_again(self) -> None:
        self.sessions.clear()
        self.last += 100  # a new service may use the same numbers, but this is the harder case

    def answer(self, name: str, *args: Any) -> int:
        self.calls.append(name)
        if name in ("C_Initialize", "C_Finalize"):
            self.is_initialized = name == "C_Initialize"
            self.sessions.clear()
            return int(CKR_OK)
        if not self.is_initialized:
            return int(CKR_CRYPTOKI_NOT_INITIALIZED)
        if self.is_dead:
            return int(CKR_DEVICE_ERROR)
        if name == "C_OpenSession":
            if len(self.sessions) >= self.room:
                return int(CKR_SESSION_COUNT)
            self.last += 1
            self.sessions.add(self.last)
            args[4]._obj.value = self.last
        elif name == "C_CloseSession":
            if not self.closes:
                return int(CKR_FUNCTION_FAILED)
            if args[0] not in self.sessions:
                return int(CKR_SESSION_HANDLE_INVALID)
            self.sessions.remove(args[0])
        elif name == "C_CloseAllSessions":
            self.sessions.clear()
        return int(CKR_OK)


class _Client:
    """The module of the application: it passes the calls on."""

    def __init__(self, service: _Service) -> None:
        self._service = service

    def __getattr__(self, name: str) -> Callable[..., int]:
        return lambda *args: self._service.answer(name, *args)

    def __dir__(self) -> list[str]:
        sessions = ["C_OpenSession", "C_CloseSession", "C_CloseAllSessions"]
        return ["C_Initialize", "C_Finalize", "C_Encrypt", *sessions]


type _Probe = Callable[[session.ProbeContext], None]


@pytest.fixture
def run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Callable[..., list[classification.Classification]]:
    """Run a probe with the stand-in and return what the parent process records."""

    def run(
        service: _Service, probe: _Probe, *, bad_arguments: bool = True
    ) -> list[classification.Classification]:
        raw = through_the_call_layer(_Client(service))
        params = SimpleNamespace(module_path="stand-in", slot_id=None, extra={})
        monkeypatch.setattr(sys, "argv", ["probe", "params.json"])
        monkeypatch.setattr(session.ProbeParams, "load", lambda _path: params)
        monkeypatch.setattr(session.RawPKCS11, "from_lib", lambda _path, **_kwargs: raw)
        monkeypatch.setattr(session, "get_slot_ids", lambda _raw: [_SLOT])
        monkeypatch.setattr(session.atexit, "register", lambda *_a, **_k: None)
        monkeypatch.delenv("_P11CHECK_PIN", raising=False)
        try:
            session.probe_main(
                lambda ctx, _extra: probe(ctx),
                level=session.Level.SESSION,
                bad_arguments=bad_arguments,
            )
        except AssertionError:
            pass  # the probe did not get what it needs; the question comes all the same
        rest = _survival.judge("stand_in", capsys.readouterr().out)
        assert _survival.GONE_LINE not in rest and _survival.DEVICE_LINE not in rest
        return list(classification.get_records())

    return run


def _is_a_crash(records: list[classification.Classification]) -> str:
    assert [(record.reason, record.outcome) for record in records] == [("crash", "fail")]
    return records[0].summary


def test_a_service_that_died_is_a_crash(run: Any) -> None:
    service = _Service()

    def probe(ctx: session.ProbeContext) -> None:
        service.is_dead = True
        ctx.raw.C_Encrypt(ctx.sh, None, 5, None, None)

    summary = _is_a_crash(run(service, probe))
    assert "C_OpenSession for a new session: CKR_DEVICE_ERROR" in summary
    assert "C_Encrypt: CKR_DEVICE_ERROR" in summary


def test_a_service_that_died_is_a_crash_also_if_the_probe_stops_there(run: Any) -> None:
    service = _Service()

    def probe(ctx: session.ProbeContext) -> None:
        service.is_dead = True
        raise AssertionError("the probe needs another call")

    _is_a_crash(run(service, probe))


def test_a_service_that_was_started_again_at_once_is_a_crash(run: Any) -> None:
    service = _Service()
    summary = _is_a_crash(run(service, lambda _ctx: service.start_again()))
    assert "session from before: CKR_SESSION_HANDLE_INVALID" in summary


def test_also_if_it_has_room_for_one_session(run: Any) -> None:
    service = _Service(room=1)

    def probe(_ctx: session.ProbeContext) -> None:
        service.start_again()
        service.sessions.add(service.last)  # somebody else was faster

    summary = _is_a_crash(run(service, probe))
    assert "session from before: CKR_SESSION_HANDLE_INVALID" in summary


def test_a_module_that_lives_costs_two_calls(run: Any) -> None:
    calls = {}
    for bad_arguments in (False, True):
        service = _Service()
        assert run(service, lambda _ctx: None, bad_arguments=bad_arguments) == []
        calls[bad_arguments] = service.calls
    assert calls[False] == ["C_Initialize", "C_OpenSession", "C_CloseSession", "C_Finalize"]
    added = ["C_OpenSession", "C_CloseSession"]
    assert calls[True] == [*calls[False][:2], *added, *calls[False][2:]]


def test_a_token_with_room_for_one_session_is_no_crash(run: Any) -> None:
    assert run(_Service(room=1), lambda _ctx: None) == []


def test_a_module_whose_sessions_another_application_took_is_no_crash(run: Any) -> None:
    service = _Service(room=1)

    def probe(ctx: session.ProbeContext) -> None:
        assert ctx.raw.C_CloseSession(ctx.sh) == CKR_OK
        service.room = 0

    assert run(service, probe) == []


def test_a_module_that_never_closes_a_session_is_no_crash(run: Any) -> None:
    assert run(_Service(closes=False), lambda _ctx: None) == []


@pytest.mark.parametrize("function", ["C_CloseSession", "C_CloseAllSessions", "C_Finalize"])
def test_a_probe_may_end_its_session_itself(run: Any, function: str) -> None:
    service = _Service()

    def probe(ctx: session.ProbeContext) -> None:
        argument = {"C_CloseSession": ctx.sh, "C_CloseAllSessions": _SLOT, "C_Finalize": None}
        assert getattr(ctx.raw, function)(argument[function]) == CKR_OK

    assert run(service, probe) == []


def test_a_probe_may_open_another_session_instead(run: Any) -> None:
    service = _Service(room=1)

    def probe(ctx: session.ProbeContext) -> None:
        assert ctx.raw.C_CloseSession(ctx.sh) == CKR_OK
        session.replace_session(ctx, session.open_session(ctx.raw, _SLOT, int(CKF_SERIAL_SESSION)))

    assert run(service, probe) == []


def test_a_code_about_the_device_is_a_note_if_the_module_lives(run: Any) -> None:
    service = _Service()

    def probe(ctx: session.ProbeContext) -> None:
        service.is_dead = True
        ctx.raw.C_Encrypt(ctx.sh, None, 5, None, None)
        service.is_dead = False

    compliance.clear_notes()
    assert run(service, probe) == []
    (note,) = compliance.get_notes()
    assert "C_Encrypt: CKR_DEVICE_ERROR" in note.description


def test_no_note_for_a_code_about_the_argument(run: Any) -> None:
    service = _Service()
    module_answer = service.answer

    def answer(name: str, *args: Any) -> int:
        return int(CKR_ARGUMENTS_BAD) if name == "C_Encrypt" else module_answer(name, *args)

    service.answer = answer  # type: ignore[method-assign]
    compliance.clear_notes()
    assert run(service, lambda ctx: ctx.raw.C_Encrypt(ctx.sh, None, 5, None, None)) == []
    assert compliance.get_notes() == []
