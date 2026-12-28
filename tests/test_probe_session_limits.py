"""The two probes that use a second session, on tokens that have few or only read-only ones.

A correct token with one writable session must get neither a failure nor an expected
failure: a read-only session takes the other role, or the test is skipped.
"""

# ruff: noqa: N802 -- the fake module has the names of the PKCS#11 functions

from __future__ import annotations

from collections.abc import Iterator
from contextlib import suppress
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.types_std import (
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_DEVICE_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_SESSION_READ_ONLY,
)
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases._probes import operation_state_uaf as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_operation_state_uaf as security

RW = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)
RO = int(CKF_SERIAL_SESSION)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


class _Token:
    """The session of the probe is number 1; ``most`` and ``most_rw`` count it."""

    def __init__(self, most: int = 9, most_rw: int = 9, refusal: int = CKR_SESSION_COUNT) -> None:
        self.most, self.most_rw, self.refusal = most, most_rw, int(refusal)
        self.sessions = {1: True}
        self.next = 1
        self.alive = True
        self.signer = self.destroyer = self.owner = 0
        self.reads = 0

    def C_OpenSession(self, _slot: int, flags: int, _app: Any, _notify: Any, out: Any) -> int:
        writer = bool(flags & CKF_RW_SESSION)
        if len(self.sessions) >= self.most or (
            writer and sum(self.sessions.values()) >= self.most_rw
        ):
            return self.refusal
        self.next += 1
        self.sessions[self.next] = writer
        out._obj.value = self.next
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:
        del self.sessions[int(session)]
        if int(session) == self.owner:
            self.alive = False
        return int(CKR_OK)

    def C_CreateObject(self, session: int, _attrs: Any, _count: int, out: Any) -> int:
        out._obj.value = 50
        return int(CKR_OK)

    def C_SignInit(self, session: int, _mech: Any, _key: int) -> int:
        self.signer = int(session)
        return int(CKR_OK)

    def C_Sign(self, session: int, *_args: Any) -> int:
        assert int(session) == self.signer
        return int(CKR_OK if self.alive else CKR_KEY_HANDLE_INVALID)

    def C_DestroyObject(self, session: int, _key: int) -> int:
        if not self.sessions[int(session)]:
            return int(CKR_SESSION_READ_ONLY)
        if self.alive:
            self.destroyer, self.alive = int(session), False
        return int(CKR_OK)

    def C_GetAttributeValue(self, _session: int, _key: int, _attrs: Any, _count: int) -> int:
        return int(CKR_OK if self.alive else CKR_OBJECT_HANDLE_INVALID)

    def C_EncryptInit(self, _session: int, _mech: Any, _key: int) -> int:
        return int(CKR_OK if self.alive else CKR_KEY_HANDLE_INVALID)

    def C_Encrypt(self, *_args: Any) -> int:
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:
        self.reads += 1
        info._obj.ulMaxSessionCount, info._obj.ulMaxRwSessionCount = self.most, self.most_rw
        info._obj.ulSessionCount = info._obj.ulRwSessionCount = 0
        return int(CKR_OK)


def _child(monkeypatch: pytest.MonkeyPatch, capsys: Any, name: str, token: _Token) -> str:
    def make_key(_raw: Any, session: int, **_kwargs: Any) -> int:
        token.owner = session
        return 60

    cipher = SimpleNamespace(packed=lambda: SimpleNamespace(byref=lambda: None))
    monkeypatch.setattr(probe, "gen_aes_key", make_key)
    monkeypatch.setattr(probe, "probe_block_cipher", lambda _ctx: cipher)
    ctx: Any = SimpleNamespace(raw=token, sh=1, slot_id=0, cleanup=lambda: None)
    with suppress(SystemExit):  # how a probe ends early
        getattr(probe, f"_run_{name}")(ctx, {})
    return str(capsys.readouterr().out)


def _parent(monkeypatch: pytest.MonkeyPatch, name: str, output: str, token: _Token) -> str:
    rs: Any = SimpleNamespace(
        raw=token,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, _flag: True,
    )
    config = SimpleNamespace(module="m.so", slot=0, pin=None)
    module: Any = security if name == "cross_session" else state_machine
    monkeypatch.setattr(module, "run_probe", lambda *_a, **_k: ProbeResult(0, output, ""))
    if name == "cross_session":
        # It reads the token info too, and these tests count how often the limits are read.
        monkeypatch.setattr(security, "skip_if_token_write_protected", lambda *_args: None)
        case = security.TestCrossSessionOperationStateUAF()
        run = case.test_cross_session_sign_after_destroy_does_not_crash
    else:
        monkeypatch.setattr(state_machine, "skip_unless_mechanism_flag", lambda *_a: None)
        monkeypatch.setattr(state_machine, "block_cipher_or_skip", lambda *_a: None)
        run = state_machine.TestSessionCloseEffects().test_closed_session_object_handle_is_refused
    try:
        run(rs, config)
    except pytest.skip.Exception:
        return "skip"
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "pass"


PROBES = ["cross_session", "closed_session"]


@pytest.mark.parametrize("name", PROBES)
def test_a_token_with_room_is_left_as_before(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, name: str
) -> None:
    token = _Token()
    out = _child(monkeypatch, capsys, name, token)
    assert "SESSION_REFUSED" not in out
    assert _parent(monkeypatch, name, out, token) == "pass"
    assert token.reads == 0
    if name == "cross_session":
        assert (token.signer, token.destroyer) == (1, 2)


@pytest.mark.parametrize("name", PROBES)
def test_a_read_only_session_serves_where_only_one_may_write(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, name: str
) -> None:
    token = _Token(most_rw=1)
    out = _child(monkeypatch, capsys, name, token)
    assert f"SESSION_REFUSED:{RW}:1" in out
    assert _parent(monkeypatch, name, out, token) == "pass"
    assert token.reads == 1
    assert list(token.sessions) == [1]  # the further one is closed again
    if name == "cross_session":
        assert (token.signer, token.destroyer) == (2, 1)
    else:
        assert token.owner == 2
    assert any("read-only" in note.description for note in compliance.get_notes())


@pytest.mark.parametrize("name", PROBES)
def test_a_token_with_one_session_is_a_checked_skip(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, name: str
) -> None:
    token = _Token(most=1)
    out = _child(monkeypatch, capsys, name, token)
    assert f"SESSION_REFUSED:{RO}:1" in out
    assert _parent(monkeypatch, name, out, token) == "skip"
    assert token.reads == 1
    assert classification.get_records() == []


@pytest.mark.parametrize("name", PROBES)
def test_another_refusal_is_still_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: Any, name: str
) -> None:
    token = _Token(most=1, refusal=CKR_DEVICE_ERROR)
    out = _child(monkeypatch, capsys, name, token)
    assert "CKR_DEVICE_ERROR" in out
    assert _parent(monkeypatch, name, out, token) == "xfail"
