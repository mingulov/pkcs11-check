"""Calls on a second token leave no trace in what is known about the tested one."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11


def _forget() -> None:
    rv.ever_accepted.clear()
    known_state.forget_everything()
    rv.last_call.seen = rv.last_call.work = None


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    _forget()
    yield
    _forget()


def _module() -> Any:
    raw = object.__new__(RawPKCS11)
    raw._call_log, raw._call_log_ok = defaultdict(int), defaultdict(int)
    raw._used_mechanisms, raw._mechanism_counts = set(), Counter()
    raw._mechanism_rv_counts = defaultdict(Counter)
    raw._rv_trace, raw._rv_trace_total = None, 0

    def open_session(_slot: Any, _flags: Any, _app: Any, _notify: Any, made: Any) -> int:
        made._obj.value = 5
        return 0

    raw._funcs = {
        "C_OpenSession": open_session,
        "C_DigestInit": lambda *_: 0,
        "C_CloseSession": lambda *_: 0,
    }
    return raw


def _use(raw: Any) -> None:
    session = ck.CK_ULONG()
    flags = int(ck.CKF_SERIAL_SESSION)
    assert raw.C_OpenSession(0, flags, None, None, byref(session)) == ck.CKR_OK
    mechanism = ck.CK_MECHANISM(int(ck.CKM_SHA256), None, 0)
    assert raw.C_DigestInit(session.value, byref(mechanism)) == ck.CKR_OK


def test_an_ordinary_call_is_evidence() -> None:
    _use(_module())
    assert rv.ever_accepted and rv.last_call.seen is not None
    assert known_state.session_state(5) is not None


def test_a_call_without_evidence_is_only_counted() -> None:
    raw = _module()
    rv.last_call.seen = (rv.Asked("C_Sign", None), 5)
    with raw.without_evidence():
        _use(raw)
        assert rv.last_call.seen is None, "the answer to an earlier call is not about this one"
    assert not rv.ever_accepted and known_state.session_state(5) is None
    assert dict(raw._call_log_ok) == {"C_OpenSession": 1, "C_DigestInit": 1}
    assert raw._mechanism_rv_counts[int(ck.CKM_SHA256)][0] == 1


def test_a_second_session_with_the_same_number_does_not_end_the_first() -> None:
    raw = _module()
    _use(raw)
    before = known_state.session_state(5)
    with raw.without_evidence():
        raw.C_CloseSession(5)
    assert known_state.session_state(5) == before
    raw.C_CloseSession(5)
    assert known_state.session_state(5) != before
