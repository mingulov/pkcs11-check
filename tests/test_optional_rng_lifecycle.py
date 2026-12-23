"""Provider-free regression tests for two ordinary lifecycle checks.

These exercise the checker with a Python ledger, not a PKCS#11 library.
No keys, credentials, login, cryptography or device state are involved.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.bootstrap import UnconfirmedSessionHandleError, session_handle_output
from pkcs11_check.raw.types_std import (
    CKF_RNG,
    CKR_DEVICE_ERROR,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import test_session_state_machine, test_stress

# Keep all 100 handles clear of the 0xff prefill used to detect short writes.
_FIRST_SESSION = 100
_SECOND_SESSION = _FIRST_SESSION + 1


class _Ledger:
    def __init__(
        self,
        *,
        first_session: int = _FIRST_SESSION,
        rng: bool = True,
        refuse_close: bool = False,
        limit: int = 102,
        invalidate_survivor: bool = False,
    ) -> None:
        self.first_session = first_session
        self.rng = rng
        self.refuse_close = refuse_close
        self.limit = limit
        self.invalidate_survivor = invalidate_survivor
        self.opened: list[int] = []
        self.closed: list[int] = []
        self.attempted: list[int] = []
        self.live: dict[int, int] = {}
        self.observed: list[tuple[int, tuple[int, ...]]] = []

    def C_OpenSession(  # noqa: N802
        self, slot: int, flags: int, _app: object, _notify: object, result: Any
    ) -> int:
        assert slot == 7
        if len(self.live) == self.limit:
            return int(CKR_SESSION_COUNT)
        handle = self.first_session + len(self.opened)
        self.opened.append(handle)
        self.live[handle] = flags
        result._obj.value = handle
        return int(CKR_OK)

    def C_CloseSession(self, handle: int) -> int:  # noqa: N802
        self.attempted.append(handle)
        if handle not in self.live:
            return int(CKR_SESSION_HANDLE_INVALID)
        if self.refuse_close and handle == self.first_session:
            return int(CKR_DEVICE_ERROR)
        self.closed.append(handle)
        del self.live[handle]
        return int(CKR_OK)

    def C_Logout(self, _handle: int) -> int:  # noqa: N802
        return int(CKR_USER_NOT_LOGGED_IN)

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        assert slot == 7
        info._obj.flags = int(CKF_RNG) if self.rng else 0
        if self.limit is not None:
            info._obj.ulMaxSessionCount = self.limit
        return int(CKR_OK)

    def _responds(self, handle: int) -> bool:
        self.observed.append((handle, tuple(self.closed)))
        return handle in self.live and not (
            self.invalidate_survivor
            and handle == self.first_session + 1
            and self.first_session in self.closed
        )

    def C_GetSessionInfo(self, handle: int, info: Any) -> int:  # noqa: N802
        if not self._responds(handle):
            return int(CKR_SESSION_HANDLE_INVALID)
        info._obj.slotID = 7
        info._obj.flags = self.live[handle]
        return int(CKR_OK)

    def C_GenerateRandom(self, handle: int, _buf: object, _length: int) -> int:  # noqa: N802
        if not self._responds(handle):
            return int(CKR_SESSION_HANDLE_INVALID)
        return int(CKR_OK if self.rng else CKR_RANDOM_NO_RNG)


def _check(flow: str, ledger: _Ledger, **own: int) -> None:
    session = SimpleNamespace(raw=ledger, slot_id=7, **own)
    config = SimpleNamespace(pin=None)
    if flow == "survivor":
        case = test_session_state_machine.TestSessionCloseEffects()
        case.test_close_one_session_others_remain(session, config)
    else:
        test_stress.TestSessionStress().test_session_open_close_100(session, config)


@pytest.mark.parametrize("flow", ["survivor", "cycles"])
@pytest.mark.parametrize("rng", [True, False], ids=["with-rng", "without-rng"])
def test_lifecycle_does_not_depend_on_optional_rng(flow: str, rng: bool) -> None:
    ledger = _Ledger(rng=rng)
    _check(flow, ledger)
    assert len(ledger.opened) == (2 if flow == "survivor" else 100)
    assert ledger.closed == ledger.opened
    assert ledger.attempted == ledger.opened, "each session must be closed exactly once"
    if flow == "survivor":
        assert (_SECOND_SESSION, (_FIRST_SESSION,)) in ledger.observed, (
            "Verify the original B after closing A"
        )


def test_cycles_continue_past_a_handle_with_a_prefill_byte() -> None:
    ledger = _Ledger(first_session=0x1F0)  # reaches 0x1FF
    _check("cycles", ledger)
    assert ledger.opened == ledger.closed == list(range(0x1F0, 0x1F0 + 100))


def test_cycles_stop_at_an_unwritten_session_handle() -> None:
    unwritten = int(session_handle_output().value)
    ledger = _Ledger(first_session=unwritten - 5)
    with pytest.raises(UnconfirmedSessionHandleError):
        _check("cycles", ledger)
    assert ledger.closed == []


@pytest.mark.parametrize("flow", ["survivor", "cycles"])
def test_primary_close_refusal_is_not_success(flow: str) -> None:
    ledger = _Ledger(refuse_close=True)
    with pytest.raises(
        (AssertionError, pytest.fail.Exception, pytest.xfail.Exception), match="CKR_DEVICE_ERROR"
    ):
        _check(flow, ledger)
    # The refused primary close is retried once by best-effort cleanup.
    expected = (
        [_FIRST_SESSION, _SECOND_SESSION, _FIRST_SESSION]
        if flow == "survivor"
        else [_FIRST_SESSION, _FIRST_SESSION]
    )
    assert ledger.attempted == expected


def test_second_open_refusal_leaves_the_session_of_the_test_as_survivor() -> None:
    ledger = _Ledger(limit=2)
    ledger.live[1] = 0  # the session of the test
    _check("survivor", ledger, sh=1)
    assert ledger.opened == ledger.closed == ledger.attempted == [_FIRST_SESSION]
    assert (1, (_FIRST_SESSION,)) in ledger.observed


@pytest.mark.parametrize("rng", [True, False], ids=["with-rng", "without-rng"])
def test_survivor_is_verified_not_assumed(rng: bool) -> None:
    ledger = _Ledger(invalidate_survivor=True, rng=rng)
    with pytest.raises(
        (AssertionError, pytest.fail.Exception, pytest.xfail.Exception),
        match="CKR_SESSION_HANDLE_INVALID",
    ):
        _check("survivor", ledger)
    assert (_SECOND_SESSION, (_FIRST_SESSION,)) in ledger.observed
