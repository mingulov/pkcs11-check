"""``C_GetTokenInfo`` counts the sessions that this application has open."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CK_UNAVAILABLE_INFORMATION, CKR_OK, CKR_SESSION_COUNT
from pkcs11_check.testcases.test_token_flags import TestTokenInfo as _TokenInfo
from tests.test_unnamed_refusals import outcome

_UNKNOWN = int(CK_UNAVAILABLE_INFORMATION)


def _run(total: int, writable: int) -> None:
    def token_info(_slot: int, pointer: Any) -> int:
        info = pointer._obj
        info.ulSessionCount, info.ulRwSessionCount = total, writable
        return int(CKR_OK)

    session = SimpleNamespace(raw=SimpleNamespace(C_GetTokenInfo=token_info), slot_id=0)
    _TokenInfo().test_open_session_is_counted(session)


@pytest.mark.parametrize("counts", [(1, 1), (1, 0), (3, 2), (2, _UNKNOWN)])
def test_a_counted_session_passes(counts: tuple[int, int]) -> None:
    _run(*counts)


@pytest.mark.parametrize("counts", [(0, 0), (0, _UNKNOWN), (1, 2)])
def test_a_wrong_count_fails(counts: tuple[int, int]) -> None:
    classification.clear()
    with pytest.raises(pytest.fail.Exception, match=f"reports {counts[0]} open sessions"):
        _run(*counts)
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.mechanism) == ("wrong_result", "metadata", None)


def test_an_unknown_count_is_no_fault() -> None:
    with pytest.raises(pytest.skip.Exception, match="does not tell"):
        _run(_UNKNOWN, _UNKNOWN)


class _Counting:
    """A module that counts its sessions right, except for ``fault``."""

    def __init__(self, fault: str = "") -> None:
        self.fault, self.open = fault, [1]

    def C_GetTokenInfo(self, _slot: int, pointer: Any) -> int:  # noqa: N802
        count = 1 if self.fault == "constant" else len(self.open)
        count = _UNKNOWN if self.fault == "unknown" else count
        pointer._obj.ulSessionCount = pointer._obj.ulRwSessionCount = count
        if self.fault == "writable":
            pointer._obj.ulRwSessionCount = 1
        return int(CKR_OK)

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802
        if self.fault == "one session":
            return int(CKR_SESSION_COUNT)
        self.open.append(2)
        args[-1]._obj.value = 2
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        if self.fault != "never less":
            self.open.remove(int(session))
        return int(CKR_OK)


@pytest.mark.parametrize(
    ("fault", "ends"),
    [
        ("", "pass"),
        ("constant", "fail"),
        ("writable", "fail"),
        ("never less", "fail"),
        ("unknown", "skip"),
        ("one session", "skip"),
    ],
)
def test_the_count_goes_up_and_down(fault: str, ends: str) -> None:
    session = SimpleNamespace(raw=_Counting(fault), slot_id=0, sh=1)
    assert outcome(lambda: _TokenInfo().test_session_count_follows_the_sessions(session)) == ends
    reasons = [(r.reason, r.kind, r.operation) for r in classification.get_records()]
    assert reasons == ([("wrong_result", "metadata", "C_GetTokenInfo")] if ends == "fail" else [])
