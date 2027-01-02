"""The time of a token with a clock, from a right and a wrong module."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_hw_features as features
from pkcs11_check.testcases import test_token_flags as tokens
from tests._scripted_objects import ObjectStore, session, ulong
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
GOOD = [b"2027010121595900", b"2024022900000000", b"2016123123596000", b"2027123100000000"]
WRONG = {
    b"2027130121595900": "13 is no month",
    b"2027000121595900": "0 is no month",
    b"2027013221595900": "32 is no day",
    b"2027010124595900": "24 is no hour",
    b"2027010121605900": "60 is no minute",
    b"2027010121596100": "61 is no second",
    b"2027010121595912": "reserved",
    b"2027-01-01 21:59": "digit",
    b" " * 16: "digit",
    bytes(16): "digit",
}
SHORT = {b"20270101215959": "14 bytes", b"": "0 bytes"}


class Module(ObjectStore):
    def __init__(self, time: bytes, flags: int = int(ck.CKF_CLOCK_ON_TOKEN)) -> None:
        super().__init__()
        self.time, self.flags = time, flags
        kinds = {ck.CKA_CLASS: ck.CKO_HW_FEATURE, ck.CKA_HW_FEATURE_TYPE: ck.CKH_CLOCK}
        self.objects[1] = {int(kind): ulong(int(value)) for kind, value in kinds.items()}
        self.objects[1][int(ck.CKA_VALUE)] = time

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags, info._obj.utcTime[:] = self.flags, self.time
        return int(ck.CKR_OK)


def _token(module: Module) -> str:
    return outcome(lambda: tokens.TestTokenInfo().test_token_clock(session(module)))


def _clock(module: Module) -> str:
    return outcome(lambda: features.TestHwFeatureClock().test_clock_value_format(session(module)))


@pytest.mark.parametrize("time", GOOD)
def test_a_time_passes(time: bytes) -> None:
    assert (_token(Module(time)), _clock(Module(time))) == ("pass", "pass")


@pytest.mark.parametrize(("time", "why"), [*WRONG.items(), *SHORT.items()])
def test_what_is_no_time_is_a_failure(time: bytes, why: str) -> None:
    judges = [_clock] if time in SHORT else [_token, _clock]  # the field has 16 bytes
    for judge in judges:
        assert judge(Module(time)) == "fail"
        (record,) = C.get_records()
        assert (record.reason, why in record.summary) == ("wrong_result", True), record.summary


def test_a_token_without_a_clock_says_nothing() -> None:
    assert _token(Module(bytes(16), flags=0)) == "skip"
