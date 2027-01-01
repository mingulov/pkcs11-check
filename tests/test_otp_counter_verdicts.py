"""The tests for the counter of a HOTP key, with a correct module and with one fault each."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from ctypes import c_ulong, string_at
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _hotp, test_otp_counter
from tests._scripted_objects import session, ulong
from tests.test_otp_values import LENGTH, REQUIREMENT, VALUE, _Module

_COUNTER = int(ck.CKA_OTP_COUNTER)
_OPTIONAL, _MANDATORY = ulong(ck.CK_OTP_PARAM_OPTIONAL), ulong(ck.CK_OTP_PARAM_MANDATORY)
_PARAMETER = int(ck.CKR_MECHANISM_PARAM_INVALID)


class _Counting(_Module):
    """HOTP keys that count for themselves. ``fault`` changes one thing, also harmless ones."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.active: dict[int, tuple[int, int | None, int]] = {}
        self.sessions = 1

    def C_OpenSession(self, _slot: int, _flags: int, _a: Any, _b: Any, out: Any) -> int:  # noqa: N802
        self.sessions += 1
        out._obj.value = self.sessions
        return int(ck.CKR_OK)

    def C_CloseSession(self, handle: int) -> int:  # noqa: N802
        self.active.pop(handle, None)
        return int(ck.CKR_OK)

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        if self.fault == "no counter" and attributes.keys() & {_COUNTER, REQUIREMENT}:
            return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
        if self.fault == "begins elsewhere" and _COUNTER in attributes:
            return int(ck.CKR_ATTRIBUTE_READ_ONLY)
        begin = 5000 if self.fault == "begins elsewhere" else 0
        default = {_COUNTER: begin.to_bytes(8, "big"), LENGTH: ulong(6)}
        if self.fault != "no counter":
            default[REQUIREMENT] = _OPTIONAL
        if self.fault == "ignores ours":
            default[REQUIREMENT] = ulong(ck.CK_OTP_PARAM_IGNORED)
        return super().add({**default, **attributes}, out, operation)

    def _use(self, key: int) -> int:
        """The counter for a password. The next one gets another one."""
        kept = self.objects[key]
        counter = int.from_bytes(kept[_COUNTER], "big")
        step = {"same again": 0, "leaves some out": 2, "goes back": -1}.get(self.fault, 1)
        first = self.fault == "goes back" and counter == 0
        kept[_COUNTER] = (9 if first else counter + step).to_bytes(8, "big")
        return counter + (self.fault == "increments first")

    def _given(self, mechanism: Any) -> dict[int, bytes]:
        params = ck.CK_OTP_PARAMS.from_address(mechanism._obj.pParameter)
        size = params.ulCount
        entries = (ck.CK_OTP_PARAM * size).from_address(params.pParams) if size else ()
        return {int(each.type): string_at(each.pValue, each.ulValueLen) for each in entries}

    def _begin(self, sh: int, mechanism: Any, key: int, *, sign: bool) -> int:
        given, kept = self._given(mechanism), self.objects[key]
        counter: int | None = None
        digits = c_ulong.from_buffer_copy(kept[LENGTH]).value
        if self.fault == "one length":
            digits = 6
        if int(ck.CK_OTP_OUTPUT_LENGTH) in given:
            if self.fault == "takes no length":
                return _PARAMETER
            if self.fault != "ignores the length":
                digits = c_ulong.from_buffer_copy(given[int(ck.CK_OTP_OUTPUT_LENGTH)]).value
        ignored = kept.get(REQUIREMENT) == ulong(ck.CK_OTP_PARAM_IGNORED)
        if int(ck.CK_OTP_COUNTER) in given and not ignored:
            counter = int.from_bytes(given[int(ck.CK_OTP_COUNTER)], "big")
        elif kept.get(REQUIREMENT) == _MANDATORY and self.fault != "forgets the need":
            return int(ck.CKR_FUNCTION_FAILED) if self.fault == "poor code" else _PARAMETER
        elif kept.get(REQUIREMENT) is None or self.fault == "refuses":
            return _PARAMETER
        elif not (sign or ignored) and self.fault not in ("verifies", "accepts all"):
            return _PARAMETER
        elif self.fault == "reads at the start":
            counter = self._use(key)
            if any(each[0] == key for each in self.active.values()):
                counter -= 1
        self.active[sh] = (key, counter, digits)
        return int(ck.CKR_OK)

    def C_SignInit(self, sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin(sh, mechanism, key, sign=True)

    def C_VerifyInit(self, sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin(sh, mechanism, key, sign=False)

    def _take(self, sh: int) -> None:
        key, counter, self.digits = self.active.pop(sh)
        self.key = self.objects[key][VALUE]
        shown = self.objects[key][_COUNTER]
        self.counter = self._use(key) if counter is None else counter
        if self.fault == "shows the old one" and counter is None:
            self.hidden = getattr(self, "hidden", -1) + 1
            self.counter, self.objects[key][_COUNTER] = self.hidden, shown

    def C_Sign(self, sh: int, data: Any, *rest: Any) -> int:  # noqa: N802
        if data is None and self.fault == "wants a data pointer":
            del self.active[sh]
            return int(ck.CKR_ARGUMENTS_BAD)
        self._take(sh)
        return super().C_Sign(sh, data, *rest)

    def C_Verify(self, sh: int, *rest: Any) -> int:  # noqa: N802
        self._take(sh)
        return super().C_Verify(sh, *rest)


_KEY, _ASKS = test_otp_counter.TestCounterOfTheKey(), test_otp_counter.TestWhatTheKeyAsksFor()


def _counting(test: Callable[..., None]) -> Callable[[Any], None]:
    def run(rs: Any) -> None:
        fixture = test_otp_counter.counting.__wrapped__(rs)  # type: ignore[attr-defined]
        try:
            test(rs, next(fixture))
        finally:
            fixture.close()

    return run


_TESTS: dict[str, Callable[[Any], None]] = {
    "one session": _counting(_KEY.test_each_password_has_a_new_counter),
    "two sessions": _counting(_KEY.test_two_sessions_have_one_counter),
    "mandatory": _ASKS.test_a_mandatory_counter_is_asked_for,
    **{
        f"{digits} digits": lambda rs, digits=digits: _ASKS.test_the_length_of_the_key_is_used(  # type: ignore[misc]
            rs, digits
        )
        for digits in (6, 7, 8)
    },
    "length of the call": _ASKS.test_the_length_of_the_call_goes_first,
    "verify": _ASKS.test_verify_without_a_counter,
}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _outcomes(fault: str) -> dict[str, str]:
    """The tests that do not pass, with what they say."""
    found = {}
    for name, test in _TESTS.items():
        module = _Counting(fault)
        try:
            test(session(module))
        except pytest.skip.Exception as end:
            found[name] = f"skip: {end}"
        except pytest.xfail.Exception as end:  # before its base class
            found[name] = f"xfail: {end}"
        except pytest.fail.Exception as end:
            found[name] = f"{classification.get_records()[-1].reason}: {end}"
        assert not module.objects, name
    return found


@pytest.mark.parametrize(
    "fault",
    ["", "increments first", "leaves some out", "verifies", "ignores ours", "wants a data pointer"],
)
def test_a_correct_module_passes(fault: str) -> None:
    compliance.clear_notes()
    assert _outcomes(fault) == {}
    said = [each.description for each in compliance.get_notes()]
    assert any("some are lost" in text for text in said) == (fault == "leaves some out")
    assert any("without CK_OTP_COUNTER" in text for text in said) == (
        fault in ("verifies", "ignores ours")
    )


_AGAIN = "wrong_result: CKM_HOTP: {} the same one-time password came again, for the counters"


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        (
            "same again",
            {
                "one session": _AGAIN.format("in one session"),
                "two sessions": _AGAIN.format("in two sessions"),
            },
        ),
        ("reads at the start", {"two sessions": _AGAIN.format("in two sessions")}),
        (
            "goes back",
            {"one session": "wrong_result: CKM_HOTP: in one session the counters of the passwords"},
        ),
        (
            "shows the old one",
            {"one session": "self_contradiction: CKA_OTP_COUNTER is 0000000000000000 after"},
        ),
        (
            "wrong value",
            {
                "one session": "wrong_result: CKM_HOTP: in one session C_Sign gave",
                "two sessions": "wrong_result: CKM_HOTP: in two sessions C_Sign gave",
                **dict.fromkeys(
                    ("6 digits", "7 digits", "8 digits", "length of the call"), "wrong_result: "
                ),
            },
        ),
        ("forgets the need", {"mandatory": "xfail: a HOTP key with a mandatory counter"}),
        ("poor code", {"mandatory": "xfail: a HOTP key with a mandatory counter"}),
        ("one length", dict.fromkeys(("7 digits", "8 digits"), "wrong_result: ")),
        ("ignores the length", {"length of the call": "wrong_result: "}),
        ("accepts all", {"verify": "accepted_invalid: "}),
    ],
)
def test_a_fault_is_found(fault: str, expected: dict[str, str]) -> None:
    found = _outcomes(fault)
    assert found.keys() == expected.keys(), found
    for name, begin in expected.items():
        assert found[name].startswith(begin), found[name]


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        (
            "no counter",
            {
                **dict.fromkeys(
                    ("one session", "two sessions"), "skip: the HOTP keys of this token want"
                ),
                "mandatory": "skip: the token takes no HOTP key with CKA_OTP_COUNTER_REQUIREMENT",
            },
        ),
        ("takes no length", {"length of the call": "skip: the token does not take CK_OTP_OUTPUT"}),
        (
            "begins elsewhere",
            {
                **dict.fromkeys(
                    ("one session", "two sessions"), "skip: the token did not take the counter 0"
                ),
                "mandatory": "skip: the token takes no HOTP key with CKA_OTP_COUNTER_REQUIREMENT",
            },
        ),
    ],
)
def test_what_a_token_need_not_have_is_a_skip(fault: str, expected: dict[str, str]) -> None:
    found = _outcomes(fault)
    assert found.keys() == expected.keys(), found
    for name, begin in expected.items():
        assert found[name].startswith(begin), found[name]


def test_a_key_that_needs_no_counter_and_refuses_without_one_is_told() -> None:
    from pkcs11_check.raw.rv import CkrAssertionError

    with pytest.raises(CkrAssertionError) as caught:
        _TESTS["one session"](session(_Counting("refuses")))
    assert (caught.value.rv, caught.value.operation) == (_PARAMETER, "C_SignInit")


def test_the_host_has_the_table_of_rfc_4226() -> None:
    """Appendix D, and no value of the first counters comes twice."""
    table = "755224 287082 359152 969429 338314 254676 287922 162583 399871 520489"
    assert [_hotp.rfc4226(counter, 6).decode() for counter in range(10)] == table.split()
    for digits in (6, 7, 8):
        values = [_hotp.rfc4226(counter, digits) for counter in range(_hotp.DISTINCT)]
        assert _hotp.counters_of(values) == list(range(_hotp.DISTINCT))
