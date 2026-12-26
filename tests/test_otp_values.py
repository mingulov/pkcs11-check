"""One-time passwords from C_Sign and in C_Verify, with faulty and with odd correct modules."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from collections.abc import Iterator
from ctypes import addressof, sizeof, string_at
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_otp
from tests._scripted_objects import ObjectStore, session, ulong

VALUE, REQUIREMENT = int(ck.CKA_VALUE), int(ck.CKA_OTP_COUNTER_REQUIREMENT)
LENGTH = int(ck.CKA_OTP_LENGTH)
OTP_ATTRIBUTES = {
    REQUIREMENT,
    int(ck.CKA_OTP_COUNTER),
    int(ck.CKA_OTP_FORMAT),
    int(ck.CKA_OTP_LENGTH),
}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _hotp(key: bytes, counter: int, digits: int = 6) -> bytes:
    """RFC 4226, section 5.3."""
    mac = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    at = mac[-1] & 15
    number = (int.from_bytes(mac[at : at + 4], "big") & 0x7FFFFFFF) % 10**digits
    return str(number).zfill(digits).encode()


class _Module(ObjectStore):
    """CKM_HOTP with real values. ``fault`` changes one thing, also harmless ones."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.key, self.counter, self.own = b"", 0, 0
        self.digits = 8 if fault == "8 digits" else 6
        self.elsewhere = ctypes.create_string_buffer(256)

    def C_GetMechanismInfo(self, slot: int, mechanism: int, info: Any) -> int:  # noqa: N802
        info._obj.ulMinKeySize, info._obj.ulMaxKeySize = 20, 64
        return int(ck.CKR_OK)

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        if self.fault == "no attributes" and attributes.keys() & OTP_ATTRIBUTES:
            return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
        if self.fault in ("8 digits", "no length") and LENGTH in attributes:
            if attributes[LENGTH] != ulong(8 if self.fault == "8 digits" else 9):
                return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        if self.fault == "sets the counter" and REQUIREMENT in attributes:
            return int(ck.CKR_ATTRIBUTE_READ_ONLY)
        if self.fault == "own counter":
            if REQUIREMENT in attributes:
                return int(ck.CKR_ATTRIBUTE_READ_ONLY)
            attributes = attributes | {REQUIREMENT: ulong(ck.CK_OTP_PARAM_IGNORED)}
        return super().add({VALUE: b"generated key bytes!", **attributes}, out, operation)

    def _start(self, mechanism: Any, key: int) -> int:
        given = ck.CK_OTP_PARAMS.from_address(mechanism._obj.pParameter)
        entry = ck.CK_OTP_PARAM.from_address(given.pParams)
        assert (given.ulCount, entry.type) == (1, ck.CK_OTP_COUNTER)
        self.key = self.objects[key][VALUE]
        self.counter = int.from_bytes(string_at(entry.pValue, entry.ulValueLen), "big")
        if self.fault == "own counter":
            self.counter = self.own
        return int(ck.CKR_OK)

    def C_SignInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._start(mechanism, key)

    def C_VerifyInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._start(mechanism, key)

    def _refused(self, data: Any, size: int) -> bool:
        assert size == 0
        return self.fault == "wants a data pointer" and data is None

    def C_Sign(  # noqa: N802
        self, session: int, data: Any, size: int, out: Any, length: Any
    ) -> int:
        fault, count = self.fault, 3 if self.fault == "tells more" else 1
        head, entry = sizeof(ck.CK_OTP_SIGNATURE_INFO), sizeof(ck.CK_OTP_PARAM)
        otp = _hotp(self.key, 0 if fault == "one value" else self.counter, self.digits)
        if fault == "wrong value":
            otp = otp[::-1]
        whole = head + count * entry + 16
        if out is None:
            length._obj.value = whole
            return int(ck.CKR_OK)
        if self._refused(data, size):
            return int(ck.CKR_ARGUMENTS_BAD)
        self.own += 1
        if fault == "bare digits":
            ctypes.memmove(out, otp, 6)
            length._obj.value = 6
            return int(ck.CKR_OK)
        base = addressof(out)
        array, value = base + head, base + head + count * entry
        if fault == "value first":
            array, value = base + head + 8, base + head
        if fault == "array elsewhere":
            array = addressof(self.elsewhere)
        if fault == "value elsewhere":
            value = addressof(self.elsewhere)
        ctypes.memmove(value, otp, len(otp))
        info = ck.CK_OTP_SIGNATURE_INFO.from_address(base)
        info.pParams, info.ulCount = array, 1000 if fault == "too many" else count
        entries = (ck.CK_OTP_PARAM * count).from_address(array)
        entries[count - 1].type = ck.CK_OTP_TIME if fault == "no value" else ck.CK_OTP_VALUE
        entries[count - 1].pValue = value
        entries[count - 1].ulValueLen = 600 if fault == "too long" else len(otp)
        if fault == "null value":
            entries[0].pValue = None
        for index in range(count - 1):  # for information, and without a value
            entries[index].type, entries[index].pValue = ck.CK_OTP_TIME, None
            entries[index].ulValueLen = 0
        length._obj.value = value + 6 - base if fault == "asks for more" else whole
        return int(ck.CKR_OK)

    def C_Verify(  # noqa: N802
        self, session: int, data: Any, size: int, otp: Any, length: int
    ) -> int:
        if self._refused(data, size):
            return int(ck.CKR_ARGUMENTS_BAD)
        ahead = 9 if self.fault == "looks ahead" else 1
        given = string_at(otp, length)
        steps = range(self.counter, self.counter + ahead)
        right = given in {_hotp(self.key, step, self.digits) for step in steps}
        if self.fault in ("next", "new pin"):
            return int(ck.CKR_NEXT_OTP if self.fault == "next" else ck.CKR_NEW_PIN_MODE)
        if self.fault == "accepts all" or (right and self.fault != "refuses all"):
            return int(ck.CKR_OK)
        return int(ck.CKR_SIGNATURE_INVALID)


GENERATED, DIFFER, SIGN, VERIFY = (
    "test_hotp_generate_otp",
    "test_hotp_two_otps_differ",
    "test_hotp_sign_gives_the_values_of_rfc_4226",
    "test_hotp_verify_takes_the_value_of_rfc_4226",
)


def _run(test: str, fault: str = "") -> None:
    module = _Module(fault)
    try:
        getattr(test_otp.TestHOTP(), test)(session(module))
    finally:
        assert not module.objects


@pytest.mark.parametrize(
    "fault", ["", "value first", "tells more", "asks for more", "looks ahead", "next"]
)
@pytest.mark.parametrize("test", [GENERATED, DIFFER, SIGN, VERIFY])
def test_a_correct_module_passes(test: str, fault: str) -> None:
    _run(test, fault)
    assert not C.get_records()


@pytest.mark.parametrize("fault", ["array elsewhere", "value elsewhere", "too many", "too long"])
@pytest.mark.parametrize("test", [GENERATED, DIFFER, SIGN])
def test_a_pointer_out_of_the_buffer_is_a_failure_of_its_own(test: str, fault: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="leads out of the buffer"):
        _run(test, fault)
    (record,) = C.get_records()
    assert (record.reason, record.severity) == ("self_contradiction", "HIGH")


@pytest.mark.parametrize(
    ("fault", "says"),
    [
        ("bare digits", "C_Sign returned 6 bytes"),
        ("no value", "returned 0 parameters CK_OTP_VALUE"),
        ("null value", "leads out of the buffer"),
    ],
)
def test_an_output_without_the_password_in_it_fails(fault: str, says: str) -> None:
    with pytest.raises(pytest.fail.Exception, match=says):
        _run(GENERATED, fault)


@pytest.mark.parametrize(
    ("test", "fault", "reason", "operation"),
    [
        (SIGN, "wrong value", "wrong_result", "C_Sign"),
        (SIGN, "one value", "wrong_result", "C_Sign"),
        (DIFFER, "one value", "wrong_result", "C_Sign"),
        (GENERATED, "wrong value", "wrong_result", "C_Verify"),
        (GENERATED, "refuses all", "wrong_result", "C_Verify"),
        (VERIFY, "refuses all", "wrong_result", "C_Verify"),
        (VERIFY, "accepts all", "accepted_invalid", "C_Verify"),
        (GENERATED, "accepts all", "accepted_invalid", "C_Verify"),
    ],
)
def test_a_wrong_value_or_verdict_fails(test: str, fault: str, reason: str, operation: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(test, fault)
    (record,) = C.get_records()
    assert (record.reason, record.severity) == (reason, "CRITICAL")
    assert (record.operation, record.mechanism) == (operation, "CKM_HOTP")


@pytest.mark.parametrize("fault", ["next", "new pin"])
def test_a_token_that_wants_another_password_first_is_not_judged(fault: str) -> None:
    """CKR_NEXT_OTP and CKR_NEW_PIN_MODE are answers of the standard to a right value."""
    _run(VERIFY, fault)
    assert not C.get_records()


@pytest.mark.parametrize("test", [SIGN, VERIFY])
def test_a_key_that_takes_no_counter_attributes_is_judged_by_its_values(test: str) -> None:
    _run(test, "sets the counter")
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("not_operational", "C_CreateObject")
    assert "without CKA_OTP_COUNTER and" in str(record.summary)


@pytest.mark.parametrize("test", [GENERATED, DIFFER, SIGN, VERIFY])
def test_a_key_with_its_own_counter_is_not_judged_by_ours(test: str) -> None:
    """Its counter has moved on when C_Verify comes, so the same value is wrong by then."""
    if test != GENERATED:
        with pytest.raises(pytest.skip.Exception, match="ignores the counter"):
            _run(test, "own counter")
    else:
        _run(test, "own counter")
    assert not C.get_records()


@pytest.mark.parametrize("test", [GENERATED, DIFFER, SIGN, VERIFY])
def test_a_refused_null_pointer_is_on_record_once_and_the_values_are_judged(test: str) -> None:
    _run(test, "wants a data pointer")
    operations = {GENERATED: {"C_Sign", "C_Verify"}, VERIFY: {"C_Verify"}}.get(test, {"C_Sign"})
    records = C.get_records()
    assert sorted(record.operation or "" for record in records) == sorted(operations)
    assert {record.outcome for record in records} == {"xfail"}


@pytest.mark.parametrize("test", [SIGN, VERIFY])
def test_a_module_without_the_otp_attributes_is_judged_by_its_values(test: str) -> None:
    _run(test, "no attributes")
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("not_operational", "C_CreateObject")
    assert record.mechanism is None


@pytest.mark.parametrize("test", [SIGN, VERIFY])
def test_a_token_with_one_length_of_the_values_is_judged_by_them(test: str) -> None:
    _run(test, "8 digits")
    assert not C.get_records()
    _run(test, "no length")
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("not_operational", "C_CreateObject")


def test_the_vectors_are_what_the_host_computes() -> None:
    computed = [_hotp(test_otp._RFC4226_KEY, counter) for counter in (0, 1)]
    assert (
        computed == [number[-6:] for number in test_otp._RFC4226_NUMBERS] == [b"755224", b"287082"]
    )


@pytest.mark.parametrize("key_type", [ck.CKK_SECURID, ck.CKK_ACTI])
def test_the_other_mechanisms_get_the_same_checks(key_type: int) -> None:
    owner, test, mechanism = {
        int(ck.CKK_SECURID): (test_otp.TestSecurID, "test_securid_generate_otp", "CKM_SECURID"),
        int(ck.CKK_ACTI): (test_otp.TestACTI, "test_acti_generate_otp", "CKM_ACTI"),
    }[int(key_type)]

    class Clock(_Module):
        """Needs no counter, so an empty list of parameters is right."""

        def _start(self, mechanism: Any, key: int) -> int:
            self.key = self.objects[key][VALUE]
            return int(ck.CKR_OK)

    module = Clock()
    getattr(owner(), test)(session(module))
    assert not C.get_records()
    with pytest.raises(pytest.fail.Exception, match=f"{mechanism}: the pointer"):
        getattr(owner(), test)(session(Clock("value elsewhere")))
    C.clear()
    with pytest.raises(pytest.fail.Exception, match=f"{mechanism}.*accepted|{mechanism}"):
        getattr(owner(), test)(session(Clock("accepts all")))
