"""The tests of additional SP 800-108 keys find the faults of a module, and nothing else."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import known_state
from pkcs11_check.raw.types_std import (
    CK_PRF_DATA_PARAM,
    CK_SP800_108_BYTE_ARRAY,
    CK_SP800_108_DKM_LENGTH,
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_DES3,
    CKM_SP800_108_COUNTER_KDF,
    CKM_SP800_108_FEEDBACK_KDF,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import test_sp800_108_additional_keys as subject
from pkcs11_check.testcases._sp800_108_keys import KDFS
from tests._scripted_objects import (
    Attributes,
    KeyMakingStore,
    parse,
    session,
    sp800_108_parameters,
    through_the_call_layer,
    ulong,
)
from tests.test_unnamed_refusals import outcome


def _number(value: bytes) -> int:
    return int.from_bytes(value, "little")


class _Kdf(KeyMakingStore):
    """SP 800-108 with HMAC-SHA-256, written apart from the testcase module."""

    def _length(self, key: Attributes) -> int:
        """The bytes of the key, or 0 for a template that is wrong."""
        kind = _number(key[int(CKA_KEY_TYPE)])
        asked = _number(key.get(int(CKA_VALUE_LEN), b""))
        if key[int(CKA_CLASS)] != ulong(CKO_SECRET_KEY):
            return 0
        if kind == CKK_DES3:
            return 24 if asked in (0, 24) else 0
        return asked if kind != CKK_AES or asked in (16, 24, 32) else 0

    def _stream(self, mechanism: int, params: Any, base: bytes, bits: int, size: int) -> bytes:
        fields = ctypes.cast(params.pDataParams, ctypes.POINTER(CK_PRF_DATA_PARAM))
        fixed = b""
        for each in fields[: params.ulNumberOfDataParams]:
            if each.type == CK_SP800_108_BYTE_ARRAY:
                fixed += ctypes.string_at(each.pValue, each.ulValueLen)
            elif each.type == CK_SP800_108_DKM_LENGTH:
                fixed += bits.to_bytes(4, "big")

        def prf(data: bytes) -> bytes:
            return hmac.new(base, data, hashlib.sha256).digest()

        out, last = b"", b"" if mechanism == CKM_SP800_108_FEEDBACK_KDF else fixed
        for number in range(1, size // 32 + 2):
            if mechanism == CKM_SP800_108_COUNTER_KDF:
                out += prf(number.to_bytes(4, "big") + fixed)
            elif mechanism == CKM_SP800_108_FEEDBACK_KDF:
                last = prf(last + fixed)
                out += last
            else:
                last = prf(last)
                out += prf(last + fixed)
        return out

    def _refusal(self, keys: list[Attributes]) -> int:
        """Why the module makes none of the keys, for the faults that refuse right requests."""
        des3 = [each for each in keys if each[int(CKA_KEY_TYPE)] == ulong(CKK_DES3)]
        if self.fault == "no_des3" and des3:
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        if self.fault == "wants_length" and any(int(CKA_VALUE_LEN) not in each for each in des3):
            return int(CKR_TEMPLATE_INCOMPLETE)
        most = {"no_additional": 1, "one_additional": 2}.get(self.fault, len(keys))
        return int(CKR_MECHANISM_PARAM_INVALID if len(keys) > most else CKR_OK)

    def C_DeriveKey(self, *args: Any) -> int:  # noqa: N802
        mechanism = args[1]._obj
        number = int(mechanism.mechanism)
        params, more = sp800_108_parameters(mechanism)
        keys = [parse(*args[3:5]), *(attributes for attributes, _ in more)]
        outs = [args[5], *(out for _, out in more)]
        if (rv := self._refusal(keys)) != CKR_OK:
            return rv
        lengths = [self._length(each) for each in keys]
        if 0 in lengths and not (self.fault == "accepts_wrong" and len(keys) > 1):
            return self._refuse_template(keys, outs, lengths.index(0))
        counted = [
            0 if self.fault == "type_not_counted" and int(CKA_VALUE_LEN) not in key else length
            for key, length in zip(keys, lengths, strict=True)
        ]
        step = 1 if self.fault == "contiguous" else 32
        base = self.objects[args[2]][int(CKA_VALUE)]
        stream = self._stream(number, params, base, 8 * sum(counted), 32 * len(keys) + sum(lengths))
        start = 0
        for key, out, length, used in zip(keys, outs, lengths, counted, strict=True):
            value = stream[start:][: length or 5]
            if self.fault == "sets_parity" and key[int(CKA_KEY_TYPE)] == ulong(CKK_DES3):
                value = bytes(b ^ (b.bit_count() % 2 == 0) for b in value)
            if self.fault != "same_start":
                start += -(-used // step) * step
            self.add(key | {int(CKA_VALUE): value}, out, "C_DeriveKey")
        if self.fault == "no_handle" and len(outs) > 1:
            outs[1]._obj.value = subject.NOT_SET
        return int(CKR_OK)

    def _refuse_template(self, keys: list[Attributes], outs: list[Any], wrong: int) -> int:
        if wrong:
            if self.fault == "keeps_keys":
                self.add(keys[1], outs[1], "C_DeriveKey")
            marked = range(1, len(outs)) if self.fault == "marks_all" else [wrong]
            for each in marked if self.fault != "marks_none" else []:
                outs[each]._obj.value = 0
        unclear = self.fault == "general_error" and wrong
        return int(CKR_GENERAL_ERROR if unclear else CKR_KEY_SIZE_RANGE)

    def readable(self, attributes: Attributes) -> bool:
        return self.fault != "hides_values" and attributes.get(int(CKA_SENSITIVE)) != b"\1"


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    for forget in (known_state.forget_everything, C.clear, compliance.clear_notes):
        forget()
    yield
    for forget in (known_state.forget_everything, C.clear, compliance.clear_notes):
        forget()


def _ended(fault: str, test: Any, *args: Any) -> str:
    module = _Kdf(fault)
    result = outcome(lambda: test(session(through_the_call_layer(module)), *args))
    left = [each for each in module.objects.values() if int(CKA_LABEL) in each]
    assert not left, "the test leaves keys"
    return result


@pytest.mark.parametrize("name", KDFS)
@pytest.mark.parametrize("dkm_length", [True, False])
@pytest.mark.parametrize(
    ("fault", "three_keys", "first_of_48_bytes", "length_from_the_type"),
    [
        ("", "pass", "pass", "pass"),
        ("sets_parity", "pass", "pass", "pass"),
        ("type_not_counted", "pass", "pass", "fail"),
        ("contiguous", "fail", "fail", "fail"),
        ("same_start", "fail", "fail", "fail"),
        ("no_handle", "fail", "fail", "fail"),
        ("one_additional", "xfail", "pass", "xfail"),
        ("wants_length", "pass", "pass", "xfail"),
        ("no_des3", "pass", "pass", "skip"),
        ("no_additional", "skip", "skip", "skip"),
        ("hides_values", "skip", "skip", "skip"),
    ],
)
def test_values(
    name: str,
    dkm_length: bool,
    fault: str,
    three_keys: str,
    first_of_48_bytes: str,
    length_from_the_type: str,
) -> None:
    test = subject.test_value_of_each_key
    expected = {
        "three_keys": three_keys,
        "first_of_48_bytes": first_of_48_bytes,
        "length_from_the_type": length_from_the_type,
    }
    assert {each: _ended(fault, test, name, each, dkm_length) for each in expected} == expected


@pytest.mark.parametrize("name", KDFS)
@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        ("", "pass"),
        ("contiguous", "fail"),
        ("same_start", "fail"),
        ("one_additional", "skip"),
        ("hides_values", "skip"),
    ],
)
def test_one_long_key(name: str, fault: str, expected: str) -> None:
    assert _ended(fault, subject.test_same_bytes_as_one_long_key, name) == expected


@pytest.mark.parametrize("name", KDFS)
@pytest.mark.parametrize(
    ("fault", "expected", "reason"),
    [
        ("", "pass", ""),
        ("marks_all", "pass", ""),
        ("marks_none", "fail", "wrong_result"),
        ("keeps_keys", "fail", "self_contradiction"),
        ("accepts_wrong", "fail", "accepted_invalid"),
        ("general_error", "xfail", "nonspec_reject"),
        ("one_additional", "xfail", "not_operational"),
        ("no_additional", "skip", ""),
    ],
)
def test_wrong_template(name: str, fault: str, expected: str, reason: str) -> None:
    assert _ended(fault, subject.test_one_wrong_template, name) == expected
    assert not reason or reason in {each.reason for each in C.get_records()}
