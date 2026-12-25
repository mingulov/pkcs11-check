"""A generated key of which some bytes never change is a failure, whatever the module."""

from __future__ import annotations

import random
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import mechanism_helpers, test_mech_keygen
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config
from tests._scripted_objects import ObjectStore, parse, session

VENDOR = 0x80000105
VALUE, VALUE_LEN = int(ck.CKA_VALUE), int(ck.CKA_VALUE_LEN)
AES, DES3, TLS = ck.CKM_AES_KEY_GEN, ck.CKM_DES3_KEY_GEN, ck.CKM_TLS_PRE_MASTER_KEY_GEN


class _Generator(ObjectStore):
    """Generates keys; ``known`` are the positions that it forgets to fill."""

    def __init__(self, known: range = range(0), refuse: tuple[int, int] = (0, 0)) -> None:
        super().__init__()
        self.random = random.Random(1)
        self.known, self.made, self.most_alive = known, 0, 0
        self.refuse_from, self.code = refuse

    def C_GenerateKey(  # noqa: N802
        self, session: int, mechanism: Any, template: Any, count: int, out: Any
    ) -> int:
        self.made += 1
        if self.code and self.made >= self.refuse_from:
            return self.code
        attributes = parse(template, count)
        length = int.from_bytes(attributes.get(VALUE_LEN, b""), "little") or 24
        value = bytearray(self.random.randbytes(length))
        if mechanism._obj.mechanism == TLS:
            value[:2] = b"\3\3"
        if mechanism._obj.mechanism == DES3:  # odd parity
            value = bytearray(b & 0xFE | (bin(b >> 1).count("1") + 1) % 2 for b in value)
        for position in self.known:
            value[position] = 0xA0 + position
        attributes[VALUE] = bytes(value)
        code = self.add(attributes, out, "C_GenerateKey")
        self.most_alive = max(self.most_alive, len(self.objects))
        return code


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(mechanism_helpers, "_skip_if_keygen_mechanism_absent", lambda *_a: None)
    C.clear()
    yield
    C.clear()


def _check(module: ObjectStore, mechanism: int = AES) -> None:
    entry = MechEntry(
        mech_id=int(mechanism),
        mech_name=ckm_name(int(mechanism)).removeprefix("CKM_"),
        flags=int(ck.CKF_GENERATE),
        min_key_size=0,
        max_key_size=0,
        config=get_config(int(mechanism)),
    )
    test_mech_keygen.TestGeneratedKeyBytes().test_every_byte_is_generated(session(module), entry)


@pytest.mark.parametrize("mechanism", [AES, DES3, TLS])
def test_random_keys_pass(mechanism: int) -> None:
    module = _Generator()
    _check(module, mechanism)
    assert (module.made, module.most_alive, len(module.objects)) == (8, 1, 0)
    assert not C.get_records()


@pytest.mark.parametrize(
    ("mechanism", "known", "text"),
    [
        (AES, range(4, 16), "12 of the 16 bytes are the same in all 8 generated keys: bytes 4-15"),
        (AES, range(7, 8), "1 of the 16 bytes are the same in all 8 generated keys: byte 7"),
        (AES, range(0, 16), "bytes 0-15"),
        (DES3, range(16, 24), "bytes 16-23, counted from 0 (without the parity bits)"),
        (TLS, range(40, 48), "bytes 40-47"),
    ],
)
def test_bytes_that_never_change_are_named(mechanism: int, known: range, text: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _check(_Generator(known), mechanism)
    (record,) = C.get_records()
    assert (record.reason, record.severity, record.operation) == (
        "wrong_result",
        "CRITICAL",
        "C_GenerateKey",
    )
    assert text in str(record.summary)


def test_the_ranges_name_every_position() -> None:
    assert test_mech_keygen._as_ranges([0, 1, 2, 5, 9, 10]) == "0-2, 5, 9-10"
    assert test_mech_keygen._constant_bytes([b"abcd", b"xbcy"]) == [1, 2]
    assert test_mech_keygen._constant_bytes([b"\2\4", b"\3\5"], parity=True) == [0, 1]


def test_a_value_that_is_not_shown_is_a_skip_after_one_key() -> None:
    module = _Generator()
    module.readable = lambda _attributes: False  # type: ignore[method-assign]
    with pytest.raises(pytest.skip.Exception, match="not shown.*CKR_ATTRIBUTE_SENSITIVE.*not ch"):
        _check(module)
    assert module.made == 1 and not module.objects
    assert [record.outcome for record in C.get_records()] == ["pass"]


@pytest.mark.parametrize(
    ("code", "raised"),
    [
        (int(ck.CKR_TEMPLATE_INCONSISTENT), pytest.skip.Exception),
        (VENDOR, pytest.xfail.Exception),
        (int(ck.CKR_DEVICE_ERROR), pytest.xfail.Exception),
        (0x1234, pytest.fail.Exception),
    ],
)
def test_a_refused_readable_key(code: int, raised: Any) -> None:
    with pytest.raises(raised, match="0x|CKR_"):
        _check(_Generator(refuse=(1, code)))


def test_a_refusal_after_the_first_key_is_no_skip() -> None:
    with pytest.raises(CkrAssertionError, match="CKR_TEMPLATE_INCONSISTENT"):
        _check(_Generator(refuse=(3, int(ck.CKR_TEMPLATE_INCONSISTENT))))


@pytest.mark.parametrize(
    ("code", "raised"),
    [
        (int(ck.CKR_ATTRIBUTE_VALUE_INVALID), pytest.xfail.Exception),
        (VENDOR, pytest.xfail.Exception),
        (0x1234, CkrAssertionError),
    ],
)
def test_a_value_that_gives_an_error(code: int, raised: Any) -> None:
    module = _Generator()
    module.C_GetAttributeValue = lambda *_args: code  # type: ignore[method-assign]
    with pytest.raises(raised):
        _check(module)
    assert module.made == 1 and not module.objects


@pytest.mark.parametrize("mechanism", [ck.CKM_PKCS5_PBKD2, ck.CKM_RSA_PKCS_KEY_PAIR_GEN])
def test_keys_that_are_not_random_are_not_compared(mechanism: int) -> None:
    module = _Generator()
    with pytest.raises(pytest.skip.Exception):
        _check(module, mechanism)
    assert not module.made
