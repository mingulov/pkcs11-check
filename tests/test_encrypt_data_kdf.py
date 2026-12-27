"""The value of a key derived by encryption of data: wrong ones fail, unusual modules do not."""

from __future__ import annotations

from collections.abc import Iterator
from ctypes import string_at
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_encrypt_data_kdf as kdf
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from tests._scripted_objects import ObjectStore, parse, session, ulong

VALUE = int(ck.CKA_VALUE)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Module(ObjectStore):
    """Answers with the published ciphertext if key, data, IV and lengths are the right ones."""

    def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if self.fault == "no import":
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().C_CreateObject(session, template, count, out)

    def C_DeriveKey(  # noqa: N802
        self, session: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        if self.fault == "refuses":
            return int(ck.CKR_MECHANISM_INVALID)
        given = mechanism._obj
        (case,) = (c for c in kdf._CASES.values() if c.mechanism == given.mechanism)
        wanted = parse(template, count)
        assert self.objects[base][VALUE] == case.key
        assert wanted[int(ck.CKA_VALUE_LEN)] == ulong(len(case.data))
        if case.params is None:
            data = ck.CK_KEY_DERIVATION_STRING_DATA.from_address(given.pParameter)
            assert string_at(data.pData, data.ulLen) == case.data
        else:
            data = case.params.from_address(given.pParameter)
            assert bytes(data.iv) == case.iv
            assert string_at(data.pData, data.length) == case.data
        made = case.expected
        if self.fault == "gives the data":
            made = case.data
        if self.fault == "short":
            made = made[:8]
        if self.fault == "sensitive":
            wanted[int(ck.CKA_SENSITIVE)] = b"\1"
        return self.add(wanted | {VALUE: made}, out, "C_DeriveKey")


def _derive(name: str, fault: str = "") -> None:
    module = _Module(fault)
    try:
        kdf.test_the_derived_key_is_the_ciphertext(session(module), name)
    finally:
        assert not module.objects


@pytest.mark.parametrize("name", kdf._CASES)
def test_the_ciphertext_passes(name: str) -> None:
    _derive(name)
    assert not C.get_records()


@pytest.mark.parametrize(("fault", "kind"), [("gives the data", "crypto"), ("short", "metadata")])
@pytest.mark.parametrize("name", ["DES_ECB_ENCRYPT_DATA", "ARIA_CBC_ENCRYPT_DATA"])
def test_another_value_fails(name: str, fault: str, kind: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _derive(name, fault)
    (record,) = C.get_records()
    assert (record.reason, record.kind) == ("wrong_result", kind)


@pytest.mark.parametrize("fault", ["refuses", "no import"])
def test_a_refusal_is_left_to_the_common_rule(fault: str) -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _derive("SEED_ECB_ENCRYPT_DATA", fault)
    refused = caught.value
    assert is_clean_refusal(refused) or refused.rv == ck.CKR_MECHANISM_INVALID
    assert not C.get_records()


def test_a_value_that_cannot_be_read_is_on_record_and_no_failure() -> None:
    _derive("CAMELLIA_CBC_ENCRYPT_DATA", "sensitive")
    (record,) = C.get_records()
    assert record.reason == "not_operational"


def test_the_cases_are_all_that_no_other_file_compares() -> None:
    """Every CKM_*_ENCRYPT_DATA of the standard is compared somewhere."""
    elsewhere = {"AES_ECB", "AES_CBC", "DES_CBC", "DES3_CBC"}  # test_aes_kdf.py, test_des_kdf.py
    known = {
        name.removeprefix("CKM_")
        for name in vars(ck)
        if name.startswith("CKM_") and name.endswith(("ECB_ENCRYPT_DATA", "CBC_ENCRYPT_DATA"))
    }
    assert known == set(kdf._CASES) | {f"{name}_ENCRYPT_DATA" for name in elsewhere}


class _Checks(ObjectStore):
    """Derives as many bytes as the data gives, unless a fault says otherwise."""

    refusal = int(ck.CKR_DATA_LEN_RANGE)

    def C_DeriveKey(  # noqa: N802
        self, session: int, _mech: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        wanted = parse(template, count)
        if self.fault == "refuses":
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        if wanted[int(ck.CKA_VALUE_LEN)] != ulong(16) and self.fault != "takes all":
            return self.refusal
        return self.add(wanted | {VALUE: bytes(16)}, out, "C_DeriveKey")


def _too_short(name: str, fault: str = "", refusal: int = int(ck.CKR_DATA_LEN_RANGE)) -> None:
    module = _Checks(fault)
    module.refusal = refusal
    try:
        kdf.test_data_too_short_for_the_key(session(module), name)
    finally:
        assert not module.objects


@pytest.mark.parametrize("name", kdf._TOO_SHORT)
def test_too_little_data_must_be_refused(name: str) -> None:
    _too_short(name)
    assert not C.get_records()
    with pytest.raises(pytest.fail.Exception, match="32 bytes"):
        _too_short(name, "takes all")
    assert C.get_records()[-1].reason == "accepted_invalid"


def test_another_code_for_too_little_data_is_a_deviation() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _too_short("AES_ECB_ENCRYPT_DATA", refusal=int(ck.CKR_TEMPLATE_INCONSISTENT))
    assert C.get_records()[-1].reason == "nonspec_reject"


def test_a_module_that_derives_nothing_is_not_right() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _too_short("AES_ECB_ENCRYPT_DATA", "refuses")
    assert C.get_records()[-1].reason == "not_operational"
