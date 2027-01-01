"""No secret key has the wrong type for a derivation that the standard bases on any of them."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.testcases import _derivation_refusals, test_mech_negative, test_misc_kdf
from pkcs11_check.testcases._key_type_contracts import DERIVES_FROM_ANY_SECRET_KEY
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY, get_config
from tests._scripted_objects import ObjectStore, parse, session, ulong

VALUE, KEY_TYPE = int(ck.CKA_VALUE), int(ck.CKA_KEY_TYPE)
AES = int(ck.CKK_AES)
_OF_A_HASH = re.compile(r"^CKM_(MD\d|SHA|SHAKE|BLAKE2B).*_KEY_(DERIVATION|DERIVE)$")


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Module(ObjectStore):
    """Derives with SHA-256, or by concatenation, from every key that it has."""

    from_type = b""

    def C_DeriveKey(  # noqa: N802
        self, session: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        self.from_type = self.objects[base][KEY_TYPE]
        private = self.from_type == ulong(int(ck.CKK_EC))
        if self.fault == "refuses" or (self.fault == "refuses private keys" and private):
            return int(ck.CKR_KEY_TYPE_INCONSISTENT)
        value = self.objects[base].get(VALUE, bytes(32))  # a generated key has none here
        parameter = mechanism._obj
        if parameter.mechanism == ck.CKM_CONCATENATE_BASE_AND_KEY:
            second = ck.CK_ULONG.from_address(parameter.pParameter).value
            made = value + self.objects[second][VALUE]
        else:
            made = hashlib.sha256(value).digest()
        if self.fault == "wrong":
            made = made[:-1] + bytes([made[-1] ^ 1])
        return self.add(parse(template, count) | {VALUE: made}, out, "C_DeriveKey")


def _derive(fault: str = "", name: str = "CKM_SHA256_KEY_DERIVATION") -> _Module:
    module = _Module(fault)
    test_misc_kdf.TestDeriveFromAesKey().test_value(session(module), name)
    return module


@pytest.mark.parametrize("name", ["CKM_SHA256_KEY_DERIVATION", "CKM_CONCATENATE_BASE_AND_KEY"])
def test_the_right_value_passes(name: str) -> None:
    module = _derive(name=name)
    assert module.from_type == ulong(AES) and not module.objects
    assert not C.get_records()


def test_a_wrong_value_is_a_critical_failure() -> None:
    with pytest.raises(pytest.fail.Exception):
        _derive("wrong")
    (record,) = C.get_records()
    assert (record.reason, record.severity) == ("wrong_result", "CRITICAL")
    assert record.mechanism == "CKM_SHA256_KEY_DERIVATION"


def test_a_refused_aes_key_is_an_expected_failure() -> None:
    with pytest.raises(pytest.xfail.Exception, match="CKR_KEY_TYPE_INCONSISTENT.*any secret key"):
        _derive("refuses")


def test_every_hash_based_derivation_takes_any_key() -> None:
    of_a_hash = {
        int(mechanism) for mechanism in MECHANISM_REGISTRY if _OF_A_HASH.match(ckm_name(mechanism))
    }
    assert of_a_hash and of_a_hash <= DERIVES_FROM_ANY_SECRET_KEY


def test_every_result_that_the_host_can_compute_is_compared() -> None:
    not_on_the_host = {int(ck.CKM_MD2_KEY_DERIVATION), int(ck.CKM_SHA512_T_KEY_DERIVATION)}
    compared = set(test_misc_kdf._FROM_ANY_KEY.values())
    assert compared == DERIVES_FROM_ANY_SECRET_KEY - not_on_the_host


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("CKM_CONCATENATE_BASE_AND_KEY", "01020304"),
        ("CKM_CONCATENATE_DATA_AND_BASE", "03040102"),
        ("CKM_XOR_BASE_AND_DATA", "0206"),
        ("CKM_MD5_KEY_DERIVATION", "0cb988d042a7f28dd5fe2b55b3f5ac7a"),
    ],
)
def test_the_host_computes_the_value(name: str, expected: str) -> None:
    assert test_misc_kdf._derived_on_the_host(name, b"\1\2", b"\3\4").hex() == expected


def _wrong_type(mechanism: int, fault: str = "") -> _Module:
    entry = MechEntry(
        mech_id=int(mechanism),
        mech_name=ckm_name(int(mechanism)).removeprefix("CKM_"),
        flags=int(ck.CKF_DERIVE),
        min_key_size=0,
        max_key_size=0,
        config=get_config(int(mechanism)),
    )
    module = _Module(fault)
    test_mech_negative.TestWrongKeyType().test_registry_derive_wrong_key_type(
        session(module), entry
    )
    return module


@pytest.mark.parametrize(
    "mechanism", [ck.CKM_XOR_BASE_AND_DATA, ck.CKM_SHA256_KEY_DERIVATION, ck.CKM_HKDF_DERIVE]
)
def test_an_ec_private_key_is_the_wrong_one_for_these(
    monkeypatch: pytest.MonkeyPatch, mechanism: int
) -> None:
    """A private key is no secret key, whichever of those they take."""

    def pair(rs: Any, **_kwargs: Any) -> tuple[int, int]:
        for handle in (1, 2):
            rs.raw.objects[handle] = {KEY_TYPE: ulong(int(ck.CKK_EC)), VALUE: bytes(32)}
        return 1, 2

    monkeypatch.setattr(_derivation_refusals, "gen_nist_keypair_or_xfail", pair)
    with pytest.raises(pytest.fail.Exception, match="wrong key type"):
        _wrong_type(mechanism)
    assert C.get_records()[-1].reason == "accepted_invalid"
    module = _wrong_type(mechanism, "refuses private keys")
    assert not module.objects


def test_a_wrong_type_is_still_a_failure_for_others() -> None:
    with pytest.raises(pytest.fail.Exception, match="wrong key type"):
        _wrong_type(ck.CKM_DES3_ECB_ENCRYPT_DATA)
