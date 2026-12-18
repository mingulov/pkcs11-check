"""Positive setup refusals, observed at three KAT entry points.

Python doubles only. No C call or cryptographic operation is available.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.testcases import (
    _import_negotiation,
    test_kat,
    test_mech_encrypt,
    test_mech_sign,
)
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import ENCRYPT_ROUNDTRIP, SIGN_VERIFY_ROUNDTRIP
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors


class _Refusal:
    def __init__(self, result: int | AssertionError) -> None:
        self.result = result
        self.calls = 0

    def C_CreateObject(self, sh: int, attributes: Any, n: int, out: Any) -> int:  # noqa: N802
        assert sh == 1 and n > 0
        self.calls += 1
        if isinstance(self.result, AssertionError):
            raise self.result
        return self.result


def _exercise(lane: str, raw: _Refusal, *, dedicated_fixture: bool = False) -> None:
    is_mac = lane == "mac"
    name = "SHA256_HMAC" if is_mac else "AES_ECB"
    flags = ck.CKF_SIGN | ck.CKF_VERIFY if is_mac else ck.CKF_ENCRYPT | ck.CKF_DECRYPT
    catalog = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={name: {"flags": int(flags)}})
    )
    (entry,) = catalog.filter_for_scenario(SIGN_VERIFY_ROUNDTRIP if is_mac else ENCRYPT_ROUNDTRIP)
    session = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda n: n == name)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(_import_negotiation, "_IMPORT_SHAPE_WINNERS", {})
        if is_mac:
            test_mech_sign.TestMechSignKAT().test_kat_vector(session, entry, None)
        elif lane == "generic":
            test_mech_encrypt.TestMechEncryptKAT().test_kat_vector(session, entry)
        else:
            assert lane == "dedicated"
            assert entry.config and entry.config.vector_file
            row = load_positive_vectors(entry.config.vector_file)[0]
            # Hold the first AES input identical between the two setup paths.
            vec = {field: row[field + "_hex"] for field in ("key", "plaintext", "ciphertext")}
            if dedicated_fixture:
                vec = test_kat.load_vectors("aes_ecb.json")[0]
            test_kat.TestAESECBKAT().test_aes_ecb_encrypt_kat(session, vec)


@pytest.mark.parametrize("lane", ["generic", "dedicated", "mac"])
@pytest.mark.parametrize(
    "rv",
    [ck.CKR_TEMPLATE_INCOMPLETE, ck.CKR_TEMPLATE_INCONSISTENT],
    ids=["incomplete", "inconsistent"],
)
def test_known_setup_issue(lane: str, rv: int) -> None:
    raw = _Refusal(rv)
    classification.clear()
    try:
        try:
            _exercise(lane, raw)
        except CkrAssertionError as exc:
            assert int(exc.rv) == int(rv)
            pytest.fail(f"known import refusal left unclassified: {ckr_name(rv)}")
        except pytest.xfail.Exception:
            records = classification.get_records()
            if lane == "generic":
                assert [(rec.source, rec.vector_id) for rec in records] == [
                    ("aes_ecb.json", row["id"]) for row in load_positive_vectors("aes_ecb.json")
                ]
                assert all(rec.operation == "C_CreateObject" for rec in records)
            else:
                assert len(records) == 1
            for rec in records:
                assert rec.outcome == "xfail" and rec.reason == "not_operational"
                assert rec.actual_ckr == ckr_name(rv), "structured import status missing"
            assert raw.calls > 0
        else:
            pytest.fail("unavailable setup was not reported")
    finally:
        classification.clear()


@pytest.mark.parametrize("lane", ["generic", "mac"])
def test_missing_setup_function(lane: str) -> None:
    raw = _Refusal(ck.CKR_FUNCTION_NOT_SUPPORTED)
    with pytest.raises(pytest.skip.Exception):
        _exercise(lane, raw)
    assert raw.calls == 1


@pytest.mark.parametrize("lane", ["generic", "mac"])
def test_other_setup_status(lane: str) -> None:
    raw = _Refusal(ck.CKR_DEVICE_ERROR)
    with pytest.raises(CkrAssertionError) as caught:
        _exercise(lane, raw)
    assert caught.value.rv == ck.CKR_DEVICE_ERROR and raw.calls == 1


@pytest.mark.parametrize("lane", ["generic", "mac"])
def test_local_assertion_is_not_a_status(lane: str) -> None:
    bug = AssertionError("CKR_TEMPLATE_INCOMPLETE")
    raw = _Refusal(bug)
    with pytest.raises(AssertionError) as caught:
        _exercise(lane, raw)
    assert caught.value is bug and raw.calls == 1
