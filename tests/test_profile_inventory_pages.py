"""Profile and validation evidence must not depend on benign page boundaries."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKA_PROFILE_ID,
    CKA_VALIDATION_TYPE,
    CKP_AUTHENTICATION_TOKEN,
    CKP_BASELINE_PROVIDER,
    CKP_HKDF_TLS_TOKEN,
    CKV_TYPE_HARDWARE,
    CKV_TYPE_SOFTWARE,
)
from pkcs11_check.testcases import _capability_claims as claims
from pkcs11_check.testcases import test_profiles as profiles
from pkcs11_check.testcases import test_validation_objects as validation
from tests._profile_inventory import Inventory


def _session(attr: int, pair: tuple[int, int], split: bool) -> SimpleNamespace:
    raw = Inventory(pair, attr=attr, split=split)
    rs = SimpleNamespace(raw=raw, sh=7, checked=[])

    def listed(name: str) -> bool:
        rs.checked.append(name.removeprefix("CKM_"))
        return True

    rs.has_mechanism = listed
    return rs


@pytest.mark.parametrize("split", [False, True], ids=["joined", "split"])
def test_baseline_advertisement(split: bool) -> None:
    rs = _session(
        CKA_PROFILE_ID,
        (CKP_AUTHENTICATION_TOKEN, CKP_BASELINE_PROVIDER),
        split,
    )
    classification.clear()
    try:
        profiles.TestProfileObjects().test_baseline_or_extended_profile_present(rs)
    except pytest.xfail.Exception as exc:
        (record,) = classification.get_records()
        assert record.reason == "honest_deviation"
        assert record.label == "CKO_PROFILE:baseline-or-extended"
        pytest.fail(f"advertised Baseline was reported absent: {exc}")
    finally:
        classification.clear()
    assert rs.raw.closed == 1


@pytest.mark.parametrize("split", [False, True], ids=["joined", "split"])
def test_hkdf_advertisement(split: bool) -> None:
    rs = _session(CKA_PROFILE_ID, (CKP_BASELINE_PROVIDER, CKP_HKDF_TLS_TOKEN), split)
    suite = profiles.TestProfileBehavioralConformance()
    try:
        suite.test_advertised_profiles_have_required_mechanisms(rs)
    except pytest.skip.Exception as exc:
        pytest.fail(f"advertised HKDF profile was skipped: {exc}")
    assert rs.raw.closed == 1
    assert rs.checked == ["HKDF_DATA"]


@pytest.mark.parametrize("split", [False, True], ids=["joined", "split"])
def test_validation_metadata(split: bool) -> None:
    rs = _session(CKA_VALIDATION_TYPE, (CKV_TYPE_SOFTWARE, CKV_TYPE_HARDWARE), split)
    validation.TestValidationObjects().test_validation_type_is_known(rs)
    assert rs.raw.closed == 1
    assert rs.raw.read == {11, 12}, "only the first validation was examined"


@pytest.mark.parametrize("split", [False, True], ids=["joined", "split"])
def test_validation_presence(monkeypatch: pytest.MonkeyPatch, split: bool) -> None:
    monkeypatch.setattr(claims, "_VALIDATION_CACHE", {})
    rs = _session(CKA_VALIDATION_TYPE, (CKV_TYPE_SOFTWARE, CKV_TYPE_HARDWARE), split)
    assert claims._validation_objects_present(rs) == "True"
    assert rs.raw.closed == 1
    assert not rs.raw.read, "a presence check need not read metadata"
