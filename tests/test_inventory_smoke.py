"""Local smoke inventory is not evidence that an operation was exercised."""

from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_AES_GCM,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_VENDOR_DEFINED,
    CKR_FUNCTION_NOT_SUPPORTED,
)
from pkcs11_check.testcases import test_slot as slot
from pkcs11_check.testcases import test_surface_audit as surface
from pkcs11_check.testcases import test_vendor_extensions as vendor


@pytest.fixture(autouse=True)
def _local_notes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(compliance, "_notes", [])


def _require_note(owner: str, tag: str, version: str = "v2") -> str:
    # A token without mechanisms gets a second note, about that.
    [entry] = [each for each in compliance.get_notes() if each.test_id != "no mechanism"]
    assert entry.test_id == owner
    assert entry.reference == f"pkcs11-check:{tag}-{version}"
    assert entry.level == compliance.ComplianceLevel.EXTENDED
    return entry.description


_THREE = [CKM_SHA512, CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS]


@pytest.mark.parametrize(
    ("inventory", "expected"),
    [
        ([], "pass pass skip skip skip"),
        (_THREE, "pass pass skip pass skip"),
        ([CKM_AES_CBC], "pass pass pass skip pass"),
        ([CKM_AES_GCM], "pass pass pass skip skip"),
        ([CKM_VENDOR_DEFINED], "pass pass skip skip skip"),
        ([*_THREE, CKM_AES_CBC, CKM_SHA256], "pass pass pass pass pass"),
        ([CKM_RSA_AES_KEY_WRAP], "pass pass pass pass skip"),
        (list(range(999)), "pass pass - - -"),
        (list(range(1000)), "fail pass - - -"),
    ],
)
def test_inventory_checks_require_no_particular_mechanism(
    monkeypatch: pytest.MonkeyPatch, inventory: list[int], expected: str
) -> None:
    assert CKM_RSA_PKCS_KEY_PAIR_GEN == 0
    session = SimpleNamespace(raw=object(), slot_id=0)
    for module in (slot, surface, vendor):
        monkeypatch.setattr(module, "get_mechanism_list", lambda *_: inventory)
    checks = [
        (surface.TestHiddenMechanisms().test_mechanism_count_reasonable, "inventory/surface-count"),
        (vendor.TestVendorMechanisms().test_report_all_mechanisms, "inventory/vendor-count"),
        (slot.TestMechanismDiscovery().test_aes_mechanism_available, "inventory/aes-name"),
        (slot.TestMechanismDiscovery().test_rsa_mechanism_available, "inventory/rsa-name"),
        (vendor.TestVendorMechanisms().test_aes_mechanism_present, "inventory/aes-subset"),
    ]
    raises = {
        "pass": nullcontext(),
        "fail": pytest.raises(AssertionError),
        "skip": pytest.raises(pytest.skip.Exception, match="AES|RSA"),
    }
    for (check, tag), verdict in zip(checks, expected.split(), strict=True):
        if verdict == "-":
            continue
        compliance.clear_notes()
        with raises[verdict]:
            check(session)
        description = _require_note(check.__qualname__, tag)
        assert description.startswith("Inventory:")
        if tag.endswith("-count"):
            assert f"standard={sum(m < CKM_VENDOR_DEFINED for m in inventory)};" in description


@pytest.mark.parametrize(
    ("advertised", "stop", "attempted", "nonempty"),
    [
        ({"SHA3_256"}, "skip", [], []),
        ({"SHA256", "SHA3_256"}, "complete", [CKM_SHA256], ["SHA256"]),
        (
            {"SHA256", "SHA384", "SHA512"},
            "complete",
            [CKM_SHA256, CKM_SHA384, CKM_SHA512],
            ["SHA256", "SHA384", "SHA512"],
        ),
        ({"SHA256", "SHA384", "SHA512"}, "refuse", [CKM_SHA256, CKM_SHA384], ["SHA256"]),
        ({"SHA256", "SHA384", "SHA512"}, "empty", [CKM_SHA256, CKM_SHA384], ["SHA256"]),
        ({"SHA256", "SHA384", "SHA512"}, "error", [CKM_SHA256, CKM_SHA384], ["SHA256"]),
    ],
)
def test_digest_smoke_reports_only_recipe_attempts_and_observed_nonempty_outputs(
    monkeypatch: pytest.MonkeyPatch,
    advertised: set[str],
    stop: str,
    attempted: list[int],
    nonempty: list[str],
) -> None:
    calls: list[int] = []
    session = SimpleNamespace(raw=object(), sh=1, has_mechanism=advertised.__contains__)

    def digest(raw: Any, sh: int, mechanism: int, data: bytes) -> bytes:
        assert raw is session.raw and sh == session.sh and data
        calls.append(mechanism)
        if mechanism == CKM_SHA384:
            if stop == "refuse":
                raise CkrAssertionError("refused", int(CKR_FUNCTION_NOT_SUPPORTED))
            if stop == "empty":
                return b""
            if stop == "error":
                raise RuntimeError("recipe error")
        return b"ok"

    monkeypatch.setattr(surface, "digest_single", digest)
    check = surface.TestFunctionRobustness().test_digest_all_hash_mechanisms
    if stop == "skip":
        with pytest.raises(pytest.skip.Exception, match="none of the five"):
            check(session)
    elif stop == "refuse":
        with pytest.raises(pytest.xfail.Exception, match="SHA384 advertised"):
            check(session)
        assert classification.get_records()[-1].reason == "not_operational"
    elif stop == "empty":
        with pytest.raises(AssertionError):
            check(session)
    elif stop == "error":
        with pytest.raises(RuntimeError, match="recipe error"):
            check(session)
    else:
        check(session)
    assert calls == attempted
    names = {CKM_SHA256: "SHA256", CKM_SHA384: "SHA384", CKM_SHA512: "SHA512"}
    assert _require_note(check.__qualname__, "operations/digest-smoke", "v1") == (
        f"Digest smoke: attempted={','.join(names[m] for m in attempted) or 'none'}; "
        f"nonempty={','.join(nonempty) or 'none'}"
    )
