"""Packaged RSA verification has public inputs, not a signing prerequisite."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_sign as sign
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import MAC_KAT, SIGN_VERIFY_ROUNDTRIP
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors

_PSS = "SHA256_RSA_PKCS_PSS"
_SIGN = int(ck.CKF_SIGN)
_VERIFY = int(ck.CKF_VERIFY)


def _catalog(name: str, flags: int) -> MechanismCatalog:
    return MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info={name: {"flags": flags}}))


def _must_not_sign(*_args: Any, **_kwargs: Any) -> Any:
    raise RuntimeError("packaged public verification called a private or sign operation")


def _allow_only_public_verify(
    monkeypatch: pytest.MonkeyPatch, *, verified: bool = True
) -> list[str]:
    events: list[str] = []
    rows = load_positive_vectors("rsa_pss_sha256.json")
    by_public_answer = {
        (bytes.fromhex(r["input_hex"]), bytes.fromhex(r["signature_hex"])): r for r in rows
    }

    def provision(_session: Any, *, n: bytes, e: bytes, attrs: dict[int, bool]) -> int:
        assert attrs == {ck.CKA_VERIFY: True}
        assert any(bytes.fromhex(r["n_hex"]) == n and bytes.fromhex(r["e_hex"]) == e for r in rows)
        events.append("public import")
        return 41

    def verify(
        _raw: Any,
        session: int,
        key: int,
        mechanism: int,
        data: bytes,
        signature: bytes,
        *,
        mech_param: Any,
    ) -> bool:
        assert session == 29 and key == 41 and int(mechanism) == int(ck.CKM_SHA256_RSA_PKCS_PSS)
        assert mech_param is not None
        row = by_public_answer[(data, signature)]
        n, e = int(row["n_hex"], 16), int(row["e_hex"], 16)
        rsa.RSAPublicNumbers(e, n).public_key().verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
        events.append("verify")
        return verified

    def release(_raw: Any, session: int, key: int) -> None:
        assert session == 29 and key == 41
        events.append("public release")

    monkeypatch.setattr(sign, "import_rsa_public_key_negotiated", provision)
    monkeypatch.setattr(sign, "provision_rsa_private_key", _must_not_sign)
    monkeypatch.setattr(sign, "sign_single", _must_not_sign)
    monkeypatch.setattr(sign, "verify_single", verify)
    monkeypatch.setattr(sign, "destroy_quietly", release)
    return events


@pytest.mark.parametrize("flags", [_VERIFY, _SIGN | _VERIFY], ids=["verify-only", "both-roles"])
def test_packaged_pss_verifies_with_public_inputs_alone(
    monkeypatch: pytest.MonkeyPatch, flags: int
) -> None:
    catalog = _catalog(_PSS, flags)
    assert bool(catalog.filter_for_scenario(SIGN_VERIFY_ROUNDTRIP)) == bool(flags & _SIGN)
    selected = catalog.filter_for_scenario(MAC_KAT)
    assert len(selected) == 1, "the known public answer belongs to the Verify capability"
    events = _allow_only_public_verify(monkeypatch)
    sign.TestMechSignKAT().test_kat_vector(SimpleNamespace(raw=object(), sh=29), selected[0], None)
    assert events == ["public import", "verify", "public release"] * 3


def test_packaged_pss_real_verify_failure_remains_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    (entry,) = _catalog(_PSS, _SIGN | _VERIFY).filter_for_scenario(MAC_KAT)
    events = _allow_only_public_verify(monkeypatch, verified=False)
    classification.clear()
    try:
        with pytest.raises(pytest.fail.Exception, match="KAT verify failed"):
            sign.TestMechSignKAT().test_kat_vector(
                SimpleNamespace(raw=object(), sh=29), entry, None
            )
        (record,) = classification.get_records()
        assert (record.reason, record.operation, record.source, record.vector_id) == (
            "wrong_result",
            "C_Verify",
            "rsa_pss_sha256.json",
            "rsa_pss_sha256_0",
        )
    finally:
        classification.clear()
    assert events == ["public import", "verify", "public release"]


@pytest.mark.parametrize(
    ("name", "flags"),
    [(_PSS, _SIGN), ("SHA256_RSA_PKCS", _VERIFY), ("SHA384_RSA_PKCS_PSS", _VERIFY)],
)
def test_unrelated_rows_and_unadvertised_verify_stay_excluded(name: str, flags: int) -> None:
    catalog = _catalog(name, flags)
    assert catalog.filter_for_scenario(MAC_KAT) == []


def test_public_import_refusal_is_not_a_success(monkeypatch: pytest.MonkeyPatch) -> None:
    (entry,) = _catalog(_PSS, _VERIFY).filter_for_scenario(MAC_KAT)
    events = _allow_only_public_verify(monkeypatch)

    def refuse(_session: Any, *, n: bytes, e: bytes, attrs: dict[int, bool]) -> int:
        assert n and e and attrs == {ck.CKA_VERIFY: True}
        events.append("public import refused")
        raise CkrAssertionError(
            "recorded public input setup refusal", int(ck.CKR_TEMPLATE_INCONSISTENT)
        )

    monkeypatch.setattr(sign, "import_rsa_public_key_negotiated", refuse)
    with pytest.raises(pytest.xfail.Exception, match="RSA public key"):
        sign.TestMechSignKAT().test_kat_vector(SimpleNamespace(raw=object(), sh=29), entry, None)
    assert events == ["public import refused"]


def test_packaged_pss_policy_refusal_is_not_a_passing_kat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.testcases import _capability_claims

    (entry,) = _catalog(_PSS, _VERIFY).filter_for_scenario(MAC_KAT)
    events = _allow_only_public_verify(monkeypatch)

    def ordinary_policy_refusal(*_args: Any, **_kwargs: Any) -> bool:
        events.append("policy refusal")
        raise CkrAssertionError(
            "known validation policy", int(ck.CKR_OPERATION_NOT_VALIDATED), "C_VerifyInit"
        )

    monkeypatch.setattr(sign, "verify_single", ordinary_policy_refusal)
    monkeypatch.setattr(_capability_claims, "_validation_objects_present", lambda _session: "True")
    classification.clear()
    try:
        with pytest.raises(pytest.skip.Exception, match="known answer.*not checked"):
            sign.TestMechSignKAT().test_kat_vector(
                SimpleNamespace(raw=object(), sh=29), entry, None
            )
        (record,) = classification.get_records()
        assert (record.reason, record.operation, record.actual_ckr, record.vector_id) == (
            "sanctioned_refusal",
            "C_VerifyInit",
            "CKR_OPERATION_NOT_VALIDATED",
            "rsa_pss_sha256_0",
        )
    finally:
        classification.clear()
    assert events == ["public import", "policy refusal", "public release"]
