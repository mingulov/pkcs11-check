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
    events = _allow_only_public_verify(monkeypatch)
    original = sign.verify_single

    def wrong_first(
        raw: Any, session: int, key: int, mechanism: int, data: bytes, sig: bytes, **kwargs: Any
    ) -> bool:
        accepted = original(raw, session, key, mechanism, data, sig, **kwargs)
        return accepted and bool(data)

    monkeypatch.setattr(sign, "verify_single", wrong_first)
    classification.clear()
    try:
        with pytest.raises(pytest.fail.Exception, match="KAT verify failed") as failure:
            sign.TestMechSignKAT().test_kat_vector(
                SimpleNamespace(raw=object(), sh=29), entry, None
            )
        assert "checked: rsa_pss_sha256_1, rsa_pss_sha256_2" in str(failure.value)
        (record,) = classification.get_records()
        assert (record.reason, record.operation, record.source, record.vector_id) == (
            "wrong_result",
            "C_Verify",
            "rsa_pss_sha256.json",
            "rsa_pss_sha256_0",
        )
    finally:
        classification.clear()
    assert events == ["public import", "verify", "public release"] * 3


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
        assert [
            (record.reason, record.operation, record.actual_ckr, record.vector_id)
            for record in classification.get_records()
        ] == [
            ("sanctioned_refusal", "C_VerifyInit", "CKR_OPERATION_NOT_VALIDATED", row["id"])
            for row in load_positive_vectors("rsa_pss_sha256.json")
        ]
    finally:
        classification.clear()
    assert events == ["public import", "policy refusal", "public release"] * 3


@pytest.mark.parametrize(
    ("phase", "later_wrong"),
    [("C_VerifyInit", False), ("C_VerifyInit", True), ("C_Verify", False)],
    ids=["clean-init", "later-wrong-answer", "terminal-unknown"],
)
def test_packaged_pss_independent_message_disposition(
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    later_wrong: bool,
) -> None:
    from pkcs11_check.testcases import _capability_claims
    from tests._skip_assert import assert_skips

    (entry,) = _catalog(_PSS, _VERIFY).filter_for_scenario(MAC_KAT)
    events = _allow_only_public_verify(monkeypatch)
    reference_call = sign.verify_single
    seen: list[int] = []

    def fixture_verify(
        raw: Any, session: int, key: int, mech: int, data: bytes, sig: bytes, **kwargs: Any
    ) -> bool:
        seen.append(len(data))
        if not data:
            events.append("policy refusal")
            raise CkrAssertionError(
                "typed policy refusal", int(ck.CKR_OPERATION_NOT_VALIDATED), phase
            )
        accepted = reference_call(raw, session, key, mech, data, sig, **kwargs)
        return False if later_wrong and len(data) == 245 else accepted

    monkeypatch.setattr(sign, "verify_single", fixture_verify)
    monkeypatch.setattr(_capability_claims, "_validation_objects_present", lambda _: "False")
    body = sign.TestMechSignKAT().test_kat_vector
    rs = SimpleNamespace(raw=object(), sh=29)
    if later_wrong:
        try:
            with pytest.raises(
                pytest.fail.Exception, match="KAT verify failed for rsa_pss_sha256_2"
            ):
                body(rs, entry, None)
        except pytest.skip.Exception as exc:
            pytest.fail(f"earlier refusal hid later comparison: {exc}")
        note, failure = classification.get_records()
        assert failure.reason == "wrong_result" and failure.vector_id == "rsa_pss_sha256_2"
    else:
        exc = assert_skips(body, rs, entry, None, match="known answer.*not checked")
        assert "rsa_pss_sha256_1" in str(exc) and "rsa_pss_sha256_2" in str(exc)
        assert ("not run" if phase == "C_Verify" else "checked") in str(exc)
        (note,) = classification.get_records()
    assert (note.reason, note.operation, note.source, note.vector_id) == (
        "sanctioned_refusal",
        phase,
        "rsa_pss_sha256.json",
        "rsa_pss_sha256_0",
    )
    assert seen == ([0] if phase == "C_Verify" else [0, 5, 245])
    assert events[:3] == ["public import", "policy refusal", "public release"]
    assert events[3:] == (
        [] if phase == "C_Verify" else ["public import", "verify", "public release"] * 2
    )


@pytest.mark.parametrize("phase", ["C_VerifyInit", "C_Verify"])
def test_packaged_pss_genuine_refusal_keeps_known_independent_results(
    monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    from tests._skip_assert import assert_xfails

    (entry,) = _catalog(_PSS, _VERIFY).filter_for_scenario(MAC_KAT)
    events = _allow_only_public_verify(monkeypatch)
    original = sign.verify_single
    seen: list[int] = []
    status = ck.CKR_MECHANISM_PARAM_INVALID if phase == "C_VerifyInit" else ck.CKR_FUNCTION_FAILED

    def verify(
        raw: Any, session: int, key: int, mechanism: int, data: bytes, sig: bytes, **kwargs: Any
    ) -> bool:
        seen.append(len(data))
        if not data:
            events.append("ordinary operation refusal")
            raise CkrAssertionError("typed genuine refusal", int(status), phase)
        return original(raw, session, key, mechanism, data, sig, **kwargs)

    monkeypatch.setattr(sign, "verify_single", verify)
    exc = assert_xfails(
        sign.TestMechSignKAT().test_kat_vector,
        SimpleNamespace(raw=object(), sh=29),
        entry,
        None,
        match="advertised but not operational",
    )
    assert seen == ([0, 5, 245] if phase == "C_VerifyInit" else [0])
    label = "checked" if phase == "C_VerifyInit" else "not run"
    assert f"{label}: rsa_pss_sha256_1, rsa_pss_sha256_2" in str(exc)
    (record,) = classification.get_records()
    assert (record.reason, record.operation, record.source, record.vector_id) == (
        "not_operational",
        phase,
        "rsa_pss_sha256.json",
        "rsa_pss_sha256_0",
    )
    assert events[:3] == ["public import", "ordinary operation refusal", "public release"]
    assert events[3:] == (
        ["public import", "verify", "public release"] * 2 if phase == "C_VerifyInit" else []
    )


@pytest.mark.parametrize("stop_at", [0, 1], ids=["shared-key-first", "after-wrong-answer"])
@pytest.mark.parametrize("unavailable", [False, True], ids=["refused", "no-create"])
def test_packaged_pss_import_refusal_cannot_hide_prior_wrong_answer(
    monkeypatch: pytest.MonkeyPatch, stop_at: int, unavailable: bool
) -> None:
    from tests._skip_assert import assert_skips, assert_xfails

    (entry,) = _catalog(_PSS, _VERIFY).filter_for_scenario(MAC_KAT)
    actual_import = sign.import_rsa_public_key_negotiated
    events = _allow_only_public_verify(monkeypatch, verified=False)
    public_import = sign.import_rsa_public_key_negotiated
    calls = 0

    def import_then_refuse(*args: Any, **kwargs: Any) -> int:
        nonlocal calls
        step = calls
        calls += 1
        if step == stop_at:
            events.append("typed public import refusal")
            rv = ck.CKR_FUNCTION_NOT_SUPPORTED if unavailable else ck.CKR_TEMPLATE_INCONSISTENT
            raw = SimpleNamespace(C_CreateObject=lambda *_: rv)
            return actual_import(SimpleNamespace(raw=raw, sh=29), **kwargs)
        return public_import(*args, **kwargs)

    monkeypatch.setattr(sign, "import_rsa_public_key_negotiated", import_then_refuse)
    body = sign.TestMechSignKAT().test_kat_vector
    rs = SimpleNamespace(raw=object(), sh=29)
    classification.clear()
    try:
        if stop_at == 0:
            exc = (
                assert_skips(
                    body, rs, entry, None, match="Module does not implement C_CreateObject"
                )
                if unavailable
                else assert_xfails(body, rs, entry, None, match="advertised but not operational")
            )
            assert "not run: rsa_pss_sha256_1, rsa_pss_sha256_2" in str(exc)
        else:
            try:
                body(rs, entry, None)
            except (pytest.xfail.Exception, pytest.skip.Exception):
                pytest.fail("a later setup refusal hid an earlier wrong verification result")
            except pytest.fail.Exception as exc:
                assert "not run: rsa_pss_sha256_2" in str(exc)
            else:
                pytest.fail("no terminal wrong answer was reported")
        records = classification.get_records()
        assert [r.reason for r in records] == (["wrong_result"] if stop_at else []) + (
            [] if unavailable else ["not_operational"]
        )
        if not unavailable:
            setup = records[-1]
            assert (setup.operation, setup.actual_ckr, setup.source, setup.vector_id) == (
                "C_CreateObject",
                "CKR_TEMPLATE_INCONSISTENT",
                "rsa_pss_sha256.json",
                f"rsa_pss_sha256_{stop_at}",
            )
    finally:
        classification.clear()
    assert events == ["public import", "verify", "public release"] * stop_at + [
        "typed public import refusal",
    ]
