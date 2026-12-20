"""Interoperability doubles replayed through the real offline Profile entry point."""

from __future__ import annotations

import json

from pkcs11_check.report.profile import main
from pkcs11_check.testcases.characterization_disposable import probe_pq
from tests.test_characterization_native_profile import capture, phase, session
from tests.test_profile_authenticated_transport import _exercise as authenticated_transport
from tests.test_profile_key_agreement import _exercise as agreement
from tests.test_profile_key_generation import _exercise as generation
from tests.test_profile_object_lifecycle import _exercise as lifecycle
from tests.test_profile_pq import PqDouble, _objects
from tests.test_profile_rsa_transport import _exercise as transport

_PREFIX = "src/pkcs11_check/testcases/characterization_disposable/"


def _capture_cases(path, results):
    phases = []
    for case, rows in results.items():
        node = _PREFIX + case
        phases.extend((phase("setup", node=node), phase("call", node=node, facts=rows)))
        phases.append(phase("teardown", node=node))
    capture(path, session(*phases))


def _save(path, monkeypatch, *, contrast):
    _, gen = generation("verify-refusal" if contrast else "ok")
    _, agree = agreement("P-384")
    _, life = lifecycle("wrong-copy-use" if contrast else "ok")
    _, wrap = transport(monkeypatch, "wrap", "pkcs", "refused" if contrast else "normal")
    results = {
        "probe_key_generation.py::test_generated_secret_key_workflow[generic]": gen,
        "probe_key_agreement.py::test_ec_agreement_public_effect[P-384]": agree,
        "probe_object_lifecycle.py::test_owned_session_aes_lifecycle": life,
        "probe_rsa_transport.py::test_rsa_key_transport[wrap-pkcs]": wrap,
    }
    _capture_cases(path, results)
    return list(results.values())


def test_complete_workflows_survive_offline_replay_with_check_identity(
    tmp_path, monkeypatch, capsys
):
    args = []
    expected = {}
    for label, contrast in (("control", False), ("contrast", True)):
        path = tmp_path / f"{label}.jsonl"
        expected[label] = _save(path, monkeypatch, contrast=contrast)
        args.extend(("--report", f"{label}={path}"))

    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["input_errors"] == []
    for label, rows in expected.items():
        profile = data["profiles"][label]
        assert profile["source"]["invalid_observations"] == 0
        assert [a["observations"] for a in profile["attempts"]] == rows
        assert all(a["collection"] == "passed" for a in profile["attempts"])
    # A refused wrap must compare to the same wrap, not to an absent recipe.
    (wrap,) = [row for row in data["matrix"] if row["scope"]["operation"] == "C_WrapKey"]
    assert wrap["profiles"]["control"]["recorded"] == {"match": 1}
    assert wrap["profiles"]["contrast"]["recorded"] == {"rejected": 1}
    assert data["coverage"]["control"]["operation_pairs"]["independently_matched"] > 0
    assert data["coverage"]["control"]["operation_pairs"]["round_trip_only"] > 0
    for extra in ([], ["--summary"]):
        assert main([*args, *extra]) == 0
        text = capsys.readouterr().out
        assert "C_WrapKey" in text and "CKM_RSA_PKCS" in text
        assert "CKR=0x69" in text  # CKR_KEY_NOT_WRAPPABLE, separate from collection.


def test_32_operations_keep_literal_receipts_without_borrowing_legacy_flags(tmp_path, capsys):
    args = []
    for label, contrast in (("control", False), ("contrast", True)):
        cases = {}
        for direction in ("wrap", "unwrap"):
            mode = "refused" if contrast and direction == "wrap" else "normal"
            _, props = authenticated_transport("gcm", direction, mode)
            cases[
                f"probe_authenticated_transport.py::test_authenticated_key_transport[{direction}-gcm]"
            ] = [row for name, row in props if name == "pkcs11_characterization_v2"]
        objects = _objects(PqDouble("decap-refused" if contrast else "match"))
        receipts = []
        try:
            probe_pq.test_mlkem_owned_workflow(
                objects, lambda _, row: receipts.append(row), "ML-KEM-512"
            )
        finally:
            objects.close()
        cases["probe_pq.py::test_mlkem_owned_workflow[ML-KEM-512]"] = receipts
        raw = tmp_path / f"{label}-32.jsonl"
        _capture_cases(raw, cases)
        args.extend(("--report", f"{label}={raw}"))

    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not data["input_errors"]
    for profile in data["profiles"].values():
        assert profile["source"]["invalid_observations"] == 0
        assert [a["collection"] for a in profile["attempts"]] == ["passed"] * 3
    cells = {r["scope"]["operation"]: r for r in data["matrix"]}
    assert {
        "C_WrapKeyAuthenticated",
        "C_UnwrapKeyAuthenticated",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
    } <= cells.keys()
    assert {"C_WrapKey", "C_UnwrapKey"}.isdisjoint(cells)
    actual = cells["C_WrapKeyAuthenticated"]["profiles"]
    assert actual["control"]["recorded"] == {"match": 1}
    assert actual["contrast"]["recorded"] == {"rejected": 1}
    decap = cells["C_DecapsulateKey"]["profiles"]
    assert decap["control"]["recorded"] == {"returned": 1}
    assert decap["contrast"]["recorded"] == {"rejected": 1}
    # These inputs intentionally have no inventory. The literal authenticated
    # operations have no CKF bit; they cannot create a CKF_WRAP/UNWRAP entry.
    assert not any("CKM_AES_GCM" in row["names"] for row in data["mechanism_matrix"])
    (kem,) = (r for r in data["mechanism_matrix"] if "CKM_ML_KEM" in r["names"])
    assert set(kem["profiles"]["control"]["operations"]) == {"CKF_ENCAPSULATE", "CKF_DECAPSULATE"}
    for extra in ([], ["--summary"]):
        assert main([*args, *extra]) == 0
        rendered = capsys.readouterr().out
        assert "C_WrapKeyAuthenticated" in rendered and "C_DecapsulateKey" in rendered


def test_generated_cipher_optional_stages_and_width_preserve_native_outcomes(tmp_path, capsys):
    from tests.test_profile_key_generation import _exercise_cipher

    args = []
    expected = {}
    for mode in ("encrypt-entry-absent", "short", "decrypt-flag-absent"):
        _, props = _exercise_cipher(mode)
        node = "probe_key_generation.py::test_generated_secret_key_workflow[aes]"
        expected[mode] = [row for name, row in props if name == "pkcs11_characterization_v2"]
        path = tmp_path / f"{mode}.jsonl"
        _capture_cases(path, {node: expected[mode]})
        args.extend(("--report", f"{mode}={path}"))
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not data["input_errors"]
    for mode, props in expected.items():
        [attempt] = data["profiles"][mode]["attempts"]
        assert attempt["collection"] == "passed" and attempt["observations"] == props
        assert data["profiles"][mode]["source"]["invalid_observations"] == 0
        assert props[0]["operation"] == "C_GenerateKey" and props[0]["ckr"] == 0
        assert "C_Decrypt" not in {row["operation"] for row in props}
    assert expected["encrypt-entry-absent"][0]["context"]["effect"] == "C_Encrypt-entry-unavailable"
    assert expected["short"][-1]["oracle"]["comparison"] == "mismatch"
    assert (
        expected["decrypt-flag-absent"][-1]["context"]["effect"] == "C_Decrypt-flag-not-advertised"
    )
