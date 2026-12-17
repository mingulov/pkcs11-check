"""Synthetic loader metadata only: the reproducer is a file + local test ID."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.report.extract import extract_groups
from pkcs11_check.testcases import data
from pkcs11_check.testcases.acvp import test_acvp_ecdh as acvp_ecdh
from pkcs11_check.testcases.conftest import set_vector_context_from_node
from pkcs11_check.testcases.wycheproof import test_wycheproof_aes as aes
from pkcs11_check.testcases.wycheproof import test_wycheproof_ed25519 as ed
from pkcs11_check.testcases.wycheproof import test_wycheproof_hkdf as hkdf
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem as mlkem
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss
from pkcs11_check.testcases.wycheproof import wycheproof_loader as common


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for reader in (aes, ed, hkdf, mlkem, pss, common, acvp_ecdh):
        monkeypatch.setattr(reader, "WYCHEPROOF_DIR", tmp_path)
    monkeypatch.setattr(data, "_vector_cache_dir", lambda: tmp_path)
    return tmp_path


def _save(root: Path, name: str, *cases: dict[str, Any]) -> dict[str, Any]:
    payload = {"testGroups": [{"sha": "SHA-256", "tests": list(cases)}]}
    (root / name).write_text(json.dumps(payload), encoding="utf-8")
    return payload


def _event(nodeid: str, case: dict[str, Any], reason: str) -> dict[str, Any]:
    classification.clear()
    try:
        set_vector_context_from_node(
            SimpleNamespace(callspec=SimpleNamespace(params={"vec": case}))
        )
        classification.record_as(reason, kind="crypto")
        records = classification.serialize(classification.get_records())
    finally:
        classification.clear()
    row: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": "failed",
        "user_properties": [["pkcs11_classification", records]],
    }
    if reason == "not_operational":
        row.update(outcome="skipped", wasxfail="synthetic")
    return row


@pytest.mark.parametrize("reason", ["not_operational", "wrong_result"])
def test_two_sources_survive_as_pairs_in_one_group(
    root: Path, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    names = ["b_test.json", "a_test.json"]
    monkeypatch.setattr(hkdf, "_HKDF_FILES", [(name, "SHA-256") for name in names])
    for name, tc in zip(names, [7, 8], strict=True):
        _save(root, name, {"tcId": tc, "result": "valid"})
    rows = hkdf._load_hkdf_vectors()
    assert [name for name, _ in rows] == ["b_test.json:tc7-valid", "a_test.json:tc8-valid"]
    report = root / "report.jsonl"
    events = [_event(f"test_synthetic.py::test_entry[{name}]", case, reason) for name, case in rows]
    report.write_text("".join(json.dumps(row) + "\n" for row in events), encoding="utf-8")
    (group,) = extract_groups(report, crashes=[])
    assert group["count"] == 2
    assert group["outcome"] == ("xfail" if reason == "not_operational" else "fail")
    assert group.get("reproducer_samples") == [
        {"source": "wycheproof:b_test.json", "vector_id": "tcId=7"},
        {"source": "wycheproof:a_test.json", "vector_id": "tcId=8"},
    ]


def test_raw_and_combined_retain_same_source_without_joining_nodes(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "rsa_pss_2048_sha256_mgf1_0_test.json"
    _save(root, name, {"tcId": 3, "result": "valid"})
    monkeypatch.setattr(pss, "_PSS_FILES", [name])
    monkeypatch.setattr(pss, "_pkcs11_rsa_pss_fingerprint", lambda _: None)
    combined = pss._load_pss_vectors()
    monkeypatch.setattr(pss, "_ALL_PSS_VECTORS", combined)
    ((label, case),) = combined
    assert label == f"{name}:tc3-valid"
    case["_pkcs11_duplicate_of"] = "other:tc3-valid"
    assert pss._load_raw_pss_vectors() == [(label, case)]
    assert case.get("_source") == f"wycheproof:{name}"
    assert case.get("_vector_id") == "tcId=3"


@pytest.mark.parametrize("reader", ["common", "aes", "ed25519", "ed448", "mlkem"])
def test_origin_does_not_change_labels_or_the_cached_json(root: Path, reader: str) -> None:
    name = f"{reader}_test.json"
    original = _save(root, name, {"tcId": 0, "result": "valid"}, {"tcId": 7, "result": "valid"})
    if reader == "common":
        cases = common.load_vectors(name)
    elif reader == "mlkem":
        cases = mlkem._load_mlkem_vectors(name)
    else:
        if reader == "aes":
            rows = aes._load_flat(name)
        else:
            rows = ed._load_ed25519_vectors() if reader == "ed25519" else ed._load_ed448_vectors()
        prefix = "ed448:" if reader == "ed448" else ""
        assert [label for label, _ in rows] == [f"{prefix}tc{i}-valid" for i in (0, 7)]
        cases = [case for _, case in rows]
    assert data.load_json_cached(root / name) == original
    assert [(r.get("_source"), r.get("_vector_id")) for r in cases] == [
        (f"wycheproof:{name}", "tcId=0"),
        (f"wycheproof:{name}", "tcId=7"),
    ]


@pytest.mark.parametrize(
    "row", [{}, {"tcId": None}, {"tcId": True}, {"tcId": -1}, {"tcId": "unknown"}]
)
def test_absent_or_invalid_local_id_does_not_invent_a_pair(root: Path, row: dict[str, Any]) -> None:
    name = "unknown_test.json"
    _save(root, name, {**row, "_source": "old", "_vector_id": "tcId=9"})
    (case,) = common.load_vectors(name)
    assert case["_source"] == f"wycheproof:{name}"
    assert case.get("_vector_id") is None


def test_local_id_is_not_a_cross_file_identity(root: Path) -> None:
    names = ["one_test.json", "two_test.json"]
    for name in names:
        _save(root, name, {"tcId": 7, "result": "valid", "_source": "old", "_vector_id": "tcId=9"})
    first, second = (aes._load_flat(name)[0] for name in names)
    assert first[0] == second[0] == "tc7-valid"
    assert first[1]["_vector_id"] == second[1]["_vector_id"] == "tcId=7"
    assert first[1]["_source"] == "wycheproof:one_test.json"
    assert second[1]["_source"] == "wycheproof:two_test.json"


@pytest.mark.parametrize(("row", "identity"), [({}, None), ({"tcId": 0}, "tcId=0")])
def test_ecdh_projection_keeps_display_fallback_separate_from_identity(
    root: Path, monkeypatch: pytest.MonkeyPatch, row: dict[str, Any], identity: str | None
) -> None:
    name = "ecdh_secp256r1_test.json"
    _save(root, name, {**row, "result": "valid", "private": "61", "public": "62", "shared": "63"})
    monkeypatch.setattr(acvp_ecdh, "_extract_ec_point", lambda *_: b"fixture")
    ((label, case),) = acvp_ecdh._load_wycheproof_ecdh_vectors("P-256")
    assert label == "Wycheproof-ECDH-P-256-tc0"
    assert case["_source"] == f"wycheproof:{name}"
    assert case.get("_vector_id") == identity
