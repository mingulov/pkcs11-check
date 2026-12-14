"""ECDH vector identity must survive into report records.

Both ECDH readers bypass the common Wycheproof loader, so each must
attach the same ``(source, vector_id)`` pair itself. The common-loader
lane is the control; the direct and ACVP-named lanes are the subject.
Synthetic FAIL/XFAIL records only -- no provider, no ECDH operation.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.report.extract import extract_groups
from pkcs11_check.testcases import data
from pkcs11_check.testcases.conftest import set_vector_context_from_node

_FILE = "ecdh_secp256r1_test.json"
_TC_ID = 7


def _fresh_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _lane_case(
    lane: str, root: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[str, dict[str, Any]]:
    monkeypatch.setattr(data, "WYCHEPROOF_DIR", root)
    base = Path(data.__file__).parent.parent
    row = {
        "result": "valid",
        "tcId": _TC_ID,
        "private": "61",
        "public": "62",
        "shared": "63",
    }
    (root / _FILE).write_text(json.dumps({"testGroups": [{"tests": [row]}]}), encoding="utf-8")
    if lane == "generic":
        reader = _fresh_module("_ecdh_generic", base / "wycheproof" / "wycheproof_loader.py")
        (case,) = reader.load_vectors(_FILE)
        return "control", case
    if lane == "acvp":
        reader = _fresh_module("_ecdh_acvp", base / "acvp" / "test_acvp_ecdh.py")
        monkeypatch.setattr(reader, "_extract_ec_point", lambda *_: b"metadata")
        ((name, case),) = reader._load_wycheproof_ecdh_vectors("P-256")
        assert name == f"Wycheproof-ECDH-P-256-tc{_TC_ID}"
        return name, case
    reader = _fresh_module("_ecdh_direct", base / "wycheproof" / "test_wycheproof_ecdh.py")
    monkeypatch.setattr(reader, "_pkcs11_ecdh_fingerprint", lambda *_: None)
    ((name, case),) = reader._load_ecdh_vectors()
    assert name == f"{_FILE}:tc{_TC_ID}-valid"
    return name, case


def _record_sources(
    lane: str, reason: str, root: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[list[Any], list[Any]]:
    case_id, vec = _lane_case(lane, root, monkeypatch)
    nodeid = f"test_synthetic.py::test_entry[{case_id}]"
    classification.clear()
    try:
        set_vector_context_from_node(
            SimpleNamespace(callspec=SimpleNamespace(params={"vec_id": case_id, "vec": vec}))
        )
        classification.record_as(reason, kind="crypto", operation="C_DeriveKey")
        serialized = classification.serialize(classification.get_records())
    finally:
        classification.clear()
    outcome = "fail" if reason == "wrong_result" else "xfail"
    event: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": "call",
        "outcome": "failed" if outcome == "fail" else "skipped",
        "user_properties": [["pkcs11_classification", serialized]],
    }
    if outcome == "xfail":
        event["wasxfail"] = "synthetic"
    report = root / "report.jsonl"
    report.write_text(json.dumps(event) + "\n", encoding="utf-8")
    (group,) = extract_groups(report, crashes=[])
    assert group["count"] == 1
    assert group["outcome"] == outcome
    assert group["nodeids"] == [nodeid]
    return group["sources"], group["vector_ids"]


@pytest.mark.parametrize("lane", ["generic", "direct"])
@pytest.mark.parametrize(
    ("reason", "outcome"),
    [("wrong_result", "fail"), ("not_operational", "xfail")],
    ids=("fail", "xfail"),
)
def test_reader_labels_reach_report(
    lane: str,
    reason: str,
    outcome: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sources, vector_ids = _record_sources(lane, reason, tmp_path, monkeypatch)
    assert (sources, vector_ids) == (
        [f"wycheproof:{_FILE}"],
        [f"tcId={_TC_ID}"],
    ), f"{lane} lane lost vector identity ({outcome})"


@pytest.mark.parametrize(
    ("reason", "outcome"),
    [("wrong_result", "fail"), ("not_operational", "xfail")],
    ids=("fail", "xfail"),
)
def test_acvp_reader_labels_reach_report(
    reason: str,
    outcome: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sources, vector_ids = _record_sources("acvp", reason, tmp_path, monkeypatch)
    assert (sources, vector_ids) == (
        [f"wycheproof:{_FILE}"],
        [f"tcId={_TC_ID}"],
    ), f"acvp lane lost vector identity ({outcome})"


def test_generated_case_without_vector_stays_unknown() -> None:
    classification.clear()
    try:
        set_vector_context_from_node(
            SimpleNamespace(callspec=SimpleNamespace(params={"curve": "P-256"}))
        )
        classification.record_as("not_operational", kind="crypto")
        (record,) = classification.serialize(classification.get_records())
    finally:
        classification.clear()
    assert record["source"] is None
    assert record["vector_id"] is None
