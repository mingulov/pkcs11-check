"""Offline admission and coverage controls for supplied AEAD receipts."""

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY, valid_error
from pkcs11_check.core.characterization.coverage import _operations
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck

_MECHANISM = int(ck.CKM_AES_CCM)
_DEVICE_ERROR = int(ck.CKR_DEVICE_ERROR)
_LENGTH = 32


def _read(path: Path, *claims: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    records: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for index, (prop, receipt) in enumerate(claims):
        node = (
            "testcases/characterization_disposable/"
            f"probe_aead_message.py::test_aead_message_public_answer[{index}]"
        )
        records.extend(
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": step,
                "outcome": "failed" if step == "call" and prop == ERROR_PROPERTY else "passed",
                "user_properties": [[prop, receipt]] if step == "call" else [],
            }
            for step in ("setup", "call", "teardown")
        )
    records.append({"$report_type": "SessionFinish", "exitstatus": 0})
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    return profile_report(path)


def _message_match(action: str, shape: str) -> dict[str, Any]:
    operation = f"C_{action}Message"
    data = operation + "Next" if shape == "message_multipart" else operation
    final = f"C_Message{action}Final"
    return {
        "operation": operation,
        "mechanism": "CKM_AES_CCM",
        "parameters": {
            "check_method": "known_answer",
            "message_length": _LENGTH,
            "output_capacity": _LENGTH,
        },
        "ckr": 0,
        "behavior": "returned",
        "oracle": {"id": "public-ccm", "comparison": "match"},
        "context": {
            "call_shape": shape,
            "returned_stage": final,
            "aead_data_stage": data,
            "aead_data_ckr": 0,
            "aead_data_comparison": "match",
            "aead_data_length": _LENGTH,
            "aead_final_stage": final,
            "aead_final_ckr": 0,
            "returned_length": _LENGTH,
            "reported_length": _LENGTH,
            "iv_pointer_same": True,
        },
    }


@pytest.mark.parametrize("action", ("Encrypt", "Decrypt"))
@pytest.mark.parametrize("shape", ("message", "message_multipart"))
@pytest.mark.parametrize(
    "change",
    [
        {"effect": "no-output", "reported_length": 0, "returned_length": 0, "aead_data_length": 0},
        {"effect": "incomplete-output"},
        {"iv_check": "unresolved"},
        {"iv_pointer_same": False},
        {"reported_length": _LENGTH + 1},
        {"aead_required_length": _LENGTH},
        {
            "reported_length": _LENGTH - 1,
            "returned_length": _LENGTH - 1,
            "aead_data_length": _LENGTH - 1,
        },
    ],
    ids=("unwritten", "partial", "geometry", "pointer", "overreported", "size-request", "short"),
)
def test_aead_supplied_match_requires_coherent_delivery(
    tmp_path: Path, action: str, shape: str, change: dict[str, Any]
) -> None:
    normal = _message_match(action, shape)
    contradictory = {**normal, "context": {**normal["context"], **change}}
    profile = _read(
        tmp_path / "matches.jsonl",
        (OBSERVATION_PROPERTY, contradictory),
        (OBSERVATION_PROPERTY, normal),
    )
    operations, segments, _ = _operations(profile)
    evidence = operations[_MECHANISM][f"CKF_MESSAGE_{action.upper()}"]
    assert evidence["aead_message_data"] == {"match": 1}
    assert evidence["passed_matches_by_method"] == {"known_answer": 1}
    assert evidence["passed"] == {"match": 1}
    assert len(segments) == 1
    invalid, accepted = profile["attempts"]
    assert invalid["collection"] == "inconclusive" and invalid["observations"] == []
    assert accepted["collection"] == "passed" and accepted["observations"] == [normal]
    assert not valid_observation(contradictory) and valid_observation(normal)


def test_aead_match_receipt_requires_reported_length(tmp_path: Path) -> None:
    missing_length = _message_match("Encrypt", "message")
    del missing_length["context"]["reported_length"]
    profile = _read(tmp_path / "no-reported-length.jsonl", (OBSERVATION_PROPERTY, missing_length))
    (attempt,) = profile["attempts"]
    assert not attempt["observations"]
    assert not _operations(profile)[0]


def test_coherent_generated_and_legacy_matches_keep_coverage(tmp_path: Path) -> None:
    generated = _message_match("Encrypt", "message_multipart")
    generated["parameters"].update(check_method="independent_implementation", iv_form="generated")
    generated["context"]["iv_changed_after_data"] = True
    legacy = _message_match("Encrypt", "message")
    legacy["context"] = {"call_shape": "message", "returned_stage": "C_MessageEncryptFinal"}
    profile = _read(
        tmp_path / "controls.jsonl",
        (OBSERVATION_PROPERTY, generated),
        (OBSERVATION_PROPERTY, legacy),
    )
    assert [attempt["observations"] for attempt in profile["attempts"]] == [[generated], [legacy]]
    operations, _, _ = _operations(profile)
    evidence = operations[_MECHANISM]["CKF_MESSAGE_ENCRYPT"]
    assert evidence["aead_message_data"] == {"match": 1}
    assert evidence["passed_matches_by_method"] == {
        "known_answer": 1,
        "independent_implementation": 1,
    }


def _classic_error(action: str, stage: str) -> dict[str, Any]:
    return {
        "operation": f"C_{action}",
        "stage": f"C_{action}{stage}",
        "mechanism_id": _MECHANISM,
        "ckr": _DEVICE_ERROR,
        "context": {
            "call_shape": "multipart",
            "init_ckr": _DEVICE_ERROR if stage == "Init" else 0,
            "completed_steps": 0 if stage == "Init" else 3,
        },
    }


def _message_final_error(action: str) -> dict[str, Any]:
    match = _message_match(action, "message_multipart")
    context = dict(match["context"])
    stage = context.pop("returned_stage")
    context["aead_final_ckr"] = _DEVICE_ERROR
    return {
        "operation": match["operation"],
        "stage": stage,
        "mechanism_id": _MECHANISM,
        "ckr": _DEVICE_ERROR,
        "context": context,
    }


@pytest.mark.parametrize("action", ("Encrypt", "Decrypt"))
@pytest.mark.parametrize("stage", ("Init", "Final"))
@pytest.mark.parametrize(
    "fields", ({"aead_data_comparison": "match"}, {"aead_next_index": 0}), ids=("data", "next")
)
def test_classic_error_cannot_claim_message_progress(
    tmp_path: Path, action: str, stage: str, fields: dict[str, Any]
) -> None:
    classic = _classic_error(action, stage)
    injected = {**classic, "context": {**classic["context"], **fields}}
    final = _message_final_error(action)
    profile = _read(
        tmp_path / "errors.jsonl",
        (ERROR_PROPERTY, injected),
        (ERROR_PROPERTY, classic),
        (ERROR_PROPERTY, final),
    )
    operations, segments, _ = _operations(profile)
    cipher = operations[_MECHANISM][f"CKF_{action.upper()}"]
    message = operations[_MECHANISM][f"CKF_MESSAGE_{action.upper()}"]
    assert "aead_message_data" not in cipher
    assert cipher["partial"] == 1 and not cipher["passed"]
    assert message["aead_message_data"] == {"match": 1}
    assert message["partial"] == 1 and not message["passed"] and not segments
    invalid, accepted, checked = profile["attempts"]
    assert invalid.get("measurement_error") is None
    assert accepted["measurement_error"] == classic
    assert checked["measurement_error"] == final
    assert not valid_error(injected) and valid_error(classic) and valid_error(final)


@pytest.mark.parametrize("action", ("Encrypt", "Decrypt"))
def test_coverage_requires_message_family_and_coherent_data_receipt(
    tmp_path: Path, action: str
) -> None:
    classic = _classic_error(action, "Init")
    final = _message_final_error(action)
    profile = _read(tmp_path / "views.jsonl", (ERROR_PROPERTY, classic), (ERROR_PROPERTY, final))
    # Exercise coverage independently of admission with an inconsistent supplied view.
    classic_view, message_view = profile["attempts"]
    classic_view["measurement_error"]["context"]["aead_data_comparison"] = "match"
    message_view["measurement_error"]["context"]["aead_data_stage"] = final["stage"]
    operations, _, _ = _operations(profile)
    assert all("aead_message_data" not in op for op in operations[_MECHANISM].values())


@pytest.mark.parametrize("action", ("Encrypt", "Decrypt"))
@pytest.mark.parametrize("shape", ("message", "message_multipart"))
@pytest.mark.parametrize(
    ("mechanism", "parameters", "observed", "change"),
    [
        (
            ck.CKM_AES_CCM,
            {"iv_length": 12},
            {"iv_length_after_data": 12},
            {"iv_length_after_data": 13},
        ),
        (
            ck.CKM_CHACHA20_POLY1305,
            {"iv_bits": 96},
            {"iv_bits_after_data": 96},
            {"iv_bits_after_data": 104},
        ),
        (
            ck.CKM_AES_CCM,
            {"iv_form": "caller"},
            {"iv_changed_after_data": False, "iv_changed_on_data": True},
            {"iv_changed_after_data": True},
        ),
        (
            ck.CKM_AES_CCM,
            {"iv_form": "generated", "check_method": "independent_implementation"},
            {"iv_changed_after_data": True, "iv_changed_on_data": False},
            {"iv_changed_after_data": False},
        ),
    ],
    ids=("ccm-bytes", "chacha-bits", "caller-changed", "generated-unchanged"),
)
def test_aead_supplied_match_requires_coherent_iv_facts(
    tmp_path: Path,
    action: str,
    shape: str,
    mechanism: ck.CKM,
    parameters: dict[str, Any],
    observed: dict[str, Any],
    change: dict[str, Any],
) -> None:
    normal = _message_match(action, shape)
    normal["mechanism"] = str(mechanism)
    normal["parameters"].update(parameters)
    normal["context"].update(observed)
    contradictory = {**normal, "context": {**normal["context"], **change}}
    mismatch = {
        **contradictory,
        "oracle": {**normal["oracle"], "comparison": "mismatch"},
        "context": {**contradictory["context"], "aead_data_comparison": "mismatch"},
    }
    profile = _read(
        tmp_path / "iv-facts.jsonl",
        (OBSERVATION_PROPERTY, contradictory),
        (OBSERVATION_PROPERTY, normal),
        (OBSERVATION_PROPERTY, mismatch),
    )
    operations, _, _ = _operations(profile)
    evidence = operations[int(mechanism)][f"CKF_MESSAGE_{action.upper()}"]
    assert evidence["aead_message_data"] == {"match": 1, "mismatch": 1}
    assert evidence["passed_matches_by_method"] == {normal["parameters"]["check_method"]: 1}
    assert evidence["passed"] == {"match": 1, "mismatch": 1}
    assert [attempt["observations"] for attempt in profile["attempts"]] == [
        [],
        [normal],
        [mismatch],
    ]
    assert not valid_observation(contradictory)
    assert valid_observation(normal) and valid_observation(mismatch)


def test_aead_generated_match_accepts_missing_iv_facts(tmp_path: Path) -> None:
    declared_only = _message_match("Encrypt", "message")
    declared_only["parameters"].update(iv_form="generated", iv_length=12)
    observed_only = {
        **declared_only,
        "parameters": {"iv_form": "generated", "check_method": "known_answer"},
        "context": {**declared_only["context"], "iv_length_after_data": 13},
    }
    profile = _read(
        tmp_path / "optional-iv-facts.jsonl",
        (OBSERVATION_PROPERTY, declared_only),
        (OBSERVATION_PROPERTY, observed_only),
    )
    assert [attempt["observations"] for attempt in profile["attempts"]] == [
        [declared_only],
        [observed_only],
    ]
    operations, _, _ = _operations(profile)
    evidence = operations[_MECHANISM]["CKF_MESSAGE_ENCRYPT"]
    assert evidence["passed_matches_by_method"] == {"known_answer": 2}


_IV_CAPACITY_CASES = (
    (ck.CKM_AES_CCM, "iv_length", 12),
    (ck.CKM_CHACHA20_POLY1305, "iv_bits", 96),
)


@pytest.mark.parametrize("action", ("Encrypt", "Decrypt"))
@pytest.mark.parametrize("shape", ("message", "message_multipart"))
@pytest.mark.parametrize(
    ("mechanism", "field", "length"), _IV_CAPACITY_CASES, ids=("bytes", "bits")
)
def test_aead_supplied_match_requires_iv_to_fit_backing_capacity(
    tmp_path: Path, action: str, shape: str, mechanism: ck.CKM, field: str, length: int
) -> None:
    observed = f"{field}_after_data"
    normal = _message_match(action, shape)
    normal["mechanism"] = str(mechanism)
    normal["parameters"].update(iv_capacity=12, **{field: length})
    normal["context"][observed] = length
    oversized = {
        **normal,
        "parameters": {**normal["parameters"], field: length + 1},
        "context": {**normal["context"], observed: length + 1},
    }
    profile = _read(
        tmp_path / "iv-capacity.jsonl",
        (OBSERVATION_PROPERTY, oversized),
        (OBSERVATION_PROPERTY, normal),
    )
    operations, _, _ = _operations(profile)
    evidence = operations[int(mechanism)][f"CKF_MESSAGE_{action.upper()}"]
    assert evidence["aead_message_data"] == {"match": 1}
    assert evidence["passed_matches_by_method"] == {"known_answer": 1}
    assert evidence["passed"] == {"match": 1}
    invalid, accepted = profile["attempts"]
    assert invalid["collection"] == "inconclusive" and invalid["observations"] == []
    assert accepted["collection"] == "passed" and accepted["observations"] == [normal]
    assert not valid_observation(oversized) and valid_observation(normal)


@pytest.mark.parametrize(
    ("mechanism", "field", "length"), _IV_CAPACITY_CASES, ids=("bytes", "bits")
)
def test_aead_match_accepts_spare_or_unspecified_iv_capacity(
    tmp_path: Path, mechanism: ck.CKM, field: str, length: int
) -> None:
    spare = _message_match("Encrypt", "message")
    spare["mechanism"] = str(mechanism)
    spare["parameters"].update(iv_capacity=13, **{field: length})
    spare["context"][f"{field}_after_data"] = length
    capacity_unknown = {**spare, "parameters": dict(spare["parameters"])}
    length_unknown = {**spare, "parameters": dict(spare["parameters"])}
    del capacity_unknown["parameters"]["iv_capacity"]
    del length_unknown["parameters"][field]
    profile = _read(
        tmp_path / "spare-iv-capacity.jsonl",
        (OBSERVATION_PROPERTY, spare),
        (OBSERVATION_PROPERTY, capacity_unknown),
        (OBSERVATION_PROPERTY, length_unknown),
    )
    assert [attempt["observations"] for attempt in profile["attempts"]] == [
        [spare],
        [capacity_unknown],
        [length_unknown],
    ]
    operations, _, _ = _operations(profile)
    evidence = operations[int(mechanism)]["CKF_MESSAGE_ENCRYPT"]
    assert evidence["passed_matches_by_method"] == {"known_answer": 3}


@pytest.mark.parametrize("action", ("Encrypt", "Decrypt"))
@pytest.mark.parametrize("shape", ("message", "message_multipart"))
@pytest.mark.parametrize(
    ("byte_side", "bit_side"),
    [
        ("parameters", "parameters"),
        ("context", "context"),
        ("parameters", "context"),
        ("context", "parameters"),
    ],
    ids=("declared-pair", "observed-pair", "declared-bytes", "declared-bits"),
)
def test_aead_supplied_match_requires_consistent_iv_units(
    tmp_path: Path, action: str, shape: str, byte_side: str, bit_side: str
) -> None:
    byte_field = "iv_length" if byte_side == "parameters" else "iv_length_after_data"
    bit_field = "iv_bits" if bit_side == "parameters" else "iv_bits_after_data"
    normal = _message_match(action, shape)
    normal["mechanism"] = str(ck.CKM_CHACHA20_POLY1305)
    normal["parameters"]["iv_capacity"] = 13
    normal[byte_side][byte_field] = 12
    normal[bit_side][bit_field] = 96
    contradictory = {**normal, byte_side: {**normal[byte_side], byte_field: 13}}

    profile = _read(
        tmp_path / "iv-units.jsonl",
        (OBSERVATION_PROPERTY, contradictory),
        (OBSERVATION_PROPERTY, normal),
    )
    operations, _, _ = _operations(profile)
    evidence = operations[int(ck.CKM_CHACHA20_POLY1305)][f"CKF_MESSAGE_{action.upper()}"]
    assert evidence["aead_message_data"] == {"match": 1}
    assert evidence["passed_matches_by_method"] == {"known_answer": 1}
    assert evidence["passed"] == {"match": 1}
    invalid, accepted = profile["attempts"]
    assert invalid["collection"] == "inconclusive" and invalid["observations"] == []
    assert accepted["collection"] == "passed" and accepted["observations"] == [normal]
    assert not valid_observation(contradictory) and valid_observation(normal)


@pytest.mark.parametrize(
    ("iv_parameters", "iv_facts"),
    [
        (
            {"iv_capacity": 12, "iv_length": 12, "iv_bits": 96},
            {"iv_length_after_data": 12, "iv_bits_after_data": 96},
        ),
        (
            {"iv_capacity": 13, "iv_length": 12, "iv_bits": 96},
            {"iv_length_after_data": 12, "iv_bits_after_data": 96},
        ),
        ({"iv_bits": 96}, {"iv_bits_after_data": 96}),
    ],
    ids=("consistent", "spare-capacity", "bits-only"),
)
def test_aead_match_accepts_coherent_or_single_unit_iv_facts(
    tmp_path: Path, iv_parameters: dict[str, int], iv_facts: dict[str, int]
) -> None:
    receipt = _message_match("Encrypt", "message")
    receipt["mechanism"] = str(ck.CKM_CHACHA20_POLY1305)
    receipt["parameters"].update(iv_parameters)
    receipt["context"].update(iv_facts)
    profile = _read(tmp_path / "iv-unit-controls.jsonl", (OBSERVATION_PROPERTY, receipt))
    (attempt,) = profile["attempts"]
    assert valid_observation(receipt) and attempt["observations"] == [receipt]
    operations, _, _ = _operations(profile)
    assert operations[int(ck.CKM_CHACHA20_POLY1305)]["CKF_MESSAGE_ENCRYPT"][
        "passed_matches_by_method"
    ] == {"known_answer": 1}
