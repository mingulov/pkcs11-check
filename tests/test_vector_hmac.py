"""Independent declaration: one case at a time, never per-operation sampling."""

from __future__ import annotations

import runpy
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.core.vector_coverage import VectorAudit
from pkcs11_check.testcases.acvp import acvp_loader
from tests.test_shard_plan import _capability
from tests.test_vector_coverage import N, W, audit, event


def test_preparation_does_not_count_as_an_operation() -> None:
    case = VectorCase()
    case.prepare()
    proof = dict(W, stage=case.stage)
    row = audit(
        [
            event("setup"),
            event("call", "skipped", proof, wasxfail="setup issue"),
            event("teardown"),
        ],
        "xfailed",
    )
    assert row["state"] == "xfailed" and not row["attempted"]
    with pytest.raises(pytest.fail.Exception):
        case.unsupported_mechanism("TEST", 1)
    case.begin()
    case.checked()
    assert case.stage == "checked"


def test_function_absence_needs_a_typed_observation() -> None:
    case = VectorCase()
    with pytest.raises(pytest.fail.Exception):
        case.unsupported_function("C_CreateObject", "CKR_DEVICE_ERROR")
    assert case.stage == "idle"
    with pytest.raises(pytest.skip.Exception):
        case.unsupported_function("C_CreateObject", "CKR_FUNCTION_NOT_SUPPORTED")
    proof = dict(W, stage=case.stage, reason=case.reason)
    row = audit([event("setup"), event("call", "skipped", proof), event("teardown")], "skipped")
    assert row["state"] == "unsupported" and row["reason"] == {
        "kind": "function-returned-not-supported",
        "name": "C_CreateObject",
        "rv": "CKR_FUNCTION_NOT_SUPPORTED",
    }
    assert not row["attempted"]
    for change in ({"rv": "CKR_DEVICE_ERROR"}, {"name": ""}, {"rv": True}, {"unknown": 1}):
        replay = VectorAudit(
            assigned=(N,), vector_files=("kat/test_row.py",), capability=_capability()
        )
        replay.observe({"$report_type": "SessionStart"})
        replay.observe(event("setup"))
        with pytest.raises(ValueError, match="capability evidence"):
            replay.observe(
                event("call", "skipped", dict(proof, reason={**row["reason"], **change}))
            )


def test_hmac_parameter_and_marker_preserve_every_generated_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Observe exactly what the real loader hands to parametrization. The
    # fixture supplies synthetic rows; no test body or provider is run.
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    sources = []

    def rows(name: str) -> list[dict[str, Any]]:
        sources.append(name)
        return [
            {
                "input": {"tcId": i, "key": "00", "keyLen": 8, "msg": "", "msgLen": 0, "macLen": 8},
                "expected": {"mac": "00"},
                "_source": "acvp:" + name,
                "_vector_id": f"tcId={i}",
            }
            for i in range(1, 151)
        ]

    monkeypatch.setattr(acvp_loader, "load_acvp_vectors", rows)
    path = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
    leaf = runpy.run_path(str(path))
    test = leaf["test_acvp_hmac"]
    markers = {mark.name: mark for mark in test.pytestmark}
    assert "independent_vector" in markers
    assert len(set(sources)) == len(sources) == 10
    expected = [f"{name}-tc{i}" for name in sources for i in range(1, 151)]
    param = markers["parametrize"]
    assert param.kwargs["ids"] == expected
    assert [row_id for row_id, _ in param.args[1]] == expected
    assert len(set(expected)) == 1500
