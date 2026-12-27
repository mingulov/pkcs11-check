"""V1 effect proof, independently of module access and duration priors."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from typing import Any

import pytest

from pkcs11_check.core.vector_coverage import VectorAudit
from tests.test_shard_plan import _capability

N = "kat/test_row.py::test_row[external-tc07]"
W = {"schema": 1, "id": "external-tc07", "stage": "checked", "reason": None}
RAW = "different/machine/testcases/" + N


def event(
    when: str, outcome: str = "passed", witness: dict[str, Any] | None = None, **extra: Any
) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "nodeid": RAW,
        "when": when,
        "outcome": outcome,
        "duration": 0.001,
        "user_properties": [["pkcs11_vector", witness]] if witness else [],
        **extra,
    }


def audit(rows: list[dict[str, Any]], verdict: str = "passed") -> dict[str, Any]:
    obj = VectorAudit(assigned=(N,), vector_files=("kat/test_row.py",), capability=_capability())
    obj.observe({"$report_type": "SessionStart"})
    for row in rows:
        obj.observe(row)
    obj.observe({"$report_type": "SessionFinish", "exitstatus": 0})
    result = obj.finish({N: verdict})
    assert set(result) == {N}
    return result[N]


def normal() -> list[dict[str, Any]]:
    return [event("setup"), event("call", witness=deepcopy(W)), event("teardown")]


def test_label_does_not_replace_an_observation() -> None:
    row = audit(normal())
    assert row["attempted"] and row["checked"] and row["verdict"] == "passed"
    assert row["state"] == "checked" and row["phase_us"] == [1000, 1000, 1000]
    for phase in ("setup", "call"):
        rows = [event(phase, "skipped", longrepr="not supported"), event("teardown")]
        if phase == "call":
            rows[0]["user_properties"] = [["pkcs11_vector", dict(W, stage="idle")]]
            rows.insert(0, event("setup"))
        row = audit(rows, "skipped")
        assert row["state"] == "skipped" and not row["attempted"] and not row["checked"]


@pytest.mark.parametrize(
    "stage,verdict,expected",
    [
        ("attempted", "failed", "failed"),
        ("attempted", "xfailed", "xfailed"),
        ("checked", "xpassed", "xpassed"),
        ("idle", "failed", "failed"),
        ("attempted", "error", "error"),
    ],
)
def test_precedence_retains_attempt(stage: str, verdict: str, expected: str) -> None:
    body = "skipped" if verdict == "xfailed" else ("passed" if verdict == "xpassed" else "failed")
    call = event("call", body, dict(W, stage=stage))
    if verdict.startswith("x"):
        call["wasxfail"] = "known"
    rows = [event("setup"), call, event("teardown", "failed" if verdict == "error" else "passed")]
    result = audit(rows, verdict)
    assert result["state"] == expected
    assert result["attempted"] == (stage != "idle")


def test_typed_absence_requires_negative_catalog_observation() -> None:
    reason = {"kind": "mechanism-not-advertised", "name": "CKM_NOT_PRESENT", "id": 9}

    def skipped(data: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            event("setup"),
            event("call", "skipped", dict(W, stage="unsupported", reason=data)),
            event("teardown"),
        ]

    row = audit(skipped(reason), "skipped")
    assert row["state"] == "unsupported" and row["reason"] == reason
    assert not row["attempted"] and not row["checked"]
    for change in (
        {"id": 1},
        {"name": "TEST"},
        {"name": "CKM_TEST"},
        {"id": True},
        {"kind": "general-error"},
        {"raw": "unexpected"},
        {"name": ""},
    ):
        with pytest.raises(ValueError):
            audit(skipped({**reason, **change}), "skipped")


def test_unknown_capability_does_not_legalize_a_missing_dataset() -> None:
    data = {"kind": "missing-data"}
    row = audit(
        [
            event("setup"),
            event("call", "skipped", dict(W, stage="unavailable", reason=data)),
            event("teardown"),
        ],
        "skipped",
    )
    assert row["state"] == "unavailable" and not row["attempted"]


@pytest.mark.parametrize(
    "choice",
    [
        "missing",
        "missing_setup",
        "missing_teardown",
        "permuted",
        "duplicate_setup",
        "duplicate_call",
        "foreign",
        "no_witness",
        "duplicate_witness",
        "broken_id",
        "wrong_schema",
        "invalid_reason",
        "unverified_pass",
        "generic_skip_after_start",
        "masked_skip_with_witness",
        "torn_phase",
        "invalid_duration",
        "negative_duration",
        "impossible_setup",
        "changed_outcome",
        "wrong_ledger",
        "alias",
        "bad_wasxfail",
        "unchecked_xpass",
        "unknown_phase",
    ],
)
def test_inconsistent_vector_receipts_refuse(choice: str) -> None:
    rows = normal()
    verdict = "passed"
    proof = rows[1]["user_properties"][0][1]
    if choice == "missing":
        rows = []
    elif choice == "missing_setup":
        rows.pop(0)
    elif choice == "missing_teardown":
        rows.pop()
    elif choice == "permuted":
        rows.reverse()
    elif choice == "duplicate_setup":
        rows.insert(1, rows[0])
    elif choice == "duplicate_call":
        rows.insert(2, rows[1])
    elif choice == "foreign":
        rows.append(event("call", nodeid="test_other.py::test_any"))
    elif choice == "no_witness":
        rows[1]["user_properties"] = []
    elif choice == "duplicate_witness":
        rows[1]["user_properties"] *= 2
    elif choice == "broken_id":
        proof["id"] = "different-vector"
    elif choice == "wrong_schema":
        proof["schema"] = True
    elif choice == "invalid_reason":
        proof["reason"] = {"kind": "missing-data"}
    elif choice == "unverified_pass":
        proof["stage"] = "attempted"
    elif choice == "generic_skip_after_start":
        proof["stage"] = "attempted"
        rows[1]["outcome"] = "skipped"
        verdict = "skipped"
    elif choice == "masked_skip_with_witness":
        rows[1]["outcome"] = "skipped"
        verdict = "skipped"
    elif choice == "torn_phase":
        rows[1].pop("outcome")
    elif choice == "invalid_duration":
        rows[1]["duration"] = True
    elif choice == "negative_duration":
        rows[1]["duration"] = -1
    elif choice == "impossible_setup":
        rows[0]["outcome"] = "skipped"
    elif choice == "changed_outcome":
        rows[1]["outcome"] = "failed"
    elif choice == "wrong_ledger":
        verdict = "xfailed"
    elif choice == "alias":
        rows.append(event("call", witness=W, nodeid=N))
    elif choice == "bad_wasxfail":
        rows[1]["wasxfail"] = []
    elif choice == "unchecked_xpass":
        proof["stage"] = "idle"
        rows[1]["wasxfail"] = "expected"
        verdict = "xpassed"
    elif choice == "unknown_phase":
        rows[0]["when"] = "other"
    else:
        raise AssertionError(choice)
    with pytest.raises(ValueError):
        audit(rows, verdict)


def test_matching_aliases_are_ambiguous_without_path_proof() -> None:
    other = "nested/" + N
    obj = VectorAudit(
        assigned=(N, other),
        vector_files=("kat/test_row.py", "nested/kat/test_row.py"),
        capability=_capability(),
    )
    obj.observe({"$report_type": "SessionStart"})
    with pytest.raises(ValueError, match="ambiguous vector file origin"):
        obj.observe(event("setup", nodeid="prefix/" + other))


def test_typed_absence_rejects_advertisement_even_without_metadata() -> None:
    obj = VectorAudit(
        assigned=(N,),
        vector_files=("kat/test_row.py",),
        capability=replace(_capability(), effective_catalog=()),
    )
    reason = {"kind": "mechanism-not-advertised", "name": "CKM_TEST", "id": 9}
    rows = [
        event("setup"),
        event("call", "skipped", dict(W, stage="unsupported", reason=reason)),
        event("teardown"),
    ]
    obj.observe({"$report_type": "SessionStart"})
    with pytest.raises(ValueError, match="capability evidence"):
        for row in rows:
            obj.observe(row)
        obj.finish({N: "skipped"})


def test_duration_is_observed_not_imputed() -> None:
    rows = normal()
    for seconds in (0, 0.000001, 2, 10**12):
        rows[1]["duration"] = seconds
        assert audit(rows)["phase_us"] == [1000, round(seconds * 1_000_000), 1000]

    for invalid in (None, "0", False, float("nan"), float("inf"), 10**12 + 1):
        rows[1]["duration"] = invalid
        with pytest.raises(ValueError, match="invalid vector duration"):
            audit(rows)
    del rows[1]["duration"]
    with pytest.raises(ValueError, match="invalid vector duration"):
        audit(rows)


START = {"$report_type": "SessionStart"}
END = {"$report_type": "SessionFinish", "exitstatus": 0}
DIED = {"$report_type": "ProcessCutOff", "nodeid": RAW, "module_loaded": True}
SECOND = "kat/test_row.py::test_row[external-tc08]"


def second() -> list[dict[str, Any]]:
    rows = normal()
    rows[1]["user_properties"][0][1]["id"] = "external-tc08"
    return [row | {"nodeid": "different/machine/testcases/" + SECOND} for row in rows]


def of_several(rows: list[dict[str, Any]], ledger: dict[str, str]) -> dict[str, dict[str, Any]]:
    obj = VectorAudit(
        assigned=(N, SECOND), vector_files=("kat/test_row.py",), capability=_capability()
    )
    for row in rows:
        obj.observe(row)
    return obj.finish(ledger)


@pytest.mark.parametrize("alone", ["dies again", "passes", "is not tried"])
@pytest.mark.parametrize("verdict", ["crashed", "timeout"])
def test_a_case_whose_process_died_has_the_outcome_of_the_ledger(alone: str, verdict: str) -> None:
    """Nobody knows how far it came; the others keep what they showed."""
    tried = {
        "dies again": [START, event("setup"), DIED],
        "passes": [START, *normal(), END],
        "is not tried": [],
    }[alone]
    rows = [START, event("setup"), DIED, *tried, START, *second(), END]
    result = of_several(rows, {N: verdict, SECOND: "passed"})
    assert (result[N]["state"], result[N]["verdict"]) == (verdict, verdict)
    assert (result[N]["attempted"], result[N]["checked"]) == (None, None)
    assert result[N]["phase_outcomes"] == [None, None, None]
    assert result[SECOND]["state"] == "checked"


@pytest.mark.parametrize(
    ("rows", "ledger"),
    [
        pytest.param(
            [START, event("setup"), DIED, START, *normal(), *second(), END],
            {N: "passed", SECOND: "passed"},
            id="the crash is not in the ledger",
        ),
        pytest.param(
            [START, *normal(), *second(), END],
            {N: "crashed", SECOND: "passed"},
            id="a crash without a dead process",
        ),
        pytest.param(
            [START, event("setup"), {**DIED, "nodeid": None}, START, *second(), END],
            {N: "crashed", SECOND: "passed"},
            id="a dead process without the name of its case",
        ),
        pytest.param(
            [START, *second()[:1], DIED, START, *second(), END],
            {N: "crashed", SECOND: "passed"},
            id="another case was open",
        ),
        pytest.param(
            [START, event("setup"), DIED, *second(), END],
            {N: "crashed", SECOND: "passed"},
            id="a case after the end of its process",
        ),
    ],
)
def test_a_dead_process_proves_nothing_else(
    rows: list[dict[str, Any]], ledger: dict[str, str]
) -> None:
    with pytest.raises(ValueError):
        of_several(rows, ledger)
