"""The decision beside the one of pkcs11-check-action v1.3.0 on the same reports.

``V1`` has what v1.3.0 said. Where the decision is another one now, the case names the row of
the table of changes in ``docs/ci.md``, so no other difference can slip in.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.ci_bundle import publish
from pkcs11_check.report.ci_request import CiRequest, FindingsPolicy, Reference
from tests._saved_runs import SAVED, outcome_of, saved_run

NAME = "test_slot.py::TestMechanismDiscovery::test_slot_has_mechanisms"
POLICIES: tuple[FindingsPolicy, ...] = ("auto", "true", "false")
Change = Callable[[dict[str, Any], list[dict[str, Any]]], None]
Folders = tuple[Path, Path | None]


def _changed(folder: Path, name: str, change: Change) -> Path:
    """A copy of a saved run with something changed in both of its files."""
    run = saved_run(folder, name)
    results, log = run / "results.json", run / "report.jsonl"
    data = json.loads(results.read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    change(data, rows)
    results.write_text(json.dumps(data), encoding="utf-8")
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return run


def _fails(data: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    outcome_of(data, rows, NAME, "failed")


def _without(data: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    rows[:] = [row for row in rows if not str(row.get("nodeid")).endswith(NAME)]
    unit = next(one for one in data["units"] if one["target"].endswith("test_slot.py"))
    for counts in (unit["counts"], data["summary"]):
        counts["passed"] -= 1
        if "total" in counts:
            counts["total"] -= 1


def _without_mechanism(data: dict[str, Any], _rows: object) -> None:
    del data["provenance"]["module"]["mechanism_info"]["CKM_SHA256"]


def _other_checker(data: dict[str, Any], _rows: object) -> None:
    data["provenance"]["framework"]["version"] = "0.5.0"


def _other_library(data: dict[str, Any], _rows: object) -> None:
    data["provenance"]["module"]["crypto_libraries"] = [{"name": "Botan", "version": "3.9"}]


def _error(data: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    unit = next(one for one in data["units"] if one["target"].endswith("test_slot.py"))
    for counts in (unit["counts"], data["summary"]):
        counts["error"] = 1
    data["summary"]["total"] += 1
    test = {"nodeid": "C_Finalize", "outcome": "error", "lifecycle": True, "longrepr": "CKR_X"}
    unit["tests"] = [test]
    unit["status"] = "failed"


def cases(root: Path) -> dict[str, Folders]:
    """Each case with the folders of the run and of its baseline."""
    clean, lost = SAVED / "with-ecdsa", SAVED / "without-ecdsa"
    failed = _changed(root / "failed", "with-ecdsa", _fails)
    shorter = _changed(root / "shorter", "with-ecdsa", _without)
    damaged = root / "damaged"
    damaged.mkdir()
    (damaged / "results.json").write_text("{", encoding="utf-8")
    return {
        "clean": (clean, None),
        "crash": (SAVED / "crash", None),
        "no answer": (SAVED / "timeout", None),
        "stopped": (SAVED / "stopped", None),
        "lost token": (SAVED / "lost-token", None),
        "error": (_changed(root / "error", "with-ecdsa", _error), None),
        "failure": (failed, None),
        "the same": (clean, clean),
        "file skipped": (lost, clean),
        "file runs again": (clean, lost),
        "regression": (failed, clean),
        "old failure": (failed, failed),
        "new test fails": (failed, shorter),
        "repaired": (clean, failed),
        "test gone": (shorter, clean),
        "mechanism gone": (_changed(root / "gone", "with-ecdsa", _without_mechanism), clean),
        "old crash": (SAVED / "crash", SAVED / "crash"),
        "old lost token": (SAVED / "lost-token", SAVED / "lost-token"),
        "other checker": (failed, _changed(root / "checker", "with-ecdsa", _other_checker)),
        "other library": (failed, _changed(root / "library", "with-ecdsa", _other_library)),
        "damaged baseline": (clean, damaged),
        "no results": (root, None),
    }


#: Whether v1.3.0 let the job pass under ``auto``, ``true`` and ``false``.
V1 = {
    "clean": (True, True, True),
    "crash": (False, False, True),
    "no answer": (False, False, True),
    "stopped": (False, False, True),
    "lost token": (False, False, True),
    "error": (True, False, True),
    "failure": (True, False, True),
    "the same": (True, True, True),
    "file skipped": (False, False, True),
    "file runs again": (True, True, True),
    "regression": (False, False, True),
    "old failure": (True, True, True),
    "new test fails": (False, False, True),
    "repaired": (True, True, True),
    "test gone": (False, False, True),
    "mechanism gone": (True, True, True),
    "old crash": (True, True, True),
    "old lost token": (True, True, True),
    "other checker": (True, True, True),
    "other library": (False, False, True),
    "damaged baseline": (False, False, False),
    "no results": (False, False, False),
}
_FALSE = "A crash, no answer in time, an error around a test, or an incomplete run, with `false`"
_OLD = "One of these, and the baseline has it too or is missing"
#: The case -> the policies under which it is decided in another way, and the row about it.
CHANGED: dict[str, list[tuple[str, str]]] = {
    "crash": [("false", _FALSE)],
    "no answer": [("false", _FALSE)],
    "stopped": [("false", _FALSE)],
    "lost token": [("false", _FALSE)],
    "error": [("auto", "An error around a test, without a baseline"), ("false", _FALSE)],
    "old failure": [("true", "A failure that the baseline has too, with `true`")],
    "new test fails": [("auto", "A new test fails, or one that was skipped before, with `auto`")],
    "test gone": [("auto true", "Tests that passed are gone")],
    "mechanism gone": [("auto true", "A mechanism is gone, but no test that passed")],
    "old crash": [("auto true false", _OLD)],
    "old lost token": [("auto true false", _OLD)],
    "other checker": [("true", "The baseline is of another version of pkcs11-check")],
    "other library": [("auto", "The baseline has another crypto library or other tests")],
    "damaged baseline": [("auto true false", "The baseline is a damaged file")],
}


@pytest.mark.parametrize("name", V1)
def test_the_decision_is_the_one_of_v1_or_a_change_that_is_written_down(
    tmp_path: Path, name: str
) -> None:
    run, baseline = cases(tmp_path)[name]
    output = tmp_path / "report"
    output.mkdir()
    changed = {policy for policies, _ in CHANGED.get(name, []) for policy in policies.split()}
    for policy, passed in zip(POLICIES, V1[name], strict=True):
        older = Reference(baseline, "main") if baseline else None
        decision = publish(run, output, CiRequest(baseline=older, fail_on_findings=policy))
        assert ((decision.exit_code == 0) is not passed) is (policy in changed), policy


def test_each_change_is_a_row_in_the_documentation() -> None:
    text = (Path(__file__).parents[1] / "docs" / "ci.md").read_text(encoding="utf-8")
    table = text.partition("## Changes from pkcs11-check-action v1")[2]
    rows = {line.split(" | ")[0].removeprefix("| ") for line in table.splitlines() if "|" in line}
    assert {row for changes in CHANGED.values() for _, row in changes} <= rows
