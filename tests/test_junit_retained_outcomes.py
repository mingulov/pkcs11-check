"""A teardown failure is retained next to the call verdict, never over it.

The joint JSON+JUnit path keeps both observations: the unified payload
counts the error while preserving the call outcome, and the XML sidecar
emits the two under distinct testcase identities. Merging them into one
row would erase either what the test decided or that cleanup failed.
"""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree

from pkcs11_check.core.file_runner import (
    postprocess_jsonl_to_unified,
    write_junit_from_results_payload,
)


def _retained_xml(tmp_path: Path, call: dict[str, object]) -> ElementTree.Element:
    """Run one setup/call/teardown-failure report through the joint path."""
    node = {"$report_type": "TestReport", "nodeid": "test_sample.py::test_case"}
    stream = [
        {"$report_type": "SessionStart"},
        {**node, "when": "setup", "outcome": "passed"},
        {**node, **call},
        {**node, "when": "teardown", "outcome": "failed"},
        {"$report_type": "SessionFinish", "exitstatus": 1},
    ]
    log = tmp_path / "run.jsonl"
    log.write_text("\n".join(json.dumps(event) for event in stream) + "\n", encoding="utf-8")
    payload = postprocess_jsonl_to_unified(log, tmp_path / "results.json")
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["error"] == 1
    assert payload["summary"]["incomplete"] is False
    out = tmp_path / "retained.xml"
    write_junit_from_results_payload(out, payload)
    return ElementTree.parse(out).getroot()


def _identities(root: ElementTree.Element) -> set[tuple[str | None, str | None]]:
    cases = root.findall("testcase")
    names = {(case.get("classname"), case.get("name")) for case in cases}
    assert len(cases) == len(names), "XML testcase identities must be distinct"
    return names


def test_pass_then_teardown_error_keeps_single_error_case(tmp_path: Path) -> None:
    root = _retained_xml(tmp_path, {"when": "call", "outcome": "passed"})
    assert _identities(root)
    assert root.get("tests") == "1"
    assert root.get("errors") == "1"
    assert root.get("failures") == "0"
    assert root.get("skipped") == "0"
    assert len(root.findall("./testcase/error")) == 1


def test_failure_then_teardown_error_keeps_both_buckets(tmp_path: Path) -> None:
    root = _retained_xml(tmp_path, {"when": "call", "outcome": "failed"})
    assert len(_identities(root)) == 2
    assert root.get("tests") == "2"
    assert root.get("errors") == "1"
    assert root.get("failures") == "1"
    assert len(root.findall("./testcase/error")) == 1
    assert len(root.findall("./testcase/failure")) == 1


def test_acknowledged_call_then_teardown_error_keeps_both_buckets(tmp_path: Path) -> None:
    root = _retained_xml(
        tmp_path,
        {"when": "call", "outcome": "skipped", "wasxfail": "acknowledged deviation"},
    )
    assert len(_identities(root)) == 2
    assert root.get("tests") == "2"
    assert root.get("errors") == "1"
    assert root.get("skipped") == "1"
    assert len(root.findall("./testcase/error")) == 1
    assert len(root.findall("./testcase/skipped")) == 1
