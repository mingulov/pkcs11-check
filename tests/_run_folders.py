"""Folders of invented runs for the tests of the report page."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

FILE = "src/pkcs11_check/testcases/test_example.py"
_KEYS = ("passed", "failed", "skipped", "xfailed", "xpassed", "error", "crashed", "timeout")


def finding(outcome: str, text: str, **more: Any) -> dict[str, Any]:
    """A record as a test makes it. ``call`` is only in reports of 0.5.1 and later."""
    severity = "HIGH" if outcome == "fail" else "LOW"
    return {"outcome": outcome, "reason": "self_contradiction", "severity": severity} | {
        "summary": text,
        **more,
    }


def refused(function: str, answer: str, mechanism: str | None = None) -> dict[str, Any]:
    call = {"function": function, "answer": answer}
    if mechanism:
        call["mechanism"] = mechanism
    text = f"{function}: Unexpected CK_RV {answer}; expected one of: CKR_OK"
    return finding("fail", text, reason="unclassified", call=call)


def helper_died(text: str, kind: str = "signal") -> tuple[str, dict[str, Any]]:
    """A test that failed because a process that it had started crashed or did not answer."""
    detail = {"termination": {"kind": kind}}
    return "failed", finding("fail", text, reason="crash", detail=detail)


def _record(name: str, outcome: str, given: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "TestReport",
        "nodeid": f"{FILE}::{name}",
        "when": "call",
        "outcome": {"xfailed": "skipped"}.get(outcome, outcome),
        "longrepr": None,
        "user_properties": [],
    }
    if isinstance(given, dict):
        record["user_properties"] = [["pkcs11_classification", [given]]]
        given = given["summary"]
    if outcome == "xfailed":
        record["wasxfail"] = given
    elif outcome == "skipped":
        record["longrepr"] = [FILE, 1, f"Skipped: {given}"]
    elif outcome == "failed":
        record["longrepr"] = {"reprcrash": {"message": given}}
    return record


def module_facts(**more: Any) -> dict[str, Any]:
    """What a run of 0.5.1 records about its module."""
    return {
        "file": {"basename": "libexample.so", "size_bytes": 4096, "sha256": "ab" * 32},
        "manufacturer_id": "Example Works",
        "library_description": "Example token library",
        "library_version": "1.4",
        "slot": {"flags": 1, "hardware_version": "1.0", "firmware_version": "2.0"},
        "token": {
            "manufacturer": "Example Works",
            "model": "Model E",
            "flags": 0x40D,
            "max_session_count": 0,
            "max_rw_session_count": 0,
            "min_pin_length": 4,
            "max_pin_length": 64,
            "total_public_memory": None,
            "total_private_memory": None,
        },
        "crypto_libraries": [{"name": "OpenSSL", "version": "3.5.5", "file": "libcrypto.so.3"}],
        "mechanism_info": {
            "CKM_AES_GCM": {"min_key_size": 16, "max_key_size": 32, "flags": 0x300},
            "CKM_ML_DSA": {"min_key_size": 1312, "max_key_size": 2592, "flags": 0x2800},
        },
        **more,
    }


def run_folder(
    folder: Path,
    tests: Mapping[str, tuple[str, Any]],
    *,
    version: str = "0.5.1",
    module: dict[str, Any] | None = None,
    units: Sequence[dict[str, Any]] = (),
    provenance: Mapping[str, Any] | None = None,
    coverage: Mapping[str, Any] | None = None,
    **more: Any,
) -> Path:
    """Write ``results.json`` and ``report.jsonl``. ``tests``: name to outcome and finding.

    A crashed test has no record in the log of a real run, only an entry in the results.
    """
    folder.mkdir(parents=True)
    total = Counter(outcome for outcome, _ in tests.values())
    entries = [
        {"nodeid": f"{FILE}::{name}", "outcome": outcome, "longrepr": given}
        for name, (outcome, given) in tests.items()
        if outcome not in ("passed", "skipped")
    ]
    own: dict[str, Any] = {"target": FILE, "tests": entries}
    if "summary" not in more:
        own["counts"] = {key: total[key] for key in _KEYS if total[key]}
    results = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {key: total[key] for key in _KEYS}
        | {"total": total.total(), "incomplete": False}
        | dict(more.pop("summary", {})),
        "units": [own, *units],
        "provenance": {
            "framework": {"version": version},
            "platform": {"machine": "x86_64", "os": {"id": "fedora", "version_id": "44"}},
            "module": module_facts() if module is None else module,
            "environment": {"interface": "3.2", "slots": 1},
            **(provenance or {}),
        },
        "coverage": dict(coverage or {}),
        **more,
    }
    (folder / "results.json").write_text(json.dumps(results), encoding="utf-8")
    lines = [
        json.dumps(_record(name, outcome, given))
        for name, (outcome, given) in tests.items()
        if outcome not in ("crashed", "timeout", "error")
    ]
    (folder / "report.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder


def with_sessions(run: Path) -> None:
    """Give each test its three parts, and the log a begin and an end, which a list needs."""
    log = run / "report.jsonl"
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for row in map(json.loads, log.read_text(encoding="utf-8").splitlines()):
        other = {**row, "outcome": "passed", "longrepr": None, "user_properties": []}
        other.pop("wasxfail", None)
        rows += [{**other, "when": "setup"}, row, {**other, "when": "teardown"}]
    rows.append({"$report_type": "SessionFinish", "exitstatus": 1})
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
