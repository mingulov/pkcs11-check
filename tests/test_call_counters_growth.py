"""The work for the calls of a test process that died grows with its tests, and not faster."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import counters_schema
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl


def _report(number: int) -> dict[str, Any]:
    """A test that called a function which no other test calls."""
    calls = {"calls": 1, "by_rv": {"0": {"name": "CKR_OK", "count": 1}}}
    buckets = {"test": {"calls": 1, "by_fn": {f"C_{number}": calls}}}
    by_module = {"m": {"calls": 1, "buckets": buckets}}
    entry = {"pid": 1, "total_calls": 1, "by_module": by_module}
    report = {"$report_type": "TestReport", "nodeid": f"a.py::t{number}", "when": "teardown"}
    return report | {"outcome": "passed", "user_properties": [["pkcs11_call_counters", entry]]}


def test_a_sum_is_not_looked_at_again_for_each_of_its_parts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    looked_at = 0
    is_valid = counters_schema._buckets_valid

    def look(buckets: Any, *, allowed: frozenset[str]) -> bool:
        nonlocal looked_at
        looked_at += sum(len(bucket["by_fn"]) for bucket in buckets.values())
        return is_valid(buckets, allowed=allowed)

    monkeypatch.setattr(counters_schema, "_buckets_valid", look)
    seen = []
    for tests in (50, 100):
        looked_at = 0
        path = tmp_path / f"{tests}.jsonl"
        records = [{"$report_type": "SessionStart"}, *map(_report, range(tests))]
        path.write_text("".join(json.dumps(each) + "\n" for each in records), encoding="utf-8")
        counters = extract_call_counters_from_jsonl(path)
        assert counters is not None and counters["total_calls"] == tests
        seen.append(looked_at)
    assert seen[0] > 0 and seen[1] == 2 * seen[0]
