"""The parent of a run hands test reports on without parsing them (core.report_log)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core._durability_claims import _committed_and_claims
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from pkcs11_check.core._run_units import FileKeys, normalize_policy_file_key
from pkcs11_check.core.report_log import (
    NOT_PARSED,
    is_test_report_line,
    iter_report_log_lines,
    iter_report_log_records,
)

_WORKER = "0123456789abcdef0123456789abcdef"


def _line(record: dict[str, Any]) -> bytes:
    return json.dumps(record).encode() + b"\n"


def _ours(name: str = "t.py::test_a", **more: Any) -> dict[str, Any]:
    """A test report with the order of the plugin: the name of the test at the end."""
    return {
        "location": ["t.py", 1, "test_a"],
        "outcome": "passed",
        "when": "call",
        **more,
        "nodeid": name,
        "$report_type": "TestReport",
    }


def _of_pytest(name: str = "t.py::test_a") -> dict[str, Any]:
    return {"nodeid": name, "when": "call", "outcome": "passed", "$report_type": "TestReport"}


def _entry(pid: int = 7, calls: int = 2, **more: Any) -> dict[str, Any]:
    by_rv = {"0": {"name": "CKR_OK", "count": calls}}
    functions = {"C_Sign": {"calls": calls, "by_rv": by_rv}}
    buckets = {"test": {"calls": calls, "by_fn": functions}}
    return {
        "pid": pid,
        "worker_uuid": _WORKER,
        "isolation": "auto",
        "run_id": "r1",
        **more,
        "total_calls": calls,
        "by_module": {"/m.so": {"calls": calls, "buckets": buckets}},
    }


def _with_entry(name: str, entry: dict[str, Any]) -> dict[str, Any]:
    return _ours(name, user_properties=[["pkcs11_call_counters", entry]], when="teardown")


@pytest.mark.parametrize(
    "record",
    [
        _ours(),
        _of_pytest(),
        _ours('t.py::t["$report_type"]\\'),
        {"inner": {"$report_type": "SessionStart"}, "$report_type": "TestReport"},
    ],
)
def test_a_test_report_is_known_by_its_line(record: dict[str, Any]) -> None:
    assert is_test_report_line(_line(record))
    assert is_test_report_line(_line(record).rstrip(b"\n"))


@pytest.mark.parametrize(
    "line",
    [
        _line({"$report_type": "SessionStart"}),
        _line({"nodeid": "", "$report_type": "CollectReport"}),
        # A record that only contains one.
        _line({"nodeid": "x", "inner": _ours()}),
        # What a write leaves that broke off, with the next record behind it.
        _line(_ours())[:40] + _line(_ours()),
        _line(_of_pytest())[:20] + _line(_of_pytest()),
        _line({"$report_type": "SessionStart"})[:9] + _line(_ours()),
        _line(_ours())[:40],
        b"\n",
    ],
)
def test_every_other_line_is_parsed(line: bytes) -> None:
    assert not is_test_report_line(line)


def test_a_reader_gets_only_the_test_reports_it_asks_for(tmp_path: Path) -> None:
    log = tmp_path / "report.jsonl"
    start, other = {"$report_type": "SessionStart"}, {"$report_type": "CallCountersReport"}
    asked = _ours("t.py::test_b")
    log.write_bytes(b"".join(map(_line, (start, _ours(), asked, other))) + _line(_ours())[:30])
    invalid: list[int] = []

    records = list(
        iter_report_log_records(
            log, needs=lambda line: b"test_b" in line, on_invalid=lambda: invalid.append(1)
        )
    )

    assert records == [start, NOT_PARSED, asked, other]
    assert records[1] is NOT_PARSED
    assert invalid == [1]


def test_a_line_goes_with_its_record(tmp_path: Path) -> None:
    log = tmp_path / "report.jsonl"
    records = [{"$report_type": "SessionStart"}, _ours(), {"$report_type": "SessionFinish"}]
    log.write_bytes(b"\n".join(map(_line, records)))

    got = list(iter_report_log_lines(log))

    assert [raw for raw, _ in got] == [_line(record) for record in records]
    assert [record is NOT_PARSED for _, record in got] == [False, True, False]


def test_one_pass_finds_what_the_readers_of_the_counters_find() -> None:
    receipt = {"worker_uuid": "f" * 32, "probe_seq": 3}
    lines = [
        _line({"$report_type": "SessionStart"}),
        _line(_ours("t.py::without")),
        _line(_with_entry("t.py::plain", _entry())),
        _line(_with_entry("t.py::probe", _entry(receipts=[receipt]))),
        _line(_with_entry("t.py::proof", _entry(consumed_probes=[{**receipt, "probe_seq": 4}]))),
        _line(_with_entry("t.py::broken", {**_entry(), "total_calls": 99})),
        _line(_of_pytest()),
    ]

    others, (_sessions, entries, _lenient), claims, _of_sessions = _committed_and_claims(lines)

    assert others == lines[:1]
    assert entries == durability._committed_from_jsonl_lines(lines)[1]
    assert entries == {(_WORKER, f"t.py::{name}") for name in ("plain", "probe", "proof")}
    assert claims == durability._claimed_receipts_from_jsonl_lines(lines)
    assert claims == {_WORKER: {("f" * 32, 3), ("f" * 32, 4)}}


def _counters(tmp_path: Path, *records: dict[str, Any]) -> dict[str, Any] | None:
    log = tmp_path / "report.jsonl"
    log.write_bytes(b"".join(map(_line, records)))
    return extract_call_counters_from_jsonl(log)


_START = {"$report_type": "SessionStart"}
_FINISH = {"$report_type": "SessionFinish", "exitstatus": 0}
_MARKER = {"$report_type": "IsolatedUnitReport", "target": "t.py", "attempt": 0}


def test_the_entries_of_a_dead_process_are_read_where_they_are(tmp_path: Path) -> None:
    tests = [_with_entry(f"t.py::test_{n}", _entry(calls=n + 1)) for n in range(3)]

    dead = _counters(tmp_path, _MARKER, _START, *tests)

    assert dead is not None
    assert dead["total_calls"] == 6
    assert dead["complete"] is False
    assert [row["total_calls"] for row in dead["by_process"]] == [6]


def test_the_total_of_a_process_counts_instead_of_its_tests(tmp_path: Path) -> None:
    total = {"$report_type": "CallCountersReport", "probes_lost": 0, **_entry(calls=5)}
    tests = [_with_entry(f"t.py::test_{n}", _entry()) for n in range(3)]

    whole = _counters(tmp_path, _MARKER, _START, *tests, total, _FINISH)

    assert whole is not None
    assert whole["total_calls"] == 5
    assert whole["complete"] is True


def test_an_entry_that_is_not_valid_is_no_evidence(tmp_path: Path) -> None:
    # Its line looks like a good one; only the numbers in it do not fit.
    broken = _with_entry("t.py::test_a", {**_entry(), "total_calls": 99})
    without = _counters(tmp_path, _MARKER, _START, _ours(), _FINISH)

    assert _counters(tmp_path, _MARKER, _START, broken, _FINISH) == without


def test_a_path_is_resolved_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []
    real = Path.resolve
    monkeypatch.setattr(
        Path, "resolve", lambda path, *a, **k: (asked.append(str(path)), real(path, *a, **k))[1]
    )
    keys = FileKeys()

    assert {keys[str(tmp_path / "x")] for _ in range(5)} == {str(real(tmp_path / "x"))}
    assert len(asked) == 1
    assert keys[str(tmp_path / "x")] == normalize_policy_file_key(str(tmp_path / "x"))
