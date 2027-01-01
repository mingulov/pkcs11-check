"""A damaged report log gives the same results as when json.loads read each of its lines."""

from __future__ import annotations

import json
import random
import sys
from collections.abc import Callable
from pathlib import Path
from types import FunctionType
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import report_log
from pkcs11_check.core._durability_claims import _committed_and_claims
from pkcs11_check.core._jsonl_extract import (
    extract_call_counters_from_jsonl,
    extract_coverage_from_jsonl,
    extract_provenance_from_jsonl,
    extract_provisioning_from_jsonl,
)
from pkcs11_check.core._report_records import (
    _report_record_cache_path,
    _write_report_jsonl_from_record_sources,
    _write_unit_report_record_cache_from_jsonl_paths,
    extract_quality_report_evidence_from_jsonl,
)

_WORKER = "0123456789abcdef0123456789abcdef"
_BOUNDS = (b'{"location": ["t.py", 1, "test_a"], ', b'"$report_type": "TestReport"}\n')


def _by_json(raw: bytes) -> dict[str, Any] | None:
    """How every reader read a line before there was a faster way."""
    try:
        line = raw.decode("utf-8").strip()
        record = json.loads(line) if line else None
    except (RecursionError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def _read_by_json(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let every reader make the whole record of each line."""
    other = {
        report_log.parse_report_log_line: _by_json,
        report_log.is_test_report_line: lambda _raw: False,
    }
    for name, module in list(sys.modules.items()):
        if name.startswith("pkcs11_check."):
            for attribute, value in list(vars(module).items()):
                if isinstance(value, FunctionType) and value in other:
                    monkeypatch.setattr(module, attribute, other[value])


def _records(log: Path) -> Any:
    """Which of the records each reader sees, and where a broken line stands between them."""
    seen: list[Any] = []
    for record in report_log.iter_report_log_records(
        log, on_invalid=lambda: seen.append("broken"), needs=lambda _line: False
    ):
        seen.append(record.get("$report_type", "no type"))
    return seen


def _in_order(value: Any) -> Any:
    """The same with a list for each set, because the order of a set depends on its history."""
    if isinstance(value, set):
        return sorted(map(repr, value))
    if isinstance(value, dict):
        return {key: _in_order(each) for key, each in value.items()}
    return [_in_order(each) for each in value] if isinstance(value, tuple) else value


def _of_one_process(log: Path) -> Any:
    """What the parent takes from the log of a process: in parts, as from all lines at once."""
    lines = log.read_bytes().splitlines(keepends=True)
    others, committed, claims, of_sessions = _committed_and_claims(lines)

    for some in (lines, others):
        assert durability._session_claimed_receipts_from_jsonl_lines(some) == of_sessions
    assert durability._committed_from_jsonl_lines(lines) == committed
    assert durability._claimed_receipts_from_jsonl_lines(lines) == claims
    return _in_order((committed, claims, of_sessions))


def _written(path: Path) -> list[Any]:
    """The records of a file in another reader: one in each line, as text."""
    with path.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def _as_shard(log: Path) -> Any:
    state = log.with_name("state.json")
    _write_unit_report_record_cache_from_jsonl_paths(state, "t.py", [log])
    shard = _report_record_cache_path(state, "t.py")
    return _written(shard) if shard.exists() else None


def _merged(log: Path) -> Any:
    state, report = log.with_name("state.json"), log.with_name("merged.jsonl")
    shard = _report_record_cache_path(state, "t.py")
    shard.parent.mkdir(parents=True, exist_ok=True)
    shard.write_bytes(log.read_bytes())
    failure = log.with_name("collection.jsonl")
    failure.write_bytes(_line(_ours("t.py::collected")))
    return [
        _written(report)
        for path in (None, failure)
        if _write_report_jsonl_from_record_sources(
            state,
            units=["t.py"],
            inline_records_by_unit={},
            output_path=report,
            collection_failure_path=path,
        )
    ]


_READERS: dict[str, Callable[[Path], Any]] = {
    "records": _records,
    "coverage": extract_coverage_from_jsonl,
    "provisioning": extract_provisioning_from_jsonl,
    "provenance": extract_provenance_from_jsonl,
    "counters": extract_call_counters_from_jsonl,
    "quality": lambda log: extract_quality_report_evidence_from_jsonl([log]),
    "one process": _of_one_process,
    "shard": _as_shard,
    "merged": _merged,
}


def _results(log: Path) -> dict[str, Any]:
    return {name: repr(read(log)) for name, read in _READERS.items()}


def _line(record: dict[str, Any]) -> bytes:
    return json.dumps(record).encode() + b"\n"


def _ours(name: str = "t.py::test_a", **more: Any) -> dict[str, Any]:
    return {
        "location": ["t.py", 1, "test_a"],
        "outcome": "passed",
        "when": "call",
        **more,
        "nodeid": name,
        "$report_type": "TestReport",
    }


def _entry(pid: int = 7, calls: int = 2, **more: Any) -> dict[str, Any]:
    functions = {"C_Sign": {"calls": calls, "by_rv": {"0": {"name": "CKR_OK", "count": calls}}}}
    return {
        "pid": pid,
        "worker_uuid": _WORKER,
        "isolation": "auto",
        "run_id": "r1",
        **more,
        "total_calls": calls,
        "by_module": {
            "/m.so": {"calls": calls, "buckets": {"test": {"calls": calls, "by_fn": functions}}}
        },
    }


def _counted(name: str, *properties: list[Any], when: str = "teardown") -> dict[str, Any]:
    return _ours(name, when=when, user_properties=list(properties))


_RECEIPT = {"worker_uuid": "f" * 32, "probe_seq": 3}
_CLASSIFIED = [{"reason": "unclassified", "detail": {"rv": 5}}]
_COVERED = {
    "$report_type": "CoverageReport",
    "function_coverage": {
        "available": 2,
        "called_names": ["C_Sign"],
        "called_counts": {"C_Sign": 2},
        "ok_counts": {"C_Sign": 2},
    },
}
_TOTAL = {"$report_type": "CallCountersReport", "probes_lost": 0, **_entry(calls=6)}
_REPORTS = [
    _ours(when="setup"),
    _ours(user_properties=[["pkcs11_claimed_op", "C_Sign"]]),
    _counted("t.py::test_a", ["pkcs11_call_counters", _entry()]),
    _ours("t.py::test_b", user_properties=[["pkcs11_classification", _CLASSIFIED]]),
    _counted("t.py::test_b", ["pkcs11_call_counters", _entry(receipts=[_RECEIPT])]),
    _counted("t.py::test_c", ["pkcs11_call_counters", _entry(pid=8)]),
    {"nodeid": "t.py::test_d", "when": "call", "outcome": "passed", "$report_type": "TestReport"},
]
_LOG = [
    {"$report_type": "ProvenanceReport", "framework": {"version": "1"}},
    {"$report_type": "IsolatedUnitReport", "target": "t.py", "attempt": 0},
    {"$report_type": "SessionStart"},
    *_REPORTS,
    {"$report_type": "ProvisioningReport", "by_class": {"aes": {"ran_via_create": 2}}},
    _COVERED,
    _TOTAL,
    {"$report_type": "SessionFinish", "exitstatus": 0},
]


def _raw(text: bytes) -> bytes:
    """A line that begins and ends like a test report of the plugin."""
    return _BOUNDS[0] + text + b", " + _BOUNDS[1]


_HUGE = b"9" * 5000
_PLAIN = _line(_counted("t.py::test_x", ["pkcs11_call_counters", _entry(pid=9)]))
_CLAIM = b'"when": "call", "outcome": "passed", "nodeid": "t.py::x", "user_properties": '
_DAMAGED: dict[str, bytes] = {
    "nothing": b"",
    "cut": _PLAIN[:200],
    "cut, and the next record behind it": _PLAIN[:200] + _line(_ours()),
    "wrong bytes": _PLAIN.replace(b"test_x", b"test_\xff"),
    "wrong bytes in the round": _PLAIN.replace(b'"r1"', b'"r\xe9"'),
    "cut letter": _PLAIN.replace(b"test_x", b"test_\xc3"),
    "half a pair": _PLAIN.replace(b"test_x", b"test_\xed\xa0\x80"),
    "NUL in a text": _PLAIN.replace(b"test_x", b"test_\0"),
    "NUL before it": b"\0" * 64 + _PLAIN,
    "NUL alone": b"\0" * 64 + b"\n",
    "no JSON": _raw(b"broken"),
    "a comma too much": _raw(b'"when": "call",'),
    "a comma too few": _PLAIN.replace(b'"auto", ', b'"auto" '),
    "a missing quote": _PLAIN.replace(b'"auto", ', b"auto, "),
    "a brace too much": _PLAIN.replace(b'"when"', b'}, "when"'),
    "line end in a text": _PLAIN.replace(b"test_x", b"test_\n"),
    "line feed between": _PLAIN.replace(b', "when"', b',\r"when"'),
    "huge pid": _PLAIN.replace(b'"pid": 9', b'"pid": ' + _HUGE),
    "large pid": _PLAIN.replace(b'"pid": 9', b'"pid": ' + _HUGE[:4000]),
    "huge number of calls": _PLAIN.replace(b'"total_calls": 2', b'"total_calls": ' + _HUGE),
    "huge time": _raw(b'"duration": ' + _HUGE),
    "huge time with a point": _raw(b'"duration": ' + _HUGE + b".5"),
    "a pid with a zero before it": _PLAIN.replace(b'"pid": 9', b'"pid": 09'),
    "a pid that is a text": _PLAIN.replace(b'"pid": 9', b'"pid": "9"'),
    "a pid that is no whole number": _PLAIN.replace(b'"pid": 9', b'"pid": 9.0'),
    "a pid below zero": _PLAIN.replace(b'"pid": 9', b'"pid": -9'),
    "a pid that is true": _PLAIN.replace(b'"pid": 9', b'"pid": true'),
    "two pids": _PLAIN.replace(b'"pid": 9', b'"pid": 9, "pid": 7'),
    "two pids, the other way": _PLAIN.replace(b'"run_id"', b'"pid": 7, "run_id"'),
    "two entries": _line(
        _counted(
            "t.py::test_x",
            ["pkcs11_call_counters", {"run_id": "r1", "pid": 11}],
            ["pkcs11_call_counters", _entry(pid=9)],
        )
    ),
    "an entry of three": _line(
        _counted("t.py::test_x", ["pkcs11_call_counters", _entry(pid=9), 1])
    ),
    "an entry that is a list": _line(_counted("t.py::test_x", ["pkcs11_call_counters", [1]])),
    "an entry inside another": _line(
        _counted("t.py::test_x", ["other", [["pkcs11_call_counters", _entry(pid=9)]]])
    ),
    "another round": _line(
        _counted("t.py::test_x", ["pkcs11_call_counters", _entry(pid=9, run_id="Zürich 1")])
    ),
    "another round, not as ASCII": json.dumps(
        _counted("t.py::test_x", ["pkcs11_call_counters", _entry(pid=7, run_id="Zürich")]),
        ensure_ascii=False,
    ).encode()
    + b"\n",
    "an empty round": _PLAIN.replace(b'"r1"', b'""'),
    "properties are a number": _raw(b'"user_properties": 5'),
    "properties are null": _raw(_CLAIM + b"null"),
    "properties are an object": _raw(_CLAIM + b'{"pkcs11_claimed_op": "C_Sign"}'),
    "properties are a text": _raw(_CLAIM + b'"pkcs11_claimed_op"'),
    "properties are a number, with an entry elsewhere": _raw(
        b'"user_properties": 5, "x": [["pkcs11_call_counters", '
        + json.dumps(_entry(pid=9)).encode()
        + b"]]"
    ),
    "names with escapes": _PLAIN.replace(
        b'"pkcs11_call_counters"', b'"\\u0070kcs11_call_counters"'
    ),
    "a receipt with escapes": _line(
        _counted("t.py::test_x", ["pkcs11_call_counters", _entry(receipts=[_RECEIPT])])
    ).replace(b'"receipts"', b'"\\u0072eceipts"'),
    "a receipt without spaces": _line(
        _counted("t.py::test_x", ["pkcs11_call_counters", _entry(receipts=[_RECEIPT])])
    ).replace(b'"receipts": ', b'"receipts":'),
    "a claim with escapes": _raw(_CLAIM + b'[["\\u0070kcs11_claimed_op", "C_Sign"]]'),
    "a claim of the wrong type": _raw(_CLAIM + b'[["pkcs11_claimed_op", 5]]'),
    "a class with escapes": _raw(
        _CLAIM + b'[["pkcs11\\u005fclassification", [{"reason": "unclassified"}]]]'
    ),
    "a class of the wrong type": _raw(_CLAIM + b'[["pkcs11_classification", 5]]'),
    "two types": _BOUNDS[0] + b'"$report_type": "SessionStart", ' + _BOUNDS[1],
    "two types, the other way": _PLAIN.rstrip(b"}\n") + b', "$report_type": "SessionStart"}\n',
    "a type with escapes": _PLAIN.replace(b'"$report_type"', b'"\\u0024report_type"'),
    "a type of the wrong type": _PLAIN.replace(b'"TestReport"', b'["TestReport"]'),
    "no type": _PLAIN.replace(b', "$report_type": "TestReport"', b""),
    "no name": _PLAIN.replace(b'"t.py::test_x"', b"null"),
    "other spaces": json.dumps(json.loads(_PLAIN), separators=(",", ":")).encode() + b"\n",
    "spaces around it": b"  \t" + _PLAIN.rstrip(b"\n") + b" \t\r\n",
    "odd spaces around it": b"\x0b\x1c" + _PLAIN.rstrip(b"\n") + b"\xc2\xa0\n",
    "blank lines": b"\n  \n\xc2\xa0\n",
    "other JSON": b'[1, 2]\n"TestReport"\n12\nnull\ntrue\n',
    "letters that are not ASCII": _PLAIN.replace(b"test_x", "test_é\u2028".encode()),
    "a lone half with escapes": _PLAIN.replace(b"test_x", b"test_\\ud800"),
    "no number": _raw(b'"duration": NaN, "x": Infinity'),
    "very deep": _raw(b'"x": ' + b"[" * 300 + b"]" * 300),
    "too deep": _raw(b'"x": ' + b"[" * 100_000 + b"]" * 100_000),
}


def _log_with(tmp_path: Path, line: bytes, place: int) -> Path:
    log = tmp_path / "report.jsonl"
    lines = [_line(record) for record in _LOG]
    log.write_bytes(b"".join([*lines[:place], line, *lines[place:]]))
    return log


@pytest.mark.parametrize("damage", _DAMAGED)
@pytest.mark.parametrize("place", [6, len(_LOG)], ids=["inside", "at the end"])
def test_a_damaged_line_counts_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str, place: int
) -> None:
    log = _log_with(tmp_path, _DAMAGED[damage], place)

    now = _results(log)
    _read_by_json(monkeypatch)

    assert now == _results(log)


@pytest.mark.parametrize("total", [True, False], ids=["with the total", "without the total"])
@pytest.mark.parametrize("seed", range(40))
def test_a_log_damaged_at_random_counts_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seed: int, total: bool
) -> None:
    chance = random.Random(seed)
    content = bytearray(b"".join(_line(each) for each in _LOG if total or each is not _TOTAL))
    for _ in range(chance.randint(1, 6)):
        place, size = chance.randrange(len(content)), chance.choice((1, 1, 3, 40, 300))
        new = chance.choice(
            (b"", b"\0", b"\xff", b'"', b"\\", b"{", b"]", b",", b"\n", b"9" * 5000)
        )
        content[place : place + size] = new
    log = tmp_path / "report.jsonl"
    log.write_bytes(bytes(content))

    now = _results(log)
    _read_by_json(monkeypatch)

    assert now == _results(log)


def test_a_broken_line_makes_the_evidence_incomplete(tmp_path: Path) -> None:
    whole = _log_with(tmp_path, b"", 6)
    assert extract_quality_report_evidence_from_jsonl([whole]).status == "complete"

    broken = _log_with(tmp_path, _DAMAGED["wrong bytes"], 6)
    evidence = extract_quality_report_evidence_from_jsonl([broken])

    assert (evidence.status, evidence.malformed_records) == ("partial", 1)


def test_without_the_quicker_parser_each_line_is_read_as_well(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The audit of an archive runs where no other package is installed, or an older one."""
    log = _log_with(tmp_path, b'{"$report_type": "TestReport", "a": tru\n', 6)
    expected = _results(log)
    monkeypatch.setitem(sys.modules, "pydantic_core", None)
    report_log._quick_readers.cache_clear()
    try:
        assert _results(log) == expected
        assert not report_log.is_test_report_line(_BOUNDS[0] + _BOUNDS[1])
        assert report_log.parse_report_log_line(b'{"a": 1}') == {"a": 1}
    finally:
        report_log._quick_readers.cache_clear()
