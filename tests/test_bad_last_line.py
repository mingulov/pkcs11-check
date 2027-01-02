"""The result says if the last line in the call log of a dead process cannot be read."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.counters_schema import is_lost_record

#: The process ends in its third call, so the last line is the beginning of that one.
_CHILD = """
import os
from pkcs11_check.core import call_counters as counters
for n in range(3):
    counters.record_call("C_Sign", bucket="test", module="/a/module.so")
    if n == 2:
        os._exit(9)
    counters.record_return("C_Sign", 0, bucket="test", module="/a/module.so")
"""


def _result_after(folder: Path, damage: Callable[[bytes], bytes]) -> dict[str, Any]:
    root = folder / "counters"
    root.mkdir()
    env = os.environ | {
        durability.COUNTERS_DIR_ENV: str(root),
        durability.COUNTERS_UNIT_ENV: "a.py",
        durability.COUNTERS_ROLE_ENV: "unit",
        durability.COUNTERS_ATTEMPT_ENV: "0",
        RUN_ID_ENV: "R1",
    }
    assert subprocess.run([sys.executable, "-c", _CHILD], env=env, check=False).returncode == 9
    [segment] = root.glob("*.wal-*")
    segment.write_bytes(damage(segment.read_bytes()))
    report = folder / "report.jsonl"
    report.write_text(
        json.dumps({"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}) + "\n",
        encoding="utf-8",
    )
    durability.collect_unit(root, unit="a.py", child_jsonl=report, status="crashed", returncode=9)
    result = extract_call_counters_from_jsonl(report)
    assert result is not None
    return result


@pytest.mark.parametrize(
    ("damage", "calls"),
    [
        (lambda log: log[:-1], 2),
        (lambda log: log[:-30], 2),
        (lambda log: log[:-30] + bytes(29) + b"\n", 2),
        (lambda log: log[:-30] + b"\xff" * 29 + b"\n", 2),
        (lambda log: log + b"something else", 3),
    ],
    ids=["no end", "cut off", "zeros", "no text", "one more"],
)
def test_a_bad_last_line_is_in_the_result(
    tmp_path: Path, damage: Callable[[bytes], bytes], calls: int
) -> None:
    result = _result_after(tmp_path, damage)
    [process] = result["lost_processes"]
    assert (process["bad_last_line"], process["end_state"]) == (True, "crashed")
    assert (result["total_calls"], result["complete"]) == (calls, False)


def test_nothing_is_said_of_a_log_that_ends_as_it_should(tmp_path: Path) -> None:
    result = _result_after(tmp_path, lambda log: log)
    [process] = result["lost_processes"]
    assert "bad_last_line" not in process and process["end_state"] == "crashed"
    assert result["total_calls"] == 3


def test_the_record_has_it_or_does_not_speak_of_it() -> None:
    record = {
        "$report_type": "CallCountersLost",
        "end_state": "crashed",
        "scope_index": 0,
        "pid": 1,
    }
    assert is_lost_record(record) and is_lost_record(record | {"bad_last_line": True})
    assert not any(is_lost_record(record | {"bad_last_line": no}) for no in (False, None, "yes", 1))
