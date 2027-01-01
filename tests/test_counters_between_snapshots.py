"""A process that dies between two snapshots of the counters loses no call of its tests."""

from __future__ import annotations

import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from tests._durability_fakes import _collect_crashed88

_VICTIM = """
import os, sys
from pkcs11_check.core import call_counters as counters

every, tests, dies = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
counters._WINDOWS_PER_SNAPSHOT = every
for number in range(tests):
    before = counters.take_snapshot()
    for name in ("C_DigestInit", "C_Digest")[: 1 + number % 2]:
        counters.record_call(name, module="m")
        counters.record_return(name, number % 3, module="m")
    counters.publish_test_window(f"a.py::t{number}", counters.diff_snapshots(
        before, counters.take_snapshot()))
if dies != "between tests":
    counters.record_call("C_Sign", module="m")
if dies == "after a call":
    counters.record_return("C_Sign", 0, module="m")
os._exit(77)
"""


def _what_is_left(folder: Path, every: int, tests: int, dies: str) -> dict[str, Any]:
    """Let a process die, collect as the runner does, and add up what was found."""
    counters = folder / f"every-{every}"
    counters.mkdir()
    source = str(Path(durability.__file__).resolve().parents[2])
    env = os.environ | {
        "PYTHONPATH": source,
        "PKCS11_CHECK_COUNTERS_DIR": str(counters),
        "PKCS11_CHECK_COUNTERS_UNIT": "a.py",
        "PKCS11_CHECK_COUNTERS_ATTEMPT": "0",
        "PKCS11_CHECK_COUNTERS_ROLE": "unit",
        "PKCS11_CHECK_RUN_ID": "R1",
    }
    command = [sys.executable, "-c", _VICTIM, str(every), str(tests), dies]
    assert subprocess.run(command, env=env, timeout=120, check=False).returncode == 77
    records = _collect_crashed88(counters, folder / f"every-{every}.jsonl", returncode=77)
    calls: Counter[tuple[str, str]] = Counter()
    kinds: Counter[str] = Counter()
    in_flight = []
    for record in records:
        kinds[record["$report_type"]] += 1
        in_flight += [each["fn"] for each in record.get("in_flight", ())]
        for module in record.get("by_module", {}).values():
            for bucket in module["buckets"].values():
                for name, leaf in bucket["by_fn"].items():
                    calls[name, "calls"] += leaf["calls"]
                    for code, answers in leaf["by_rv"].items():
                        calls[name, code] += answers["count"]
    return {"calls": dict(calls), "kinds": dict(kinds), "in_flight": in_flight}


@pytest.mark.parametrize("dies", ["between tests", "in a call", "after a call"])
@pytest.mark.parametrize("tests", [0, 1, 63, 64, 65, 130])
def test_no_call_is_lost_or_counted_twice(tmp_path: Path, tests: int, dies: str) -> None:
    often = _what_is_left(tmp_path, 1, tests, dies)
    seldom = _what_is_left(tmp_path, 64, tests, dies)
    assert seldom == often
    assert seldom["calls"].get(("C_DigestInit", "calls"), 0) == tests
    assert seldom["calls"].get(("C_Digest", "calls"), 0) == tests // 2
    assert seldom["calls"].get(("C_Sign", "calls"), 0) == (dies != "between tests")
