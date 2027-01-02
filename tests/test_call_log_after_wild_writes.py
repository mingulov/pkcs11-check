"""A module writes over all files in the memory of its process, which then dies.

Each line of the call log was written before that, so none is lost.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core.call_counters import RUN_ID_ENV

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc/self/maps")

#: What a module does is done by ``ctypes`` here, in the middle of the last call.
_CHILD = """
import ctypes, os, signal, sys
from pkcs11_check.core import call_counters as counters

def write_over_all_files_in_memory(value):
    with open("/proc/self/maps", encoding="utf-8") as file:
        maps = [line.split() for line in file]
    for place, access, _, _, inode, *_ in maps:
        if access == "rw-s" and inode != "0":
            start, end = (int(each, 16) for each in place.split("-"))
            ctypes.memset(start, value, end - start)

calls, value = int(sys.argv[1]), int(sys.argv[2])
for n in range(calls):
    name = "C_Sign" if n < calls - 1 else "C_Verify"
    counters.record_call(name, bucket="test", module="/a/module.so", mech=n % 3)
    if name == "C_Verify":
        write_over_all_files_in_memory(value)
        os.kill(os.getpid(), signal.SIGKILL)
    counters.record_return(name, 0, bucket="test", module="/a/module.so", mech=n % 3)
"""


def _after(folder: Path, calls: int, value: int) -> tuple[dict[str, Any], str]:
    """The calls that the run knows of a process that did this, and how it says that it ended."""
    root = folder / "counters"
    root.mkdir()
    env = os.environ | {
        durability.COUNTERS_DIR_ENV: str(root),
        durability.COUNTERS_UNIT_ENV: "a.py",
        durability.COUNTERS_ROLE_ENV: "unit",
        durability.COUNTERS_ATTEMPT_ENV: "0",
        RUN_ID_ENV: "R1",
    }
    done = subprocess.run(
        [sys.executable, "-c", _CHILD, str(calls), str(value)],
        env=env,
        check=False,
        capture_output=True,
        encoding="utf-8",
    )
    assert done.returncode == -signal.SIGKILL, done.stderr
    log = folder / "report.jsonl"
    log.write_text(
        json.dumps({"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}) + "\n",
        encoding="utf-8",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        records = durability.collect_unit(
            root, unit="a.py", child_jsonl=log, status="crashed", returncode=-9
        )
    [end] = [each["end_state"] for each in records if "end_state" in each]
    counted = [each for each in records if "total_calls" in each]
    return (dict(counted[0]) if counted else {"total_calls": 0}), str(end)


@pytest.mark.parametrize("value", [0, 0x41, 0xFF])
@pytest.mark.parametrize("calls", [1, 40, 2048, 5000])
def test_no_call_is_lost_and_none_is_invented(tmp_path: Path, calls: int, value: int) -> None:
    counted, end = _after(tmp_path, calls, value)
    assert (counted["total_calls"], end) == (calls, "killed")
    assert [(each["fn"], each["count"]) for each in counted["in_flight"]] == [("C_Verify", 1)]
    functions = counted["by_module"]["/a/module.so"]["buckets"]["test"]["by_fn"]
    assert set(functions) <= {"C_Sign", "C_Verify"}
