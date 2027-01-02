"""A call that was made before is counted in less time, and nothing of its evidence is less."""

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

#: Makes calls as a module would get them, in the quick way or as if each one were new.
_CHILD = """
import os, random, signal, sys
from pkcs11_check.core import call_counters as counters

way, calls, end = sys.argv[1], int(sys.argv[2]), sys.argv[3]
if way == "slow":
    counters._make_ready = lambda *_key: None
chance = random.Random(calls)
MODULE = "/a/module.so"
CALLS = [
    ("C_Login", None), ("C_Sign", 1), ("C_SignInit", 0x1081), ("C_SignInit", 1),
    ("C_\\N{LATIN SMALL LETTER E WITH ACUTE}", 7), ('C_"quoted"\\\\', None),
]
for n in range(calls):
    name, mech = chance.choice(CALLS)
    bucket = chance.choice(["test", "setup_teardown", None])
    rv = chance.choice([0, 0, 0, 0x30, 0x80000001, chance.randrange(1 << 32)])
    counters.record_call(name, bucket=bucket, module=MODULE, mech=mech)
    if n == calls - 1 and end == "in the last call":
        os.kill(os.getpid(), signal.SIGKILL)
    counters.record_return(name, rv, bucket=bucket, module=MODULE, mech=mech)
    if chance.random() < 0.01:
        counters.note_lost_probe(parent_uuid="a" * 32, probe_seq=n)
if end == "after the last call":
    os.kill(os.getpid(), signal.SIGKILL)
"""
_NEW_IN_EACH_RUN = {"worker_uuid", "pid", "timestamp", "birth_token", "sidecar", "digest", "nonce"}


def _run(folder: Path, way: str, calls: int, end: str) -> Path:
    root = folder / way
    root.mkdir()
    env = os.environ | {
        durability.COUNTERS_DIR_ENV: str(root),
        durability.COUNTERS_UNIT_ENV: "a.py",
        durability.COUNTERS_ROLE_ENV: "unit",
        durability.COUNTERS_ATTEMPT_ENV: "0",
        RUN_ID_ENV: "R1",
    }
    done = subprocess.run(
        [sys.executable, "-c", _CHILD, way, str(calls), end],
        env=env,
        check=False,
        capture_output=True,
        encoding="utf-8",
    )
    assert done.returncode == (0 if end == "never" else -signal.SIGKILL), done.stderr
    return root


def _collected(root: Path) -> list[Any]:
    log = root.parent / f"{root.name}.jsonl"
    log.write_text(
        json.dumps({"$report_type": "IsolatedUnitReport", "target": "a.py", "attempt": 0}) + "\n",
        encoding="utf-8",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        records = durability.collect_unit(
            root, unit="a.py", child_jsonl=log, status="crashed", returncode=-9
        )
    return [
        {key: value for key, value in record.items() if key not in _NEW_IN_EACH_RUN}
        for record in records
    ]


@pytest.mark.skipif(sys.platform == "win32", reason="needs SIGKILL")
@pytest.mark.parametrize("end", ["in the last call", "after the last call"])
@pytest.mark.parametrize("calls", [1, 2, 50, 2047, 2048, 2049, 5000])
def test_after_a_sudden_death_all_calls_are_there(tmp_path: Path, calls: int, end: str) -> None:
    quick, slow = (_collected(_run(tmp_path, way, calls, end)) for way in ("quick", "slow"))
    assert quick == slow
    assert sum(each.get("total_calls", 0) for each in quick) == calls


@pytest.mark.parametrize("calls", [0, 3, 5000])
def test_at_the_end_the_files_are_the_same(tmp_path: Path, calls: int) -> None:
    quick, slow = (_run(tmp_path, way, calls, "never") for way in ("quick", "slow"))
    contents = [
        [each.read_bytes() for each in sorted(root.glob("*.wal-*"), key=lambda p: p.name[-8:])]
        for root in (quick, slow)
    ]
    assert contents[0] == contents[1]
