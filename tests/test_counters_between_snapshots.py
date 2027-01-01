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
from pkcs11_check.core import call_counters
from tests._durability_fakes import _broken_writer, _collect_crashed88, _read_sidecar, engaged  # noqa: F401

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


def _records(folder: Path, program: str, every: int, *arguments: str) -> list[dict[str, Any]]:
    """Let a process die and collect what it leaves, as the runner does."""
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
    command = [sys.executable, "-c", program, str(every), *arguments]
    done = subprocess.run(command, env=env, timeout=120, check=False, capture_output=True)
    assert done.returncode == 77, done.stderr.decode()
    records = _collect_crashed88(counters, folder / f"every-{every}.jsonl", returncode=77)
    return [_without_the_process(record) for record in records]


def _without_the_process(value: Any) -> Any:
    """``value`` without what differs between two runs of the same program."""
    if isinstance(value, dict):
        skip = {"pid", "worker_uuid", "birth"}
        return {key: _without_the_process(each) for key, each in value.items() if key not in skip}
    return [_without_the_process(each) for each in value] if isinstance(value, list) else value


def _what_is_left(folder: Path, every: int, tests: int, dies: str) -> dict[str, Any]:
    records = _records(folder, _VICTIM, every, str(tests), dies)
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


_OTHER_EVIDENCE = """
import os, sys
from pkcs11_check.core import call_counters as counters

counters._WINDOWS_PER_SNAPSHOT = int(sys.argv[1])
what, place = sys.argv[2], sys.argv[3]

def note():
    if what == "a lost helper":
        counters.note_lost_probe(parent_uuid="e" * 32, probe_seq=6)
    elif what == "a lost helper without a name":
        counters.note_lost_probe()
    else:
        counters.note_probe_spawned(probe_seq=3, slot="probe-3.json", pid=2**22 + 1)

for number in range(5):
    before = counters.take_snapshot()
    counters.record_call("C_Digest", module="m")
    counters.record_return("C_Digest", 0, module="m")
    if number == 2 and place == "in a test":
        note()
    counters.publish_test_window(f"a.py::t{number}", counters.diff_snapshots(
        before, counters.take_snapshot()))
    if number == 2 and place == "between tests":
        note()
os._exit(77)
"""


@pytest.mark.parametrize("place", ["in a test", "between tests"])
@pytest.mark.parametrize(
    "what", ["a lost helper", "a lost helper without a name", "a started helper"]
)
def test_what_is_known_of_helpers_is_kept_too(tmp_path: Path, what: str, place: str) -> None:
    often = _records(tmp_path, _OTHER_EVIDENCE, 1, what, place)
    seldom = _records(tmp_path, _OTHER_EVIDENCE, 64, what, place)
    assert seldom == often


def _publish(nodeid: str) -> None:
    before = call_counters.take_snapshot()
    call_counters.record_call("C_Digest", module="m")
    call_counters.record_return("C_Digest", 0, module="m")
    window = call_counters.diff_snapshots(before, call_counters.take_snapshot())
    call_counters.publish_test_window(nodeid, window)


def test_a_started_helper_is_in_the_snapshot_after_its_test(engaged: Path) -> None:  # noqa: F811
    """The runner has to wait for it, and the journal does not name it."""
    _publish("a.py::t0")
    call_counters.note_probe_spawned(probe_seq=3, slot="probe-3.json", pid=2**22 + 1)
    _publish("a.py::t1")
    saved = _read_sidecar()
    assert saved["journal_seq"] == 2
    assert [each["probe_seq"] for each in saved["spawned_children"]] == [3]


def test_what_could_not_be_written_is_in_the_snapshot_after_its_test(
    engaged: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _publish("a.py::t0")
    with monkeypatch.context() as broken:
        broken.setattr(call_counters, "write_sidecar_atomic", _broken_writer)
        broken.setattr(call_counters.WalSink, "persist", lambda *_a: _broken_writer(None, None))
        with pytest.raises(durability.CounterPersistenceError):
            call_counters.note_lost_probe()
    assert call_counters.persistence_pending()
    _publish("a.py::t1")
    assert _read_sidecar()["probes_lost"] == 1
    assert not call_counters.persistence_pending()


def test_usual_tests_write_no_snapshot(engaged: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    _publish("a.py::t0")
    written: list[object] = []
    original = call_counters.write_sidecar_atomic
    monkeypatch.setattr(
        call_counters, "write_sidecar_atomic", lambda *a: (written.append(a), original(*a))
    )
    for number in range(1, 64):
        _publish(f"a.py::t{number}")
    assert len(written) == 1
