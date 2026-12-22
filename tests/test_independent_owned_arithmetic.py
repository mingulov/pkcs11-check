"""Actual owned subprocess controls. The children run only fixed stdlib arithmetic."""

from __future__ import annotations

import json
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

from pkcs11_check.core.file_runner import (
    _execute_local_process,
    _LocalProcess,
    _LocalProcessOutcome,
    _peak_owned_child_intervals,
    _prepare_local_process,
)
from pkcs11_check.core.local_workers import (
    Assignment,
    Handback,
    PreparedTarget,
    UnitOutcome,
    WorkerStop,
    WorkUnit,
    schedule_units,
)

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned POSIX child control")

# It cannot import the suite, a fixture plugin, or a token provider. Peer
# markers are necessary for the healthy path and bound distinct live children.
_ARITHMETIC = r"""
import json
import sys
import time
from pathlib import Path

coord, which, report, mode = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
assert Path.cwd() == report.parent
(coord / str(which)).touch(exist_ok=False)
deadline = time.monotonic() + 4
while not (coord / str(1 - which)).exists():
    assert time.monotonic() < deadline
    time.sleep(0.01)
if mode == "stop":
    time.sleep(10)
number = (7, 9)[which]
seen = sum(range(1, 2 * number, 2))
assert seen == number * number
report.write_text(json.dumps({"index": which, "square": seen}), encoding="ascii")
"""


@pytest.mark.parametrize("will_stop", [False, True])
def test_distinct_owned_arithmetic_children_overlap_and_reap(
    tmp_path: Path, will_stop: bool
) -> None:
    private_root = tmp_path / "private"
    private_root.mkdir(mode=0o700)
    coordinator = tmp_path / "coordination"
    coordinator.mkdir(mode=0o700)
    alias = ("a", "b")
    targets = tuple(PreparedTarget(a, f"test-resource-{a}", "test-generation") for a in alias)
    units = tuple(WorkUnit(f"test-square-{a}", (a,)) for a in alias)
    plans: dict[int, _LocalProcess] = {}
    stopped = WorkerStop()
    seen: list[UnitOutcome[_LocalProcessOutcome]] = []
    committed: list[UnitOutcome[_LocalProcessOutcome]] = []
    observed_two = threading.Event()

    def book(item: Assignment) -> None:
        plans[item.issue_order] = _prepare_local_process(
            lambda report: (
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _ARITHMETIC,
                str(coordinator),
                str(item.unit_index),
                str(report),
                "stop" if will_stop else "go",
            ),
            env={},
            target_environment=lambda env: env,
            timeout=7,
            private_root=private_root,
        )

    def execute(item: Assignment, stop: WorkerStop) -> Handback[_LocalProcessOutcome]:
        actual = _execute_local_process(plans[item.issue_order], stop)
        return Handback(item, actual.raw_code, actual.state == "reaped", actual)

    def verify(item: Assignment, handback: Handback[_LocalProcessOutcome]) -> bool:
        path = plans[item.issue_order].report
        if not path.is_file():
            return False
        return handback.payload.retained and json.loads(path.read_bytes()) == {
            "index": item.unit_index,
            "square": (49, 81)[item.unit_index],
        }

    def fence_on_both() -> None:
        cutoff = time.monotonic() + 5
        while time.monotonic() < cutoff:
            if all((coordinator / str(i)).is_file() for i in range(2)):
                observed_two.set()
                break
            time.sleep(0.01)
        stopped.request()

    observer = threading.Thread(target=fence_on_both, daemon=True) if will_stop else None
    if observer is not None:
        observer.start()
    result = schedule_units(
        units,
        targets,
        requested=2,
        host_limit=2,
        record_issue=book,
        execute=execute,
        stage=seen.append,
        commit=committed.append,
        stop=stopped,
        verify=verify,
    )
    if observer is not None:
        observer.join(6)
        assert not observer.is_alive() and observed_two.is_set()
    assert result.admitted == result.peak == 2
    assert len(plans) == len(seen) == len(committed) == 2
    assert len({plan.directory for plan in plans.values()}) == 2
    assert [row.assignment.unit_index for row in committed] == [0, 1]
    observed_pids = set()
    actual_children: list[_LocalProcessOutcome] = []
    intervals: list[tuple[int, int]] = []
    for item in committed:
        assert item.handback is not None
        actual = item.handback.payload
        actual_children.append(actual)
        assert actual.state == "reaped" and actual.retained
        assert actual.observation is not None and type(actual.observation.get("pid")) is int
        observed_pids.add(actual.observation["pid"])
        private = plans[item.assignment.issue_order].directory / "process.json"
        stamps = json.loads(private.read_bytes())["owned_child_interval"]
        start, end = stamps["spawn_return_ns"], stamps["reap_observed_ns"]
        assert type(start) is int and type(end) is int and 0 < start < end
        assert "owned_child_interval" not in actual.observation
        intervals.append((start, end))
        if will_stop:
            assert not item.accepted
            assert actual.raw_code in (-signal.SIGINT, -signal.SIGKILL)
            assert not plans[item.assignment.issue_order].report.exists()
        else:
            assert item.accepted and actual.raw_code == 0
    assert len(observed_pids) == 2
    assert max(start for start, _ in intervals) < min(end for _, end in intervals)
    assert _peak_owned_child_intervals(actual_children) == 2


def test_owned_peak_never_invents_intervals_from_missing_or_untimed_results() -> None:
    from dataclasses import replace

    first = _LocalProcessOutcome("reaped", 0, None, 1.0, True, 100, 200)
    later = replace(first, spawn_return_ns=200, reap_observed_ns=250)
    assert _peak_owned_child_intervals((first, later)) == 1
    assert _peak_owned_child_intervals((first, replace(later, reap_observed_ns=None))) is None
    assert _peak_owned_child_intervals((first, None)) is None
    assert _peak_owned_child_intervals((replace(first, retained=False),)) is None
    assert (
        _peak_owned_child_intervals((_LocalProcessOutcome("not-started", None, None, 0.0, True),))
        == 0
    )
