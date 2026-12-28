"""``--resume`` says that a state file is damaged, and does not end with a traceback."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.core import _run_state
from pkcs11_check.core.preflight import FIRST_LOOK_SECONDS


@pytest.mark.parametrize(
    ("changed", "usable"),
    [
        ({}, True),
        ({"choice": None}, True),
        ({"choice": {"files": ["tests/test_a.py"]}}, True),
        ({"units": ["tests/test_a.py", 7]}, False),
        ({"units": "tests/test_a.py"}, False),
        ({"choice": {"files": 7}}, False),
        ({"choice": {"files": ["tests/test_a.py", 7]}}, False),
    ],
)
def test_names_that_are_no_names(tmp_path: Path, changed: dict[str, Any], usable: bool) -> None:
    state = {"units": ["tests/test_a.py"], "fingerprint": "f", "results": []}
    path = tmp_path / "state.json"
    path.write_text(json.dumps({**state, **changed}), encoding="utf-8")
    assert (test_cmd._unusable_state_reason(path) is None) == usable


def test_the_first_look_at_a_state_changes_no_file(tmp_path: Path) -> None:
    """The run that owns the file may be going on. Only its own guard allows a change."""
    path = tmp_path / "state.json"
    unit = "tests/test_a.py"
    path.write_text(
        json.dumps({"units": [unit], "fingerprint": "f", "results": []}), encoding="utf-8"
    )
    attempt = {
        "target": unit,
        "reason": "daemon-recovery-requeue",
        "status": "failed",
        "returncode": 1,
        "completion_verified": True,
        "attempt": 1,
        "records": [],
    }
    journal = {"$report_type": "RecoveryAttempt", "target": unit, "attempt": attempt}
    _run_state._recovery_attempts_path(path).write_text(
        json.dumps(journal) + "\n", encoding="utf-8"
    )
    cache = _run_state._report_record_cache_path(path, unit)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("{}\n", encoding="utf-8")
    assert test_cmd._unusable_state_reason(path) is None
    assert cache.exists()
    _run_state.load_run_state(path)
    assert not cache.exists(), "the run itself removes it"


@pytest.mark.parametrize(("limit", "expected"), [(5, 10), (180, 180), (900, 900)])
def test_the_first_look_has_the_time_of_a_test(limit: int, expected: int) -> None:
    """A slow module with many mechanisms needs more than a fixed minute."""
    assert test_cmd._preflight_timeout_seconds(limit) == expected


def test_without_the_option_the_first_look_has_its_default() -> None:
    """A plan, a planned shard and plain pytest have no --timeout to follow."""
    option = inspect.signature(test_cmd.test_command).parameters["timeout"].default
    assert option.default == FIRST_LOOK_SECONDS
