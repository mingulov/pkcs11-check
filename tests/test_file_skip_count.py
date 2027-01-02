"""How many tests a file has that is skipped as a whole, because the module lacks a mechanism.

The collection before the run has told it already. A second one, for this file alone, is made
only if a test process could select other tests.
"""

from __future__ import annotations

import json
import os
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import _unit_details, file_runner
from pkcs11_check.core.collection import CollectedPytestItem, collect_pytest_items_with_skips
from pkcs11_check.core.nodeids import get_testcases_root
from pkcs11_check.core.pytest_settings import settings_for

_SHIPPED = str(get_testcases_root() / "test_hkdf_data_kat.py")
_REASON = "HKDF_DATA not supported by module"


def _environment() -> dict[str, str]:
    environment = {**os.environ, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
    environment.pop("PYTEST_ADDOPTS", None)
    return environment


def _no_collection(*_: Any, **__: Any) -> list[str]:
    raise AssertionError("the tests of this file are known")


@pytest.fixture(scope="module")
def items() -> list[CollectedPytestItem]:
    found, _ = collect_pytest_items_with_skips(
        [_SHIPPED], settings_for([_SHIPPED]), env=_environment()
    )
    assert len(found) > 2
    return found


@pytest.mark.parametrize("disabled", [0, 1, None], ids=["no test", "one test", "all tests"])
def test_the_list_and_a_collection_of_the_file_give_the_same_count(
    items: list[CollectedPytestItem], monkeypatch: pytest.MonkeyPatch, disabled: int | None
) -> None:
    arguments = settings_for([_SHIPPED])
    off = {f"{_SHIPPED}::{item.nodeid.partition('::')[2]}" for item in items[:disabled]}
    collected = _unit_details._synthetic_file_skip_detail(
        _SHIPPED, _REASON, arguments, _environment(), disabled_nodeids=off
    )
    monkeypatch.setattr(_unit_details, "collect_pytest_nodeids", _no_collection)
    known = [item.nodeid for item in items[len(off) :]]
    counted = _unit_details._synthetic_file_skip_detail(
        _SHIPPED, _REASON, arguments, _environment(), disabled_nodeids=off, known_tests=known
    )
    assert counted == collected
    assert counted["counts"]["skipped"] == len(items) - len(off)


@pytest.mark.parametrize("case", ["options", "settings of a project", "own file", "no list"])
def test_a_file_is_collected_if_a_test_process_could_select_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    unit, arguments, environment = _SHIPPED, settings_for([_SHIPPED]), _environment()
    known: list[str] | None = ["one", "two"]
    if case == "options":
        environment["PYTEST_ADDOPTS"] = "-p a_plugin"
    elif case == "settings of a project":  # the shipped file runs together with an own one
        arguments = []
    elif case == "own file":
        unit = str(tmp_path / "test_own.py")
    else:
        known = None
    monkeypatch.setattr(_unit_details, "collect_pytest_nodeids", lambda *_, **__: ["x::only"])
    detail = _unit_details._synthetic_file_skip_detail(
        unit, _REASON, arguments, environment, known_tests=known
    )
    assert detail["counts"]["skipped"] == 1


def test_a_run_counts_a_skipped_file_without_collecting_it_again(
    items: list[CollectedPytestItem], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.setattr(_unit_details, "collect_pytest_nodeids", _no_collection)
    monkeypatch.setattr(file_runner, "_load_available_mechanisms", lambda _args: [])
    report = tmp_path / "results.json"
    code = file_runner.run_isolated_pytest_units(
        [_SHIPPED],
        [*settings_for([_SHIPPED]), "--p11-manifest", str(tmp_path / "manifest.json")],
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=file_runner.IsolatedReportConfig("json", report),
        resume=False,
        stop_on_failure=False,
        console=Console(file=StringIO(), force_terminal=False),
        granularity="file",
        collected_items=items,
        deselect_by_file={_SHIPPED: {items[0].nodeid}},
    )
    assert code == 0
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert saved["summary"]["skipped"] == len(items) - 1
    (unit,) = saved["units"]
    assert unit["skip_reasons"] == {_REASON: len(items) - 1}
