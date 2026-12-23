"""A class or function target must leave out its disabled tests.

The tests below run real child processes: a disabled test that runs leaves a
line in a file, so nothing depends on what a report says.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
from typing import Literal

import pytest
from rich.console import Console

from pkcs11_check.core._run_state import load_run_state, save_run_state
from pkcs11_check.core._unit_discovery import (
    collect_pytest_items_with_skips,
    discover_auto_isolation_units,
    discover_pytest_units,
)
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.file_runner import run_isolated_pytest_units
from pkcs11_check.core.test_selection import (
    DisabledSelectionPlan,
    all_matched_items_disabled,
    build_disabled_selection_plan,
)
from tests._child_crash import CRASH

# Real child processes: slow to start on Windows.
pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

Mode = Literal["auto", "file", "test"]

_BODY = """
import os
from pathlib import Path

import pytest

ENDING = {ending!r}


def _ran(name):
    with Path(__file__).with_name("ran.txt").open("a", encoding="utf-8") as out:
        out.write(name + "\\n")


class TestOne:
    @pytest.mark.parametrize("name", ["a", "b", "c::d"])
    def test_many(self, name):
        _ran(f"many[{{name}}]")

    def test_many_more(self):
        _ran("many_more")

    def test_end(self):
        _ran("end")
        if ENDING == "crash":
            {crash}

    class TestInner:
        def test_deep(self):
            _ran("deep")


class TestOneMore:
    def test_other(self):
        _ran("other")
"""

MANY = {"many[a]", "many[b]", "many[c::d]"}
ONE = MANY | {"many_more", "end", "deep"}
_ARGS = ["-q", "-p", "no:cacheprovider", "--timeout=30", "--timeout-method=thread"]


@pytest.fixture
def product(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("PYTEST_ADDOPTS", "")
    path = tmp_path / "test_product.py"
    path.write_text(_BODY.format(ending="", crash="pass"), encoding="utf-8")
    return path


def _plan(
    targets: list[str], disabled: set[str], mode: Mode, units: list[str] | None = None
) -> tuple[DisabledSelectionPlan, list[CollectedPytestItem]]:
    """What ``test --isolation <mode>`` plans; ``units`` are the ones of a resumed run."""
    root = Path(targets[0].partition("::")[0]).parent
    items = collect_pytest_items_with_skips(targets, _ARGS)[0]
    if units is None and mode == "auto":
        units = discover_auto_isolation_units(targets, root, pytest_args=_ARGS)
    elif units is None:
        units = discover_pytest_units(
            targets, root, granularity="file" if mode == "file" else "test", pytest_args=_ARGS
        )
    plan = build_disabled_selection_plan(
        units=units, disabled_nodeids=disabled, baseline_fingerprint="fp", collected_items=items
    )
    return plan, items


def _run(tmp_path: Path, plan: DisabledSelectionPlan, mode: Mode, *, resume: bool = False) -> int:
    return run_isolated_pytest_units(
        plan.units,
        _ARGS,
        deselect_by_file=plan.deselect_by_file,
        baseline_fingerprint=plan.baseline_fingerprint,
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=None,
        resume=resume,
        stop_on_failure=False,
        console=Console(file=io.StringIO()),
        granularity="mixed" if mode == "auto" else mode,
    )


def _ran(tmp_path: Path) -> list[str]:
    path = tmp_path / "ran.txt"
    return sorted(path.read_text(encoding="utf-8").splitlines()) if path.exists() else []


@pytest.mark.parametrize("mode", ["auto", "file", "test"])
@pytest.mark.parametrize(
    ("target", "disabled", "runs"),
    [
        ("", ["TestOne::test_many[a]"], (ONE | {"other"}) - {"many[a]"}),
        ("TestOne", ["TestOne::test_many[a]"], ONE - {"many[a]"}),
        ("TestOne", ["TestOne::TestInner::test_deep"], ONE - {"deep"}),
        ("TestOne::test_many", ["TestOne::test_many[c::d]"], MANY - {"many[c::d]"}),
        ("TestOne::TestInner", ["TestOne::test_end"], {"deep"}),
    ],
    ids=["file", "class", "nested-class", "function", "disabled-elsewhere"],
)
def test_a_target_runs_without_its_disabled_tests(
    tmp_path: Path, product: Path, target: str, disabled: list[str], runs: set[str], mode: Mode
) -> None:
    target = f"{product}::{target}".removesuffix("::")
    plan, _items = _plan([target], {f"{product}::{d}" for d in disabled}, mode)
    assert _run(tmp_path, plan, mode) == 0
    assert _ran(tmp_path) == sorted(runs)
    assert plan.matched_items == (0 if target.endswith("TestInner") else 1)


@pytest.mark.parametrize("mode", ["auto", "file", "test"])
@pytest.mark.parametrize("target", ["TestOne::test_many", "TestOne::test_many[a]"])
def test_a_target_with_only_disabled_tests_is_dropped(
    product: Path, target: str, mode: Mode
) -> None:
    disabled = {f"{product}::TestOne::test_{name}" for name in MANY}
    plan, items = _plan([f"{product}::{target}"], disabled, mode)
    assert plan.units == []
    assert plan.deselect_by_file == {}
    assert plan.matched_items == len(items)
    assert all_matched_items_disabled(items, disabled)


@pytest.mark.parametrize("mode", ["auto", "file"])
def test_two_targets_in_one_file_keep_their_own_disabled_tests(product: Path, mode: Mode) -> None:
    targets = [f"{product}::TestOne", f"{product}::TestOneMore"]
    disabled = {f"{product}::TestOneMore::test_other", f"{product}::TestOne::test_many[b]"}
    plan, _items = _plan(targets, disabled, mode)
    assert plan.units == [targets[0]]
    assert plan.deselect_by_file.keys() == {targets[0]}
    assert plan.matched_items == 2


@pytest.mark.parametrize("mode", ["auto", "file"])
def test_a_relative_target_and_a_relative_entry(
    tmp_path: Path, product: Path, mode: Mode, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    plan, _items = _plan(
        [os.path.join(".", f"{product.name}::TestOne")],
        {f"{product.name}::TestOne::test_many[a]"},
        mode,
    )
    assert _run(tmp_path, plan, mode) == 0
    assert _ran(tmp_path) == sorted(ONE - {"many[a]"})


@pytest.mark.parametrize("mode", ["auto", "file"])
@pytest.mark.parametrize("entry", ["TestOne::test_many", "TestOne::test_man", "TestOne::gone"])
def test_an_entry_that_names_no_test_still_matches_nothing(
    product: Path, entry: str, mode: Mode
) -> None:
    """The command warns when ``matched_items`` is zero."""
    target = f"{product}::TestOne"
    plan, _items = _plan([target], {f"{product}::{entry}"}, mode)
    assert plan.units == [target]
    assert plan.deselect_by_file == {}
    assert plan.matched_items == 0


@pytest.mark.parametrize("mode", ["auto", "file"])
def test_resume_leaves_out_the_disabled_test_again(
    tmp_path: Path, product: Path, mode: Mode
) -> None:
    targets = [f"{product}::TestOneMore", f"{product}::TestOne"]
    disabled = {f"{product}::TestOne::test_many[a]"}
    first, _items = _plan(targets, disabled, mode)
    # A run that stopped after its first unit.
    state = tmp_path / "state.json"
    assert _run(tmp_path, first, mode) == 0
    saved = load_run_state(state)
    assert saved is not None and len(saved.results) == 2
    del saved.results[1]
    save_run_state(state, saved)
    (tmp_path / "ran.txt").unlink()
    second, _items = _plan(targets, disabled, mode, units=saved.units)
    assert (second.units, second.deselect_by_file) == (first.units, first.deselect_by_file)
    assert _run(tmp_path, second, mode, resume=True) == 0
    assert _ran(tmp_path) == sorted(ONE - {"many[a]"})


@pytest.mark.parametrize("mode", ["auto", "file"])
def test_a_crash_does_not_bring_the_disabled_test_back(
    tmp_path: Path, product: Path, mode: Mode
) -> None:
    product.write_text(_BODY.format(ending="crash", crash=CRASH), encoding="utf-8")
    plan, _items = _plan([f"{product}::TestOne"], {f"{product}::TestOne::test_many[a]"}, mode)
    assert _run(tmp_path, plan, mode) == 1
    ran = _ran(tmp_path)
    assert "end" in ran and "many[a]" not in ran
