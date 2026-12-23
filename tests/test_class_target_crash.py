"""After a crash, a class or function target goes on like a whole file does.

The tests below run real child processes: every started test leaves a line in a
file, so nothing depends on what a report says.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core._unit_discovery import discover_auto_isolation_units
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.file_runner import run_isolated_pytest_units
from tests._child_crash import CRASH

_BODY = """
import time
from pathlib import Path

import pytest


def _ran(name):
    with Path(__file__).with_name("ran.txt").open("a", encoding="utf-8") as out:
        out.write(name + "\\n")
    if name in {ending}:
        {how}


class TestOne:
    @pytest.mark.parametrize("name", ["a", "b", "c::d"])
    def test_many(self, name):
        _ran(name)

    def test_x(self):
        _ran("x")

    class TestInner:
        def test_deep(self):
            _ran("deep")


class TestOneMore:
    def test_other(self):
        _ran("other")

    def test_last(self):
        _ran("last")


class TestThird:
    def test_third(self):
        _ran("third")
"""

MANY = ["a", "b", "c::d"]
ONE = [*MANY, "x", "deep"]
MORE = ["other", "last"]
_ARGS = ["-q", "-p", "no:cacheprovider", "--timeout-method=thread"]


def _product(tmp_path: Path, *ending: str, how: str = CRASH) -> str:
    path = tmp_path / "test_product.py"
    path.write_text(_BODY.format(ending=set(ending) or "()", how=how), encoding="utf-8")
    return str(path)


def _run(tmp_path: Path, *targets: str, timeout: int = 30, **options: Any) -> int:
    """What ``test --isolation auto`` does with these targets."""
    args = [*_ARGS, f"--timeout={timeout}"]
    items: list[CollectedPytestItem] = []
    units = discover_auto_isolation_units(
        list(targets), tmp_path, pytest_args=args, collected_out=items
    )
    return run_isolated_pytest_units(
        units,
        args,
        collected_items=items,
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=tmp_path / "policy.json",
        report_config=IsolatedReportConfig(
            "json", tmp_path / "results.json", tmp_path / "report.jsonl"
        ),
        console=Console(file=io.StringIO()),
        **{"resume": False, "stop_on_failure": False, "granularity": "mixed", **options},
    )


def _ran(tmp_path: Path) -> list[str]:
    return (tmp_path / "ran.txt").read_text(encoding="utf-8").splitlines()


def _summary(tmp_path: Path) -> dict[str, Any]:
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    return {key: value for key, value in results["summary"].items() if value}


@pytest.fixture(autouse=True)
def _no_inherited_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTEST_ADDOPTS", "")


@pytest.mark.parametrize(
    ("selector", "tests"),
    [("", [*ONE, *MORE, "third"]), ("::TestOne", ONE), ("::TestOne::test_many", MANY)],
    ids=["file", "class", "function"],
)
def test_the_tests_after_a_crash_run(tmp_path: Path, selector: str, tests: list[str]) -> None:
    target = _product(tmp_path, "b") + selector
    assert _run(tmp_path, target) == 1
    # The second time, the crashing test runs alone.
    assert _ran(tmp_path) == ["a", "b", "b", *tests[2:]]
    summary = _summary(tmp_path)
    assert (summary["crashed"], summary["passed"]) == (1, len(tests) - 1)
    assert summary["total"] == len(tests) and "incomplete" not in summary
    policy = json.loads((tmp_path / "policy.json").read_text(encoding="utf-8"))
    assert "TestOne" not in json.dumps(policy)  # a class is not a crashing test


@pytest.mark.parametrize("selector", ["", "::TestOne", "::TestOne::test_many"])
def test_the_tests_after_a_timeout_run(tmp_path: Path, selector: str) -> None:
    target = _product(tmp_path, "b", how="time.sleep(60)") + selector
    assert _run(tmp_path, target, timeout=3) == 1
    assert set(MANY) <= set(_ran(tmp_path))
    assert _summary(tmp_path)["incomplete"] is True


def test_the_crash_limit_names_every_test_that_did_not_run(tmp_path: Path) -> None:
    target = f"{_product(tmp_path, 'a', 'b', 'x')}::TestOne"
    assert _run(tmp_path, target, max_crashes_per_file=2) == 1
    assert _ran(tmp_path) == ["a", "a", "b", "b"]
    summary = _summary(tmp_path)
    assert (summary["crashed"], summary["crash_limited"]) == (2, 3)
    assert summary["incomplete"] is True
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    limited = {
        Path(result["target"].partition("::")[0]).name + "::" + result["target"].partition("::")[2]
        for result in state["results"]
        if result["status"] == "crash_limited"
    }
    assert limited == {
        "test_product.py::TestOne::test_many[c::d]",
        "test_product.py::TestOne::test_x",
        "test_product.py::TestOne::TestInner::test_deep",
    }


# A target counts once for all its timeouts, and every crash in it counts.
@pytest.mark.parametrize(("how", "limit"), [(CRASH, 3), ("time.sleep(60)", 2)])
def test_the_targets_of_one_file_share_its_crash_limit(
    tmp_path: Path, how: str, limit: int
) -> None:
    path = _product(tmp_path, "b", "x", "other", how=how)
    targets = [f"{path}::{name}" for name in ("TestOne", "TestOneMore", "TestThird")]
    assert _run(tmp_path, *targets, timeout=3, max_crashes_per_file=limit) == 1
    assert "third" not in _ran(tmp_path)
    summary = _summary(tmp_path)
    assert summary["crash_limited"] >= 1 and summary["incomplete"] is True


def test_a_run_with_a_crash_limit_can_be_resumed(tmp_path: Path) -> None:
    path = _product(tmp_path, "b", "x", "other")
    targets = [f"{path}::{name}" for name in ("TestOne", "TestOneMore", "TestThird")]
    options = {"max_crashes_per_file": 2, "baseline_fingerprint": "disabled list"}
    assert _run(tmp_path, *targets, **options) == 1
    before = _ran(tmp_path)
    assert "other" not in before and "third" not in before
    assert _run(tmp_path, *targets, resume=True, **options) == 1  # not "a different run"
    assert _summary(tmp_path)["incomplete"] is True


def test_a_crash_without_a_test_splits_only_the_target(tmp_path: Path) -> None:
    target = f"{_product(tmp_path)}::TestOne"
    (tmp_path / "conftest.py").write_text(
        "def pytest_collection_finish(session):\n"
        "    if len(session.items) > 1 and not session.config.option.collectonly:\n"
        f"        {CRASH}\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, target) == 1
    assert _ran(tmp_path) == ONE
    summary = _summary(tmp_path)
    assert (summary["passed"], summary["crashed"]) == (len(ONE), 1)


@pytest.mark.parametrize("test", ["test_many[b]", "test_x"])
def test_a_single_test_is_not_repeated(tmp_path: Path, test: str) -> None:
    target = f"{_product(tmp_path, 'b', 'x')}::TestOne::{test}"
    assert _run(tmp_path, target) == 1
    assert len(_ran(tmp_path)) == 1
    summary = _summary(tmp_path)
    assert summary["crashed"] == summary["total"] == 1
