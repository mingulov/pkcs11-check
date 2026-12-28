"""After a crash, a class or function target goes on like a whole file does.

The tests below run real child processes: every started test leaves a line in a
file, so nothing depends on what a report says.
"""

from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner
from pkcs11_check.core._escalation import (
    _class_and_function_units,
    _count_test_level_crashes_for_file,
)
from pkcs11_check.core._report_writers import write_isolated_json_report
from pkcs11_check.core._run_state import load_run_state
from pkcs11_check.core._run_units import FileRunResult, FileRunState, IsolatedReportConfig
from pkcs11_check.core._unit_discovery import (
    discover_auto_isolation_units,
    discover_pytest_units,
)
from pkcs11_check.core._unit_tests import DeathCount, session_cut_off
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
        {crash}
    if name in {hang}:
        time.sleep(60)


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
# every test starts many processes
pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

_ARGS = ["-q", "-p", "no:cacheprovider", "--timeout-method=thread"]


def _product(tmp_path: Path, *crash: str, hang: str | tuple[str, ...] = ()) -> str:
    path = tmp_path / "test_product.py"
    hang = (hang,) if isinstance(hang, str) else hang
    path.write_text(_BODY.format(ending=crash, hang=hang, crash=CRASH), encoding="utf-8")
    return str(path)


def _add(path: str, test: str, code: str) -> None:
    """Let the test run this code too."""
    text = Path(path).read_text(encoding="utf-8")
    call = f'_ran("{test}")'
    assert call in text
    Path(path).write_text(text.replace(call, f"{call}; {code}"), encoding="utf-8")


def _run(tmp_path: Path, *targets: str, timeout: int = 30, **options: Any) -> int:
    """What ``test --isolation auto`` does with these targets."""
    args = [*_ARGS, f"--timeout={timeout}"]
    items: list[CollectedPytestItem] = []
    if options.get("granularity") == "file":
        units = discover_pytest_units(list(targets), tmp_path, pytest_args=args)
    else:
        units = discover_auto_isolation_units(
            list(targets), tmp_path, pytest_args=args, collected_out=items
        )
    if options.get("resume") and (state := load_run_state(tmp_path / "state.json")):
        units = state.units
    return run_isolated_pytest_units(
        units,
        args,
        collected_items=items,
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=tmp_path / "policy.json",
        report_config=options.pop("report_config", None)
        or IsolatedReportConfig("json", tmp_path / "results.json", tmp_path / "report.jsonl"),
        console=Console(file=options.pop("output", io.StringIO()), width=200),
        **{"resume": False, "stop_on_failure": False, "granularity": "mixed", **options},
    )


def _ran(tmp_path: Path) -> list[str]:
    return (tmp_path / "ran.txt").read_text(encoding="utf-8").splitlines()


def _summary(tmp_path: Path) -> dict[str, Any]:
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    return {key: value for key, value in results["summary"].items() if value}


def _named(tmp_path: Path, outcome: str) -> list[str]:
    """The tests that the report names with this outcome."""
    units = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))["units"]
    return [
        test["nodeid"].partition("::")[2]
        for unit in units
        for test in unit.get("tests", [])
        if test["outcome"] == outcome
    ]


def _not_run(tmp_path: Path) -> list[str]:
    """What the report lists as tests without a result; the number must agree."""
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    names = [name.partition("::")[2] for name in results.get("unfinished_tests", [])]
    assert results.get("unfinished_units", 0) == len(names)
    assert results["summary"]["incomplete"] or not names
    return names


@pytest.fixture
def interrupt(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Raise what Ctrl-C raises when the process for a target would start."""
    real = file_runner._run_outer_tee

    def arm(target: str | None) -> None:
        def run(*args: Any, **kwargs: Any) -> Any:
            if target is not None and kwargs["target"].endswith(target):
                raise KeyboardInterrupt
            return real(*args, **kwargs)

        monkeypatch.setattr(file_runner, "_run_outer_tee", run)

    return arm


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
    target = _product(tmp_path, hang="b") + selector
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


@pytest.mark.parametrize("selector", ["", "::TestOne"])
def test_a_test_that_two_targets_name_runs_and_counts_once(tmp_path: Path, selector: str) -> None:
    path = _product(tmp_path, "a")
    assert _run(tmp_path, f"{path}::TestOne::test_x", path + selector) == 1
    assert _ran(tmp_path).count("x") == 1
    summary = _summary(tmp_path)
    assert summary["total"] == (len(ONE) if selector else len([*ONE, *MORE, "third"]))
    assert (summary["crashed"], summary["passed"]) == (1, summary["total"] - 1)


@pytest.mark.parametrize("selector", ["", "::TestOne"])
def test_a_crash_after_a_timeout_is_counted_and_the_rest_runs(
    tmp_path: Path, selector: str
) -> None:
    path = _product(tmp_path, "x", hang="b")
    assert _run(tmp_path, path + selector, timeout=3) == 1
    assert _ran(tmp_path)[-1] == ("deep" if selector else "third")
    summary = _summary(tmp_path)
    assert (summary["crashed"], summary["timeout"]) == (1, 1)
    assert _named(tmp_path, "crashed") == ["TestOne::test_x"] and _not_run(tmp_path) == []


@pytest.mark.parametrize("selector", ["", "::TestOne"])
def test_a_crash_after_a_timeout_can_reach_the_limit(tmp_path: Path, selector: str) -> None:
    path = _product(tmp_path, "x", hang="b")
    assert _run(tmp_path, path + selector, timeout=3, max_crashes_per_file=2) == 1
    assert _ran(tmp_path) == ["a", "b", "b", "c::d", "x", "x"]
    limited = _named(tmp_path, "crash_limited")
    assert limited[0] == "TestOne::TestInner::test_deep"
    assert len(limited) == (1 if selector else 4)
    assert (_summary(tmp_path)["crashed"], _summary(tmp_path)["timeout"]) == (1, 1)


@pytest.mark.parametrize("selector", ["", "::TestOne"])
def test_a_second_timeout_can_reach_the_limit(tmp_path: Path, selector: str) -> None:
    path = _product(tmp_path, hang=("b", "x"))
    assert _run(tmp_path, path + selector, timeout=3, max_crashes_per_file=2) == 1
    assert _ran(tmp_path) == ["a", "b", "b", "c::d", "x", "x"]
    limited = _named(tmp_path, "crash_limited")
    assert limited[0] == "TestOne::TestInner::test_deep"
    assert len(limited) == (1 if selector else 4)
    assert (_summary(tmp_path).get("crashed", 0), _summary(tmp_path)["timeout"]) == (0, 2)


def test_the_targets_of_one_file_share_its_crash_limit(tmp_path: Path) -> None:
    path = _product(tmp_path, "b", "x", "other")
    targets = [f"{path}::{name}" for name in ("TestOne", "TestOneMore", "TestThird")]
    assert _run(tmp_path, *targets, max_crashes_per_file=3) == 1
    assert _ran(tmp_path)[-2:] == ["other", "other"]
    assert _named(tmp_path, "crash_limited") == ["TestOneMore::test_last", "TestThird::test_third"]
    summary = _summary(tmp_path)
    assert summary["total"] == 8 and summary["incomplete"] is True


def test_every_timeout_in_a_target_counts_for_the_limit(tmp_path: Path) -> None:
    path = _product(tmp_path, hang=("b", "x"))
    targets = [f"{path}::TestOne", f"{path}::TestOneMore"]
    assert _run(tmp_path, *targets, timeout=3, max_crashes_per_file=2) == 1
    assert _ran(tmp_path)[-1] == "x"
    assert _named(tmp_path, "crash_limited") == [
        "TestOne::TestInner::test_deep",
        "TestOneMore::test_other",
        "TestOneMore::test_last",
    ]


@pytest.mark.parametrize("ending", ["crash", "timeout"])
def test_a_single_test_can_reach_the_limit(tmp_path: Path, ending: str) -> None:
    path = _product(tmp_path, "x") if ending == "crash" else _product(tmp_path, hang="x")
    targets = [f"{path}::TestOne::test_x", f"{path}::TestOneMore"]
    assert _run(tmp_path, *targets, timeout=3, max_crashes_per_file=1) == 1
    assert _ran(tmp_path) == ["x"]
    assert _named(tmp_path, "crash_limited") == [
        "TestOneMore::test_other",
        "TestOneMore::test_last",
    ]


@pytest.mark.parametrize(("limit", "deep_runs"), [(2, False), (3, True)])
def test_a_split_target_counts_the_crashes_of_known_tests(
    tmp_path: Path, limit: int, deep_runs: bool
) -> None:
    target = f"{_product(tmp_path, 'a', 'x')}::TestOne"
    # The retry crashes before its first test, so the other tests run one by one.
    (tmp_path / "conftest.py").write_text(
        "import os\n"
        "def pytest_collection_finish(session):\n"
        "    if os.environ.get('PKCS11_CHECK_DESELECT_FILE') and len(session.items) > 1:\n"
        f"        {CRASH}\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, target, max_crashes_per_file=limit) == 1
    assert _ran(tmp_path) == ["a", "a", "b", "c::d", "x", *(["deep"] if deep_runs else [])]


@pytest.mark.parametrize("selector", ["", "::TestOne", "::TestOne::test_x"])
def test_a_resume_reports_the_same_crashes(tmp_path: Path, selector: str) -> None:
    target = _product(tmp_path, "b", "x") + selector
    assert _run(tmp_path, target) == 1
    before = _summary(tmp_path)
    assert before["crashed"] == (1 if selector.endswith("test_x") else 2)
    assert _run(tmp_path, target, resume=True) == 1
    assert _summary(tmp_path) == before


def test_a_confirmation_that_ends_early_does_not_hide_a_crash(tmp_path: Path) -> None:
    path = _product(tmp_path, "b")
    ran = "Path(__file__).with_name('ran.txt').read_text().split().count('x')"
    _add(path, "x", f"__import__('os')._exit(3) if {ran} > 1 else {CRASH}")
    for resume in (False, True):
        assert _run(tmp_path, f"{path}::TestOne", resume=resume) == 1
        assert _summary(tmp_path)["crashed"] == 2
        assert _named(tmp_path, "crashed") == ["TestOne::test_many[b]", "TestOne::test_x"]


def test_a_resume_does_not_change_the_limit_or_the_count(tmp_path: Path, interrupt: Any) -> None:
    path = _product(tmp_path, "b", "x", "other")
    targets = [f"{path}::TestOne", f"{path}::TestOneMore"]
    interrupt("::TestOneMore")
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, *targets, max_crashes_per_file=3)
    interrupt(None)
    assert _run(tmp_path, *targets, max_crashes_per_file=3, resume=True) == 1
    assert _ran(tmp_path)[-2:] == ["other", "other"]
    assert _named(tmp_path, "crash_limited") == ["TestOneMore::test_last"]
    assert _summary(tmp_path)["crashed"] == 3


def test_a_state_of_an_older_version_shows_the_missing_tests(
    tmp_path: Path, interrupt: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _product(tmp_path, "b")
    targets = [f"{path}::TestOne", f"{path}::TestOneMore"]
    interrupt("::TestOneMore")
    # Before 0.4.0 a class target ended with its first crash.
    groups = file_runner._class_and_function_units
    monkeypatch.setattr(file_runner, "_class_and_function_units", lambda *_args: set())
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, *targets)
    monkeypatch.setattr(file_runner, "_class_and_function_units", groups)
    interrupt(None)
    assert _run(tmp_path, *targets, resume=True) == 1
    assert _not_run(tmp_path) == [
        "TestOne::test_many[c::d]",
        "TestOne::test_x",
        "TestOne::TestInner::test_deep",
    ]


FILE_CASES = [("", 6), ("::TestOne", 3), ("::TestOne::test_many", 1)]


@pytest.mark.parametrize(("selector", "missing"), FILE_CASES)
@pytest.mark.parametrize("ending", ["crash", "timeout"])
def test_isolation_file_names_the_tests_that_did_not_run(
    tmp_path: Path, selector: str, missing: int, ending: str
) -> None:
    path = _product(tmp_path, "b") if ending == "crash" else _product(tmp_path, hang="b")
    output = io.StringIO()
    options: dict[str, Any] = {"granularity": "file", "timeout": 3}
    assert _run(tmp_path, path + selector, output=output, **options) == 1
    assert _ran(tmp_path) == ["a", "b"]  # still one process for the target
    names = _not_run(tmp_path)
    assert len(names) == missing and names[0] == "TestOne::test_many[c::d]"
    lines = [line for line in output.getvalue().splitlines() if "no final result" in line]
    assert len(lines) == 1 and f"{missing} test(s)" in lines[0]
    assert "--isolation auto" in lines[0]
    # The state has what a resumed run needs to say the same.
    before = _summary(tmp_path)
    assert _run(tmp_path, path + selector, resume=True, **options) == 1
    assert _not_run(tmp_path) == names and _summary(tmp_path) == before


@pytest.mark.parametrize("ending", ["crashed", "timeout"])
@pytest.mark.parametrize("selector", ["::TestOne", "::TestOne::test_x"])
def test_isolation_file_names_the_test_of_a_target_that_died(
    tmp_path: Path, selector: str, ending: str
) -> None:
    path = _product(tmp_path, "x") if ending == "crashed" else _product(tmp_path, hang="x")
    assert _run(tmp_path, path + selector, granularity="file", timeout=3) == 1
    assert _named(tmp_path, ending) == ["TestOne::test_x"]
    summary = _summary(tmp_path)
    assert summary[ending] == 1
    assert summary["total"] == (4 if selector == "::TestOne" else 1)


@pytest.mark.parametrize("granularity", ["file", "mixed"])
def test_a_crash_in_the_teardown_replaces_the_result_of_its_test(
    tmp_path: Path, granularity: str
) -> None:
    path = tmp_path / "test_product.py"
    path.write_text(
        f"""
import pytest

@pytest.fixture
def end():
    yield
    {CRASH}

class TestOne:
    def test_a(self): pass
    def test_b(self, end): pass
""",
        encoding="utf-8",
    )
    assert _run(tmp_path, f"{path}::TestOne", granularity=granularity) == 1
    assert _named(tmp_path, "crashed") == ["TestOne::test_b"]
    summary = _summary(tmp_path)
    assert (summary["passed"], summary["crashed"], summary["total"]) == (1, 1, 2)


def test_isolation_file_without_a_missing_test_is_complete(tmp_path: Path) -> None:
    target = f"{_product(tmp_path, 'last')}::TestOneMore"
    output = io.StringIO()
    assert _run(tmp_path, target, granularity="file", output=output) == 1
    assert _not_run(tmp_path) == [] and "incomplete" not in _summary(tmp_path)
    assert "no final result" not in output.getvalue()


def test_isolation_file_does_not_list_a_disabled_test(tmp_path: Path) -> None:
    path = _product(tmp_path, "b")
    disabled = {path: {f"{path}::TestOne::test_x"}}
    assert _run(tmp_path, path, granularity="file", deselect_by_file=disabled) == 1
    assert len(_not_run(tmp_path)) == 5 and "TestOne::test_x" not in _not_run(tmp_path)


def test_isolation_file_is_incomplete_when_the_tests_cannot_be_collected(tmp_path: Path) -> None:
    path = _product(tmp_path, "b")
    (tmp_path / "conftest.py").write_text(
        "def pytest_configure(config):\n    assert not config.option.collectonly\n",
        encoding="utf-8",
    )
    output = io.StringIO()
    assert _run(tmp_path, path, granularity="file", output=output) == 1
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert results["unfinished_units"] == 1 and "unfinished_tests" not in results
    assert results["summary"]["incomplete"] is True
    assert "could not be collected" in output.getvalue()


def test_the_junit_report_names_the_tests_that_did_not_run(tmp_path: Path) -> None:
    config = IsolatedReportConfig("junit", tmp_path / "results.xml", tmp_path / "report.jsonl")
    path = _product(tmp_path, "b")
    assert _run(tmp_path, path, granularity="file", report_config=config) == 1
    errors = ET.parse(tmp_path / "results.xml").iter("error")
    messages = [str(e.get("message")) for e in errors if e.get("type") == "incomplete"]
    assert len(messages) == 1 and "test_product.py::TestThird::test_third" in messages[0]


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


def test_a_crash_outside_any_test_is_not_hidden(tmp_path: Path) -> None:
    """Only a crash inside the target itself explains the target's own crash.

    A test that hung with the others and crashed alone has one result, the crash.
    """

    def crashed(target: str, outcome: str = "crashed") -> dict[str, Any]:
        entry = {"nodeid": target, "outcome": outcome}
        return {"counts": {outcome: 1}, "tests": [entry]}

    inner = "test_a.py::TestOne::test_many[b]"
    results = [
        FileRunResult("test_a.py::TestOne", "crashed", -6, 1.0),
        FileRunResult(inner, "crashed", -6, 1.0),
    ]
    state = FileRunState([r.target for r in results], "", results)
    out = tmp_path / "results.json"
    for details, crashes, timeouts in (
        ({inner: crashed(inner)}, 2, 0),
        ({inner: crashed(inner), "test_a.py::TestOne": crashed(inner, "timeout")}, 2, 0),
        ({"test_a.py::TestOne": crashed("test_a.py::TestOneMore::test_other")}, 3, 0),
    ):
        payload = write_isolated_json_report(out, state, per_unit_details=details)
        assert (payload["summary"]["crashed"], payload["summary"]["timeout"]) == (crashes, timeouts)


def test_only_a_target_with_tests_inside_is_a_group() -> None:
    file = file_runner._unit_file_key("test_a.py")
    tests = {file: ["TestOne::test_a", "test_f[1]", "test_g", "test_g[x]"]}
    units = [f"test_a.py::{n}" for n in ("TestOne", "TestOn", "test_f", "test_", "test_g")]
    assert _class_and_function_units(units, tests) == {"test_a.py::TestOne", "test_a.py::test_f"}


AFTER_X = ["TestOne::TestInner::test_deep", "TestOneMore::test_other", "TestOneMore::test_last"]


@pytest.mark.parametrize("granularity", ["file", "mixed"])
@pytest.mark.parametrize("code", [2, 3, 4, 7])
def test_a_module_that_ends_the_process_leaves_named_tests(
    tmp_path: Path, granularity: str, code: int
) -> None:
    path = _product(tmp_path)
    _add(path, "x", f"__import__('os')._exit({code})")
    output = io.StringIO()
    assert _run(tmp_path, path, granularity=granularity, output=output) != 0
    assert _ran(tmp_path) == [*MANY, "x"]
    assert _not_run(tmp_path) == [*AFTER_X, "TestThird::test_third"]
    assert "INCOMPLETE 4 test(s): no final result" in output.getvalue()
    assert _run(tmp_path, path, granularity=granularity, resume=True) != 0
    assert _not_run(tmp_path) == [*AFTER_X, "TestThird::test_third"]


@pytest.mark.parametrize("granularity", ["file", "mixed"])
@pytest.mark.parametrize("code", [2, 3, 4])
def test_an_exit_code_that_pytest_reports_names_no_tests(
    tmp_path: Path, granularity: str, code: int
) -> None:
    path = _product(tmp_path)
    _add(path, "x", f"pytest.exit('stop', returncode={code})")
    assert _run(tmp_path, path, granularity=granularity) != 0
    assert _ran(tmp_path) == [*MANY, "x"]
    assert _not_run(tmp_path) == [] and _summary(tmp_path)["incomplete"] is True


def test_an_error_before_the_session_names_no_tests(tmp_path: Path) -> None:
    path = _product(tmp_path)
    (tmp_path / "conftest.py").write_text(
        "import pytest\n"
        "def pytest_configure(config):\n"
        "    if not config.option.collectonly:\n"
        "        raise pytest.UsageError('bad option')\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, path, granularity="file") != 0
    assert _not_run(tmp_path) == [] and _summary(tmp_path)["incomplete"] is True


def test_the_last_session_of_a_target_decides_whose_exit_code_it_is(tmp_path: Path) -> None:
    start = {"$report_type": "SessionStart"}
    finish = {"$report_type": "SessionFinish", "exitstatus": 3}
    for records, cut_off in (
        ([start, finish], False),
        ([start, start, finish], False),
        ([start, finish, start], True),
        ([start, {**finish, "exitstatus": 0}], True),
        ([], False),
    ):
        state = FileRunState(["a.py"], "", [], report_records_by_unit={"a.py": records})
        assert session_cut_off(state, tmp_path / "state.json", "a.py", 3) is cut_off


def test_a_crash_without_a_test_after_a_timeout_is_a_finding(tmp_path: Path) -> None:
    target = f"{_product(tmp_path, hang='b')}::TestOne"
    # The retry crashes after its last test, as a module can do in C_Finalize.
    (tmp_path / "conftest.py").write_text(
        "import os\n"
        "def pytest_sessionfinish(session):\n"
        "    if os.environ.get('PKCS11_CHECK_DESELECT_FILE') and len(session.items) > 1:\n"
        f"        {CRASH}\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, target, timeout=3) == 1
    assert _ran(tmp_path)[-3:] == ["c::d", "x", "deep"]
    summary = _summary(tmp_path)
    assert (summary["crashed"], summary["timeout"]) == (1, 1)
    units = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))["units"]
    crashes = [t for u in units for t in u.get("tests", []) if t["outcome"] == "crashed"]
    assert len(crashes) == 1 and "no test was running" in crashes[0]["longrepr"]


def test_a_crash_after_a_timeout_counts_when_the_test_passes_alone(tmp_path: Path) -> None:
    path = _product(tmp_path, hang="b")
    # Only the retry has a list of deselected tests.
    _add(path, "x", f"__import__('os').environ.get('PKCS11_CHECK_DESELECT_FILE') and {CRASH}")
    assert _run(tmp_path, f"{path}::TestOne", timeout=3) == 1
    assert _ran(tmp_path)[-3:] == ["x", "x", "deep"]
    assert _named(tmp_path, "crashed") == ["TestOne::test_x"]
    assert (_summary(tmp_path)["crashed"], _summary(tmp_path)["timeout"]) == (1, 1)


def test_a_crash_after_a_timeout_shares_the_limit_of_the_file(tmp_path: Path) -> None:
    path = _product(tmp_path, "other", "x", hang="b")
    targets = [f"{path}::TestOneMore", f"{path}::TestOne"]
    assert _run(tmp_path, *targets, timeout=3, max_crashes_per_file=3) == 1
    assert _ran(tmp_path)[-2:] == ["x", "x"]
    assert _named(tmp_path, "crash_limited") == ["TestOne::TestInner::test_deep"]


def test_a_target_that_was_cut_off_counts_as_its_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = file_runner._run_outer_tee

    def run(*args: Any, **kwargs: Any) -> Any:
        if kwargs["role"] == "retry":
            raise KeyboardInterrupt
        return real(*args, **kwargs)

    monkeypatch.setattr(file_runner, "_run_outer_tee", run)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, f"{_product(tmp_path, 'b')}::TestOne")
    assert _not_run(tmp_path) == [
        "TestOne::test_many[c::d]",
        "TestOne::test_x",
        "TestOne::TestInner::test_deep",
    ]


def test_the_crash_limit_replaces_a_waiting_target_by_its_tests(tmp_path: Path) -> None:
    path = _product(tmp_path, "b")
    targets = [f"{path}::TestOne", f"{path}::TestOneMore"]
    assert _run(tmp_path, *targets, max_crashes_per_file=1) == 1
    state = load_run_state(tmp_path / "state.json")
    assert state is not None
    names = [unit.partition("::")[2] for unit in state.units]
    assert names == ["TestOne", "TestOneMore::test_other", "TestOneMore::test_last"]
    before = _ran(tmp_path)
    assert _run(tmp_path, *targets, max_crashes_per_file=1, resume=True) == 1
    assert _ran(tmp_path) == before and _not_run(tmp_path) == []


def test_a_waiting_test_that_two_targets_name_counts_once(tmp_path: Path) -> None:
    path = _product(tmp_path, "b")
    targets = [f"{path}::TestOne", f"{path}::TestOne::test_x"]
    assert _run(tmp_path, *targets, granularity="file", stop_on_failure=True) == 1
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert [name.partition("::")[2] for name in results["unfinished_tests"]] == [
        "TestOne::test_many[c::d]",
        "TestOne::test_x",
        "TestOne::TestInner::test_deep",
    ]
    assert results["unfinished_units"] == 3


def test_the_crashes_of_a_file_are_counted_in_one_pass() -> None:
    class Processes(list[dict[str, Any]]):
        passes = 0

        def __iter__(self) -> Any:
            self.passes += 1
            return super().__iter__()

    units = [f"test_a.py::test_{number}" for number in range(20)]
    results = [
        FileRunResult(unit, "crashed" if number < 5 else "passed", -6 if number < 5 else 0, 1.0)
        for number, unit in enumerate(units)
    ]
    state = FileRunState(units, "", results)
    file_key = file_runner._unit_file_key("test_a.py")
    processes = Processes(
        {
            "target": result.target,
            "role": "unit",
            "termination": {"kind": "exit", "raw_code": result.returncode},
        }
        for result in results
    )
    state.process_observations = processes
    results.append(FileRunResult("test_b.py::test_0", "crashed", -6, 1.0))  # another file
    assert _count_test_level_crashes_for_file(state, file_key) == DeathCount(own=5)
    assert processes.passes == 1
    state.results = results[5:]  # no crash: nothing to look up
    assert _count_test_level_crashes_for_file(state, file_key) == DeathCount()
    assert processes.passes == 1


_SECOND_IN_A_PROCESS = """
import time

import pytest

_calls = []


@pytest.mark.parametrize("n", range(7))
def test_n(n):
    _calls.append(n)
    if n == {hang}:
        time.sleep(60)
    if len(_calls) == 2:
        {crash}
"""


@pytest.mark.parametrize("hang", [None, 0], ids=["crashes", "after-a-timeout"])
def test_a_crash_that_no_test_does_alone_does_not_end_the_file(
    tmp_path: Path, hang: int | None
) -> None:
    # A module that dies on its n-th call in a process: every test passes on its own, so a
    # process for each test gives them all a result. The crash limit must not take that away.
    path = tmp_path / "test_product.py"
    path.write_text(_SECOND_IN_A_PROCESS.format(crash=CRASH, hang=hang), encoding="utf-8")
    assert _run(tmp_path, str(path), timeout=3 if hang == 0 else 30, max_crashes_per_file=2) == 1
    summary = _summary(tmp_path)
    assert summary.get("crash_limited", 0) == 0 and _not_run(tmp_path) == []
    # Each death is one finding: the file does not get one more entry of its own.
    died = summary["crashed"] + summary.get("timeout", 0)
    assert died == 2 and summary["passed"] == 5
    assert summary["total"] == 7
    assert len(_named(tmp_path, "crashed")) == (1 if hang == 0 else 2)


@pytest.mark.parametrize("name", ["tc11-valid", "/b"])
def test_the_console_names_the_test_that_crashed(tmp_path: Path, name: str) -> None:
    # A test id has brackets, which the console must not read as its own markup.
    path = tmp_path / "test_product.py"
    path.write_text(
        "import pytest\n\n\n"
        f"@pytest.mark.parametrize('n', [0, 1], ids=['ok', '{name}'])\n"
        f"def test_n(n):\n    if n:\n        {CRASH}\n",
        encoding="utf-8",
    )
    output = io.StringIO()
    assert _run(tmp_path, str(path), output=output) == 1
    assert f"test_n[{name}]" in output.getvalue()
