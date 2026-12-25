"""A test whose process died counts once, as the crash or hang, in every output."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core._unit_details import one_result_per_test
from pkcs11_check.core._unit_tests import culprit_entries
from pkcs11_check.core.file_runner import (
    IsolatedReportConfig,
    discover_auto_isolation_units,
    run_isolated_pytest_units,
)
from pkcs11_check.report.__main__ import _unit_deaths
from tests._child_crash import CRASH
from tests.test_run_supervision import _json

# The module of this file ends the process if two tests have used it: a test that is active
# then crashes in its file and passes alone.
BODY = """
import os, pytest
from pkcs11_check.core import child_progress
used = []

@pytest.fixture
def module():
    child_progress.note_module_load()
    used.append(1)
    yield
    if "{phase}" == "teardown" and len(used) == 2: os.abort()

@pytest.mark.parametrize("number", range(4))
def test_it(module, number):
    if "{phase}" == "call" and len(used) == 2: os.abort()
    assert "{phase}" != "fails" or len(used) > 1
    if "{phase}" == "fails" and len(used) == 2: os.abort()
"""


def _run(folder: Path, phase: str, output: str = "json", **options: Any) -> tuple[Path, str]:
    file = folder / "test_it.py"
    if not options.get("resume"):
        file.write_text(BODY.replace("{phase}", phase), encoding="utf-8")
    said, results = StringIO(), folder / f"results.{output}"
    options = {"granularity": "mixed", "resume": False, **options}
    code = run_isolated_pytest_units(
        [str(file)],
        ["-p", "no:cacheprovider"],
        timeout=120,
        state_file=folder / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            output,  # type: ignore[arg-type]
            results,
            jsonl_path=folder / "report.jsonl" if output == "json" else None,
            junit_path=folder / "junit.xml" if output == "json" else None,
        ),
        stop_on_failure=False,
        console=Console(file=said, width=200),
        **options,
    )
    assert code == 1
    return results, said.getvalue()


@pytest.mark.parametrize("phase", ["call", "teardown"])
def test_a_crash_that_passes_alone_counts_once_everywhere(tmp_path: Path, phase: str) -> None:
    results, said = _run(tmp_path, phase)
    for resumed in (False, True):
        if resumed:
            results, said = _run(tmp_path, phase, resume=True)
        payload = json.loads(results.read_text(encoding="utf-8"))
        (unit,) = payload["units"]
        # Tests 1 and 3 are the second ones in their process.
        numbers = {"passed": 2, "crashed": 2}
        assert {key: n for key, n in unit["counts"].items() if n} == numbers
        assert {key: n for key, n in payload["summary"].items() if n} == {**numbers, "total": 4}
        assert "Report counters: 2 passed, 2 crashed" in said
        suite = next(ET.parse(tmp_path / "junit.xml").getroot().iter("testsuite"))
        assert (suite.get("tests"), suite.get("errors")) == ("4", "2")
        for test in unit["tests"]:
            assert test["isolation_outcome"] == "passed-in-isolation"
            assert "passed in isolation" in test["longrepr"]
            assert test["other_results"] == [{"outcome": "passed"}]
        for death in _unit_deaths(unit, "crashed"):
            assert death["summary"].endswith("; the test passed when it ran alone")


def test_a_crash_that_fails_alone_keeps_the_failure(tmp_path: Path) -> None:
    results, _said = _run(tmp_path, "fails")
    payload = json.loads(results.read_text(encoding="utf-8"))
    summary = payload["summary"]
    assert summary["total"] == 4
    assert (summary["failed"], summary["crashed"]) == (2, 2)
    crashes = [test for test in payload["units"][0]["tests"] if test["outcome"] == "crashed"]
    for crash in crashes:
        assert crash["other_results"][0]["outcome"] == "failed"
        assert "The test also failed: " in crash["longrepr"]


def test_the_junit_output_of_a_run_has_the_same_numbers(tmp_path: Path) -> None:
    results, _said = _run(tmp_path, "call", "junit")
    (case,) = ET.parse(results).getroot().iter("testcase")  # one for the file
    assert 'counts: {"crashed": 2, "passed": 2}' in str(case.findtext("system-out"))


def test_a_crash_in_a_teardown_counts_once_without_isolation(tmp_path: Path) -> None:
    body = (
        "import pytest\n@pytest.fixture\ndef module():\n    yield\n    os.abort()\n"
        "def test_second(module): pass\ndef test_third(): pass\n"
    )
    _code, payload = _json(tmp_path, body)
    summary = payload["summary"]
    assert (summary["passed"], summary["crashed"], summary["total"]) == (1, 1, 2)
    ((test,),) = [unit["tests"] for unit in payload["units"]]
    assert test["other_results"] == [{"outcome": "passed"}]


def _detail(outcome: str, *entries: dict[str, Any], **counts: int) -> dict[str, Any]:
    return {
        "counts": counts,
        "tests": list(entries),
        "_logical_test_outcomes": {"/x/a.py::t": outcome, "/x/a.py::u": "passed"},
    }


def test_a_crash_alone_after_a_hang_in_the_file_is_the_one_result() -> None:
    entries = culprit_entries(
        "a.py::t",
        "timeout",
        "in file",
        alone="crashed",
        verified=True,
        died_with=124,
        returncode=-11,
        stdout="",
        stderr="alone",
    )
    detail = one_result_per_test(_detail("timeout", *entries, passed=1, timeout=1, crashed=1))
    (test,) = detail["tests"]
    assert (detail["counts"]["timeout"], detail["counts"]["crashed"]) == (0, 1)
    assert test["outcome"] == "crashed" and "The test also timed out: " in test["longrepr"]


def test_the_reason_of_a_skip_goes_with_it() -> None:
    crash = {"nodeid": "a.py::t", "outcome": "crashed"}
    detail = {
        **_detail("skipped", crash, passed=1, skipped=1, crashed=1),
        "skip_reasons": {"no": 1},
        "_logical_skip_reasons": {"/x/a.py::t": "no"},
    }
    merged = one_result_per_test(detail)
    assert (merged["counts"]["skipped"], merged["skip_reasons"]) == (0, {})


def test_an_error_of_our_own_and_a_crash_of_the_file_stay() -> None:
    own = {"nodeid": "a.py::t", "outcome": "error", "evidence_type": "harness"}
    file = {"nodeid": "a.py", "outcome": "crashed"}
    crash = {"nodeid": "a.py::t", "outcome": "crashed"}
    detail = _detail("passed", own, file, crash, passed=2, error=1, crashed=2)
    merged = one_result_per_test(detail)
    assert [test["outcome"] for test in merged["tests"]] == ["error", "crashed", "crashed"]
    counts = merged["counts"]
    assert (counts["passed"], counts["error"], counts["crashed"]) == (1, 1, 2)


@pytest.mark.parametrize("phase", ["call", "teardown"])
@pytest.mark.parametrize("resumed", [False, True])
def test_a_file_that_does_not_run_again_names_its_dead_test(
    tmp_path: Path, phase: str, resumed: bool
) -> None:
    results, said = _run(tmp_path, phase, granularity="file")
    if resumed:
        results, said = _run(tmp_path, phase, granularity="file", resume=True)
    payload = json.loads(results.read_text(encoding="utf-8"))
    (test,) = payload["units"][0]["tests"]
    assert test["nodeid"].endswith("test_it.py::test_it[1]") and test["outcome"] == "crashed"
    summary = payload["summary"]
    assert (summary["passed"], summary["crashed"], summary["total"]) == (1, 1, 2)
    assert [name.partition("::")[2] for name in payload["unfinished_tests"]] == [
        "test_it[2]",
        "test_it[3]",
    ]
    assert "test_it.py::test_it[1]" in said.partition("Failed and crashed tests (1):")[2]
    names = [case.get("name") for case in ET.parse(tmp_path / "junit.xml").iter("testcase")]
    assert "test_it[1]" in names
    (death,) = _unit_deaths(payload["units"][0], "crashed")
    assert "test_it[1]" in death["summary"]


def test_a_crash_in_the_process_of_one_test_leaves_nothing_out(tmp_path: Path) -> None:
    (tmp_path / "test_it.py").write_text(
        f"def test_a(): pass\ndef test_b(): {CRASH}\n", encoding="utf-8"
    )
    units = [f"{tmp_path / 'test_it.py'}::test_{name}" for name in "ab"]
    said = StringIO()
    run_isolated_pytest_units(
        units,
        ["-p", "no:cacheprovider"],
        timeout=120,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", tmp_path / "results.json"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=said, width=200),
        granularity="test",
    )
    assert "Report counters: 1 passed, 1 crashed" in said.getvalue()


def test_a_known_crash_history_changes_nothing_in_the_result(tmp_path: Path) -> None:
    """First the file crashes and is repeated, then its tests start one by one from the policy."""
    file = tmp_path / "test_it.py"
    file.write_text(
        "import os\nfrom pkcs11_check.core import child_progress\n"
        "def test_a(): pass\n"
        "def test_b():\n    child_progress.note_module_load()\n    os.abort()\n"
        "def test_c(): pass\n",
        encoding="utf-8",
    )
    args, policy = ["-p", "no:cacheprovider"], tmp_path / "policy.json"
    seen = []
    for _ in range(2):
        units = discover_auto_isolation_units(
            [str(file)], tmp_path, pytest_args=args, policy_file=policy
        )
        said = StringIO()
        code = run_isolated_pytest_units(
            units,
            args,
            timeout=120,
            state_file=tmp_path / "state.json",
            policy_file=policy,
            report_config=IsolatedReportConfig("json", tmp_path / "results.json"),
            resume=False,
            stop_on_failure=False,
            console=Console(file=said, width=200),
            granularity="mixed",
        )
        payload = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
        line = next(text for text in said.getvalue().splitlines() if "Report counters" in text)
        seen.append((code, line, payload["summary"], len(units)))
    (code, line, summary, first), (*again, second) = seen
    assert (first, second) == (1, 3), "the second run starts each test in its own process"
    assert again == [code, line, summary]
    assert (code, line) == (1, "Report counters: 2 passed, 1 crashed")
    assert summary["incomplete"] is False
