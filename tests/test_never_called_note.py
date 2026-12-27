"""The end of a run names the listed mechanisms that no test called.

Only a run of the whole suite says it: with a selection of tests most mechanisms were not meant
to be called.
"""

from __future__ import annotations

import io
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.cli.test_cmd import (
    _assemble_json_artifacts_from_jsonl,
    _effective_run_selection,
    _end_of_the_run,
    _say_if_whole_suite,
)
from pkcs11_check.core import file_runner, never_called
from pkcs11_check.core._run_units import IsolatedReportConfig

pytestmark = pytest.mark.independent_tests

_START = "Note: The token lists "


@pytest.fixture(autouse=True)
def _whole_suite() -> Iterator[None]:
    never_called.set_whole_suite(True)
    yield
    never_called.set_whole_suite(False)


def _coverage(count: int, **more: Any) -> dict[str, Any]:
    names = [f"CKM_{number:02}" for number in range(count)]
    return {"mechanism_coverage": {"not_invoked_names": names}, **more}


def _said(capsys: pytest.CaptureFixture[str]) -> list[str]:
    return [line for line in capsys.readouterr().err.splitlines() if _START in line]


def test_the_names_are_said_on_one_line(capsys: pytest.CaptureFixture[str]) -> None:
    never_called.announce_never_called(_coverage(2), saved=True)
    assert _said(capsys) == [
        "Note: The token lists 2 mechanisms that no test called: CKM_00, CKM_01."
    ]


def test_one_mechanism_is_one() -> None:
    assert never_called.describe_never_called(_coverage(1), saved=True) == (
        "The token lists 1 mechanism that no test called: CKM_00."
    )


@pytest.mark.parametrize(
    ("saved", "end"),
    [
        (True, "CKM_19 and 3 more, see coverage.json."),
        (False, "CKM_19 and 3 more (--output json saves every name in coverage.json)."),
    ],
)
def test_after_twenty_names_the_rest_is_counted(saved: bool, end: str) -> None:
    text = never_called.describe_never_called(_coverage(23), saved=saved)
    assert text is not None and text.endswith(end) and "CKM_20" not in text


def test_twenty_names_are_all_said() -> None:
    text = never_called.describe_never_called(_coverage(20), saved=True)
    assert text is not None and text.endswith("CKM_19.")


def test_lost_calls_are_said() -> None:
    text = never_called.describe_never_called(_coverage(1, incomplete=True), saved=True)
    assert text == (
        "The token lists 1 mechanism that no test called"
        " (calls of test processes that ended early are not known): CKM_00."
    )


def _refused(*refused: str, **more: Any) -> dict[str, Any]:
    called = ["CKM_WORKS", *refused]
    names = {
        "available_names": called,
        # CKM_NOT_LISTED: a test may call what the token does not list, and is refused.
        "invoked_names": [*called, "CKM_NOT_LISTED"],
        "accepted_names": ["CKM_WORKS"],
    }
    return {"mechanism_coverage": names, **more}


def test_listed_mechanisms_that_never_worked_are_named(capsys: pytest.CaptureFixture[str]) -> None:
    never_called.announce_never_called(_refused("CKM_B", "CKM_A"), saved=True)
    assert _said(capsys) == [
        "Note: The token lists 2 mechanisms that it refused in every call: CKM_A, CKM_B."
    ]


def test_both_lines_can_be_said(capsys: pytest.CaptureFixture[str]) -> None:
    coverage = _refused("CKM_A")
    coverage["mechanism_coverage"]["not_invoked_names"] = ["CKM_C"]
    never_called.announce_never_called(coverage, saved=True)
    assert [line.rpartition(": ")[2] for line in _said(capsys)] == ["CKM_C.", "CKM_A."]


def test_many_refused_names_point_to_the_file_and_lost_calls_are_said() -> None:
    names = [f"CKM_{number:02}" for number in range(23)]
    text = never_called.describe_always_refused(_refused(*names, incomplete=True), saved=True)
    assert text is not None and text.endswith("CKM_19 and 3 more, see coverage.json.")
    assert " (calls of test processes that ended early are not known): CKM_00," in text


@pytest.mark.parametrize("coverage", [None, {}, _coverage(1), _refused()])
def test_without_a_refused_mechanism_there_is_no_second_line(
    coverage: dict[str, Any] | None,
) -> None:
    assert never_called.describe_always_refused(coverage, saved=True) is None


@pytest.mark.parametrize("coverage", [None, {}, _coverage(0)])
def test_nothing_uncalled_is_no_line(
    coverage: dict[str, Any] | None, capsys: pytest.CaptureFixture[str]
) -> None:
    never_called.announce_never_called(coverage, saved=True)
    assert _said(capsys) == []


@pytest.mark.parametrize(
    ("chosen", "whole"),
    [
        ({}, True),
        ({"match": "aes"}, False),
        ({"category": "aes"}, False),
        ({"marker": "digest"}, False),
        ({"skip_slow": True}, False),
        ({"only_slow": True}, False),
        ({"targets": ["test_digest.py"]}, False),
    ],
)
def test_a_selection_of_tests_is_not_the_whole_suite(
    chosen: dict[str, Any], whole: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    given: dict[str, Any] = {
        "marker": None,
        "skip_slow": False,
        "only_slow": False,
        "match": None,
        "category": None,
        "targets": [],
        "slot": 0,
    }
    _say_if_whole_suite(_effective_run_selection(**(given | chosen)), None)
    never_called.announce_never_called(_coverage(1), saved=True)
    assert len(_said(capsys)) == int(whole)


def test_chosen_cases_and_a_shard_are_not_the_whole_suite() -> None:
    _say_if_whole_suite({"slot_index": 0}, object())
    assert not never_called.whole_suite()
    _say_if_whole_suite({"slot_index": 0}, None, shard=True)
    assert not never_called.whole_suite()


def test_the_next_command_starts_without_it() -> None:
    with _end_of_the_run():
        assert not never_called.whole_suite()
        never_called.set_whole_suite(True)
    assert not never_called.whole_suite()


_CONFTEST = """
from types import SimpleNamespace
import pytest

class Raw:
    call_log, call_log_ok, mechanism_counts, used_mechanisms = {}, {}, {}, set()
    def available_function_names(self): return set()
    def C_Finalize(self, _reserved): return 0

@pytest.fixture
def p11_raw_session():
    return SimpleNamespace(raw=Raw(), mechanisms={"CKM_SHA_1", "CKM_SHA256"})
"""


@pytest.mark.timeout(300)
@pytest.mark.parametrize("report", [None, "junit", "json"])
def test_an_isolated_run_says_it(
    tmp_path: Path, report: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "testcases"
    folder.mkdir()
    (folder / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    unit = folder / "test_a.py"
    unit.write_text(textwrap.dedent("def test_a(p11_raw_session): pass\n"), encoding="utf-8")
    config = None
    if report == "junit":
        config = IsolatedReportConfig("junit", tmp_path / "results.xml")
    elif report == "json":
        config = IsolatedReportConfig("json", tmp_path / "results.json", tmp_path / "report.jsonl")
    code = file_runner.run_isolated_pytest_units(
        [str(unit)],
        ["-q", "--p11-module=none.so", "-p", "no:cacheprovider"],
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        stop_on_failure=False,
        console=Console(file=io.StringIO()),
        report_config=config,
        resume=False,
        granularity="mixed",
        max_crashes_per_file=2,
    )
    assert code == 0
    assert _said(capsys) == [
        "Note: The token lists 2 mechanisms that no test called: CKM_SHA256, CKM_SHA_1."
    ]


@pytest.mark.parametrize("stopped", [False, True])
def test_one_process_says_it_only_after_every_test(
    tmp_path: Path, stopped: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "log.jsonl"
    log.write_text(
        '{"$report_type": "CoverageReport", '
        '"mechanism_coverage": {"available_names": ["CKM_SHA256"]}}\n',
        encoding="utf-8",
    )
    _assemble_json_artifacts_from_jsonl(
        jsonl_p=log,
        output_file=str(tmp_path / "results.json"),
        run_provenance={},
        returncode=0,
        completion_verified=True,
        not_run=["test_b.py::test_b"] if stopped else [],
    )
    assert len(_said(capsys)) == int(not stopped)
