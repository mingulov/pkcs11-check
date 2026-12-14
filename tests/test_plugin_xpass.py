"""XPASS belongs in the report, not in an invented raw failure classification."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests._hermetic_env import hermetic_subprocess_env

_SUITE = """
import pytest
from pkcs11_check.classification import classify, record_as


def test_ordinary():
    assert 2 + 2 == 4


def test_skip():
    pytest.skip("missing")


@pytest.mark.xfail(reason="updated", strict=False)
def test_xpass():
    assert 2 + 2 == 4


@pytest.mark.xfail(reason="", strict=False)
def test_xpass_empty():
    assert 2 + 2 == 4


@pytest.mark.xfail(reason="updated", strict=True)
def test_strict():
    assert 2 + 2 == 4


def test_raw_fail():
    assert 2 + 2 == 5


def test_raw_xfail():
    pytest.xfail("manual")


@pytest.mark.xfail(reason="still broken", strict=False)
def test_marked_xfail():
    assert 2 + 2 == 5


def test_classified_xfail():
    classify("not_operational", summary="deviation")


def test_classified_fail():
    classify("wrong_result", summary="nonconformance")


@pytest.mark.xfail(reason="updated", strict=False)
def test_recorded_xfail():
    record_as("not_operational", summary="deviation")
    assert 2 + 2 == 4


@pytest.mark.xfail(reason="updated", strict=False)
def test_recorded_fail():
    record_as("wrong_result", summary="nonconformance")
    assert 2 + 2 == 4
"""

_Call = tuple[str, str | None, tuple[tuple[str, str], ...]]
_UNCLASSIFIED: _Call = ("failed", None, (("unclassified", "fail"),))
_DEVIATION: _Call = ("skipped", "deviation", (("not_operational", "xfail"),))
_FAILURE: _Call = ("failed", None, (("wrong_result", "fail"),))
_EXPECTED: dict[str, _Call] = {
    "ordinary": ("passed", None, ()),
    "skip": ("skipped", None, ()),
    "xpass": ("passed", "updated", ()),
    "xpass_empty": ("passed", "", ()),
    "strict": _UNCLASSIFIED,
    "raw_fail": _UNCLASSIFIED,
    "raw_xfail": _UNCLASSIFIED,
    "marked_xfail": _UNCLASSIFIED,
    "classified_xfail": _DEVIATION,
    "classified_fail": _FAILURE,
    "recorded_xfail": _DEVIATION,
    "recorded_fail": _FAILURE,
}


def _observe(root: Path, *, plugin: bool, only: str = "") -> tuple[int, dict[str, _Call]]:
    folder = root / "testcases"
    folder.mkdir(parents=True)
    (root / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    (folder / "test_numbers.py").write_text(_SUITE, encoding="utf-8")
    env = hermetic_subprocess_env(
        root,
        {
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
    )
    # A placeholder label allows the plugin's testcase hooks to run. No module fixture,
    # dynamic marker, native operation or provider file is present.
    args = ["-p", "pkcs11_check.plugin", "--p11-module=absent.arithmetic"] if plugin else []
    report = root / "report.jsonl"
    process = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-p",
            "pytest_timeout",
            "-p",
            "pytest_reportlog.plugin",
            *args,
            "--report-log",
            str(report),
            "--tb=short",
            "-q",
            "testcases/test_numbers.py" + ("::test_" + only if only else ""),
        ],
        cwd=root,
        env=env,
        timeout=45,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert process.returncode in (0, 1), process.stdout + process.stderr
    calls: dict[str, _Call] = {}
    for line in report.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row.get("$report_type") != "TestReport":
            continue
        if row["when"] != "call":
            assert row["outcome"] == "passed"
            continue
        label = row["nodeid"].split("::test_")[-1]
        assert label not in calls
        entries = dict(row["user_properties"]).get("pkcs11_classification", [])
        calls[label] = (
            row["outcome"],
            row.get("wasxfail"),
            tuple((r["reason"], r["outcome"]) for r in entries),
        )
    assert set(calls) == ({only} if only else set(_EXPECTED))
    return process.returncode, calls


@pytest.fixture(scope="module")
def observed(tmp_path_factory: pytest.TempPathFactory) -> dict[str, _Call]:
    code, calls = _observe(tmp_path_factory.mktemp("numbers"), plugin=True)
    assert code == 1
    return calls


@pytest.mark.parametrize("case", sorted(_EXPECTED))
def test_declarative_xpass_outcome(observed: dict[str, _Call], case: str) -> None:
    assert observed[case] == _EXPECTED[case], "wrong classification for " + case
