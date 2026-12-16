"""Notes must not cross item boundaries, even in fixture finalizers."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core._report_records import _build_detail_from_report_records
from tests._hermetic_env import hermetic_subprocess_env


def test_unit_notes_include_all_phases_and_keep_existing_dedup() -> None:
    nodeid = "testcases/test_other.py::test_pair"
    rows = [
        {
            "$report_type": "TestReport",
            "outcome": "passed",
            "when": phase,
            "nodeid": nodeid,
            "user_properties": [
                [
                    "pkcs11_compliance_notes",
                    [{"description": name, "level": "standard"} for name in (phase, "shared")],
                ]
            ],
        }
        for phase in ("setup", "call", "teardown")
    ]
    detail = _build_detail_from_report_records(rows)
    assert detail is not None
    assert [(n["description"], n["nodeid"]) for n in detail["compliance_notes"]] == [
        (name, nodeid) for name in ("setup", "shared", "call", "teardown")
    ]


_CONF = """import json, pytest
from pathlib import Path
from pkcs11_check.compliance import get_notes, note, ComplianceLevel

@pytest.hookimpl(tryfirst=True)
def pytest_runtest_teardown(item, nextitem):
    if item.name == "test_sample":
        note("early", ComplianceLevel.STANDARD)

def pytest_sessionfinish(session, exitstatus):
    names = [n.description for n in get_notes()]
    Path("leftover.json").write_text(json.dumps(names), encoding="utf-8")
"""

_CASES = """import pytest
from pkcs11_check.compliance import note, ComplianceLevel

@pytest.fixture
def sample():
    note("setup", ComplianceLevel.STANDARD)
    yield
    note("cleanup", ComplianceLevel.STANDARD)

@pytest.fixture
def opted_out():
    note("opt-out", ComplianceLevel.STANDARD)
    pytest.skip("fixture opt-out")

def test_sample(sample):
    note("body", ComplianceLevel.STANDARD)

def test_observer():
    assert 2 + 2 == 4

def test_missing(opted_out):
    assert False
"""


@pytest.mark.parametrize("observer_first", [False, True])
def test_finalizer_notes_never_change_owner(tmp_path: Path, observer_first: bool) -> None:
    suite = tmp_path / "testcases"
    suite.mkdir()
    (suite / "test_pair.py").write_text(_CASES, encoding="ascii")
    (tmp_path / "conftest.py").write_text(_CONF, encoding="ascii")
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    # No checker fixture or dynamic marker requests a module.
    sentinel = tmp_path / "empty.file"
    sentinel.touch()
    names = ["test_missing", "test_sample", "test_observer"]
    if observer_first:
        names = ["test_observer", "test_missing", "test_sample"]
    p = subprocess.run(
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
            "-p",
            "pkcs11_check.plugin",
            "--p11-module",
            str(sentinel),
            "--report-log",
            "report.jsonl",
            "-q",
            "--tb=short",
            *["testcases/test_pair.py::" + n for n in names],
        ],
        cwd=tmp_path,
        env=hermetic_subprocess_env(
            tmp_path,
            {
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            },
        ),
        timeout=45,
        capture_output=True,
        encoding="utf-8",
    )
    assert p.returncode == 0, p.stdout + p.stderr
    rows = [
        row
        for row in map(
            json.loads, (tmp_path / "report.jsonl").read_text(encoding="utf-8").splitlines()
        )
        if row.get("$report_type") == "TestReport"
    ]
    owners = []
    for row in rows:
        for record in dict(row["user_properties"]).get("pkcs11_compliance_notes", []):
            assert record["nodeid"] == row["nodeid"]
            owners.append((record["description"], row["nodeid"].rsplit("::", 1)[-1], row["when"]))
    assert owners == [
        ("opt-out", "test_missing", "setup"),
        ("setup", "test_sample", "call"),
        ("body", "test_sample", "call"),
        ("early", "test_sample", "teardown"),
        ("cleanup", "test_sample", "teardown"),
    ]
    assert json.loads((tmp_path / "leftover.json").read_text(encoding="utf-8")) == []
    detail = _build_detail_from_report_records(rows)
    assert detail is not None
    assert [n["description"] for n in detail["compliance_notes"]] == [name for name, _, _ in owners]
