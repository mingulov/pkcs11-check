"""A failure that no test classified is reported with its message, not with a place in the code."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.report.__main__ import main

pytest_plugins = ["pytester"]
pytestmark = pytest.mark.usefixtures("classification_report_plugin_enabled")


@pytest.mark.parametrize("style", ["short", "long", "native", "line", "no"])
def test_report_has_the_message_of_each_failure(pytester: pytest.Pytester, style: str) -> None:
    pytester.makeconftest(
        """
        def pytest_configure():
            import pkcs11_check._plugin_report_attach as attach
            attach._is_testcase_item = lambda _item: True
        """
    )
    pytester.makepyfile(
        test_failures="""
import pytest
from pkcs11_check.raw.rv import CkrAssertionError

@pytest.fixture
def broken():
    raise LookupError("no such object")

def test_refused_call():
    raise CkrAssertionError("C_Sign: Unexpected CK_RV CKR_ARGUMENTS_BAD", rv=7)

def test_plain_assertion():
    assert 1 == 2

def test_without_message():
    raise AssertionError

def test_failed():
    pytest.fail("the signature is wrong")

def test_expected():
    pytest.xfail("the module needs a login")

def test_other_error():
    {}["CKA_VALUE"]

def test_setup(broken):
    pass
"""
    )
    pytester.runpytest_subprocess("--report-log=report.jsonl", "-q", f"--tb={style}")

    out = Path(pytester.path) / "out"
    log = str(pytester.path / "report.jsonl")
    assert main(["--report-log", log, "--provider", "demo", "--out", str(out)]) == 0
    records = (out / "demo.jsonl").read_text(encoding="utf-8")
    assert "C_Sign: Unexpected CK_RV CKR_ARGUMENTS_BAD" in records
    if style in {"short", "long"}:
        assert "in test_refused_call" in records or "def test_refused_call" in records

    first_lines = _first_lines_of_findings(log)
    assert first_lines == {
        "test_refused_call": "C_Sign: Unexpected CK_RV CKR_ARGUMENTS_BAD",
        "test_plain_assertion": "assert 1 == 2",
        "test_without_message": "AssertionError",
        "test_failed": "the signature is wrong",
        "test_expected": "the module needs a login",
        "test_other_error": "KeyError: 'CKA_VALUE'",
        "test_setup": "LookupError: no such object",
    }


def _first_lines_of_findings(log: str) -> dict[str, str]:
    from pkcs11_check.core.report_log import (
        iter_classification_occurrences,
        iter_report_log_records,
    )

    return {
        str(entry.nodeid).rsplit("::", 1)[-1]: str(entry.classification["summary"]).split("\n")[0]
        for entry in iter_classification_occurrences(iter_report_log_records(Path(log)))
    }
