"""An unconfirmed target under pytest: a plain error per test, never a pass, skip or xfail."""

from __future__ import annotations

import json
from typing import Any

import pytest
from _pytest.outcomes import OutcomeException

from pkcs11_check.core.target_binding import check_bound_target
from pkcs11_check.raw.bootstrap import TargetNotConfirmedError

pytest_plugins = ["pytester"]

# One transient refusal: the error is raised once, later confirmations succeed.
_HELPERS = """
import pytest
from pkcs11_check.raw.bootstrap import target_not_confirmed

_FIRED = []


def confirm(where):
    if where not in _FIRED:
        _FIRED.append(where)
        raise target_not_confirmed(f"target lost in {where}", 5)
"""


def _run(pytester: pytest.Pytester, **modules: str) -> tuple[Any, list[dict[str, Any]]]:
    pytester.mkdir("testcases")
    (pytester.path / "conftest.py").write_text(_HELPERS, encoding="utf-8")
    for name, body in modules.items():
        (pytester.path / "testcases" / f"{name}.py").write_text(
            "import pytest\nfrom conftest import confirm\n\n" + body, encoding="utf-8"
        )
    result = pytester.runpytest_subprocess(
        "--p11-module=/nonexistent/fake.so",
        "--report-log=report.jsonl",
        "-p",
        "no:cacheprovider",
        "-rfEsxX",
    )
    reports = [
        row
        for line in (pytester.path / "report.jsonl").read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("$report_type") == "TestReport"
    ]
    return result, reports


def _not_passed(reports: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    return {
        (row["nodeid"].split("::", 1)[1], row["when"]): row["outcome"]
        for row in reports
        if row["outcome"] != "passed" or "wasxfail" in row
    }


def _reasons(row: dict[str, Any]) -> list[str]:
    found = dict(row.get("user_properties", [])).get("pkcs11_classification", [])
    return [record["reason"] for record in found]


@pytest.mark.parametrize("scope", ["function", "module", "session"])
def test_a_refused_fixture_setup_errors_its_users_and_no_one_else(
    pytester: pytest.Pytester, scope: str
) -> None:
    shared = f"""
@pytest.fixture(scope="{scope}")
def token():
    confirm("setup")
    yield

def test_one(token):
    pass

def test_two(token):
    pass
"""
    later = """
@pytest.fixture(scope="session")
def other():
    confirm("setup")

def test_later(other):
    pass

def test_later_plain():
    pass
"""
    result, reports = _run(pytester, test_a=shared, test_b=later)

    # A shared fixture keeps its cached error for its scope, as any pytest fixture does.
    expected = {("test_one", "setup"): "failed"}
    if scope != "function":
        expected[("test_two", "setup")] = "failed"
    assert _not_passed(reports) == expected
    result.assert_outcomes(passed=4 - len(expected), errors=len(expected))
    result.stdout.no_fnmatch_line("*AssertionError*")
    for row in reports:
        if row["outcome"] == "failed":
            assert "target lost in setup" in json.dumps(row["longrepr"])
            assert _reasons(row) == ["probe_incomplete"]


def test_a_test_cannot_turn_a_refusal_into_a_skip_or_an_xfail(
    pytester: pytest.Pytester,
) -> None:
    body = """
def test_catch_all():
    try:
        confirm("a")
    except Exception:
        pytest.skip("capability gap")

def test_catch_pytest_outcomes():
    try:
        confirm("b")
    except (Exception, pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception):
        pytest.xfail("expected refusal")

@pytest.mark.xfail(reason="known provider gap")
def test_marked_call():
    confirm("c")

@pytest.fixture
def broken():
    confirm("d")

@pytest.mark.xfail(reason="known provider gap", strict=False)
def test_marked_setup(broken):
    pass

def test_after():
    confirm("a")
"""
    result, reports = _run(pytester, test_a=body)

    assert _not_passed(reports) == {
        ("test_catch_all", "call"): "failed",
        ("test_catch_pytest_outcomes", "call"): "failed",
        ("test_marked_call", "call"): "failed",
        ("test_marked_setup", "setup"): "failed",
    }
    result.assert_outcomes(passed=1, failed=3, errors=1)
    for row in reports:
        if row["outcome"] == "failed":
            assert "wasxfail" not in row
            assert _reasons(row) == ["probe_incomplete"]


@pytest.mark.parametrize("scope", ["function", "module"])
def test_a_refusal_in_teardown_is_an_error_and_the_run_goes_on(
    pytester: pytest.Pytester, scope: str
) -> None:
    body = f"""
@pytest.fixture(scope="{scope}")
def token():
    yield
    confirm("teardown")

@pytest.mark.xfail(reason="known provider gap")
def test_one(token):
    pass

def test_two(token):
    pass
"""
    later = """
def test_later():
    pass
"""
    result, reports = _run(pytester, test_a=body, test_b=later)

    failed = [(r["nodeid"].split("::")[1], r["when"]) for r in reports if r["outcome"] == "failed"]
    assert failed == [("test_one" if scope == "function" else "test_two", "teardown")]
    assert result.parseoutcomes()["errors"] == 1
    assert result.parseoutcomes()["passed"] == 2
    result.stdout.no_fnmatch_line("*AssertionError: *finalizers*")
    for row in reports:
        if row["outcome"] == "failed":
            assert "wasxfail" not in row
            assert "probe_incomplete" in _reasons(row)


def test_the_binding_check_raises_what_pytest_can_cache() -> None:
    with pytest.raises(TargetNotConfirmedError) as caught:
        check_bound_target(object(), [], "not json")
    assert isinstance(caught.value, OutcomeException)
    assert not isinstance(caught.value, Exception | pytest.fail.Exception)
