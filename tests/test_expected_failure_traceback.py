"""What an expected failure costs: no parsing of source files, unless asked for."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check._plugin_report_attach import _statement_up_to_the_line

pytest_plugins = ["pytester"]

# Counts pytest's "find the statement around this line" calls: each one parses a
# whole source file, once for every frame of a formatted traceback.
_COUNTING_CONFTEST = """
from pathlib import Path

import _pytest._code.code as code

real = code.getstatementrange_ast
parsed = []


def counting(*args, **kwargs):
    parsed.append(1)
    return real(*args, **kwargs)


code.getstatementrange_ast = counting


def pytest_sessionfinish(session):
    Path(session.config.rootpath, "parsed.txt").write_text(str(len(parsed)))
"""

_EXPECTED_FAILURES = """
import pytest

from pkcs11_check.classification import xfail_as


def refuse():
    xfail_as(
        "not_operational",
        label="stub",
        summary="CKR_FUNCTION_FAILED from a clean refusal",
    )


@pytest.fixture
def refusing_fixture():
    refuse()


def test_refused():
    refuse()


def test_refused_in_a_long_statement():
    values = [
        1,
        refuse(
        ),
    ]


def test_refused_from_an_error():
    try:
        {}["missing"]
    except KeyError as exc:
        try:
            refuse()
        except BaseException as refusal:
            raise refusal from exc


def test_refused_in_setup(refusing_fixture):
    pass
"""

# A test that asks for something valid and leaves the refusal to the common verdict.
_UNJUDGED_REFUSALS = """
import pytest

from pkcs11_check.raw.types_std import CKR_KEY_SIZE_RANGE, CKR_OK
from pkcs11_check.raw.rv import expect_rv


def refuse():
    expect_rv(CKR_KEY_SIZE_RANGE, CKR_OK, operation="C_GenerateKey")


@pytest.fixture
def refusing_fixture():
    refuse()


def test_refused():
    refuse()


def test_refused_in_a_long_statement():
    values = [
        1,
        refuse(
        ),
    ]


def test_refused_in_setup(refusing_fixture):
    pass
"""

# Takes the helper out again, to see what pytest writes on its own.
_WITHOUT_THE_SHORTCUT = """
import contextlib

import pkcs11_check.plugin as plugin

plugin._expected_failure_traceback_without_parsing = lambda item, call: contextlib.nullcontext()
"""

_REAL_FAILURE = """
def test_wrong_result():
    assert 1 == 2
"""


def _run(
    pytester: pytest.Pytester,
    source: str,
    *args: str,
    directory: str = "testcases",
    conftest: str = "",
) -> tuple[int, list[dict[str, Any]]]:
    pytester.makeconftest(_COUNTING_CONFTEST + conftest)
    (pytester.path / directory).mkdir(exist_ok=True)
    (pytester.path / directory / "test_stub.py").write_text(source, encoding="utf-8")
    log = pytester.path / "report.jsonl"
    pytester.runpytest_subprocess(
        "--p11-module=/nonexistent/fake.so", f"--report-log={log}", directory, *args
    )
    reports = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    parsed = int(Path(pytester.path, "parsed.txt").read_text(encoding="utf-8"))
    return parsed, [r for r in reports if r.get("$report_type") == "TestReport"]


@pytest.mark.parametrize("args", [("--tb=short", "-q"), ("--tb=short", "-v")], ids=["q", "v"])
def test_expected_failure_parses_no_source(
    pytester: pytest.Pytester, args: tuple[str, ...]
) -> None:
    parsed, reports = _run(pytester, _EXPECTED_FAILURES, *args)

    assert parsed == 0
    refused = [r for r in reports if r.get("wasxfail")]
    assert [r["when"] for r in refused] == ["call", "call", "call", "setup"]
    assert all(r["outcome"] == "skipped" for r in refused)


def test_unjudged_refusal_parses_no_source(pytester: pytest.Pytester) -> None:
    """A module may refuse thousands of vectors: the text of each cost far more than its call."""
    parsed, reports = _run(pytester, _UNJUDGED_REFUSALS, "--tb=short")

    assert parsed == 0
    assert [r["when"] for r in reports if r.get("wasxfail")] == ["call", "call", "setup"]


@pytest.mark.parametrize("source", [_EXPECTED_FAILURES, _UNJUDGED_REFUSALS], ids=["own", "common"])
def test_traceback_is_the_one_pytest_writes(pytester: pytest.Pytester, source: str) -> None:
    _, ours = _run(pytester, source, "--tb=short")
    parsed, theirs = _run(pytester, source, "--tb=short", conftest=_WITHOUT_THE_SHORTCUT)

    assert parsed > 0
    assert [r["longrepr"] for r in ours] == [r["longrepr"] for r in theirs]


@pytest.mark.parametrize("asked", [("--tb=long",), ("--tb=short", "--full-trace"), ()])
def test_a_longer_form_is_shortened_and_parses_nothing(
    pytester: pytest.Pytester, asked: tuple[str, ...]
) -> None:
    """With a module only the short form is written: the others can show the PIN."""
    parsed, reports = _run(pytester, _EXPECTED_FAILURES, *asked)
    _, short = _run(pytester, _EXPECTED_FAILURES, "--tb=short")

    assert parsed == 0
    assert [r["longrepr"] for r in reports] == [r["longrepr"] for r in short]


@pytest.mark.parametrize("option", ['tbstyle = "long"', "fulltrace = True"])
def test_a_longer_form_is_left_to_pytest(pytester: pytest.Pytester, option: str) -> None:
    longer = f"\n\ndef pytest_collection_finish(session):\n    session.config.option.{option}\n"
    parsed, _ = _run(pytester, _EXPECTED_FAILURES, "--tb=short", conftest=longer)

    assert parsed > 0


def test_real_failure_is_left_to_pytest(pytester: pytest.Pytester) -> None:
    parsed, reports = _run(pytester, _REAL_FAILURE, "--tb=short")

    assert parsed > 0
    assert [r["outcome"] for r in reports if r["when"] == "call"] == ["failed"]


def test_other_projects_are_left_alone(pytester: pytest.Pytester) -> None:
    parsed, _ = _run(pytester, _EXPECTED_FAILURES, "--tb=short", directory="elsewhere")

    assert parsed > 0


@pytest.mark.parametrize(
    ("args", "kwargs"),
    [
        ((7,), {"source": "text"}),
        (("text", 7), {}),
        ((7, "text", False), {}),
        ((7, "text"), {"assertion": True}),
        ((7, "text"), {"end": 9}),
    ],
)
def test_another_call_shape_goes_to_pytest(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
    seen: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def original(*args: Any, **kwargs: Any) -> str:
        seen.append((args, kwargs))
        return "pytest's answer"

    assert _statement_up_to_the_line(original)(*args, **kwargs) == "pytest's answer"
    assert seen == [(args, kwargs)]


def test_the_call_pytest_makes_is_answered_without_it() -> None:
    def original(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("parsed")

    assert _statement_up_to_the_line(original)(7, "text", astnode=None) == (None, 7, 8)
