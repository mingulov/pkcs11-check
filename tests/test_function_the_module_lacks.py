"""An expected failure for want of a function is a skip, also if the test reads the code itself."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import _plugin_report_attach as attach
from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.core import call_counters
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases._unjudged_refusal import note_uses_in_probe
from tests._scripted_objects import through_the_call_layer

NO, OK = int(ck.CKR_FUNCTION_NOT_SUPPORTED), int(ck.CKR_OK)


class _Module:
    """Has none of the functions, except those in ``works``."""

    def __init__(self, *works: str) -> None:
        for name in ("C_CreateObject", "C_CopyObject", "C_GetObjectSize"):
            setattr(self, name, lambda *_a, code=OK if name in works else NO: code)

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return OK


def _create(raw: Any) -> int:
    return int(raw.C_CreateObject(1, None, 0, None))


def _copy(raw: Any) -> int:
    return int(raw.C_CopyObject(1, 7, None, 0, None))


def _wrong_code(raw: Any) -> None:
    code = _create(raw)
    raw.C_DestroyObject(1, 7)
    shared.classify_negative_rv(code, (ck.CKR_TEMPLATE_INCOMPLETE,), label="no CKA_CLASS")


def _says_the_function(raw: Any) -> None:
    code = _copy(raw)
    text = f"the copy was refused with {rv.ckr_name(code)}, so nothing is known"
    C.xfail_as("not_operational", label="copy", operation="C_CopyObject", summary=text)


def _says_it_is_not_there(raw: Any) -> None:
    code = _create(raw)
    text = f"not available ({rv.ckr_name(code)} for data)"
    C.xfail_as("honest_deviation", label="create", operation="C_CreateObject", summary=text)


def _run(test: Callable[[Any], None], raw: Any) -> tuple[str, str]:
    """Run ``test`` and what the plugin makes of its end: the outcome and its text."""
    with pytest.raises(pytest.xfail.Exception) as ended:
        test(raw)
    report = SimpleNamespace(when="call", outcome="skipped", longrepr=None, user_properties=[])
    setattr(report, "wasxfail", str(ended.value))
    call: Any = SimpleNamespace(excinfo=ended)
    attach._name_missing_function(report, call)
    attach._skip_for_want_of_a_function(report, call)
    attach._expect_function_that_works(report, call)
    attach._apply_recorded_outcome(report, C.get_records())
    if hasattr(report, "wasxfail"):
        return "xfail", report.wasxfail
    longrepr: Any = report.longrepr
    return report.outcome, longrepr[2] if isinstance(longrepr, tuple) else str(longrepr)


_WAYS = pytest.mark.parametrize(
    ("test", "function"),
    [
        (_wrong_code, "C_CreateObject"),
        (_says_the_function, "C_CopyObject"),
        (_says_it_is_not_there, "C_CreateObject"),
    ],
)


@_WAYS
def test_a_function_that_never_worked_is_a_skip(test: Callable[[Any], None], function: str) -> None:
    outcome, text = _run(test, through_the_call_layer(_Module()))
    assert outcome == "skipped"
    assert (
        f"{function} is not supported by the module [{function}: CKR_FUNCTION_NOT_SUPPORTED]"
        in text
    )
    assert not C.get_records()


@_WAYS
def test_a_function_that_worked_leaves_the_verdict_of_the_test(
    test: Callable[[Any], None], function: str
) -> None:
    rv.note_works(function)
    outcome, text = _run(test, through_the_call_layer(_Module()))
    assert outcome == "xfail"
    assert "is not supported by the module" not in text


def test_another_code_is_no_missing_function() -> None:
    def test(raw: Any) -> None:
        _create(raw)
        shared.classify_negative_rv(
            ck.CKR_DATA_INVALID, (ck.CKR_TEMPLATE_INCOMPLETE,), label="no CKA_CLASS"
        )

    assert _run(test, through_the_call_layer(_Module()))[0] == "xfail"


@pytest.mark.parametrize("named", [True, False])
def test_a_function_that_is_not_about_objects_may_be_meant(named: bool) -> None:
    """The code of which function a verdict is about is only known if the test names it."""

    def test(raw: Any) -> None:
        code = int(raw.C_GetObjectSize(1, 7, None))
        _create(raw)
        operation = "C_CreateObject" if named else None
        text = f"refused: {rv.ckr_name(code)}"
        C.xfail_as("not_operational", label="size", operation=operation, summary=text)

    outcome = _run(test, through_the_call_layer(_Module()))[0]
    assert outcome == ("skipped" if named else "xfail")


def test_a_text_with_another_code_beside_it_is_not_about_the_function_alone() -> None:
    """The module has the function for one object and refuses another one for a reason."""

    def test(raw: Any) -> None:
        _create(raw)
        text = "secret: CKR_KEY_SIZE_RANGE; private: CKR_FUNCTION_NOT_SUPPORTED"
        C.xfail_as("not_operational", label="no import", summary=text)

    outcome, text = _run(test, through_the_call_layer(_Module()))
    assert outcome == "xfail" and "CKR_KEY_SIZE_RANGE" in text


def test_what_else_the_test_recorded_still_counts() -> None:
    def test(raw: Any) -> None:
        C.record_as("wrong_result", label="other", summary="a wrong value")
        _wrong_code(raw)

    assert _run(test, through_the_call_layer(_Module()))[0] == "failed"


@pytest.fixture(name="probe")
def _probe(tmp_path: Path) -> Callable[..., None]:
    """Leave the report of a probe that called C_CreateObject and got ``codes``, and read it."""

    def leave(*codes: int) -> None:
        call_counters.reset_for_tests()
        for code in codes:
            call_counters.record_call("C_CreateObject", module="m")
            call_counters.record_return("C_CreateObject", code, module="m")
        rows = call_counters.flatten_current()
        assert len(rows) == len(codes)
        path = tmp_path / "report.json"
        path.write_text(json.dumps({"call_counters": rows}), encoding="utf-8")
        note_uses_in_probe(str(path))

    return leave


def test_what_worked_in_a_probe_is_there(probe: Callable[..., None]) -> None:
    probe(OK)
    assert "C_CreateObject" in rv.worked_in


@pytest.mark.parametrize(
    ("codes", "outcome"),
    [((NO,), "skipped"), ((int(ck.CKR_DEVICE_ERROR),), "xfail"), ((OK, NO), "xfail")],
)
def test_a_probe_process_tells_it_too(
    probe: Callable[..., None], codes: tuple[int, ...], outcome: str
) -> None:
    probe(*codes)

    def test(_raw: Any) -> None:
        text = f"data-object import rejected: {rv.ckr_name(NO)}"
        C.xfail_as("not_operational", label="setup", summary=text)

    assert _run(test, None)[0] == outcome


def test_the_next_test_starts_without_answers() -> None:
    _create(through_the_call_layer(_Module()))
    assert rv.unsupported_functions == {"C_CreateObject"}
    C.clear()
    assert not rv.unsupported_functions
