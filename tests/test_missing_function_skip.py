"""M-37: pin the live-hook missing-function -> skip conversion.

The function dispatcher raises ``AttributeError("<C_Fn> not available in this
module")`` (raw/api.py) when a test calls a function the loaded module does not
implement -- routine on minimal modules. The makereport hook converts that one
shape into a skip; only the subprocess stderr layer had coverage, so a
regression here would misclassify minimal-module capability gaps as hard
errors while the suite stays green.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check._plugin_report_attach import _convert_missing_function_to_skip

_MISSING_MESSAGE = "C_EncryptMessage not available in this module"


def _report(*, when: str = "call", outcome: str = "failed") -> Any:
    return SimpleNamespace(
        when=when,
        outcome=outcome,
        fspath="/x/test_minimal.py",
        location=("/x/test_minimal.py", 41, "test_minimal"),
        longrepr=None,
    )


def _call(exc_type: type[BaseException], message: str) -> Any:
    return SimpleNamespace(
        excinfo=SimpleNamespace(type=exc_type, value=exc_type(message)),
    )


def test_missing_function_failure_converts_to_skip() -> None:
    """The dispatcher's exact AttributeError shape becomes a skip, not an error."""
    report = _report()
    call = _call(AttributeError, _MISSING_MESSAGE)

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "skipped"
    assert report.longrepr == ("/x/test_minimal.py", 42, f"Skipped: {_MISSING_MESSAGE}")


def test_missing_function_setup_failure_converts_to_skip() -> None:
    report = _report(when="setup")
    call = _call(AttributeError, _MISSING_MESSAGE)

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "skipped"


def test_other_attribute_error_is_untouched() -> None:
    """A nearby-but-different AttributeError must stay a hard failure."""
    report = _report()
    call = _call(AttributeError, "C_EncryptMessage blew up")

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "failed"
    assert report.longrepr is None


def test_non_attribute_error_is_untouched() -> None:
    report = _report()
    call = _call(ValueError, _MISSING_MESSAGE)

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "failed"
    assert report.longrepr is None


def test_passed_report_is_untouched() -> None:
    report = _report(outcome="passed")
    call = _call(AttributeError, _MISSING_MESSAGE)

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "passed"


def test_teardown_report_is_untouched() -> None:
    report = _report(when="teardown")
    call = _call(AttributeError, _MISSING_MESSAGE)

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "failed"


def test_missing_excinfo_is_untouched() -> None:
    report = _report()
    call = SimpleNamespace(excinfo=None)

    _convert_missing_function_to_skip(report, call)

    assert report.outcome == "failed"


class _WithoutLogout:
    """corePKCS11 has no C_Logout; the call layer then raises what `raw/api.py` raises."""

    def C_Logout(self, _session: int) -> int:  # noqa: N802
        raise AttributeError("C_Logout not available in this module")


@pytest.mark.parametrize("name", ("test_session_state_machine", "test_access_levels"))
def test_a_cleanup_without_logout_keeps_the_finding(name: str) -> None:
    """The report named only the missing C_Logout, not that an SO login was accepted."""
    module = importlib.import_module(f"pkcs11_check.testcases.{name}")
    with pytest.raises(pytest.fail.Exception, match="the finding"):
        try:
            pytest.fail("the finding")
        finally:
            module._logout_safe(_WithoutLogout(), 1)


def _logs_out(block: list[ast.stmt]) -> list[int]:
    calls = (node for statement in block for node in ast.walk(statement))
    return [
        node.lineno
        for node in calls
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "C_Logout"
    ]


def test_no_cleanup_calls_logout_directly() -> None:
    """`logout_quietly` does not replace a finding when the module has no C_Logout.

    Probes run in a process of their own, and their reader knows a missing function.
    """
    import pkcs11_check.testcases as testcases

    root = Path(testcases.__path__[0])
    found = [
        f"{path.relative_to(root)}:{line}"
        for path in sorted(root.rglob("*.py"))
        if "_probes" not in path.parts
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Try)
        for line in _logs_out(node.finalbody)
    ]
    assert found == []
