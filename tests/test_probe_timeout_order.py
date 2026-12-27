"""Regression guards for nested security-probe timeout ordering."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path
from types import ModuleType

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases._probes.runner import PROBE_TIMEOUT_SECONDS, run_probe
from pkcs11_check.testcases._subprocess_preamble import (
    SUBPROCESS_TIMEOUT_MARKER,
    SUBPROCESS_TIMEOUT_RC,
)
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.security import (
    test_digest_length_truncation,
    test_field_size_boundary,
    test_output_length_truncation,
    test_random_length_truncation,
)

_AFFECTED_MODULES = (
    test_output_length_truncation,
    test_random_length_truncation,
    test_digest_length_truncation,
    test_field_size_boundary,
)


def _usual(value: ast.expr) -> ast.expr:
    """The time of a usual module, without the factor for a slow one."""
    if isinstance(value, ast.Call) and getattr(value.func, "id", "") == "stretched":
        return value.args[0]
    return value


def _declared_probe_timeouts(module: ModuleType) -> list[int]:
    """Return the statically declared timeout of every run_probe call in a module."""
    tree = ast.parse(inspect.getsource(module))
    integer_constants = {
        target.id: value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance((target := node.targets[0]), ast.Name)
        and isinstance((value := _usual(node.value)), ast.Constant)
        and isinstance(value.value, int)
    }
    timeouts: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        if node.func.id != "run_probe":
            continue
        timeout = next((_usual(kw.value) for kw in node.keywords if kw.arg == "timeout"), None)
        if isinstance(timeout, ast.Constant) and isinstance(timeout.value, int):
            timeouts.append(timeout.value)
        elif isinstance(timeout, ast.Name) and timeout.id in integer_constants:
            timeouts.append(integer_constants[timeout.id])
        elif timeout is None:
            timeouts.append(PROBE_TIMEOUT_SECONDS)  # the central default
        else:
            raise AssertionError(f"{module.__name__} has a run_probe call without a fixed timeout")
    return timeouts


@pytest.mark.parametrize(
    "module", _AFFECTED_MODULES, ids=lambda module: module.__name__.rsplit(".", 1)[-1]
)
def test_outer_watchdog_exceeds_every_inner_probe_timeout(module: ModuleType) -> None:
    """The pytest watchdog must leave time for every inner probe to report its timeout."""
    inner_timeouts = _declared_probe_timeouts(module)
    timeout_marks = [mark for mark in module.pytestmark if mark.name == "timeout"]

    assert inner_timeouts
    assert max(inner_timeouts) == 180
    assert len(timeout_marks) == 1
    assert timeout_marks[0].args == (240,)
    assert timeout_marks[0].args[0] > max(inner_timeouts)


# The probe would sleep for 60 s, so only its own limit of 1 s can end it before the watchdog.
@pytest.mark.timeout(40)
def test_inner_probe_timeout_is_classified_before_outer_watchdog(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A hanging probe emits its sentinel and a crash finding before the unit watchdog."""
    monkeypatch.setenv("PKCS11_CHECK_UNIT_CHILD", "1")
    classification.clear()
    try:
        result = run_probe(
            "_echo",
            {"module_path": "/nonexistent.so", "sleep": 60},
            timeout=1,
        )

        assert result.returncode == SUBPROCESS_TIMEOUT_RC
        assert SUBPROCESS_TIMEOUT_MARKER in result.stderr
        with pytest.raises(pytest.fail.Exception, match="module hung"):
            assert_subprocess_completed(
                result.returncode,
                result.stdout,
                result.stderr,
                context="nested timeout ordering regression",
            )
        records = classification.get_records()
        assert [(record.reason, record.outcome) for record in records] == [("crash", "fail")]
    finally:
        classification.clear()


def test_no_probe_asks_for_less_than_the_common_limit() -> None:
    """A short limit for a whole child (Python, load, login, call) calls a busy machine a hang."""
    testcases = Path(inspect.getfile(run_probe)).parents[1]
    short = []
    for path in sorted(testcases.rglob("*.py")):
        if path.parent.name == "_probes":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef):
                # The default of a helper that hands its ``timeout`` on to a probe.
                args = node.args.posonlyargs + node.args.args
                pairs = list(zip(args[len(args) - len(node.args.defaults) :], node.args.defaults))
                pairs += zip(node.args.kwonlyargs, node.args.kw_defaults)
                values = [_usual(value) for arg, value in pairs if value and arg.arg == "timeout"]
            elif isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                if "probe" not in name:
                    continue
                values = [_usual(kw.value) for kw in node.keywords if kw.arg == "timeout"]
            else:
                continue
            short += [
                f"{path.relative_to(testcases).as_posix()}:{value.lineno}"
                for value in values
                if isinstance(value, ast.Constant)
                and isinstance(value.value, int)
                and value.value <= PROBE_TIMEOUT_SECONDS
            ]
    assert not short
