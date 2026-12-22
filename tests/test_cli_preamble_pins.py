"""CLI preflight-stub preamble characterization pins (W 23x8).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared CLI preflight-stub preamble helper).
Consumer: the CLI preflight-stub preamble shared helper (the ``run_preflight_subprocess`` stub +
``runner.invoke`` head shared by the eight ``TestTestCommand`` tests in
``tests/test_cli.py``) and the suite.

Characterization record (frozen): occurrences at 2154, 2411, 2957, 3142, 3190, 3294,
3838, 4331; fp ``baa1149e89c2711c``; all IN-PLACE. Each pin drives the real
test (whose own asserts also run) through a recording CLI-runner proxy that
pins the full argv per occurrence and calls the test-installed preflight
stub with canned inputs, pinning the manifest it returns (its
``mechanisms=[]`` field is invisible to the tests' own asserts, so the
stub pin is the only coverage of the stub body).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from tests import test_cli as mod

_Case = tuple[str, dict[str, str]]

CASES: tuple[_Case, ...] = (
    ("test_test_restores_so_pin_env", {}),
    ("test_test_auto_isolation_invokes_mixed_runner", {}),
    ("test_test_auto_resume_reuses_saved_units", {}),
    (
        "test_test_isolation_builds_report_config",
        {"mode": "auto", "output_name": "json", "expected_name": "pkcs11-check-results.json"},
    ),
    ("test_test_file_isolation_resume_mismatch_is_reported", {}),
    ("test_test_none_json_writes_quality_report", {}),
    ("test_test_none_json_writes_quality_report_when_jsonl_missing", {}),
    ("test_max_crashes_per_file_defaults_to_ten", {}),
)

IDS = [name for name, _ in CASES]


@pytest.fixture(autouse=True)
def _own_run_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The pinned tests are called directly, without their class's own fixture."""
    monkeypatch.chdir(tmp_path)


# Normalized argv per occurrence ($T = tmp_path). Verified against the
# invoke lists in tests/test_cli.py.
ARGV: dict[str, list[str]] = {
    "test_test_restores_so_pin_env": [
        "test",
        "--module",
        "$T/dummy.so",
        "--so-pin",
        "9999",
        "--isolation",
        "file",
        "--ignore-disabled-tests",
    ],
    "test_test_auto_isolation_invokes_mixed_runner": [
        "test",
        "--module",
        "$T/dummy.so",
        "--isolation",
        "auto",
        "src/pkcs11_check/testcases",
        "--ignore-disabled-tests",
    ],
    "test_test_auto_resume_reuses_saved_units": [
        "test",
        "--module",
        "$T/dummy.so",
        "--isolation",
        "auto",
        "--resume",
        "--state-file",
        "$T/state.json",
        "--ignore-disabled-tests",
    ],
    "test_test_isolation_builds_report_config": [
        "test",
        "--module",
        "$T/dummy.so",
        "--isolation",
        "auto",
        "--output",
        "json",
        "--ignore-disabled-tests",
    ],
    "test_test_file_isolation_resume_mismatch_is_reported": [
        "test",
        "--module",
        "$T/dummy.so",
        "--isolation",
        "file",
        "--resume",
        "--state-file",
        "$T/state.json",
        "--ignore-disabled-tests",
    ],
    "test_test_none_json_writes_quality_report": [
        "test",
        "--module",
        "$T/dummy.so",
        "--output",
        "json",
        "--output-file",
        "$T/artifacts/results.json",
        "--isolation",
        "none",
    ],
    "test_test_none_json_writes_quality_report_when_jsonl_missing": [
        "test",
        "--module",
        "$T/dummy.so",
        "--output",
        "json",
        "--output-file",
        "$T/artifacts/results.json",
        "--isolation",
        "none",
    ],
    "test_max_crashes_per_file_defaults_to_ten": [
        "test",
        "--module",
        "$T/dummy.so",
        "--isolation",
        "file",
        "--ignore-disabled-tests",
    ],
}


class _RunnerProxy:
    """Record argv + exercise the installed preflight stub, then delegate."""

    def __init__(self, tmp_path: Path, recorded: dict[str, Any]) -> None:
        self._tmp_path = tmp_path
        self._recorded = recorded
        self._real = mod.runner

    def invoke(self, *args: Any, **kwargs: Any) -> Any:
        self._recorded.setdefault("argvs", []).append(args[1])
        stub = getattr(test_cmd, "run_preflight_subprocess")
        out_path = self._tmp_path / f"stub-out-{len(self._recorded['argvs'])}.json"
        manifest = stub(
            "/M4/mod.so",
            interface="iface",
            slot=3,
            timeout=9,
            output_path=out_path,
        )
        self._recorded.setdefault("stubs", []).append(
            (manifest, out_path.read_text(encoding="utf-8"))
        )
        return self._real.invoke(*args, **kwargs)


def _drive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> dict[str, Any]:
    name, kwargs = case
    recorded: dict[str, Any] = {}
    monkeypatch.setattr(mod, "runner", _RunnerProxy(tmp_path, recorded))
    getattr(mod.TestTestCommand(), name)(tmp_path, monkeypatch, **kwargs)
    return recorded


def _expand_argv(expected: list[str], tmp_str: str, sep: str = os.sep) -> list[str]:
    """Expand $T-entries of the frozen table to native form.

    Entries carrying $T denote paths under tmp_path: the prefix becomes
    the native tmp dir and remaining forward slashes become the platform
    separator, so the comparison pins the EXACT native argv on every
    platform (Windows recorded argv uses backslashes). Entries without $T
    pass through byte-identical (e.g. the literal relative target dir).
    The sep parameter exists so the Windows shape is testable on POSIX.
    """
    out = []
    for entry in expected:
        if "$T" in entry:
            entry = entry.replace("$T", tmp_str).replace("/", sep)
        out.append(entry)
    return out


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_invoke_args(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> None:
    """Each pinned occurrence invokes the CLI with its exact argv."""
    name, _kwargs = case
    recorded = _drive(monkeypatch, tmp_path, case)
    assert len(recorded["argvs"]) == 1
    assert recorded["argvs"][0] == _expand_argv(ARGV[name], str(tmp_path))


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_preflight_stub(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _Case) -> None:
    """Each pinned stub writes {} and returns the ok/3.2/empty-mechanisms manifest."""
    recorded = _drive(monkeypatch, tmp_path, case)
    assert len(recorded["stubs"]) == 1
    manifest, content = recorded["stubs"][0]
    assert content == "{}"
    assert manifest.status == "ok"
    assert manifest.module_path == "/M4/mod.so"
    assert manifest.requested_interface == "iface"
    assert manifest.interface_version == "3.2"
    assert manifest.slot_index == 3
    assert manifest.slot_count == 1
    assert manifest.mechanisms == []


def test_argv_comparison_is_separator_native() -> None:
    """$T-entries expand to NATIVE form so Windows backslash argv matches.

    Regression: the old strip-prefix compare left ``$T\\dummy.so`` on
    Windows while the frozen table holds ``$T/dummy.so``, failing all
    eight pins. The expansion must match a simulated native pair exactly
    while leaving non-$T entries byte-identical.
    """
    win_tmp = "C:\\Users\\tester\\tmpABC12"
    recorded_module = win_tmp + "\\dummy.so"
    recorded_nested = win_tmp + "\\artifacts\\results.json"
    # Bug mechanism, pinned: prefix-strip alone keeps the backslash.
    assert recorded_module.replace(win_tmp, "$T") != "$T/dummy.so"
    # Fix contract: native expansion matches exactly, incl. nested paths.
    # sep="\\" simulates the Windows platform shape on any host.
    assert _expand_argv(
        ["$T/dummy.so", "$T/artifacts/results.json", "src/pkcs11_check/testcases"],
        win_tmp,
        sep="\\",
    ) == [recorded_module, recorded_nested, "src/pkcs11_check/testcases"]
