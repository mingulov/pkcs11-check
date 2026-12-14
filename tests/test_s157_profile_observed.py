"""The required-functions check reports which profiles it actually saw.

Verdicts alone cannot distinguish Baseline + Extended from Baseline +
Authentication: both read 5 PASS + 2 SKIP with identical raw records. The
call-time ``pkcs11_profile_observed_v1`` property carries the observed
inventory instead -- computed from the one detailed read, with no extra
provider calls. It is raw-log evidence only: the compact detail parser
deliberately drops it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance_profiles as cp
from pkcs11_check.core._report_records import _build_detail_from_report_records
from pkcs11_check.raw.recipes import AttrReadResult
from pkcs11_check.raw.types_std import CKP_VENDOR_DEFINED
from pkcs11_check.testcases import test_profiles as tp
from pkcs11_check.testcases.test_profiles import (
    TestProfileBehavioralConformance as _Conformance,
)
from tests._profile_inventory import Inventory

_PROPERTY = "pkcs11_profile_observed_v1"
_VENDOR = int(CKP_VENDOR_DEFINED) + 71


def _functions(*, without_signing_path: bool = False) -> set[str]:
    names = set().union(*(p.required_functions for p in cp.PROFILE_TABLE.values()), {"C_Sign"})
    if without_signing_path:
        names.difference_update({"C_Sign", "C_SignUpdate", "C_SignFinal"})
    return names


def _session(
    ids: tuple[Any, ...],
    monkeypatch: pytest.MonkeyPatch,
    *,
    split: bool = False,
    calls: Counter[str] | None = None,
    without_signing_path: bool = False,
) -> Any:
    """A counted public-metadata session over ``ids`` (None = unreadable)."""
    assert all(v is None or isinstance(v, int) for v in ids)
    obj = Inventory(tuple(v if v is not None else -1 for v in ids), split=split)
    for handle, value in zip(sorted(obj.objects), ids, strict=True):
        obj.objects[handle] = value
    if calls is not None:
        for key in (
            "C_FindObjectsInit",
            "C_FindObjects",
            "C_FindObjectsFinal",
            "C_GetAttributeValue",
        ):
            original = getattr(obj, key)

            def wrap(*args: Any, _run: Any = original, _key: str = key) -> Any:
                calls[_key] += 1
                return _run(*args)

            setattr(obj, key, wrap)
    if any(v is None for v in ids):
        original_read = tp.read_attributes

        def read(raw: Any, sh: int, handle: int, attrs: Any) -> Any:
            if obj.objects[handle] is None:
                return AttrReadResult()
            return original_read(raw, sh, handle, attrs)

        monkeypatch.setattr(tp, "read_attributes", read)
    obj.available_function_names = lambda: _functions(without_signing_path=without_signing_path)
    return SimpleNamespace(raw=obj, sh=7, has_mechanism=lambda _name: False)


def _run(session: Any, monkeypatch: pytest.MonkeyPatch) -> tuple[str, dict[str, Any] | None]:
    """Run the required-functions body; return (outcome, attached property)."""
    seen: dict[str, Any] = {}

    def record(name: str, value: Any) -> None:
        assert name not in seen
        seen[name] = value

    monkeypatch.setattr(tp, "_property_recorder", [record])
    try:
        _Conformance().test_advertised_profiles_have_required_functions(session)
        outcome = "pass"
    except pytest.skip.Exception:
        outcome = "skip"
    except pytest.xfail.Exception:
        outcome = "xfail"
    assert list(seen) == ([_PROPERTY] if seen else [])
    return outcome, seen.get(_PROPERTY)


def _expect(standard: list[int], others: int = 0, omitted: bool = False) -> dict[str, Any]:
    return {
        "scope": "observed-only",
        "standard_ids": standard,
        "other_distinct_ids": others,
        "omission_recorded": omitted,
    }


@pytest.mark.parametrize(
    ("ids", "outcome", "property"),
    [
        ((1, 2), "pass", _expect([1, 2])),
        ((1, 3), "pass", _expect([1, 3])),
        ((3, 1), "pass", _expect([1, 3])),
        ((1, 6), "pass", _expect([1, 6])),
        ((1, _VENDOR), "pass", _expect([1], 1)),
        ((1, None), "pass", _expect([1], 0, True)),
        ((None, None), "skip", _expect([], 0, True)),
        ((), "skip", _expect([])),
    ],
)
def test_observed_inventory_matches_synthetic_input(
    monkeypatch: pytest.MonkeyPatch,
    ids: tuple[Any, ...],
    outcome: str,
    property: dict[str, Any],
) -> None:
    assert _run(_session(ids, monkeypatch), monkeypatch) == (outcome, property)


def test_split_pages_still_report_every_standard_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deviation (a): the base reader is exhaustive, so [1,3] split across two
    pages reports both IDs -- the trial's single-page [1]-only stock behavior
    does not reproduce here."""
    outcome, observed = _run(_session((1, 3), monkeypatch, split=True), monkeypatch)
    assert (outcome, observed) == ("pass", _expect([1, 3]))


def test_missing_signing_path_keeps_property_on_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcome, observed = _run(_session((1, 3), monkeypatch, without_signing_path=True), monkeypatch)
    assert (outcome, observed) == ("xfail", _expect([1, 3]))


def test_property_costs_no_provider_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """One detailed read per body run: 1 init, 2 page calls (one page plus its
    terminator), 1 final, and 4 attribute calls (length + value per object)."""
    calls: Counter[str] = Counter()
    outcome, observed = _run(_session((1, 3), monkeypatch, calls=calls), monkeypatch)
    assert outcome == "pass"
    assert observed == _expect([1, 3])
    assert dict(calls) == {
        "C_FindObjectsInit": 1,
        "C_FindObjects": 2,
        "C_FindObjectsFinal": 1,
        "C_GetAttributeValue": 4,
    }


def test_direct_callers_without_a_recorder_still_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no recorder installed the body behaves exactly as before: the
    verdict is unchanged and nothing is recorded anywhere."""
    assert tp._property_recorder == []
    _Conformance().test_advertised_profiles_have_required_functions(_session((1, 3), monkeypatch))
    assert tp._property_recorder == []


def test_standard_vocabulary_covers_the_six_header_ids() -> None:
    assert cp.STANDARD_PROFILE_IDS == frozenset({1, 2, 3, 4, 5, 6})


_E2E_CONFTEST = '''\
"""Scratch fixtures: synthetic public metadata, no provider (s157 e2e only)."""

import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, {src!r})
sys.path.insert(0, {root!r})

from pkcs11_check import compliance_profiles as cp
from tests._profile_inventory import Inventory


@pytest.fixture
def p11_interface_version():
    return "3.2"


@pytest.fixture
def p11_raw_session():
    obj = Inventory((1, 3))
    functions = set().union(
        *(p.required_functions for p in cp.PROFILE_TABLE.values()), {{"C_Sign"}}
    )
    obj.available_function_names = lambda: functions
    yield SimpleNamespace(raw=obj, sh=7, has_mechanism=lambda _name: False)
'''


def _run_e2e_child(
    tmp_path: Path, *extra_argv: str
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the required-functions case in a scratch dir; return (proc, log)."""
    repo = Path(__file__).resolve().parents[1]
    shutil.copy(
        repo / "src" / "pkcs11_check" / "testcases" / "test_profiles.py",
        tmp_path / "test_profiles.py",
    )
    (tmp_path / "conftest.py").write_text(
        _E2E_CONFTEST.format(src=str(repo / "src"), root=str(repo)), encoding="utf-8"
    )
    log = tmp_path / "raw.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "test_profiles.py::TestProfileBehavioralConformance::"
            "test_advertised_profiles_have_required_functions",
            "-q",
            "--report-log",
            str(log),
            "-p",
            "no:cacheprovider",
            "-p",
            "pytest_reportlog.plugin",
            "-o",
            "addopts=",
            "--confcutdir",
            str(tmp_path),
            *extra_argv,
        ],
        cwd=tmp_path,
        env={
            **os.environ,
            "PYTHONPATH": os.pathsep.join(
                [str(repo / "src"), str(repo), os.environ.get("PYTHONPATH", "")]
            ),
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
        timeout=45,
        capture_output=True,
        encoding="utf-8",
    )
    return proc, log


def _call_report(log: Path) -> dict[str, Any]:
    calls = [
        json.loads(row)
        for row in log.read_text(encoding="utf-8").splitlines()
        if json.loads(row).get("when") == "call"
    ]
    (call,) = calls
    return call


def test_property_reaches_the_report_log_under_pytest(tmp_path: Path) -> None:
    """End to end: the autouse fixture installs the recorder and the property
    lands on the required-functions call report in the raw JSONL."""
    proc, log = _run_e2e_child(tmp_path)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-800:]
    call = _call_report(log)
    assert call["outcome"] == "passed"
    assert [_PROPERTY, _expect([1, 3])] in call["user_properties"]


def test_property_survives_junit_xunit2_with_promotion(tmp_path: Path) -> None:
    """No record_property fixture: xunit2 + promotion still passes (R1 F4)."""
    proc, log = _run_e2e_child(
        tmp_path,
        "--junitxml",
        str(tmp_path / "junit.xml"),
        "-o",
        "junit_family=xunit2",
        "-W",
        "error:record_property is incompatible",
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-800:]
    call = _call_report(log)
    assert call["outcome"] == "passed"
    assert [_PROPERTY, _expect([1, 3])] in call["user_properties"]


def test_observed_property_does_not_survive_compaction() -> None:
    """The compact detail parser drops the property: offline consumers must
    read it from the raw log before compaction."""
    records = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": "test_profiles.py::test_required_functions",
            "when": "call",
            "outcome": "passed",
            "user_properties": [[_PROPERTY, _expect([1, 3])]],
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    detail = _build_detail_from_report_records(records)
    assert _PROPERTY not in json.dumps(detail)
