from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from pkcs11_check.classification import clear, get_records
from pkcs11_check.core.quality_audit import classify_skip_reason
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_GENERAL_ERROR, CKR_OK
from pkcs11_check.testcases import test_interface_negotiation as tin

pytest_plugins = ["pytester"]
pytestmark = pytest.mark.usefixtures("classification_report_plugin_enabled")


def _raw(missing: set[str], *, count: int = 104) -> SimpleNamespace:
    selected = {name for name, i in tin.metadata_std.FUNCTION_INDICES.items() if i < count}
    return SimpleNamespace(
        selected_function_list_names=lambda: set(selected),
        missing_function_list_names=lambda: set(missing),
    )


@pytest.mark.parametrize("count", (68, 92, 104))
def test_outside_selected_layout_is_not_an_observation(count: int) -> None:
    clear()
    raw = _raw(set(), count=count)
    check = tin.TestInterfaceVersion().test_selected_function_table_entry
    indices = tin.metadata_std.FUNCTION_INDICES
    assert len(indices) == 104
    for name, i in indices.items():
        if i < count:
            check(raw, name)
        else:
            with pytest.raises(
                pytest.skip.Exception, match=f"{name}.*outside the selected function table"
            ):
                check(raw, name)
    assert get_records() == []


def test_strict_selected_function_table_null_is_metadata_xfail() -> None:
    clear()

    with pytest.raises(pytest.xfail.Exception, match="NULL C_GetOperationState"):
        tin.TestInterfaceVersion().test_selected_function_table_entry(
            _raw({"C_GetOperationState"}), "C_GetOperationState"
        )

    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.kind == "metadata"
    assert record.label == "selected function table"
    clear()  # the live report hook would give this test the outcome of the record


def test_strict_selected_function_table_passes_independently() -> None:
    clear()

    tin.TestInterfaceVersion().test_selected_function_table_entry(
        _raw({"C_GetOperationState"}), "C_SetOperationState"
    )

    assert get_records() == []


def test_strict_deviation_does_not_block_later_pytest_item(
    pytester: pytest.Pytester,
) -> None:
    pytester.makepyfile(
        test_function_table="""
from types import SimpleNamespace

import pytest

from pkcs11_check.testcases import test_interface_negotiation as tin


def _session(missing):
    return SimpleNamespace(
        selected_function_list_names=lambda: {
            "C_Initialize", "C_GetSlotList", "C_OpenSession", "C_Finalize"
        },
        missing_function_list_names=lambda: set(missing),
    )


@pytest.mark.parametrize("name", ["C_Initialize", "C_GetSlotList", "C_OpenSession"])
def test_null_entry_is_reported(name):
    tin.TestInterfaceVersion().test_selected_function_table_entry(
        _session({name}), name
    )


def test_outside_layout():
    tin.TestInterfaceVersion().test_selected_function_table_entry(
        _session(set()), "C_EncapsulateKey"
    )


def test_independent_entry_still_runs():
    tin.TestInterfaceVersion().test_selected_function_table_entry(
        _session({"C_Initialize"}), "C_Finalize"
    )
"""
    )

    result = pytester.runpytest_subprocess("--report-log=report.jsonl", "-q")
    result.assert_outcomes(xfailed=3, passed=1, skipped=1)

    reports = [
        json.loads(line)
        for line in (pytester.path / "report.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    calls = [
        report
        for report in reports
        if report.get("$report_type") == "TestReport" and report.get("when") == "call"
    ]
    assert len(calls) == 5
    outside = next(r for r in calls if "outside_layout" in str(r["nodeid"]))
    assert outside["outcome"] == "skipped" and "wasxfail" not in outside
    assert "outside the selected function table" in str(outside["longrepr"])
    assert classify_skip_reason(str(outside["longrepr"])) == "framework_constraint"
    assert "pkcs11_classification" not in dict(outside.get("user_properties", []))
    null_calls = [report for report in calls if "null_entry" in str(report["nodeid"])]
    assert {
        name
        for name in ("C_Initialize", "C_GetSlotList", "C_OpenSession")
        if any(name in str(report["nodeid"]) for report in null_calls)
    } == {"C_Initialize", "C_GetSlotList", "C_OpenSession"}
    independent_call = next(
        report for report in calls if "independent_entry" in str(report["nodeid"])
    )
    assert {report["outcome"] for report in null_calls} == {"skipped"}
    for null_call in null_calls:
        null_properties = dict(null_call.get("user_properties", []))
        assert null_properties["pkcs11_classification"][0]["reason"] == "honest_deviation"
    assert independent_call["outcome"] == "passed"
    assert "pkcs11_classification" not in dict(independent_call.get("user_properties", []))


def test_load_only_raw_does_not_bootstrap_a_session(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    interfaces: list[str] = []

    def missing_function_list_names() -> set[str]:
        return set()

    spy = SimpleNamespace(
        selected_function_list_names=lambda: {"C_Initialize"},
        missing_function_list_names=missing_function_list_names,
    )
    for name in ("C_Initialize", "C_GetSlotList", "C_OpenSession"):
        setattr(spy, name, lambda *_args, _name=name: calls.append(_name))

    def load_raw(_path: str, *, interface: str) -> object:
        interfaces.append(interface)
        return spy

    monkeypatch.setattr(tin.RawPKCS11, "from_lib", load_raw)
    raw = tin._load_only_raw(SimpleNamespace(module="module.so"))

    tin.TestInterfaceVersion().test_selected_function_table_entry(raw, "C_Initialize")
    assert interfaces == ["auto"]
    assert calls == []


def test_load_only_raw_does_not_hide_loader_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    interfaces: list[str] = []

    def fail_loader(_path: str, *, interface: str) -> object:
        interfaces.append(interface)
        raise RuntimeError("loader failed")

    monkeypatch.setattr(tin.RawPKCS11, "from_lib", fail_loader)
    with pytest.raises(RuntimeError, match="loader failed"):
        tin._load_only_raw(SimpleNamespace(module="module.so"))
    assert interfaces == ["auto"]


def _auto_double(
    monkeypatch: pytest.MonkeyPatch,
    *,
    version: str = "3.1",
    initialize: int = CKR_OK,
    finalize: int = CKR_OK,
) -> list[str]:
    observations: list[str] = []

    def result(operation: str, rv: int) -> int:
        observations.append(operation)
        return rv

    def load(path: str, *, interface: str) -> SimpleNamespace:
        assert path == "metadata-only" and interface == "auto"
        observations.append("auto")
        return SimpleNamespace(
            interface_version=version,
            available_function_names=lambda: {"C_GetInterfaceList"},
            C_Initialize=lambda _: result("initialize", initialize),
            C_Finalize=lambda _: result("finalize", finalize),
        )

    monkeypatch.setattr(tin.RawPKCS11, "from_lib", load)
    return observations


@pytest.mark.parametrize(
    ("initialize", "expected"),
    [
        (CKR_OK, ["auto", "initialize", "finalize"]),
        (CKR_CRYPTOKI_ALREADY_INITIALIZED, ["auto", "initialize"]),
    ],
)
def test_auto_balances_only_its_own_initialization(
    monkeypatch: pytest.MonkeyPatch, initialize: int, expected: list[str]
) -> None:
    calls = _auto_double(monkeypatch, initialize=initialize)
    tin.TestInterfaceVersion().test_auto_negotiation(
        SimpleNamespace(module="metadata-only", interface="2.40")
    )
    assert calls == expected


def test_auto_checks_observed_version_not_a_name_guess(monkeypatch: pytest.MonkeyPatch) -> None:
    _auto_double(monkeypatch, version="0.0")
    with pytest.raises(AssertionError, match="0.0"):
        tin.TestInterfaceVersion().test_auto_negotiation(SimpleNamespace(module="metadata-only"))


def test_auto_reports_initialization_failure_without_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _auto_double(monkeypatch, initialize=CKR_GENERAL_ERROR)
    with pytest.raises(AssertionError, match="C_Initialize"):
        tin.TestInterfaceVersion().test_auto_negotiation(SimpleNamespace(module="metadata-only"))
    assert calls == ["auto", "initialize"]


def test_auto_reports_owned_cleanup_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _auto_double(monkeypatch, finalize=CKR_GENERAL_ERROR)
    with pytest.raises(CkrAssertionError, match="C_Finalize") as exc:
        tin.TestInterfaceVersion().test_auto_negotiation(SimpleNamespace(module="metadata-only"))
    assert exc.value.operation == "C_Finalize"
    assert exc.value.rv == CKR_GENERAL_ERROR
    assert calls == ["auto", "initialize", "finalize"]


def _layout(version: str, count: int) -> SimpleNamespace:
    raw = _raw(set(), count=count)
    raw.interface_version = version
    # Exported names do not describe the selected slots.
    raw.available_function_names = lambda: {"C_GetFunctionList", "C_DigestXof"}
    return SimpleNamespace(raw=raw)


@pytest.mark.parametrize("count", (67, 69))
def test_legacy_layout_rejects_missing_or_extra_slots(count: int) -> None:
    with pytest.raises(AssertionError, match="2.40"):
        tin.TestInterfaceVersion().test_v240_only_has_standard_functions(_layout("2.40", count))


def test_legacy_layout_allows_optional_exports() -> None:
    tin.TestInterfaceVersion().test_v240_only_has_standard_functions(_layout("2.40", 68))


@pytest.mark.parametrize("count", (68, 92))
def test_legacy_layout_skips_newer_version_even_without_callable_interface_list(count: int) -> None:
    with pytest.raises(pytest.skip.Exception, match="2.40") as exc:
        tin.TestInterfaceVersion().test_v240_only_has_standard_functions(_layout("3.1", count))
    assert classify_skip_reason(str(exc.value)) == "framework_constraint"
