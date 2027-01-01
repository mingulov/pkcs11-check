"""A clean-up that the module refuses is seen, and changes no verdict."""

from __future__ import annotations

import ctypes
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check import _plugin_report_attach, classification, refused_cleanups
from pkcs11_check.core import _report_records, _run_units, _unit_details
from pkcs11_check.core.quality_audit import build_quality_audit
from pkcs11_check.raw import known_state, recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.refused_cleanups import PROPERTY, take_refused_cleanups
from tests._hermetic_env import hermetic_subprocess_env

_SECRET_KEY = known_state.ObjectFacts(ck.CKO_SECRET_KEY, ck.CKK_AES, 0, None)
_UNDEFINED = 0x7FFFFFF1


@pytest.fixture(autouse=True)
def _nothing_known() -> Any:
    known_state.forget_everything()
    take_refused_cleanups()
    yield
    known_state.forget_everything()
    take_refused_cleanups()


class _Module:
    """Answers every C_DestroyObject with ``answer`` and notes the handles."""

    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.asked: list[int] = []

    def C_DestroyObject(self, _session: int, handle: int) -> int:  # noqa: N802
        self.asked.append(handle)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return int(self.answer)


def _destroy(answer: Any, handle: Any = 5, *, known: bool = True) -> tuple[Any, _Module]:
    if known:
        known_state.object_facts[5] = _SECRET_KEY
    module = _Module(answer)
    return destroy_quietly(cast(Any, module), 1, handle), module


def _entries() -> list[dict[str, Any]]:
    found = take_refused_cleanups()
    assert found is None or found["v"] == 1
    return found["refused"] if found else []


def _entry(rv: int | None, name: str | None, **more: Any) -> dict[str, Any]:
    return {"operation": "C_DestroyObject", "rv": rv, "name": name, "known": True, "count": 1} | (
        more
    )


# -- the record ---------------------------------------------------------------------------------


def test_a_clean_up_that_works_leaves_no_record() -> None:
    assert _destroy(ck.CKR_OK)[0] == ck.CKR_OK
    assert take_refused_cleanups() is None


@pytest.mark.parametrize("known", [True, False])
def test_a_refusal_is_recorded_and_returned_as_before(known: bool) -> None:
    rv, module = _destroy(ck.CKR_ACTION_PROHIBITED, known=known)
    assert rv == ck.CKR_ACTION_PROHIBITED and module.asked == [5]
    assert _entries() == [_entry(27, "CKR_ACTION_PROHIBITED", known=known)]
    assert take_refused_cleanups() is None  # nothing leaks into the next test


def test_equal_refusals_are_one_entry_with_their_number() -> None:
    for rv in (ck.CKR_ACTION_PROHIBITED, ck.CKR_DEVICE_ERROR, ck.CKR_ACTION_PROHIBITED):
        _destroy(rv)
    assert [(entry["name"], entry["count"]) for entry in _entries()] == [
        ("CKR_ACTION_PROHIBITED", 2),
        ("CKR_DEVICE_ERROR", 1),
    ]


@pytest.mark.parametrize("error", [AttributeError("no function"), ctypes.ArgumentError("shape")])
def test_a_call_without_a_return_code_is_no_return_code(error: BaseException) -> None:
    assert _destroy(error)[0] is None
    assert _entries() == [_entry(None, None)]


def test_a_handle_that_names_nothing_any_more_is_ordinary() -> None:
    _destroy(ck.CKR_OBJECT_HANDLE_INVALID, known=False)
    assert take_refused_cleanups() is None


def test_an_object_that_the_module_forgot_is_not() -> None:
    _destroy(ck.CKR_OBJECT_HANDLE_INVALID)
    assert _entries() == [_entry(0x82, "CKR_OBJECT_HANDLE_INVALID")]


@pytest.mark.parametrize("handle", [0, ck.CK_OBJECT_HANDLE(0)])
def test_no_call_for_a_key_that_was_never_made(handle: Any) -> None:
    rv, module = _destroy(ck.CKR_OBJECT_HANDLE_INVALID, handle)
    assert rv is None and not module.asked and take_refused_cleanups() is None


def test_a_crash_is_raised_as_before(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(recipes, "ctypes_access_violation_code", lambda _exc: 0xC0000005)
    with pytest.raises(OSError):
        _destroy(OSError("access violation"))
    assert take_refused_cleanups() is None


def _make(attrs: dict[Any, Any]) -> None:
    """What the recipes note when they have made the object 5."""
    known_state.new_handle(1, 5)
    recipes._note_key("C_CreateObject", 5, {ck.CKA_CLASS: ck.CKO_SECRET_KEY, **attrs})


def test_a_test_that_wants_an_object_to_stay_is_told_apart() -> None:
    _make({ck.CKA_DESTROYABLE: False})
    _destroy(ck.CKR_ACTION_PROHIBITED, known=False)
    assert _entries() == [_entry(27, "CKR_ACTION_PROHIBITED", asked_for=True)]
    # The next object with this handle has nothing to do with it.
    _make({})
    _destroy(ck.CKR_ACTION_PROHIBITED, known=False)
    assert _entries() == [_entry(27, "CKR_ACTION_PROHIBITED")]


@pytest.mark.parametrize(("value", "asked_for"), [(False, True), (True, False)])
def test_the_attribute_may_change_later(value: bool, asked_for: bool) -> None:
    _make({ck.CKA_DESTROYABLE: not value})
    raw: Any = SimpleNamespace(C_SetAttributeValue=lambda *_args: int(ck.CKR_OK))
    recipes.set_attributes(raw, 1, 5, {ck.CKA_DESTROYABLE: value})
    _destroy(ck.CKR_ACTION_PROHIBITED, known=False)
    assert _entries()[0].get("asked_for", False) is asked_for


@pytest.mark.parametrize(("change", "asked_for"), [({}, True), ({ck.CKA_DESTROYABLE: True}, False)])
def test_a_copy_has_it_from_its_source(change: dict[Any, Any], asked_for: bool) -> None:
    _make({ck.CKA_DESTROYABLE: False})

    def copy(*args: Any) -> int:
        args[-1]._obj.value = 6
        return int(ck.CKR_OK)

    assert recipes.copy_object(cast(Any, SimpleNamespace(C_CopyObject=copy)), 1, 5, change) == 6
    _destroy(ck.CKR_ACTION_PROHIBITED, 6, known=False)
    assert _entries()[0].get("asked_for", False) is asked_for


# -- the report ---------------------------------------------------------------------------------


@pytest.mark.parametrize("testcase", [True, False])
def test_the_plugin_moves_the_record_into_the_report_of_its_phase(
    monkeypatch: pytest.MonkeyPatch, testcase: bool
) -> None:
    monkeypatch.setattr(_plugin_report_attach, "_is_testcase_item", lambda _item: testcase)
    _destroy(ck.CKR_ACTION_PROHIBITED)
    reports = [
        SimpleNamespace(when=when, outcome="passed", user_properties=[])
        for when in ("call", "teardown")
    ]
    for report in reports:
        _plugin_report_attach._attach_refused_cleanups_to_report(cast(Any, None), report)
    assert [len(report.user_properties) for report in reports] == [int(testcase), 0]


@pytest.mark.parametrize(
    ("answer", "given", "deviates"),
    [
        (ck.CKR_ACTION_PROHIBITED, {"known": True}, True),
        (ck.CKR_OBJECT_HANDLE_INVALID, {"known": True}, True),
        (ck.CKR_DEVICE_ERROR, {"known": False}, True),
        (ck.CKR_ACTION_PROHIBITED, {"known": False}, False),  # it can be right
        (AttributeError("no function"), {"known": True}, False),  # no answer of the module
    ],
)
def test_a_wrong_refusal_makes_a_passed_test_a_deviation(
    answer: Any, given: dict[str, bool], deviates: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The result was right, but the module does not destroy what it made for the test."""
    monkeypatch.setattr(_plugin_report_attach, "_is_testcase_item", lambda _item: True)
    classification.clear()
    _destroy(answer, **given)
    report = SimpleNamespace(when="call", outcome="passed", user_properties=[], nodeid="x")
    _plugin_report_attach._attach_refused_cleanups_to_report(cast(Any, None), report)
    records = classification.get_records()
    assert [(each.outcome, each.operation) for each in records] == (
        [("xfail", "C_DestroyObject")] if deviates else []
    )
    classification.clear()


def _line(name: str, *entries: dict[str, Any], outcome: str = "passed", **more: Any) -> Any:
    record = {"v": 1, "refused": list(entries)}
    return {
        "$report_type": "TestReport",
        "nodeid": f"testcases/test_x.py::{name}",
        "when": "call",
        "outcome": outcome,
        "user_properties": [[PROPERTY, record]] if entries else [],
        **more,
    }


_PROHIBITED = _entry(27, "CKR_ACTION_PROHIBITED")


def _audit(tmp_path: Path, *lines: Any) -> dict[str, Any]:
    log = tmp_path / "report.jsonl"
    log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    records = _report_records.extract_quality_report_records_from_jsonl(log)
    return build_quality_audit(results={}, report_log_records=records)


def _warnings(audit: dict[str, Any]) -> list[str]:
    return [line for line in audit["data_quality_warnings"] if "CLEAN-UP" in line]


@pytest.mark.parametrize("outcome", ["passed", "failed"])
def test_the_quality_report_warns_with_the_name_of_the_test(tmp_path: Path, outcome: str) -> None:
    audit = _audit(tmp_path, _line("test_a", _PROHIBITED, outcome=outcome), _line("test_b"))
    (warning,) = _warnings(audit)
    assert "CKR_ACTION_PROHIBITED" in warning and "test_x.py::test_a" in warning
    assert audit["refused_cleanups"] == [
        {"nodeid": "testcases/test_x.py::test_a", "when": "call", **_PROHIBITED}
    ]


@pytest.mark.parametrize(
    ("entry", "warns"),
    [
        (_entry(0x82, "CKR_OBJECT_HANDLE_INVALID"), "no longer knows an object it made"),
        (_entry(None, None), "no return code"),
        (_entry(27, "CKR_ACTION_PROHIBITED", known=False), ""),
        (_entry(27, "CKR_ACTION_PROHIBITED", asked_for=True), ""),
        (_entry(int(ck.CKR_DEVICE_ERROR), "CKR_DEVICE_ERROR", known=False), "CKR_DEVICE_ERROR"),
        (_entry(_UNDEFINED, "0x7ffffff1", known=False), "0x7ffffff1"),
    ],
)
def test_what_can_be_right_is_information_only(
    tmp_path: Path, entry: dict[str, Any], warns: str
) -> None:
    audit = _audit(tmp_path, _line("test_a", entry))
    assert len(audit["refused_cleanups"]) == 1  # it is in the file in any case
    assert (warns in _warnings(audit)[0]) if warns else not _warnings(audit)


def test_a_thousand_tests_make_one_line(tmp_path: Path) -> None:
    audit = _audit(tmp_path, *(_line(f"test_{number}", _PROHIBITED) for number in range(1000)))
    (warning,) = _warnings(audit)
    assert "1000" in warning and "test_0" in warning and len(warning) < 1000


def test_each_attempt_and_each_shard_counts(tmp_path: Path) -> None:
    """A later attempt without a refusal does not remove the earlier one."""
    again = _line("test_a")
    other_shard = _line("test_b", _PROHIBITED)
    audit = _audit(tmp_path, _line("test_a", _PROHIBITED), again, other_shard)
    assert [each["nodeid"][-6:] for each in audit["refused_cleanups"]] == ["test_a", "test_b"]


@pytest.mark.parametrize("value", [None, 7, {"refused": 3}, {"refused": [1, {"count": "x"}]}])
def test_a_damaged_record_is_left_out(tmp_path: Path, value: Any) -> None:
    line = _line("test_a") | {"user_properties": [[PROPERTY, value], "?", [1, 2, 3]]}
    assert _audit(tmp_path, line)["refused_cleanups"] == []


# -- the end of a run --------------------------------------------------------------------------


def _end_of_run(*details: dict[str, Any] | None) -> str:
    units = [f"test_{number}.py" for number in range(len(details))]
    results = [SimpleNamespace(target=unit, status="passed") for unit in units]
    state: Any = SimpleNamespace(results=results, units=units)
    found = {unit: detail for unit, detail in zip(units, details, strict=True) if detail}
    return "\n".join(_run_units._report_counter_lines(state, found, {"passed": 2}))


def test_the_end_of_a_run_names_the_number() -> None:
    build = _report_records._build_detail_from_report_records
    two = _entry(27, "CKR_ACTION_PROHIBITED", count=2)
    first = build([_line("test_a", two), _line("test_a", when="teardown")])
    second = build([_line("test_b", _PROHIBITED, _entry(27, "CKR_ACTION_PROHIBITED", known=False))])
    text = _end_of_run(first, second)
    assert "Refused clean-ups: 3 in 2 tests, first testcases/test_x.py::test_a" in text
    assert "CKR_ACTION_PROHIBITED" in text and "1 more can be right" in text
    assert "Refused clean-ups" not in _end_of_run(build([_line("test_a")]))
    # Another attempt of a unit and a copy of its detail keep the number.
    merged = _unit_details._merge_attempt_details(first, cast(Any, second), unit="test_x.py")
    assert "3 in 2 tests" in _end_of_run(_unit_details._copy_detail(merged))


def test_the_end_of_a_run_in_one_process_reads_the_quality_report(tmp_path: Path) -> None:
    quality = tmp_path / "quality.json"
    quality.write_text(json.dumps(_audit(tmp_path, _line("test_a", _PROHIBITED))), encoding="utf-8")
    saved = refused_cleanups.saved_in(quality)
    (line,) = refused_cleanups.end_of_run_lines([saved])
    assert line.startswith("Refused clean-ups: 1 in 1 test, first testcases/test_x.py::test_a")
    for text in ("[]", "{}", '{"refused_cleanups": 3}', "?"):
        quality.write_text(text, encoding="utf-8")
        assert refused_cleanups.end_of_run_lines([refused_cleanups.saved_in(quality)]) == []
    assert refused_cleanups.saved_in(tmp_path / "absent.json") == {}


_CASES = """from types import SimpleNamespace
from pkcs11_check.raw import known_state, recipes

def _clean_up(rv):
    known_state.object_facts[5] = known_state.ObjectFacts(4, 31, 0, None)
    recipes.destroy_quietly(SimpleNamespace(C_DestroyObject=lambda *_args: rv), 1, 5)

def test_passes():
    _clean_up(27)

def test_fails():
    _clean_up(27)
    assert False

def test_clean():
    _clean_up(0)
"""


def test_a_real_run_shows_a_wrong_refusal(tmp_path: Path) -> None:
    """The whole way: the recipe, the plugin, the saved report and the quality report."""
    suite = tmp_path / "testcases"
    suite.mkdir()
    (suite / "test_sample.py").write_text(_CASES, encoding="ascii")
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    module = tmp_path / "empty.file"  # No test asks for the module.
    module.touch()
    plugins = ["no:cacheprovider", "pytest_timeout", "pytest_reportlog.plugin"]
    subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q"]
        + [part for name in [*plugins, "pkcs11_check.plugin"] for part in ("-p", name)]
        + ["--p11-module", str(module), "--report-log", "report.jsonl", "testcases"],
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
    )
    log = tmp_path / "report.jsonl"
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    outcomes = {
        line["nodeid"].rpartition("::")[2]: (line["outcome"], "wasxfail" in line)
        for line in lines
        if line.get("when") == "call"
    }
    assert outcomes == {
        "test_passes": ("skipped", True),  # a deviation: the object stays
        "test_fails": ("failed", False),
        "test_clean": ("passed", False),
    }
    records = _report_records.extract_quality_report_records_from_jsonl(log)
    audit = build_quality_audit(results={}, report_log_records=records)
    told = [each["nodeid"].rpartition("::")[2] for each in audit["refused_cleanups"]]
    assert told == ["test_passes", "test_fails"]


def test_the_contract_names_the_property() -> None:
    contract = Path(__file__).resolve().parents[1] / "docs" / "integration-contract.md"
    assert f"`{PROPERTY}`" in contract.read_text(encoding="utf-8")
    assert refused_cleanups.VERSION == 1
