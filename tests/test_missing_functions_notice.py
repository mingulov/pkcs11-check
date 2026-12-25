"""A function that the module does not implement is named once for the whole run."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.core._jsonl_extract import announce_run_limits
from pkcs11_check.core._report_writers import write_junit_from_results_payload
from pkcs11_check.core.missing_functions import describe_missing_functions, tag
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED
from pkcs11_check.report.render import render_provider

_CREATE = tag(rv.ObjectCall("C_CreateObject", None, ck.CKO_SECRET_KEY, ck.CKK_AES))
_DATA = tag(rv.ObjectCall("C_CreateObject", None, ck.CKO_DATA))
_UNITS: list[dict[str, Any]] = [
    {"skip_reasons": {f"No way to a key {_CREATE}": 3, "no AES": 9}},
    {"skip_reasons": {f"any other words {_DATA}": 2}},
    {"skip_reasons": {f"no copy {tag(rv.ObjectCall('C_CopyObject'))}": 1}},
    {},
]
#: C_CreateObject worked in another test, C_CopyObject in none.
_COVERAGE: dict[str, Any] = {
    "function_coverage": {"ok_counts": {"C_CreateObject": 1, "C_CopyObject": 0}}
}
_NOTHING_WORKED: dict[str, Any] = {"function_coverage": {"ok_counts": {}}}
_WORKED_IN_OTHERS = (
    "C_CreateObject answered CKR_FUNCTION_NOT_SUPPORTED in 5 tests "
    "(for CKO_DATA, for CKO_SECRET_KEY CKK_AES), but worked in others."
)


def test_the_skips_of_all_files_are_counted() -> None:
    text = describe_missing_functions(_UNITS, _NOTHING_WORKED)
    assert text is not None and text.endswith(": C_CreateObject (5), C_CopyObject (1).")


def test_a_function_that_worked_in_other_tests_is_not_missing() -> None:
    text = describe_missing_functions(_UNITS, _COVERAGE)
    assert text is not None
    assert "need them: C_CopyObject (1)." in text and _WORKED_IN_OTHERS in text


@pytest.mark.parametrize(
    "coverage",
    [None, {}, {"function_coverage": {"ok_counts": {}, "ok_counts_measured": False}}],
    ids=["no-coverage", "empty", "not-measured"],
)
def test_without_the_counts_nobody_says_that_a_function_is_missing(
    coverage: dict[str, Any] | None,
) -> None:
    text = describe_missing_functions(_UNITS, coverage)
    assert text is not None and "does not support" not in text and "worked" not in text
    assert "in 5 tests (for CKO_DATA, for CKO_SECRET_KEY CKK_AES)." in text
    assert "C_CopyObject answered CKR_FUNCTION_NOT_SUPPORTED in 1 test." in text


def test_only_the_last_mark_of_a_reason_counts() -> None:
    """The text before it may quote an earlier refusal, which was not the end of the test."""
    reason = f"no key {_CREATE}, and no copy {tag(rv.ObjectCall('C_CopyObject'))}"
    text = describe_missing_functions([{"skip_reasons": {reason: 1}}], _NOTHING_WORKED)
    assert text is not None and "C_CopyObject (1)" in text and "C_CreateObject" not in text


@pytest.mark.parametrize(
    ("call", "words"),
    [
        (rv.ObjectCall("C_FindObjectsInit"), "C_FindObjectsInit"),
        (
            rv.ObjectCall("C_FindObjectsInit", session=(0, False, None)),
            "C_FindObjectsInit in read-only public session",
        ),
        (
            rv.ObjectCall("C_CopyObject", token=True, private=True, session=(0, True, ck.CKU_SO)),
            "C_CopyObject as private token object in SO session",
        ),
        (
            rv.ObjectCall(
                "C_CopyObject", None, ck.CKO_PUBLIC_KEY, ck.CKK_ML_DSA, 0, None, "secp256r1", True
            ),
            "C_CopyObject for generated CKO_PUBLIC_KEY CKK_ML_DSA secp256r1",
        ),
        (
            rv.ObjectCall("C_CreateObject", None, 0x80000001, 0x80000002),
            "C_CreateObject for class 0x80000001 type 0x80000002",
        ),
        (
            rv.ObjectCall(
                "C_CreateObject",
                object_class=ck.CKO_DATA,
                token=0,
                private=0,
                attributes=(int(ck.CKA_TRUSTED), 0x80000003),
            ),
            "C_CreateObject for CKO_DATA as public object with CKA_TRUSTED and attribute "
            "0x80000003",
        ),
    ],
)
def test_the_mark_names_what_was_asked(call: rv.ObjectCall, words: str) -> None:
    assert tag(call) == f"[{words}: CKR_FUNCTION_NOT_SUPPORTED]"
    assert describe_missing_functions([{"skip_reasons": {tag(call): 1}}], None) is not None


@pytest.mark.parametrize(
    "reason",
    [
        "Module does not implement C_CreateObject",  # words alone prove nothing
        "no provisioning path for public key (no C_CreateObject; external not configured)",
        "C_CreateObject was refused [C_CreateObject: CKR_ATTRIBUTE_VALUE_INVALID]",
        "no AES",
    ],
)
def test_other_skips_say_nothing(reason: str) -> None:
    assert describe_missing_functions([{"skip_reasons": {reason: 4}}], None) is None


def test_the_junit_file_says_it_once(tmp_path: Path) -> None:
    payload = {"units": _UNITS, "coverage": _COVERAGE}
    write_junit_from_results_payload(tmp_path / "j.xml", payload)
    assert (tmp_path / "j.xml").read_text(encoding="utf-8").count(_WORKED_IN_OTHERS) == 1


def test_the_report_and_the_console_say_it_once(capsys: pytest.CaptureFixture[str]) -> None:
    page = render_provider("a module", [], units=_UNITS, coverage=_COVERAGE)
    assert page.count(_WORKED_IN_OTHERS) == 1
    announce_run_limits(_UNITS, _COVERAGE)
    assert " ".join(capsys.readouterr().err.split()).count(_WORKED_IN_OTHERS) == 1


@pytest.mark.parametrize("worked_before", [False, True])
def test_a_cleanup_goes_on_without_a_search_and_says_so(
    monkeypatch: pytest.MonkeyPatch, worked_before: bool
) -> None:
    monkeypatch.setattr(rv, "ever_accepted", set())
    monkeypatch.setattr(rv.last_call, "seen", None)
    search = rv.ObjectCall("C_FindObjectsInit", session=(0, True, None))
    if worked_before:
        rv.note_object_call(search)
    clear_notes()

    def refused(*_args: Any) -> int:
        code = int(CKR_FUNCTION_NOT_SUPPORTED)
        rv.last_call.seen = (rv.Asked("C_FindObjectsInit", None, about=search), code)
        return code

    raw: Any = SimpleNamespace(C_FindObjectsInit=refused)
    if worked_before:
        with pytest.raises(rv.CkrAssertionError):
            recipes.find_objects_if_offered(raw, 1)
        assert get_notes() == []
    else:
        assert [recipes.find_objects_if_offered(raw, 1) for _ in range(2)] == [None, None]
        assert len(get_notes()) == 1
    clear_notes()
