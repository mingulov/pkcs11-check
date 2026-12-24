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

_CREATE = tag(rv.object_kind(ck.CKO_SECRET_KEY, ck.CKK_AES))
_UNITS: list[dict[str, Any]] = [
    {"skip_reasons": {f"No way to a key {_CREATE}": 3, "no AES": 9}},
    {"skip_reasons": {f"any other words {tag(rv.object_kind(ck.CKO_DATA))}": 2}},
    {"skip_reasons": {f"no copy {tag(('C_CopyObject', None))}": 1}},
    {},
]


def test_the_skips_of_all_files_are_counted() -> None:
    text = describe_missing_functions(_UNITS)
    assert text is not None and text.endswith(": C_CreateObject (5), C_CopyObject (1).")


def test_a_function_that_worked_in_other_tests_is_not_missing() -> None:
    coverage = {"function_coverage": {"ok_counts": {"C_CreateObject": 1, "C_CopyObject": 0}}}
    text = describe_missing_functions(_UNITS, coverage)
    assert text is not None
    assert "need them: C_CopyObject (1)." in text
    assert (
        "C_CreateObject answered CKR_FUNCTION_NOT_SUPPORTED in 5 tests "
        "(for CKO_DATA, CKO_SECRET_KEY CKK_AES), but worked in others." in text
    )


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
    assert describe_missing_functions([{"skip_reasons": {reason: 4}}]) is None


def test_the_junit_file_says_it_once(tmp_path: Path) -> None:
    write_junit_from_results_payload(tmp_path / "j.xml", {"units": _UNITS})
    assert (tmp_path / "j.xml").read_text(encoding="utf-8").count("C_CreateObject (5)") == 1


def test_the_report_and_the_console_say_it_once(capsys: pytest.CaptureFixture[str]) -> None:
    assert render_provider("a module", [], units=_UNITS).count("C_CreateObject (5)") == 1
    announce_run_limits(_UNITS)
    assert " ".join(capsys.readouterr().err.split()).count("C_CreateObject (5)") == 1


@pytest.mark.parametrize("worked_before", [False, True])
def test_a_cleanup_goes_on_without_a_search_and_says_so(
    monkeypatch: pytest.MonkeyPatch, worked_before: bool
) -> None:
    monkeypatch.setattr(rv, "ever_accepted", set())
    if worked_before:
        rv.note_accepted(rv.Asked("C_FindObjectsInit", None))
    clear_notes()
    raw: Any = SimpleNamespace(C_FindObjectsInit=lambda *_a: int(CKR_FUNCTION_NOT_SUPPORTED))
    if worked_before:
        with pytest.raises(rv.CkrAssertionError):
            recipes.find_objects_if_offered(raw, 1)
        assert get_notes() == []
    else:
        assert [recipes.find_objects_if_offered(raw, 1) for _ in range(2)] == [None, None]
        assert len(get_notes()) == 1
    clear_notes()
