"""A function that the module does not implement is named once for the whole run."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._jsonl_extract import announce_run_limits
from pkcs11_check.core._report_writers import write_junit_from_results_payload
from pkcs11_check.core.missing_functions import describe_missing_functions
from pkcs11_check.report.render import render_provider

_UNITS: list[dict[str, Any]] = [
    {"skip_reasons": {"Module does not implement C_CreateObject": 3, "no AES": 9}},
    {"skip_reasons": {"C_CreateObject is not supported by the module": 2}},
    {"skip_reasons": {"C_CopyObject not supported": 1}},
    {},
]


def test_the_skips_of_all_files_are_counted() -> None:
    text = describe_missing_functions(_UNITS)
    assert text is not None and text.endswith(": C_CreateObject (5), C_CopyObject (1).")


def test_a_vector_without_a_way_to_its_key_counts() -> None:
    reason = "KAT: no provisioning path for public key (no C_CreateObject; external not configured)"
    text = describe_missing_functions([{"skip_reasons": {reason: 7}}])
    assert text is not None and "C_CreateObject (7)" in text


@pytest.mark.parametrize(
    "reason",
    ["C_GenerateKey refused a template", "C_GetInterface is not supported by the module", "no AES"],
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
