"""The CI floor gate must refuse a run that passed fewer tests than expected."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_run_floor as gate  # noqa: E402

sys.path.pop(0)

_JUNIT = (
    '<testsuites><testsuite name="pytest" tests="10" failures="0" errors="0" skipped="4">'
    "</testsuite></testsuites>"
)
_RESULTS = '{"summary": {"passed": 6, "skipped": 400, "total": 406}}'


@pytest.mark.parametrize(("name", "text"), [("meta.xml", _JUNIT), ("results.json", _RESULTS)])
def test_only_passed_tests_count_towards_the_floor(tmp_path: Path, name: str, text: str) -> None:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    assert gate.main([str(path), "6"]) == 0
    assert gate.main([str(path), "7"]) == 1


def test_a_report_without_a_suite_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "meta.xml"
    path.write_text("<testsuites/>", encoding="utf-8")
    with pytest.raises(ValueError, match="no test suite"):
        gate.passed_tests(path)
