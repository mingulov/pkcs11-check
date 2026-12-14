"""Module resolution and fold order stay stable; synthetic strings only."""

from __future__ import annotations

import pytest

from tests._readback_attribution_inventory import STATUS_UNRESOLVED, scan_sources

_HELPER = """from pkcs11_check import classification as C
def emit(operation):
    C.record_as("metadata", operation=operation)
"""


@pytest.mark.parametrize(
    ("paths", "imported", "owner"),
    [
        (["pkg/helper.py"], "helper", "pkg/helper.py"),
        (["pkg/helper.py", "other/helper.py"], "helper", None),
        (["pkg/helper.py", "helper.py"], "helper", "helper.py"),
        (
            ["helper.py", "pkg/helper.py"],
            "pkcs11_check.testcases.helper",
            "helper.py",
        ),
        (
            ["helper.py", "pkcs11_check/testcases/helper.py"],
            "pkcs11_check.testcases.helper",
            "pkcs11_check/testcases/helper.py",
        ),
    ],
    ids=["suffix", "ambiguous", "direct", "stripped", "fully-qualified"],
)
def test_import_resolution_selects_stable_owner(
    paths: list[str], imported: str, owner: str | None
) -> None:
    sources = {path: _HELPER for path in paths}
    sources["calls.py"] = f"from {imported} import emit\nemit('second')"
    rows = scan_sources(sources)
    assert [row.path for row in rows if row.operations == ("second",)] == (
        [] if owner is None else [owner]
    )
    if owner is None:
        assert len(rows) == 3
        assert all(row.status == STATUS_UNRESOLVED for row in rows)
        assert any(row.path == "calls.py" and row.emitter == "<unknown-call>" for row in rows)


def test_later_input_supersedes_earlier_call() -> None:
    source = (
        _HELPER
        + """
def middle(op):
    emit(op)
def source(op):
    middle("first")
    middle(op)
source("second")
"""
    )
    [finding] = scan_sources({"labels.py": source})
    assert finding.operations == ("first", "second")
    assert finding.status != STATUS_UNRESOLVED


def test_self_call_and_followup_call_both_count() -> None:
    source = (
        _HELPER
        + """
def recur(op):
    recur("again")
    emit(op)
recur("root")
"""
    )
    [finding] = scan_sources({"labels.py": source})
    assert finding.operations == ("again", "root")
    assert finding.status != STATUS_UNRESOLVED


def test_mixed_values_keep_restricted_row_unresolved() -> None:
    source = (
        _HELPER
        + """
def middle(value):
    emit(value)
def caller(value):
    middle(("first",))
    middle(value)
    middle(("third","fourth"))
caller("second")
"""
    )
    [finding] = scan_sources({"labels.py": source}, readback_only=True)
    assert finding.status == STATUS_UNRESOLVED
    assert finding.operations == ("<tuple>", "second")
