"""Attribution evidence stays complete across repeats, edits and query order."""

from __future__ import annotations

import os
import warnings
from pathlib import Path

import pytest

from tests._readback_attribution_inventory import scan_tree


def _case(operation: str) -> str:
    return (
        "from pkcs11_check import classification as C\n"
        "def emit():\n"
        f'    C.record_as("metadata", operation="{operation}", inherit_mechanism=False)\n'
        f'    missing(operation="{operation}")\n'
        f'    missing(operation="{operation}")\n'
    )


def _write_case(root: Path, name: str, operation: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_case(operation), encoding="utf-8")
    return path


@pytest.mark.parametrize("candidates_first", [False, True])
def test_scopes_keep_unknown_calls_in_order(tmp_path: Path, candidates_first: bool) -> None:
    _write_case(tmp_path, "left/case.py", "C_GetAttributeValue")
    _write_case(tmp_path, "right/case.py", "C_GetInfo")
    opened = scan_tree(tmp_path, readback_only=candidates_first)
    rows = scan_tree(tmp_path)
    narrowed = scan_tree(tmp_path, readback_only=True)
    assert opened == (narrowed if candidates_first else rows)
    assert [(row.path, row.line, row.emitter) for row in rows] == [
        (f"{folder}/case.py", line, emitter)
        for folder in ("left", "right")
        for line, emitter in [
            (3, "record_as"),
            (4, "<unknown-call>"),
            (5, "<unknown-call>"),
        ]
    ]
    assert narrowed == (*rows[:3], *rows[4:])
    assert all(row.status == "unresolved" for row in rows if row.emitter == "<unknown-call>")


def test_same_size_timestamp_edit_and_restore(tmp_path: Path) -> None:
    path = _write_case(tmp_path, "case.py", "C_GetAttributeValue")
    stamp = path.stat()
    before = scan_tree(tmp_path, readback_only=True)
    assert len(before) == 3
    for operation, width in (("C_SomeUnrelatedOpQQ", 2), ("C_GetAttributeValue", 3)):
        path.write_text(_case(operation), encoding="utf-8")
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        current = path.stat()
        assert (current.st_size, current.st_mtime_ns) == (
            stamp.st_size,
            stamp.st_mtime_ns,
        )
        assert len(scan_tree(tmp_path, readback_only=True)) == width
    assert scan_tree(tmp_path, readback_only=True) == before


def test_findings_follow_rename_and_reject_broken_tree(tmp_path: Path) -> None:
    first = _write_case(tmp_path, "a.py", "C_GetInfo")
    initial = scan_tree(tmp_path)
    assert [row.path for row in initial] == ["a.py"] * 3
    moved = first.rename(tmp_path / "b.py")
    assert [row.path for row in scan_tree(tmp_path)] == ["b.py"] * 3
    first.write_text("def unfinished(\n", encoding="utf-8")
    with pytest.raises(SyntaxError):
        scan_tree(tmp_path)
    moved.replace(first)
    assert scan_tree(tmp_path) == initial


def test_parser_warning_policy_applies_on_repeat_scan(tmp_path: Path) -> None:
    path = tmp_path / "diagnostic.py"
    path.write_text("data = '\\d+'\n", encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        assert not scan_tree(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("error", SyntaxWarning)
        with pytest.raises(SyntaxError):
            scan_tree(tmp_path)


def test_repeat_scan_repeats_parser_warning(tmp_path: Path) -> None:
    path = tmp_path / "repeated.py"
    path.write_text("pattern = '\\d'\n", encoding="utf-8")
    for _ in range(2):
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always", SyntaxWarning)
            assert not scan_tree(tmp_path)
        assert any(
            entry.category is SyntaxWarning
            and Path(entry.filename).name == path.name
            and entry.lineno == 1
            for entry in seen
        )
