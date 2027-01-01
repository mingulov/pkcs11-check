"""Ownership validation refuses ambiguous collection rows with stable diagnostics.

A node id (or file head) observed under two resolved files is refused before
planning, with an exact message naming the collision. Each spelling of a file is
resolved once, in the order of the rows: a late exact collision outranks an earlier
head-only one, and a late lookup failure is never hidden behind one.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from pkcs11_check.core import collection
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.nodeids import AmbiguousCollectionError


def _row(node: str, path: Path) -> CollectedPytestItem:
    return CollectedPytestItem(node, str(path), ["xfail", "subprocess_per_test"])


def test_exact_collision_outranks_earlier_head_collision(tmp_path: Path) -> None:
    files = [tmp_path / f"{name}.py" for name in "edcba"]
    rows = [_row("a.py::one", files[0]), _row("a.py::two", files[1])]
    shared = [f"z.py::test_case[{i}]" for i in range(7)]
    rows.extend(_row(node, path) for node in reversed(shared) for path in files)
    owners = ", ".join(sorted(str(p.resolve()) for p in files)[:3])
    detail = "; ".join(f"{node} owned by {owners}" for node in shared[:5])
    with pytest.raises(AmbiguousCollectionError) as err:
        collection._refuse_ambiguous_items(rows)
    assert str(err.value) == (
        f"collected {len(rows)} row(s) sharing 7 node-id(s) "
        f"across distinct files ({detail}); one id cannot name tests from two files"
    )


def test_head_match_normalizes_separators_but_keeps_tail(tmp_path: Path) -> None:
    rows = [
        _row("nested\\a.py::test_n[one\\two]", tmp_path / "a.py"),
        _row("nested/a.py::test_n[one/two]", tmp_path / "b.py"),
    ]
    with pytest.raises(
        AmbiguousCollectionError,
        match=r"1 shared file head\(s\) across distinct files \(nested/a\.py",
    ):
        collection._refuse_ambiguous_items(rows)


def test_repeated_rows_and_alias_spellings_pass_through(tmp_path: Path) -> None:
    (tmp_path / "nested").mkdir()
    owner = tmp_path / "a.py"
    owner.touch()
    rows = [
        _row("a.py::test_a", owner),
        _row("a.py::test_a", tmp_path / "nested" / ".." / "a.py"),
        _row("a.py::test_a", owner),
    ]
    before = [(row.nodeid, row.file_path, list(row.markers)) for row in rows]
    collection._refuse_ambiguous_items(rows)
    assert [(row.nodeid, row.file_path, row.markers) for row in rows] == before


def test_one_spelling_is_looked_up_once_and_has_one_owner(tmp_path: Path) -> None:
    rows = [_row(f"source.py::test_{i}", tmp_path / "source.py") for i in range(3)]
    rows.append(_row("other.py::test_a", tmp_path / "other.py"))
    with patch.object(Path, "resolve", side_effect=[tmp_path / "a.py", tmp_path / "b.py"]):
        collection._refuse_ambiguous_items(rows)  # a third look-up would end it


def test_late_lookup_failure_beats_earlier_collision(tmp_path: Path) -> None:
    paths = [tmp_path / f"{name}.py" for name in "abc"]
    rows = [_row("same.py::test_a", path) for path in paths]
    with (
        pytest.raises(OSError, match="synthetic lookup"),
        patch.object(
            Path,
            "resolve",
            side_effect=[paths[0], paths[1], OSError("synthetic lookup")],
        ),
    ):
        collection._refuse_ambiguous_items(rows)
