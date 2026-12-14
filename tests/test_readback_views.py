"""Whole-tree queries interleave freely; no query narrows another."""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from tests._readback_attribution_inventory import (
    coordinate_census,
    registered_definition_coordinates,
    scan_sources,
    scan_tree,
)

_SIMPLE = """from pkcs11_check import classification as C
def emit(value):
    C.record_as("metadata", operation=value, inherit_mechanism=False)
emit("C_GetInfo")
"""


@pytest.mark.parametrize("order", ["".join(p) for p in itertools.permutations("daf")])
@pytest.mark.parametrize(
    ("code", "widths"),
    [
        ("def empty(): pass\n", (0, 0)),
        (_SIMPLE, (1, 0)),
        (_SIMPLE + 'emit("C_GetAttributeValue")\nother(operation="third")\n', (2, 2)),
    ],
    ids=["empty", "noncandidate", "mixed"],
)
def test_query_order_never_narrows_views(
    tmp_path: Path, order: str, code: str, widths: tuple[int, int]
) -> None:
    path = tmp_path / f"{order}.py"
    path.write_text(code, encoding="utf-8")
    rows = scan_sources({path.name: code})
    narrowed = tuple(item for item in rows if item.is_readback)
    assert (len(rows), len(narrowed)) == widths
    census = coordinate_census(tmp_path).definition_coordinates
    assert len(census) == 1
    for letter in order + order[::-1]:
        if letter == "d":
            assert registered_definition_coordinates(tmp_path) == census
        else:
            assert scan_tree(tmp_path, readback_only=letter == "f") == (
                narrowed if letter == "f" else rows
            )


def test_broken_tree_retry_restores_definitions_and_rows(tmp_path: Path) -> None:
    path = tmp_path / "a.py"
    path.write_text(_SIMPLE, encoding="utf-8")
    before = scan_tree(tmp_path)
    definitions = registered_definition_coordinates(tmp_path)
    broken = tmp_path / "b.py"
    broken.write_text("def unfinished(\n", encoding="utf-8")
    with pytest.raises(SyntaxError):
        registered_definition_coordinates(tmp_path)
    with pytest.raises(SyntaxError):
        scan_tree(tmp_path)
    broken.write_text(_SIMPLE, encoding="utf-8")
    assert [row.path for row in scan_tree(tmp_path)] == ["a.py", "b.py"]
    assert (
        registered_definition_coordinates(tmp_path)
        == coordinate_census(tmp_path).definition_coordinates
    )
    broken.unlink()
    assert registered_definition_coordinates(tmp_path) == definitions
    assert scan_tree(tmp_path) == before
