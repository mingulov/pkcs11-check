"""Whole test files that moved, read from the shipped node-id ledger.

Users keep old test paths in disabled lists, in commands and in saved results.
Only a reviewed ``move`` record of one whole file to one other file makes an
old path and a new path the same tests. Directory moves, splits, renames and
retirements never do, and equal outcomes never do. A case or class that has a
record of its own is not covered by the move of its file.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from pkcs11_check.core.nodeids import normalize_nodeid, test_level, testcases_tail

_LEDGER = Path(__file__).parent.parent / "testcases" / "data" / "node-id-renames.json"
_RECORD_TYPES = ("rename", "split", "move", "retire")


class MovedTestsError(ValueError):
    """The ledger is damaged or gives one test file two owners."""


def _file_part(nodeid: str) -> str:
    return testcases_tail(nodeid).partition("::")[0]


@dataclass(frozen=True)
class MovedTests:
    """Old file to new file, both as ``testcases/...`` paths."""

    files: Mapping[str, str]
    own_records: frozenset[str]

    def new_file(self, nodeid: str) -> str | None:
        """The ``testcases/...`` path that the file of ``nodeid`` moved to."""
        return self.files.get(_file_part(nodeid))

    def new_nodeid(self, nodeid: str) -> str | None:
        """``nodeid`` (or a bare path) at its new place, or None without an exact mapping.

        Everything before ``testcases/`` and after ``::`` stays as it is.
        """
        head, sep, case = normalize_nodeid(nodeid).partition("::")
        old = testcases_tail(head)
        new = self.files.get(old)
        if new is None:
            return None
        names = [test_level(f"{path}{sep}{case}") for path in (old, new)]
        if any(
            name == record or (record.endswith("::") and name.startswith(record))
            for record in self.own_records
            for name in names
        ):
            return None
        return f"{head.removesuffix(old)}{new}{sep}{case}"

    def between(self, baseline: Iterable[str], current: Iterable[str]) -> dict[str, str]:
        """Moves that explain a difference between two sets of node ids.

        One side must have only the old file and the other only the new one.
        A side with both files is no move, so nothing is mapped.
        """
        sides = [{_file_part(nodeid) for nodeid in ids} for ids in (baseline, current)]
        return {
            old: new
            for old, new in self.files.items()
            if sorted((old in side, new in side) for side in sides)
            == [(False, True), (True, False)]
        }


def parse_moved_tests(data: object) -> MovedTests:
    """Read schema 1; raise :class:`MovedTestsError` for anything unclear."""
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise MovedTestsError("the ledger of moved tests is not schema 1")
    records = data.get("records")
    if not isinstance(records, list):
        raise MovedTestsError("the ledger of moved tests has no list of records")
    files: dict[str, str] = {}
    owners: dict[str, str] = {}
    own_records: set[str] = set()
    for index, record in enumerate(records):
        old = record.get("old") if isinstance(record, dict) else None
        new = record.get("new") if isinstance(record, dict) else None
        if (
            not isinstance(old, str)
            or not old
            or not isinstance(new, list)
            or not all(isinstance(item, str) and item for item in new)
            or record.get("type") not in _RECORD_TYPES
            or (record["type"] == "retire") != (not new)
        ):
            raise MovedTestsError(f"the ledger of moved tests has a damaged record {index}")
        if record["type"] != "move":
            own_records.update((old, *new))
            continue
        for path in (old, *new):
            if not path.startswith("testcases/") or not path.endswith(("/", "::")):
                raise MovedTestsError(f"move record {index} has a bad path: {path!r}")
        if not old.endswith(".py::"):
            own_records.update(path for path in (old, *new) if path.count("::") > 1)
            continue
        if old in owners.values():
            raise MovedTestsError(f"two move records for {old!r}")
        for path in new:
            if path in owners:
                raise MovedTestsError(f"{path!r} is the new place of two files")
            owners[path] = old
        if len(new) == 1 and new[0].endswith(".py::"):
            files[old.removesuffix("::")] = new[0].removesuffix("::")
    if chained := sorted(set(owners) & set(owners.values())):
        raise MovedTestsError(f"{chained[0]!r} is both an old and a new place")
    return MovedTests(files, frozenset(own_records))


@cache
def shipped_moved_tests() -> MovedTests:
    """The moves this version ships."""
    try:
        data = json.loads(_LEDGER.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MovedTestsError(f"cannot read the ledger of moved tests: {exc}") from exc
    return parse_moved_tests(data)
