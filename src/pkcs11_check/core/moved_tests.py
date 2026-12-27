"""Whole test files that moved, read from the shipped node-id ledger.

Users keep old test paths in disabled lists, in commands and in saved results.
Only a reviewed ``move`` record of one whole file to one other file makes an
old path and a new path the same tests. Directory moves, splits, renames and
retirements never do, and equal outcomes never do. A case or class that has a
record of its own is not covered by the move of its file. A file can move again:
every old path then means the last place.
"""

from __future__ import annotations

import json
import posixpath
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from pkcs11_check.core.nodeids import normalize_nodeid, test_level, testcases_tail

_LEDGER = Path(__file__).parent.parent / "testcases" / "data" / "node-id-renames.json"
_RECORD_TYPES = ("rename", "split", "move", "retire")


class MovedTestsError(ValueError):
    """The ledger is damaged or gives one test file two owners."""


def _file_part(nodeid: str) -> str:
    return testcases_tail(nodeid).partition("::")[0]


def clean_path(nodeid: str) -> str:
    """``nodeid`` with forward slashes and without ``.``, ``..`` and ``//`` in its path."""
    head, sep, case = normalize_nodeid(nodeid).partition("::")
    return f"{posixpath.normpath(head)}{sep}{case}"


def _way(steps: Mapping[str, str], start: str, end: str) -> list[str]:
    """The places a file left on its way from ``start`` to ``end``."""
    way = []
    while start != end:
        way.append(start)
        start = steps[start]
    return way


def _is_place(path: str) -> bool:
    """A canonical path below ``testcases/``, as a directory or with a selector."""
    head, sep, _names = path.partition("::")
    if not sep:
        head = head.removesuffix("/")
    return (
        path.endswith(("/", "::"))
        and head.startswith("testcases/")
        and "\\" not in head
        and posixpath.normpath(head) == head
    )


@dataclass(frozen=True)
class MovedTests:
    """Old file to the file's last place, both as ``testcases/...`` paths."""

    files: Mapping[str, str]
    own_records: frozenset[str]
    fates: Mapping[str, str] = field(default_factory=dict)
    """What became of a test that was split, renamed or removed, by its old ID."""

    def new_file(self, nodeid: str) -> str | None:
        """The ``testcases/...`` path that the file of ``nodeid`` moved to."""
        return self.files.get(_file_part(clean_path(nodeid)))

    def new_nodeid(self, nodeid: str) -> str | None:
        """``nodeid`` (or a bare path) at its new place, or None without an exact mapping.

        ``./``, ``//`` and ``x/..`` in the path are resolved first. Everything
        before ``testcases/`` and after ``::`` stays as it is.
        """
        head, sep, case = clean_path(nodeid).partition("::")
        old = testcases_tail(head)
        new = self.files.get(old)
        if new is None:
            return None
        if self.has_own_record(nodeid):
            return None
        return f"{head.removesuffix(old)}{new}{sep}{case}"

    def has_own_record(self, nodeid: str) -> bool:
        """Whether a split, rename, retirement or move of its own names this case."""
        return bool(self._own_records(nodeid))

    def fate(self, nodeid: str) -> str | None:
        """What became of this case, with the reason. None without a record that says so."""
        found = [self.fates[name] for name in self._own_records(nodeid) if name in self.fates]
        return found[0] if found else None

    def _own_records(self, nodeid: str) -> list[str]:
        head, sep, case = clean_path(nodeid).partition("::")
        file = testcases_tail(head)
        file = self.files.get(file, file)
        # Every place this file has been at: a record of the case counts at each.
        places = (file, *(left for left, now in self.files.items() if now == file))
        names = [test_level(f"{path}{sep}{case}") for path in places]
        return [
            record
            for record in sorted(self.own_records)
            if any(
                name == record or (record.endswith("::") and name.startswith(record))
                for name in names
            )
        ]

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

    def not_between(self, baseline: Iterable[str], current: Iterable[str]) -> dict[str, str]:
        """Old file to the reason why :meth:`between` left out a likely move."""
        first, second = ({_file_part(nodeid) for nodeid in ids} for ids in (baseline, current))
        reasons: dict[str, str] = {}
        for old, new in self.files.items():
            sides = [(old in side, new in side) for side in (first, second)]
            bare = [
                tuple(path.removeprefix("testcases/") in side for path in (old, new))
                for side in (first, second)
            ]
            if (True, True) in sides and sides[0] != sides[1]:
                reasons[old] = "one side has tests at both paths"
            elif sorted(bare) == [(False, True), (True, False)]:
                reasons[old] = "the test ids do not name the testcases/ directory"
        return reasons


def parse_moved_tests(data: object) -> MovedTests:
    """Read schema 1; raise :class:`MovedTestsError` for anything unclear."""
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise MovedTestsError("the ledger of moved tests is not schema 1")
    records = data.get("records")
    if not isinstance(records, list):
        raise MovedTestsError("the ledger of moved tests has no list of records")
    steps: dict[str, str] = {}
    files: dict[str, str] = {}
    releases: dict[str, object] = {}
    owners: dict[str, str] = {}
    own_records: set[str] = set()
    fates: dict[str, str] = {}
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
            reason = record.get("reason")
            fates[old] = (f"now {', '.join(new)}" if new else "removed") + (
                f": {reason}" if isinstance(reason, str) and reason else ""
            )
            continue
        for path in (old, *new):
            if not _is_place(path):
                raise MovedTestsError(f"move record {index} has a bad path: {path!r}")
        if not old.endswith(".py::"):
            own_records.update(path for path in (old, *new) if path.count("::") > 1)
            continue
        file, place = old.removesuffix("::"), new[0].removesuffix("::")
        if old in owners.values() and (file in files or file not in steps):
            raise MovedTestsError(f"two move records for {old!r}")
        comes_back = len(new) == 1 and files.get(place) == file
        for path in new:
            if path in owners and not comes_back:
                raise MovedTestsError(f"{path!r} is the new place of two files")
            owners[path] = old
        if len(new) == 1 and new[0].endswith(".py::"):
            # The ledger is in time order, so a path that was left can only be
            # taken again by the same file, in a later release.
            if place == file or place in files:
                if not comes_back:
                    raise MovedTestsError(f"{place!r} is the old name of a moved file")
                if record.get("release") in [releases[p] for p in _way(steps, place, file)]:
                    raise MovedTestsError(f"{place!r} moves in a circle within one release")
                del files[place]
            files.update({left: place for left, now in files.items() if now == file})
            files[file] = steps[file] = place
            releases[file] = record.get("release")
    return MovedTests(files, frozenset(own_records), fates)


@cache
def shipped_moved_tests() -> MovedTests:
    """The moves this version ships."""
    try:
        data = json.loads(_LEDGER.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MovedTestsError(f"cannot read the ledger of moved tests: {exc}") from exc
    return parse_moved_tests(data)
