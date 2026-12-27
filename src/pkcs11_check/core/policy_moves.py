"""Which saved policies stop working after a test file moved. Read-only.

Three kinds of saved policy name a test by its path: the entries of an
``--expected-failures`` file, the isolation promotions of the policy file and
the entries of a disabled-tests file. Only a reviewed move of a whole file
gives a current ID here. Everything that needs a guess is ``unresolved``.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pkcs11_check.core._run_units import _absolute_nodeid
from pkcs11_check.core.moved_tests import MovedTests, clean_path
from pkcs11_check.core.nodeids import normalize_nodeid, testcases_tail
from pkcs11_check.core.test_selection import moved_old_path, prepare_selection_matcher

_EXPECTED = "expected failures"
_DISABLED = "disabled entry"
_PROMOTION = "isolation promotion"
_OUTSIDE = "not one of the shipped tests, not looked at"
_OWN_RECORD = "this case has a record of its own (split, rename or removal)"


@dataclass(frozen=True)
class Item:
    """One collected test: its ID as shown and with its proven file."""

    display: str
    canonical: str
    file_key: str

    @property
    def case(self) -> str:
        return self.display.partition("::")[2]

    @property
    def tails(self) -> set[str]:
        return {testcases_tail(self.display), testcases_tail(self.canonical)}


@dataclass(frozen=True)
class Finding:
    """One saved entry that needs a word.

    ``status`` is ``change`` (stops working, ``current`` is the one new
    spelling), ``handled`` (selection follows the move), ``unresolved`` or
    ``not selected``.
    """

    status: str
    policy: str
    original: str
    effect: str
    current: str | None = None


def id_items(pairs: Iterable[tuple[str, str]]) -> list[Item]:
    """Collected ``(id, file)`` pairs as items."""
    items = []
    for display_id, proven_file in pairs:
        display = normalize_nodeid(display_id)
        file_key = str(Path(proven_file).resolve())
        canonical = normalize_nodeid(_absolute_nodeid(file_key, display))
        items.append(Item(display, canonical, file_key))
    return items


def _is_shipped(path: Path, root: Path) -> bool:
    """A file that is really inside the testcases tree, after ``..`` and links."""
    return path.is_file() and path.resolve().is_relative_to(root.resolve())


def files_to_collect(entries: Iterable[str], moved: MovedTests, root: Path) -> list[str]:
    """The shipped test files that the ID entries can mean.

    Collecting a file imports it, and a policy file can come from anywhere. So
    nothing outside the testcases tree is ever returned.
    """
    old_path = moved_old_path(moved, root)
    files: set[Path] = set()
    for entry in entries:
        head = clean_path(entry).partition("::")[0]
        written = normalize_nodeid(entry).partition("::")[0]
        places = [root.parent / testcases_tail(head), root.parent / written, Path(head)]
        if (old := old_path(head)) is not None:
            tail = testcases_tail(old)
            places += [root.parent / tail, root.parent / moved.files[tail]]
        files.update(
            path.resolve()
            for path in places
            if path.name.startswith("test_") and path.suffix == ".py" and _is_shipped(path, root)
        )
    return sorted(map(str, files))


def _same_name(tail: str, moved: MovedTests) -> bool:
    name = tail.partition("::")[0].rpartition("/")[2]
    return any(name == old.rpartition("/")[2] for old in moved.files)


def _own_record(entry: str, moved: MovedTests) -> str | None:
    """What the record of its own says about the case of ``entry``, if it has one."""
    if not moved.has_own_record(entry):
        return None
    fate = moved.fate(entry)
    return _OWN_RECORD if fate is None else f"{_OWN_RECORD}: {fate}"


def _missing(tail: str, moved: MovedTests) -> str:
    if _same_name(tail, moved):
        return (
            "no recorded move for this path; a moved test file has the same file name, "
            "which proves nothing"
        )
    return (
        "no recorded move, and no test with this ID was collected "
        "(--module adds the cases that depend on a module)"
    )


class _Check:
    def __init__(
        self,
        inventory: Sequence[Item],
        selection: Sequence[Item] | None,
        moved: MovedTests,
        root: Path,
    ) -> None:
        self.moved = moved
        self.root = root
        self.old_path = moved_old_path(moved, root)
        self.files: defaultdict[str, set[str]] = defaultdict(set)
        self.by_case: defaultdict[str, list[Item]] = defaultdict(list)
        for item in (*inventory, *(selection or ())):
            for tail in item.tails:
                self.files[tail].add(item.file_key)
            self.by_case[item.case].append(item)
        self.looked_at = {item.file_key for items in self.by_case.values() for item in items}
        self.selected = (
            None if selection is None else {tail for item in selection for tail in item.tails}
        )

    def _is_selected(self, tail: str) -> bool:
        return self.selected is None or tail in self.selected

    def _is_outside(self, entry: str) -> bool:
        """Whether the entry means a file elsewhere that nobody asked to collect."""
        written = normalize_nodeid(entry).partition("::")[0]
        shipped = self.root.parent / testcases_tail(clean_path(entry).partition("::")[0])
        if _is_shipped(shipped, self.root):
            return False
        return any(
            path.is_file()
            and not _is_shipped(path, self.root)
            and str(path.resolve()) not in self.looked_at
            for path in (Path(written), self.root.parent / written, shipped)
        )

    def _moved_entry(
        self, policy: str, entry: str, old: str, others: set[str]
    ) -> tuple[str | None, str | None]:
        """``(current ID, None)``, or ``(None, why there is none)``."""
        case = clean_path(entry).partition("::")[2]
        if (self.root.parent / old).is_file():
            return None, "a file is still at the old path, so the entry can mean either file"
        current = self.moved.new_nodeid(entry)
        if current is None and self.moved.new_file(entry) is None:
            current = self.moved.new_nodeid(f"{old}::{case}")
        if current is None:
            return None, _own_record(entry, self.moved)
        tail = testcases_tail(current)
        if tail in others and policy == _EXPECTED:
            return None, "the file also has an entry for the current ID; keep one"
        found = self.files.get(tail, set())
        if not found:
            return None, (
                f"{self.moved.files[old]} has no such case here "
                "(--module adds the cases that depend on a module)"
            )
        if len(found) > 1:
            return None, "more than one file answers to the current ID"
        return current, None

    def expected(self, entry: str, others: set[str]) -> Finding | None:
        """The review compares ``testcases/`` tails exactly; so does this."""
        if self._is_outside(entry):
            return Finding("unresolved", _EXPECTED, entry, _OUTSIDE)
        tail = testcases_tail(entry)
        old = tail.partition("::")[0]
        if old not in self.moved.files:
            if tail in self.files:
                if self._is_selected(tail):
                    return None
                return Finding(
                    "not selected",
                    _EXPECTED,
                    entry,
                    "not in this selection: a run with it reports not_observed",
                )
            return Finding(
                "unresolved",
                _EXPECTED,
                entry,
                _own_record(entry, self.moved) or _missing(tail, self.moved),
            )
        current, why = self._moved_entry(_EXPECTED, entry, old, others)
        if current is None:
            return Finding("unresolved", _EXPECTED, entry, str(why))
        effect = (
            "not observed any more: a run reports not_observed until the entry has the current ID"
        )
        if not self._is_selected(testcases_tail(current)):
            effect += "; the current test is not in this selection"
        return Finding("change", _EXPECTED, entry, effect, current)

    def disabled(self, entry: str) -> Finding | None:
        """Ask the matcher that runs use whether the entry still excludes its test."""
        head, sep, case = clean_path(entry).partition("::")
        if not sep:
            return Finding(
                "unresolved",
                _DISABLED,
                entry,
                "the entry names no test (path::test), so it excludes nothing",
            )
        if self._is_outside(entry):
            return Finding("unresolved", _DISABLED, entry, _OUTSIDE)
        candidates = self.by_case.get(case, [])
        matcher = prepare_selection_matcher(
            {entry}, [(item.display, item.canonical) for item in candidates]
        )
        matched = [
            item
            for item in candidates
            if matcher.matches(
                (item.display, item.canonical), file_key=item.file_key, tail=item.case
            )
        ]
        place = self.old_path(head)
        if place is None:
            if matched:
                return None
            return Finding(
                "unresolved",
                _DISABLED,
                entry,
                _own_record(entry, self.moved) or _missing(testcases_tail(entry), self.moved),
            )
        old = testcases_tail(place)
        current, why = self._moved_entry(_DISABLED, entry, old, set())
        if current is None:
            return Finding("unresolved", _DISABLED, entry, str(why))
        if not any(testcases_tail(current) in item.tails for item in matched):
            return Finding("unresolved", _DISABLED, entry, "selection does not follow this entry")
        return Finding(
            "handled",
            _DISABLED,
            entry,
            "selection already handles it: the old entry still excludes the test",
            current,
        )

    def promotion(self, backend: str, entry: str, others: set[str]) -> Finding | None:
        """A promotion is the exact resolved path; it never moves to another installation."""
        policy = f"{_PROMOTION} ({backend[:12]})"
        path = Path(entry).resolve()
        tail = testcases_tail(path.as_posix())
        here = self.root.parent
        if not path.is_relative_to(here):
            shipped = tail.startswith("testcases/") and (
                tail in self.moved.files or (here / tail).is_file()
            )
            if shipped:
                why = "a file of another installation; it is not moved to this one"
            elif not path.is_file():
                why = _missing(tail, self.moved)
            elif str(path) in self.looked_at:
                return None
            else:
                why = _OUTSIDE
            return Finding("unresolved", policy, entry, why)
        new = self.moved.files.get(tail)
        if new is None:
            if path.is_file():
                return None
            return Finding("unresolved", policy, entry, _missing(tail, self.moved))
        current = here / new
        if path.is_file():
            why = "a file is still at the old path, so the promotion can mean either file"
        elif str(current) in others:
            why = "the current path is promoted too; the old promotion is not used"
        elif not current.is_file():
            why = f"{new} is not in this installation"
        else:
            return Finding(
                "change",
                policy,
                entry,
                "the promotion is not used: auto isolation runs the current file as one unit",
                str(current),
            )
        return Finding("unresolved", policy, entry, why)


def check_policies(
    *,
    expected: Iterable[str],
    disabled: Iterable[str],
    promotions: Mapping[str, Sequence[str]],
    inventory: Sequence[Item],
    selection: Sequence[Item] | None,
    moved: MovedTests,
    root: Path,
) -> list[Finding]:
    """The entries that stop working, are followed, or cannot be resolved.

    ``inventory`` is what this installation has in the named files;
    ``selection`` is None when nothing narrows it.
    """
    check = _Check(inventory, selection, moved, root)
    expected = list(expected)
    tails = {testcases_tail(entry) for entry in expected}
    findings = [check.expected(entry, tails) for entry in expected]
    for backend, paths in sorted(promotions.items()):
        resolved = {str(Path(path).resolve()) for path in paths}
        findings += [check.promotion(backend, path, resolved) for path in paths]
    findings += [check.disabled(entry) for entry in sorted(disabled)]
    return [finding for finding in findings if finding is not None]
