"""One list of what is different from an earlier run: from the tests and from the profile."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.core.deviations import outcome_word
from pkcs11_check.report.page.causes import causes
from pkcs11_check.report.page.facts import BUILD_MARK, Mechanism, Module, flag_text, size_text
from pkcs11_check.report.page.measured import OPERATIONS
from pkcs11_check.report.page.mechanisms import state_of
from pkcs11_check.report.page.run import BAD, Case, Run, as_dict
from pkcs11_check.report.page.text import count, joined, names, plain, said, short

_RANK = {"wrong": 0, "refused": 1, "partly": 2, "right": 3}
#: A test is worse when it moves down here. "error" is a failure around a test.
_ORDER = {"crashed": 0, "timeout": 0, "failed": 1, "error": 1, "xfailed": 2, "passed": 3}
#: A passed test that is skipped now is one of the worse ones.
_NOT_PASSED = frozenset({"xfailed", *BAD})
_RAN = frozenset({"passed", *_NOT_PASSED})


@dataclass
class Change:
    """One line of the list."""

    what: str
    old: str
    new: str
    mechanisms: dict[str, None] = field(default_factory=dict)
    tests: list[str] = field(default_factory=list)


@dataclass
class Changes:
    worse: list[Change]
    better: list[Change]
    other: list[Change]
    new: list[str]
    gone: list[str]
    #: What else than the module is different. Each of these can be the reason of a change.
    around: list[str]
    newly_tested: int
    no_longer_tested: int


def _outcome(case: Case | None) -> str:
    return "not run" if case is None else case.outcome


def _test_changes(now: Run, before: Run) -> tuple[list[Change], list[Change]]:
    """Tests with another outcome, one line for each cause and pair of outcomes."""
    pairs: dict[tuple[str, str], list[Case]] = {}
    for name, case in now.cases.items():
        was = _outcome(before.cases.get(name))
        lost = (was, case.outcome) == ("passed", "skipped")
        if lost or (was != case.outcome and {was, case.outcome} & _NOT_PASSED):
            pairs.setdefault((was, case.outcome), []).append(case)
    worse: list[Change] = []
    better: list[Change] = []
    for (was, is_now), cases in pairs.items():
        if is_now not in _ORDER and was != "passed":
            continue
        # A test that did not run before says only something new when it does not pass.
        rank = _ORDER.get(is_now, 2)
        way = rank - _ORDER.get(was, 3 if is_now in _NOT_PASSED else rank)
        if not way:
            continue
        # What was wrong stands in the run where it was wrong.
        told = cases if is_now != "passed" else [before.cases[case.name] for case in cases]
        for cause in causes(told, {case.outcome for case in told}):
            line = Change(said(cause.text), was, is_now, dict(cause.mechanisms))
            line.tests = [case.name for case in cause.tests]
            (worse if way < 0 else better).append(line)
    return worse, better


def _counts(measured: Mapping[str, Any]) -> str:
    parts = [f"{measured[key]} {key}" for key in ("right", "wrong") if measured.get(key)]
    if measured.get("refused"):
        codes = names((str(one) for one in measured.get("codes") or ()), 4)
        parts.append(f"{measured['refused']} refused" + (f" ({codes})" if codes else ""))
    return ", ".join(parts) or "no result with a check"


def _direction(old: Mapping[str, Any], new: Mapping[str, Any], *, same_cases: bool) -> int | None:
    """-1 worse, 1 better, 0 other; ``None``: no change, or nothing to compare."""
    states = state_of(old), state_of(new)
    if not set(states) <= set(_RANK):
        return None
    if not same_cases:
        rank = _RANK[states[1]] - _RANK[states[0]]
        if set(states) == {"partly", "right"}:
            # One version counts a refusal that another one does not ask for, or calls an error.
            # Then only what still works tells something about the module.
            rank = int(new.get("right", 0)) - int(old.get("right", 0))
            return (rank > 0) - (rank < 0)
        return (rank > 0) - (rank < 0) if rank else None
    wrong, right, refused = (
        int(new.get(key, 0)) - int(old.get(key, 0)) for key in ("wrong", "right", "refused")
    )
    # Fewer right ones alone are no change: with fewer mechanisms, fewer cases run.
    if wrong > 0 or (right < 0 and refused > 0):
        return -1
    if wrong < 0 or (right > 0 and refused < 0):
        return 1
    return 0 if refused or old.get("codes") != new.get("codes") else None


def _profile_changes(
    new: Mapping[str, Mechanism], old: Mapping[str, Mechanism], *, same_cases: bool
) -> dict[int, list[Change]]:
    """Operations that the profile measured in another way."""
    found: dict[int, dict[tuple[str, str, str], Change]] = {-1: {}, 0: {}, 1: {}}
    for name, mechanism in new.items():
        was = old.get(name)
        for flag, measured in mechanism.operations.items():
            earlier = as_dict(was.operations.get(flag)) if was else {}
            way = _direction(earlier, measured, same_cases=same_cases)
            if way is None:
                continue
            row = OPERATIONS.get(flag, short(flag)), _counts(earlier), _counts(measured)
            found[way].setdefault(row, Change(*row)).mechanisms[name] = None
    return {way: list(rows.values()) for way, rows in found.items()}


def _offer_changes(new: Mapping[str, Mechanism], old: Mapping[str, Mechanism]) -> list[Change]:
    """Another key size or another flag of a mechanism that both offer. Equal ones are one."""
    found: dict[tuple[str, str, str], Change] = {}

    def note(name: str, what: str, was: str, is_now: str) -> None:
        row = (what, was, is_now)
        found.setdefault(row, Change(*row)).mechanisms[name] = None

    for name, one in new.items():
        was = old.get(name)
        if was is None:
            continue
        for what, low, high in (
            ("smallest key", was.low, one.low),
            ("largest key", was.high, one.high),
        ):
            if low is not None and high is not None and low != high:
                note(name, what, size_text(low), f"{size_text(high)} {one.unit}".strip())
        if was.flags is not None and one.flags is not None and was.flags != one.flags:
            gone = [flag for flag in was.flag_names if flag not in one.flag_names]
            added = [flag for flag in one.flag_names if flag not in was.flag_names]
            if added:
                note(name, "flags", "", f"new: {flag_text(added)}")
            if gone:
                note(name, "flags", "", f"gone: {flag_text(gone)}")
    return list(found.values())


def _choice_changes(now: Run, before: Run) -> list[Change]:
    new = as_dict((now.profile or {}).get("choices"))
    old = as_dict((before.profile or {}).get("choices"))
    return [
        Change(plain(title), plain(old[title]), plain(value))
        for title, value in new.items()
        if title in old and old[title] != value
    ]


def _is_same_library(one: str, other: str) -> bool:
    """``openssl 3.5.10-1~deb13u1 (of the build)`` of an older run is OpenSSL 3.5.10."""
    built = [text.lower() for text in (one, other) if text.endswith(BUILD_MARK)]
    loaded = [text.lower() for text in (one, other) if not text.endswith(BUILD_MARK)]
    if len(built) != 1 or not built[0].startswith(loaded[0]):
        return False
    rest = built[0][len(loaded[0]) :]
    return not rest[:1].isdigit() and rest[:1] != "."


def around_of(now: Run, before: Run, new: Module, old: Module) -> list[str]:
    """What else differs, so that a change of the set-up does not look like one of the module."""

    def chosen(run: Run) -> dict[str, Any]:
        selection = as_dict(as_dict(run.results.get("run")).get("selection"))
        return {key: value for key, value in selection.items() if key != "slot_index"}

    pairs = [
        ("pkcs11-check", now.version, before.version),
        ("crypto library", ", ".join(new.crypto), ", ".join(old.crypto)),
        ("system", new.system, old.system),
        ("interface", new.interface, old.interface),
    ]
    found = [
        f"{what} {plain(was)} → {plain(is_now)}"
        for what, is_now, was in pairs
        if is_now != was and is_now and was and not _is_same_library(is_now, was)
    ]
    found += [
        f"test data {plain(name)} {plain(old.data[name] or 'missing')} → {plain(had or 'missing')}"
        for name, had in new.data.items()
        if name in old.data and old.data[name] != had
    ]
    ours, theirs = chosen(now), chosen(before)
    # An older version does not record every setting.
    if any(ours[key] != theirs[key] for key in ours.keys() & theirs.keys()):
        found.append("other tests were chosen")
    return found


def _without_known(lines: list[Change], tests: list[Change]) -> list[Change]:
    """The lines of the profile about a mechanism that no line of the tests has already."""
    known = {name for line in tests for name in line.mechanisms}
    out = []
    for line in lines:
        rest = {name: None for name in line.mechanisms if name not in known}
        if rest:
            out.append(Change(line.what, line.old, line.new, rest))
    return out


def gone_of(new: Module, old: Module) -> list[str]:
    """The mechanisms that the older module offered and the new one does not."""
    return [name for name in old.mechanisms if name not in new.mechanisms] if new.mechanisms else []


def changes_of(now: Run, before: Run, new: Module, old: Module) -> Changes:
    """What the module does in another way than before. Worse comes first in each list."""
    worse, better = _test_changes(now, before)
    same_cases = now.version is not None and now.version == before.version
    measured = _profile_changes(new.mechanisms, old.mechanisms, same_cases=same_cases)
    worse += _without_known(measured[-1], worse)
    better += _without_known(measured[1], better)
    other = [
        *measured[0],
        *_offer_changes(new.mechanisms, old.mechanisms),
        *_choice_changes(now, before),
    ]
    both = [(case, before.cases.get(name)) for name, case in now.cases.items()]
    return Changes(
        worse=worse,
        better=better,
        other=other,
        new=[name for name in new.mechanisms if name not in old.mechanisms]
        if old.mechanisms
        else [],
        gone=gone_of(new, old),
        around=around_of(now, before, new, old),
        newly_tested=_number(both, "skipped", _RAN),
        no_longer_tested=_number(
            ((was, case) for case, was in both if was), "skipped", _NOT_PASSED
        ),
    )


def _number(pairs: Iterable[tuple[Case, Case | None]], old: str, new: frozenset[str]) -> int:
    """The tests that had the outcome ``old`` in the second and one of ``new`` in the first."""
    return sum(1 for one, was in pairs if was and was.outcome == old and one.outcome in new)


def change_text(line: Change) -> str:
    """One line of the page for a change."""
    ones = list(line.mechanisms)
    who = names(ones, 6)
    if len(ones) > 6:
        who = f"{len(ones)} mechanisms ({names(ones, 4)})"
    tests = count(len(line.tests), "test") if line.tests else ""
    new = outcome_word(line.new)
    way = f"{outcome_word(line.old)} → {new}" if line.old else new
    return joined(who, line.what, way, tests)
