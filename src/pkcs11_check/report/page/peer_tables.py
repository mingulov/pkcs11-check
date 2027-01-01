"""The parts of the page about several builds: what they have in common, and each difference."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from pkcs11_check.core.deviations import outcome_word
from pkcs11_check.report.page.causes import DEAD, Cause
from pkcs11_check.report.page.compose import call_text
from pkcs11_check.report.page.families import by_family
from pkcs11_check.report.page.peers import Answer, Common, Comparison, Row
from pkcs11_check.report.page.text import (
    Section,
    code,
    count,
    joined,
    names,
    plain,
    said,
    short,
    table,
    test_name,
)

#: With more builds, or with a longer name of one, a table is too wide to read.
_COLUMNS = 5
_LONGEST_NAME = 20
#: How many rows of a family, and mechanisms of a set of builds, are on the page.
_ROWS = 100
_MECHANISMS = 40
#: How many reasons an answer has if the tests of a row have several.
_REASONS = 3
_BAD = ("crashed", "no answer", "error", "failed", "wrong")
_LETTERS = "ABCDE"


def builds_text(builds: Sequence[str]) -> str:
    return ", ".join(plain(one) for one in builds)


def difference_sections(compared: Comparison) -> list[Section]:
    """The differences of each family, the worst first. Each part begins with its own sum."""
    families: dict[str, list[Row]] = {}
    for row in compared.differences:
        families.setdefault(row.family, []).append(row)
    return [
        Section(f"Differences: {family} ({len(rows)})", [_sum(rows), "", *lines_of(rows)], True)
        for family, rows in families.items()
    ]


def first_differences(compared: Comparison, most: int) -> list[str]:
    """The worst ones, each in one line."""
    lines = []
    for row in compared.differences[:most]:
        answers = (f"{_answer(one)} in {builds_text(ones)}" for one, ones in answers_of(row))
        lines.append(f"- {title_of(row)}: " + "; ".join(answers))
    return lines


def _sum(rows: Sequence[Row]) -> str:
    """In how many tests and measurements the builds differ, and in which builds one is bad."""
    tests = sum(len(row.tests) for row in rows)
    measured = sum(len(row.mechanisms) for row in rows if row.source == "profile")
    bad = [name for row in rows for name, one in row.answers.items() if one.word in _BAD]
    return joined(
        count(tests, "test") if tests else "",
        count(measured, "measurement") if measured else "",
        f"a failure or a wrong result in {builds_text(sorted({*bad}))}" if bad else "",
    )


def answers_of(row: Row) -> list[tuple[Answer, list[str]]]:
    """Each answer with its builds, the one of the most builds first."""
    groups: dict[object, tuple[Answer, list[str]]] = {}
    for build, answer in row.answers.items():
        groups.setdefault(answer.key, (answer, []))[1].append(build)
    return sorted(groups.values(), key=lambda one: (-len(one[1]), one[1]))


def title_of(row: Row) -> str:
    """What the row is about."""
    about = names(row.mechanisms, 4)
    if row.source == "tests":
        more = count(len(row.tests), "test") if len(row.tests) > 1 else ""
        return joined(about, code(row.what), more)
    if row.source == "profile":
        return joined(about, plain(row.what), "measured")
    flags = row.what.startswith("CKF_")
    return joined(about, names(row.what.split()) if flags else plain(row.what))


def _why(answer: Answer) -> str:
    """What is behind the word, for all tests of the row."""
    if answer.cause is None:
        return names(answer.codes)
    told = [*dict.fromkeys(_reason(one) for one in (answer.cause, *answer.others))]
    more = f", or {count(len(told) - _REASONS, 'other reason')}" if len(told) > _REASONS else ""
    return ", or ".join(told[:_REASONS]) + more


def _reason(cause: Cause) -> str:
    """A call with its code says more than the text of the test."""
    refused = cause.function and cause.answer not in (None, "CKR_OK")
    if cause.ending and cause.outcome not in DEAD:
        return f"{call_text(cause)}: {said(cause.text)}"
    return call_text(cause) if refused or cause.ending else said(cause.text)


def _answer(answer: Answer) -> str:
    why = _why(answer)
    word = outcome_word(answer.word)
    return f"{word}: {why}" if why else word


def lines_of(rows: Sequence[Row]) -> list[str]:
    """A table with a column for each build, or with the builds of each answer."""
    shown = rows[:_ROWS]
    builds = list(shown[0].answers) if shown else []
    wide = len(builds) > _COLUMNS or any(len(one) > _LONGEST_NAME for one in builds)
    lines = _by_answer(shown) if wide else _by_build(shown, builds)
    if len(rows) > len(shown):
        lines += ["", f"… and {count(len(rows) - len(shown), 'more row')} in `ci.json`"]
    return lines


def _by_answer(rows: Sequence[Row]) -> list[str]:
    cells, details = [], []
    for row in rows:
        title = title_of(row)
        for at, (answer, builds) in enumerate(answers_of(row)):
            what = joined(_answer(answer), len(builds))
            cells.append([title if at == 0 else "", what, builds_text(builds)])
        if row.tests:
            details.append(f"- {title}: {_example(row)}")
    return [*table(["What", "Answer", "Builds"], cells), *_below(details)]


def _by_build(rows: Sequence[Row], builds: Sequence[str]) -> list[str]:
    cells, details = [], []
    for row in rows:
        words = _letters(row)
        cells.append([title_of(row), *(words[row.answers[name].key] for name in builds)])
        reasons = [
            f"**{words[answer.key]}**: {why}"
            for answer, _ in answers_of(row)
            if (why := _why(answer))
        ]
        if reasons or row.tests:
            details.append(
                f"- {title_of(row)}: " + "; ".join([*reasons, *filter(None, [_example(row)])])
            )
    return [*table(["What", *map(plain, builds)], cells), *_below(details)]


def _below(details: Sequence[str]) -> list[str]:
    return ["", *details] if details else []


def _letters(row: Row) -> dict[object, str]:
    """The word of each answer. Two different answers with one word get a letter each."""
    keys: dict[str, list[object]] = {}
    for answer in row.answers.values():
        if answer.key not in (ones := keys.setdefault(outcome_word(answer.word), [])):
            ones.append(answer.key)
    return {
        key: word if len(ones) == 1 else f"{word} {_LETTERS[at]}"
        for word, ones in keys.items()
        for at, key in enumerate(ones)
    }


def _example(row: Row) -> str:
    if not row.tests:
        return ""
    more = f" and {len(row.tests) - 1} more" if len(row.tests) > 1 else ""
    return code(test_name(row.tests[0])) + more


def fact_sections(compared: Comparison) -> list[Section]:
    """The limits and choices of the modules, and the facts of their mechanisms."""
    general = [row for row in compared.facts if not row.mechanisms]
    special = [row for row in compared.facts if row.mechanisms]
    return [
        Section(title, [_LEAD, "", *lines_of(rows)] if rows else [], True)
        for title, rows in (
            (f"Limits, flags and choices that differ ({len(general)})", general),
            (f"Key sizes and flags of mechanisms that differ ({len(special)})", special),
        )
    ]


_LEAD = "What the modules say about themselves, without their names and versions."


def offers_section(compared: Comparison) -> Section:
    """The mechanisms that only some builds offer, by these builds."""
    lines = []
    for builds, ones in compared.offered_by.items():
        number = f" ({len(ones)})" if len(ones) > 1 else ""
        ordered = [name for some in by_family(ones).values() for name in some]
        who = _who(builds, compared.listed)
        lines.append(f"- {who}{number}: {names(ordered, _MECHANISMS)}")
    total = sum(map(len, compared.offered_by.values()))
    lead = f"{count(total, 'mechanism')} of the standard. Those of a vendor are not compared."
    title = f"Mechanisms that only some builds offer ({total})"
    return Section(title, [lead, "", *lines] if lines else [], True)


def _who(builds: Sequence[str], all_of_them: Sequence[str], where: str = "") -> str:
    """The builds, or those that are missing if these are much fewer."""
    others = [one for one in all_of_them if one not in builds]
    if 2 * len(others) < len(builds):
        return f"{where}all but {builds_text(others)}"
    return f"only {where}{builds_text(builds)}"


def common_section(compared: Comparison, number: int) -> Section:
    """What an application can use with each of ``number`` builds, and what shows that it works."""
    rows = [
        [
            code(short(one.name)),
            one.sizes,
            ", ".join(one.offered),
            ", ".join(one.exercised),
            _seen_with(one),
        ]
        for one in compared.shared
    ]
    head = ["mechanism", "key size", "each build offers", "right in each build", "seen with"]
    others = "Other parameters, keys or devices can behave differently."
    lead = f"{capabilities(compared, number)}. {others}"
    return Section(
        f"What {_all(compared, number, ' builds')} have in common ({len(rows)})",
        [lead, "", *table(head, rows)] if rows else [],
        True,
    )


def _seen_with(one: Common) -> str:
    """The inputs, because nobody knows more than what was tried."""
    if not one.exercised:
        return ""
    numbers = (
        count(number, word)
        for number, word in ((one.tests, "test"), (one.measurements, "measurement"))
        if number
    )
    return ", ".join([*numbers, plain(", ".join(one.inputs[:_ROWS]))] if one.inputs else numbers)


def _all(compared: Comparison, number: int, builds: str = "") -> str:
    """Nobody can say "all" if one of the ``number`` builds has no list of mechanisms."""
    known = len(compared.listed)
    return f"all{builds}" if known == number else f"these {known}{builds}"


def capabilities(compared: Comparison, number: int) -> str:
    """Two numbers for the author of an application."""
    who = _all(compared, number)
    exercised = compared.exercised
    return joined(
        f"{count(len(compared.shared), 'mechanism')} advertised by {who}",
        f"nobody knows how many work in {who}"
        if exercised is None
        else f"{len(exercised)} exercised successfully by {who}",
    )


def only_section(only_some: Mapping[tuple[str, ...], list[str]], of: Sequence[str]) -> Section:
    """How many tests some builds do not have. Most of them are about a missing mechanism."""
    lines = [f"- {len(tests)} {_who(who, of, 'in ')}" for who, tests in only_some.items()]
    total = sum(map(len, only_some.values()))
    lead = f"{count(total, 'test')}, mostly of mechanisms that the others do not have."
    return Section(
        f"Tests that only some builds have ({total})",
        [f"{lead} The names are in `ci.json`.", "", *lines] if lines else [],
        True,
    )
