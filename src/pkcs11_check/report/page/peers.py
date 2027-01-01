"""What equal builds have in common and in what they are different. None is the older one."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Literal

from pkcs11_check.core.characterization.mechanisms import mechanism_id, standard_names
from pkcs11_check.core.quality_audit import classify_skip_reason
from pkcs11_check.raw import types_std
from pkcs11_check.report.page.causes import Cause, causes, ending_of, without_names
from pkcs11_check.report.page.facts import Mechanism, module_of, rows
from pkcs11_check.report.page.families import by_family, family_of
from pkcs11_check.report.page.measured import OPERATIONS
from pkcs11_check.report.page.mechanisms import state_of
from pkcs11_check.report.page.run import Case, Run, as_dict, as_list, with_skipped_files
from pkcs11_check.report.page.text import plain, short
from pkcs11_check.report.sanitize import text_pattern

Source = Literal["tests", "profile", "module"]
#: Nobody can say what such a build does.
NOT_MEASURED, NOT_OFFERED, NOT_KNOWN = "not measured", "not offered", "not known"
_UNKNOWN = {NOT_MEASURED, NOT_OFFERED, NOT_KNOWN}
_NOT_RUN = {*_UNKNOWN, "skipped"}
#: The results of a test by their words, the worst one first.
_WORST = ("crashed", "no answer", "error", "wrong", "failed", "xfailed", "refused")
_WORDS = {"timeout": "no answer"}
_STATES = {
    "right": "right",
    "partly": "right, some refused",
    "wrong": "wrong",
    "refused": "refused",
    "ran": "worked, not checked",
}
#: Facts that are different in each build, and say nothing about what it does.
_IDENTITY = {"Library", "Crypto library", "Slot", "Token", "File", "Tested on"}
#: Facts that are empty in a build with a profile because it has none of them.
_CAN_BE_NONE = {"Functions not supported", "Interfaces"}
#: "test_roundtrip[AES_CBC]", "test_lone_wrap_flag_callable[DES3_CBC]".
_PARAMETER = re.compile(r"\[(?:CKM_)?([A-Z][A-Z0-9_]+)\]$")
_NO_FAMILY = "Not about one mechanism"


@dataclass(frozen=True)
class Answer:
    """What one build did, in a word, and for a test that did not pass the cause of it."""

    word: str
    cause: Cause | None = None
    codes: tuple[str, ...] = ()
    #: The causes of the other tests of the row, each once. ``cause`` is the most frequent one.
    others: tuple[Cause, ...] = ()

    @property
    def key(self) -> Hashable:
        """What is the same if two builds did the same."""
        return self.word, _reason(self.cause) if self.cause else self.codes


@dataclass(frozen=True)
class Row:
    """One thing that the builds do in different ways."""

    source: Source
    family: str
    answers: Mapping[str, Answer]
    mechanisms: tuple[str, ...] = ()
    #: The function of the module, the operation or the fact; without a mechanism the test.
    what: str = ""
    tests: tuple[str, ...] = ()

    @property
    def ran(self) -> bool:
        """Whether each build did it: what one of them does not have says less."""
        return all(one.word not in _NOT_RUN for one in self.answers.values())

    @property
    def disagrees(self) -> bool:
        """Whether the builds that did it have different answers."""
        return len({one.key for one in self.answers.values() if one.word not in _NOT_RUN}) > 1

    @property
    def place(self) -> tuple[bool, bool, int, int, str, tuple[str, ...]]:
        """A crash, then what each build ran; the worst answer first, then the most tests."""
        worst = min(_place(one.word) for one in self.answers.values())
        dead = worst <= _WORST.index("no answer")
        return not dead, not self.ran, worst, -len(self.tests), self.what, self.mechanisms


@dataclass(frozen=True)
class Common:
    """One mechanism that each build offers."""

    name: str
    sizes: str
    #: The operations that each build offers, and those with a right result in each of them.
    offered: tuple[str, ...]
    exercised: tuple[str, ...]
    #: How many tests and measurements show it, and with which keys, curves or parameter sets.
    tests: int
    measurements: int
    inputs: tuple[str, ...]


@dataclass(frozen=True)
class Comparison:
    """Everything that a page and a program tell about several builds."""

    #: The builds whose tests are compared; empty if their conditions are not the same.
    builds: tuple[str, ...] = ()
    common: int = 0
    different: int = 0
    differences: Sequence[Row] = ()
    #: The builds that have a test -> these tests.
    only_some: Mapping[tuple[str, ...], list[str]] = field(default_factory=dict)
    #: The builds with a list of mechanisms, and what is in each of these lists.
    listed: tuple[str, ...] = ()
    shared: Sequence[Common] = ()
    #: Whether there are results of each of them to say what works in all.
    proven: bool = False
    offered_by: Mapping[tuple[str, ...], list[str]] = field(default_factory=dict)
    facts: Sequence[Row] = ()
    #: The builds with a whole profile, and those without one.
    measured: tuple[str, ...] = ()
    without_profile: tuple[str, ...] = ()

    @property
    def exercised(self) -> list[str] | None:
        """The mechanisms with a right result in each build. None: nobody can say it."""
        return [one.name for one in self.shared if one.exercised] if self.proven else None

    @property
    def not_run(self) -> int:
        """The tests that some build does not support or skipped, and the others agree about."""
        rows_of_tests = (one for one in self.differences if one.source == "tests")
        return sum(len(one.tests) for one in rows_of_tests if not one.disagrees)

    @property
    def contrary(self) -> int:
        """The tests with different results in the builds that ran them."""
        return self.different - self.not_run

    @property
    def measurements(self) -> int:
        """Measurements with different results, each mechanism for itself."""
        return sum(len(one.mechanisms) for one in self.differences if one.source == "profile")


def compare_runs(runs: Mapping[str, Run], *, same_tests: bool) -> Comparison:
    """Compare the runs, in the order of ``runs``. ``same_tests``: their results can be equal."""
    offers = {name: found for name, run in runs.items() if (found := _standard(run))}
    measured = tuple(name for name, run in runs.items() if _is_measured(run))
    tests = {name: run for name, run in runs.items() if same_tests and run.has_names}
    if len(tests) < 2:
        tests = {}
    given = _with_all_names(tests)
    union = dict.fromkeys(name for cases in given.values() for name in cases)
    common = [name for name in union if all(name in cases for cases in given.values())]
    different = [name for name in common if not _same([cases[name] for cases in given.values()])]
    compared = measured if same_tests and len(measured) > 1 else ()
    views = {name: offers.get(name, {}) for name in runs}
    of_tests = _together(_test_rows(given, different, [*runs]))
    lines = [*of_tests, *_measured_rows(views, compared)]
    # What works in all of them needs the calls of the tests, or a profile, of each build.
    counted = bool(given) and given.keys() >= offers.keys() and all(map(_has_calls, given.values()))
    profiled = bool(compared) and {*compared} >= offers.keys()
    passed = _passed(given, common) if counted else ()
    right = _right([runs[name] for name in compared]) if profiled else ()
    return Comparison(
        builds=tuple(given),
        common=len(common),
        different=len(different),
        differences=sorted(lines, key=lambda row: row.place),
        only_some=_by_builds(
            (tuple(build for build, cases in given.items() if name in cases), name)
            for name in sorted(union.keys() - set(common))
        ),
        listed=tuple(offers),
        shared=_shared(offers, _proofs(passed), _proofs(right)),
        proven=counted or profiled,
        offered_by=_by_builds(_offered_by(offers)),
        facts=[*_fact_rows(runs), *_size_rows(offers), *_flag_rows(offers)],
        measured=measured,
        without_profile=tuple(name for name in runs if name not in measured),
    )


def _is_measured(run: Run) -> bool:
    """Whether the run has a whole profile. One that was cut off would look like a difference."""
    return bool(run.profile and run.ending and not run.ending.missing and not run.ending.problem)


def _has_calls(cases: Mapping[str, Case]) -> bool:
    return any(one.used for one in cases.values())


def _by_builds(found: Iterable[tuple[tuple[str, ...], str]]) -> dict[tuple[str, ...], list[str]]:
    groups: dict[tuple[str, ...], list[str]] = {}
    for builds, name in found:
        groups.setdefault(builds, []).append(name)
    return dict(sorted(groups.items(), key=lambda one: (-len(one[1]), one[0])))


# The tests.


def _with_all_names(runs: Mapping[str, Run]) -> dict[str, dict[str, Case]]:
    """The tests of each run, without the files that nobody can trust in one of them."""
    union = dict.fromkeys(name for run in runs.values() for name in run.cases)
    hidden = frozenset(file for run in runs.values() for file in run.unconfirmed)
    found = {build: with_skipped_files(run, union).cases for build, run in runs.items()}
    if not hidden:
        return found
    return {
        build: {name: one for name, one in cases.items() if name.partition("::")[0] not in hidden}
        for build, cases in found.items()
    }


def _same(cases: Sequence[Case]) -> bool:
    """Whether a test ended in the same way in each build, and for the same reason."""
    first = cases[0]
    if any(one.outcome != first.outcome for one in cases):
        return False
    if first.outcome == "passed" or all(one.text == first.text for one in cases):
        return True
    return len({_reason(_cause(one)) for one in cases}) == 1


def _reason(cause: Cause) -> Hashable:
    """The cause without what is only about this test. A skip is the same for each mechanism."""
    return text_pattern(without_names(cause.text)) if cause.outcome == "skipped" else cause.key


def _cause(case: Case) -> Cause:
    return causes([case], {case.outcome})[0]


def _answer(case: Case) -> Answer:
    if case.outcome == "passed":
        return Answer("passed")
    ending = ending_of(case) or case.outcome
    word = _WORDS.get(ending, ending)
    if word == "skipped" and classify_skip_reason(case.text) == "missing_capability":
        word = NOT_OFFERED
    return Answer(word, _cause(case))


def _test_rows(
    runs: Mapping[str, Mapping[str, Case]], different: Iterable[str], builds: Sequence[str]
) -> Iterator[Row]:
    """One row for all tests with the same answers of the same function in one family."""
    groups: dict[Hashable, tuple[str, str, dict[str, Answer], set[str], list[str]]] = {}
    for name in sorted(different):
        cases = [one[name] for one in runs.values()]
        known = dict(zip(runs, map(_answer, cases), strict=True))
        answers = {build: known.get(build, Answer(NOT_KNOWN)) for build in builds}
        worst_first = sorted(answers.values(), key=lambda one: _place(one.word))
        told = [one.cause for one in worst_first if one.cause]
        mechanism = _mechanism(name, told, cases)
        family = family_of(mechanism) if mechanism else _NO_FAMILY
        function = next((cause.function for cause in told if cause.function), None)
        # Without a function the mechanism is enough, or else the test function has to tell it.
        what = function or ("" if mechanism else name.partition("[")[0].rpartition("::")[2])
        key = (family, what, tuple(one.key for one in answers.values()))
        *_, mechanisms, tests = groups.setdefault(key, (family, what, answers, set(), []))
        tests.append(name)
        if mechanism:
            mechanisms.add(mechanism)
    for family, what, answers, names, tests in groups.values():
        yield Row("tests", family, answers, tuple(sorted(names)), what, tuple(tests))


def _together(found: Iterable[Row]) -> Iterator[Row]:
    """One row for all with the same pattern of answers, also if the reasons are others."""
    groups: dict[Hashable, list[Row]] = {}
    for row in found:
        about = row.mechanisms if row.ran else row.family
        groups.setdefault((about, row.what, _pattern(row)), []).append(row)
    for alike in groups.values():
        number: Counter[Hashable] = Counter()
        for one in alike:
            number[_what_they_did(one)] += len(one.tests)
        alike.sort(key=lambda one: -number[_what_they_did(one)])
        first = alike[0]
        yield replace(
            first,
            answers={name: _with_others(name, alike) for name in first.answers},
            mechanisms=tuple(sorted({name for one in alike for name in one.mechanisms})),
            tests=tuple(sorted(name for one in alike for name in one.tests)),
        )


def _what_they_did(row: Row) -> Hashable:
    """The answers of the builds that ran the test. Why the others did not says less."""
    return tuple(one.key for one in row.answers.values() if one.word not in _NOT_RUN)


def _pattern(row: Row) -> tuple[tuple[str, int], ...]:
    """The word of each build, and the first build that did the same for the same reason."""
    keys = [one.key for one in row.answers.values()]
    return tuple(
        (one.word, 0 if one.word in _NOT_RUN else keys.index(one.key))
        for one in row.answers.values()
    )


def _with_others(build: str, rows_alike: Sequence[Row]) -> Answer:
    first = rows_alike[0].answers[build]
    known = {one.answers[build].key: one.answers[build].cause for one in rows_alike}
    return replace(first, others=tuple(filter(None, [*known.values()][1:])))


def _place(word: str) -> int:
    return _WORST.index(word) if word in _WORST else len(_WORST)


def _mechanism(name: str, told: Sequence[Cause], cases: Iterable[Case]) -> str:
    """The mechanism of a test: a cause, its name or the calls of a passed one can tell it."""
    for cause in told:
        if cause.mechanisms:
            return _one_name(next(iter(cause.mechanisms)))
    if (given := _PARAMETER.search(name)) and hasattr(types_std, f"CKM_{given[1]}"):
        return _one_name(f"CKM_{given[1]}")
    for case in cases:
        # A key or a digest is often only what a test needs on its way.
        used = {
            number for number, flag in case.used if "GENERATE" not in flag and flag != "CKF_DIGEST"
        }
        if len(used) == 1 and (names := standard_names(used.pop())):
            return names[0]
    return ""


def _one_name(name: str) -> str:
    """Some mechanisms have two names for one number."""
    number = mechanism_id(name)
    names = standard_names(number) if number is not None else []
    return names[0] if names else name


# The mechanisms.


def _standard(run: Run) -> dict[str, Mechanism]:
    """The offered mechanisms of the standard. A number of a vendor is another one elsewhere."""
    found = {}
    for name, one in module_of(run).mechanisms.items():
        number = mechanism_id(name)
        if number is not None and (names := standard_names(number)):
            found[names[0]] = one
    return dict(sorted(found.items()))


def _offered_by(
    offers: Mapping[str, Mapping[str, Mechanism]],
) -> Iterator[tuple[tuple[str, ...], str]]:
    for name in sorted({name for one in offers.values() for name in one}):
        builds = tuple(build for build, one in offers.items() if name in one)
        if len(builds) < len(offers):
            yield builds, name


def _operations(flags: Iterable[str]) -> tuple[str, ...]:
    given = set(flags)
    return tuple(dict.fromkeys(text for flag, text in OPERATIONS.items() if flag in given))


#: A right result: the number of the mechanism, the flag of the operation, and the test.
Proof = tuple[int, str, str]
Proofs = Mapping[int, tuple[set[str], set[str]]]


def _passed(runs: Mapping[str, Mapping[str, Case]], common: Iterable[str]) -> Iterator[Proof]:
    """The tests that passed in each build, where each build accepted the mechanism."""
    for name in common:
        cases = [one[name] for one in runs.values()]
        if all(one.outcome == "passed" for one in cases):
            for number, flag in frozenset.intersection(*(one.used for one in cases)):
                yield number, flag, name


def _right(runs: Sequence[Run]) -> frozenset[Proof]:
    """The measurements with the right result in each build."""
    return frozenset.intersection(*((one.profile or {}).get("right", frozenset()) for one in runs))


def _proofs(found: Iterable[Proof]) -> Proofs:
    """For each mechanism its operations and its tests."""
    by_number: dict[int, tuple[set[str], set[str]]] = {}
    for number, flag, name in found:
        flags, names = by_number.setdefault(number, (set(), set()))
        flags.add(flag)
        names.add(name)
    return by_number


def _shared(
    offers: Mapping[str, Mapping[str, Mechanism]], passed: Proofs, right: Proofs
) -> list[Common]:
    """The mechanisms that each build offers, and what was seen to work in all of them."""
    found = []
    nothing: tuple[set[str], set[str]] = (set(), set())
    for name in next(iter(offers.values()), {}):
        ones = [one[name] for one in offers.values() if name in one]
        if len(ones) < len(offers):
            continue
        number = mechanism_id(name) or 0
        flags, tests = passed.get(number, nothing)
        more, measurements = right.get(number, nothing)
        worked = [_inputs(one.tried, "worked") for one in ones]
        found.append(
            Common(
                name,
                _common_sizes(ones),
                _operations(set.intersection(*(set(one.flag_names) for one in ones))),
                _operations(flags | more),
                len(tests),
                len(measurements),
                tuple(value for value in worked[0] if all(value in one for one in worked)),
            )
        )
    return found


def _common_sizes(ones: Sequence[Mechanism]) -> str:
    """The key sizes that each build takes. Empty if they have none in common."""
    lows, highs = [one.low for one in ones], [one.high for one in ones]
    if None in lows or None in highs or len({one.unit for one in ones}) > 1:
        return ""
    low, high = max(one or 0 for one in lows), min(one or 0 for one in highs)
    return Mechanism("", low, high, ones[0].unit, 0, {}, {}).sizes if low <= high else "none"


# What is different in the answers about the module, and in the measurements.


def _grouped(
    source: Source, found: Iterable[tuple[str, str, str, dict[str, Answer]]]
) -> Iterator[Row]:
    """One row for all mechanisms of a family with the same answers to the same question."""
    groups: dict[Hashable, tuple[str, str, dict[str, Answer], list[str]]] = {}
    for family, what, mechanism, answers in found:
        known = {one.key for one in answers.values() if one.word not in _UNKNOWN}
        if len(known) > 1:
            key = (family, what, tuple(one.key for one in answers.values()))
            groups.setdefault(key, (family, what, answers, []))[3].append(mechanism)
    for family, what, answers, names in groups.values():
        yield Row(source, family, answers, tuple(filter(None, names)), what)


def _per_build(
    offers: Mapping[str, Mapping[str, Mechanism]], tell: Callable[[Mechanism], Answer], name: str
) -> dict[str, Answer]:
    """The answer of each build that offers a mechanism."""
    return {
        build: tell(one[name]) if name in one else Answer(NOT_OFFERED if one else NOT_KNOWN)
        for build, one in offers.items()
    }


def _names(offers: Mapping[str, Mapping[str, Mechanism]]) -> Iterator[tuple[str, str]]:
    """Each mechanism of several builds, with its family."""
    number = Counter(name for one in offers.values() for name in one)
    for family, names in by_family(sorted(one for one in number if number[one] > 1)).items():
        for name in names:
            yield family, name


def _measured_rows(
    offers: Mapping[str, Mapping[str, Mechanism]], measured: Sequence[str]
) -> Iterator[Row]:
    """The measurements of the builds with a profile. The others are only named."""

    def found() -> Iterator[tuple[str, str, str, dict[str, Answer]]]:
        for family, name in _names({build: offers[build] for build in measured}):
            for flag, title in OPERATIONS.items():
                yield family, title, name, _per_build(offers, _operation(flag), name)
            for value in _tried(offers, name):
                yield family, value, name, _per_build(offers, _with_input(value), name)

    return _grouped("profile", found()) if measured else iter(())


def _operation(flag: str) -> Callable[[Mechanism], Answer]:
    def tell(one: Mechanism) -> Answer:
        measured = as_dict(one.operations.get(flag))
        nothing = NOT_MEASURED if flag in one.flag_names else NOT_OFFERED
        word = _STATES.get(state_of(measured), nothing)
        return Answer(word, codes=tuple(map(str, as_list(measured.get("codes")))))

    return tell


def _tried(offers: Mapping[str, Mapping[str, Mechanism]], name: str) -> list[str]:
    ones = [one[name].tried for one in offers.values() if name in one]
    values = (value for one in ones for key in ("worked", "refused") for value in _inputs(one, key))
    return list(dict.fromkeys(values))


def _inputs(tried: Mapping[str, list[str]], key: str) -> list[str]:
    unit = "".join(f" {one}" for one in as_list(tried.get("unit")))
    return [f"{value}{unit}" for value in as_list(tried.get(key))]


def _with_input(value: str) -> Callable[[Mechanism], Answer]:
    def tell(one: Mechanism) -> Answer:
        worked = value in _inputs(one.tried, "worked")
        refused = value in _inputs(one.tried, "refused")
        return Answer("worked" if worked else "refused" if refused else NOT_MEASURED)

    return tell


def _size_rows(offers: Mapping[str, Mapping[str, Mechanism]]) -> Iterator[Row]:
    def tell(one: Mechanism) -> Answer:
        return Answer(one.sizes or NOT_KNOWN)

    return _grouped(
        "module",
        (
            (family, "key size", name, _per_build(offers, tell, name))
            for family, name in _names(offers)
        ),
    )


def _flag_rows(offers: Mapping[str, Mapping[str, Mechanism]]) -> Iterator[Row]:
    def found() -> Iterator[tuple[str, str, str, dict[str, Answer]]]:
        for family, name in _names(offers):
            flags = {
                flag for one in offers.values() if name in one for flag in one[name].flag_names
            }
            for flag in sorted(flags):
                yield family, flag, name, _per_build(offers, _has_flag(flag), name)

    # Flags that go together, such as CKF_WRAP and CKF_UNWRAP, are one difference.
    groups: dict[Hashable, list[Row]] = {}
    for row in _grouped("module", found()):
        key = (row.mechanisms, tuple(one.key for one in row.answers.values()))
        groups.setdefault(key, []).append(row)
    for rows_of in groups.values():
        yield replace(rows_of[0], what=" ".join(one.what for one in rows_of))


def _has_flag(flag: str) -> Callable[[Mechanism], Answer]:
    def tell(one: Mechanism) -> Answer:
        return Answer(NOT_KNOWN if one.flags is None else "yes" if flag in one.flag_names else "no")

    return tell


def _fact_rows(runs: Mapping[str, Run]) -> Iterator[Row]:
    """The limits, the flags of the token and the choices. They are not about one mechanism."""
    told = {
        build: {
            **{title: text for title, text in rows(module_of(run)) if title not in _IDENTITY},
            **{
                short(str(what)): plain(value)
                for what, value in as_dict((run.profile or {}).get("choices")).items()
            },
        }
        for build, run in runs.items()
    }
    titles = dict.fromkeys(title for facts in told.values() for title in facts)

    def empty(name: str, title: str) -> str:
        return "none" if title in _CAN_BE_NONE and runs[name].profile else NOT_KNOWN

    return _grouped(
        "module",
        (
            (
                "",
                title,
                "",
                {name: Answer(one.get(title) or empty(name, title)) for name, one in told.items()},
            )
            for title in titles
        ),
    )
