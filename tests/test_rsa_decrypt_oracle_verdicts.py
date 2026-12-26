"""The verdicts of the two structured RSA oracle tests that use C_Decrypt.

A module answers by the kind of the block here, or by chance, or in turns. Only the first one
has an oracle.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from functools import cache
from itertools import accumulate
from math import comb
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed

from pkcs11_check import classification, compliance
from pkcs11_check.core.file_runner import _unit_timeout_seconds
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)
from pkcs11_check.testcases._rsa_rejection import V15Attempt
from pkcs11_check.testcases.security import _leak_statistics
from pkcs11_check.testcases.security import test_padding_oracle as subject
from pkcs11_check.testcases.security._leak_statistics import (
    CODES_ALIKE,
    CODES_FIRST_LOOK,
    CODES_STAGES,
    chance,
    questions_left,
)

_K = 256
_N = 2**2048 - 159
_USUAL = int(CKR_ENCRYPTED_DATA_INVALID)
_OTHER = int(CKR_DATA_INVALID)
_UNDEFINED = 0x00001234
_ONE = "one"  # 00 02 for PKCS#1 v1.5, and 00 for OAEP

#: (kind of the block, number of the block of this kind, number of the call) -> return code
_Answer = Callable[[str, int, int], int]


class _Module:
    """Answers every bad block by the rule, and a correct one correctly."""

    def __init__(self, answer: _Answer) -> None:
        self.answer = answer
        self.calls = 0
        self.seconds = 0.0
        self.each = 0.0  # seconds
        self.kinds: list[str] = []

    def code(self, block: bytes) -> int:
        kind = _ONE if block[0] == 0 else "other"
        rv = self.answer(kind, self.kinds.count(kind), self.calls)
        self.calls += 1
        self.seconds += self.each
        self.kinds.append(kind)
        return rv

    def oaep(self, _raw: Any, _sh: int, _key: int, _m: int, ciphertext: bytes, **_: Any) -> bytes:
        rv = self.code(ciphertext)
        if rv != CKR_OK:
            raise CkrAssertionError("refused", rv)
        return b"any"

    def v15(self, _raw: Any, _sh: int, _key: int, ciphertext: bytes) -> V15Attempt:
        encoded, plaintext = subject._build_v15_valid_control(_K)
        if ciphertext == encoded:
            self.calls += 1
            return V15Attempt(
                rv=int(CKR_OK), reported_len=len(plaintext), capacity=_K, output=plaintext
            )
        rv = self.code(ciphertext)
        if rv != CKR_OK:
            return V15Attempt(rv=rv)
        return V15Attempt(rv=rv, reported_len=3, capacity=_K, output=b"any")


_CALLS = {"manger": 100, "v15": 103}


@pytest.fixture(params=["manger", "v15"])
def run(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run one of the two tests, and return the module and the outcome."""

    # The same order each time: a test must not fail by chance, however rarely.
    monkeypatch.setattr(_leak_statistics, "_shuffle", random.Random(7).shuffle)

    def _run(answer: _Answer, *, each: float = 0.0) -> tuple[_Module, str]:
        module = _Module(answer)
        module.each = each
        monkeypatch.setattr(_leak_statistics, "now", lambda: module.seconds)
        monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
        monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
        # With the exponent 1 a ciphertext is its own block.
        monkeypatch.setattr(
            subject, "_read_rsa_public_numbers_or_xfail", lambda *_a, **_k: (_N, 1, _K)
        )
        monkeypatch.setattr(subject, "decrypt_single", module.oaep)
        monkeypatch.setattr(subject, "oaep_for", lambda *_a: SimpleNamespace(packed=None))
        monkeypatch.setattr(subject, "_v15_decrypt_attempt", module.v15)
        classification.clear()
        compliance.clear_notes()
        tests = subject.TestRSAPaddingOracle()
        test = {
            "manger": tests.test_oaep_manger_structured_oracle,
            "v15": tests.test_pkcs1v15_bleichenbacher_structured_oracle,
        }[request.param]
        try:
            test(
                SimpleNamespace(raw=object(), sh=1, has_mechanism_flag=lambda *_a: True),
                subject._SECONDS_TO_ASK,
            )
        except (Failed, pytest.xfail.Exception):
            return module, classification.get_records()[0].reason
        return module, "pass"

    _run.first_look = _CALLS[request.param]  # type: ignore[attr-defined]
    _run.name = request.param  # type: ignore[attr-defined]
    return _run


def _notes() -> str:
    return " ".join(note.description for note in compliance.get_notes())


def test_one_code_for_every_block_passes_without_another_call(run: Any) -> None:
    module, outcome = run(lambda *_: _USUAL)
    assert (outcome, module.calls) == ("pass", run.first_look)
    assert compliance.get_notes() == []


@pytest.mark.parametrize("other", [_OTHER, int(CKR_DEVICE_ERROR), _UNDEFINED])
def test_a_code_for_one_kind_is_an_oracle(run: Any, other: int) -> None:
    module, outcome = run(lambda kind, *_: other if kind == _ONE else _USUAL)
    assert outcome == "oracle"
    assert module.calls == run.first_look + 2 * CODES_STAGES[0][0]


def test_accepting_one_kind_is_no_success(run: Any) -> None:
    assert run(lambda kind, *_: CKR_OK if kind == _ONE else _USUAL)[1] == "oracle"
    expected = {"manger": "accepted_invalid", "v15": "oracle"}[run.name]
    assert run(lambda kind, *_: _USUAL if kind == _ONE else CKR_OK)[1] == expected


@pytest.mark.parametrize("kind_with_it", [_ONE, "other"])
def test_a_code_for_each_fifth_block_of_one_kind_is_an_oracle(run: Any, kind_with_it: str) -> None:
    def answer(kind: str, number: int, _call: int) -> int:
        return _OTHER if kind == kind_with_it and number % 5 == 0 else _USUAL

    assert run(answer)[1] == "oracle"


@pytest.mark.parametrize("period", [2, 3, 7, 50])
def test_a_module_that_answers_in_turns_is_no_oracle(run: Any, period: int) -> None:
    """Two servers, for example."""
    outcome = run(lambda _kind, _number, call: _OTHER if call % period == 0 else _USUAL)[1]
    assert outcome in {"pass", "honest_deviation"}
    assert "CKR_DATA_INVALID" in _notes()


def test_a_code_that_changes_after_some_calls_is_no_oracle(run: Any) -> None:
    outcome = run(lambda _kind, _number, call: _USUAL if call < 40 else _OTHER)[1]
    assert outcome in {"pass", "honest_deviation"}
    assert "CKR_DATA_INVALID" in _notes()


@pytest.mark.parametrize("rare", [int(CKR_DEVICE_ERROR), _UNDEFINED])
@pytest.mark.parametrize("calls", [{7}, {7, 60}], ids=["once", "twice"])
def test_an_error_without_a_reason_fails_as_what_it_is(
    run: Any, rare: int, calls: set[int]
) -> None:
    outcome = run(lambda _kind, _number, call: rare if call in calls else _USUAL)[1]
    assert outcome == "self_contradiction"


def test_another_refusal_once_stays_visible(run: Any) -> None:
    other = int(CKR_FUNCTION_FAILED)
    outcome = run(lambda _kind, _number, call: other if call == 7 else _USUAL)[1]
    assert outcome == {"manger": "pass", "v15": "honest_deviation"}[run.name]
    assert "CKR_FUNCTION_FAILED: 1" in _notes()


def test_one_accepted_block_is_not_lost(run: Any) -> None:
    accepted = run(lambda kind, number, _call: CKR_OK if (kind, number) == (_ONE, 7) else _USUAL)
    assert accepted[1] == {"manger": "accepted_invalid", "v15": "honest_deviation"}[run.name]


def test_a_slow_token_with_an_oracle_is_found_with_the_questions_that_fit(run: Any) -> None:
    module, outcome = run(lambda kind, *_: _OTHER if kind == _ONE else _USUAL, each=3.0)
    assert outcome == "oracle"
    assert module.seconds <= subject._SECONDS_TO_ASK
    assert run.first_look < module.calls < run.first_look + 2 * CODES_STAGES[0][0]


@pytest.mark.parametrize("each", [1.5, 4.0, 5.5])
def test_a_token_too_slow_for_the_second_look_says_so(run: Any, each: float) -> None:
    """No pass, and no timeout. At 5.5 s for a call the first look takes all the time."""
    module, outcome = run(lambda _k, _n, call: _OTHER if call == 7 else _USUAL, each=each)
    assert outcome == "honest_deviation"
    asked = module.calls - run.first_look
    record = next(r for r in classification.get_records() if "not examined further" in r.summary)
    assert f"answers differ, not examined further: {asked} of 400 questions asked" in record.summary
    assert "CKR_DATA_INVALID: 1" in str(record.actual_ckr)
    assert module.seconds <= max(subject._SECONDS_TO_ASK, run.first_look * each) < 600


def test_a_slow_token_that_answers_alike_passes(run: Any) -> None:
    module, outcome = run(lambda *_: _USUAL, each=5.5)
    assert (outcome, module.calls) == ("pass", run.first_look)


def test_an_error_of_a_slow_token_still_fails(run: Any) -> None:
    rare = int(CKR_DEVICE_ERROR)
    outcome = run(lambda _k, _n, call: rare if call == 7 else _USUAL, each=5.5)[1]
    assert outcome == "self_contradiction"


@pytest.mark.parametrize(
    ("limit", "tests", "seconds"),
    [(180, 1, 180), (180, 2, 480), (900, 1, 480), (None, 1, 480), (0, 1, 480), (30, 9, 360)],
)
def test_a_test_alone_in_its_process_ends_before_the_runner_ends_it(
    monkeypatch: pytest.MonkeyPatch, limit: int | None, tests: int, seconds: float
) -> None:
    monkeypatch.setattr(_leak_statistics, "now", lambda: 1000.0)
    request = SimpleNamespace(
        config=SimpleNamespace(getoption=lambda _name, _default: limit),
        session=SimpleNamespace(items=[None] * tests),
    )
    assert subject.ask_until.__wrapped__(request) == 1000.0 + seconds


@pytest.mark.parametrize("limit", [1, 10, 30, 31, 60, 180])
def test_both_long_tests_end_before_the_runner_ends_their_file(
    monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    monkeypatch.setattr(_leak_statistics, "now", lambda: 0.0)
    request = SimpleNamespace(
        config=SimpleNamespace(getoption=lambda _name, _default: limit),
        session=SimpleNamespace(items=[None] * 2),
    )

    # A fifth of the time is left for the other tests of the file.
    assert 2 * subject.ask_until.__wrapped__(request) <= 0.8 * _unit_timeout_seconds(limit, "file")


def test_no_pattern_and_no_early_end_gives_more_than_one_wrong_verdict_in_10000_runs() -> None:
    """The order is random, so each stage errs in at most its limit, for each of the groups."""
    assert 2 * sum(limit for _, limit in CODES_STAGES) < 1e-4


# The exact odds of the verdict for two codes, without cutting off a tail: that is where the
# wrong verdicts are.


def _spread(size: int, share: float) -> list[float]:
    return [comb(size, n) * share**n * (1 - share) ** (size - n) for n in range(size + 1)]


@cache
def _p_values(size: int) -> list[list[float]]:
    """The p-value for each two counts in groups of this size: `chance`, for all at once."""
    table = [[1.0] * (size + 1) for _ in range(size + 1)]
    for hits in range(2 * size + 1):
        ones = range(max(0, hits - size), min(size, hits) + 1)
        ways, total = [comb(size, n) * comb(size, hits - n) for n in ones], comb(2 * size, hits)
        above = list(accumulate(reversed(ways)))[::-1]
        for n, tail, other_tail in zip(ones, above, reversed(above), strict=True):
            table[n][hits - n] = min(tail, other_tail) / total
    return table


@pytest.mark.parametrize(("ones", "others"), [(0, 0), (0, 9), (31, 60), (120, 90), (200, 0)])
def test_the_table_has_the_values_of_the_product(ones: int, others: int) -> None:
    tails = (chance(ones, 200, others, 200), chance(others, 200, ones, 200))
    assert _p_values(200)[ones][others] == pytest.approx(min(tails), rel=1e-9)


@cache
def _bounds(size: int, limit: float) -> list[tuple[int, int]]:
    """For each count of one group, the counts of the other one between which there is no leak."""
    bounds = []
    for row in _p_values(size):
        inside = [n for n, p in enumerate(row) if p >= limit]
        bounds.append((inside[0], inside[-1]))
    return bounds


def _found(one: float, other: float) -> float:
    """How often a run ends with a leak when the groups get a code with these probabilities."""
    (size, limit), (last_size, last_limit) = CODES_STAGES
    p_values, bounds = _p_values(size), _bounds(last_size, last_limit)
    more = [(n, p) for n, p in enumerate(_spread(last_size - size, one)) if p > 1e-14]
    below = [0.0, *accumulate(_spread(last_size - size, other))]

    def upto(count: int) -> float:
        return below[min(max(count + 1, 0), len(below) - 1)]

    found = 0.0
    for a, p in enumerate(_spread(size, one)):
        for b, q in enumerate(_spread(size, other)):
            if p * q < 1e-16:
                continue
            if p_values[a][b] < limit:
                found += p * q
            elif p_values[a][b] < CODES_ALIKE:
                inside = sum(
                    r * (upto(bounds[a + n][1] - b) - upto(bounds[a + n][0] - b - 1))
                    for n, r in more
                )
                found += p * q * (1 - inside)
    first = (_spread(CODES_FIRST_LOOK, one), _spread(CODES_FIRST_LOOK, other))
    return found * (1 - sum(p * q for p, q in zip(*first, strict=True)))


@pytest.mark.parametrize("share", [0.01, 0.1, 0.35, 0.5])
def test_a_code_by_chance_is_blamed_in_less_than_one_of_20000_runs(share: float) -> None:
    assert 0 < _found(share, share) < 5e-5


@pytest.mark.parametrize(
    ("share", "found"), [(1.0, 0.99999), (0.2, 0.9999), (0.1, 0.994), (0.05, 0.89)]
)
def test_a_code_for_a_part_of_one_kind_is_found(share: float, found: float) -> None:
    assert _found(share, 0) > found


def test_the_second_look_goes_on_only_when_the_groups_still_differ() -> None:
    def left(ones: int, others: int, size: int) -> tuple[int, int]:
        groups = ([1] * count + [0] * (size - count) for count in (ones, others))
        return questions_left(*groups)

    assert questions_left([], []) == (200, 200)
    assert left(3, 0, 100) == (100, 100)
    assert left(3, 3, 200) == (0, 0)  # alike
    assert left(8, 0, 200) == (300, 300)  # neither alike nor proved
    assert left(40, 0, 200) == (0, 0)  # proved
    assert left(12, 0, 500) == (0, 0)  # proved or not, this is the end
    assert left(6, 0, 500) == (0, 0)
