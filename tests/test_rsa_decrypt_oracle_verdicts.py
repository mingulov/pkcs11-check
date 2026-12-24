"""The verdicts of the two structured RSA oracle tests that use C_Decrypt.

A module answers by the kind of the block here, or by chance, or in turns. Only the first one
has an oracle.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from math import comb
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed

from pkcs11_check import classification, compliance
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
    CODES_FIRST_LOOK,
    CODES_SECOND_LOOK,
    CODES_SUSPICIOUS,
    PROVEN,
    chance,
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
        self.kinds: list[str] = []

    def code(self, block: bytes) -> int:
        kind = _ONE if block[0] == 0 else "other"
        rv = self.answer(kind, self.kinds.count(kind), self.calls)
        self.calls += 1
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

    def _run(answer: _Answer) -> tuple[_Module, str]:
        module = _Module(answer)
        monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
        monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
        # With the exponent 1 a ciphertext is its own block.
        monkeypatch.setattr(
            subject, "_read_rsa_public_numbers_or_xfail", lambda *_a, **_k: (_N, 1, _K)
        )
        monkeypatch.setattr(subject, "decrypt_single", module.oaep)
        monkeypatch.setattr(subject, "_v15_decrypt_attempt", module.v15)
        classification.clear()
        compliance.clear_notes()
        tests = subject.TestRSAPaddingOracle()
        test = {
            "manger": tests.test_oaep_manger_structured_oracle,
            "v15": tests.test_pkcs1v15_bleichenbacher_structured_oracle,
        }[request.param]
        try:
            test(SimpleNamespace(raw=object(), sh=1))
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
    assert module.calls == run.first_look + 2 * CODES_SECOND_LOOK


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


def _apart(size: int, limit: float) -> Callable[[int, int], bool]:
    def apart(ones: int, others: int) -> bool:
        tails = (chance(ones, size, others, size), chance(others, size, ones, size))
        return min(tails) < limit

    return apart


def _odds(size: int, limit: float, one: float, other: float) -> float:
    """How often two groups are told apart when they get a code with these probabilities."""

    def hits(share: float) -> list[float]:
        return [comb(size, n) * share**n * (1 - share) ** (size - n) for n in range(size + 1)]

    apart = _apart(size, limit)
    return sum(
        p * q
        for a, p in enumerate(hits(one))
        if p > 1e-12
        for b, q in enumerate(hits(other))
        if q > 1e-12 and apart(a, b)
    )


def _both_looks(one: float, other: float) -> float:
    first = _odds(CODES_FIRST_LOOK, CODES_SUSPICIOUS, one, other)
    return first * _odds(CODES_SECOND_LOOK, PROVEN, one, other)


@pytest.mark.parametrize("share", [0.01, 0.1, 0.5])
def test_a_code_by_chance_is_blamed_in_less_than_one_of_10000_runs(share: float) -> None:
    assert _both_looks(share, share) < 1e-4


@pytest.mark.parametrize(("share", "found"), [(1.0, 0.9999), (0.2, 0.999), (0.1, 0.9)])
def test_a_code_for_a_part_of_one_kind_is_found(share: float, found: float) -> None:
    assert _both_looks(share, 0) > found
