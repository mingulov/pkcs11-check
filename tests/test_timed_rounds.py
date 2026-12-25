"""A slow token does fewer rounds of a loop instead of running into the time limit."""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.testcases import test_resource, test_stress
from pkcs11_check.testcases._probes import runner
from pkcs11_check.testcases._timed_rounds import timed_rounds


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    compliance.clear_notes()
    yield
    compliance.clear_notes()


class _Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, limit: float | None) -> None:
        self.now = 0.0
        monkeypatch.setattr(runner, "_clock", lambda: self.now)
        monkeypatch.setattr(runner, "_test_started", 0.0)
        monkeypatch.setattr(runner, "_test_timeout", limit)

    def spend(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize(
    ("limit", "seconds", "rounds"), [(180, 0.01, 1000), (180, 1, 91), (60, 100, 1), (None, 9, 1000)]
)
def test_rounds_end_at_half_of_the_limit(
    monkeypatch: pytest.MonkeyPatch, limit: float | None, seconds: float, rounds: int
) -> None:
    clock = _Clock(monkeypatch, limit)
    done = 0
    for done in timed_rounds(1000, "digest"):
        clock.spend(seconds)
    assert done + 1 == rounds
    notes = [note.description for note in compliance.get_notes()]
    stopped = [f"digest: {rounds} of 1000 rounds, then half of the time limit was gone"]
    assert notes == (stopped if rounds < 1000 else [])


def test_slow_random_data_is_compared_with_the_rounds_done(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch, 60)
    numbers: Iterator[int] = itertools.count()

    def generate(*_args: Any) -> bytes:
        clock.spend(1)
        return next(numbers).to_bytes(32, "big")

    monkeypatch.setattr(test_stress, "skip_unless_generate_random_supported", lambda *_a, **_k: 0)
    monkeypatch.setattr(test_stress, "generate_random", generate)
    session = SimpleNamespace(raw=None, sh=1)
    test_stress.TestRapidOperations().test_rapid_random_1000(session)
    assert next(numbers) == 31
    numbers, clock.now = itertools.cycle([1]), 0.0
    with pytest.raises(AssertionError, match="duplicates"):
        test_stress.TestRapidOperations().test_rapid_random_1000(session)


def test_a_leak_names_the_rounds_done(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch, 60)
    sizes = iter([10.0, 100.0])
    monkeypatch.setattr(test_resource, "_get_rss_mb", lambda: next(sizes))
    monkeypatch.setattr(test_resource, "_digest_or_xfail", lambda *_a: clock.spend(1))
    with pytest.raises(AssertionError, match="90.0MB during 31 digest cycles"):
        test_resource.TestMemoryLeaks().test_digest_cycle_no_leak(SimpleNamespace())
