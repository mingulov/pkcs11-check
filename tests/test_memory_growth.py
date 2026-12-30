"""A leak takes memory again and again; a cache or a table that is made once is none."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace

import pytest

from pkcs11_check import compliance
from pkcs11_check.testcases import _memory_growth, test_resource
from pkcs11_check.testcases._memory_growth import rounds_without_leak
from pkcs11_check.testcases._probes import runner

NO_SKIP_OR_XFAIL = True


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    compliance.clear_notes()
    yield
    compliance.clear_notes()


class _Process:
    """Its memory in MB, and a clock."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, limit: float | None = None) -> None:
        self.memory = 100.0
        self.now = 0.0
        self.readings = 0
        monkeypatch.setattr(_memory_growth, "resident_bytes", self._read)
        monkeypatch.setattr(_memory_growth, "monotonic", lambda: self.now)
        monkeypatch.setattr(runner, "_clock", lambda: self.now)
        monkeypatch.setattr(runner, "_test_started", 0.0)
        monkeypatch.setattr(runner, "_test_timeout", limit)

    def _read(self) -> int:
        self.readings += 1
        return int(self.memory * 1024 * 1024)


def _run(process: _Process, grows: Callable[[int], float], *, seconds: float = 0.001) -> int:
    done = -1
    for done in rounds_without_leak(1000, "digest"):
        process.memory += grows(done)
        process.now += seconds
    return done + 1


def _notes() -> list[str]:
    return [one.description for one in compliance.get_notes()]


@pytest.mark.parametrize(
    "grows",
    [
        lambda _done: 0.1,
        lambda done: 0.2 if done > 400 else 0,
        lambda done: 64 if done % 300 == 299 else 0,  # it takes memory in large pieces
        lambda done: 0.06 + (300 if done == 0 else 0),
    ],
    ids=["steady", "late", "pieces", "after a cache"],
)
def test_memory_that_goes_on_growing_is_a_leak(
    grows: Callable[[int], float], monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(
        AssertionError, match=r"digest: the memory .* grew by \d+ MB in 1000 rounds"
    ):
        _run(_Process(monkeypatch), grows)


@pytest.mark.parametrize(
    "grows",
    [
        lambda _done: 0.04,
        lambda done: 300 if done == 0 else 0,
        lambda done: 300 if done == 777 else 0,
        lambda done: 300 if done == 999 else 0,
        lambda done: (300 if done == 500 else 0) + 0.03,
        lambda done: 90 if done < 5 else -0.05,
    ],
    ids=["little", "first", "later", "last", "and little", "given back"],
)
def test_memory_that_is_taken_once_is_no_leak(
    grows: Callable[[int], float], monkeypatch: pytest.MonkeyPatch
) -> None:
    process = _Process(monkeypatch)
    assert _run(process, grows) == 1000
    assert process.readings < 30, "a reading can need a process of its own"


def test_a_jump_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(_Process(monkeypatch), lambda done: 300 if done == 777 else 0)
    [told] = _notes()
    assert "digest: the process took 300 MB at once" in told and "no leak" in told


@pytest.mark.parametrize(("each", "leak"), [(3.0, True), (0.5, False)])
def test_a_slow_token_is_judged_by_its_rounds(
    each: float, leak: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    process = _Process(monkeypatch, limit=60)
    if leak:
        with pytest.raises(AssertionError, match="grew by 93 MB in 31 rounds"):
            _run(process, lambda _done: each, seconds=1)
    else:
        assert _run(process, lambda _done: each, seconds=1) == 31


def test_a_failure_in_a_round_stays_what_it_is(monkeypatch: pytest.MonkeyPatch) -> None:
    process = _Process(monkeypatch)
    with pytest.raises(ZeroDivisionError):
        for done in rounds_without_leak(1000, "digest"):
            process.memory += 10
            assert done < 20 or 1 / 0


def test_a_system_that_does_not_tell_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_memory_growth, "resident_bytes", lambda: None)
    with pytest.raises(pytest.skip.Exception, match="how much memory"):
        next(iter(rounds_without_leak(10, "digest")))


def test_the_tests_of_the_suite_use_it(monkeypatch: pytest.MonkeyPatch) -> None:
    process = _Process(monkeypatch)
    session = SimpleNamespace(raw=None, sh=1, slot_id=0)
    grows = 1.0

    def works(*_args: object, **_kwargs: object) -> int:
        process.memory += grows
        return 1

    for name in ("_digest_or_xfail", "_encrypt_or_xfail", "_decrypt_or_xfail"):
        monkeypatch.setattr(test_resource, name, works)
    monkeypatch.setattr(test_resource, "_open_extra_session_or_skip", works)
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.close_session_quietly", lambda *_a: None)
    monkeypatch.setattr(test_resource, "get_pin_bytes", lambda _config: None)
    monkeypatch.setattr(test_resource, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_resource, "block_cipher_or_skip", lambda _rs: None)
    monkeypatch.setattr(test_resource, "_aes_resource_key", works)
    leaks = test_resource.TestMemoryLeaks()
    tests = [
        lambda: leaks.test_key_generation_no_leak(session),
        lambda: leaks.test_encrypt_cycle_no_leak(session),
        lambda: leaks.test_digest_cycle_no_leak(session),
        lambda: test_resource.TestSessionChurn().test_rapid_session_cycles(session, None),
    ]
    for test in tests:
        with pytest.raises(AssertionError, match="grew by"):
            test()
    grows = 0.0
    for test in tests:
        test()
