"""C_SeedRandom must leave a generator that still gives fresh output."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_rng


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _run(outputs: list[bytes], seed_rv: int = ck.CKR_OK) -> None:
    given = iter(outputs)
    session = SimpleNamespace(
        seed_random=lambda *_a, **_k: seed_rv,
        generate_random=lambda _bits: next(given),
    )
    test_rng.TestRNGStatistical().test_seed_random(session)


def test_two_different_outputs_pass() -> None:
    _run([bytes(range(32)), bytes(range(1, 33))])
    assert not classification.get_records()


@pytest.mark.parametrize(
    "outputs",
    [[bytes(range(32))] * 2, [bytes(32), bytes(range(32))], [bytes(range(32)), b"\xaa" * 32]],
    ids=["repeated", "first-constant", "second-constant"],
)
def test_a_broken_generator_after_seeding_fails(outputs: list[bytes]) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(outputs)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("wrong_result", "C_GenerateRandom")
