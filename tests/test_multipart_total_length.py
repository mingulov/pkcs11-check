"""A result over much data in parts is compared, and only a slow module is let off."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_OK,
)
from pkcs11_check.testcases.security import test_multipart_total_length as subject
from tests._skip_assert import assert_runs, assert_skips, assert_xfails

_TOTAL = 40 * 65536


@pytest.fixture(autouse=True)
def _no_records() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


class _Module:
    """Makes SHA-256 of what it gets, on a clock of its own."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **behaviour: Any) -> None:
        self.now = 100.0
        self.seconds_per_part = behaviour.get("seconds_per_part", 0.0)
        self.first_part_takes = behaviour.get("first_part_takes", 0.0)
        #: Up to so many bytes in one call, and in all.
        self.most_at_once = behaviour.get("most_at_once", 1 << 30)
        self.most = behaviour.get("most", 1 << 30)
        self.code = behaviour.get("code", CKR_DATA_LEN_RANGE)
        self.refuses_at_the_end = behaviour.get("refuses_at_the_end", False)
        self.wrong_from = behaviour.get("wrong_from", 1 << 40)
        self.sizes: list[int] = []
        self.sent = 0
        self.notes: list[str] = []
        clock = SimpleNamespace(monotonic=lambda: self.now)
        monkeypatch.setattr(subject, "time", clock)
        monkeypatch.setattr(subject, "note", lambda text, *_a, **_k: self.notes.append(text))
        monkeypatch.setattr(subject, "default_probe_timeout", lambda: 60)

    def digest(self, *args: Any) -> bytes:
        self.sent = 0
        worker = hashlib.sha256()
        for part in args[-1]:
            if not self.sent:
                self.sizes.append(len(part))
                self.now += self.first_part_takes
            too_much = self.sent + len(part) > self.most and not self.refuses_at_the_end
            refused = len(part) > self.most_at_once or too_much
            expect_rv(self.code if refused else CKR_OK, CKR_OK, operation="C_DigestUpdate")
            self.now += self.seconds_per_part
            self.sent += len(part)
            worker.update(part)
        refused = self.sent > self.most
        expect_rv(self.code if refused else CKR_OK, CKR_OK, operation="C_DigestFinal")
        return b"wrong" if self.sent >= self.wrong_from else worker.digest()

    def check(self) -> None:
        subject._check(self.digest, hashlib.sha256, _TOTAL, "CKM_SHA256", "C_DigestUpdate")


def _verdict() -> tuple[str, str]:
    (record,) = classification.get_records()
    return record.reason, record.summary or ""


def test_the_right_result_of_all_the_data_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(monkeypatch)
    assert_runs(module.check)
    assert module.sent == _TOTAL
    assert module.sizes == [65536]
    assert (classification.get_records(), module.notes) == ([], [])


def test_the_lengths_are_just_over_what_32_bits_can_count() -> None:
    assert 0 < subject._OVER_32_BITS * 8 - (1 << 32) < 1 << 20
    assert 0 < subject._OVER_32_BITS_OF_BYTES - (1 << 32) < 1 << 20
    for size in subject._PART_SIZES:
        assert subject._OVER_32_BITS % size == subject._OVER_32_BITS_OF_BYTES % size == 0
        assert subject._Parts(1, size).data == bytes(range(256)) * (size // 256)


def test_a_wrong_result_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception):
        _Module(monkeypatch, wrong_from=_TOTAL).check()
    reason, text = _verdict()
    assert reason == "wrong_result"
    assert f"CKM_SHA256 of {_TOTAL} bytes in equal parts is not the one of all the data" in text


def test_a_slow_module_is_skipped_early_with_its_speed(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(monkeypatch, seconds_per_part=0.75)
    skipped = assert_skips(module.check)
    assert module.now - 100.0 == 2.25  # and not the 30 s for all of them
    assert str(skipped) == (
        "C_DigestUpdate (CKM_SHA256) took 0.083 MiB/s, so 2 MiB would take about 30 s (the limit "
        "is 20 s); the result for the first 196608 bytes is right"
    )


def test_a_slow_module_with_a_wrong_result_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception):
        _Module(monkeypatch, seconds_per_part=0.75, wrong_from=1).check()
    assert _verdict()[0] == "wrong_result"


@pytest.mark.parametrize(
    "speed", [{"seconds_per_part": 0.45}, {"first_part_takes": 1.9, "seconds_per_part": 0.01}]
)
def test_a_module_that_is_done_in_time_is_not_skipped(
    monkeypatch: pytest.MonkeyPatch, speed: dict[str, float]
) -> None:
    """The second one looks slow at first."""
    module = _Module(monkeypatch, **speed)
    assert_runs(module.check)
    assert module.sent == _TOTAL


def test_the_limit_is_far_below_the_time_limit_of_the_test(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(monkeypatch, seconds_per_part=0.45)
    monkeypatch.setattr(subject, "default_probe_timeout", lambda: 24)
    assert_skips(module.check, match="the limit is 8 s")


@pytest.mark.parametrize("code", [CKR_DATA_LEN_RANGE, CKR_DEVICE_MEMORY])
def test_a_limit_of_one_call_only_changes_the_size_of_the_parts(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    module = _Module(monkeypatch, most_at_once=1024, code=code)
    assert_runs(module.check)
    assert module.sent == _TOTAL
    assert module.sizes == [65536, 4096, 256]
    assert ["refused 65536 bytes" in each for each in module.notes] == [True, False]


@pytest.mark.parametrize(
    "behaviour",
    [
        {"most_at_once": 16},  # takes not even the smallest part
        {"most_at_once": 1024, "code": CKR_ARGUMENTS_BAD},  # says nothing about the length
        {"most": 5 * 65536, "code": CKR_DEVICE_ERROR},
    ],
)
def test_another_refusal_keeps_its_verdict(
    monkeypatch: pytest.MonkeyPatch, behaviour: dict[str, Any]
) -> None:
    with pytest.raises(CkrAssertionError):
        _Module(monkeypatch, **behaviour).check()
    assert classification.get_records() == []


@pytest.mark.parametrize("at_the_end", [False, True])
@pytest.mark.parametrize("code", [CKR_DATA_LEN_RANGE, CKR_ARGUMENTS_BAD])
def test_a_limit_on_all_the_data_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, code: int, at_the_end: bool
) -> None:
    module = _Module(monkeypatch, most=5 * 65536, code=code, refuses_at_the_end=at_the_end)
    assert_xfails(module.check)
    reason, text = _verdict()
    assert reason == "not_operational"
    accepted = _TOTAL if at_the_end else 5 * 65536
    assert f"after C_DigestUpdate had accepted {accepted} bytes" in text
    assert text.startswith("C_DigestFinal" if at_the_end else "C_DigestUpdate")
    assert ("the code for that is CKR_DATA_LEN_RANGE" in text) is (code == CKR_ARGUMENTS_BAD)


def _digest_with(monkeypatch: pytest.MonkeyPatch, listed: set[str]) -> list[str]:
    asked: list[str] = []
    monkeypatch.setattr(
        subject, "_check", lambda _run, host, _total, name, _update: asked.append(name)
    )
    rs = SimpleNamespace(has_mechanism=lambda name: name in listed)
    subject.TestMultipartTotalLength().test_digest(rs, 1)
    return asked


def test_the_first_digest_that_is_listed_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _digest_with(monkeypatch, {"SHA256", "SHA_1", "SHA512"}) == ["CKM_SHA256"]
    assert _digest_with(monkeypatch, {"SHA_1", "SHA512"}) == ["CKM_SHA_1"]
    assert _digest_with(monkeypatch, {"SHA512"}) == ["CKM_SHA512"]
    assert_skips(_digest_with, monkeypatch, {"MD5"}, match="none of")
