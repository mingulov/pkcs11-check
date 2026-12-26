"""The unwrap padding test must see a leak, and must not blame a module without one."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import ctypes
import hashlib
import random
from collections.abc import Callable, Iterator
from math import comb
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases.security import _leak_statistics
from pkcs11_check.testcases.security import test_padding_oracle as samplers
from pkcs11_check.testcases.security import test_unwrap_padding_oracle as subject
from pkcs11_check.testcases.security._leak_statistics import PROVEN, chance, tells_apart

NO_SKIP_OR_XFAIL = True

# A key made for this file. A new one for each run would give other blocks each time.
_P = int(
    "f008b5f171106a004e3dbefa0a8c0a8ad5e90a12b485a43a7444bbc80e61c6cbd1f833de14b959b2495e40da"
    "4bce3c6c16562a015be45bf3a442a42e428575c81ea981cb48660fcb1b4da1be872bc5ebe1455ad91ea80f6d"
    "20c9d86d47f38dde7999a9b8de3ec9edb85493251d42ba16b44660985346ee6c7f99e021c3f43c07",
    16,
)
_Q = int(
    "cc772002cabb85783a0fd4efae22c0c90b42738302a9dc7191f589a987899fe836b28918e46a9a9509de1602"
    "8409cbd27b514edafc5ac47cba5fb1236b3874e9b4d794859e897ea5a210abb14d6cab5ce738bcddcf83c1c9"
    "3cf517750b679c7838a73828cfba5d368fb19a29551e45bda9e56b6488bd51aa0a3cda453e7713bd",
    16,
)
_N, _E = _P * _Q, 65537
_D_P, _D_Q, _Q_INVERSE = pow(_E, -1, _P - 1), pow(_E, -1, _Q - 1), pow(_Q, -1, _P)
_BAD = int(CKR_WRAPPED_KEY_INVALID)
_OTHER, _LENGTH = int(CKR_DATA_INVALID), int(CKR_WRAPPED_KEY_LEN_RANGE)
_OTHERS = (_OTHER, int(CKR_ENCRYPTED_DATA_INVALID), int(CKR_FUNCTION_FAILED), _LENGTH)

Answer = tuple[int, bytes]


class _Drawn(random.Random):
    """Stands for the module ``secrets``, with the same draws in every run."""

    def token_bytes(self, size: int) -> bytes:
        return self.randbytes(size)

    def randbelow(self, limit: int) -> int:
        return self.randrange(limit)

    def SystemRandom(self) -> random.Random:
        return self


_DRAWN = _Drawn(0)


@pytest.fixture(autouse=True)
def _same_draws_in_every_run(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """By chance a group of blocks can look odd, so a new draw could fail any test here.

    A module that gives two codes strictly in turns is the worst case: the second look finds
    a difference in 0.5% of the draws, because the two groups then share the codes out.
    """
    _DRAWN.seed(0)
    monkeypatch.setattr(subject, "secrets", _DRAWN)
    monkeypatch.setattr(samplers, "secrets", _DRAWN)
    monkeypatch.setattr(_leak_statistics, "_shuffle", _DRAWN.shuffle)
    yield


def _kind(block: bytes) -> str:
    padding, separator, _value = block[2:].partition(b"\x00")
    if block[:2] != b"\x00\x02":
        return "00" if block[0] == 0 else "none"
    if not separator:
        return "no separator"
    return "short" if len(padding) < 8 else "good"


def _value(block: bytes) -> bytes:
    return block[2:].partition(b"\x00")[2]


def _random(block: bytes, size: int | None = None) -> bytes:
    """Bytes that depend on the block, of a length that does too: at most 245."""
    source = hashlib.shake_256(b"key" + block)
    return source.digest(int.from_bytes(source.digest(2), "big") % 246 if size is None else size)


def _share(block: bytes, percent: int) -> bool:
    chance = hashlib.sha256(b"share" + block).digest()[:4]
    return int.from_bytes(chance, "big") % 100 < percent


def _implicit(block: bytes) -> Answer:
    return CKR_OK, _random(block)


def _at_most(size: int) -> Callable[[bytes], Answer]:
    """Implicit rejection in a module that takes no longer keys."""
    return lambda b: (CKR_OK, _random(b)) if len(_random(b)) <= size else (_LENGTH, b"")


def _own(kind: str, code: int = _OTHER, percent: int = 100) -> Callable[[bytes], Answer]:
    return lambda b: (code if _kind(b) == kind and _share(b, percent) else _BAD, b"")


#: What a module without a leak does with a bad block.
GOOD: dict[str, Callable[[bytes], Answer]] = {
    "same code": lambda _b: (_BAD, b""),
    "a code at random": lambda _b: (_DRAWN.choice(_OTHERS), b""),
    "implicit": _implicit,
    "implicit, at most 192 bytes": _at_most(192),
    "implicit, at most 128 bytes": _at_most(128),
    "implicit, at most 64 bytes": _at_most(64),
    "implicit, one length": lambda b: (CKR_OK, _random(b, 32)),
}

ORACLE, OPEN = "oracle", "accepted_invalid"
LEAKS: dict[str, tuple[str, Callable[[bytes], Answer]]] = {
    "code for no separator": (ORACLE, _own("no separator")),
    "code for no separator, one of two": (ORACLE, _own("no separator", percent=50)),
    "code for short padding": (ORACLE, _own("short")),
    "code for 00": (ORACLE, _own("00")),
    "many codes for 00 02": (
        ORACLE,
        lambda b: (_OTHERS[b[-1] % 4] if b[:2] == b"\x00\x02" else _BAD, b""),
    ),
    "implicit for no separator only": (
        ORACLE,
        lambda b: _implicit(b) if _kind(b) == "no separator" else (_BAD, b""),
    ),
    "implicit for short padding only": (
        ORACLE,
        lambda b: _implicit(b) if _kind(b) == "short" else (_BAD, b""),
    ),
    "implicit, short padding refused": (
        ORACLE,
        lambda b: (_BAD, b"") if _kind(b) == "short" else _implicit(b),
    ),
    "implicit, 00 02 often refused": (
        ORACLE,
        lambda b: (_OTHER, b"") if b[:2] == b"\x00\x02" and _share(b, 45) else _implicit(b),
    ),
    "implicit, one key for 00 02": (
        ORACLE,
        lambda b: (CKR_OK, bytes(32)) if b[:2] == b"\x00\x02" else (CKR_OK, _random(b, 32)),
    ),
    "implicit, empty key for 00 02": (
        ORACLE,
        lambda b: (CKR_OK, b"") if b[:2] == b"\x00\x02" else _implicit(b),
    ),
    "implicit, other length for 00 02": (
        ORACLE,
        lambda b: (CKR_OK, _random(b, 16 if b[:2] == b"\x00\x02" else 32)),
    ),
    "implicit, longer keys for 00 02": (
        ORACLE,
        lambda b: (CKR_OK, _random(b, b[-1] % 100 + (100 if b[:2] == b"\x00\x02" else 0))),
    ),
    "a constant key for each kind": (
        ORACLE,
        lambda b: (CKR_OK, bytes([b[:2] == b"\x00\x02"]) * 32),
    ),
    "implicit, last 7 bytes for 00 02": (
        ORACLE,
        lambda b: (CKR_OK, b[-7:]) if b[:2] == b"\x00\x02" else _implicit(b),
    ),
    "short padding is good": (
        OPEN,
        lambda b: (CKR_OK, _value(b)) if _kind(b) == "short" else (_BAD, b""),
    ),
    "no separator is good": (
        OPEN,
        lambda b: (CKR_OK, b[10:]) if _kind(b) == "no separator" else (_BAD, b""),
    ),
    "00 01 is good": (
        OPEN,
        lambda b: (CKR_OK, _value(b)) if b[:2] == b"\x00\x01" else (_BAD, b""),
    ),
}


class _Module:
    """Unwraps with a real RSA key; ``bad`` answers for a block with bad padding."""

    def __init__(self, bad: Callable[[bytes], Answer], **options: Any) -> None:
        self.bad = bad
        self.options = options
        self.calls = 0
        self.correct = 0
        self.objects: dict[int, tuple[bytes, bool]] = {}
        self.handles = 100
        self.templates: list[dict[int, bytes]] = []

    def C_UnwrapKey(self, _session: Any, *args: Any) -> int:
        _mech, key, wrapped, size, attrs, count, out = args
        assert key == 2
        self.calls += 1
        given = {
            int(attrs[i].type): ctypes.string_at(attrs[i].pValue, attrs[i].ulValueLen)
            for i in range(count)
        }
        self.templates.append(given)
        number = int.from_bytes(bytes(wrapped[:size]), "big")
        first, second = pow(number, _D_P, _P), pow(number, _D_Q, _Q)
        number = second + _Q * (_Q_INVERSE * (first - second) % _P)
        rv, value = self._answer(number.to_bytes(256, "big"), given)
        if rv == CKR_OK:
            self.handles += 1
            self.objects[self.handles] = value, given[int(CKA_SENSITIVE)] == b"\x01"
            out._obj.value = self.handles
        return rv

    def _answer(self, block: bytes, given: dict[int, bytes]) -> Answer:
        if _kind(block) != "good":
            return self.bad(block)
        self.correct += 1
        if self.correct in self.options.get("refuses", ()):
            return int(CKR_DEVICE_ERROR), b""
        if self.options.get("needs_length") and int(CKA_VALUE_LEN) not in given:
            return int(CKR_TEMPLATE_INCOMPLETE), b""
        if self.options.get("only_sensitive") and given[int(CKA_SENSITIVE)] != b"\x01":
            return int(CKR_TEMPLATE_INCONSISTENT), b""
        if wanted := self.options.get("only_type"):
            if int.from_bytes(given[int(CKA_KEY_TYPE)], "little") != wanted:
                return int(CKR_TEMPLATE_INCONSISTENT), b""
        return CKR_OK, self.options.get("key", _value(block))

    def C_DestroyObject(self, _session: Any, handle: Any) -> int:
        self.objects.pop(int(handle), None)
        return int(CKR_OK)


def _run(monkeypatch: pytest.MonkeyPatch, module: _Module) -> _Module:
    def read(_raw: Any, _session: Any, handle: int, attrs: list[Any]) -> dict[Any, Any]:
        value, sensitive = module.objects[handle]
        (name,) = attrs
        found = AttrReadResult()
        if name == CKA_VALUE_LEN:
            found[name] = len(value)
        elif not sensitive:
            found[name] = value
        elif module.options.get("read_raises"):
            raise CkrAssertionError("sensitive", int(CKR_ATTRIBUTE_SENSITIVE))
        else:
            leaked = len(value) if module.options.get("leaks_sensitive") else None
            found.refusals[int(name)] = AttrRefusal(int(CKR_ATTRIBUTE_SENSITIVE), leaked)
        return found

    monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", lambda *_args, **_options: (1, 2))
    monkeypatch.setattr(
        subject, "_read_rsa_public_numbers_or_xfail", lambda *_args, **_options: (_N, _E, 256)
    )
    monkeypatch.setattr(subject, "read_attributes", read)
    session: Any = SimpleNamespace(raw=module, sh=1, has_mechanism_flag=lambda *_args: True)
    try:
        subject.test_unwrap_does_not_tell_how_the_padding_is_bad(session)
    finally:
        assert not module.objects  # Every key that it made is gone again.
    return module


@pytest.mark.parametrize("name", list(GOOD))
def test_a_module_without_a_leak_passes(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    for _ in range(3):
        module = _run(monkeypatch, _Module(GOOD[name]))
        # 104 bad blocks, four of them twice, and two correct ones; or a second look too.
        assert module.calls in {110, 110 + 160, 110 + 320, 110 + 480}


@pytest.mark.parametrize("name", list(LEAKS))
def test_a_leak_fails(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    reason, bad = LEAKS[name]
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, _Module(bad))
    record = get_records()[-1]
    assert (record.outcome, record.reason, record.kind) == ("fail", reason, "crypto")
    assert (record.operation, record.mechanism) == ("C_UnwrapKey", "CKM_RSA_PKCS")


@pytest.mark.parametrize(
    "options",
    [
        {"only_sensitive": True},
        {"only_type": int(CKK_AES)},
        {"needs_length": True},
        {"refuses": range(99)},
    ],
    ids=["sensitive keys only", "AES keys only", "only with a length", "no correct block"],
)
def test_a_leak_is_seen_although_the_first_template_is_refused(
    monkeypatch: pytest.MonkeyPatch, options: dict[str, Any]
) -> None:
    with pytest.raises(pytest.fail.Exception, match="an attacker can recover"):
        _run(monkeypatch, _Module(_own("no separator"), **options))
    if "refuses" not in options:
        _run(monkeypatch, _Module(GOOD["same code"], **options))


def test_the_keys_of_a_sensitive_template_are_compared_by_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad = LEAKS["implicit, other length for 00 02"][1]
    with pytest.raises(pytest.fail.Exception, match="a key of 16 bytes"):
        _run(monkeypatch, _Module(bad, only_sensitive=True))


@pytest.mark.parametrize(
    ("bad", "options", "reason", "text"),
    [
        ("same code", {"refuses": range(99)}, "not_operational", "before the bad ones was refused"),
        ("same code", {"refuses": (2,)}, "not_operational", "after the bad ones was refused"),
        ("one key", {}, "honest_deviation", "often the same key"),
        ("new key each time", {}, "honest_deviation", "when the same block came again"),
    ],
)
def test_what_is_no_leak_but_not_in_order_is_recorded(
    monkeypatch: pytest.MonkeyPatch, bad: str, options: dict[str, Any], reason: str, text: str
) -> None:
    others: dict[str, Callable[[bytes], Answer]] = {
        "one key": lambda _b: (CKR_OK, bytes(16)),
        "new key each time": lambda _b: (CKR_OK, _DRAWN.token_bytes(32)),
    }
    with pytest.raises(pytest.xfail.Exception, match=text):
        _run(monkeypatch, _Module((GOOD | others)[bad], **options))
    assert get_records()[-1].reason == reason


@pytest.mark.parametrize(
    ("module", "reason", "kind"),
    [
        (_Module(GOOD["same code"], key=bytes(31)), "wrong_result", "crypto"),
        (_Module(lambda _b: (0x7777, b"")), "self_contradiction", "metadata"),
    ],
    ids=["wrong key", "undefined code"],
)
def test_a_wrong_answer_fails(
    monkeypatch: pytest.MonkeyPatch, module: _Module, reason: str, kind: str
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, module)
    record = get_records()[-1]
    assert (record.reason, record.kind) == (reason, kind)


def test_a_vendor_code_is_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, _Module(lambda _b: (0x80000001, b"")))


def test_one_odd_code_is_no_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bytes] = []

    def bad(block: bytes) -> Answer:
        seen.append(block)
        return int(CKR_FUNCTION_FAILED) if len(seen) == 2 else _BAD, b""

    _run(monkeypatch, _Module(bad))


def test_the_first_template_has_no_length_and_a_readable_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With a length, a module refuses a correct block for a reason that is no leak."""
    module = _run(monkeypatch, _Module(GOOD["same code"]))
    names = {CKA_CLASS, CKA_KEY_TYPE, CKA_TOKEN, CKA_SENSITIVE, CKA_EXTRACTABLE}
    for given in module.templates:
        assert set(given) == {int(name) for name in names}
        assert given[int(CKA_SENSITIVE)] == b"\x00" and given[int(CKA_EXTRACTABLE)] == b"\x01"


def test_the_blocks_are_what_their_names_say() -> None:
    kinds = {
        subject._NO_PREFIX: "none",
        subject._PREFIX: "no separator",
        subject._SHORT: "short",
        subject._ZERO: "00",
    }
    for category, (_count, make) in subject._BAD_BLOCKS.items():
        blocks = [make(_N, 256) for _ in range(200)]
        assert {_kind(block) for block in blocks} == {kinds[category]}
        assert {len(block) for block in blocks} == {256}
        assert all(int.from_bytes(block, "big") < _N for block in blocks)
    short = [subject._short(256) for _ in range(200)]
    assert {block.index(b"\x00", 2) - 2 for block in short} == set(range(8))
    assert {_zero[1] for _zero in (subject._zero(256) for _ in range(200))} > {1}


def test_chance_is_the_exact_test_of_fisher() -> None:
    # The tea of Fisher: 4 of 4 and 3 of 4 right.
    assert chance(4, 4, 0, 4) == pytest.approx(1 / 70)
    assert chance(3, 4, 1, 4) == pytest.approx(17 / 70)
    assert chance(0, 40, 5, 40) == 1


def _odds_of_a_false_alarm(size: int, limit: float, rates: tuple[float, ...]) -> list[float]:
    """How often two groups that say "yes" equally often are told apart, at most.

    Not drawn but added up over every pair of counts, so the result is the same in each run.
    """

    def group(ones: int) -> list[frozenset[str]]:
        return [frozenset({"yes"})] * ones + [frozenset({"no"})] * (size - ones)

    counts = range(size + 1)
    groups = [group(ones) for ones in counts]
    weights = [[comb(size, k) * p**k * (1 - p) ** (size - k) for k in counts] for p in rates]
    odds = [0.0] * len(rates)
    for one in counts:
        for other in counts:
            shares = [weight[one] * weight[other] for weight in weights]
            # A pair that hardly ever happens is not looked at and counts as told apart.
            if max(shares) < 1e-9 or tells_apart(groups[one], groups[other], limit):
                odds = [total + share for total, share in zip(odds, shares, strict=True)]
    return odds


@pytest.mark.parametrize(
    ("size", "limit"), [(40, subject._SUSPICIOUS), (subject._SECOND_LOOK, PROVEN)]
)
def test_groups_that_are_alike_are_rarely_told_apart(size: int, limit: float) -> None:
    # Each group can be the one with more, so there are two chances to be below the limit.
    odds = _odds_of_a_false_alarm(size, limit, (0.05, 0.1, 0.3, 0.5))
    assert max(odds) <= 2 * limit, odds


def _answers(category: str, count: int, odd: int = 0, code: int = _OTHER) -> list[Any]:
    """Answers for blocks of one kind; ``odd`` of them have another code."""
    make = subject._BAD_BLOCKS[category][1]
    return [
        subject._Sample(category, make(_N, 256), subject._Attempt(code if i < odd else _BAD))
        for i in range(count)
    ]


def _looks(first: int, second: int, code: int = _OTHER) -> int:
    """So many of 40 and then of 80 blocks get another code. How many new ones were asked?"""
    kinds = ((subject._PREFIX, first), (subject._SHORT, 0), (subject._ZERO, 0))
    samples = _answers(subject._NO_PREFIX, 40)
    for kind, odd in kinds:
        samples += _answers(kind, 40, odd)
    new = {
        subject._PREFIX: _answers(subject._PREFIX, 80, second, code),
        subject._NO_PREFIX: _answers(subject._NO_PREFIX, 80),
    }
    return len(subject._look_alike_or_fail(samples, lambda kind: new[kind].pop()))


@pytest.mark.parametrize("code", [_OTHER, _LENGTH])
def test_new_blocks_decide_after_a_suspicious_first_look(code: int) -> None:
    """A difference in the first look alone is no proof, however large it is."""
    assert _looks(6, 80) == 0
    assert _looks(7, 0) == 160
    assert _looks(40, 12, code) == 160
    with pytest.raises(pytest.fail.Exception, match="for (13|67) of 80 blocks"):
        _looks(7, 13, code)


def test_a_module_that_changes_over_time_is_no_oracle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every kind of block sees the change, in the first look and in the second one."""
    for change in (30, 60):
        module = _Module(lambda _b: (_OTHER if module.calls > change else _BAD, b""))  # noqa: B023
        _run(monkeypatch, module)
    asked: list[str] = []

    def one(kind: str) -> Any:
        asked.append(kind)
        return _answers(kind, 1, odd=int(len(asked) > 80))[0]

    samples = _answers(subject._NO_PREFIX, 40) + _answers(subject._PREFIX, 40, 40)
    assert len(subject._look_alike_or_fail(samples, one)) == 160
    assert sorted(asked) == [subject._PREFIX] * 80 + [subject._NO_PREFIX] * 80


def test_a_module_that_answers_in_turns_is_no_oracle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two servers behind one module, for example, each with its own code."""
    module = _Module(lambda _b: (_OTHER if module.calls % 2 else _BAD, b""))
    for _ in range(3):
        _run(monkeypatch, module)
    calls = iter(range(160))

    def one(kind: str) -> Any:
        return _answers(kind, 1, odd=next(calls) % 2)[0]

    samples = _answers(subject._NO_PREFIX, 40) + _answers(subject._PREFIX, 40, 40)
    assert len(subject._look_alike_or_fail(samples, one)) == 160


def test_unreadable_keys_do_not_hide_another_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def bad(_block: bytes) -> Answer:
        return CKR_OK, _DRAWN.token_bytes(1 + _DRAWN.randbelow(200))

    with pytest.raises(pytest.xfail.Exception, match="when the same block came again"):
        _run(monkeypatch, _Module(bad, only_sensitive=True))


def test_an_exposed_key_in_the_second_look_fails() -> None:
    def one(kind: str) -> Any:
        block = subject._BAD_BLOCKS[kind][1](_N, 256)
        return subject._Sample(kind, block, subject._Attempt(CKR_OK, block[-16:], 16))

    samples = _answers(subject._NO_PREFIX, 40) + _answers(subject._PREFIX, 40, 40)
    with pytest.raises(pytest.fail.Exception, match="a part of that block"):
        subject._look_alike_or_fail(samples, one)


@pytest.mark.parametrize("read_raises", [False, True])
def test_a_key_that_cannot_be_read_is_noted(
    monkeypatch: pytest.MonkeyPatch, read_raises: bool
) -> None:
    """Implicit rejection with sensitive keys is in order; only the check is incomplete."""
    notes: list[str] = []
    monkeypatch.setattr(subject, "note", lambda text, _level: notes.append(text))
    before = len(get_records())
    _run(monkeypatch, _Module(GOOD["implicit"], only_sensitive=True, read_raises=read_raises))
    assert len(get_records()) == before
    assert len(notes) == 1 and "was not checked that it is no part" in notes[0]


def test_a_refused_value_that_is_given_all_the_same_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    before = len(get_records())
    _run(monkeypatch, _Module(GOOD["same code"], only_sensitive=True, leaks_sensitive=True))
    records = get_records()[before:]
    # The two correct blocks gave a key.
    assert [(r.outcome, r.reason, r.operation) for r in records] == [
        ("fail", "self_contradiction", "C_GetAttributeValue")
    ] * 2


def test_every_run_of_this_file_gets_the_same_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    """One module in 4096 gets no block of a kind that half of the draws make."""

    def blocks() -> list[bytes]:
        _DRAWN.seed(0)
        seen: list[bytes] = []

        def note(block: bytes) -> Answer:
            seen.append(block)
            return _BAD, b""

        _run(monkeypatch, _Module(note))
        return seen

    assert blocks() == blocks()
