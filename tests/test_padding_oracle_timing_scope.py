"""Regression tests for the timing-measurement scope in the padding-oracle suite.

The two "timing sanity" tests compare how long a module takes to decrypt valid vs
invalid ciphertext, and report a >3x gap as a Lucky13-class oracle -- a CRITICAL
finding. They therefore must time the module's ``C_Decrypt`` and nothing else.

Timing the single-shot ``decrypt_single`` recipe instead charged the failure leg for
harness work: a rejected decrypt leaves the operation ACTIVE, the recipe's best-effort
``C_SessionCancel`` does nothing on a pre-v3.0 module that does not export it, and the
next ``C_DecryptInit`` then returns CKR_OPERATION_ACTIVE and pays a session-recovery
round trip. On SoftHSM2 2.5.0 that was ~130us of teardown against ~8us of decrypt --
a fabricated 12x "oracle" against a module whose real ratio is 1.5x, i.e. exactly the
false accusation against a conformant provider the project rules warn about.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DATA_INVALID,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_PIN_INCORRECT,
)
from pkcs11_check.testcases import _login_state
from pkcs11_check.testcases.security import test_crypto_weakness
from pkcs11_check.testcases.security import test_padding_oracle as subject
from pkcs11_check.testcases.security.test_padding_oracle import _timed_decrypt, _timing_ratio

_TEARDOWN_DELAY_S = 0.05


class _Clock:
    """Only the fake module takes time here, so a pause of the test process measures nothing."""

    now = 1000.0

    def sleep(self, seconds: float) -> None:
        self.now += seconds


_CLOCK = _Clock()


@pytest.fixture(autouse=True)
def _own_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subject.time, "perf_counter", lambda: _CLOCK.now)


class _FakeRaw:
    """Raw-module stub whose init/teardown are slow and whose C_Decrypt is fast.

    If the measurement window is scoped correctly, the reported time tracks
    ``decrypt_delay_s`` only, and the init/teardown cost never appears.
    """

    def __init__(self, *, rv: int, decrypt_delay_s: float = 0.0) -> None:
        self._rv = rv
        self._decrypt_delay_s = decrypt_delay_s
        self.calls: list[str] = []

    def C_DecryptInit(self, _session: int, _mech: Any, _key: int) -> int:  # noqa: N802
        self.calls.append("C_DecryptInit")
        _CLOCK.sleep(_TEARDOWN_DELAY_S)
        return int(CKR_OK)

    def C_Decrypt(  # noqa: N802
        self, _session: int, _in_buf: Any, _in_len: int, _out: Any, _out_len: Any
    ) -> int:
        self.calls.append("C_Decrypt")
        _CLOCK.sleep(self._decrypt_delay_s)
        return self._rv

    def C_DecryptFinal(self, _session: int, _out: Any, _out_len: Any) -> int:  # noqa: N802
        self.calls.append("C_DecryptFinal")
        _CLOCK.sleep(_TEARDOWN_DELAY_S)
        return int(CKR_OK)


def test_timed_decrypt_excludes_init_and_teardown_on_the_failure_path() -> None:
    """A rejecting decrypt must not be charged for the harness's cleanup call."""
    raw = _FakeRaw(rv=int(CKR_DATA_INVALID))
    elapsed, rv = _timed_decrypt(raw, 1, 2, 0x1085, b"\x00" * 32)

    assert rv == int(CKR_DATA_INVALID)
    # Teardown really did run (state must be cleaned up) ...
    assert "C_DecryptFinal" in raw.calls
    # ... but it is outside the measurement window, as is the slow init.
    assert elapsed == 0, f"measured {elapsed:.4f}s: init/teardown leaked into the timing window"


def test_timed_decrypt_measures_the_module_call_itself() -> None:
    """The window still covers C_Decrypt, so a genuinely slow module is visible."""
    raw = _FakeRaw(rv=int(CKR_OK), decrypt_delay_s=_TEARDOWN_DELAY_S * 2)
    elapsed, rv = _timed_decrypt(raw, 1, 2, 0x1085, b"\x00" * 32)

    assert rv == int(CKR_OK)
    assert elapsed == pytest.approx(_TEARDOWN_DELAY_S * 2)


def test_valid_and_invalid_legs_are_comparable_when_the_module_is_constant_time() -> None:
    """Equal module work -> ratio near 1, even though only one leg needs teardown.

    This is the end-to-end property the fix exists for: before it, the rejecting leg
    alone paid teardown and the ratio blew past the 3.0 CRITICAL threshold.
    """
    ok = _FakeRaw(rv=int(CKR_OK), decrypt_delay_s=0.002)
    bad = _FakeRaw(rv=int(CKR_DATA_INVALID), decrypt_delay_s=0.002)

    valid = [_timed_decrypt(ok, 1, 2, 0x1085, b"\x00" * 32)[0] for _ in range(5)]
    invalid = [_timed_decrypt(bad, 1, 2, 0x1085, b"\x00" * 32)[0] for _ in range(5)]

    # No oracle reported: either the gap is below the reporting floor (None) or the
    # ratio is under the threshold. Both mean "this module is not accused".
    ratio = _timing_ratio(valid, invalid)
    assert ratio is None or ratio < 3.0, (
        f"constant-time module reported as a {ratio:.1f}x timing oracle"
    )


def test_timing_ratio_guards_degenerate_inputs() -> None:
    assert _timing_ratio([], [1.0]) is None
    assert _timing_ratio([1.0], []) is None
    assert _timing_ratio([0.0], [1.0]) is None
    assert _timing_ratio([1.0, 3.0], [1.0]) == 2.0


def test_microsecond_gaps_are_not_reported_as_oracles() -> None:
    """2us vs 10us is a 5x ratio but only an 8us gap -- real SoftHSM2 2.7.0 numbers.

    Once the timing window covers the module call alone the means are microseconds, so
    a bare ratio test would accuse a conformant module over scheduler jitter.
    """
    assert _timing_ratio([0.000002] * 5, [0.000010] * 5) is None


def test_gross_timing_oracles_are_still_reported() -> None:
    """The documented target of these probes -- e.g. 5ms vs 100ms -- must still fire."""
    ratio = _timing_ratio([0.005] * 5, [0.100] * 5)
    assert ratio is not None
    assert ratio > 3.0


_MODULUS_BYTES = 256
_VALID = {"rsa": b"\x01" * _MODULUS_BYTES, "cbc": bytes(range(112))}


def _notes_of_a_timing_check(
    monkeypatch: pytest.MonkeyPatch, kind: str, seconds: Callable[[str, int, int], float]
) -> tuple[list[str], list[str]]:
    """Run the check with ``seconds(side, call of this side, call of all)`` as measured times.

    Returns its notes and the sides in the order of the calls.
    """
    order: list[str] = []
    generated: list[int] = []

    def timed(*args: Any, **_kwargs: Any) -> tuple[float, int]:
        ciphertext = args[4]
        if kind == "rsa":
            assert ciphertext[0] < 0x80, "a block above the modulus is refused without RSA"
        side = "valid" if ciphertext == _VALID[kind] else "invalid"
        order.append(side)
        rv = CKR_OK if side == "valid" else CKR_ENCRYPTED_DATA_INVALID
        return seconds(side, order.count(side) - 1, len(order) - 1), int(rv)

    def random_bytes(_raw: Any, _sh: int, count: int, **_kwargs: Any) -> tuple[bytes, bool]:
        generated.append(count)
        return b"\xff" * count, False

    for name, value in {
        "_timed_decrypt": timed,
        "input_random_bytes": random_bytes,
        "encrypt_single": lambda *_a, **_k: _VALID[kind],
        "skip_unless_mechanism_flag": lambda *_a, **_k: None,
        "gen_rsa_keypair_or_xfail": lambda *_a, **_k: (1, 2),
        "require_operational_aes_keygen": lambda *_a: None,
        "gen_aes_key_or_xfail": lambda *_a, **_k: 3,
        "destroy_quietly": lambda *_a: None,
    }.items():
        monkeypatch.setattr(subject, name, value)
    compliance.clear_notes()
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    checks = subject.TestTimingBasic()
    if kind == "rsa":
        checks.test_rsa_decrypt_timing_sanity(rs)
    else:
        checks.test_aes_cbc_pad_decrypt_timing_sanity(rs)
    notes = [note.description for note in compliance.get_notes()]
    compliance.clear_notes()
    assert generated == ([_MODULUS_BYTES] * 50 if kind == "rsa" else [16])
    return notes, order


@pytest.mark.parametrize("kind", ["rsa", "cbc"])
@pytest.mark.parametrize("paused", ["valid", "invalid"])
@pytest.mark.parametrize("call", [0, 20, 49])
def test_one_pause_of_a_second_is_no_difference(
    monkeypatch: pytest.MonkeyPatch, kind: str, paused: str, call: int
) -> None:
    notes, _ = _notes_of_a_timing_check(
        monkeypatch, kind, lambda side, own, _all: 1.002 if (side, own) == (paused, call) else 0.002
    )
    assert notes == []


@pytest.mark.parametrize("kind", ["rsa", "cbc"])
def test_a_machine_that_is_slow_for_half_of_the_time_is_no_difference(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    notes, _ = _notes_of_a_timing_check(
        monkeypatch, kind, lambda _side, _own, all_: 0.02 if all_ < 50 else 0.002
    )
    assert notes == []


@pytest.mark.parametrize("kind", ["rsa", "cbc"])
@pytest.mark.parametrize("slow", ["valid", "invalid"])
def test_a_gross_difference_is_noted_with_the_usual_times(
    monkeypatch: pytest.MonkeyPatch, kind: str, slow: str
) -> None:
    def seconds(side: str, own: int, _all: int) -> float:
        return 1.0 if own == 7 else 0.1 if side == slow else 0.005

    (text,), _ = _notes_of_a_timing_check(monkeypatch, kind, seconds)
    fast = "invalid" if slow == "valid" else "valid"
    assert "20.0x" in text
    assert f"{slow}=100.00ms" in text and f"{fast}=5.00ms" in text


@pytest.mark.parametrize("kind", ["rsa", "cbc"])
def test_valid_and_invalid_calls_take_turns(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    _, order = _notes_of_a_timing_check(monkeypatch, kind, lambda *_: 0.002)
    pairs = [tuple(order[i : i + 2]) for i in range(0, 100, 2)]
    assert len(order) == 100
    assert {frozenset(pair) for pair in pairs} == {frozenset({"valid", "invalid"})}
    # A module that refuses everything gets the same verdict in every run.
    assert pairs[0] == ("valid", "invalid")
    assert len(set(pairs)) == 2, "the order inside a pair must vary"


class _Logins:
    """A token whose logins take given times; ``slow`` is added to one of them."""

    refuses_after = 1000  # right PINs that it takes before it refuses them, too
    refusal = int(CKR_FUNCTION_FAILED)
    to_wrong_pins = int(CKR_PIN_INCORRECT)

    def __init__(self, right: float, wrong: float, slow: tuple[str, int] | None) -> None:
        self.seconds = {"right": right, "wrong": wrong}
        self.slow, self.order = slow, list[str]()
        self.now = 0.0

    def C_Login(self, _sh: int, _user: int, pin: Any, _length: int) -> int:  # noqa: N802
        kind = "right" if bytes(pin) == b"1234" else "wrong"
        self.now += self.seconds[kind]
        if (kind, self.order.count(kind)) == self.slow:
            self.now += 1.0
        self.order.append(kind)
        if kind == "right" and self.order.count(kind) > self.refuses_after:
            return self.refusal
        return int(CKR_OK) if kind == "right" else self.to_wrong_pins

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)


def _notes_of_the_pin_timing(monkeypatch: pytest.MonkeyPatch, raw: _Logins) -> list[str]:
    monkeypatch.setattr(test_crypto_weakness.time, "perf_counter_ns", lambda: round(raw.now * 1e9))
    monkeypatch.setattr(test_crypto_weakness, "guard_user_lockout", lambda *_a: None)
    monkeypatch.setattr(_login_state, "skip_at_pin_reader", lambda *_a: None)
    monkeypatch.setattr(_login_state, "logged_out", lambda *_a: nullcontext())
    config = SimpleNamespace(pin=SimpleNamespace(get_secret_value=lambda: "1234"))
    compliance.clear_notes()
    test_crypto_weakness.TestPinTimingSideChannel().test_pin_timing_side_channel(
        SimpleNamespace(raw=raw, sh=1), config
    )
    texts = [note.description for note in compliance.get_notes()]
    compliance.clear_notes()
    return texts


def test_the_wrong_pins_end_when_the_right_one_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a good login after each wrong PIN, the next ones could lock the token."""
    raw = _Logins(0.002, 0.002, None)
    raw.refuses_after = 3
    assert _notes_of_the_pin_timing(monkeypatch, raw) == []
    assert raw.order == ["right", "wrong"] * 3 + ["right"]


@pytest.mark.parametrize("code", [int(CKR_DEVICE_ERROR), 0x7FFFFFFF])
@pytest.mark.parametrize("kind", ["right", "wrong"])
def test_a_broken_token_does_not_pass_the_pin_timing(
    monkeypatch: pytest.MonkeyPatch, kind: str, code: int
) -> None:
    """The measurement can end early, and the error of the token is still an error."""
    raw = _Logins(0.002, 0.002, None)
    if kind == "right":
        raw.refuses_after, raw.refusal = 3, code
    else:
        raw.to_wrong_pins = code
    with pytest.raises(CkrAssertionError) as raised:
        _notes_of_the_pin_timing(monkeypatch, raw)
    assert (raised.value.rv, raised.value.operation) == (code, "C_Login")


@pytest.mark.parametrize(
    ("right", "wrong", "slow", "noted"),
    [
        (0.002, 0.002, None, False),
        (0.002, 0.002, ("right", 20), False),
        (0.002, 0.002, ("wrong", 20), False),
        (0.100, 0.005, ("wrong", 20), True),
        (0.005, 0.100, ("right", 20), True),
    ],
)
def test_pin_timing_with_one_pause(
    monkeypatch: pytest.MonkeyPatch,
    right: float,
    wrong: float,
    slow: tuple[str, int] | None,
    noted: bool,
) -> None:
    raw = _Logins(right, wrong, slow)
    texts = _notes_of_the_pin_timing(monkeypatch, raw)
    # A right PIN after each wrong one, or the token could lock.
    assert raw.order == ["right", "wrong"] * 50 + ["right"]
    assert len(texts) == noted
    if noted:
        assert f"{right * 1000:.2f}ms" in texts[0] and f"{wrong * 1000:.2f}ms" in texts[0]
