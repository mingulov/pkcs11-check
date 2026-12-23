"""Scripted modules for the generated-IV checks: which generators are blamed, and for what."""

from __future__ import annotations

import ctypes
import itertools
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _generated_iv as giv
from pkcs11_check.testcases import test_mech_message as message_tests

KEY = bytes(range(32))
CASES = pytest.mark.parametrize("case", [giv.GCM, giv.CCM], ids=lambda case: case.name)


@pytest.fixture(autouse=True)
def _clear_classifications() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class Module:
    """A module that encrypts correctly; the subclasses decide about the IV."""

    #: When the counter starts again: "never", "session" (a new one) or "init".
    restart = "never"
    key_visible = True
    key = KEY

    def __init__(self, case: giv.AeadCase) -> None:
        self.case = case
        self.calls: list[str] = []
        self.counters: dict[int, int] = {}
        self.total = itertools.count()
        self.active: set[int] = set()

    def count(self, session: int) -> int:
        if self.restart == "never":
            return next(self.total)
        value = self.counters.get(session, 0)
        self.counters[session] = value + 1
        return value

    def used_iv(self, session: int, given: bytes, fixed: int, generator: int) -> bytes:
        free = 96 - fixed
        value = int.from_bytes(given, "big")
        counter = self.count(session)
        if generator == ck.CKG_GENERATE_COUNTER_XOR:
            return (value ^ counter).to_bytes(12, "big")
        return ((value >> free << free) | counter).to_bytes(12, "big")

    def reported_iv(self, given: bytes, used: bytes) -> bytes:
        return used

    def init_rv(self, session: int, generator: int, fixed: int) -> int:
        return 0

    # The C functions

    def C_MessageEncryptInit(self, session: int, mech: Any, key: int) -> int:  # noqa: N802
        self.calls.append("init")
        fields = self._fields(mech._obj.pParameter)
        rv = self.init_rv(session, fields[3], fields[2])
        if rv == 0:
            assert session not in self.active
            self.active.add(session)
            if self.restart == "init":
                self.counters[session] = 0
        return rv

    def _fields(self, pointer: Any) -> tuple[Any, int, int, int, Any]:
        if self.case is giv.GCM:
            p = ctypes.cast(pointer, ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS)).contents
            return p.pIv, p.ulIvLen, p.ulIvFixedBits, p.ivGenerator, p.pTag
        n = ctypes.cast(pointer, ctypes.POINTER(ck.CK_CCM_MESSAGE_PARAMS)).contents
        assert n.ulDataLen == len(giv.PLAINTEXT)
        return n.pNonce, n.ulNonceLen, n.ulNonceFixedBits, n.nonceGenerator, n.pMAC

    def C_EncryptMessage(  # noqa: N802
        self,
        session: int,
        param: Any,
        param_len: int,
        aad: Any,
        aad_len: int,
        data: Any,
        data_len: int,
        out: Any,
        out_len: Any,
    ) -> int:
        self.calls.append("encrypt")
        assert session in self.active
        iv_ptr, iv_len, fixed, generator, tag_ptr = self._fields(param)
        given = ctypes.string_at(iv_ptr, iv_len)
        assert any(given), "the IV buffer must hold a pattern"
        used = self.used_iv(session, given, fixed, generator)
        cipher = AESGCM(self.key) if self.case is giv.GCM else AESCCM(self.key)
        sealed = cipher.encrypt(used, bytes(data)[:data_len], bytes(aad)[:aad_len])
        ctypes.memmove(out, sealed[:-16], data_len)
        out_len._obj.value = data_len
        ctypes.memmove(tag_ptr, sealed[-16:], 16)
        ctypes.memmove(iv_ptr, self.reported_iv(given, used), iv_len)
        return 0

    def C_MessageEncryptFinal(self, session: int) -> int:  # noqa: N802
        self.calls.append("final")
        self.active.remove(session)
        return 0

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self.calls.append("close")
        return 0


class RestartsAtInit(Module):
    restart = "init"


class RestartsInSession(Module):
    restart = "session"


class NeverWritten(Module):
    def reported_iv(self, given: bytes, used: bytes) -> bytes:
        return given


class ReportsAnother(Module):
    def reported_iv(self, given: bytes, used: bytes) -> bytes:
        return used[:-1] + bytes([used[-1] ^ 0x80])


class IgnoresGenerator(Module):
    """Takes the caller's IV as it is, and so reports the one that it used."""

    def used_iv(self, session: int, given: bytes, fixed: int, generator: int) -> bytes:
        return given


class LosesFixedBits(Module):
    def used_iv(self, session: int, given: bytes, fixed: int, generator: int) -> bytes:
        return self.count(session).to_bytes(12, "big")


class Random(Module):
    """Stands for a random generator: distinct values without an order."""

    def used_iv(self, session: int, given: bytes, fixed: int, generator: int) -> bytes:
        free = 96 - fixed
        value = (self.count(session) + 1) * 0x9E3779B97F4A7C15F39CC060 % (1 << free)
        return ((int.from_bytes(given, "big") >> free << free) | value).to_bytes(12, "big")


def run(
    monkeypatch: pytest.MonkeyPatch,
    module: Module,
    generator: ck.CKG = ck.CKG_GENERATE,
    *,
    fixed: bool = False,
    open_session: Callable[..., int] = lambda *_args: 2,
) -> tuple[str, list[C.Classification]]:
    """Run one of the two tests and return its outcome and records."""
    monkeypatch.setattr(giv, "open_session", open_session)
    value = KEY if module.key_visible else None
    monkeypatch.setattr(giv, "make_key", lambda _rs, _case: (7, value))
    monkeypatch.setattr(message_tests, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(message_tests, "_require_message_functions", lambda *_args: None)
    rs: Any = SimpleNamespace(
        raw=module,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, _flag: True,
    )
    tests = message_tests.TestMessageEncrypt()
    test = (
        tests.test_generated_iv_keeps_the_fixed_bits
        if fixed
        else tests.test_generated_iv_is_never_used_twice
    )
    try:
        test(rs, module.case, generator)
    except pytest.xfail.Exception:  # a subclass of the fail outcome
        outcome = "xfail"
    except pytest.fail.Exception:
        outcome = "fail"
    except pytest.skip.Exception:
        outcome = "skip"
    else:
        outcome = "pass"
    assert not module.active, "an operation stayed open"
    return outcome, C.get_records()


@CASES
@pytest.mark.parametrize("generator", message_tests._GENERATORS, ids=str)
@pytest.mark.parametrize("fixed", [False, True], ids=["free", "fixed"])
@pytest.mark.parametrize("kind", [Module, Random])
def test_correct_generators_pass(
    monkeypatch: pytest.MonkeyPatch,
    case: giv.AeadCase,
    generator: ck.CKG,
    fixed: bool,
    kind: type[Module],
) -> None:
    """A counter that starts at zero and goes on is right, and so is a random generator."""
    module = kind(case)
    assert run(monkeypatch, module, generator, fixed=fixed) == ("pass", [])
    assert module.calls.count("encrypt") == (2 if fixed else 4)
    assert module.calls.count("init") == (1 if fixed else 3)


@CASES
def test_a_counter_that_restarts_at_init_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    outcome, records = run(monkeypatch, RestartsAtInit(case))
    assert outcome == "fail"
    assert [r.reason for r in records] == ["wrong_result", "honest_deviation"]
    assert "after a new C_MessageEncryptInit in the same session" in records[0].label
    assert "in a second session" in records[1].label
    detail = records[0].detail
    assert detail is not None
    assert detail["reported_ivs"] == ["00" * 12, "00" * 11 + "01", "00" * 12, "00" * 12]
    assert len(detail["repeated_ciphertext"]) == 2 * len(giv.PLAINTEXT)
    assert len(detail["repeated_tag"]) == 32


@CASES
def test_a_counter_per_session_is_a_noted_deviation(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    """The standard promises a unique IV "for a given session" only."""
    outcome, records = run(monkeypatch, RestartsInSession(case), ck.CKG_GENERATE_COUNTER)
    assert (outcome, [r.reason for r in records]) == ("xfail", ["honest_deviation"])
    assert "in a second session" in records[0].label


@CASES
def test_a_module_that_uses_the_callers_iv_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    outcome, records = run(monkeypatch, IgnoresGenerator(case))
    assert outcome == "fail"
    assert "within one operation" in records[0].label


@CASES
@pytest.mark.parametrize("key_visible", [True, False])
def test_an_iv_that_was_never_written_is_named_so(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, key_visible: bool
) -> None:
    module = NeverWritten(case)
    module.key_visible = key_visible
    outcome, records = run(monkeypatch, module)
    assert outcome == "fail"
    (record,) = records
    assert f"did not write the generated IV to {case.iv_field}" in record.label


@CASES
def test_a_reported_iv_that_was_not_used_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    outcome, records = run(monkeypatch, ReportsAnother(case))
    assert outcome == "fail"
    (record,) = records
    assert "is not the one the message was encrypted with" in record.label


def test_reuse_is_found_behind_a_changing_reported_iv(monkeypatch: pytest.MonkeyPatch) -> None:
    class Hides(IgnoresGenerator):
        def reported_iv(self, given: bytes, used: bytes) -> bytes:
            return next(self.total).to_bytes(12, "big")

    outcome, records = run(monkeypatch, Hides(giv.GCM))
    assert outcome == "fail"
    assert "is not the one" in records[0].label
    assert "used again" in records[1].label


def test_reuse_is_found_when_the_key_value_stays_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    module = RestartsAtInit(giv.GCM)
    module.key_visible = False
    assert run(monkeypatch, module)[0] == "fail"


@CASES
def test_changed_fixed_bits_fail(monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase) -> None:
    outcome, records = run(monkeypatch, LosesFixedBits(case), fixed=True)
    assert outcome == "fail"
    (record,) = records
    assert "first 32 bits" in record.label


@pytest.mark.parametrize(
    ("generator", "fixed", "rv", "expected"),
    [
        (ck.CKG_GENERATE_COUNTER, False, ck.CKR_MECHANISM_PARAM_INVALID, "skip"),
        (ck.CKG_GENERATE, True, ck.CKR_MECHANISM_PARAM_INVALID, "skip"),
        (ck.CKG_GENERATE, False, ck.CKR_MECHANISM_PARAM_INVALID, "xfail"),
        (ck.CKG_GENERATE_RANDOM, False, ck.CKR_FUNCTION_FAILED, "xfail"),
        (ck.CKG_GENERATE, False, ck.CKR_FUNCTION_NOT_SUPPORTED, "skip"),
    ],
)
def test_clean_refusals(
    monkeypatch: pytest.MonkeyPatch, generator: ck.CKG, fixed: bool, rv: int, expected: str
) -> None:
    """Only CKG_GENERATE without fixed bits is something every module must offer."""
    module = Module(giv.GCM)
    module.init_rv = lambda *_args: int(rv)  # type: ignore[method-assign]
    assert run(monkeypatch, module, generator, fixed=fixed)[0] == expected


@pytest.mark.parametrize("rv", [int(ck.CKR_DEVICE_ERROR), 0x12345])
def test_device_errors_and_undefined_codes_are_no_clean_refusal(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    module = Module(giv.GCM)
    module.init_rv = lambda *_args: rv  # type: ignore[method-assign]
    with pytest.raises(AssertionError):
        run(monkeypatch, module, ck.CKG_GENERATE_COUNTER)


def test_an_operation_that_the_final_function_leaves_open_is_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FinalFails(Module):
        def C_MessageEncryptFinal(self, session: int) -> int:  # noqa: N802
            return int(ck.CKR_FUNCTION_FAILED)

        def C_SessionCancel(self, session: int, flags: int) -> int:  # noqa: N802
            assert flags == ck.CKF_MESSAGE_ENCRYPT
            self.active.remove(session)
            return 0

    module = FinalFails(giv.GCM)
    with pytest.raises(AssertionError):
        run(monkeypatch, module)
    assert not module.active


def test_reuse_is_reported_before_a_later_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    module = RestartsAtInit(giv.GCM)
    module.init_rv = lambda session, *_args: 0x70 if session == 2 else 0  # type: ignore[method-assign]
    outcome, records = run(monkeypatch, module)
    assert (outcome, len(records)) == ("fail", 1)
    assert module.calls[-1] == "close"


def test_a_module_with_one_session_is_judged_in_that_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.raw.rv import CkrAssertionError

    def refuse(*_args: Any) -> int:
        raise CkrAssertionError("no second session", int(ck.CKR_SESSION_COUNT))

    assert run(monkeypatch, Module(giv.GCM), open_session=refuse)[0] == "pass"
    C.clear()
    assert run(monkeypatch, RestartsAtInit(giv.GCM), open_session=refuse)[0] == "fail"


@CASES
@pytest.mark.parametrize(
    ("kind", "outcome"),
    [(Module, None), (NeverWritten, "did not write"), (ReportsAnother, "is not")],
)
def test_writeback_accepts_zero_and_names_a_wrong_iv(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, kind: type[Module], outcome: str | None
) -> None:
    """The first counter value is zero; only an IV that was not the used one is a fault."""
    from pkcs11_check.raw import recipes

    module = kind(case)
    tests = message_tests.TestMessageEncrypt()
    if case is giv.GCM:
        test = tests.test_message_encrypt_aes_gcm_generated_iv_writeback
    else:
        test = tests.test_message_encrypt_aes_ccm_generated_nonce_writeback
        module.key = bytes(range(16))
    flags = {"flags": int(ck.CKF_MESSAGE_ENCRYPT)}
    monkeypatch.setattr(recipes, "get_mechanism_info", lambda *_args: flags)
    monkeypatch.setattr(recipes, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(message_tests, "import_secret_key_negotiated", lambda *_a, **_k: 7)
    rs: Any = SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    if outcome is None:
        test(rs)
        assert C.get_records() == []
        return
    with pytest.raises(pytest.fail.Exception):
        test(rs)
    (record,) = C.get_records()
    assert outcome in record.label
