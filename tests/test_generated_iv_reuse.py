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
from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ever_accepted
from pkcs11_check.testcases import _generated_iv as giv
from pkcs11_check.testcases import test_mech_message as message_tests

KEY = bytes(range(32))
CASES = pytest.mark.parametrize("case", [giv.GCM, giv.CCM], ids=lambda case: case.name)


@pytest.fixture(autouse=True)
def _clear_classifications() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    before = set(ever_accepted)
    yield
    C.clear()
    compliance.clear_notes()
    ever_accepted.clear()
    ever_accepted.update(before)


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
    assert module.calls.count("encrypt") == (3 if fixed else 4)
    assert module.calls.count("init") == (2 if fixed else 3)


COUNTERS = pytest.mark.parametrize(
    "generator", [ck.CKG_GENERATE_COUNTER, ck.CKG_GENERATE_COUNTER_XOR], ids=str
)
FIXED = pytest.mark.parametrize("fixed", [False, True], ids=["free", "fixed"])


@CASES
@FIXED
@COUNTERS
def test_a_counter_generator_that_restarts_at_init_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, generator: ck.CKG, fixed: bool
) -> None:
    """ "The initial IV counter is zero" can be read as: in every message operation."""
    outcome, records = run(monkeypatch, RestartsAtInit(case), generator, fixed=fixed)
    assert outcome == "xfail"
    (record,) = records
    assert record.reason == "honest_deviation"
    assert "after a new C_MessageEncryptInit in the same session" in record.label
    assert record.summary is not None
    for part in ("6.13.7", "6.13.2", "read both ways", "new fixed bits", "start value", "new key"):
        assert part in record.summary
    assert record.detail is not None
    assert len(record.detail["repeated_tag"]) == 32


@CASES
@FIXED
@pytest.mark.parametrize("generator", [ck.CKG_GENERATE, ck.CKG_GENERATE_RANDOM], ids=str)
def test_other_generators_that_restart_at_init_fail(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, generator: ck.CKG, fixed: bool
) -> None:
    outcome, records = run(monkeypatch, RestartsAtInit(case), generator, fixed=fixed)
    assert outcome == "fail"
    assert [r.reason for r in records] == ["wrong_result"]


class RepeatsInOperation(RestartsAtInit):
    def count(self, session: int) -> int:
        return super().count(session) // 2


class RestartsAndReportsAnother(RestartsAtInit):
    def reported_iv(self, given: bytes, used: bytes) -> bytes:
        return used[:-1] + bytes([used[-1] ^ 0x80])


class RestartsWithoutTag(RestartsAtInit):
    def C_EncryptMessage(self, session: int, param: Any, *rest: Any) -> int:  # noqa: N802
        rv = super().C_EncryptMessage(session, param, *rest)
        ctypes.memset(self._fields(param)[4], 0, 16)
        return rv


class RestartsAndLosesFixedBits(RestartsAtInit):
    def used_iv(self, session: int, given: bytes, fixed: int, generator: int) -> bytes:
        return self.count(session).to_bytes(12, "big")


@CASES
@COUNTERS
@pytest.mark.parametrize(
    ("kind", "what"),
    [
        (RepeatsInOperation, "within one operation"),
        (RestartsAndReportsAnother, "is not the one"),
        (RestartsWithoutTag, "the tag in"),
        (RestartsAndLosesFixedBits, "first 32 bits"),
    ],
)
def test_a_restarting_counter_hides_no_stronger_fault(
    monkeypatch: pytest.MonkeyPatch,
    case: giv.AeadCase,
    generator: ck.CKG,
    kind: type[Module],
    what: str,
) -> None:
    outcome, records = run(monkeypatch, kind(case), generator, fixed=True)
    assert outcome == "fail"
    assert any(what in r.label and r.outcome == "fail" for r in records)
    assert any("after a new C_MessageEncryptInit" in r.label for r in records)


class TakesLastValueAgain(Module):
    """Operation 1 uses 0 and 1, operation 2 starts with 1: the counter did not start again."""

    def init_rv(self, session: int, generator: int, fixed: int) -> int:
        last = max(next(self.total) - 1, 0)
        self.total = itertools.count(last)
        return 0


@CASES
@FIXED
@COUNTERS
def test_a_counter_that_takes_its_last_value_again_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, generator: ck.CKG, fixed: bool
) -> None:
    """The check itself sees the difference: its first operation has two messages."""
    outcome, records = run(monkeypatch, TakesLastValueAgain(case), generator, fixed=fixed)
    assert outcome == "fail"
    (record,) = records
    assert record.reason == "wrong_result"
    assert "after a new C_MessageEncryptInit in the same session" in record.label
    detail = record.detail
    assert detail is not None
    assert detail["reported_ivs"][1] == detail["reported_ivs"][2]


RESTART, REPEAT = "honest_deviation", "wrong_result"


@CASES
@COUNTERS
@pytest.mark.parametrize(
    ("operations", "reasons"),
    [
        ([[0, 1], [2, 3]], []),
        ([[0, 1], [0]], [RESTART]),
        ([[0, 1], [0, 1]], [RESTART]),
        ([[0, 1], [0, 1, 2]], [RESTART]),
        ([[0, 1], [1]], [REPEAT]),
        ([[0, 1], [1, 2]], [REPEAT]),
        ([[0, 1], [1, 0]], [REPEAT]),
        ([[0, 1], [2, 1]], [REPEAT]),
        ([[0, 1], [0, 0]], [RESTART, REPEAT]),
        ([[0, 1], [0], [1]], [RESTART, REPEAT]),
        ([[0, 1], [1], [0]], [REPEAT, RESTART]),
    ],
    ids=str,
)
def test_only_a_counter_that_starts_from_the_beginning_is_excused(
    case: giv.AeadCase, generator: ck.CKG, operations: list[list[int]], reasons: list[str]
) -> None:
    messages = [
        giv.Message(1, number, iv := value.to_bytes(12, "big"), iv + b"t" * giv.TAG_LEN)
        for number, values in enumerate(operations, 1)
        for value in values
    ]
    records = giv.judge(case, generator, messages, key_value=None)
    assert [r.reason for r in records] == reasons


@pytest.mark.parametrize("rv", [int(ck.CKR_DEVICE_ERROR), 0x12345])
def test_a_restarting_counter_hides_no_later_device_error(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    module = RestartsAtInit(giv.GCM)
    module.init_rv = lambda session, *_args: rv if session == 2 else 0  # type: ignore[method-assign]
    with pytest.raises(AssertionError):
        run(monkeypatch, module, ck.CKG_GENERATE_COUNTER)


def test_a_restarting_counter_in_the_only_session_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.raw.rv import CkrAssertionError

    def refuse(*_args: Any) -> int:
        raise CkrAssertionError("no second session", int(ck.CKR_SESSION_COUNT))

    module = RestartsAtInit(giv.GCM)
    outcome, _ = run(monkeypatch, module, ck.CKG_GENERATE_COUNTER, open_session=refuse)
    assert outcome == "xfail"


@CASES
def test_a_generator_that_restarts_at_init_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    outcome, records = run(monkeypatch, RestartsAtInit(case))
    assert outcome == "fail"
    assert [r.reason for r in records] == ["wrong_result"]
    assert "after a new C_MessageEncryptInit in the same session" in records[0].label
    detail = records[0].detail
    assert detail is not None
    assert detail["reported_ivs"] == ["00" * 12, "00" * 11 + "01", "00" * 12, "00" * 12]
    assert len(detail["repeated_ciphertext"]) == 2 * len(giv.PLAINTEXT)
    assert len(detail["repeated_tag"]) == 32


@CASES
def test_a_counter_per_session_is_noted_and_no_violation(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    """PKCS#11 promises a unique IV "for a given session" only; NIST asks for more."""
    module = RestartsInSession(case)
    assert run(monkeypatch, module, ck.CKG_GENERATE_COUNTER) == ("pass", [])
    (note,) = compliance.get_notes()
    assert note.level is compliance.ComplianceLevel.NOT_RECOMMENDED
    assert "in a second session" in note.description
    assert note.reference.startswith("NIST SP 800-38D" if case is giv.GCM else "NIST SP 800-38C")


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
        (ck.CKG_GENERATE, False, ck.CKR_FUNCTION_NOT_SUPPORTED, "xfail"),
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


# --- the key of the check: imported, or else generated, readable or not ---


class _KeyModule:
    """Refuses imports with ``import_rv``; generates readable keys only if ``readable``."""

    def __init__(self, import_rv: int, *, readable: bool) -> None:
        self.import_rv, self.readable = import_rv, readable
        self.asked: list[bool] = []
        self.destroyed: list[int] = []

    def C_CreateObject(self, _sh: int, _t: Any, _n: int, key: Any) -> int:  # noqa: N802
        ctypes.cast(key, ctypes.POINTER(ck.CK_OBJECT_HANDLE))[0] = 5
        return self.import_rv

    def C_GenerateKey(self, _sh: int, _m: Any, attrs: Any, n: int, key: Any) -> int:  # noqa: N802
        entries = ctypes.cast(attrs, ctypes.POINTER(ck.CK_ATTRIBUTE))
        wants_value = any(int(entries[i].type) == ck.CKA_SENSITIVE for i in range(n))
        self.asked.append(wants_value)
        if wants_value and not self.readable:
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        ctypes.cast(key, ctypes.POINTER(ck.CK_OBJECT_HANDLE))[0] = 6
        return 0

    def C_DestroyObject(self, _sh: int, key: int) -> int:  # noqa: N802
        self.destroyed.append(int(key))
        return 0


def _make_key(monkeypatch: pytest.MonkeyPatch, module: _KeyModule) -> tuple[int, bytes | None]:
    from pkcs11_check.testcases import _generated_key

    def told(_raw: Any, _sh: int, _key: int, attribute: int) -> Any:
        return KEY if attribute == ck.CKA_VALUE and module.asked[-1] else None

    monkeypatch.setattr(_generated_key, "told_attribute", told)
    rs: Any = SimpleNamespace(
        raw=module, sh=1, refused_imports={}, has_mechanism=lambda _name: True
    )
    return giv.make_key(rs, giv.GCM)


def test_the_key_is_imported_where_the_module_takes_it(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _KeyModule(0, readable=True)
    assert _make_key(monkeypatch, module) == (5, giv.KEY_VALUE)
    assert module.asked == []


@pytest.mark.parametrize("rv", [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_FUNCTION_NOT_SUPPORTED])
@pytest.mark.parametrize("readable", [True, False])
def test_a_module_without_import_gets_a_generated_key(
    monkeypatch: pytest.MonkeyPatch, rv: int, readable: bool
) -> None:
    """Also a token that has only sensitive keys is checked: the outputs still show a repeat."""
    module = _KeyModule(int(rv), readable=readable)
    assert _make_key(monkeypatch, module) == (6, KEY if readable else None)
    assert module.asked == ([True] if readable else [True, False])


def test_a_broken_import_is_not_routed_around(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _KeyModule(int(ck.CKR_DEVICE_ERROR), readable=True)
    with pytest.raises(AssertionError):
        _make_key(monkeypatch, module)
    assert module.asked == []


@CASES
def test_a_reported_iv_that_could_not_be_checked_is_said(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    module = Module(case)
    module.key_visible = False
    assert run(monkeypatch, module) == ("pass", [])
    (note,) = compliance.get_notes()
    assert f"{case.iv_field} was not checked" in note.description


# --- a wrong output is named by its own name ---


@CASES
@pytest.mark.parametrize("key_visible", [True, False])
def test_a_tag_that_was_never_written_is_no_wrong_iv(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, key_visible: bool
) -> None:
    class NoTag(Module):
        def C_EncryptMessage(self, session: int, param: Any, *rest: Any) -> int:  # noqa: N802
            rv = super().C_EncryptMessage(session, param, *rest)
            ctypes.memset(self._fields(param)[4], 0, 16)
            return rv

    module = NoTag(case)
    module.key_visible = key_visible
    outcome, records = run(monkeypatch, module)
    assert outcome == "fail"
    (record,) = records
    assert f"the tag in {case.tag_field} is wrong" in record.label


@CASES
def test_a_wrong_ciphertext_is_no_wrong_iv(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    class Truncates(Module):
        def C_EncryptMessage(self, *args: Any) -> int:  # noqa: N802
            rv = super().C_EncryptMessage(*args)
            args[8]._obj.value -= 1
            return rv

    outcome, records = run(monkeypatch, Truncates(case))
    assert outcome == "fail"
    (record,) = records
    assert "the ciphertext is wrong" in record.label


@CASES
def test_a_counter_that_restarts_only_with_fixed_bits_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    class RestartsWithFixedBits(Module):
        def init_rv(self, session: int, generator: int, fixed: int) -> int:
            if fixed:
                self.total = itertools.count()
            return 0

    assert run(monkeypatch, RestartsWithFixedBits(case)) == ("pass", [])
    outcome, records = run(monkeypatch, RestartsWithFixedBits(case), fixed=True)
    assert outcome == "fail"
    (record,) = records
    assert "after a new C_MessageEncryptInit in the same session" in record.label
