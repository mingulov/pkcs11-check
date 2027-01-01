"""Scripted modules for the message encryption tests: what is noticed, and who is not blamed."""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _generated_iv as giv
from pkcs11_check.testcases import _message_operation as operations
from pkcs11_check.testcases import test_message_encrypt_aead as tests

KEY = bytes(range(32))
CASES = pytest.mark.parametrize("case", [giv.GCM, giv.CCM], ids=lambda case: case.name)
WAYS = pytest.mark.parametrize("way", [tests.ENCRYPT, tests.DECRYPT], ids=lambda way: way.name)


@pytest.fixture(autouse=True)
def _clear() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    operations._ended.clear()
    yield
    C.clear()
    compliance.clear_notes()
    operations._ended.clear()


class Module:
    """A correct module. A subclass or a changed attribute gives it one fault."""

    multi_message = True
    key_visible = True
    #: Keep the plaintext of a message in parts until its tag was checked.
    holds_plaintext = False
    missing: tuple[str, ...] = ()
    starts_again = False
    #: The answer to a part after an error, or None: the error did not end the message.
    after_an_error: int | None = int(ck.CKR_OPERATION_NOT_INITIALIZED)
    #: What is wrong with a part that gets no output.
    without_output = ""

    def __init__(self, case: giv.AeadCase) -> None:
        self.case = case
        self.active: dict[str, bool] = {}
        self.done = 0
        self.size = 0
        #: Direction, associated data and input so far of a message in parts.
        self.parts: tuple[str, bytes, bytes] | None = None
        self.given = 0

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("C_") and name in object.__getattribute__(self, "missing"):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    # What a fault changes

    def output(self, data: bytes, *, in_parts: bool) -> bytes:
        return data

    def tag_ok(self, tag: bytes, right: bytes) -> bool:
        return tag == right

    def ends(self, way: str, how: str) -> None:
        self.active.pop(way, None)
        self.parts = None

    # The C functions

    def _fields(self, pointer: Any) -> tuple[Any, Any]:
        if self.case is giv.GCM:
            p = ctypes.cast(pointer, ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS)).contents
            assert (p.ulIvLen, p.ulTagBits) == (12, 128)
            return p.pIv, p.pTag
        n = ctypes.cast(pointer, ctypes.POINTER(ck.CK_CCM_MESSAGE_PARAMS)).contents
        assert (n.ulNonceLen, n.ulMACLen) == (12, 16)
        return n.pNonce, n.pMAC

    def _cipher(self) -> AESGCM | AESCCM:
        return AESGCM(KEY) if self.case is giv.GCM else AESCCM(KEY)

    def _work(
        self, way: str, param: Any, aad: bytes, data: bytes, *, in_parts: bool, check: bool = True
    ) -> bytes | None:
        """The output, or None if the tag is wrong. Sets the tag of an encryption."""
        iv_ptr, tag_ptr = self._fields(param)
        iv = ctypes.string_at(iv_ptr, 12)
        cipher = self._cipher()
        if way == "Encrypt":
            sealed = cipher.encrypt(iv, data, aad)
            if check:
                ctypes.memmove(tag_ptr, sealed[-16:], 16)
            return self.output(sealed[:-16], in_parts=in_parts)
        # CTR mode: encrypting the ciphertext gives the plaintext, for any tag.
        plaintext = cipher.encrypt(iv, data, aad)[:-16]
        right = cipher.encrypt(iv, plaintext, aad)[-16:]
        if check and not self.tag_ok(ctypes.string_at(tag_ptr, 16), right):
            return None
        return self.output(plaintext, in_parts=in_parts)

    def _init(self, way: str, mech: Any) -> int:
        if mech is None:
            self.ends(way, "null")
            return int(ck.CKR_OK)
        if way in self.active and not self.starts_again:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.active[way] = True
        self.done = 0
        return int(ck.CKR_OK)

    def _message(self, way: str, *args: Any) -> int:
        param, _size, aad, aad_len, data, data_len, out, out_len = args
        if way not in self.active:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        if self.parts is not None:
            return int(ck.CKR_OPERATION_ACTIVE)
        if out_len._obj.value < data_len:
            return self.too_small(way, args)
        given = bytes(aad[:aad_len]), bytes(data[:data_len])
        result = self._work(way, param, *given, in_parts=False)
        self.done += 1
        if result is None:
            return self.refused(way, args)
        ctypes.memmove(out, result, len(result))
        out_len._obj.value = len(result)
        return int(ck.CKR_OK)

    def too_small(self, way: str, args: tuple[Any, ...]) -> int:
        args[-1]._obj.value = args[5]
        return int(ck.CKR_BUFFER_TOO_SMALL)

    def refused(self, way: str, args: tuple[Any, ...]) -> int:
        return int(ck.CKR_AEAD_DECRYPT_FAILED)

    def _begin(self, way: str, _param: Any, size: int, aad: Any, aad_len: int) -> int:
        if not self.multi_message:
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        assert way in self.active and self.parts is None
        self.parts, self.given, self.size = (way, bytes(aad[:aad_len]), b""), 0, size
        return int(ck.CKR_OK)

    def _next(self, way: str, *args: Any) -> int:
        param, size, part, part_len, out, out_len, flags = args
        if self.parts is None:
            assert self.after_an_error is not None
            return self.after_an_error
        assert self.parts[0] == way
        if part is None or size != self.size:
            if self.after_an_error is not None:
                self.message_ends()
            return int(ck.CKR_ARGUMENTS_BAD if part is None else ck.CKR_MECHANISM_PARAM_INVALID)
        aad, data = self.parts[1], self.parts[2] + bytes(part[:part_len])
        end = bool(flags & ck.CKF_END_OF_MESSAGE)
        if self.holds_plaintext and way == "Decrypt" and not end:
            self.parts = (way, aad, data)
            out_len._obj.value = 0
            return int(ck.CKR_OK)
        room = 0 if out is None else out_len._obj.value
        result = self._work(way, param, aad, data, in_parts=True, check=end)
        piece = b"" if result is None else result[self.given :]
        if room < len(piece):
            if self.without_output == "counts":
                self.parts = (way, aad, data)
            if self.without_output == "beyond" and out is not None:
                ctypes.memmove(out, piece, len(piece))
            out_len._obj.value = len(piece) - (self.without_output == "short")
            right = out is None or self.without_output == "cuts"
            return int(ck.CKR_OK if right else ck.CKR_BUFFER_TOO_SMALL)
        self.parts = (way, aad, data)
        if end:
            self.message_ends()
            self.done += 1
        if result is None:
            return int(ck.CKR_AEAD_DECRYPT_FAILED)
        self.given = len(result)
        ctypes.memmove(out, piece, len(piece))
        out_len._obj.value = len(piece)
        return int(ck.CKR_OK)

    def message_ends(self) -> None:
        self.parts = None

    def _final(self, way: str) -> int:
        if way not in self.active:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        self.ends(way, "final")
        return int(ck.CKR_OK)

    def C_MessageEncryptInit(self, _session: int, mech: Any, _key: int) -> int:  # noqa: N802
        return self._init("Encrypt", mech)

    def C_MessageDecryptInit(self, _session: int, mech: Any, _key: int) -> int:  # noqa: N802
        return self._init("Decrypt", mech)

    def C_EncryptMessage(self, _session: int, *args: Any) -> int:  # noqa: N802
        return self._message("Encrypt", *args)

    def C_DecryptMessage(self, _session: int, *args: Any) -> int:  # noqa: N802
        return self._message("Decrypt", *args)

    def C_EncryptMessageBegin(self, _session: int, *args: Any) -> int:  # noqa: N802
        return self._begin("Encrypt", *args)

    def C_DecryptMessageBegin(self, _session: int, *args: Any) -> int:  # noqa: N802
        return self._begin("Decrypt", *args)

    def C_EncryptMessageNext(self, _session: int, *args: Any) -> int:  # noqa: N802
        return self._next("Encrypt", *args)

    def C_DecryptMessageNext(self, _session: int, *args: Any) -> int:  # noqa: N802
        return self._next("Decrypt", *args)

    def C_MessageEncryptFinal(self, _session: int) -> int:  # noqa: N802
        return self._final("Encrypt")

    def C_MessageDecryptFinal(self, _session: int) -> int:  # noqa: N802
        return self._final("Decrypt")

    def C_SessionCancel(self, _session: int, flags: int) -> int:  # noqa: N802
        for way, flag in (("Encrypt", ck.CKF_MESSAGE_ENCRYPT), ("Decrypt", ck.CKF_MESSAGE_DECRYPT)):
            if flags & flag:
                self.ends(way, "cancel")
        return int(ck.CKR_OK)


def _run(
    monkeypatch: pytest.MonkeyPatch, module: Module, test: Callable[..., None], *args: Any
) -> tuple[str, list[C.Classification]]:
    """Run one test on the module and return its outcome and records."""
    value = KEY if module.key_visible else None
    monkeypatch.setattr(giv, "make_key", lambda _rs, _case: (7, value))
    monkeypatch.setattr(tests, "destroy_quietly", lambda *_args: None)

    def has_flag(name: str, flag: int) -> bool:
        return name == module.case.name and (
            flag != int(ck.CKF_MULTI_MESSAGE) or module.multi_message
        )

    rs: Any = SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism_flag=has_flag)
    try:
        test(rs, *args)
    except pytest.skip.Exception:
        return "skip", C.get_records()
    except pytest.xfail.Exception:  # a subclass of the fail outcome
        return "xfail", C.get_records()
    except pytest.fail.Exception:
        return "fail", C.get_records()
    return "pass", C.get_records()


def _all_checks(case: giv.AeadCase) -> list[tuple[Callable[..., None], tuple[Any, ...]]]:
    checks: list[tuple[Callable[..., None], tuple[Any, ...]]] = [
        (tests.test_changed_message_between_good_ones, (case,)),
        (
            tests.test_ended_operation_takes_no_message,
            (tests.ENCRYPT, tests._end_by_null_mechanism),
        ),
    ]
    for way in (tests.ENCRYPT, tests.DECRYPT):
        checks += [
            (tests.test_second_message_of_an_operation, (case, way)),
            (tests.test_an_empty_message, (case, way)),
            (tests.test_message_in_parts, (case, way)),
            (tests.test_message_output_buffer_too_small, (case, way)),
            (tests.test_second_start, (case, way)),
            (tests.test_a_part_without_output_comes_again, (case, way, "small-buffer")),
            (tests.test_a_part_without_output_comes_again, (case, way, "length-query")),
            (tests.test_an_error_ends_the_message, (case, way, "no-data")),
            (tests.test_an_error_ends_the_message, (case, way, "short-parameter")),
            (tests.test_ended_operation_takes_no_message, (way, tests._end_by_final)),
            (tests.test_ended_operation_takes_no_message, (way, tests._end_by_cancel)),
        ]
    return checks


@CASES
@pytest.mark.parametrize("change", ["", "holds_plaintext", "key_hidden"])
def test_a_correct_module_passes_everything(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, change: str
) -> None:
    """Also one that keeps the plaintext until the tag was checked, or hides its key."""
    for test, args in _all_checks(case):
        module = Module(case)
        module.holds_plaintext = change == "holds_plaintext"
        module.key_visible = change != "key_hidden"
        assert _run(monkeypatch, module, test, *args) == ("pass", []), test.__name__
        assert not module.active, f"{test.__name__} left an operation"
    assert not compliance.get_notes()


@CASES
@WAYS
def test_without_messages_in_parts(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, way: tests.Way
) -> None:
    """Skipped, unless CKF_MULTI_MESSAGE promised them. A changed message still gets its check."""
    module = Module(case)
    module.multi_message = False
    assert _run(monkeypatch, module, tests.test_message_in_parts, case, way) == ("skip", [])
    assert not module.active
    outcome = _run(monkeypatch, module, tests.test_changed_message_between_good_ones, case)
    assert outcome == ("pass", [])

    promised = Module(case)
    promised.missing = (way.begin,)
    outcome, records = _run(monkeypatch, promised, tests.test_message_in_parts, case, way)
    assert outcome == "xfail"
    assert records[-1].reason == "not_operational"


class _WrongSecond(Module):
    def output(self, data: bytes, *, in_parts: bool) -> bytes:
        return data if self.done == 0 else bytes([data[0] ^ 1]) + data[1:]


@CASES
@WAYS
def test_a_wrong_second_message_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, way: tests.Way
) -> None:
    outcome, records = _run(
        monkeypatch, _WrongSecond(case), tests.test_second_message_of_an_operation, case, way
    )
    assert outcome == "fail"
    (record,) = records
    assert (record.reason, record.kind, record.operation) == ("wrong_result", "crypto", way.message)
    assert f"second {way.name}ed message" in record.label


class _RefusesAnEmptyMessage(Module):
    def _message(self, way: str, *args: Any) -> int:
        if args[5] == 0:
            return int(ck.CKR_ARGUMENTS_BAD)
        return super()._message(way, *args)


class _NoTagForAnEmptyMessage(Module):
    """It leaves the tag of the message as it was."""

    def _message(self, way: str, *args: Any) -> int:
        if args[5] == 0:
            args[-1]._obj.value = 0
            return int(ck.CKR_OK)
        return super()._message(way, *args)


@CASES
def test_an_empty_message_that_is_refused_or_wrong(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    for way in (tests.ENCRYPT, tests.DECRYPT):
        module = _RefusesAnEmptyMessage(case)
        outcome, _ = _run(monkeypatch, module, tests.test_an_empty_message, case, way)
        assert outcome == "xfail"
    module = _NoTagForAnEmptyMessage(case)
    outcome, _ = _run(monkeypatch, module, tests.test_an_empty_message, case, tests.ENCRYPT)
    assert outcome == "fail"


class _WrongLaterPart(Module):
    def output(self, data: bytes, *, in_parts: bool) -> bytes:
        cut = tests.FIRST_PART
        return data[:cut] + bytes(b ^ 0x55 for b in data[cut:]) if in_parts else data


class _MessageStays(Module):
    def message_ends(self) -> None:
        return


@CASES
@WAYS
@pytest.mark.parametrize(
    ("fault", "reason"),
    [(_WrongLaterPart, "wrong_result"), (_MessageStays, "self_contradiction")],
)
def test_a_fault_of_a_message_in_parts_fails(
    monkeypatch: pytest.MonkeyPatch,
    case: giv.AeadCase,
    way: tests.Way,
    fault: type[Module],
    reason: str,
) -> None:
    outcome, records = _run(monkeypatch, fault(case), tests.test_message_in_parts, case, way)
    assert outcome == "fail"
    assert (records[-1].reason, records[-1].operation) == (reason, way.next)


class _ComparesStartOfTag(Module):
    def tag_ok(self, tag: bytes, right: bytes) -> bool:
        return tag[:4] == right[:4]


class _ChecksOnlyFirstMessage(Module):
    def tag_ok(self, tag: bytes, right: bytes) -> bool:
        return self.done > 0 or tag == right


class _NoCheckInParts(Module):
    def tag_ok(self, tag: bytes, right: bytes) -> bool:
        return self.parts is not None or tag == right


@CASES
@pytest.mark.parametrize("fault", [_ComparesStartOfTag, _ChecksOnlyFirstMessage, _NoCheckInParts])
def test_an_accepted_changed_message_fails(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, fault: type[Module]
) -> None:
    module = fault(case)
    outcome, records = _run(monkeypatch, module, tests.test_changed_message_between_good_ones, case)
    assert outcome == "fail"
    assert {record.reason for record in records} == {"accepted_invalid"}
    assert not module.active, "the shared session must be free again"


class _LeavesPlaintext(Module):
    def refused(self, way: str, args: tuple[Any, ...]) -> int:
        param, _size, aad, aad_len, data, data_len, out, _out_len = args
        iv_ptr, _tag = self._fields(param)
        plain = self._cipher().encrypt(
            ctypes.string_at(iv_ptr, 12), bytes(data[:data_len]), bytes(aad[:aad_len])
        )
        ctypes.memmove(out, plain, data_len)
        return int(ck.CKR_AEAD_DECRYPT_FAILED)


@CASES
def test_plaintext_left_after_a_refusal_is_a_note(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    """PKCS#11 does not say what the buffer holds after an error, so it is no failure."""
    module = _LeavesPlaintext(case)
    outcome = _run(monkeypatch, module, tests.test_changed_message_between_good_ones, case)
    assert outcome == ("pass", [])
    (left,) = compliance.get_notes()
    assert "left its plaintext" in left.description


class _GivesUpAfterRefusal(Module):
    def refused(self, way: str, args: tuple[Any, ...]) -> int:
        self.ends(way, "refusal")
        return int(ck.CKR_AEAD_DECRYPT_FAILED)


@CASES
def test_an_operation_that_ends_with_a_refusal_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    module = _GivesUpAfterRefusal(case)
    module.multi_message = False
    outcome, records = _run(monkeypatch, module, tests.test_changed_message_between_good_ones, case)
    assert outcome == "xfail"
    (record,) = records
    assert (record.reason, record.actual_ckr) == (
        "not_operational",
        "CKR_OPERATION_NOT_INITIALIZED",
    )


class _CallsGoodMessageBad(Module):
    def tag_ok(self, tag: bytes, right: bytes) -> bool:
        return False


class _DeviceError(Module):
    def _message(self, way: str, *args: Any) -> int:
        if self.done:
            return int(ck.CKR_DEVICE_ERROR)
        return super()._message(way, *args)


def test_a_good_message_that_is_called_invalid_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    outcome, records = _run(
        monkeypatch,
        _CallsGoodMessageBad(giv.GCM),
        tests.test_second_message_of_an_operation,
        giv.GCM,
        tests.DECRYPT,
    )
    assert (outcome, records[-1].reason) == ("fail", "wrong_result")


@WAYS
def test_a_device_error_at_the_second_message_is_no_refusal(
    monkeypatch: pytest.MonkeyPatch, way: tests.Way
) -> None:
    with pytest.raises(AssertionError, match="CKR_DEVICE_ERROR"):
        _run(
            monkeypatch,
            _DeviceError(giv.GCM),
            tests.test_second_message_of_an_operation,
            giv.GCM,
            way,
        )


class _CutsOff(Module):
    def too_small(self, way: str, args: tuple[Any, ...]) -> int:
        return int(ck.CKR_OK)


class _WritesBeyond(Module):
    def too_small(self, way: str, args: tuple[Any, ...]) -> int:
        ctypes.memset(args[6], 0, args[5])
        return super().too_small(way, args)


class _LosesOperation(Module):
    def too_small(self, way: str, args: tuple[Any, ...]) -> int:
        self.ends(way, "too small")
        return super().too_small(way, args)


@CASES
@WAYS
@pytest.mark.parametrize(
    ("fault", "outcome", "reason"),
    [
        (_CutsOff, "fail", "wrong_result"),
        (_WritesBeyond, "fail", "wrong_result"),
        (_LosesOperation, "xfail", "not_operational"),
    ],
)
def test_a_wrong_answer_to_a_short_buffer(
    monkeypatch: pytest.MonkeyPatch,
    case: giv.AeadCase,
    way: tests.Way,
    fault: type[Module],
    outcome: str,
    reason: str,
) -> None:
    seen, records = _run(
        monkeypatch, fault(case), tests.test_message_output_buffer_too_small, case, way
    )
    assert (seen, records[-1].reason) == (outcome, reason)


class _StaysActive(Module):
    """One way to end an operation returns CKR_OK and does nothing."""

    ignored = ""

    def ends(self, way: str, how: str) -> None:
        if how != self.ignored:
            super().ends(way, how)


_ENDS = [
    (tests.ENCRYPT, tests._end_by_final, "final", "C_MessageEncryptFinal"),
    (tests.DECRYPT, tests._end_by_final, "final", "C_MessageDecryptFinal"),
    (tests.ENCRYPT, tests._end_by_cancel, "cancel", "C_SessionCancel"),
    (tests.DECRYPT, tests._end_by_cancel, "cancel", "C_SessionCancel"),
    (tests.ENCRYPT, tests._end_by_null_mechanism, "null", "C_MessageEncryptInit"),
]


@pytest.mark.parametrize(("way", "end", "ignored", "function"), _ENDS)
def test_an_operation_that_was_ended_and_still_works_fails(
    monkeypatch: pytest.MonkeyPatch, way: tests.Way, end: Any, ignored: str, function: str
) -> None:
    module = _StaysActive(giv.CCM)  # also: a module without AES-GCM gets the check with AES-CCM
    module.ignored = ignored
    outcome, records = _run(
        monkeypatch, module, tests.test_ended_operation_takes_no_message, way, end
    )
    assert outcome == "fail"
    (record,) = records
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert (record.operation, record.mechanism) == (function, "CKM_AES_CCM")


@WAYS
@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (ck.CKR_FUNCTION_NOT_SUPPORTED, "skip"),
        (ck.CKR_OPERATION_CANCEL_FAILED, "skip"),
        (ck.CKR_FUNCTION_FAILED, "xfail"),
        (0x7654321, "fail"),
    ],
)
def test_a_cancel_that_is_refused(
    monkeypatch: pytest.MonkeyPatch, way: tests.Way, code: int, outcome: str
) -> None:
    class Refuses(Module):
        def C_SessionCancel(self, _session: int, _flags: int) -> int:  # noqa: N802
            return int(code)

    module = Refuses(giv.GCM)
    seen, _records = _run(
        monkeypatch,
        module,
        tests.test_ended_operation_takes_no_message,
        way,
        tests._end_by_cancel,
    )
    assert seen == outcome
    assert not module.active


class _OwnIv(Module):
    """Takes no IV of the client for an encryption, and makes one with CKG_GENERATE."""

    #: "message", or "init" if C_MessageEncryptInit looks at the generator already.
    looks_at = "message"
    #: Whether the refusal of a message ends the operation.
    refusal_ends_it = False
    reports_iv = True

    def __init__(self, case: giv.AeadCase) -> None:
        super().__init__(case)
        self.refusals = 0
        self.made = 0

    def _own_iv(self, way: str, param: Any) -> int:
        """Look at the parameters of an encryption, and make the IV."""
        if way != "Encrypt":
            return int(ck.CKR_OK)
        gcm = self.case is giv.GCM
        kind = ck.CK_GCM_MESSAGE_PARAMS if gcm else ck.CK_CCM_MESSAGE_PARAMS
        fields = ctypes.cast(param, ctypes.POINTER(kind)).contents
        if (fields.ivGenerator if gcm else fields.nonceGenerator) != ck.CKG_GENERATE:
            self.refusals += 1
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        self.made += 1
        self.iv = bytes([0x77] * 11 + [self.made])
        if self.reports_iv:
            ctypes.memmove(self._fields(param)[0], self.iv, 12)
        return int(ck.CKR_OK)

    def _init(self, way: str, mech: Any) -> int:
        if mech is not None and self.looks_at == "init":
            param = ctypes.cast(mech, ck.CK_MECHANISM_PTR).contents.pParameter
            if rv := self._own_iv(way, param):
                return rv
        return super()._init(way, mech)

    def _message(self, way: str, *args: Any) -> int:
        if way in self.active and (rv := self._own_iv(way, args[0])):
            if self.refusal_ends_it:
                self.active.pop(way)
            return rv
        return super()._message(way, *args)

    def _begin(self, way: str, param: Any, *args: Any) -> int:
        return self._own_iv(way, param) or super()._begin(way, param, *args)


_OWN_IV_CHANGES: dict[str, dict[str, Any]] = {
    "as the standard says": {},
    "the init looks": {"looks_at": "init"},
    "a refusal ends the operation": {"refusal_ends_it": True},
    "the key is hidden": {"key_visible": False},
}


@CASES
@pytest.mark.parametrize("change", list(_OWN_IV_CHANGES))
def test_a_module_that_makes_every_iv_passes(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, change: str
) -> None:
    """The client learns this once, and then uses CKG_GENERATE for all encryptions."""
    refusals = 0
    for test, args in _all_checks(case):
        module = _OwnIv(case)
        for name, value in _OWN_IV_CHANGES[change].items():
            setattr(module, name, value)
        assert _run(monkeypatch, module, test, *args) == ("pass", []), test.__name__
        assert not module.active, f"{test.__name__} left an operation"
        refusals += module.refusals
    assert refusals == 1
    (told,) = compliance.get_notes()
    assert "CKG_GENERATE" in told.description


def test_a_module_that_takes_the_iv_gets_no_second_question(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """It took the IV of the client, so a refusal of the next message has another reason."""

    class RefusesTheSecond(Module):
        def _message(self, way: str, *args: Any) -> int:
            if self.done == 1:
                self.asked = getattr(self, "asked", 0) + 1
                return int(ck.CKR_MECHANISM_PARAM_INVALID)
            return super()._message(way, *args)

    module = RefusesTheSecond(giv.GCM)
    test = tests.test_second_message_of_an_operation
    outcome, records = _run(monkeypatch, module, test, giv.GCM, tests.ENCRYPT)
    assert (outcome, module.asked) == ("xfail", 1)
    assert "second encrypted message" in records[0].label
    assert not compliance.get_notes()


@CASES
def test_a_module_that_also_refuses_to_make_the_iv_keeps_its_verdict(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    class RefusesAll(Module):
        def _message(self, way: str, *args: Any) -> int:
            return int(ck.CKR_MECHANISM_PARAM_INVALID)

    outcome, (record,) = _run(
        monkeypatch,
        RefusesAll(case),
        tests.test_second_message_of_an_operation,
        case,
        tests.ENCRYPT,
    )
    assert (outcome, record.reason) == ("xfail", "not_operational")
    assert not compliance.get_notes()


@CASES
@pytest.mark.parametrize("key_visible", [True, False])
@pytest.mark.parametrize("fault", ["no iv", "wrong second message", "wrong later part"])
def test_faults_with_an_iv_of_the_module_are_found(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, fault: str, key_visible: bool
) -> None:
    class Faulty(_OwnIv):
        reports_iv = fault != "no iv"

        def output(self, data: bytes, *, in_parts: bool) -> bytes:
            wrong = in_parts if fault == "wrong later part" else self.done > 0
            if fault == "no iv" or not wrong or "Encrypt" not in self.active:
                return data
            return data[:-1] + bytes([data[-1] ^ 1])

        def _work(self, way: str, param: Any, *args: Any, **options: Any) -> bytes | None:
            if way == "Encrypt" and not self.reports_iv:
                given = ctypes.string_at(self._fields(param)[0], 12)
                ctypes.memmove(self._fields(param)[0], self.iv, 12)
                result = super()._work(way, param, *args, **options)
                ctypes.memmove(self._fields(param)[0], given, 12)
                return result
            return super()._work(way, param, *args, **options)

    module = Faulty(case)
    module.key_visible = key_visible
    test = tests.test_second_message_of_an_operation
    if fault == "wrong later part":
        test = tests.test_message_in_parts
    outcome, records = _run(monkeypatch, module, test, case, tests.ENCRYPT)
    assert outcome == "fail"
    assert records[0].kind == "crypto"


@CASES
@pytest.mark.parametrize("wrong", [True, False])
@pytest.mark.parametrize("name", ["second", "empty", "parts"])
def test_a_message_before_a_refusal_is_judged_too(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, name: str, wrong: bool
) -> None:
    """Nobody else knows the key, so an encryption is judged after the operation has ended."""

    class RefusesTheSecond(_OwnIv):
        key_visible = False

        def _message(self, way: str, *args: Any) -> int:
            if way == "Encrypt" and self.done == 1:
                return int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
            return super()._message(way, *args)

        def output(self, data: bytes, *, in_parts: bool) -> bytes:
            if not (wrong and data) or "Encrypt" not in self.active:
                return data
            return data[:-1] + bytes([data[-1] ^ 1])

    module = RefusesTheSecond(case)
    test = {
        "second": tests.test_second_message_of_an_operation,
        "empty": tests.test_an_empty_message,
        "parts": tests.test_message_in_parts,
    }[name]
    outcome, records = _run(monkeypatch, module, test, case, tests.ENCRYPT)
    assert outcome == ("fail" if wrong else "xfail")
    assert [record.reason for record in records] == ["not_operational", "wrong_result"][: 1 + wrong]
    assert not module.active


def test_a_message_that_nobody_can_judge_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    """The key is hidden, the IV is the module's, and the module decrypts no messages."""
    module = _OwnIv(giv.GCM)
    monkeypatch.setattr(giv, "make_key", lambda _rs, _case: (7, None))
    monkeypatch.setattr(tests, "destroy_quietly", lambda *_args: None)
    rs: Any = SimpleNamespace(
        raw=module,
        sh=1,
        slot_id=0,
        has_mechanism_flag=lambda _name, flag: flag == int(ck.CKF_MESSAGE_ENCRYPT),
    )
    with pytest.raises(pytest.skip.Exception, match="not judged"):
        tests.test_second_message_of_an_operation(rs, giv.GCM, tests.ENCRYPT)
    assert not module.active


@CASES
@WAYS
def test_a_second_start_that_is_taken_is_a_deviation(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase, way: tests.Way
) -> None:
    module = Module(case)
    module.starts_again = True
    outcome, records = _run(monkeypatch, module, tests.test_second_start, case, way)
    assert outcome == "xfail"
    assert [(each.reason, each.operation) for each in records] == [("honest_deviation", way.init)]


@CASES
@WAYS
@pytest.mark.parametrize("mistake", ["no-data", "short-parameter"])
@pytest.mark.parametrize(
    ("answer", "ended", "reason"),
    [
        (None, "fail", "self_contradiction"),
        (int(ck.CKR_ARGUMENTS_BAD), "xfail", "nonspec_reject"),
    ],
)
def test_a_message_that_goes_on_after_an_error(
    monkeypatch: pytest.MonkeyPatch,
    case: giv.AeadCase,
    way: tests.Way,
    mistake: str,
    answer: int | None,
    ended: str,
    reason: str,
) -> None:
    module = Module(case)
    module.after_an_error = answer
    test = tests.test_an_error_ends_the_message
    outcome, records = _run(monkeypatch, module, test, case, way, mistake)
    assert outcome == ended
    assert [(each.reason, each.operation) for each in records] == [(reason, way.next)]
    assert not module.active


@CASES
def test_a_mistake_that_is_taken_says_nothing_about_an_error(
    monkeypatch: pytest.MonkeyPatch, case: giv.AeadCase
) -> None:
    class Lenient(Module):
        def _next(self, way: str, *args: Any) -> int:
            return super()._next(way, args[0], self.size, *args[2:])

    test = tests.test_an_error_ends_the_message
    found = _run(monkeypatch, Lenient(case), test, case, tests.ENCRYPT, "short-parameter")
    assert found == ("skip", [])


@CASES
@WAYS
@pytest.mark.parametrize(
    ("fault", "asked", "reason"),
    [
        ("counts", "small-buffer", "wrong_result"),
        ("counts", "length-query", "wrong_result"),
        ("beyond", "small-buffer", "wrong_result"),
        ("cuts", "small-buffer", "wrong_result"),
        ("short", "small-buffer", "self_contradiction"),
        ("short", "length-query", "self_contradiction"),
    ],
)
def test_a_part_that_got_no_output(
    monkeypatch: pytest.MonkeyPatch,
    case: giv.AeadCase,
    way: tests.Way,
    fault: str,
    asked: str,
    reason: str,
) -> None:
    module = Module(case)
    module.without_output = fault
    test = tests.test_a_part_without_output_comes_again
    outcome, records = _run(monkeypatch, module, test, case, way, asked)
    assert outcome == "fail"
    assert records[-1].reason == reason
