"""AES-GCM and AES-CCM messages: several in one operation, in parts, and after its end.

One ``C_MessageEncryptInit`` or ``C_MessageDecryptInit`` serves many messages, each given in one
call or in parts (PKCS#11 v3.2, message-based encryption and decryption functions). The tests
here look at what a single message does not show: the message after another one, the later part
of a message, a changed message between good ones, an output buffer that is too small, and an
operation that was ended.

The host computes the right answers. If the module does not show the value of its key, it makes
the messages itself, each alone in an operation of its own.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from typing import NamedTuple

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.classification import (
    Classification,
    classify,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import mech_ccm_message, mech_gcm_message
from pkcs11_check.raw.recipes import destroy_quietly, to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, expect_rv, refusal_name
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_END_OF_MESSAGE,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MULTI_MESSAGE,
    CKM_AES_GCM,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _generated_iv as generated_iv
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases.conftest import (
    AEAD_CHANGED_DATA_RVS,
    assert_correct,
    classify_negative_rv,
    fail_for_a_vendor_code,
    is_refusal_without_a_reason,
    negative_rv_record,
)
from pkcs11_check.testcases.test_message_crypto import _require_message_functions

pytestmark = [pytest.mark.message_based, pytest.mark.v30]

TAG_LEN = 16
#: The first part of a message in parts. No multiple of the block size of 16 bytes.
FIRST_PART = 21
_GUARD = 0xC5


class Way(NamedTuple):
    """One direction and its functions."""

    name: str
    init: str
    message: str
    begin: str
    next: str
    final: str
    flag: int

    @property
    def decrypts(self) -> bool:
        return self.flag == CKF_MESSAGE_DECRYPT


ENCRYPT = Way(
    "encrypt",
    "C_MessageEncryptInit",
    "C_EncryptMessage",
    "C_EncryptMessageBegin",
    "C_EncryptMessageNext",
    "C_MessageEncryptFinal",
    int(CKF_MESSAGE_ENCRYPT),
)
DECRYPT = Way(
    "decrypt",
    "C_MessageDecryptInit",
    "C_DecryptMessage",
    "C_DecryptMessageBegin",
    "C_DecryptMessageNext",
    "C_MessageDecryptFinal",
    int(CKF_MESSAGE_DECRYPT),
)


class Text(NamedTuple):
    """What one message is made from."""

    iv: bytes
    aad: bytes
    plaintext: bytes


#: Each differs from the others in everything, also in its lengths.
FIRST = Text(bytes(range(0x10, 0x1C)), b"first header", b"the first message of an operation")
SECOND = Text(
    bytes(range(0x40, 0x4C)), b"another, longer header", b"the second one, with 39 bytes of text.."
)


class Answer(NamedTuple):
    """The last function that was called, its CK_RV, and the output with the tag."""

    function: str
    rv: int
    output: bytes
    #: The whole output buffer, also what the module left there without saying so.
    buffer: bytes


_CASES = pytest.mark.parametrize(
    "case", [generated_iv.GCM, generated_iv.CCM], ids=lambda case: case.name
)
_NEEDS_ENCRYPT = pytest.mark.needs_function(ENCRYPT.init)
_NEEDS_DECRYPT = pytest.mark.needs_function(DECRYPT.init)
_WAYS = pytest.mark.parametrize(
    "way",
    [
        pytest.param(ENCRYPT, marks=_NEEDS_ENCRYPT, id="encrypt"),
        pytest.param(DECRYPT, marks=_NEEDS_DECRYPT, id="decrypt"),
    ],
)


def _packed(case: generated_iv.AeadCase, text: Text, tag: bytes | None) -> PackedMechanism:
    """The message parameters. ``tag`` is the one to check; without it the buffer is for output."""
    if case.mechanism == CKM_AES_GCM:
        packed = mech_gcm_message(case.mechanism, text.iv, tag_bits=TAG_LEN * 8)
    else:
        packed = mech_ccm_message(
            case.mechanism, text.iv, data_len=len(text.plaintext), mac_len=TAG_LEN
        )
    if tag is not None:
        storage, _length = packed.buffer_storage(case.tag_buffer)
        ctypes.memmove(storage, tag, TAG_LEN)
    return packed


class Operation(NamedTuple):
    """A message operation with one key."""

    rs: RawSession
    case: generated_iv.AeadCase
    way: Way
    key: int

    @contextmanager
    def started(self) -> Iterator[None]:
        """Start the operation, and end it. A test that ends it itself does not use this."""
        self.start()
        try:
            yield
        except BaseException:
            end_message(self.rs.raw, self.rs.sh, self.way.final)
            raise
        final = end_message(self.rs.raw, self.rs.sh, self.way.final)
        expect_rv(final, CKR_OK, operation=self.way.final)

    def start(self) -> None:
        packed = _packed(self.case, FIRST, None)
        rv = start_message(self.rs.raw, self.rs.sh, self.way.init, packed, self.key)
        expect_rv(rv, CKR_OK, operation=self.way.init)

    def _input(self, text: Text, sealed: bytes) -> tuple[PackedMechanism, bytes]:
        if not self.way.decrypts:
            return _packed(self.case, text, None), text.plaintext
        return _packed(self.case, text, sealed[-TAG_LEN:]), sealed[:-TAG_LEN]

    def _output(self, packed: PackedMechanism, out: bytes) -> bytes:
        return out if self.way.decrypts else out + packed.buffer_bytes(self.case.tag_buffer)

    def one(self, text: Text, sealed: bytes, *, room: int | None = None) -> Answer:
        """One message in one call. ``room`` is the stated size of the output buffer."""
        packed, data = self._input(text, sealed)
        out = (ctypes.c_ubyte * (len(data) + TAG_LEN))(*[_GUARD] * (len(data) + TAG_LEN))
        length = CK_ULONG(len(out) if room is None else room)
        rv = int(
            getattr(self.rs.raw, self.way.message)(
                self.rs.sh,
                byref(packed.params),
                ctypes.sizeof(packed.params),
                to_ubyte_buf(text.aad),
                len(text.aad),
                to_ubyte_buf(data),
                len(data),
                out,
                byref(length),
            )
        )
        output = self._output(packed, bytes(out[: length.value])) if rv == CKR_OK else b""
        return Answer(self.way.message, rv, output, bytes(out))

    def in_parts(self, text: Text, sealed: bytes) -> Answer:
        """One message in two parts."""
        packed, data = self._input(text, sealed)
        parameters = byref(packed.params), ctypes.sizeof(packed.params)
        rv = int(
            getattr(self.rs.raw, self.way.begin)(
                self.rs.sh, *parameters, to_ubyte_buf(text.aad), len(text.aad)
            )
        )
        if rv != CKR_OK:
            return Answer(self.way.begin, rv, b"", b"")
        collected = b""
        for part, flags in (
            (data[:FIRST_PART], 0),
            (data[FIRST_PART:], int(CKF_END_OF_MESSAGE)),
        ):
            # A module may keep what it has until the end, so each part gets room for all.
            out = (ctypes.c_ubyte * (len(data) + TAG_LEN))()
            length = CK_ULONG(len(out))
            rv = int(
                getattr(self.rs.raw, self.way.next)(
                    self.rs.sh,
                    *parameters,
                    to_ubyte_buf(part),
                    len(part),
                    out,
                    byref(length),
                    flags,
                )
            )
            if rv != CKR_OK:
                return Answer(self.way.next, rv, b"", bytes(out))
            collected += bytes(out[: length.value])
        return Answer(self.way.next, rv, self._output(packed, collected), b"")

    def must_be_right(self, answer: Answer, text: Text, sealed: bytes, what: str) -> None:
        """Judge the answer to a valid message; ``what`` says which one it was."""
        label = f"{self.case.name}: {what}"
        if answer.rv != CKR_OK:
            fail_if_code_calls_invalid(
                answer.rv, answer.function, label=label, mechanism=self.case.name
            )
            if is_refusal_without_a_reason(answer.rv):
                expect_rv(answer.rv, CKR_OK, context=label, operation=answer.function)
            xfail_as(
                "not_operational",
                kind="crypto",
                label=label,
                operation=answer.function,
                mechanism=self.case.name,
                expected=CKR_OK,
                actual=answer.rv,
                summary=f"{label}: a valid message is refused with {refusal_name(answer.rv)}",
            )
        assert_correct(
            actual=answer.output,
            expected=text.plaintext if self.way.decrypts else sealed,
            label=label,
            operation=answer.function,
            mechanism=self.case.name,
        )


def _seal(
    rs: RawSession, case: generated_iv.AeadCase, key: int, value: bytes | None, *texts: Text
) -> list[bytes]:
    """The right ciphertext and tag of each text."""
    if value is not None:
        cipher = AESGCM(value) if case.mechanism == CKM_AES_GCM else AESCCM(value, TAG_LEN)
        return [bytes(cipher.encrypt(text.iv, text.plaintext, text.aad)) for text in texts]
    if not rs.has_mechanism_flag(case.name, ENCRYPT.flag):
        pytest.skip(
            f"{case.name}: the module does not show the value of its key and does not encrypt "
            "messages, so there is no message to decrypt"
        )
    _require_message_functions(rs, ENCRYPT.init, ENCRYPT.message, ENCRYPT.final)
    made = []
    for text in texts:
        alone = Operation(rs, case, ENCRYPT, key)
        with alone.started():
            answer = alone.one(text, b"")
        expect_rv(answer.rv, CKR_OK, operation=answer.function)
        made.append(answer.output)
    return made


@contextmanager
def _ready(
    rs: RawSession, case: generated_iv.AeadCase, way: Way, *texts: Text
) -> Iterator[tuple[Operation, list[bytes]]]:
    """An operation that can start, and the right messages; or skip."""
    if not rs.has_mechanism_flag(case.name, way.flag):
        pytest.skip(f"{case.name} does not advertise CKF_MESSAGE_{way.name.upper()}")
    _require_message_functions(rs, way.init, way.message, way.final)
    key, value = generated_iv.make_key(rs, case)
    try:
        yield Operation(rs, case, way, key), _seal(rs, case, key, value, *texts)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _parts_missing(rs: RawSession, case: generated_iv.AeadCase, way: Way) -> None:
    """Messages in parts are not there: skip, unless CKF_MULTI_MESSAGE promised them."""
    if rs.has_mechanism_flag(case.name, int(CKF_MULTI_MESSAGE)):
        xfail_as(
            "not_operational",
            label=f"{way.begin} ({case.name})",
            operation=way.begin,
            mechanism=case.name,
            summary=f"{case.name} advertises CKF_MULTI_MESSAGE, but {way.begin} is not supported",
        )
    pytest.skip(f"{way.begin} is not supported (CKF_MULTI_MESSAGE is not advertised)")


def _has_parts(rs: RawSession, way: Way) -> bool:
    return hasattr(rs.raw, way.begin) and hasattr(rs.raw, way.next)


@_CASES
@_WAYS
def test_second_message_of_an_operation(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """Two messages after one Init: both are right, with their own IV, data and length."""
    with _ready(p11_module_session, case, way, FIRST, SECOND) as (operation, sealed):
        with operation.started():
            answer = operation.one(FIRST, sealed[0])
            operation.must_be_right(answer, FIRST, sealed[0], f"first {way.name}ed message")
            answer = operation.one(SECOND, sealed[1])
            operation.must_be_right(
                answer, SECOND, sealed[1], f"second {way.name}ed message of one operation"
            )


@_CASES
@_WAYS
def test_message_in_parts(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """A message in two parts is right, and CKF_END_OF_MESSAGE ends it but not the operation."""
    rs = p11_module_session
    with _ready(rs, case, way, SECOND, FIRST) as (operation, sealed):
        if not _has_parts(rs, way):
            _parts_missing(rs, case, way)
        with operation.started():
            answer = operation.in_parts(SECOND, sealed[0])
            if answer[:2] == (way.begin, CKR_FUNCTION_NOT_SUPPORTED):
                _parts_missing(rs, case, way)
            operation.must_be_right(answer, SECOND, sealed[0], f"{way.name}ed message in parts")
            answer = operation.one(FIRST, sealed[1])
            what = f"{way.name}ed message after one in parts"
            if answer.rv == CKR_OPERATION_ACTIVE:
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"{case.name}: {what}",
                    operation=way.next,
                    mechanism=case.name,
                    actual=answer.rv,
                    summary=f"{way.next} with CKF_END_OF_MESSAGE returned CKR_OK, but the message "
                    f"did not end: {way.message} returned CKR_OPERATION_ACTIVE",
                )
            operation.must_be_right(answer, FIRST, sealed[1], what)


def _judge_changed(
    case: generated_iv.AeadCase, answer: Answer, text: Text, change: str
) -> Classification | None:
    """Record what is wrong with the answer to a changed message."""
    label = f"{case.name}: {answer.function} with a changed {change} after a good message"
    if answer.rv == CKR_OK:
        return record_as(
            "accepted_invalid",
            kind="crypto",
            label=label,
            operation=answer.function,
            mechanism=case.name,
            actual=answer.rv,
            summary=f"{label} was accepted",
        )
    if text.plaintext in answer.buffer:
        note(
            f"{case.name}: {answer.function} refused a changed message but left its plaintext in "
            "the output buffer. The caller must not use it",
            ComplianceLevel.NOT_RECOMMENDED,
            reference="NIST SP 800-38D section 7.2, NIST SP 800-38C section 6.2",
            test_id="test_changed_message_between_good_ones",
        )
    return negative_rv_record(
        answer.rv,
        AEAD_CHANGED_DATA_RVS,
        label=label,
        kind="crypto",
        operation=answer.function,
        mechanism=case.name,
    )


def _last_byte_changed(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


@_NEEDS_DECRYPT
@_CASES
def test_changed_message_between_good_ones(
    p11_module_session: RawSession, case: generated_iv.AeadCase
) -> None:
    """After a good message a changed one is refused, and the next good one still works.

    The changes are in the last byte: a module that compares only the start of the tag does
    not see that.
    """
    rs = p11_module_session
    records: list[Classification | None] = []
    with _ready(rs, case, DECRYPT, FIRST, SECOND) as (operation, sealed):
        with operation.started():
            answer = operation.one(FIRST, sealed[0])
            operation.must_be_right(answer, FIRST, sealed[0], "good message before a changed one")

            answer = operation.one(SECOND, _last_byte_changed(sealed[1]))
            records.append(_judge_changed(case, answer, SECOND, "tag"))
            if _has_parts(rs, DECRYPT):
                other = SECOND._replace(aad=_last_byte_changed(SECOND.aad))
                answer = operation.in_parts(other, sealed[1])
                if answer[:2] != (DECRYPT.begin, CKR_FUNCTION_NOT_SUPPORTED):
                    records.append(_judge_changed(case, answer, SECOND, "AAD (in parts)"))
            # An accepted forgery comes before anything that the next message shows.
            raise_strongest([r for r in records if r is not None and r.outcome == "fail"])

            answer = operation.one(FIRST, sealed[0])
            operation.must_be_right(answer, FIRST, sealed[0], "good message after a refused one")
    raise_strongest([r for r in records if r is not None])


@_CASES
@_WAYS
def test_message_output_buffer_too_small(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """A buffer that lacks one byte: CKR_BUFFER_TOO_SMALL, nothing beyond it, and a next try."""
    with _ready(p11_module_session, case, way, FIRST) as (operation, sealed):
        room = len(FIRST.plaintext) - 1
        label = f"{case.name}: {way.message} with an output buffer that lacks one byte"
        with operation.started():
            answer = operation.one(FIRST, sealed[0], room=room)
            if answer.buffer[room:] != bytes([_GUARD]) * (len(answer.buffer) - room):
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=label,
                    operation=way.message,
                    mechanism=case.name,
                    actual=answer.rv,
                    summary=f"{label}: the module wrote beyond the end of the buffer",
                )
            if answer.rv == CKR_OK:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=label,
                    operation=way.message,
                    mechanism=case.name,
                    expected=CKR_BUFFER_TOO_SMALL,
                    actual=answer.rv,
                    summary=f"{label} returned CKR_OK, so the caller loses the end of the message",
                )
            fail_for_a_vendor_code(
                answer.rv, int(CKR_BUFFER_TOO_SMALL), label=label, operation=way.message
            )
            classify_negative_rv(
                answer.rv,
                (CKR_BUFFER_TOO_SMALL,),
                label=label,
                operation=way.message,
                mechanism=case.name,
            )
            answer = operation.one(FIRST, sealed[0])
            operation.must_be_right(
                answer, FIRST, sealed[0], f"{way.name}ed message after CKR_BUFFER_TOO_SMALL"
            )


def _end_by_final(operation: Operation) -> tuple[str, int]:
    final = operation.way.final
    return final, end_message(operation.rs.raw, operation.rs.sh, final)


def _end_by_cancel(operation: Operation) -> tuple[str, int]:
    rs, flag = operation.rs, operation.way.flag
    return "C_SessionCancel", int(rs.raw.C_SessionCancel(rs.sh, flag))


def _end_by_null_mechanism(operation: Operation) -> tuple[str, int]:
    rs, init = operation.rs, operation.way.init
    return f"{init}(NULL)", int(getattr(rs.raw, init)(rs.sh, None, operation.key))


@pytest.mark.parametrize(
    ("way", "end"),
    [
        pytest.param(ENCRYPT, _end_by_final, marks=_NEEDS_ENCRYPT, id="encrypt-final"),
        pytest.param(DECRYPT, _end_by_final, marks=_NEEDS_DECRYPT, id="decrypt-final"),
        pytest.param(ENCRYPT, _end_by_cancel, marks=_NEEDS_ENCRYPT, id="encrypt-cancel"),
        pytest.param(DECRYPT, _end_by_cancel, marks=_NEEDS_DECRYPT, id="decrypt-cancel"),
        # The standard names this way for C_MessageEncryptInit only.
        pytest.param(ENCRYPT, _end_by_null_mechanism, marks=_NEEDS_ENCRYPT, id="encrypt-null"),
    ],
)
def test_ended_operation_takes_no_message(
    p11_module_session: RawSession, way: Way, end: Callable[[Operation], tuple[str, int]]
) -> None:
    """After Final, C_SessionCancel or an Init with a NULL mechanism, no message is processed."""
    rs = p11_module_session
    case = next(
        (
            c
            for c in (generated_iv.GCM, generated_iv.CCM)
            if rs.has_mechanism_flag(c.name, way.flag)
        ),
        None,
    )
    if case is None:
        pytest.skip(f"no AES-GCM or AES-CCM with CKF_MESSAGE_{way.name.upper()}")
    if end is _end_by_cancel and not hasattr(rs.raw, "C_SessionCancel"):
        pytest.skip("C_SessionCancel is not in the function list of the module")
    with _ready(rs, case, way, FIRST) as (operation, sealed):
        operation.start()
        called, rv = end(operation)
        function = called.removesuffix("(NULL)")
        label = f"{case.name}: {called} for an active message {way.name} operation"
        if rv != CKR_OK:
            end_message(rs.raw, rs.sh, way.final)
            if end is _end_by_cancel and rv == CKR_FUNCTION_NOT_SUPPORTED:
                pytest.skip("C_SessionCancel returns CKR_FUNCTION_NOT_SUPPORTED")
            allowed = () if end is _end_by_final else (CKR_OPERATION_CANCEL_FAILED,)
            classify_negative_rv(rv, allowed, label=label, operation=function)
            pytest.skip(f"{called} could not end the operation ({ckr_name(rv)})")
        answer = operation.one(FIRST, sealed[0])
        if answer.rv == CKR_OK:
            end_message(rs.raw, rs.sh, way.final)
            classify(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation=function,
                mechanism=case.name,
                summary=f"{label} returned CKR_OK, but {way.message} still worked after it",
            )
        classify_negative_rv(
            answer.rv,
            (CKR_OPERATION_NOT_INITIALIZED,),
            label=f"{label}: {way.message} after it",
            operation=way.message,
            mechanism=case.name,
        )
