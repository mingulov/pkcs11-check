"""AES-GCM and AES-CCM messages: several in one operation, in parts, and after its end.

One ``C_MessageEncryptInit`` or ``C_MessageDecryptInit`` serves many messages, each given in one
call or in parts (PKCS#11 v3.2, message-based encryption and decryption functions). The tests
here look at what a single message does not show: the message after another one, the later part
of a message, a changed message between good ones, an output buffer that is too small, and an
operation that was ended.

The host computes the right answers. If the module does not show the value of its key, it makes
the messages itself, each alone in an operation of its own. If it takes no IV of the client for
an encryption, it makes the IV, and the answer is judged with that one.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass, field
from functools import partial
from typing import NamedTuple

import pytest
from _pytest.outcomes import OutcomeException
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.classification import (
    Classification,
    classify,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import destroy_quietly, output_bytes, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv, refusal_name
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_END_OF_MESSAGE,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MULTI_MESSAGE,
    CKG,
    CKG_NO_GENERATE,
    CKM_AES_GCM,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _generated_iv as generated_iv
from pkcs11_check.testcases._client_iv import message_params, with_any_iv
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._named_length import judge_named_length
from pkcs11_check.testcases._unverified_plaintext import note_unverified_plaintext
from pkcs11_check.testcases.conftest import (
    AEAD_CHANGED_DATA_RVS,
    assert_correct,
    classify_negative_rv,
    fail_for_a_vendor_code,
    is_refusal_without_a_reason,
    negative_rv_record,
)
from pkcs11_check.testcases.test_call_order import judge_second_init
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
EMPTY = Text(bytes(range(0x70, 0x7C)), b"a header alone", b"")


class Message(NamedTuple):
    """A text, and its right ciphertext with the tag."""

    text: Text
    sealed: bytes


class Answer(NamedTuple):
    """The last function that was called, its CK_RV, and the output with the tag."""

    function: str
    rv: int
    output: bytes = b""
    #: The whole output buffer, also what the module left there without saying so.
    buffer: bytes = b""
    #: The IV of the message, which the module makes if it takes none of the client.
    iv: bytes = b""
    #: The size of the output of each part.
    sizes: tuple[int, ...] = ()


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


def _host(case: generated_iv.AeadCase, value: bytes, text: Text) -> bytes:
    """The right ciphertext and tag of ``text``, from another implementation."""
    cipher = AESGCM(value) if case.mechanism == CKM_AES_GCM else AESCCM(value, TAG_LEN)
    return bytes(cipher.encrypt(text.iv, text.plaintext, text.aad))


@dataclass
class Operation:
    """A message operation with one key, whose value may be unknown."""

    rs: RawSession
    case: generated_iv.AeadCase
    way: Way
    key: int
    value: bytes | None
    #: Set while `started` ends the operation: only then may it be started again.
    _running: bool = False
    _generator: CKG = CKG_NO_GENERATE
    #: Encryptions with an IV of the module that only the module itself can judge.
    _unjudged: list[tuple[Answer, Text, str]] = field(default_factory=list)

    @contextmanager
    def started(self, *, judge_end: bool = True) -> Iterator[None]:
        """Start the operation, and end it. A test that ends it itself does not use this.

        Without ``judge_end`` the answer to the end does not matter.
        """
        self.start()
        self._running = True
        try:
            yield
        except BaseException as ended:
            end_message(self.rs.raw, self.rs.sh, self.way.final)
            self._running = False
            if isinstance(ended, (AssertionError, OutcomeException)):
                self._judge_what_came_before()
            raise
        finally:
            self._running = False
        final = end_message(self.rs.raw, self.rs.sh, self.way.final)
        if judge_end:
            expect_rv(final, CKR_OK, operation=self.way.final)
        for answer, text, label in self._unjudged:
            self._judge_by_decryption(answer, text, label)

    def _judge_what_came_before(self) -> None:
        """A later message ended the test. A wrong output before it is worse than a refusal."""
        for answer, text, label in self._unjudged:
            try:
                self._judge_by_decryption(answer, text, label)
            except (
                pytest.xfail.Exception,
                pytest.skip.Exception,
                CkrAssertionError,
            ):  # audit-ok: the reason why the test ends is raised after this
                continue

    def start(self) -> None:
        if self.way.decrypts:
            rv = self._init(CKG_NO_GENERATE)
        else:
            rv = with_any_iv(self.way.message, self.case.mechanism, self._init, int, proves=False)
        expect_rv(rv, CKR_OK, operation=self.way.init)

    def _init(self, generator: CKG) -> int:
        self._generator = generator
        packed = self._packed(FIRST, generator=generator)
        return start_message(self.rs.raw, self.rs.sh, self.way.init, packed, self.key)

    def start_again(self) -> int:
        """The answer to the same start while the operation is active."""
        packed = self._packed(FIRST, generator=self._generator)
        return int(getattr(self.rs.raw, self.way.init)(self.rs.sh, packed.byref(), self.key))

    def _packed(
        self, text: Text, *, tag: bytes = b"", generator: CKG = CKG_NO_GENERATE
    ) -> PackedMechanism:
        """The message parameters. ``tag`` is the one to check; without it, it is an output."""
        return message_params(
            self.case, text.iv, data_len=len(text.plaintext), tag=tag, generator=generator
        )

    def _send(self, message: Message, send: Callable[[PackedMechanism, bytes], Answer]) -> Answer:
        """``send(parameters, input)`` for ``message``, with an IV that the module takes."""
        if self.way.decrypts:
            return send(
                self._packed(message.text, tag=message.sealed[-TAG_LEN:]),
                message.sealed[:-TAG_LEN],
            )

        def encrypt(generator: CKG) -> Answer:
            if self._running and generator != self._generator:
                end_message(self.rs.raw, self.rs.sh, self.way.final)
                expect_rv(self._init(generator), CKR_OK, operation=self.way.init)
            packed = self._packed(message.text, generator=generator)
            answer = send(packed, message.text.plaintext)
            return answer._replace(iv=packed.buffer_bytes(self.case.iv_buffer))

        return with_any_iv(self.way.message, self.case.mechanism, encrypt, lambda answer: answer.rv)

    def _output(self, packed: PackedMechanism, out: bytes) -> bytes:
        return out if self.way.decrypts else out + packed.buffer_bytes(self.case.tag_buffer)

    def one(self, message: Message, *, room: int | None = None) -> Answer:
        """One message in one call. ``room`` is the stated size of the output buffer."""
        aad = message.text.aad

        def send(packed: PackedMechanism, data: bytes) -> Answer:
            out = (ctypes.c_ubyte * (len(data) + TAG_LEN))(*[_GUARD] * (len(data) + TAG_LEN))
            length = CK_ULONG(len(out) if room is None else room)
            rv = int(
                getattr(self.rs.raw, self.way.message)(
                    self.rs.sh,
                    byref(packed.params),
                    ctypes.sizeof(packed.params),
                    to_ubyte_buf(aad),
                    len(aad),
                    to_ubyte_buf(data),
                    len(data),
                    out,
                    byref(length),
                )
            )
            output = b""
            if rv == CKR_OK:
                sent = output_bytes(self.way.message, out, length.value, room=room)
                output = self._output(packed, sent)
            return Answer(self.way.message, rv, output, bytes(out))

        return self._send(message, send)

    def in_parts(
        self, message: Message, before: Callable[[PackedMechanism, int, bytes], None] | None = None
    ) -> Answer:
        """One message in two parts. ``before`` may make a call of its own ahead of each part."""
        return self._send(message, partial(self._in_parts, message.text.aad, before))

    def next(
        self,
        packed: PackedMechanism,
        part: bytes | None,
        size: int,
        *,
        last: bool = False,
        room: int | None = TAG_LEN + 64,
        lacking: int = 0,
    ) -> tuple[int, bytes, int]:
        """C_*MessageNext for ``part`` with ``size`` bytes: the answer, the buffer and its length.

        ``room`` is the stated size of the output buffer, or None for a call without a buffer. The
        length of the parameter is ``lacking`` bytes too short.
        """
        # The buffer is larger than the module is told, so that a fault does no harm here.
        out = to_ubyte_buf(bytes([_GUARD]) * (TAG_LEN + 128))
        length = CK_ULONG(room or 0)
        rv = int(
            getattr(self.rs.raw, self.way.next)(
                self.rs.sh,
                byref(packed.params),
                ctypes.sizeof(packed.params) - lacking,
                None if part is None else to_ubyte_buf(part),
                size,
                None if room is None else out,
                byref(length),
                int(CKF_END_OF_MESSAGE) if last else 0,
            )
        )
        return rv, bytes(out), length.value

    def _in_parts(
        self,
        aad: bytes,
        before: Callable[[PackedMechanism, int, bytes], None] | None,
        packed: PackedMechanism,
        data: bytes,
    ) -> Answer:
        begin = getattr(self.rs.raw, self.way.begin)
        parameters = byref(packed.params), ctypes.sizeof(packed.params)
        rv = int(begin(self.rs.sh, *parameters, to_ubyte_buf(aad), len(aad)))
        if rv != CKR_OK:
            return Answer(self.way.begin, rv)
        parts = []
        for number, part in enumerate((data[:FIRST_PART], data[FIRST_PART:])):
            if before is not None:
                before(packed, number, part)
            # A module may keep what it has until the end, so each part gets room for all.
            rv, out, length = self.next(packed, part, len(part), last=number == 1)
            if rv != CKR_OK:
                return Answer(self.way.next, rv, buffer=out)
            parts.append(output_bytes(self.way.next, to_ubyte_buf(out), length))
        sizes = tuple(len(part) for part in parts)
        return Answer(self.way.next, rv, self._output(packed, b"".join(parts)), sizes=sizes)

    def must_be_right(self, answer: Answer, message: Message, what: str) -> None:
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
        text, expected = message.text, message.sealed
        if self.way.decrypts:
            expected = text.plaintext
        elif answer.iv != text.iv:
            text = text._replace(iv=answer.iv)
            if self.value is None:
                self._unjudged.append((answer, text, label))
                return
            expected = _host(self.case, self.value, text)
        self._judge(answer.output, expected, label, answer.function)

    def _judge(self, output: bytes, expected: bytes, label: str, function: str) -> None:
        assert_correct(
            actual=output,
            expected=expected,
            label=label,
            operation=function,
            mechanism=self.case.name,
        )

    def _judge_by_decryption(self, answer: Answer, text: Text, label: str) -> None:
        """The module has to understand its own message, if nobody else knows the key."""
        if not self.rs.has_mechanism_flag(self.case.name, DECRYPT.flag):
            pytest.skip(
                f"{label}: not judged. The module makes the IV itself, does not show the value of "
                "its key and does not decrypt messages"
            )
        _require_message_functions(self.rs, DECRYPT.init, DECRYPT.message, DECRYPT.final)
        back = Operation(self.rs, self.case, DECRYPT, self.key, None)
        message = Message(text, answer.output)
        with back.started():
            back.must_be_right(back.one(message), message, f"{label}, decrypted again")


def _seal(
    rs: RawSession, case: generated_iv.AeadCase, key: int, value: bytes | None, *texts: Text
) -> list[Message]:
    """Each text with its right ciphertext, and with the IV of the module if it makes that."""
    if value is not None:
        return [Message(text, _host(case, value, text)) for text in texts]
    if not rs.has_mechanism_flag(case.name, ENCRYPT.flag):
        pytest.skip(
            f"{case.name}: the module does not show the value of its key and does not encrypt "
            "messages, so there is no message to decrypt"
        )
    _require_message_functions(rs, ENCRYPT.init, ENCRYPT.message, ENCRYPT.final)
    made = []
    for text in texts:
        alone = Operation(rs, case, ENCRYPT, key, None)
        with alone.started():
            answer = alone.one(Message(text, b""))
        expect_rv(answer.rv, CKR_OK, operation=answer.function)
        made.append(Message(text._replace(iv=answer.iv), answer.output))
    return made


@contextmanager
def _ready(
    rs: RawSession, case: generated_iv.AeadCase, way: Way, *texts: Text
) -> Iterator[tuple[Operation, list[Message]]]:
    """An operation that can start, and the messages of ``texts``; or skip."""
    if not rs.has_mechanism_flag(case.name, way.flag):
        pytest.skip(f"{case.name} does not advertise CKF_MESSAGE_{way.name.upper()}")
    _require_message_functions(rs, way.init, way.message, way.final)
    key, value = generated_iv.make_key(rs, case)
    try:
        yield Operation(rs, case, way, key, value), _seal(rs, case, key, value, *texts)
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
    with _ready(p11_module_session, case, way, FIRST, SECOND) as (operation, (first, second)):
        with operation.started():
            answer = operation.one(first)
            operation.must_be_right(answer, first, f"first {way.name}ed message")
            answer = operation.one(second)
            operation.must_be_right(answer, second, f"second {way.name}ed message of one operation")


@_CASES
@_WAYS
def test_an_empty_message(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """A message without text still has a tag, which protects its associated data."""
    with _ready(p11_module_session, case, way, FIRST, EMPTY) as (operation, (first, empty)):
        with operation.started():
            answer = operation.one(first)
            operation.must_be_right(answer, first, f"{way.name}ed message")
            answer = operation.one(empty)
            operation.must_be_right(answer, empty, f"{way.name}ed message without text")


@_CASES
@_WAYS
def test_message_in_parts(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """A message in two parts is right, and CKF_END_OF_MESSAGE ends it but not the operation."""
    rs = p11_module_session
    with _ready(rs, case, way, SECOND, FIRST) as (operation, (second, first)):
        if not _has_parts(rs, way):
            _parts_missing(rs, case, way)
        with operation.started():
            answer = operation.in_parts(second)
            if answer[:2] == (way.begin, CKR_FUNCTION_NOT_SUPPORTED):
                _parts_missing(rs, case, way)
            operation.must_be_right(answer, second, f"{way.name}ed message in parts")
            answer = operation.one(first)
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
            operation.must_be_right(answer, first, what)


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
    note_unverified_plaintext(
        answer.buffer, text.plaintext, mechanism=case.name, function=answer.function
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
    with _ready(rs, case, DECRYPT, FIRST, SECOND) as (operation, (first, second)):
        with operation.started():
            answer = operation.one(first)
            operation.must_be_right(answer, first, "good message before a changed one")

            answer = operation.one(second._replace(sealed=_last_byte_changed(second.sealed)))
            records.append(_judge_changed(case, answer, SECOND, "tag"))
            if _has_parts(rs, DECRYPT):
                other = second.text._replace(aad=_last_byte_changed(second.text.aad))
                answer = operation.in_parts(second._replace(text=other))
                if answer[:2] != (DECRYPT.begin, CKR_FUNCTION_NOT_SUPPORTED):
                    records.append(_judge_changed(case, answer, SECOND, "AAD (in parts)"))
            # An accepted forgery comes before anything that the next message shows.
            raise_strongest([r for r in records if r is not None and r.outcome == "fail"])

            answer = operation.one(first)
            operation.must_be_right(answer, first, "good message after a refused one")
    raise_strongest([r for r in records if r is not None])


def _judge_small_buffer(
    case: generated_iv.AeadCase, function: str, label: str, rv: int, buffer: bytes, room: int
) -> None:
    """``buffer`` was said to have ``room`` bytes, which is not enough."""
    beyond = buffer[room:] != bytes([_GUARD]) * (len(buffer) - room)
    if beyond or rv == CKR_OK:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=function,
            mechanism=case.name,
            expected=CKR_BUFFER_TOO_SMALL,
            actual=rv,
            summary=f"{label}: the module wrote beyond the end of the buffer"
            if beyond
            else f"{label} returned CKR_OK, so the caller loses the end of the message",
        )
    fail_if_code_calls_invalid(rv, function, label=label, mechanism=case.name)
    fail_for_a_vendor_code(rv, int(CKR_BUFFER_TOO_SMALL), label=label, operation=function)
    classify_negative_rv(
        rv, (CKR_BUFFER_TOO_SMALL,), label=label, operation=function, mechanism=case.name
    )


@_CASES
@_WAYS
def test_message_output_buffer_too_small(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """A buffer that lacks one byte: CKR_BUFFER_TOO_SMALL, nothing beyond it, and a next try."""
    with _ready(p11_module_session, case, way, FIRST) as (operation, (first,)):
        room = len(FIRST.plaintext) - 1
        label = f"{case.name}: {way.message} with an output buffer that lacks one byte"
        with operation.started():
            answer = operation.one(first, room=room)
            _judge_small_buffer(case, way.message, label, answer.rv, answer.buffer, room)
            answer = operation.one(first)
            operation.must_be_right(
                answer, first, f"{way.name}ed message after CKR_BUFFER_TOO_SMALL"
            )


@_CASES
@_WAYS
def test_second_start(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way
) -> None:
    """A process for messages is active, and the same function starts one again."""
    with _ready(p11_module_session, case, way) as (operation, _):
        with operation.started():
            judge_second_init(way.init, operation.start_again())


#: The same lengths as `FIRST`, and another IV, so that both can be encrypted with one key.
_AGAIN = FIRST._replace(iv=bytes(range(0xA0, 0xAC)))


def _whole_in_parts(operation: Operation, message: Message) -> Answer:
    """A message in parts without any mistake: right, or the test ends here."""
    way, case = operation.way, operation.case
    answer = operation.in_parts(message)
    if answer[:2] == (way.begin, CKR_FUNCTION_NOT_SUPPORTED):
        _parts_missing(operation.rs, case, way)
    operation.must_be_right(answer, message, f"{way.name}ed message in parts")
    return answer


@_CASES
@_WAYS
@pytest.mark.parametrize("asked", ["small-buffer", "length-query"])
def test_a_part_without_output_comes_again(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way, asked: str
) -> None:
    """C_*MessageNext "uses the convention described in Section 5.2 on producing output".

    CKR_BUFFER_TOO_SMALL or a length query does not end the message, and the part does not count:
    the same part is sent again with enough room, and the whole message is right.
    """
    rs = p11_module_session
    with _ready(rs, case, way, FIRST, _AGAIN) as (operation, (first, again)):
        if not _has_parts(rs, way):
            _parts_missing(rs, case, way)
        named: list[tuple[int, int]] = []
        words = "a length query" if asked == "length-query" else "a buffer that lacks one byte"
        label = f"{case.name}: {way.next} with {words}"
        with operation.started():
            sizes = _whole_in_parts(operation, first).sizes
            if not any(sizes):
                pytest.skip(f"{way.next} gives no output, so no buffer is too small")

            def ask(packed: PackedMechanism, number: int, part: bytes) -> None:
                # Without output, nobody can tell a length query from a part that was taken.
                if not (needed := sizes[number]):
                    return
                last = number == len(sizes) - 1
                if asked == "length-query":
                    rv, _, size = operation.next(packed, part, len(part), last=last, room=None)
                    what = Answer(way.next, rv)
                    if rv != CKR_OK:
                        operation.must_be_right(what, again, f"{way.next} with {words}")
                else:
                    room = needed - 1
                    rv, out, size = operation.next(packed, part, len(part), last=last, room=room)
                    _judge_small_buffer(case, way.next, label, rv, out, room)
                named.append((size, needed))

            answer = operation.in_parts(again, ask)
            operation.must_be_right(
                answer, again, f"{way.name}ed message in parts, after {words} for each part"
            )
    for size, needed in named:
        judge_named_length(
            size, needed, after=f"for {words}", operation=way.next, mechanism=case.name
        )


@_CASES
@_WAYS
@pytest.mark.parametrize("mistake", ["short-parameter", "no-data"])
def test_an_error_ends_the_message(
    p11_module_session: RawSession, case: generated_iv.AeadCase, way: Way, mistake: str
) -> None:
    """A C_*MessageNext "with flags=0 which results in an error other than CKR_BUFFER_TOO_SMALL
    terminates the current message" operation (v3.2, 5.9.4 and 5.11.4).

    Nothing is said here about the next message of the process: the text leaves that open.
    """
    rs = p11_module_session
    with _ready(rs, case, way, FIRST, _AGAIN) as (operation, (first, again)):
        if not _has_parts(rs, way):
            _parts_missing(rs, case, way)
        words = "without data" if mistake == "no-data" else "with a parameter that lacks one byte"
        label = f"{case.name}: {way.next} after a call {words}"
        refused: list[int] = []
        with operation.started(judge_end=False):
            _whole_in_parts(operation, first)

            def err(packed: PackedMechanism, number: int, part: bytes) -> None:
                if number == 0:
                    return
                if mistake == "no-data":
                    rv, _, _ = operation.next(packed, None, len(part))
                else:
                    rv, _, _ = operation.next(packed, part, len(part), lacking=1)
                if rv in (CKR_OK, CKR_BUFFER_TOO_SMALL):
                    pytest.skip(f"a call {words} got {ckr_name(rv)}, so no error ended the message")
                refused.append(rv)

            answer = operation.in_parts(again, err)
            if not refused:  # the message did not come so far, although the one before did
                operation.must_be_right(answer, again, f"{way.name}ed message in parts")
        if answer.rv == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation=way.next,
                mechanism=case.name,
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=answer.rv,
                summary=f"{label} still works. That call got {ckr_name(refused[0])}, which ends "
                "the message",
            )
        classify_negative_rv(
            answer.rv,
            (CKR_OPERATION_NOT_INITIALIZED,),
            label=label,
            operation=way.next,
            mechanism=case.name,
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
    with _ready(rs, case, way, FIRST) as (operation, (first,)):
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
        answer = operation.one(first)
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
