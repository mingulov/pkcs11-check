"""IVs and nonces that the token generates in the message API: are they ever used twice?

PKCS#11 v3.2 section 6.13.7 says of ``ivGenerator`` and ``nonceGenerator``: "Each IV must be
unique for a given session." What a repeat under one key means depends on where it happens:

* Inside one operation it is a failure, whatever the generator.
* After a new ``C_MessageEncryptInit`` in the same session it is a failure for ``CKG_GENERATE``
  and ``CKG_GENERATE_RANDOM``. For ``CKG_GENERATE_COUNTER`` and ``CKG_GENERATE_COUNTER_XOR``
  it is an expected failure: section 6.13.2 also says "the initial IV counter is zero" and does
  not say when a counter starts again, so a module may read it as: in every new operation.
  This covers only a counter that starts again from the beginning: an operation that repeats
  another value, such as the last one used, is a failure for these two as well.
* In a second session it is a compliance note. PKCS#11 promises nothing there, but the messages
  lose their protection all the same (NIST SP 800-38D and 800-38C ask for uniqueness per key).

The first value is free: a counter starts at zero.

A repeat is proven by the output: all messages have the same plaintext and associated data, so
ciphertext and tag are equal exactly when the IV that was used is equal.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref
from dataclasses import dataclass
from typing import Any, NamedTuple

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm_message_generated_nonce,
    mech_gcm_message_generated_iv,
)
from pkcs11_check.raw.recipes import destroy_quietly, output_bytes, to_ubyte_buf
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_TOKEN,
    CKF_SERIAL_SESSION,
    CKG,
    CKG_GENERATE,
    CKG_GENERATE_COUNTER,
    CKG_GENERATE_COUNTER_XOR,
    CKK_AES,
    CKM,
    CKM_AES_CCM,
    CKM_AES_GCM,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases._error_tuples import MECH_PARAM_UNSUPPORTED_ERRORS
from pkcs11_check.testcases._generated_key import (
    import_refused,
    readable_key,
    secret_key_with_known_value,
)
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._usable_sizes import aes_len
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail, import_secret_key_negotiated

IV_LEN = 12
TAG_LEN = 16
#: What the IV buffer holds before each call, so that one the module never wrote shows it.
#: CKG_GENERATE_COUNTER_XOR takes it as its input, which must not vary from call to call.
PATTERN = bytes(range(0xA1, 0xA1 + IV_LEN))
KEY_VALUE = bytes(range(32))
PLAINTEXT = b"one plaintext for every message!"
AAD = b"generated-iv-aad"

_SPEC_REF = "PKCS#11 v3.2 section 6.13.7"

#: "The initial IV counter is zero", and nothing says when it starts again.
_COUNTER_GENERATORS = (CKG_GENERATE_COUNTER, CKG_GENERATE_COUNTER_XOR)


@dataclass(frozen=True)
class AeadCase:
    """One AEAD mechanism whose message parameters have a generator."""

    name: str
    mechanism: CKM
    iv_buffer: str
    tag_buffer: str
    iv_field: str
    tag_field: str
    #: Where NIST asks for an IV that is unique for the key, not only for the session.
    unique_per_key: str

    def params(self, generator: CKG, fixed_bits: int) -> PackedMechanism:
        """Pack message parameters whose IV buffer holds PATTERN."""
        if self.mechanism == CKM_AES_GCM:
            packed = mech_gcm_message_generated_iv(
                self.mechanism,
                iv_len=IV_LEN,
                iv_fixed_bits=fixed_bits,
                iv_generator=generator,
                tag_bits=TAG_LEN * 8,
            )
        else:
            packed = mech_ccm_message_generated_nonce(
                self.mechanism,
                data_len=len(PLAINTEXT),
                nonce_len=IV_LEN,
                nonce_fixed_bits=fixed_bits,
                nonce_generator=generator,
                mac_len=TAG_LEN,
            )
        fill_pattern(packed, self.iv_buffer)
        return packed

    def wrong_output(self, key_value: bytes | None, message: Message) -> str | None:
        """Which output of the message is wrong: "iv", "tag" or "ciphertext"; None if none is.

        The host encrypts the same message with the reported IV. Without the key value only a
        tag that was never written shows itself.
        """
        ciphertext, tag = message.output[:-TAG_LEN], message.output[-TAG_LEN:]
        if key_value is None:
            return None if any(tag) else "tag"
        cipher = (
            AESGCM(key_value)
            if self.mechanism == CKM_AES_GCM
            else AESCCM(key_value, tag_length=TAG_LEN)
        )
        sealed = cipher.encrypt(message.iv, PLAINTEXT, AAD)
        if ciphertext == sealed[:-TAG_LEN]:
            return None if tag == sealed[-TAG_LEN:] else "tag"
        if tag == sealed[-TAG_LEN:] or len(ciphertext) != len(PLAINTEXT):
            return "ciphertext"
        return "iv"


GCM = AeadCase("CKM_AES_GCM", CKM_AES_GCM, "iv", "tag", "pIv", "pTag", "NIST SP 800-38D section 8")
CCM = AeadCase(
    "CKM_AES_CCM", CKM_AES_CCM, "nonce", "mac", "pNonce", "pMAC", "NIST SP 800-38C section 5.3"
)


class Message(NamedTuple):
    """One encrypted message: where it was made, the reported IV, ciphertext and tag."""

    session: int
    operation: int
    iv: bytes
    output: bytes


class _RefusedError(Exception):
    """A step of the message API was refused."""

    def __init__(self, function: str, rv: int) -> None:
        super().__init__(f"{function}: {ckr_name(rv)}")
        self.function = function
        self.rv = rv


def fill_pattern(packed: PackedMechanism, buffer: str) -> None:
    """Fill an output buffer of the mechanism parameters with PATTERN."""
    storage, length = packed.buffer_storage(buffer)
    ctypes.memmove(storage, PATTERN[:length], min(length, len(PATTERN)))


class Wrapped(NamedTuple):
    """One wrapped key: the reported IV, the output with its tag, and the parameters."""

    iv: bytes
    output: bytes
    params: PackedMechanism


#: The module's own wrapped key does not open with the IV and tag that it reported.
UNWRAP_INTEGRITY_RVS = (
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_WRAPPED_KEY_INVALID,
)


def check_second_wrap(
    name: str,
    generator: CKG,
    operation: str,
    parameter: str,
    first: Wrapped,
    again: Callable[[], Wrapped],
) -> tuple[Wrapped | None, C.Classification | None]:
    """Wrap the same key again: equal output proves that the generated IV was used twice.

    Returns the second wrap, whose IV the caller still has to check, or what is wrong. The wrap
    parameters have the same rule: "Each IV must be unique for a given session."
    """
    try:
        second = again()
    except CkrAssertionError as exc:
        if exc.rv == CKR_DEVICE_ERROR or not (
            is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)
        ):
            raise
        return None, C.record_as(
            "not_operational",
            kind="crypto",
            label=f"{name}: second {operation} with a generated {parameter} ({generator})",
            operation=operation,
            mechanism=name,
            actual=exc.rv,
        )
    if second.output != first.output:
        return second, None
    return None, C.record_as(
        "wrong_result",
        kind="crypto",
        label=f"{name}:{parameter} used twice ({generator})",
        operation=operation,
        mechanism=name,
        spec_ref=_SPEC_REF,
        summary=(
            f"{name}: two {operation} calls with {generator} gave the same output, "
            f"so the module used one {parameter} twice under one key"
        ),
        detail={
            "reported_ivs": [first.iv.hex(), second.iv.hex()],
            "repeated_output": second.output.hex(),
        },
    )


def wrong_wrap_iv(
    name: str, generator: CKG, operation: str, parameter: str, iv: bytes, rv: int | None = None
) -> C.Classification:
    """Record that a wrapped key does not open with the IV that the module reported."""
    what = (
        f"the generated IV was not written to {parameter}"
        if iv == PATTERN
        else f"the wrapped key does not open with the reported tag and IV in {parameter}"
    )
    return C.record_as(
        "wrong_result",
        kind="crypto",
        label=f"{name}:{operation} ({generator}): {what}",
        operation=operation,
        mechanism=name,
        spec_ref=_SPEC_REF,
        actual=rv,
        detail={"reported_iv": iv.hex()},
    )


class _NoImportError(Exception):
    """The module has no C_CreateObject."""


def _no_import(function: str, code: str) -> None:
    raise _NoImportError(f"{function}: {code}")


def make_key(rs: Any, case: AeadCase) -> tuple[int, bytes | None]:
    """An AES key of 256 bits or what the token has, and its value where it is known.

    A token that has only sensitive keys still gets the check: the outputs show a repeat
    without the value.
    """
    attrs: dict[Any, Any] = {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True}
    purpose = f"{case.name} generated-IV key"
    return key_with_value(
        rs,
        CKK_AES,
        attrs,
        purpose,
        lambda: gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose=purpose),
    )


def key_with_value(
    rs: Any, key_type: int, attrs: dict[Any, Any], purpose: str, hidden_key: Callable[[], int]
) -> tuple[int, bytes | None]:
    """A key and its value: imported, else generated and read, else ``hidden_key``.

    It has 32 bytes. An AES key has another size if the token does not make this one.
    """

    def known(size: int) -> tuple[int, bytes] | None:
        value = KEY_VALUE[:size]
        try:
            return secret_key_with_known_value(
                rs,
                lambda: import_secret_key_negotiated(
                    rs, key_type, value, attrs=attrs, purpose=purpose, on_unsupported=_no_import
                ),
                key_type=key_type,
                value=value,
                attrs=attrs,
            )
        except _NoImportError:
            pass
        except CkrAssertionError as exc:
            if not import_refused(exc):
                raise  # otherwise a readable generated key was refused too
            return None
        return readable_key(rs, key_type=key_type, size=size, attrs=attrs)

    if int(key_type) != CKK_AES:
        made = known(len(KEY_VALUE))
        return (hidden_key(), None) if made is None else made
    return aes_key_with_value(rs, 8 * len(KEY_VALUE), known, hidden_key)


def aes_key_with_value(
    rs: Any,
    bits: int,
    known: Callable[[int], tuple[int, bytes] | None],
    hidden_key: Callable[[], int],
) -> tuple[int, bytes | None]:
    """An AES key of ``bits`` bits, or of a size that the token has, and its value if possible.

    ``known`` gives a key of a number of bytes with its value, or None. Only the generation of
    ``hidden_key`` tells whether the size was the reason, so ``known`` may get a second chance.
    """
    made = known(bits // 8)
    if made is not None:
        return made
    key = hidden_key()
    length = aes_len(key)
    if length == bits // 8 or (made := known(length)) is None:
        return key, None
    destroy_quietly(rs.raw, rs.sh, key)
    return made


def _encrypt(
    rs: Any,
    session: int,
    case: AeadCase,
    key: int,
    generator: CKG,
    fixed_bits: int,
    *,
    count: int,
    operation: int,
    messages: list[Message],
) -> None:
    """Run one message operation and append its messages."""
    init = case.params(generator, fixed_bits)
    rv = start_message(rs.raw, session, "C_MessageEncryptInit", init, key)
    if rv != CKR_OK:
        raise _RefusedError("C_MessageEncryptInit", rv)
    refused = None
    for _ in range(count):
        packed = case.params(generator, fixed_bits)
        length = CK_ULONG(len(PLAINTEXT) + TAG_LEN)
        out = (ctypes.c_ubyte * length.value)()
        rv = int(
            rs.raw.C_EncryptMessage(
                session,
                byref(packed.params),
                ctypes.sizeof(packed.params),
                to_ubyte_buf(AAD),
                len(AAD),
                to_ubyte_buf(PLAINTEXT),
                len(PLAINTEXT),
                out,
                byref(length),
            )
        )
        if rv != CKR_OK:
            refused = _RefusedError("C_EncryptMessage", rv)
            break
        output = output_bytes("C_EncryptMessage", out, length.value) + packed.buffer_bytes(
            case.tag_buffer
        )
        messages.append(Message(session, operation, packed.buffer_bytes(case.iv_buffer), output))
    final = end_message(rs.raw, session, "C_MessageEncryptFinal")
    if refused is not None:
        raise refused
    expect_rv(final, CKR_OK, operation="C_MessageEncryptFinal")


def _finding(
    case: AeadCase, generator: CKG, reason: str, what: str, *, advice: str = "", **detail: Any
) -> C.Classification:
    return C.record_as(
        reason,
        kind="crypto",
        label=f"{case.name} {generator}: {what}",
        operation="C_EncryptMessage",
        mechanism=case.name,
        spec_ref=_SPEC_REF,
        summary=f"{case.name} with {generator}: {what}{advice}",
        detail=detail,
    )


_RESTART_ADVICE = (
    ". PKCS#11 v3.2 can be read both ways: each IV must be unique for a given session (6.13.7), "
    "but the initial IV counter is zero (6.13.2), and it does not say when the counter starts "
    "again. With such a module the caller must give new fixed bits, a new start value "
    "(CKG_GENERATE_COUNTER_XOR) or a new key for each C_MessageEncryptInit"
)


def _restarted(messages: list[Message], index: int, same: list[Message]) -> bool:
    """Whether the operation of messages[index] repeats earlier ones from their first message on.

    ``same`` are the earlier messages of the session that equal messages[index].
    """

    def outputs(operation: int) -> list[bytes]:
        return [m.output for m in messages[: index + 1] if m.operation == operation]

    current = outputs(messages[index].operation)
    return all(
        outputs(m.operation)[: len(current)] == current
        and outputs(m.operation).index(m.output) == len(current) - 1
        for m in same
    )


def judge(
    case: AeadCase,
    generator: CKG,
    messages: list[Message],
    *,
    key_value: bytes | None,
    fixed_bits: int = 0,
) -> list[C.Classification]:
    """Record what is wrong with the messages, all made with one key."""
    records: list[C.Classification] = []

    # The reported IV must be the used one. Without the key value, one IV for two different
    # outputs still shows that it is not.
    outputs: dict[bytes, bytes] = {}
    found = [(m, case.wrong_output(key_value, m)) for m in messages]
    for output, text in (
        ("tag", f"the tag in {case.tag_field} is wrong"),
        ("ciphertext", "the ciphertext is wrong"),
    ):
        bad = [m for m, what in found if what == output]
        if bad:
            records.append(
                _finding(
                    case,
                    generator,
                    "wrong_result",
                    f"{text}; the message does not open with it",
                    reported_iv=bad[0].iv.hex(),
                    ciphertext=bad[0].output[:-TAG_LEN].hex(),
                    tag=bad[0].output[-TAG_LEN:].hex(),
                    messages=f"{len(bad)} of {len(messages)}",
                )
            )
    wrong = [
        m
        for m, what in found
        if what == "iv" or (what is None and outputs.setdefault(m.iv, m.output) != m.output)
    ]
    if wrong:
        never_written = all(m.iv == PATTERN for m in wrong)
        records.append(
            _finding(
                case,
                generator,
                "wrong_result",
                f"the module did not write the generated IV to {case.iv_field}"
                if never_written
                else f"the IV in {case.iv_field} is not the one the message was encrypted with",
                reported_iv=wrong[0].iv.hex(),
                messages=f"{len(wrong)} of {len(messages)}",
            )
        )

    mask = ((1 << fixed_bits) - 1) << (IV_LEN * 8 - fixed_bits)
    wanted = int.from_bytes(PATTERN) & mask
    changed = next((m for m in messages if int.from_bytes(m.iv) & mask != wanted), None)
    if changed is not None:
        records.append(
            _finding(
                case,
                generator,
                "wrong_result",
                f"the first {fixed_bits} bits of the IV were to be kept and were changed",
                given_iv=PATTERN.hex(),
                reported_iv=changed.iv.hex(),
            )
        )

    scopes: set[tuple[str, bool]] = set()
    for index, message in enumerate(messages):
        may_restart = False
        same = [m for m in messages[:index] if m.output == message.output]
        if not same:
            continue
        if any(m.operation == message.operation for m in same):
            scope = "within one operation"
        elif any(m.session == message.session for m in same):
            scope = "after a new C_MessageEncryptInit in the same session"
            may_restart = generator in _COUNTER_GENERATORS and _restarted(
                messages, index, [m for m in same if m.session == message.session]
            )
        else:
            note(
                f"{case.name} {generator}: an IV was used again under the same key in a second "
                "session. PKCS#11 asks for unique IVs in one session only, but two different "
                "messages with one key and IV are no longer secret or authentic",
                ComplianceLevel.NOT_RECOMMENDED,
                reference=case.unique_per_key,
            )
            continue
        if (scope, may_restart) in scopes:
            continue
        scopes.add((scope, may_restart))
        records.append(
            _finding(
                case,
                generator,
                "honest_deviation" if may_restart else "wrong_result",
                f"an IV was used again under the same key {scope}; the same plaintext gave the "
                "same ciphertext and tag",
                advice=_RESTART_ADVICE if may_restart else "",
                reported_ivs=[m.iv.hex() for m in messages],
                repeated_ciphertext=message.output[:-TAG_LEN].hex(),
                repeated_tag=message.output[-TAG_LEN:].hex(),
            )
        )
    return records


def _judge_refusal(
    refused: _RefusedError, case: AeadCase, generator: CKG, fixed_bits: int, *, worked: bool
) -> None:
    label = f"{refused.function} ({case.name}, {generator}, {fixed_bits} fixed bits)"
    # "Modules must implement CKG_GENERATE. Modules may also reject ulIvFixedBits values which
    # are too large." So the other generators and fixed bits are optional.
    optional = generator != CKG_GENERATE or fixed_bits > 0
    if optional and not worked and refused.rv in MECH_PARAM_UNSUPPORTED_ERRORS:
        pytest.skip(f"{label}: not supported ({ckr_name(refused.rv)})")
    defined = is_standard_ckr(refused.rv) or is_vendor_defined_ckr(refused.rv)
    if not defined or refused.rv == CKR_DEVICE_ERROR:
        expect_rv(refused.rv, CKR_OK, context=label, operation=refused.function)
    C.xfail_as(
        "not_operational",
        kind="crypto",
        label=label,
        operation=refused.function,
        mechanism=case.name,
        actual=refused.rv,
        summary=f"{label}: refused with {ckr_name(refused.rv)}",
    )


def check_generated_ivs(
    rs: Any,
    case: AeadCase,
    generator: CKG,
    key: int,
    key_value: bytes | None,
    *,
    fixed_bits: int = 0,
    second_session: bool = True,
) -> None:
    """Encrypt one plaintext several times under one key and judge the generated IVs.

    Two messages in one operation and one after a second ``C_MessageEncryptInit``; with
    ``second_session`` also one there. The first operation needs its two messages: they tell a
    counter that starts again (0, 1, then 0) from one that takes its last value again (0, 1, 1).
    """
    messages: list[Message] = []
    stopped: Exception | None = None
    second = 0

    def encrypt(session: int, *, count: int, operation: int) -> None:
        _encrypt(
            rs,
            session,
            case,
            key,
            generator,
            fixed_bits,
            count=count,
            operation=operation,
            messages=messages,
        )

    try:
        encrypt(rs.sh, count=2, operation=1)
        encrypt(rs.sh, count=1, operation=2)
        if second_session:
            second = open_session(rs.raw, rs.slot_id, int(CKF_SERIAL_SESSION))
            encrypt(second, count=1, operation=3)
    except (_RefusedError, CkrAssertionError) as exc:
        stopped = exc  # what the messages so far show comes first
    finally:
        if second:
            close_session_quietly(rs.raw, second)
    records = judge(case, generator, messages, key_value=key_value, fixed_bits=fixed_bits)
    # A failure comes first. An expected one waits: what stopped the run may be worse.
    C.raise_strongest([record for record in records if record.outcome == "fail"])
    if key_value is None and messages:
        note(
            f"{case.name} {generator}: the module does not show the value of the key, so "
            f"the IV in {case.iv_field} was not checked against the one that was used",
            ComplianceLevel.STANDARD,
            reference=_SPEC_REF,
        )
    if isinstance(stopped, _RefusedError):
        _judge_refusal(stopped, case, generator, fixed_bits, worked=bool(messages))
    elif isinstance(stopped, CkrAssertionError):
        if stopped.rv != CKR_SESSION_COUNT:
            raise stopped
        note(
            f"{case.name}: the module has no second session, so generated IVs were compared "
            "in one session only",
            ComplianceLevel.STANDARD,
            reference=_SPEC_REF,
        )
    C.raise_strongest(records)
