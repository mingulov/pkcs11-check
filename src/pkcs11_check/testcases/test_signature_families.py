"""C_MessageSign*, C_MessageVerify* and C_VerifySignature* with every family of signatures.

A module may handle one kind of key right and another one wrong, so each question is asked once
for RSA PKCS #1 v1.5, RSA-PSS, ECDSA, EdDSA, ML-DSA, SLH-DSA, DSA and HMAC, with the first
mechanism of the family that the token offers. A client relies on two answers: that a signature
belongs to the message it gave, and that a genuine signature of another message is refused.

The keys are made once for the whole file.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, record_as, xfail_as
from pkcs11_check.raw import key_login
from pkcs11_check.raw.api import mechanism_flag_name
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import cut_short, output_bytes, output_of, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_SIGN,
    CKA_VERIFY,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_MULTI_MESSAGE,
    CKF_SIGN,
    CKF_VERIFY,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases import _verify_signature_operation as verify_signature
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently
from pkcs11_check.testcases._genuine_step import step_accepted
from pkcs11_check.testcases._kept_keys import KeptKeys
from pkcs11_check.testcases._key_pair_refusals import (
    refuses_another_type,
    refuses_without_permission,
)
from pkcs11_check.testcases._message_operation import (
    end_message,
    messages_in_parts_work,
    start_message,
)
from pkcs11_check.testcases._signature_policy import SIGNATURE_REJECT_RVS
from pkcs11_check.testcases._signature_schemes import (
    ANY_FAMILY,
    CUT,
    FAMILIES,
    MESSAGES,
    Scheme,
    Signer,
)
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._well_formed import fail_if_last_start_contradicts
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    fail_for_a_vendor_code,
    skip_without_function,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.test_call_order import judge_second_init

pytestmark = [pytest.mark.sign, pytest.mark.full]

_each_family = pytest.mark.parametrize("family", list(FAMILIES))


@pytest.fixture(scope="module")
def _kept_keys() -> Signer:
    return KeptKeys()


@pytest.fixture
def signer(p11_module_session: Any, _p11_module_session_holder: Any, _kept_keys: Signer) -> Signer:
    """The keys of this file, for the session of this test."""
    rs = p11_module_session
    return _kept_keys.use(rs, lambda: (rs.sh, _p11_module_session_holder.reopen_count))


def _require_functions(rs: Any, *functions: str) -> None:
    """Call this after the check of the flags that promise ``functions``."""
    available = rs.raw.available_function_names()
    for name in functions:
        if name not in available:
            xfail_as(
                "not_operational",
                kind="metadata",
                label=f"{name} missing",
                operation=name,
                inherit_mechanism=False,
                summary=f"the mechanism flags promise {name}, but the function list lacks it",
            )


def _offered(signer: Signer, families: tuple[str, ...], *flags: int) -> list[Scheme]:
    """The mechanisms of ``families`` with all ``flags``, or a skip that says what is missing."""
    found = [scheme for family in families for scheme in signer.listed(family, *flags)]
    if not found:
        wanted = " and ".join(mechanism_flag_name(flag) for flag in flags)
        if len(families) > 1:
            pytest.skip(f"the token lists no usual signature mechanism with {wanted}")
        names = ", ".join(each.name for each in FAMILIES[families[0]])
        pytest.skip(f"the token lists none of these mechanisms with {wanted}: {names}")
    return found


def _offered_in_parts(
    signer: Signer, families: tuple[str, ...], flag: int, *more: int
) -> list[Scheme]:
    """`_offered` for messages in parts, which CKF_MULTI_MESSAGE promises.

    A mechanism without that flag is taken as well if C_*MessageBegin works with it.
    """
    signs = flag == CKF_MESSAGE_SIGN
    offered = [
        scheme
        for scheme in _offered(signer, families, flag, *more)
        if (scheme.sign_parts if signs else scheme.verify_parts)
    ]
    if not offered:
        what = "sign" if signs else "verify"
        named = f"{families[0]} " if len(families) == 1 else ""
        pytest.skip(f"the {named}mechanisms of the token {what} a message only as a whole")
    promised = [
        each for each in offered if signer.rs.has_mechanism_flag(each.mechanism, CKF_MULTI_MESSAGE)
    ]
    if promised:
        return promised
    for scheme in offered:
        key = signer.key(scheme)
        handle, kind = (key.sign, "Sign") if signs else (key.verify, "Verify")
        if messages_in_parts_work(signer.rs, scheme.packed(), handle, kind):
            return [scheme]
    return _offered(signer, families, flag, CKF_MULTI_MESSAGE, *more)


def _start(signer: Signer, function: str, schemes: list[Scheme], *signed: bytes) -> Scheme:
    """Start with the first of ``schemes`` that the module takes, and return it.

    CKR_MECHANISM_INVALID says that this function does not have the mechanism. That is recorded,
    and the next one is tried. Any other refusal is about the request and ends the test.

    ``signed`` are the messages whose signature the test needs. C_Sign makes them first, because
    a module may allow only one operation at a time. C_VerifySignatureInit gets the first one.
    """
    rs = signer.rs

    def send(key: int, signature: bytes) -> int:
        packed = scheme.packed()
        if function == verify_signature.START:
            return verify_signature.start(rs.raw, rs.sh, packed, key, signature)
        return start_message(rs.raw, rs.sh, function, packed, key)

    unusable: BaseException | None = None
    for scheme in schemes:
        if function in signer.unsupported:
            # Ask without a key first, so that a function that does nothing costs no more keys.
            rv = send(0, bytes(64))
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                step_accepted(rs, rv, function, scheme.mechanism, "the start")
        try:
            key = signer.key(scheme)
            signatures = [signer.signature(scheme, data) for data in signed]
        except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
            unusable = unusable or exc
            continue
        except CkrAssertionError as exc:
            if not is_clean_refusal(exc):
                raise
            unusable = unusable or exc
            continue
        handle = key.sign if function == "C_MessageSignInit" else key.verify
        rv = send(handle, signatures[0] if signatures else b"")
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            signer.unsupported.add(function)
        what = "the start with a genuine signature" if signed else "the start"
        if rv == CKR_MECHANISM_INVALID and scheme is not schemes[-1]:
            fail_if_last_start_contradicts(rv, label=f"{scheme.name}: {what}")
            record_as(
                "not_operational",
                label=f"{function}({scheme.name}) refused",
                operation=function,
                mechanism=scheme.name,
                expected=CKR_OK,
                actual=rv,
                summary=f"{function} does not take {scheme.name}, although the token lists it",
            )
            continue
        step_accepted(rs, rv, function, scheme.mechanism, what)
        return scheme
    assert unusable is not None
    raise unusable


def _sign_message(rs: Any, data: bytes, room: int) -> tuple[int, bytes]:
    out, length = (ctypes.c_ubyte * room)(), CK_ULONG(room)
    given = to_ubyte_buf(data)
    rv = int(rs.raw.C_SignMessage(rs.sh, None, 0, given, len(data), out, byref(length)))
    return rv, output_of("C_SignMessage", rv, out, length.value)


def _sign_message_in_parts(rs: Any, data: bytes, room: int) -> tuple[str, int, bytes]:
    """The last function that was called, its answer and the signature."""
    rv = int(rs.raw.C_SignMessageBegin(rs.sh, None, 0))
    if rv != CKR_OK:
        return "C_SignMessageBegin", rv, b""
    out, length = (ctypes.c_ubyte * room)(), CK_ULONG(room)
    for part, output in ((data[:CUT], (None, None)), (data[CUT:], (out, byref(length)))):
        given = to_ubyte_buf(part)
        rv = int(rs.raw.C_SignMessageNext(rs.sh, None, 0, given, len(part), *output))
        if rv != CKR_OK:
            return "C_SignMessageNext", rv, b""
    return "C_SignMessageNext", rv, output_bytes("C_SignMessageNext", out, length.value)


def _started_with_login(signer: Signer, scheme: Scheme, rv: int) -> bool:
    """``rv`` is the answer to the first message. If the key wants a login, start again."""
    rs = signer.rs
    if not key_login.wanted(rs.raw, rs.sh, signer.key(scheme).sign, rv):
        return False
    end_message(rs.raw, rs.sh, "C_MessageSignFinal")
    _start(signer, "C_MessageSignInit", [scheme])
    return True


def _verify_message(rs: Any, data: bytes, signature: bytes) -> int:
    given, signed = to_ubyte_buf(data), to_ubyte_buf(signature)
    return int(rs.raw.C_VerifyMessage(rs.sh, None, 0, given, len(data), signed, len(signature)))


def _verify_message_in_parts(rs: Any, data: bytes, signature: bytes) -> tuple[str, int]:
    """The last function that was called, and its answer."""
    rv = int(rs.raw.C_VerifyMessageBegin(rs.sh, None, 0))
    if rv != CKR_OK:
        return "C_VerifyMessageBegin", rv
    for part, signed in ((data[:CUT], b""), (data[CUT:], signature)):
        given = (to_ubyte_buf(signed), len(signed)) if signed else (None, 0)
        rv = int(rs.raw.C_VerifyMessageNext(rs.sh, None, 0, to_ubyte_buf(part), len(part), *given))
        if rv != CKR_OK:
            break
    return "C_VerifyMessageNext", rv


def _require_refused(rv: int, function: str, scheme: Scheme, what: str) -> None:
    """The signature is genuine, but not for this message. CKR_OK accepts a forgery."""
    classify_negative_rv(
        rv,
        SIGNATURE_REJECT_RVS,
        label=f"{scheme.name}: {what}",
        kind="crypto",
        operation=function,
        mechanism=scheme.name,
    )


def _require_no_operation(rv: int, function: str, scheme: Scheme, after: str) -> None:
    """Nothing is active any more, so the module cannot carry on."""
    classify_negative_rv(
        rv,
        (CKR_OPERATION_NOT_INITIALIZED,),
        label=f"{scheme.name}: {function} after {after}",
        kind="lifecycle",
        operation=function,
        mechanism=scheme.name,
    )


def _judge_made(
    signer: Signer,
    scheme: Scheme,
    operation: str,
    made: list[tuple[bytes, bytes, str]],
    refused: tuple[int, str, str] | None,
    ended: int,
) -> None:
    """Judge the signatures of one operation first, then the answer that ``refused`` another one."""
    for data, signature, what in made:
        signer.require_genuine(scheme, data, signature, operation, what)
    if refused is not None:
        rv, function, what = refused
        step_accepted(signer.rs, rv, function, scheme.mechanism, what)
    else:
        step_accepted(signer.rs, ended, "C_MessageSignFinal", scheme.mechanism, "the end")
    for data, signature, what in made:
        signer.judge_parameters(scheme, data, signature, operation, what)


#: The message of `MESSAGES`, whose signature is given, and another one of the same size.
_OTHER_DATA = "a genuine signature of another message"
_OTHER_PART = "a genuine signature of a message with another second part"


@pytest.mark.message_based
@pytest.mark.v30
class TestMessageSignatures:
    """Many messages of one operation, which is what these functions are for."""

    @pytest.mark.needs_function("C_MessageSignInit")
    @_each_family
    def test_each_message_gets_its_own_signature(self, signer: Signer, family: str) -> None:
        """Three messages in one operation: every signature is checked for its message."""
        rs = signer.rs
        schemes = _offered(signer, (family,), CKF_MESSAGE_SIGN)
        _require_functions(rs, "C_SignMessage", "C_MessageSignFinal")
        scheme = _start(signer, "C_MessageSignInit", schemes)
        made = []
        refused = None
        try:
            for number, data in enumerate(MESSAGES, 1):
                what = f"signature {number} of one operation"
                room = signer.key(scheme).size + 64
                rv, signature = _sign_message(rs, data, room)
                if _started_with_login(signer, scheme, rv):
                    rv, signature = _sign_message(rs, data, room)
                if rv != CKR_OK:
                    refused = rv, "C_SignMessage", what
                    break
                made.append((data, signature, what))
        finally:
            ended = end_message(rs.raw, rs.sh, "C_MessageSignFinal")
        _judge_made(signer, scheme, "C_SignMessage", made, refused, ended)

    @pytest.mark.needs_function("C_MessageSignInit")
    @_each_family
    def test_each_message_in_parts_gets_its_own_signature(
        self, signer: Signer, family: str
    ) -> None:
        """Two messages in parts in one operation: both signatures are checked."""
        rs = signer.rs
        schemes = _offered_in_parts(signer, (family,), CKF_MESSAGE_SIGN)
        _require_functions(rs, "C_SignMessageBegin", "C_SignMessageNext", "C_MessageSignFinal")
        scheme = _start(signer, "C_MessageSignInit", schemes)
        made = []
        refused = None
        try:
            for number, data in enumerate(MESSAGES[:2], 1):
                what = f"signature {number} of one operation, of a message in parts"
                room = signer.key(scheme).size + 64
                function, rv, signature = _sign_message_in_parts(rs, data, room)
                if _started_with_login(signer, scheme, rv):
                    function, rv, signature = _sign_message_in_parts(rs, data, room)
                if rv != CKR_OK:
                    refused = rv, function, what
                    break
                made.append((data, signature, what))
        finally:
            ended = end_message(rs.raw, rs.sh, "C_MessageSignFinal")
        _judge_made(signer, scheme, "C_SignMessageNext", made, refused, ended)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    @_each_family
    def test_verify_message_refuses_other_data(self, signer: Signer, family: str) -> None:
        """Genuine, a signature of another message, genuine again: all in one operation.

        A refused signature does not end the operation, so the last message must still pass.
        """
        rs = signer.rs
        schemes = _offered(signer, (family,), CKF_MESSAGE_VERIFY, CKF_SIGN)
        _require_functions(rs, "C_VerifyMessage", "C_MessageVerifyFinal")
        scheme = _start(signer, "C_MessageVerifyInit", schemes, *MESSAGES[:2])
        try:
            for number, data in enumerate(MESSAGES[:2]):
                what = f"a genuine signature, message {2 * number + 1} of one operation"
                signature = signer.signature(scheme, data)
                rv = _verify_message(rs, data, signature)
                if not step_accepted(rs, rv, "C_VerifyMessage", scheme.mechanism, what):
                    return
                if number == 0:
                    rv = _verify_message(rs, MESSAGES[1], signature)
                    _require_refused(rv, "C_VerifyMessage", scheme, _OTHER_DATA)
        finally:
            ended = end_message(rs.raw, rs.sh, "C_MessageVerifyFinal")
        step_accepted(rs, ended, "C_MessageVerifyFinal", scheme.mechanism, "the end")

    @pytest.mark.needs_function("C_MessageVerifyInit")
    @_each_family
    def test_verify_message_in_parts_refuses_another_part(
        self, signer: Signer, family: str
    ) -> None:
        """C_VerifyMessageNext: a genuine signature, and the same with another second part."""
        rs = signer.rs
        schemes = _offered_in_parts(signer, (family,), CKF_MESSAGE_VERIFY, CKF_SIGN)
        _require_functions(
            rs, "C_VerifyMessageBegin", "C_VerifyMessageNext", "C_MessageVerifyFinal"
        )
        scheme = _start(signer, "C_MessageVerifyInit", schemes, MESSAGES[0])

        def send(last: bytes, signature: bytes, what: str) -> int | None:
            """Everything up to the verdict, which is returned."""
            rv = int(rs.raw.C_VerifyMessageBegin(rs.sh, None, 0))
            if not step_accepted(rs, rv, "C_VerifyMessageBegin", scheme.mechanism, what):
                return None
            part = to_ubyte_buf(MESSAGES[0][:CUT])
            rv = int(rs.raw.C_VerifyMessageNext(rs.sh, None, 0, part, len(part), None, 0))
            if not step_accepted(rs, rv, "C_VerifyMessageNext", scheme.mechanism, what):
                return None
            part, signed = to_ubyte_buf(last), to_ubyte_buf(signature)
            return int(
                rs.raw.C_VerifyMessageNext(rs.sh, None, 0, part, len(part), signed, len(signature))
            )

        try:
            signature = signer.signature(scheme, MESSAGES[0])
            what = "a genuine signature of a message in parts"
            rv = send(MESSAGES[0][CUT:], signature, what)
            if rv is None or not step_accepted(
                rs, rv, "C_VerifyMessageNext", scheme.mechanism, what
            ):
                return
            rv = send(MESSAGES[1][CUT:], signature, _OTHER_PART)
            if rv is None:
                return
            _require_refused(rv, "C_VerifyMessageNext", scheme, _OTHER_PART)
        finally:
            ended = end_message(rs.raw, rs.sh, "C_MessageVerifyFinal")
        step_accepted(rs, ended, "C_MessageVerifyFinal", scheme.mechanism, "the end")


#: direction -> start, one message, end, and the flag for C_GetMechanismInfo and C_SessionCancel
_MESSAGE = {
    "sign": ("C_MessageSignInit", "C_SignMessage", "C_MessageSignFinal", CKF_MESSAGE_SIGN),
    "verify": (
        "C_MessageVerifyInit",
        "C_VerifyMessage",
        "C_MessageVerifyFinal",
        CKF_MESSAGE_VERIFY,
    ),
}


_IN_PARTS = {
    "sign": ("C_SignMessageBegin", "C_SignMessageNext"),
    "verify": ("C_VerifyMessageBegin", "C_VerifyMessageNext"),
}


@pytest.mark.message_based
@pytest.mark.v30
class TestMessageOperationLife:
    """When an operation of the message functions is active, and when not."""

    def _begin(self, signer: Signer, direction: str) -> tuple[Scheme, Callable[[], int]]:
        """Start an operation. The second value sends it one genuine message."""
        rs = signer.rs
        init, one, final, flag = _MESSAGE[direction]
        if direction == "sign":
            schemes = _offered(signer, ANY_FAMILY, flag)
            _require_functions(rs, init, one, final)
            scheme = _start(signer, init, schemes)
            return scheme, lambda: _sign_message(rs, MESSAGES[0], signer.key(scheme).size + 64)[0]
        schemes = _offered(signer, ANY_FAMILY, flag, CKF_SIGN)
        _require_functions(rs, init, one, final)
        scheme = _start(signer, init, schemes, MESSAGES[0])
        signature = signer.signature(scheme, MESSAGES[0])
        return scheme, lambda: _verify_message(rs, MESSAGES[0], signature)

    @pytest.mark.needs_function("C_MessageSignInit")
    @pytest.mark.parametrize("direction", list(_MESSAGE))
    def test_no_message_after_final(self, signer: Signer, direction: str) -> None:
        """After C_Message*Final there is no operation: another message needs a new start."""
        rs = signer.rs
        _init, one, final, _flag = _MESSAGE[direction]
        scheme, send = self._begin(signer, direction)
        try:
            rv = send()
        finally:
            ended = end_message(rs.raw, rs.sh, final)
        if not step_accepted(rs, rv, one, scheme.mechanism, "one genuine message"):
            return
        if not step_accepted(rs, ended, final, scheme.mechanism, "the end"):
            return
        _require_no_operation(send(), one, scheme, final)

    def _begin_in_parts(self, signer: Signer, direction: str) -> tuple[Scheme, bool]:
        """Start an operation, and send it one genuine message in parts. Was that accepted?"""
        rs = signer.rs
        init, _one, final, flag = _MESSAGE[direction]
        begin, following = _IN_PARTS[direction]
        signs = direction == "sign"
        schemes = _offered_in_parts(signer, ANY_FAMILY, flag, *(() if signs else (CKF_SIGN,)))
        _require_functions(rs, init, begin, following, final)
        scheme = _start(signer, init, schemes, *(() if signs else MESSAGES[:2]))
        try:
            if signs:
                room = signer.key(scheme).size + 64
                function, rv, _ = _sign_message_in_parts(rs, MESSAGES[1], room)
                if _started_with_login(signer, scheme, rv):
                    function, rv, _ = _sign_message_in_parts(rs, MESSAGES[1], room)
            else:
                signature = signer.signature(scheme, MESSAGES[1])
                function, rv = _verify_message_in_parts(rs, MESSAGES[1], signature)
            return scheme, step_accepted(rs, rv, function, scheme.mechanism, "a message in parts")
        except BaseException:
            end_message(rs.raw, rs.sh, final)
            raise

    def _first_part(self, signer: Signer, scheme: Scheme, direction: str) -> bool:
        """Begin the next message with its first part. Was that accepted?"""
        rs, what = signer.rs, "the first part of the second message"
        begin, following = _IN_PARTS[direction]
        rv = int(getattr(rs.raw, begin)(rs.sh, None, 0))
        if not step_accepted(rs, rv, begin, scheme.mechanism, what):
            return False
        part = to_ubyte_buf(MESSAGES[0][:CUT])
        none = (None, None) if direction == "sign" else (None, 0)
        rv = int(getattr(rs.raw, following)(rs.sh, None, 0, part, len(part), *none))
        return step_accepted(rs, rv, following, scheme.mechanism, what)

    def _small_buffer(
        self, signer: Signer, scheme: Scheme, function: str, sent: bytes
    ) -> tuple[bytes, str] | None:
        """``sent``, with room for a signature that lacks one byte, and then with enough room.

        The signature and what it is, or None if the module may refuse it.
        """
        rs, size, name = signer.rs, signer.key(scheme).size, scheme.name
        label = f"{name}: {function} with a buffer of {size - 1} bytes for {size}"
        given = to_ubyte_buf(sent)

        def call(out: Any, length: Any) -> int:
            return int(
                getattr(rs.raw, function)(rs.sh, None, 0, given, len(sent), out, byref(length))
            )

        # The buffer is larger than the module is told, so that a fault does no harm here.
        out, length = to_ubyte_buf(bytes([0xA5]) * (size + 64)), CK_ULONG(size - 1)
        rv = call(out, length)
        if rv == CKR_OPERATION_NOT_INITIALIZED:  # that is no answer to the buffer
            step_accepted(rs, rv, function, scheme.mechanism, "the second message")
        fail_for_a_vendor_code(rv, CKR_BUFFER_TOO_SMALL, label=label, operation=function)
        past = bytes(out[size - 1 :]) != bytes([0xA5]) * 65
        if rv != CKR_BUFFER_TOO_SMALL or length.value < size or past:
            wrote = " and wrote past the end of the buffer" if past else ""
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation=function,
                mechanism=name,
                expected=CKR_BUFFER_TOO_SMALL,
                actual=rv,
                summary=f"{label} answered {ckr_name(rv)} and the size {length.value}{wrote}, "
                f"but a client needs CKR_BUFFER_TOO_SMALL and at least {size} to go on",
            )
        what = "the same message again after CKR_BUFFER_TOO_SMALL"
        room = max(size + 64, min(length.value, 1 << 16))
        out, length = (ctypes.c_ubyte * room)(), CK_ULONG(room)
        rv = call(out, length)
        if not step_accepted(rs, rv, function, scheme.mechanism, what):
            return None
        return output_of(function, rv, out, length.value), what

    @pytest.mark.needs_function("C_MessageSignInit")
    @pytest.mark.parametrize("direction", list(_MESSAGE))
    def test_second_start(self, signer: Signer, direction: str) -> None:
        """A process for messages is active, and the same function starts one again."""
        rs = signer.rs
        init, _one, final, _flag = _MESSAGE[direction]
        scheme, _send = self._begin(signer, direction)
        key = signer.key(scheme)
        try:
            handle = key.sign if direction == "sign" else key.verify
            rv = int(getattr(rs.raw, init)(rs.sh, scheme.packed().byref(), handle))
        finally:
            end_message(rs.raw, rs.sh, final)
        judge_second_init(init, rv)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_a_small_buffer_keeps_the_operation(self, signer: Signer) -> None:
        """A buffer one byte too small: CKR_BUFFER_TOO_SMALL, the size, and another try works."""
        rs = signer.rs
        scheme, send = self._begin(signer, "sign")
        data = MESSAGES[0]
        try:
            # A module that refuses this message with enough room says nothing about the buffer.
            what = "a message before the one with a small buffer"
            if not step_accepted(rs, send(), "C_SignMessage", scheme.mechanism, what):
                return
            made = self._small_buffer(signer, scheme, "C_SignMessage", data)
        finally:
            end_message(rs.raw, rs.sh, "C_MessageSignFinal")
        if made is not None:
            signer.require_genuine(scheme, data, made[0], "C_SignMessage", made[1])

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_a_small_buffer_keeps_the_message_in_parts(self, signer: Signer) -> None:
        """The same with C_SignMessageNext: the last part comes again, and counts once."""
        rs, data, made = signer.rs, MESSAGES[0], None
        scheme, goes_on = self._begin_in_parts(signer, "sign")
        try:
            if goes_on and self._first_part(signer, scheme, "sign"):
                made = self._small_buffer(signer, scheme, "C_SignMessageNext", data[CUT:])
        finally:
            end_message(rs.raw, rs.sh, "C_MessageSignFinal")
        if made is not None:
            signer.require_genuine(scheme, data, made[0], "C_SignMessageNext", made[1])

    @pytest.mark.needs_function("C_MessageSignInit")
    @pytest.mark.parametrize("direction", list(_MESSAGE))
    def test_an_error_ends_the_message(self, signer: Signer, direction: str) -> None:
        """A C_SignMessageNext "with a NULL pulSignatureLen which results in an error terminates
        the current message signature operation" (v3.2, 5.14.4), and so for C_VerifyMessageNext
        (5.16.4). The error comes from data that is not there."""
        rs, rest = signer.rs, MESSAGES[0][CUT:]
        final, following = _MESSAGE[direction][2], _IN_PARTS[direction][1]
        scheme, goes_on = self._begin_in_parts(signer, direction)
        call, size = getattr(rs.raw, following), signer.key(scheme).size
        try:
            if not goes_on or not self._first_part(signer, scheme, direction):
                return
            none = (None, None) if direction == "sign" else (None, 0)
            refused = int(call(rs.sh, None, 0, None, 16, *none))
            if refused == CKR_OK:
                pytest.skip(f"{following} takes a part without data, so no error ended the message")
            if direction == "sign":
                last: tuple[Any, Any] = (ctypes.c_ubyte * (size + 64))(), byref(CK_ULONG(size + 64))
            else:
                signature = signer.signature(scheme, MESSAGES[0])
                last = to_ubyte_buf(signature), len(signature)
            rv = int(call(rs.sh, None, 0, to_ubyte_buf(rest), len(rest), *last))
        finally:
            end_message(rs.raw, rs.sh, final)
        after = f"a call without data, which got {ckr_name(refused)}"
        if rv in (CKR_OK, CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE):
            label = f"{scheme.name}: {following} after {after}"
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation=following,
                mechanism=scheme.name,
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=rv,
                summary=f"{label}: {ckr_name(rv)}, so the message went on. The error ends it",
            )
        _require_no_operation(rv, following, scheme, after)

    @pytest.mark.needs_function("C_SessionCancel")
    @pytest.mark.parametrize("direction", list(_MESSAGE))
    def test_session_cancel_ends_the_operation(self, signer: Signer, direction: str) -> None:
        """C_SessionCancel with the flag of the operation ends it: no more messages."""
        rs = signer.rs
        init, one, final, flag = _MESSAGE[direction]
        scheme, send = self._begin(signer, direction)
        rv = int(rs.raw.C_SessionCancel(rs.sh, int(flag)))
        cancelled = f"C_SessionCancel({mechanism_flag_name(flag)})"
        if rv != CKR_OK:
            end_message(rs.raw, rs.sh, final)
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                pytest.skip("C_SessionCancel returns CKR_FUNCTION_NOT_SUPPORTED")
            classify_negative_rv(
                rv,
                (CKR_OPERATION_CANCEL_FAILED,),
                label=f"{scheme.name}: {cancelled} for an active operation",
                operation="C_SessionCancel",
                mechanism=scheme.name,
            )
            return
        rv = send()
        if rv != CKR_OPERATION_NOT_INITIALIZED:
            end_message(rs.raw, rs.sh, final)
        if rv == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{scheme.name}: {cancelled} did not end the operation",
                operation="C_SessionCancel",
                mechanism=scheme.name,
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=rv,
                summary=f"{cancelled} answered CKR_OK, but {one} still works in the operation "
                f"that {init} started",
            )
        _require_no_operation(rv, one, scheme, cancelled)


@pytest.mark.v32
@pytest.mark.needs_function("C_VerifySignatureInit")
class TestVerifySignature:
    """The signature comes first, and the verdict comes with the last data."""

    def _genuine(self, signer: Signer, families: tuple[str, ...], *functions: str) -> Scheme:
        """Start the verification of the genuine signature of the first message."""
        rs = signer.rs
        schemes = _offered(signer, families, CKF_SIGN, CKF_VERIFY)
        available = rs.raw.available_function_names()
        for name in functions:
            if name not in available:
                skip_without_function(rs, name, schemes[0].mechanism, CKF_VERIFY)
        if len(functions) == 2:
            parts = [scheme for scheme in schemes if scheme.sign_parts]
            if not parts:
                pytest.skip(f"the {families[0]} mechanisms of the token take data only as a whole")
            schemes = parts
        return _start(signer, verify_signature.START, schemes, MESSAGES[0])

    def _start_again(self, signer: Signer, scheme: Scheme, signature: bytes) -> int:
        rs = signer.rs
        key = signer.key(scheme).verify
        return verify_signature.start(rs.raw, rs.sh, scheme.packed(), key, signature)

    @_each_family
    def test_other_data_is_refused(self, signer: Signer, family: str) -> None:
        """C_VerifySignature takes a genuine signature, and refuses it for another message."""
        rs = signer.rs
        scheme = self._genuine(signer, (family,), "C_VerifySignature")
        rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
        what = "a genuine signature"
        if not step_accepted(rs, rv, "C_VerifySignature", scheme.mechanism, what):
            return
        rv = self._start_again(signer, scheme, signer.signature(scheme, MESSAGES[0]))
        if not step_accepted(rs, rv, verify_signature.START, scheme.mechanism, what):
            return
        rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[1])
        _require_refused(rv, "C_VerifySignature", scheme, _OTHER_DATA)

    @_each_family
    def test_another_part_is_refused(self, signer: Signer, family: str) -> None:
        """C_VerifySignatureFinal: a genuine signature, and the same with another second part."""
        rs = signer.rs
        parts = "C_VerifySignatureUpdate", "C_VerifySignatureFinal"
        scheme = self._genuine(signer, (family,), *parts)

        def send(last: bytes, what: str) -> int | None:
            """The data in two parts and the verdict, or None if the test has to end."""
            for part in (MESSAGES[0][:CUT], last):
                rv = int(rs.raw.C_VerifySignatureUpdate(rs.sh, to_ubyte_buf(part), len(part)))
                if rv != CKR_OK:
                    verify_signature.abandon(rs.raw, rs.sh)
                    step_accepted(rs, rv, parts[0], scheme.mechanism, what)
                    return None
            return verify_signature.finish(rs.raw, rs.sh)

        what = "a genuine signature of data in parts"
        rv = send(MESSAGES[0][CUT:], what)
        if rv is None or not step_accepted(rs, rv, parts[1], scheme.mechanism, what):
            return
        rv = self._start_again(signer, scheme, signer.signature(scheme, MESSAGES[0]))
        if not step_accepted(rs, rv, verify_signature.START, scheme.mechanism, what):
            return
        rv = send(MESSAGES[1][CUT:], _OTHER_PART)
        if rv is not None:
            _require_refused(rv, parts[1], scheme, _OTHER_PART)

    def test_wrong_length_is_refused(self, signer: Signer) -> None:
        """A signature that is one byte short or long, refused by the start or by the verdict."""
        rs = signer.rs
        scheme = self._genuine(signer, ANY_FAMILY, "C_VerifySignature")
        rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
        what = "a genuine signature"
        if not step_accepted(rs, rv, "C_VerifySignature", scheme.mechanism, what):
            return
        genuine = signer.signature(scheme, MESSAGES[0])
        for wrong, signature in (
            ("short", cut_short(genuine, len(genuine) - 1)),
            ("long", genuine + b"\0"),
        ):
            function = verify_signature.START
            rv = self._start_again(signer, scheme, signature)
            if rv == CKR_OK:
                function = "C_VerifySignature"
                rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
            _require_refused(rv, function, scheme, f"a signature that is one byte too {wrong}")

    def test_a_null_mechanism_cancels(self, signer: Signer) -> None:
        """C_VerifySignatureInit without a mechanism ends the active operation."""
        rs = signer.rs
        scheme = self._genuine(signer, ANY_FAMILY, "C_VerifySignature")
        rv = int(rs.raw.C_VerifySignatureInit(rs.sh, None, 0, None, 0))
        cancelled = "C_VerifySignatureInit(NULL)"
        if rv != CKR_OK:
            verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])  # this ends the operation
            classify_negative_rv(
                rv,
                (CKR_OPERATION_CANCEL_FAILED,),
                label=f"{scheme.name}: {cancelled} for an active operation",
                operation=verify_signature.START,
                mechanism=scheme.name,
            )
            return
        rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
        if rv == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{scheme.name}: {cancelled} did not end the operation",
                operation=verify_signature.START,
                mechanism=scheme.name,
                expected=CKR_OPERATION_NOT_INITIALIZED,
                actual=rv,
                summary=f"{cancelled} answered CKR_OK, but C_VerifySignature still verified the "
                "signature of the operation",
            )
        _require_no_operation(rv, "C_VerifySignature", scheme, cancelled)

    def test_a_verdict_ends_the_operation(self, signer: Signer) -> None:
        """After C_VerifySignature the session can start the next operation."""
        rs = signer.rs
        scheme = self._genuine(signer, ANY_FAMILY, "C_VerifySignature")
        rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
        what = "a genuine signature"
        if not step_accepted(rs, rv, "C_VerifySignature", scheme.mechanism, what):
            return
        signature = to_ubyte_buf(signer.signature(scheme, MESSAGES[0]))
        key, mechanism = signer.key(scheme).verify, scheme.packed()
        # Not with `verify_signature.start`, which cancels an old operation and tries again.
        rv = int(
            rs.raw.C_VerifySignatureInit(rs.sh, mechanism.byref(), key, signature, len(signature))
        )
        if rv == CKR_OPERATION_ACTIVE:
            verify_signature.abandon(rs.raw, rs.sh)
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{scheme.name}: C_VerifySignature did not end the operation",
                operation="C_VerifySignature",
                mechanism=scheme.name,
                expected=CKR_OK,
                actual=rv,
                summary="C_VerifySignature gave its verdict, which always ends the operation, "
                "but the next C_VerifySignatureInit answered CKR_OPERATION_ACTIVE",
            )
        what = "the next operation"
        if step_accepted(rs, rv, verify_signature.START, scheme.mechanism, what):
            rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
            step_accepted(rs, rv, "C_VerifySignature", scheme.mechanism, what)

    @pytest.mark.negative
    def test_a_key_that_is_gone_is_refused(self, signer: Signer) -> None:
        """The handle had the key that made the signature, and worked with it before."""
        rs = signer.rs
        scheme = self._genuine(signer, ANY_FAMILY, "C_VerifySignature")
        rv = verify_signature.verify(rs.raw, rs.sh, MESSAGES[0])
        if not step_accepted(rs, rv, "C_VerifySignature", scheme.mechanism, "a genuine signature"):
            return
        key = signer.own_key(scheme)
        for handle in {key.sign, key.verify}:
            expect_rv(rs.raw.C_DestroyObject(rs.sh, handle), CKR_OK, operation="C_DestroyObject")
        given = signer.signature(scheme, MESSAGES[0])
        rv = verify_signature.start(rs.raw, rs.sh, scheme.packed(), key.verify, given)
        if rv == CKR_OK:
            verify_signature.abandon(rs.raw, rs.sh)
        classify_negative_rv(
            rv,
            (CKR_KEY_HANDLE_INVALID,),
            label=f"{verify_signature.START} with the handle of a destroyed key",
            kind="lifecycle",
            operation=verify_signature.START,
            mechanism=scheme.name,
        )

    @pytest.mark.negative
    def test_a_second_start_is_refused(self, signer: Signer) -> None:
        """Section 5.1.6: an active operation "prevents Cryptoki from activating" another one.

        A module that begins anew is told as for C_SignInit: the first operation is lost, and
        the application did not ask for that with a NULL mechanism.
        """
        rs = signer.rs
        scheme = self._genuine(signer, ANY_FAMILY, "C_VerifySignature")
        given = to_ubyte_buf(signer.signature(scheme, MESSAGES[0]))
        key, mechanism = signer.key(scheme).verify, scheme.packed()
        # Not with `verify_signature.start`, which cancels an old operation and tries again.
        rv = int(rs.raw.C_VerifySignatureInit(rs.sh, mechanism.byref(), key, given, len(given)))
        verify_signature.abandon(rs.raw, rs.sh)
        label = f"{scheme.name}: a second {verify_signature.START} in an active operation"
        if rv == CKR_OK:
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label=label,
                operation=verify_signature.START,
                mechanism=scheme.name,
                expected=CKR_OPERATION_ACTIVE,
                actual=rv,
                summary=f"{label} answered CKR_OK, and the first operation is lost",
            )
        classify_negative_rv(
            rv,
            (CKR_OPERATION_ACTIVE,),
            label=label,
            operation=verify_signature.START,
            mechanism=scheme.name,
        )


@pytest.mark.negative
@pytest.mark.needs_function("C_VerifySignatureInit")
class TestRegistryKeys:
    """Every signature mechanism, as the tests of `test_mech_negative` for C_VerifyInit."""

    def _ask(self, judge: Callable[[Any, MechEntry, str], None], rs: Any, entry: MechEntry) -> None:
        if entry.config and entry.config.param_recipe.style == "otp":
            pytest.skip("C_Sign gives a one-time password in a structure and not as a signature")
        judge(rs, entry, verify_signature.START)

    def test_registry_verify_signature_wrong_key_type(
        self, p11_raw_session: Any, mech_sign_entry: MechEntry
    ) -> None:
        self._ask(refuses_another_type, p11_raw_session, mech_sign_entry)

    def test_registry_verify_signature_without_flag(
        self, p11_raw_session: Any, mech_sign_entry: MechEntry
    ) -> None:
        self._ask(refuses_without_permission, p11_raw_session, mech_sign_entry)


#: start -> the flags that offer it, and the attribute that the key needs
_PERMISSION = {
    "C_MessageSignInit": (CKF_MESSAGE_SIGN, CKA_SIGN),
    "C_MessageVerifyInit": (CKF_MESSAGE_VERIFY, CKA_VERIFY),
    "C_VerifySignatureInit": (CKF_VERIFY, CKA_VERIFY),
}


@pytest.mark.negative
class TestKeyWithoutPermission:
    """A key pair that was made for another use must not sign or verify by these functions."""

    def _check(self, signer: Signer, function: str, family: str) -> None:
        rs = signer.rs
        flag, attribute = _PERMISSION[function]
        families = ("ECDSA",) if family == "ECDSA" else ("RSA_PKCS", "RSA_PSS")
        schemes = [scheme for each in families for scheme in signer.listed(each, flag)]
        if not schemes:
            pytest.skip(f"the token lists no {family} mechanism with {mechanism_flag_name(flag)}")
        pair = signer.pair_that_must_not_sign(family)
        key = pair.sign if attribute == CKA_SIGN else pair.verify
        for scheme in schemes:
            packed = scheme.packed()
            if function == verify_signature.START:
                given = bytes([1]) * pair.size
                rv = verify_signature.start(rs.raw, rs.sh, packed, key, given)
            else:
                rv = start_message(rs.raw, rs.sh, function, packed, key)
            if rv not in (CKR_MECHANISM_INVALID, CKR_FUNCTION_NOT_SUPPORTED):
                break
        else:
            pytest.skip(f"{function} takes no {family} mechanism ({ckr_name(rv)})")
        name = ATTR_NAMES[int(attribute)]
        label = f"{function}({scheme.name}) with a key that has {name}=FALSE"
        if rv != CKR_OK:
            classify_refusal(
                rv,
                (CKR_KEY_FUNCTION_NOT_PERMITTED,),
                label=label,
                kind="policy",
                operation=function,
                mechanism=scheme.name,
            )
            return
        if function == verify_signature.START:
            verify_signature.abandon(rs.raw, rs.sh)
        else:
            end_message(rs.raw, rs.sh, function.replace("Init", "Final"))
        fail_if_made_differently(rs, key, int(attribute), False, "C_GenerateKeyPair")
        fail_as(
            "self_contradiction",
            kind="policy",
            label=label,
            operation=function,
            mechanism=scheme.name,
            expected=CKR_KEY_FUNCTION_NOT_PERMITTED,
            actual=rv,
            summary=f"{label} answered CKR_OK: the key works although its owner forbade this use",
        )

    @pytest.mark.message_based
    @pytest.mark.v30
    @pytest.mark.needs_function("C_MessageSignInit")
    @pytest.mark.parametrize("family", ["RSA", "ECDSA"])
    def test_message_sign_init_refuses_it(self, signer: Signer, family: str) -> None:
        self._check(signer, "C_MessageSignInit", family)

    @pytest.mark.message_based
    @pytest.mark.v30
    @pytest.mark.needs_function("C_MessageVerifyInit")
    @pytest.mark.parametrize("family", ["RSA", "ECDSA"])
    def test_message_verify_init_refuses_it(self, signer: Signer, family: str) -> None:
        self._check(signer, "C_MessageVerifyInit", family)

    @pytest.mark.v32
    @pytest.mark.needs_function("C_VerifySignatureInit")
    @pytest.mark.parametrize("family", ["RSA", "ECDSA"])
    def test_verify_signature_init_refuses_it(self, signer: Signer, family: str) -> None:
        self._check(signer, "C_VerifySignatureInit", family)
