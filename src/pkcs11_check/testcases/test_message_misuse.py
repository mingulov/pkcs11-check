"""Wrong parameters in the calls for a message, and classic calls while only messages are active.

The functions that start the message operations have their tests in `test_mech_message.py`. Here
the start is right, and a later call is not. Before each wrong call the same one with the right
input works, so a refusal is about what is wrong in it.

What the standard says (PKCS#11 v3.2): ``pParameter`` gives "any mechanism-specific parameters for
the message operation" (sections 5.9.2, 5.11.2, 5.14.2 and 5.16.2). It defines them only for the
AEAD mechanisms (6.13 and 6.59), whose structure goes to the start and to each message. For the
others it does not say whether a message takes the parameter of the start again, or nothing. So
a module may do either, but it has to say what it does not take with a code for that.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import PackedMechanism, mech_eddsa
from pkcs11_check.raw.pack_mechanisms import mech_pss
from pkcs11_check.raw.recipes import output_of, to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, refusal_name
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_MESSAGE_SIGN,
    CKG_MGF1_SHA256,
    CKM_EDDSA,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _generated_iv as generated_iv
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._genuine_step import step_accepted
from pkcs11_check.testcases._kept_keys import KeptKeys
from pkcs11_check.testcases._message_case import (
    DECRYPT,
    ENCRYPT,
    NOTHING,
    SIGN,
    VERIFY,
    Direction,
    MessageCase,
    Parameter,
    message_case,
)
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._signature_schemes import MESSAGES, Scheme, Signer
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    is_refusal_without_a_reason,
    negative_rv_record,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.test_message_crypto import _require_message_functions
from pkcs11_check.testcases.test_message_encrypt_aead import DECRYPT as DECRYPT_AEAD
from pkcs11_check.testcases.test_message_encrypt_aead import ENCRYPT as ENCRYPT_AEAD
from pkcs11_check.testcases.test_message_encrypt_aead import FIRST, Way, _ready

pytestmark = [pytest.mark.message_based, pytest.mark.v30]

#: The return lists of the calls for a message have both codes.
_BAD_PARAMETER_RVS = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)


# --- The parameter of a message ---------------------------------------------------------------


def _judge_output(case: MessageCase, what: str, output: bytes) -> bool:
    """Whether the output is known to be right. A wrong one ends the test."""
    right = case.is_right(output)
    if right is False:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{case.name}: {case.direction.message} with {what}",
            operation=case.direction.message,
            mechanism=case.name,
            expected="the result for the parameter of the start",
            actual=CKR_OK,
            summary=f"{case.name}: {case.direction.message} with {what} answered CKR_OK, but the "
            "result is not that of the same operation with the classic functions",
        )
    return bool(right)


def _judge_valid(case: MessageCase, answers: dict[str, int]) -> list[Classification]:
    """Judge the answers to the forms of a right message. One form has to work at least."""
    function, records = case.direction.message, []
    works = CKR_OK in answers.values()
    for what, rv in answers.items():
        label = f"{case.name}: {function} with {what}"
        if rv == CKR_OK:
            continue
        fail_if_code_calls_invalid(rv, function, label=label, mechanism=case.name)
        if rv == CKR_OPERATION_NOT_INITIALIZED:  # right after an accepted start
            step_accepted(case.rs, rv, function, case.entry.mech_id, what)
        record = negative_rv_record(
            rv,
            _BAD_PARAMETER_RVS,
            label=label,
            operation=function,
            mechanism=case.name,
            summary=f"{label} is refused with {refusal_name(rv)}, which does not say that the "
            "parameter is the reason",
        )
        records += [record] if record is not None else []
        if works and record is None and what != "no parameter":
            note(
                f"{function} ({case.name}) refuses the parameter that {case.direction.init} took, "
                "and works without one. The standard does not say which form is right",
                ComplianceLevel.EXTENDED,
                reference="PKCS#11 v3.2 section 5.9.2",
                test_id=function,
            )
    if not works:
        what, rv = next(iter(answers.items()))
        xfail_as(
            "not_operational",
            kind="crypto",
            label=f"{case.name}: {function}",
            operation=function,
            mechanism=case.name,
            expected=CKR_OK,
            actual=rv,
            summary=f"{case.name}: {function} refuses a valid message after an accepted start, "
            f"with {' and with '.join(answers)} ({refusal_name(rv)})",
        )
    return records


def _wrong_parameter(case: MessageCase) -> tuple[str, Parameter]:
    """The right parameter with one byte less, or one byte for a mechanism that has none.

    Behind it is as much memory as a module may read by mistake.
    """
    right = case.parameter
    if not right.length:
        return "a parameter of 1 byte that the mechanism does not have", Parameter(
            (ctypes.c_ubyte * 256)(), 1
        )
    size = right.length - 1
    return f"a parameter of {size} bytes instead of {right.length}", right._replace(length=size)


def _check_message_parameter(rs: RawSession, entry: MechEntry, direction: Direction) -> None:
    """A right message in each form, and then one with a parameter of a wrong length."""
    _require_message_functions(rs, direction.init, direction.message, direction.final)
    with message_case(rs, entry, direction) as case:
        own = {"the parameter of the start": case.parameter} if case.parameter.length else {}
        # Section 6.13.3 wants the structure of an AEAD in each message.
        forms = own if case.is_aead else {"no parameter": NOTHING, **own}
        answers = {}
        for what, parameter in forms.items():
            answers[what], output = case.one(parameter)
            if answers[what] == CKR_OK:
                _judge_output(case, what, output)
        # "Typically, pParameter is an initialization vector (IV) or nonce" (section 5.9.2).
        iv = None if case.is_aead or CKR_OK in answers.values() else case.iv_alone
        if iv is not None:
            what = "the IV of the start alone"
            answers[what], output = case.one(iv)
            if answers[what] == CKR_OK:
                _judge_output(case, what, output)
        records = _judge_valid(case, answers)
        what, parameter = _wrong_parameter(case)
        rv, output = case.one(parameter)
        if rv == CKR_OK and not case.is_aead:
            _judge_output(case, what, output)
            note(
                f"{direction.message} ({case.name}) answered CKR_OK for a parameter of a wrong "
                f"length, and worked with that of {direction.init}. The standard defines no "
                "parameter for these messages, so a client does not notice its mistake",
                ComplianceLevel.EXTENDED,
                reference="PKCS#11 v3.2 section 5.9.2",
                test_id=direction.message,
            )
        else:
            record = negative_rv_record(
                rv,
                _BAD_PARAMETER_RVS,
                label=f"{case.name}: {direction.message} with a parameter of a wrong length",
                operation=direction.message,
                mechanism=case.name,
                summary=f"{case.name}: {direction.message} with {what} answered {ckr_name(rv)}",
            )
            records += [record] if record is not None else []
    raise_strongest(records)


class TestMessageParameter:
    """Each call for a message refuses a parameter of a wrong length, for each mechanism."""

    @pytest.mark.needs_function("C_MessageEncryptInit")
    def test_encrypt(
        self, p11_module_session: RawSession, mech_message_encrypt_entry: MechEntry
    ) -> None:
        _check_message_parameter(p11_module_session, mech_message_encrypt_entry, ENCRYPT)

    @pytest.mark.needs_function("C_MessageDecryptInit")
    def test_decrypt(
        self, p11_module_session: RawSession, mech_message_decrypt_entry: MechEntry
    ) -> None:
        _check_message_parameter(p11_module_session, mech_message_decrypt_entry, DECRYPT)

    @pytest.mark.needs_function("C_MessageSignInit")
    def test_sign(self, p11_module_session: RawSession, mech_message_sign_entry: MechEntry) -> None:
        _check_message_parameter(p11_module_session, mech_message_sign_entry, SIGN)

    @pytest.mark.needs_function("C_MessageVerifyInit")
    def test_verify(
        self, p11_module_session: RawSession, mech_message_verify_entry: MechEntry
    ) -> None:
        _check_message_parameter(p11_module_session, mech_message_verify_entry, VERIFY)


# --- A parameter that does not fit the key ------------------------------------------------------


@pytest.fixture(scope="module")
def _kept_keys() -> Signer:
    return KeptKeys()


@pytest.fixture
def signer(p11_module_session: Any, _p11_module_session_holder: Any, _kept_keys: Signer) -> Signer:
    """The keys of this file, for the session of this test."""
    rs = p11_module_session
    return _kept_keys.use(rs, lambda: (rs.sh, _p11_module_session_holder.reopen_count))


class _Unfit(NamedTuple):
    """Two parameters of one mechanism: one that every key takes, and one that is too long."""

    what: str
    family: str
    mechanisms: tuple[int, ...]
    right: Callable[[Scheme], PackedMechanism]
    #: It gets the size of a signature of the key.
    wrong: Callable[[Scheme, int], PackedMechanism]
    reference: str


def _pss(scheme: Scheme, salt: int) -> PackedMechanism:
    return mech_pss(scheme.mechanism, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256, salt_len=salt)


def _context(scheme: Scheme, size: int) -> PackedMechanism:
    packed = mech_eddsa(scheme.mechanism, context_data=b"c")
    # `mech_eddsa` makes no context that is too long.
    context = to_ubyte_buf(b"c" * size)
    packed.params.pContextData = ctypes.cast(context, ctypes.c_void_p)
    packed.params.ulContextDataLen = size
    packed._keepalive.append(context)
    return packed


_UNFIT = (
    _Unfit(
        "a salt that is too long for the key",
        "RSA_PSS",
        (int(CKM_SHA256_RSA_PKCS_PSS), int(CKM_RSA_PKCS_PSS)),
        lambda scheme: _pss(scheme, 32),
        # "less than or equal to k*-2-hLen"
        lambda scheme, size: _pss(scheme, size - 2 - 32 + 1),
        "PKCS#11 v3.2 section 6.1.10",
    ),
    _Unfit(
        "a context of 256 bytes",
        "EDDSA",
        (int(CKM_EDDSA),),
        lambda scheme: _context(scheme, 255),
        # "0 <= ulContextDataLen <= 255"
        lambda scheme, _size: _context(scheme, 256),
        "PKCS#11 v3.2 section 6.3.14",
    ),
)


def _sign_whole(rs: Any, data: bytes) -> tuple[str, int]:
    out, length = (ctypes.c_ubyte * 4096)(), CK_ULONG(4096)
    given = to_ubyte_buf(data), len(data)
    rv = int(rs.raw.C_SignMessage(rs.sh, None, 0, *given, out, byref(length)))
    output_of("C_SignMessage", rv, out, length.value)
    return "C_SignMessage", rv


def _sign_in_parts(rs: Any, data: bytes) -> tuple[str, int]:
    rv = int(rs.raw.C_SignMessageBegin(rs.sh, None, 0))
    if rv != CKR_OK:
        return "C_SignMessageBegin", rv
    out, length = (ctypes.c_ubyte * 4096)(), CK_ULONG(4096)
    given = to_ubyte_buf(data), len(data)
    rv = int(rs.raw.C_SignMessageNext(rs.sh, None, 0, *given, out, byref(length)))
    output_of("C_SignMessageNext", rv, out, length.value)
    return "C_SignMessageNext", rv


@pytest.mark.sign
class TestParameterThatDoesNotFit:
    """A parameter that the mechanism knows, with a length that the standard forbids."""

    @pytest.mark.needs_function("C_MessageSignInit")
    @pytest.mark.parametrize("parts", [False, True], ids=["whole", "in-parts"])
    @pytest.mark.parametrize("unfit", _UNFIT, ids=["pss-salt", "eddsa-context"])
    def test_no_signature(self, signer: Signer, unfit: _Unfit, parts: bool) -> None:
        """The module refuses it at the latest when it has to sign.

        The return lists of the start, of C_SignMessageBegin and of C_SignMessageNext all have
        CKR_MECHANISM_PARAM_INVALID, so a module may say it in any of them.
        """
        rs = signer.rs
        listed = [
            each
            for each in signer.listed(unfit.family, CKF_MESSAGE_SIGN)
            if each.mechanism in unfit.mechanisms
        ]
        if not listed:
            pytest.skip(f"no {unfit.family} with SHA-256 and CKF_MESSAGE_SIGN")
        scheme, sign = listed[0], _sign_in_parts if parts else _sign_whole
        needed = ("C_SignMessageBegin", "C_SignMessageNext") if parts else ("C_SignMessage",)
        if parts and not all(hasattr(rs.raw, name) for name in needed):
            pytest.skip("the module does not sign messages in parts")
        _require_message_functions(rs, "C_MessageSignInit", *needed, "C_MessageSignFinal")
        key = signer.key(scheme)

        def attempt(packed: PackedMechanism) -> tuple[str, int]:
            rv = start_message(rs.raw, rs.sh, "C_MessageSignInit", packed, key.sign)
            if rv != CKR_OK:
                return "C_MessageSignInit", rv
            try:
                return sign(rs, MESSAGES[0])
            finally:
                end_message(rs.raw, rs.sh, "C_MessageSignFinal")

        function, rv = attempt(unfit.right(scheme))
        if rv != CKR_OK:
            # Other tests judge this refusal. Without the control the next one proves nothing.
            if is_refusal_without_a_reason(rv):
                step_accepted(rs, rv, function, scheme.mechanism, "a valid parameter")
            pytest.skip(
                f"{scheme.name}: {function} refuses a valid parameter of this kind with "
                f"{refusal_name(rv)}, so nobody knows why it refuses a wrong one"
            )
        function, rv = attempt(unfit.wrong(scheme, key.size))
        classify_negative_rv(
            rv,
            (*_BAD_PARAMETER_RVS, CKR_KEY_SIZE_RANGE),
            label=f"{scheme.name}: {function} with {unfit.what}",
            kind="crypto",
            operation=function,
            mechanism=scheme.name,
        )
        if function != "C_MessageSignInit":
            note(
                f"{scheme.name}: {unfit.what} is refused only in {function}. The standard allows "
                "that, but a client learns it only with its data",
                ComplianceLevel.EXTENDED,
                reference=unfit.reference,
                test_id=function,
            )


# --- Classic calls --------------------------------------------------------------------------------


def _classic_calls(rs: Any, name: str) -> dict[str, Callable[[], int]]:
    """The classic functions that go on with an operation of this kind, with plain arguments."""
    data, size = to_ubyte_buf(FIRST.plaintext[:16]), 16
    out, length = (ctypes.c_ubyte * 4096)(), CK_ULONG(4096)
    signature = (ctypes.c_ubyte * 64)()

    def call(function: str, *arguments: Any) -> Callable[[], int]:
        def send() -> int:
            length.value = len(out)
            return int(getattr(rs.raw, function)(rs.sh, *arguments))

        return send

    output = (signature, len(signature)) if name == "Verify" else (out, byref(length))
    update = (data, size) if name in ("Sign", "Verify") else (data, size, *output)
    return {
        f"C_{name}Update": call(f"C_{name}Update", *update),
        f"C_{name}": call(f"C_{name}", data, size, *output),
        f"C_{name}Final": call(f"C_{name}Final", *output),
    }


def _require_no_classic_operation(rs: Any, name: str, mechanism: str, after: str) -> None:
    """Every classic call says that there is no operation for it.

    "There is no active operation of an appropriate type in the specified session" (v3.2, 5.1.6):
    C_EncryptInit starts one for C_Encrypt, C_EncryptUpdate and C_EncryptFinal, and nothing else
    does.
    """
    records = []
    for function, send in _classic_calls(rs, name).items():
        rv = send()
        if rv == CKR_FUNCTION_NOT_SUPPORTED:  # the module does not do this in parts
            continue
        label = f"{mechanism}: {function} after {after}, without C_{name}Init"
        records.append(
            negative_rv_record(
                rv,
                (CKR_OPERATION_NOT_INITIALIZED,),
                label=label,
                kind="lifecycle",
                operation=function,
                mechanism=mechanism,
                summary=f"{label} answered {ckr_name(rv)}",
            )
        )
    raise_strongest([each for each in records if each is not None])


def _record_if_fits(rv: int, function: str, mechanism: str) -> bool:
    """Whether the module said that the buffer is too small. Other tests judge the answer."""
    if rv == CKR_BUFFER_TOO_SMALL:
        return True
    record_as(
        "honest_deviation",
        kind="lifecycle",
        label=f"{mechanism}: {function} with a buffer that is too small",
        operation=function,
        mechanism=mechanism,
        expected=CKR_BUFFER_TOO_SMALL,
        actual=rv,
    )
    return False


_STATES = pytest.mark.parametrize("state", ["started", "buffer-too-small"])


class TestClassicCallDuringMessages:
    """Only a message operation is active. The classic functions have no operation then."""

    @_STATES
    @pytest.mark.parametrize(
        "way",
        [
            pytest.param(
                ENCRYPT_AEAD, marks=pytest.mark.needs_function("C_MessageEncryptInit"), id="encrypt"
            ),
            pytest.param(
                DECRYPT_AEAD, marks=pytest.mark.needs_function("C_MessageDecryptInit"), id="decrypt"
            ),
        ],
    )
    def test_cipher(self, p11_module_session: RawSession, way: Way, state: str) -> None:
        rs = p11_module_session
        cases = (generated_iv.GCM, generated_iv.CCM)
        case = next((c for c in cases if rs.has_mechanism_flag(c.name, way.flag)), None)
        if case is None:
            pytest.skip(f"no AES-GCM or AES-CCM with CKF_MESSAGE_{way.name.upper()}")
        with _ready(rs, case, way, FIRST) as (operation, (first,)):
            operation.start()
            try:
                answer = operation.one(first)
                what = f"{way.name}ed message before the classic calls"
                operation.must_be_right(answer, first, what)
                after = way.init
                if state != "started":
                    answer = operation.one(first, room=1)
                    after = f"{way.message} with a buffer that is too small"
                    if not _record_if_fits(answer.rv, way.message, case.name):
                        return
                _require_no_classic_operation(rs, way.name.capitalize(), case.name, after)
                if state == "started":
                    # After a buffer that was too small, another test asks for the next message.
                    answer = operation.one(first)
                    what = f"{way.name}ed message after the classic calls"
                    operation.must_be_right(answer, first, what)
            finally:
                end_message(rs.raw, rs.sh, way.final)

    @pytest.mark.parametrize(
        ("name", "state"),
        [
            pytest.param("Sign", "started", id="sign-started"),
            pytest.param("Sign", "buffer-too-small", id="sign-buffer-too-small"),
            # A verification has no output.
            pytest.param("Verify", "started", id="verify-started"),
        ],
    )
    @pytest.mark.needs_function("C_MessageSignInit")
    def test_signature(self, signer: Signer, name: str, state: str) -> None:
        from pkcs11_check.testcases.test_signature_families import TestMessageOperationLife

        rs = signer.rs
        scheme, send = TestMessageOperationLife()._begin(signer, name.lower())
        one, after = f"C_{name}Message", f"C_Message{name}Init"
        try:
            what = "a message before the classic calls"
            if not step_accepted(rs, send(), one, scheme.mechanism, what):
                return
            if state != "started":
                out, length, data = (ctypes.c_ubyte * 64)(), CK_ULONG(1), MESSAGES[0]
                given = to_ubyte_buf(data), len(data)
                rv = int(rs.raw.C_SignMessage(rs.sh, None, 0, *given, out, byref(length)))
                after = f"{one} with a buffer that is too small"
                if not _record_if_fits(rv, one, scheme.name):
                    return
            _require_no_classic_operation(rs, name, scheme.name, after)
        finally:
            end_message(rs.raw, rs.sh, f"C_Message{name}Final")
