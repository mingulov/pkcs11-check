# ruff: noqa: N802 - the functions of a module
"""Wrong calls for messages: each fault of a module is noticed, and a correct one is not blamed."""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.pack_mechanisms import mech_gcm_message
from pkcs11_check.testcases import _generated_iv as giv
from pkcs11_check.testcases import _message_case as message_case
from pkcs11_check.testcases import _message_operation as message_operation
from pkcs11_check.testcases import _signature_schemes
from pkcs11_check.testcases import test_message_encrypt_aead as aead
from pkcs11_check.testcases import test_message_misuse as misuse
from pkcs11_check.testcases._signature_schemes import SigningKey
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from tests.test_message_encrypt_aead_checks import KEY
from tests.test_message_encrypt_aead_checks import Module as AeadModule
from tests.test_signature_families_runtime import _signature, _size, _Token
from tests.test_unnamed_refusals import outcome

OK, ERROR = int(ck.CKR_OK), int(ck.CKR_GENERAL_ERROR)
BAD_PARAMETER, NOTHING_ACTIVE = (
    int(ck.CKR_MECHANISM_PARAM_INVALID),
    int(ck.CKR_OPERATION_NOT_INITIALIZED),
)
TEXT = b"sixteen bytes..."
#: The handle of the key that is made with the name of its curve.
_WITH_CURVE_NAME = 3


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def forget() -> None:
        C.clear()
        compliance.clear_notes()
        message_operation._ended.clear()

    monkeypatch.setattr(
        _signature_schemes,
        "_make_key",
        lambda _rs, family, scheme: SigningKey(
            _WITH_CURVE_NAME if family == _signature_schemes.WITH_CURVE_NAME else 1,
            1,
            _size(scheme.mechanism),
            _host,
        ),
    )
    forget()
    yield
    forget()


def _host(scheme: Any, data: bytes, signature: bytes) -> bool:
    return signature == _signature(scheme.mechanism, data, _size(scheme.mechanism))


def _noted() -> str:
    return " ".join(str(each) for each in compliance.get_notes())


# --- The parameter of a message ---------------------------------------------------------------


class Cipher:
    """A cipher with an IV, in one of the forms that the standard leaves open."""

    def __init__(self, takes: str = "either", refusal: int = BAD_PARAMETER) -> None:
        self.takes, self.refusal = takes, refusal
        self.iv: bytes | None = None
        #: What it does with a parameter of a wrong length: refuse, ignore or use it.
        self.wrong = "refuse"
        self.parts = True

    def sealed(self, iv: bytes, data: bytes) -> bytes:
        pad = (iv + bytes(16))[:16]
        return bytes(a ^ b for a, b in zip(data, pad, strict=True))

    def C_MessageEncryptInit(self, _session: int, mechanism: Any, key: int) -> int:
        if not key:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        given = mechanism._obj
        self.iv = ctypes.string_at(given.pParameter, given.ulParameterLen)
        return OK

    def _judge(self, pointer: Any, length: int) -> bytes | None:
        assert self.iv is not None
        given = ctypes.string_at(pointer, length) if length else b""
        if length == 0:
            return self.iv if self.takes in ("either", "nothing") else None
        if given == self.iv:
            return self.iv if self.takes in ("either", "the same") else None
        return {"refuse": None, "ignore": self.iv, "use": given}[self.wrong]

    def C_EncryptMessage(self, _session: int, *args: Any) -> int:
        pointer, length, _aad, _aad_len, data, size, out, out_len = args
        iv = self._judge(pointer, length)
        if iv is None:
            return self.refusal
        ctypes.memmove(out, self.sealed(iv, bytes(data[:size])), size)
        out_len._obj.value = size
        return OK

    def C_EncryptMessageBegin(self, _s: int, pointer: Any, length: int, *_aad: Any) -> int:
        if not self.parts:
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        return OK if self._judge(pointer, length) is not None else self.refusal

    def C_EncryptMessageNext(self, _session: int, *args: Any) -> int:
        pointer, length, data, size, out, out_len, _flags = args
        return self.C_EncryptMessage(1, pointer, length, None, 0, data, size, out, out_len)

    def C_MessageEncryptFinal(self, _session: int) -> int:
        self.iv = None
        return OK


def _entry(name: str, flag: int = 0) -> MechEntry:
    config: Any = SimpleNamespace(input_constraint=None)
    return MechEntry(int(getattr(ck, f"CKM_{name}")), name, flag, 16, 32, config)


def _session(module: Any, lacks: tuple[int, ...] = ()) -> Any:
    return SimpleNamespace(
        raw=module,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, flag: flag not in lacks,
    )


def _cipher_case(rs: Any, module: Cipher) -> message_case.MessageCase:
    iv = bytes(range(1, 17))
    return message_case.MessageCase(
        rs,
        _entry("AES_CBC"),
        message_case.ENCRYPT,
        7,
        7,
        mech_bytes(ck.CKM_AES_CBC, iv),
        TEXT,
        expected=module.sealed(iv, TEXT),
    )


def _parameter(monkeypatch: pytest.MonkeyPatch, module: Any, case: Any) -> str:
    monkeypatch.setattr(misuse, "message_case", lambda *_args: nullcontext(case))
    rs = _session(module)
    return outcome(lambda: misuse._check_message_parameter(rs, case.entry, case.direction))


@pytest.mark.parametrize(
    ("takes", "wrong", "refusal", "expected", "note"),
    [
        # The standard does not say which form is right.
        ("either", "refuse", BAD_PARAMETER, "pass", ""),
        ("either", "refuse", int(ck.CKR_ARGUMENTS_BAD), "pass", ""),
        ("the same", "refuse", BAD_PARAMETER, "pass", ""),
        ("nothing", "refuse", BAD_PARAMETER, "pass", "works without one"),
        ("either", "ignore", BAD_PARAMETER, "pass", "a wrong length"),
        # A code that says nothing about the parameter.
        ("either", "refuse", ERROR, "xfail", ""),
        ("the same", "refuse", ERROR, "xfail", ""),
        # No form works, or the result is that of another parameter.
        ("none", "refuse", BAD_PARAMETER, "xfail", ""),
        ("either", "use", BAD_PARAMETER, "fail", ""),
    ],
)
def test_the_parameter_of_a_message(
    monkeypatch: pytest.MonkeyPatch,
    takes: str,
    wrong: str,
    refusal: int,
    expected: str,
    note: str,
) -> None:
    module = Cipher(takes, refusal)
    module.wrong = wrong
    case = _cipher_case(_session(module), module)
    assert _parameter(monkeypatch, module, case) == expected
    assert (note in _noted()) if note else not compliance.get_notes()
    reasons = {record.reason for record in C.get_records()}
    if takes == "none":
        assert "not_operational" in reasons
    assert ("wrong_result" in reasons) == (expected == "fail")


class _Aead(AeadModule):
    """It looks at the length of the structure, or not."""

    checks_length, refusal = True, BAD_PARAMETER

    def C_MessageEncryptInit(self, _session: int, mech: Any, _key: int) -> int:
        return self._init("Encrypt", mech)

    def _message(self, way: str, *args: Any) -> int:
        if self.checks_length and args[1] != ctypes.sizeof(ck.CK_GCM_MESSAGE_PARAMS):
            return self.refusal
        return super()._message(way, *args)


@pytest.mark.parametrize(
    ("checks", "refusal", "expected"),
    [(True, BAD_PARAMETER, "pass"), (True, ERROR, "xfail"), (False, 0, "fail")],
)
def test_the_structure_of_an_aead_message(
    monkeypatch: pytest.MonkeyPatch, checks: bool, refusal: int, expected: str
) -> None:
    module = _Aead(giv.GCM)
    module.checks_length, module.refusal = checks, refusal
    nonce = bytes(range(12))
    case = message_case.MessageCase(
        _session(module),
        _entry("AES_GCM"),
        message_case.ENCRYPT,
        7,
        7,
        mech_gcm_message(ck.CKM_AES_GCM, nonce, tag_bits=128),
        TEXT,
        expected=AESGCM(KEY).encrypt(nonce, TEXT, None)[:-16],
        is_aead=True,
    )
    assert _parameter(monkeypatch, module, case) == expected
    if expected == "fail":
        assert "accepted_invalid" in {record.reason for record in C.get_records()}


# --- A parameter that does not fit the key ------------------------------------------------------


class _Strict(_Token):
    """It refuses a long salt or context in the function ``where``, with ``answer``."""

    def __init__(self, where: str, answer: int = BAD_PARAMETER) -> None:
        super().__init__()
        self.where, self.answer, self.unfit = where, answer, False
        #: It refuses each parameter of this kind.
        self.narrow = False

    def _init(
        self, function: str, kind: str, mechanism: Any, key: int, signature: bytes = b""
    ) -> int:
        given = mechanism._obj
        if given.mechanism == ck.CKM_EDDSA:
            context = ck.CK_EDDSA_PARAMS.from_address(given.pParameter)
            assert ctypes.string_at(context.pContextData, 255) == b"c" * 255
            if key != _WITH_CURVE_NAME:  # a key of RFC 8410 has the pure mode only
                return BAD_PARAMETER
            self.unfit = context.ulContextDataLen > 255
        else:
            self.unfit = ck.CK_RSA_PKCS_PSS_PARAMS.from_address(given.pParameter).sLen > 222
        if self.narrow or (self.unfit and self.where == function):
            return self.answer
        return super()._init(function, kind, mechanism, key, signature)

    def C_SignMessage(self, *args: Any) -> int:
        late = self.unfit and self.where == "C_SignMessage"
        return self.answer if late else super().C_SignMessage(*args)

    def C_SignMessageBegin(self, *args: Any) -> int:
        late = self.unfit and self.where == "C_SignMessageBegin"
        return self.answer if late else super().C_SignMessageBegin(*args)

    def C_SignMessageNext(self, *args: Any) -> int:
        late = self.unfit and self.where == "C_SignMessageNext"
        return self.answer if late else super().C_SignMessageNext(*args)


def _signer(token: _Token) -> Any:
    return _signature_schemes.Signer().use(_session(token), lambda: 1)


@pytest.mark.parametrize("unfit", misuse._UNFIT, ids=lambda each: each.family)
@pytest.mark.parametrize(
    ("where", "parts", "expected", "late"),
    [
        ("C_MessageSignInit", False, "pass", False),
        ("C_MessageSignInit", True, "pass", False),
        ("C_SignMessage", False, "pass", True),
        ("C_SignMessageBegin", True, "pass", True),
        ("C_SignMessageNext", True, "pass", True),
        ("nowhere", False, "fail", False),
        ("nowhere", True, "fail", False),
    ],
)
def test_a_parameter_that_does_not_fit(
    unfit: Any, where: str, parts: bool, expected: str, late: bool
) -> None:
    check = misuse.TestParameterThatDoesNotFit().test_no_signature
    assert outcome(lambda: check(_signer(_Strict(where)), unfit, parts)) == expected
    assert ("is refused only in" in _noted()) == late


def test_the_key_for_a_context_has_the_name_of_its_curve(monkeypatch: pytest.MonkeyPatch) -> None:
    """PKCS#11 v3.2, 6.3.5: the curves of RFC 8032 have a name, and those of RFC 8410 an OID."""
    monkeypatch.undo()  # the real `_make_key`
    asked: list[bytes] = []

    def generate(_rs: Any, parameters: bytes, *_templates: Any) -> tuple[int, int]:
        asked.append(parameters)
        return 1, 2

    monkeypatch.setattr(_signature_schemes, "gen_edwards_keypair_or_xfail", generate)
    monkeypatch.setattr(_signature_schemes, "_told", lambda *_args: None)
    signer, scheme = _signer(_Token()), _signature_schemes.FAMILIES["EDDSA"][0]
    signer.key_with_curve_name(scheme)
    signer.key_with_curve_name(scheme)
    signer.key(scheme)
    assert asked == [b"\x13\x0cedwards25519", bytes.fromhex("06032b6570")]


def test_a_parameter_that_does_not_fit_and_a_poor_code() -> None:
    check, unfit = misuse.TestParameterThatDoesNotFit().test_no_signature, misuse._UNFIT[0]
    token = _Strict("C_MessageSignInit", ERROR)
    assert outcome(lambda: check(_signer(token), unfit, False)) == "xfail"
    # It says nothing about a wrong parameter if the right one is refused too.
    token = _Strict("C_MessageSignInit")
    token.narrow = True
    assert outcome(lambda: check(_signer(token), unfit, False)) == "skip"


# --- Classic calls --------------------------------------------------------------------------------


def _classic(module: Any, name: str, answer: int) -> None:
    """Give ``module`` the classic functions of a kind, which answer without an operation."""
    for function in (f"C_{name}Update", f"C_{name}", f"C_{name}Final"):
        setattr(module, function, lambda *_args: answer)


CODES = pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (NOTHING_ACTIVE, "pass"),
        (ERROR, "xfail"),
        (int(ck.CKR_ARGUMENTS_BAD), "xfail"),
        (OK, "fail"),
    ],
)
STATES = pytest.mark.parametrize("state", ["started", "buffer-too-small"])


@CODES
@STATES
@pytest.mark.parametrize("way", [aead.ENCRYPT, aead.DECRYPT], ids=lambda way: way.name)
def test_classic_cipher_calls(
    monkeypatch: pytest.MonkeyPatch, way: aead.Way, state: str, answer: int, expected: str
) -> None:
    module = AeadModule(giv.GCM)
    _classic(module, way.name.capitalize(), answer)
    monkeypatch.setattr(giv, "make_key", lambda _rs, _case: (7, KEY))
    monkeypatch.setattr(aead, "destroy_quietly", lambda *_args: None)
    check: Callable[..., None] = misuse.TestClassicCallDuringMessages().test_cipher
    assert outcome(lambda: check(_session(module), way, state)) == expected
    assert not module.active


@CODES
@pytest.mark.parametrize(
    ("name", "state"),
    [("Sign", "started"), ("Sign", "buffer-too-small"), ("Verify", "started")],
)
def test_classic_signature_calls(name: str, state: str, answer: int, expected: str) -> None:
    token = _Token()
    signer = _signer(token)
    if name == "Verify":  # C_Sign makes the signature that the test sends first
        signer.signature(signer.listed("HMAC")[0], misuse.MESSAGES[0])
    _classic(token, name, answer)
    check = misuse.TestClassicCallDuringMessages().test_signature
    assert outcome(lambda: check(signer, name, state)) == expected
    assert not token.active


def test_a_module_without_classic_parts_is_not_blamed() -> None:
    token = _Token()
    _classic(token, "Sign", int(ck.CKR_FUNCTION_NOT_SUPPORTED))
    check = misuse.TestClassicCallDuringMessages().test_signature
    assert outcome(lambda: check(_signer(token), "Sign", "started")) == "pass"
