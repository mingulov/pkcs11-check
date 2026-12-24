"""An AEAD takes its parameter with each message: a bare Init may work, a bare message not."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_message as tmm
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config

KEY = bytes(range(32))
MECHANISMS = {
    "AES_GCM": (ck.CKM_AES_GCM, ck.CK_GCM_MESSAGE_PARAMS, AESGCM, "pIv", "ulIvLen", 1),
    "AES_CCM": (ck.CKM_AES_CCM, ck.CK_CCM_MESSAGE_PARAMS, AESCCM, "pNonce", "ulNonceLen", 1),
    "CHACHA20_POLY1305": (
        ck.CKM_CHACHA20_POLY1305,
        ck.CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
        ChaCha20Poly1305,
        "pNonce",
        "ulNonceLen",
        8,
    ),
}
OK = int(ck.CKR_OK)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    compliance.clear_notes()
    monkeypatch.setattr(tmm.generated_iv, "key_with_value", lambda *_a: (7, KEY))
    monkeypatch.setattr(tmm, "destroy_quietly", lambda *_a: None)


class Module:
    """Keeps the standard: the Init answers ``init_rv``, and a message needs its parameter."""

    init_rv = OK
    message_rv = OK
    bad_rv = int(ck.CKR_MECHANISM_PARAM_INVALID)
    changes_output = False

    def __init__(self, name: str) -> None:
        _, self.params, self.cipher, self.nonce, self.nonce_len, self.unit = MECHANISMS[name]
        self.active = False
        self.messages = 0

    def _init(self, _sh: int, _mech: Any, _key: int) -> int:
        self.active = self.init_rv == OK
        return int(self.init_rv)

    def _final(self, _sh: int) -> int:
        self.active = False
        return OK

    C_MessageEncryptInit = C_MessageDecryptInit = _init
    C_MessageEncryptFinal = C_MessageDecryptFinal = _final

    def _message(self, encrypt: bool, parameter: Any, size: int, args: tuple[Any, ...]) -> int:
        self.messages += 1
        aad, aad_len, data, data_len, out, out_len = args
        if parameter is None or size != ctypes.sizeof(self.params):
            return self.bad_rv
        if self.message_rv != OK:
            return int(self.message_rv)
        fields = parameter._obj
        nonce = ctypes.string_at(
            getattr(fields, self.nonce), getattr(fields, self.nonce_len) // self.unit
        )
        tag = fields.pMAC if hasattr(fields, "pMAC") else fields.pTag
        text, extra = bytes(data[:data_len]), bytes(aad[:aad_len])
        if encrypt:
            sealed = self.cipher(KEY).encrypt(nonce, text, extra)
            result = sealed[:-16]
            ctypes.memmove(tag, sealed[-16:], 16)
        else:
            try:
                result = self.cipher(KEY).decrypt(nonce, text + ctypes.string_at(tag, 16), extra)
            except InvalidTag:
                return int(ck.CKR_AEAD_DECRYPT_FAILED)
        if self.changes_output:
            result = bytes(len(result))
        out[: len(result)] = result
        out_len._obj.value = len(result)
        return OK

    def C_EncryptMessage(self, _sh: int, parameter: Any, size: int, *args: Any) -> int:  # noqa: N802
        return self._message(True, parameter, size, args)

    def C_DecryptMessage(self, _sh: int, parameter: Any, size: int, *args: Any) -> int:  # noqa: N802
        return self._message(False, parameter, size, args)


def run(name: str, decrypt: bool, malformed: bool, **faults: Any) -> tuple[Module, str]:
    module = Module(name)
    for attribute, value in faults.items():
        setattr(module, attribute, value)
    mechanism = int(MECHANISMS[name][0])
    flags = int(ck.CKF_ENCRYPT | ck.CKF_DECRYPT | ck.CKF_MESSAGE_ENCRYPT | ck.CKF_MESSAGE_DECRYPT)
    entry = MechEntry(mechanism, name, flags, 16, 32, get_config(mechanism))
    rs: Any = SimpleNamespace(raw=module, sh=1)
    word = "decrypt" if decrypt else "encrypt"
    problem = "malformed" if malformed else "missing"
    tests = tmm.TestRegistryMessageBadParameters()
    test = getattr(tests, f"test_registry_message_{word}_{problem}_required_param")
    try:
        test(rs, entry)
    except pytest.xfail.Exception:
        outcome = "xfail"
    except (pytest.fail.Exception, CkrAssertionError):
        outcome = "fail"
    else:
        outcome = "pass"
    assert not module.active, "the test left the operation open"
    return module, outcome


ALL = [
    pytest.param(name, decrypt, malformed, id=f"{name}-{'de' if decrypt else 'en'}-{malformed}")
    for name in MECHANISMS
    for decrypt in (False, True)
    for malformed in (False, True)
]


@pytest.mark.parametrize(("name", "decrypt", "malformed"), ALL)
def test_a_module_that_takes_the_bare_init_passes(
    name: str, decrypt: bool, malformed: bool
) -> None:
    module, outcome = run(name, decrypt, malformed)
    assert outcome == "pass"
    assert module.messages == 2, "one good message and one without its parameter"
    assert not compliance.get_notes()


@pytest.mark.parametrize(("name", "decrypt", "malformed"), ALL)
def test_a_clean_refusal_of_the_init_passes(name: str, decrypt: bool, malformed: bool) -> None:
    module, outcome = run(name, decrypt, malformed, init_rv=ck.CKR_MECHANISM_PARAM_INVALID)
    assert (outcome, module.messages) == ("pass", 0)
    notes = compliance.get_notes()
    assert len(notes) == (0 if malformed else 1)
    if notes:
        assert "NSS" in notes[0].description
        assert "CKR_MECHANISM_PARAM_INVALID" in notes[0].description


@pytest.mark.parametrize("rv", [ck.CKR_FUNCTION_NOT_SUPPORTED, ck.CKR_MECHANISM_INVALID])
def test_no_note_for_a_code_with_which_the_client_goes_on(rv: int) -> None:
    assert run("AES_GCM", False, False, init_rv=rv)[1] == "pass"
    assert not compliance.get_notes()


@pytest.mark.parametrize("rv", [int(ck.CKR_DEVICE_ERROR), 0x12345])
def test_a_fault_of_the_init_is_no_clean_refusal(rv: int) -> None:
    assert run("AES_GCM", False, False, init_rv=rv)[1] != "pass"
    assert classification.get_records()
    assert not compliance.get_notes()


@pytest.mark.parametrize(("name", "decrypt", "malformed"), ALL)
def test_a_message_without_its_parameter_must_be_refused(
    name: str, decrypt: bool, malformed: bool
) -> None:
    assert run(name, decrypt, malformed, bad_rv=OK)[1] == "fail"
    assert classification.get_records()[-1].reason == "accepted_invalid"


@pytest.mark.parametrize(("name", "decrypt", "malformed"), ALL)
def test_a_wrong_output_after_the_bare_init_fails(
    name: str, decrypt: bool, malformed: bool
) -> None:
    assert run(name, decrypt, malformed, changes_output=True)[1] == "fail"
    assert classification.get_records()[-1].reason == "wrong_result"


@pytest.mark.parametrize(
    ("rv", "decrypt", "expected"),
    [
        (ck.CKR_MECHANISM_PARAM_INVALID, False, "xfail"),
        (ck.CKR_DATA_LEN_RANGE, True, "xfail"),
        (ck.CKR_AEAD_DECRYPT_FAILED, True, "fail"),
        (ck.CKR_OPERATION_NOT_INITIALIZED, False, "fail"),
        (ck.CKR_DEVICE_ERROR, False, "fail"),
        (0x12345, False, "fail"),
    ],
)
def test_a_valid_message_must_work_after_the_bare_init(
    rv: int, decrypt: bool, expected: str
) -> None:
    assert run("AES_GCM", decrypt, False, message_rv=rv)[1] == expected


def test_a_hidden_key_is_compared_with_the_classic_function(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tmm.generated_iv, "key_with_value", lambda *_a: (7, None))

    def encrypt_single(_raw: Any, _sh: int, _key: int, _mech: int, text: bytes, **kw: Any) -> bytes:
        params = kw["mech_param"].params
        nonce = ctypes.string_at(params.pIv, params.ulIvLen)
        return AESGCM(KEY).encrypt(nonce, text, ctypes.string_at(params.pAAD, params.ulAADLen))

    monkeypatch.setattr(tmm, "encrypt_single", encrypt_single)
    assert run("AES_GCM", True, False)[1] == "pass"
    assert run("AES_GCM", False, False, changes_output=True)[1] == "fail"


def test_without_anything_to_compare_with_the_test_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tmm.generated_iv, "key_with_value", lambda *_a: (7, None))
    monkeypatch.setattr(tmm, "_sealed_message", lambda *_a: None)
    with pytest.raises(pytest.skip.Exception, match="only the refusal of no parameter"):
        run("AES_GCM", True, False)
    assert run("AES_GCM", True, False, bad_rv=OK)[1] == "fail"
