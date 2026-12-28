"""What a refused or wrong control operation says about the vectors of the same mechanism.

A known-answer test runs one valid request of its own to see whether the mechanism works. If
this control gives a wrong result, or calls valid data invalid, the module has a fault of its
own, and a polite refusal of the vector must not hide it.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKG_MGF1_SHA256,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases import _aes_operability, _rsa_pss_operability
from pkcs11_check.testcases._operability import (
    Operability,
    OperabilityResult,
    classify_kat_clean_error,
    refused_control,
    reset_operability_cache,
)
from pkcs11_check.testcases.acvp.aes import base_runner_aead, test_gcm, test_wrap, test_xts
from pkcs11_check.testcases.wycheproof import test_wycheproof_chacha as chacha
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_decrypt as pkcs1
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_oaep as oaep

_UNDEFINED = 0x7FFF0001


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    reset_operability_cache()


def _refusal(code: int, function: str = "C_Decrypt") -> CkrAssertionError:
    error = CkrAssertionError(f"{function} refused with {code:#x}", int(code), function)
    error.wanted_ok = True
    return error


# --- The result of a refused control ----------------------------------------------------------


def test_an_undefined_code_is_no_refusal() -> None:
    result = refused_control(_refusal(_UNDEFINED), "canonical decrypt")
    assert result.status is Operability.WRONG_OUTPUT
    assert "undefined" in result.detail


@pytest.mark.parametrize(
    ("code", "function", "called_invalid"),
    [
        (CKR_ENCRYPTED_DATA_INVALID, "C_Decrypt", True),
        (CKR_GENERAL_ERROR, "C_Decrypt", False),
        (CKR_KEY_SIZE_RANGE, "C_DecryptInit", False),
        (CKR_GENERAL_ERROR, "C_Encrypt", False),
    ],
)
def test_a_refused_control_says_whether_it_called_valid_data_invalid(
    code: int, function: str, called_invalid: bool
) -> None:
    result = refused_control(_refusal(code, function), "canonical request")
    assert result.status is Operability.NOT_OPERATIONAL
    assert result.called_invalid is called_invalid
    assert result.detail.startswith("canonical request rejected: ")


# --- The verdict on a valid vector --------------------------------------------------------------


def test_wrong_output_of_the_control_fails_a_refused_vector() -> None:
    wrong = OperabilityResult(Operability.WRONG_OUTPUT, "canonical output mismatch")
    with pytest.raises(pytest.fail.Exception, match="canonical output mismatch"):
        classify_kat_clean_error(_refusal(CKR_FUNCTION_FAILED), result=wrong, label="AES decrypt")
    assert [record.reason for record in get_records()] == ["wrong_result"]


def test_a_control_that_was_called_invalid_fails_a_refused_vector() -> None:
    result = refused_control(_refusal(CKR_ENCRYPTED_DATA_INVALID), "canonical decrypt")
    with pytest.raises(pytest.fail.Exception, match="called valid data invalid"):
        classify_kat_clean_error(_refusal(CKR_FUNCTION_FAILED), result=result, label="AES decrypt")
    assert [record.reason for record in get_records()] == ["wrong_result"]


def test_a_control_that_was_called_invalid_does_not_fail_a_vector_with_wrong_data() -> None:
    result = refused_control(_refusal(CKR_ENCRYPTED_DATA_INVALID), "canonical decrypt")
    with pytest.raises(pytest.xfail.Exception):
        classify_kat_clean_error(
            _refusal(CKR_FUNCTION_FAILED), result=result, label="AES decrypt", genuine=False
        )


def test_a_control_that_was_only_refused_stays_an_expected_failure() -> None:
    result = refused_control(_refusal(CKR_GENERAL_ERROR), "canonical decrypt")
    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        classify_kat_clean_error(_refusal(CKR_FUNCTION_FAILED), result=result, label="AES decrypt")


# --- Every control asks the same question -------------------------------------------------------


class _Session:
    raw = object()
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _name: str, _flag: int) -> bool:
        return True


def _aead(module: Any) -> OperabilityResult:
    return module._canonical_aead_probe(_Session(), "AES_GCM", "decrypt")


_CONTROLS: dict[str, tuple[Any, tuple[str, ...], Callable[[], OperabilityResult]]] = {
    "aead": (
        base_runner_aead,
        ("_import_aes_key",),
        lambda: _aead(base_runner_aead),
    ),
    "xts": (
        test_xts,
        ("import_secret_key",),
        lambda: test_xts._canonical_xts_probe(_Session(), "decrypt"),
    ),
    "wrap": (
        test_wrap,
        ("_import_aes_key",),
        lambda: test_wrap._canonical_wrap_probe(_Session(), "AES_KEY_WRAP", "decrypt"),
    ),
    "gcm-siv": (
        test_gcm,
        ("_import_aes_key",),
        lambda: test_gcm._gcm_siv_operability(_Session()),
    ),
    "chacha": (
        chacha,
        ("import_secret_key_negotiated",),
        lambda: chacha._chacha_decrypt_operability(_Session()),
    ),
}

_SIV_VECTOR = {
    "test_passed": True,
    "key": bytes(16),
    "iv": bytes(12),
    "aad": b"",
    "ct": bytes(16),
    "tag": bytes(16),
    "pt_expected": bytes(16),
}
_CHACHA_VECTOR = {
    "key": "00" * 32,
    "iv": "00" * 12,
    "aad": "",
    "ct": "00" * 16,
    "tag": "00" * 16,
    "msg": "00" * 16,
}


@pytest.mark.parametrize("name", list(_CONTROLS))
@pytest.mark.parametrize(
    ("code", "status", "called_invalid"),
    [
        (_UNDEFINED, Operability.WRONG_OUTPUT, False),
        (CKR_ENCRYPTED_DATA_INVALID, Operability.NOT_OPERATIONAL, True),
        (CKR_DEVICE_ERROR, Operability.NOT_OPERATIONAL, False),
    ],
)
def test_every_decryption_control_judges_its_refusal(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    code: int,
    status: Operability,
    called_invalid: bool,
) -> None:
    module, imports, control = _CONTROLS[name]
    for each in imports:
        monkeypatch.setattr(module, each, lambda *_a, **_k: 7)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_gcm, "_GCM_SIV_DECRYPT_VECTORS", [("tc1", _SIV_VECTOR)])
    monkeypatch.setattr(chacha, "_CHACHA_CANONICAL_VECTOR", _CHACHA_VECTOR)

    def refuse(*_args: object, **_kwargs: object) -> bytes:
        raise _refusal(code)

    monkeypatch.setattr(module, "decrypt_single", refuse)

    result = control()

    assert result.status is status
    assert result.called_invalid is called_invalid


def test_the_pss_control_does_not_take_an_undefined_code_for_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_rsa_pss_operability, "gen_rsa_keypair", lambda *_a, **_k: (7, 8))
    monkeypatch.setattr(_rsa_pss_operability, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(_rsa_pss_operability, "sign_single", lambda *_a, **_k: bytes(256))

    def refuse(*_args: object, **_kwargs: object) -> bool:
        raise _refusal(_UNDEFINED, "C_Verify")

    monkeypatch.setattr(_rsa_pss_operability, "verify_single", refuse)
    result = _rsa_pss_operability.pss_combo_operability(
        _Session(), int(CKM_SHA256_RSA_PKCS_PSS), int(CKM_SHA256), int(CKG_MGF1_SHA256), 32
    )
    assert result.status is Operability.WRONG_OUTPUT


# --- RSA-OAEP: a refused invalid vector ---------------------------------------------------------

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_MESSAGE = b"message of the vector"


def _vector(result: str) -> dict[str, Any]:
    private = _KEY.private_numbers()
    public = private.public_numbers
    modulus = public.n.to_bytes(256, "big")
    ciphertext = oaep._oaep_encrypt_rfc8017(modulus, b"\x01\x00\x01", _MESSAGE, "SHA-256", "SHA-1")
    assert ciphertext is not None
    if result == "invalid":
        ciphertext = bytes([ciphertext[0]]) + bytes(255)
    return {
        "ct": ciphertext.hex(),
        "msg": _MESSAGE.hex(),
        "result": result,
        "label": "",
        "_sha": "SHA-256",
        "_mgfSha": "SHA-1",
        "_group": {
            "privateKey": {
                "modulus": f"{public.n:0512x}",
                "publicExponent": "010001",
                "privateExponent": f"{private.d:0512x}",
                "prime1": f"{private.p:0256x}",
                "prime2": f"{private.q:0256x}",
                "exponent1": f"{private.dmp1:0256x}",
                "exponent2": f"{private.dmq1:0256x}",
                "coefficient": f"{private.iqmp:0256x}",
            }
        },
    }


def _run_oaep(
    monkeypatch: pytest.MonkeyPatch, result: str, answer: Callable[[bytes, bool], bytes]
) -> None:
    """Run one vector against a module. ``answer`` gets the ciphertext and whether it is ours."""
    vector = _vector(result)
    supplied = bytes.fromhex(vector["ct"])
    monkeypatch.setattr(oaep, "provision_rsa_private_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(oaep, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        oaep,
        "decrypt_single",
        lambda _raw, _sh, _key, _mech, ct, **_k: answer(ct, ct != supplied),
    )
    oaep.test_rsa_oaep(_Session(), None, "tc1", vector)


def _refuse_all(code: int, function: str = "C_Decrypt") -> Callable[[bytes, bool], bytes]:
    def answer(_ct: bytes, _is_control: bool) -> bytes:
        raise _refusal(code, function)

    return answer


def test_a_module_that_calls_every_oaep_ciphertext_invalid_shows_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.xfail.Exception, match="refusal shows nothing"):
        _run_oaep(monkeypatch, "invalid", _refuse_all(CKR_ENCRYPTED_DATA_INVALID))


def test_a_refused_start_of_an_oaep_decryption_is_no_judgment_of_the_ciphertext(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(_ct: bytes, is_control: bool) -> bytes:
        if is_control:
            return oaep._PROBE_OAEP_MSG
        raise _refusal(CKR_ENCRYPTED_DATA_INVALID, "C_DecryptInit")

    with pytest.raises(pytest.xfail.Exception, match="before it got the ciphertext"):
        _run_oaep(monkeypatch, "invalid", answer)
    record = get_records()[-1]
    assert record.reason == "not_operational"
    assert record.operation == "C_DecryptInit"


def test_a_refused_start_of_a_pkcs1_decryption_is_no_judgment_of_the_ciphertext(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> bytes:
        raise _refusal(CKR_ENCRYPTED_DATA_INVALID, "C_DecryptInit")

    monkeypatch.setattr(pkcs1, "provision_rsa_private_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(pkcs1, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(pkcs1, "decrypt_single", refuse)
    with pytest.raises(pytest.xfail.Exception, match="before it got the ciphertext"):
        pkcs1.test_rsa_pkcs1_decrypt(_Session(), None, "tc1", _vector("invalid"))
    assert get_records()[-1].reason == "not_operational"


def test_a_working_module_passes_with_a_refused_invalid_oaep_ciphertext(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(_ct: bytes, is_control: bool) -> bytes:
        if is_control:
            return oaep._PROBE_OAEP_MSG
        raise _refusal(CKR_ENCRYPTED_DATA_INVALID)

    _run_oaep(monkeypatch, "invalid", answer)
    assert get_records() == []


@pytest.mark.parametrize("fault", ["wrong output", "called invalid"])
def test_a_faulty_oaep_control_fails_a_refused_valid_vector(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    def answer(_ct: bytes, is_control: bool) -> bytes:
        if not is_control:
            raise _refusal(CKR_FUNCTION_FAILED)
        if fault == "wrong output":
            return b"something else"
        raise _refusal(CKR_ENCRYPTED_DATA_INVALID)

    with pytest.raises(pytest.fail.Exception):
        _run_oaep(monkeypatch, "valid", answer)
    assert get_records()[-1].reason == "wrong_result"


def test_the_oaep_control_belongs_to_the_size_of_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    keys: list[str] = []

    def probe_now(key: str, _probe: Callable[[], OperabilityResult]) -> OperabilityResult:
        keys.append(key)
        return OperabilityResult(Operability.OPERATIONAL, "OK")

    monkeypatch.setattr(oaep, "probe_operability", probe_now)
    _run_oaep(monkeypatch, "invalid", _refuse_all(CKR_ENCRYPTED_DATA_INVALID))
    assert keys == ["RSA_OAEP:2048:SHA-256:SHA-1:decrypt"]


@pytest.mark.parametrize(
    ("control", "function"),
    [
        (_aes_operability.xts_encrypt_operability, "encrypt_single"),
        (_aes_operability.kw_unwrap_operability, "wrap_key"),
    ],
)
def test_the_aes_controls_do_not_take_an_undefined_code_for_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
    control: Callable[[Any], OperabilityResult],
    function: str,
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> bytes:
        raise _refusal(_UNDEFINED, "C_Encrypt")

    monkeypatch.setattr(_aes_operability, "import_secret_key_negotiated", lambda *_a, **_k: 7)
    monkeypatch.setattr(_aes_operability, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(_aes_operability, function, refuse)

    assert control(_Session()).status is Operability.WRONG_OUTPUT
