"""A token without CKF_ENCRYPT or CKF_DECRYPT for an RSA mechanism does not have that use."""

from __future__ import annotations

import sys
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import SecretStr

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKM_RSA_PKCS,
    CKR_DEVICE_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import test_always_authenticate as always
from pkcs11_check.testcases import test_crossverify_extended as crossverify
from pkcs11_check.testcases import test_errors, test_key_usage_policy
from pkcs11_check.testcases import test_oaep_parameter_fidelity as fidelity
from pkcs11_check.testcases import test_rsa_oaep as rsa_oaep
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.ckr import test_ckr_decrypt, test_ckr_encrypt
from pkcs11_check.testcases.conftest import skip_if_start_not_offered
from pkcs11_check.testcases.security import (
    test_error_path_rsa,
    test_padding_oracle,
    test_parameter_validation,
)
from pkcs11_check.testcases.security import test_ffi_length_boundary as ffi_length
from pkcs11_check.testcases.security import test_operation_state_uaf as uaf
from tests._scripted_objects import ObjectStore, through_the_call_layer
from tests._skip_assert import assert_runs, assert_skips


class _Raw:
    def __init__(self, init_rv: int) -> None:
        self.init_rv = init_rv
        self.encrypt_inits = 0

    def C_EncryptInit(self, *_args: Any) -> int:  # noqa: N802
        self.encrypt_inits += 1
        return self.init_rv


def _session(init_rv: int, *, encrypt_flag: bool) -> Any:
    return SimpleNamespace(
        raw=_Raw(init_rv),
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, _flag: encrypt_flag,
    )


def _fake_keys(monkeypatch: pytest.MonkeyPatch, module: Any, name: str) -> None:
    monkeypatch.setattr(module, name, lambda *_a, **_k: (2, 3))
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)


def _run_errors_case(monkeypatch: pytest.MonkeyPatch, rs: Any) -> None:
    _fake_keys(monkeypatch, test_errors, "_gen_rsa_keypair_or_xfail")
    _method(test_errors, "test_encrypt_with_sign_key")(rs)


def test_sign_only_key_refusal_without_the_flag_is_a_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=False)
    with pytest.raises(pytest.skip.Exception, match="CKF_ENCRYPT"):
        _run_errors_case(monkeypatch, rs)


def test_sign_only_key_accepted_without_the_flag_still_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = _session(int(CKR_OK), encrypt_flag=False)
    with pytest.raises(pytest.fail.Exception):
        _run_errors_case(monkeypatch, rs)


def test_sign_only_key_refusal_with_the_flag_is_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=True)
    with pytest.raises(pytest.xfail.Exception):
        _run_errors_case(monkeypatch, rs)


def test_too_long_plaintext_needs_the_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_keys(monkeypatch, test_ckr_encrypt, "gen_rsa_keypair_or_xfail")
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=False)
    case = _method(test_ckr_encrypt, "test_rsa_pkcs_too_long")
    with pytest.raises(pytest.skip.Exception, match="CKF_ENCRYPT"):
        case(rs, False)
    assert rs.raw.encrypt_inits == 0


def test_too_long_plaintext_refused_init_with_the_flag_is_visible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_keys(monkeypatch, test_ckr_encrypt, "gen_rsa_keypair_or_xfail")
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=True)
    case = _method(test_ckr_encrypt, "test_rsa_pkcs_too_long")
    with pytest.raises(pytest.xfail.Exception):
        case(rs, False)


def test_policy_refusal_without_the_flag_is_a_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_keys(monkeypatch, test_key_usage_policy, "gen_rsa_keypair_or_xfail")
    monkeypatch.setattr(test_key_usage_policy, "read_attributes", lambda *_a: {})
    monkeypatch.setattr(test_key_usage_policy, "attr_or_record", lambda *_a, **_k: True)
    monkeypatch.setattr(test_key_usage_policy, "_record_bool_readback", lambda *_a, **_k: None)
    case = _method(test_key_usage_policy, "test_sign_only_rsa_cannot_encrypt")
    with pytest.raises(pytest.skip.Exception, match="CKF_ENCRYPT"):
        case(_session(int(CKR_MECHANISM_INVALID), encrypt_flag=False))
    with pytest.raises(pytest.fail.Exception):
        case(_session(int(CKR_OK), encrypt_flag=False))


def test_always_authenticate_ciphertext_is_made_locally_without_the_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(
        always, "read_rsa_public_key_or_xfail", lambda *_a, **_k: private.public_key()
    )
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=False)
    ciphertext = always._qc10b_rsa_ciphertext(rs, 1, 2, b"message", label="case")
    assert private.decrypt(ciphertext, padding.PKCS1v15()) == b"message"
    assert rs.raw.encrypt_inits == 0


def _method(module: Any, name: str) -> Any:
    for cls in vars(module).values():
        if isinstance(cls, type) and name in vars(cls):
            return getattr(cls(), name)
    raise AssertionError(f"{name} not found")


class _WithoutUse(ObjectStore):
    """A module that has the RSA mechanisms, and no encryption or decryption with them."""

    def C_EncryptInit(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_MECHANISM_INVALID)

    C_DecryptInit = C_EncryptInit


def _import_known(*_args: Any) -> tuple[Any, int, int]:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048), 2, 3


_OAEP = rsa_oaep.TestRSAOAEPRoundtrip
_COMBOS = rsa_oaep.TestRSAOAEPHashCombos
_CROSS = rsa_oaep.TestRSAOAEPCrossVerify
_FIDELITY = fidelity.TestOaepParameterFidelity
_ORACLE = test_padding_oracle.TestRSAPaddingOracle
_CONFIG = SimpleNamespace(module="unused.so", slot=0, pin=SecretStr("1234"))
#: The tests, and what they need besides the session.
_USES: list[tuple[Callable[..., None], tuple[Any, ...]]] = [
    (_OAEP().test_oaep_encrypt_decrypt, ()),
    (_OAEP().test_oaep_randomized, ()),
    (_OAEP().test_oaep_empty_plaintext, ()),
    (_OAEP().test_oaep_max_plaintext, ()),
    (_OAEP().test_oaep_ciphertext_size, ()),
    (_COMBOS().test_oaep_sha384_roundtrip, ()),
    (_COMBOS().test_oaep_sha512_roundtrip, ()),
    (_CROSS().test_encrypt_crypto_decrypt_p11, ()),
    (_CROSS().test_wrong_key_decrypt_fails, ()),
    (crossverify.TestRSAOAEPCrossVerify().test_rsa_oaep_encrypt_p11_decrypt_crypto, ()),
    (_FIDELITY().test_oaep_encrypt_param_fidelity, (_CONFIG,)),
    (_FIDELITY().test_oaep_decrypt_correctness, (_CONFIG,)),
    (fidelity.TestOaepParamMismatch().test_oaep_source_param_self_contradiction, (_CONFIG,)),
    (test_parameter_validation.TestRsaOaepSha1Mgf().test_rsa_oaep_sha1_mgf, ()),
    (test_errors.TestInvalidOperations().test_decrypt_garbage, ()),
    (test_ckr_decrypt.TestDecryptInitErrors().test_key_type_inconsistent, (False,)),
    (test_ckr_decrypt.TestDecryptDataErrors().test_rsa_oaep_garbage, (False,)),
    (_ORACLE().test_pkcs1v15_error_uniformity, ()),
    (_ORACLE().test_oaep_error_uniformity, ()),
    (_ORACLE().test_pkcs1v15_bleichenbacher_structured_oracle, (0.0,)),
    (_ORACLE().test_oaep_manger_structured_oracle, (0.0,)),
    (always._qc10b_require_decrypt_gates, (_CONFIG,)),
]


def _module_of(test: Callable[..., None]) -> Any:
    return sys.modules[test.__module__]


@pytest.mark.parametrize(("test", "more"), _USES, ids=[each[0].__name__ for each in _USES])
def test_a_use_without_its_flag_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], more: tuple[Any, ...]
) -> None:
    module = _module_of(test)
    for name, value in {
        "gen_rsa_keypair_or_xfail": (2, 3),
        "_gen_rsa_keypair_or_xfail": (2, 3),
        "_gen_readable_rsa_or_xfail": (2, 3),
        "gen_rsa_keypair": (2, 3),
        "gen_aes_key_or_xfail": 2,
        "rsa_len": 256,
    }.items():
        if hasattr(module, name):
            monkeypatch.setattr(module, name, lambda *_a, _value=value, **_k: _value)
    monkeypatch.setattr(fidelity, "_import_known_keypair", _import_known)
    monkeypatch.setattr(_CROSS, "_export_rsa_pubkey", lambda *_a: None)
    rs = SimpleNamespace(
        raw=through_the_call_layer(_WithoutUse()),
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, flag: not int(flag) & int(CKF_ENCRYPT | CKF_DECRYPT),
    )
    classification.clear()
    assert_skips(test, rs, *more, match="CKF_(EN|DE)CRYPT")
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("test", "args"),
    [
        (test_error_path_rsa.TestRsaPkcsDecryptErrorPaths()._run, ("random",)),
        (test_error_path_rsa.TestRsaOaepDecryptErrorPaths()._run, ("random",)),
        (
            uaf.TestDecryptRsaOperationStateUAF().test_rsa_decrypt_after_destroy_does_not_crash,
            (),
        ),
        (ffi_length.TestMechanismNullInnerParams().test_oaep_null_source_data, ()),
    ],
)
def test_a_probe_without_the_flag_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    refused = ProbeResult(0, f"TARGET_RV:{int(CKR_MECHANISM_INVALID)}\n", "")
    monkeypatch.setattr(_module_of(test), "run_probe", lambda *_a, **_k: refused)
    monkeypatch.setattr(ffi_length, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (2, 3))
    monkeypatch.setattr(ffi_length, "destroy_returned_handles", lambda *_a: None)
    session = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=False)
    assert_skips(test, session, _CONFIG, *args, match="CKF_(EN|DE)CRYPT")


@pytest.mark.parametrize("function", ["C_EncryptInit", "C_DecryptInit"])
def test_with_the_flag_the_refusal_is_judged(function: str) -> None:
    refused = CkrAssertionError("refused", int(CKR_MECHANISM_INVALID), function)
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=True)
    with pytest.raises(pytest.xfail.Exception):
        try:
            raise refused
        except CkrAssertionError as exc:
            rsa_oaep._xfail_if_oaep_runtime_reject(rs, exc, "case")


@pytest.mark.parametrize(
    ("function", "rv"),
    [("C_Encrypt", CKR_MECHANISM_INVALID), ("C_EncryptInit", CKR_DEVICE_ERROR)],
)
def test_the_flag_excuses_only_a_refused_start(function: str, rv: int) -> None:
    refused = CkrAssertionError("refused", int(rv), function)
    rs = _session(int(rv), encrypt_flag=False)
    assert_runs(skip_if_start_not_offered, rs, refused, int(CKM_RSA_PKCS))


_ALWAYS = always.TestAlwaysAuthenticateEnforcement


@pytest.mark.parametrize(
    "test",
    [
        _ALWAYS().test_sign_without_context_specific_login_rejected,
        _ALWAYS().test_sign_with_context_specific_login_succeeds,
        _ALWAYS().test_second_sign_requires_fresh_reauth,
        always._qc10b_require_sign_gates,
    ],
)
def test_a_key_that_asks_for_each_login_needs_a_signature(test: Callable[..., None]) -> None:
    """Without CKF_SIGN the refused C_SignInit is no broken promise about the key."""
    rs = _session(int(CKR_MECHANISM_INVALID), encrypt_flag=False)
    assert_skips(test, rs, _CONFIG, match="CKF_SIGN")
