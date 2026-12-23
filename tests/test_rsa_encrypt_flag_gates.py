"""A token that does not advertise CKF_ENCRYPT for CKM_RSA_PKCS is not asked to encrypt."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.raw.types_std import CKR_MECHANISM_INVALID, CKR_OK
from pkcs11_check.testcases import test_always_authenticate as always
from pkcs11_check.testcases import test_errors, test_key_usage_policy
from pkcs11_check.testcases.ckr import test_ckr_encrypt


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
