"""A module may take a weak or needless parameter. What it gives then has to be right."""

from __future__ import annotations

import ctypes
import hashlib
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mechanism_fuzz as fuzz
from pkcs11_check.testcases.security import test_parameter_validation as weak
from tests.test_unnamed_refusals import outcome

_AES = bytes(range(32))
_RSA = rsa.generate_private_key(65537, 2048)
_OAEP = padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None)  # nosec B303


def _cipher(mechanism: int) -> Cipher[Any]:
    mode = modes.CBC(bytes(16)) if mechanism == ck.CKM_AES_CBC else modes.ECB()  # nosec B305
    return Cipher(algorithms.AES(_AES), mode)


class Weak:
    """The calls of the recipes, with real results. ``wrong`` changes the last byte."""

    def __init__(self, wrong: str = "") -> None:
        self.wrong = wrong

    def _out(self, call: str, result: bytes) -> bytes:
        return result[:-1] + bytes([result[-1] ^ 1]) if self.wrong == call else result

    def encrypt(self, _raw: Any, _sh: int, _key: int, mechanism: int, data: bytes, **_: Any) -> Any:
        if mechanism == ck.CKM_AES_GCM:
            result = AESGCM(_AES).encrypt(bytes(range(1, 13)), data, None)
        elif mechanism == ck.CKM_RSA_PKCS_OAEP:
            result = _RSA.public_key().encrypt(data, _OAEP)
        else:
            result = (e := _cipher(mechanism).encryptor()).update(data) + e.finalize()
        if self.wrong == "zeros" and mechanism == ck.CKM_AES_CBC:
            return bytes(len(result))
        return self._out("encrypt", result) if mechanism != ck.CKM_AES_ECB else result

    def decrypt(self, _raw: Any, _sh: int, _key: int, mechanism: int, data: bytes, **_: Any) -> Any:
        if mechanism == ck.CKM_AES_GCM:
            iv = bytes(range(1, 13))
            counter = modes.CTR(iv + (2).to_bytes(4))
            result = Cipher(algorithms.AES(_AES), counter).decryptor().update(data[:-16])
        elif mechanism == ck.CKM_RSA_PKCS_OAEP:
            result = _RSA.decrypt(data, _OAEP)
        else:
            result = (d := _cipher(mechanism).decryptor()).update(data) + d.finalize()
        return self._out("decrypt", result)

    def sign(self, _raw: Any, _sh: int, _key: int, _mechanism: int, data: bytes, **_: Any) -> Any:
        assert len(data) == 16  # a hash value of MD5, or the module refuses it for its length
        pss = padding.PSS(padding.MGF1(hashes.SHA256()), 16)
        md5 = utils.Prehashed(hashes.MD5())  # nosec B303
        return self._out("sign", _RSA.sign(data, pss, md5))


_WEAK = {
    "gcm": weak.TestGcmIvReuse().test_gcm_iv_reuse_same_key,
    "oaep": weak.TestRsaOaepSha1Mgf().test_rsa_oaep_sha1_mgf,
    "pss": weak.TestRsaPssMd5Hash().test_rsa_pss_md5_hash,
    "cbc": weak.TestCbcIvAllZeros().test_cbc_iv_all_zeros,
    "ecb": weak.TestEcbPatternLeakage().test_ecb_pattern_leakage,
}


@pytest.mark.parametrize(
    ("name", "wrong", "wanted"),
    [(name, "", "pass") for name in _WEAK]
    + [("gcm", "decrypt", "fail"), ("oaep", "decrypt", "fail"), ("pss", "sign", "fail")]
    + [("cbc", "encrypt", "fail"), ("cbc", "zeros", "fail"), ("cbc", "decrypt", "fail")],
)
def test_a_weak_parameter(
    monkeypatch: pytest.MonkeyPatch, name: str, wrong: str, wanted: str
) -> None:
    module = Weak(wrong)
    for recipe in ("encrypt", "decrypt", "sign"):
        monkeypatch.setattr(weak, f"{recipe}_single", getattr(module, recipe))
    for made in ("gen_aes_key", "gen_aes_key_or_xfail"):
        monkeypatch.setattr(weak, made, lambda *_a, **_k: 1)
    monkeypatch.setattr(weak, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(weak, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(weak, "read_rsa_public_key_or_xfail", lambda *_a, **_k: _RSA.public_key())
    assert outcome(lambda: _WEAK[name](_session(None))) == wanted


def test_two_equal_blocks_with_ecb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(weak, "encrypt_single", lambda *_a: bytes(range(32)))
    monkeypatch.setattr(weak, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    monkeypatch.setattr(weak, "destroy_quietly", lambda *_a: None)
    assert outcome(lambda: _WEAK["ecb"](_session(None))) == "fail"


def _session(raw: Any) -> SimpleNamespace:
    yes = lambda *_a: True  # noqa: E731
    return SimpleNamespace(raw=raw, sh=1, has_mechanism=yes, has_mechanism_flag=yes)


class Needless:
    """It ignores each parameter. ``wrong`` gives zeros of the right length instead."""

    def __init__(self, wrong: bool, more: int = 0) -> None:
        self.wrong, self.more = wrong, more

    def _start(self, *_args: Any) -> int:
        return 0

    C_EncryptInit = C_DigestInit = C_SignInit = _start

    def _give(self, result: bytes, out: Any, length: Any) -> int:
        result = bytes(len(result)) if self.wrong else result
        ctypes.memmove(out, result, len(result))
        length._obj.value = len(result) + self.more
        return 0

    def C_Encrypt(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        encryptor = _cipher(ck.CKM_AES_ECB).encryptor()
        plaintext = ctypes.string_at(data, size) if size else b""
        return self._give(encryptor.update(plaintext) + encryptor.finalize(), out, length)

    def C_Digest(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        return self._give(hashlib.sha256(ctypes.string_at(data, size)).digest(), out, length)

    def C_Sign(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        told = ctypes.string_at(data, size)
        return self._give(_RSA.sign(told, padding.PKCS1v15(), hashes.SHA256()), out, length)


_NEEDLESS = {
    "ecb": fuzz.TestAESParameterFuzz().test_aes_ecb_with_param_should_fail_or_ignore,
    "digest": lambda rs: fuzz.TestDigestParameterFuzz().test_sha256_with_param(rs, bytes(32)),
    "sign": fuzz.TestSignParameterFuzz().test_rsa_pkcs_sign_with_random_param,
    "nothing": fuzz.TestEncryptDataFuzz().test_encrypt_empty_data,
}


@pytest.mark.parametrize(
    ("name", "wrong", "more", "wanted"),
    [(name, False, 0, "pass") for name in _NEEDLESS]
    + [("ecb", True, 0, "fail"), ("digest", True, 0, "fail"), ("sign", True, 0, "fail")]
    + [("nothing", False, 16, "fail")],
)
def test_a_needless_parameter(
    monkeypatch: pytest.MonkeyPatch, name: str, wrong: bool, more: int, wanted: str
) -> None:
    monkeypatch.setattr(fuzz, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    monkeypatch.setattr(fuzz, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(fuzz, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(fuzz, "read_rsa_public_key_or_xfail", lambda *_a, **_k: _RSA.public_key())
    right = (e := _cipher(ck.CKM_AES_ECB).encryptor()).update(bytes(16)) + e.finalize()
    monkeypatch.setattr(fuzz, "AES_ECB", SimpleNamespace(encrypt=lambda *_a: right), raising=False)
    assert outcome(lambda: _NEEDLESS[name](_session(Needless(wrong, more)))) == wanted
