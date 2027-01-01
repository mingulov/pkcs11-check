"""The host check of each signature mechanism, and the keys for it."""

from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_BASE,
    CKA_EC_POINT,
    CKA_MODULUS,
    CKA_PRIME,
    CKA_PUBLIC_EXPONENT,
    CKA_SUBPRIME,
    CKA_VALUE,
    CKF_VERIFY,
    CKK_DSA,
    CKM_DSA,
    CKM_DSA_SHA1,
    CKM_DSA_SHA256,
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA512_HMAC,
    CKM_SHA512_RSA_PKCS,
    CKM_SHA512_RSA_PKCS_PSS,
    CKP_ML_DSA_65,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
)
from pkcs11_check.testcases import _ec_export, _usable_sizes
from pkcs11_check.testcases import _signature_schemes as schemes
from pkcs11_check.testcases._known_domains import known_domain
from pkcs11_check.testcases._local_verify import MalformedSignature, dsa_local
from pkcs11_check.testcases._usable_sizes import EC, ML_DSA, with_usable_size

_DATA, _OTHER = schemes.MESSAGES[:2]
_RS = SimpleNamespace(raw=None, sh=1)


def _tell(monkeypatch: pytest.MonkeyPatch, values: dict[Any, Any]) -> None:
    monkeypatch.setattr(schemes, "told_attribute", lambda _raw, _sh, _key, asked: values.get(asked))


def _judge(check: schemes.HostCheck, mechanism: int, signature: bytes) -> None:
    """The check takes the signature for its message only."""
    scheme = schemes.Scheme(int(mechanism))
    assert check(scheme, _DATA, signature) is True
    assert check(scheme, _OTHER, signature) is False
    assert check(scheme, _DATA, bytes([signature[0] ^ 1]) + signature[1:]) is False


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pss(digest: hashes.HashAlgorithm) -> padding.PSS:
    return padding.PSS(padding.MGF1(digest), digest.digest_size)


def test_rsa(monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey) -> None:
    numbers = rsa_key.public_key().public_numbers()
    _tell(
        monkeypatch,
        {CKA_MODULUS: numbers.n.to_bytes(256, "big"), CKA_PUBLIC_EXPONENT: b"\x01\x00\x01"},
    )
    check = schemes._rsa_check(schemes.rsa_public_key(_RS, 1))
    sha256, sha512 = hashes.SHA256(), hashes.SHA512()
    pkcs = padding.PKCS1v15()
    _judge(check, CKM_SHA256_RSA_PKCS, rsa_key.sign(_DATA, pkcs, sha256))
    _judge(check, CKM_SHA512_RSA_PKCS, rsa_key.sign(_DATA, pkcs, sha512))
    _judge(check, CKM_SHA256_RSA_PKCS_PSS, rsa_key.sign(_DATA, _pss(sha256), sha256))
    _judge(check, CKM_SHA512_RSA_PKCS_PSS, rsa_key.sign(_DATA, _pss(sha512), sha512))
    hashed = utils.Prehashed(sha256)
    _judge(check, CKM_RSA_PKCS_PSS, rsa_key.sign(_DATA, _pss(sha256), hashed))
    # Raw PKCS #1 v1.5 has the data itself in the padding, without a DigestInfo.
    padded = b"\x00\x01" + b"\xff" * (256 - 3 - len(_DATA)) + b"\x00" + _DATA
    private = rsa_key.private_numbers()
    raw = pow(int.from_bytes(padded, "big"), private.d, numbers.n).to_bytes(256, "big")
    _judge(check, CKM_RSA_PKCS, raw)


@pytest.mark.parametrize("name", list(_ec_export._NIST_CURVES))
def test_ecdsa(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    curve = _ec_export._NIST_CURVES[name]
    key = ec.generate_private_key(curve.host)
    point = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def sign(algorithm: ec.ECDSA) -> bytes:
        r, s = utils.decode_dss_signature(key.sign(_DATA, algorithm))
        return r.to_bytes(curve.size, "big") + s.to_bytes(curve.size, "big")

    length = bytes([len(point)]) if len(point) < 128 else bytes([0x81, len(point)])
    for told in (point, b"\x04" + length + point):  # raw, or in an OCTET STRING
        _tell(monkeypatch, {CKA_EC_POINT: told})
        check = schemes._ecdsa_check(_RS, 1, curve)
        _judge(check, CKM_ECDSA_SHA256, sign(ec.ECDSA(hashes.SHA256())))
        _judge(check, CKM_ECDSA_SHA384, sign(ec.ECDSA(hashes.SHA384())))
        _judge(check, CKM_ECDSA_SHA512, sign(ec.ECDSA(hashes.SHA512())))
        _judge(check, CKM_ECDSA, sign(ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        with pytest.raises(MalformedSignature):
            check(schemes.Scheme(int(CKM_ECDSA_SHA256)), _DATA, bytes(2 * curve.size - 1))


@pytest.mark.parametrize(("largest", "bits", "size"), [(1024, 1024, 20), (3072, 2048, 32)])
def test_dsa(monkeypatch: pytest.MonkeyPatch, largest: int, bits: int, size: int) -> None:
    """With the domain parameters that fit what the module takes."""
    domain = known_domain(CKK_DSA, largest)
    p, q, g = (int.from_bytes(domain[each], "big") for each in (CKA_PRIME, CKA_SUBPRIME, CKA_BASE))
    assert p.bit_length() == bits
    x, k = 0x411602CB19A6, 0x7BDB6B0FF756E1BB
    _tell(monkeypatch, {CKA_VALUE: pow(g, x, p).to_bytes(bits // 8, "big")})

    def sign(digest: bytes) -> bytes:
        r = pow(g, k, p) % q
        s = pow(k, -1, q) * (int.from_bytes(digest[:size], "big") + x * r) % q
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")

    check = schemes._dsa_check(_RS, 1, domain)
    _judge(check, CKM_DSA_SHA256, sign(hashlib.sha256(_DATA).digest()))
    _judge(check, CKM_DSA_SHA1, sign(hashlib.sha1(_DATA, usedforsecurity=False).digest()))
    _judge(check, CKM_DSA, sign(_DATA))
    with pytest.raises(MalformedSignature):
        check(schemes.Scheme(int(CKM_DSA)), _DATA, bytes(2 * size - 1))
    _tell(monkeypatch, {})
    assert schemes._dsa_check(_RS, 1, domain)(schemes.Scheme(int(CKM_DSA)), _DATA, b"") is None


def test_eddsa(monkeypatch: pytest.MonkeyPatch) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    point = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    for told in (point, b"\x04\x20" + point):
        _tell(monkeypatch, {CKA_EC_POINT: told})
        _judge(schemes._eddsa_check(_RS, 1), 0, key.sign(_DATA))


def test_ml_dsa(monkeypatch: pytest.MonkeyPatch) -> None:
    scheme = schemes.Scheme(int(CKM_ML_DSA))
    try:
        key = mldsa.MLDSA65PrivateKey.generate()
    except UnsupportedAlgorithm:
        _tell(monkeypatch, {CKA_VALUE: bytes(1952)})
        check = schemes._ml_dsa_check(_RS, 1, int(CKP_ML_DSA_65))
        assert check(scheme, _DATA, bytes(3309)) is None  # so C_Verify has to judge
        return
    _tell(monkeypatch, {CKA_VALUE: key.public_key().public_bytes_raw()})
    signature = key.sign(_DATA)
    _judge(schemes._ml_dsa_check(_RS, 1, int(CKP_ML_DSA_65)), CKM_ML_DSA, signature)
    _tell(monkeypatch, {CKA_VALUE: bytes(7)})
    assert schemes._ml_dsa_check(_RS, 1, int(CKP_ML_DSA_65))(scheme, _DATA, signature) is None


def test_hmac() -> None:
    check = schemes._hmac_check(b"key")
    _judge(check, CKM_SHA256_HMAC, hmac.digest(b"key", _DATA, hashlib.sha256))
    _judge(check, CKM_SHA512_HMAC, hmac.digest(b"key", _DATA, hashlib.sha512))


@pytest.mark.parametrize("values", [{}, {CKA_EC_POINT: b"", CKA_MODULUS: b"\x01"}])
def test_a_key_that_is_not_told_leaves_the_question_open(
    monkeypatch: pytest.MonkeyPatch, values: dict[Any, Any]
) -> None:
    _tell(monkeypatch, values)
    scheme = schemes.Scheme(int(CKM_ECDSA_SHA256))
    ecdsa = schemes._ecdsa_check(_RS, 1, _ec_export._NIST_CURVES["secp256r1"])
    for check in (
        schemes._rsa_check(schemes.rsa_public_key(_RS, 1)),
        ecdsa,
        schemes._eddsa_check(_RS, 1),
    ):
        assert check(scheme, _DATA, b"") is None


def test_only_a_refusal_to_tell_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(rv: int) -> None:
        def read(*_args: Any) -> None:
            raise CkrAssertionError("read", int(rv), "C_GetAttributeValue")

        monkeypatch.setattr(schemes, "told_attribute", read)

    answer(CKR_ATTRIBUTE_TYPE_INVALID)
    assert schemes._told(_RS, 1, CKA_VALUE) is None
    answer(CKR_DEVICE_ERROR)
    with pytest.raises(CkrAssertionError):
        schemes._told(_RS, 1, CKA_VALUE)


def _pair(monkeypatch: pytest.MonkeyPatch, answers: list[int]) -> tuple[Any, list[int]]:
    """Ask for an ML-DSA pair while the module gives ``answers``, 0 for a pair."""
    asked: list[int] = []

    def generate(*_args: Any, pub_base: list[Any], **_kwargs: Any) -> tuple[int, int]:
        asked.append(pub_base[0].storage.value)
        rv = answers[len(asked) - 1]
        if rv:
            raise CkrAssertionError("generate", rv, "C_GenerateKeyPair")
        return 7, 8

    monkeypatch.setattr(schemes, "gen_keypair", generate)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    _usable_sizes.reset_usable_sizes()
    try:
        return schemes._pair_of_a_set(rs, int(CKM_ML_DSA_KEY_PAIR_GEN), ML_DSA), asked
    except CkrAssertionError as exc:
        return exc.rv, asked


def test_another_parameter_set_is_tried_only_if_the_first_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first, second, third = schemes._ML_DSA_SETS
    refused = int(CKR_PARAMETER_SET_NOT_SUPPORTED)
    assert _pair(monkeypatch, [0]) == ((first, 7, 8), [first])
    assert _pair(monkeypatch, [refused, 0]) == ((second, 7, 8), [first, second])
    assert _pair(monkeypatch, [refused] * 3) == (refused, [first, second, third])
    broken = int(CKR_DEVICE_ERROR)
    assert _pair(monkeypatch, [broken, 0]) == (broken, [first])


@pytest.mark.parametrize(("only", "first"), [("secp256r1", 256), ("secp384r1", 384)])
def test_the_hash_that_fits_the_curve_comes_first(only: str, first: int) -> None:
    def generate(curve: str) -> int:
        if curve != only:
            raise CkrAssertionError("generate", int(CKR_CURVE_NOT_SUPPORTED), "C_GenerateKeyPair")
        return 7

    _curve, key = with_usable_size(EC, "secp256r1", generate, asked="signing")
    rs = SimpleNamespace(has_mechanism_flag=lambda _mechanism, _flag: True)
    signer = schemes.Signer().use(rs, lambda: 1)
    signer._once("ECDSA", lambda: schemes.SigningKey(key, key, 64, lambda *_a: None))
    listed = signer.listed("ECDSA", int(CKF_VERIFY))
    assert listed[0].name == f"CKM_ECDSA_SHA{first}"
    assert len(listed) == len(schemes.FAMILIES["ECDSA"])


def test_dsa_agrees_with_the_published_signature() -> None:
    """RFC 6979, A.2.1: SHA-1 and the message "sample"."""
    domain = known_domain(CKK_DSA, 1024)
    public = bytes.fromhex(
        "5df5e01ded31d0297e274e1691c192fe5868fef9e19a84776454b100cf16f653"
        "92195a38b90523e2542ee61871c0440cb87c322fc4b4d2ec5e1e7ec766e1be8d"
        "4ce935437dc11c3c8fd426338933ebfe739cb3465f4d3668c5e473508253b1e6"
        "82f65cbdc4fae93c2ea212390e54905a86e2223170b44eaa7da5dd9ffcfb7f3b"
    )
    key = (domain[CKA_PRIME], domain[CKA_SUBPRIME], domain[CKA_BASE], public)
    signature = bytes.fromhex(
        "2e1a0c2562b2912caaf89186fb0f42001585da5529efb6b0aff2d7a68eb70ca313022253b9a88df5"
    )
    assert dsa_local(key, hashlib.sha1(b"sample", usedforsecurity=False).digest(), signature)
    assert not dsa_local(key, hashlib.sha1(b"other", usedforsecurity=False).digest(), signature)
    assert not dsa_local(key, bytes(20), bytes(40))
