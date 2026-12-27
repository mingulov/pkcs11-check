"""The selected vectors of ACVP are what the standards say, and the tests notice a wrong key."""

from __future__ import annotations

import hashlib
import hmac
import runpy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_VALUE,
    CKR_MECHANISM_INVALID,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases import _known_answers
from pkcs11_check.testcases._known_answers import acvp_selection, value_of
from pkcs11_check.testcases.test_ec_known_answers import RFC5903, public_point
from pkcs11_check.testcases.test_kdf_known_answers import (
    HKDF_EXPANDED,
    HKDF_EXTRACTED,
    HKDF_INFO,
    HKDF_SALT,
    HKDF_SECRET,
)
from pkcs11_check.testcases.test_pbe_known_answers import (
    ITERATIONS,
    MD2_ITERATIONS,
    MD2_KEY_AND_IV,
    PASSWORD,
    SALT,
    pbkdf1_md5,
    pkcs12,
)
from pkcs11_check.testcases.test_rsa_known_answers import rsa_private_parts
from pkcs11_check.testcases.test_tls_known_answers import (
    p_hash,
    split_key_block,
    ssl3_mac,
    tls10_prf,
)

_Row = dict[str, Any]


def _digest(name: str) -> str:
    """The name of hashlib for a hash of ACVP."""
    if name == "SHA-1":
        return "sha1"
    family, _, rest = name.partition("-")
    return "sha" + rest if family == "SHA2" else f"sha3_{rest}"


@pytest.mark.parametrize("row", acvp_selection("ike"), ids=lambda row: row["id"])
def test_ike_vectors(row: _Row) -> None:
    def prf(key: bytes, data: bytes) -> bytes:
        return hmac.digest(key, data, _digest(row["hash"]))

    nonces = value_of(row, "nInit") + value_of(row, "nResp")
    if row["kind"] == "v2":
        seed = prf(nonces, value_of(row, "gir"))
        assert seed == value_of(row, "sKeySeed")
        material, block = b"", b""
        expected = value_of(row, "derivedKeyingMaterial")
        data = nonces + value_of(row, "spiInit") + value_of(row, "spiResp")
        for number in range(1, 256):
            block = prf(seed, block + data + bytes([number]))
            material += block
        assert material[: len(expected)] == expected
        again = prf(expected[: len(seed)], value_of(row, "girNew") + nonces)
        assert again == value_of(row, "sKeySeedReKey")
        return
    secret = value_of(row, "gxy")
    shared = row["kind"] == "psk"
    key = prf(value_of(row, "preSharedKey"), nonces) if shared else prf(nonces, secret)
    assert key == value_of(row, "sKeyId")
    cookies, last = value_of(row, "ckyInit") + value_of(row, "ckyResp"), b""
    for number, name in enumerate(("sKeyIdD", "sKeyIdA", "sKeyIdE")):
        last = prf(key, last + secret + cookies + bytes([number]))
        assert last == value_of(row, name)


@pytest.mark.parametrize("row", acvp_selection("tls_kdf"), ids=lambda row: row["id"])
def test_tls_vectors(row: _Row) -> None:
    def prf(secret: bytes, seed: bytes, size: int) -> bytes:
        if row["version"] != "v1.2":
            return tls10_prf(secret, seed, size)
        return p_hash(_digest(row["hash"]), secret, seed, size)

    if row["extended"]:
        seed = b"extended master secret" + value_of(row, "sessionHash")
    else:
        seed = b"master secret"
        seed += value_of(row, "clientHelloRandom") + value_of(row, "serverHelloRandom")
    master = value_of(row, "masterSecret")
    assert prf(value_of(row, "preMasterSecret"), seed, 48) == master
    seed = b"key expansion" + value_of(row, "serverRandom") + value_of(row, "clientRandom")
    block = value_of(row, "keyBlock")
    assert prf(master, seed, len(block)) == block


def test_a_key_block_is_split_in_the_order_of_the_rfc() -> None:
    parts = split_key_block(bytes(range(14)), (4, 2, 1))
    assert list(parts) == [
        "client MAC key",
        "server MAC key",
        "client key",
        "server key",
        "client IV",
        "server IV",
    ]
    assert b"".join(parts.values()) == bytes(range(14))


@pytest.mark.parametrize(("digest", "pad"), [("md5", 48), ("sha1", 40)])
def test_the_mac_of_ssl3_is_no_hmac(digest: str, pad: int) -> None:
    def hashed(data: bytes) -> bytes:
        return hashlib.new(digest, data, usedforsecurity=False).digest()

    expected = hashed(b"key" + b"\x5c" * pad + hashed(b"key" + b"6" * pad + b"data"))
    assert ssl3_mac(digest, b"key", b"data") == expected


def _check(monkeypatch: pytest.MonkeyPatch, answer: dict[int, bytes]) -> None:
    monkeypatch.setattr(_known_answers, "read_attributes", lambda *_args: answer)
    _known_answers.check_key_value(
        SimpleNamespace(raw=None, sh=1),
        7,
        b"right",
        mechanism="CKM_TLS12_KDF",
        source="a source",
        vector_id="tc1",
    )


def test_a_refusal_is_an_expected_failure_and_a_wrong_answer_is_not() -> None:
    with pytest.raises(pytest.xfail.Exception, match="a choice is refused"):
        with _known_answers.without_an_answer("a choice"):
            raise CkrAssertionError("refused", CKR_MECHANISM_INVALID)
    with pytest.raises(CkrAssertionError):
        with _known_answers.without_an_answer("a choice"):
            raise CkrAssertionError("the session is gone", CKR_SESSION_HANDLE_INVALID)
    with pytest.raises(AssertionError, match="wrong"):
        with _known_answers.without_an_answer("a choice"):
            raise AssertionError("wrong")


def test_a_wrong_key_fails_and_the_right_one_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _check(monkeypatch, {int(CKA_VALUE): b"right"})
    with pytest.raises(pytest.fail.Exception, match="does not match known answer"):
        _check(monkeypatch, {int(CKA_VALUE): b"wrong"})


_CURVES: dict[str, ec.EllipticCurve] = {
    "P-256": ec.SECP256R1(),
    "P-521": ec.SECP521R1(),
    "secp256r1": ec.SECP256R1(),
    "secp384r1": ec.SECP384R1(),
    "secp521r1": ec.SECP521R1(),
}


@pytest.mark.parametrize("curve", RFC5903)
def test_shared_secrets_of_rfc_5903(curve: str) -> None:
    own, peer, secret = RFC5903[curve]
    public = ec.EllipticCurvePublicKey.from_encoded_point(_CURVES[curve], public_point(curve, peer))
    private = ec.derive_private_key(int(own, 16), _CURVES[curve])
    assert private.exchange(ec.ECDH(), public) == bytes.fromhex(secret)


@pytest.mark.parametrize("row", acvp_selection("ecdsa"), ids=lambda row: row["id"])
def test_ecdsa_vectors(row: _Row) -> None:
    x, y, r, s = (int.from_bytes(value_of(row, name), "big") for name in ("qx", "qy", "r", "s"))
    hash_alg: hashes.HashAlgorithm = {
        "SHA-1": hashes.SHA1(),  # nosec B303
        "SHA2-224": hashes.SHA224(),
        "SHA3-224": hashes.SHA3_224(),
        "SHA3-256": hashes.SHA3_256(),
        "SHA3-384": hashes.SHA3_384(),
        "SHA3-512": hashes.SHA3_512(),
    }[row["hash"]]
    try:
        public = ec.EllipticCurvePublicNumbers(x, y, _CURVES[row["curve"]]).public_key()
        public.verify(encode_dss_signature(r, s), value_of(row, "message"), ec.ECDSA(hash_alg))
        valid = True
    except (InvalidSignature, ValueError):
        valid = False
    assert valid is row["valid"]


@pytest.mark.parametrize("row", acvp_selection("rsa_primitives"), ids=lambda row: row["id"])
def test_rsa_vectors(row: _Row) -> None:
    key = {name: int.from_bytes(part, "big") for name, part in rsa_private_parts(row).items()}
    data, expected = (int.from_bytes(value_of(row, name), "big") for name in ("input", "expected"))
    assert key["p"] * key["q"] == key["n"]
    assert pow(data, key["d"], key["n"]) == expected
    # The short way, with the values that the module gets.
    first, second = pow(data, key["dmp1"], key["p"]), pow(data, key["dmq1"], key["q"])
    assert second + key["q"] * (key["iqmp"] * (first - second) % key["p"]) == expected


def test_pbe_computations_agree_with_openssl() -> None:
    """The values come from the commands ``openssl kdf ... PKCS12KDF`` and ``PBKDF1``."""
    for kind, expected in (
        (1, "e2a9d5d48280399dcbcc9dc561db978af47a1b11a1ef2e96"),
        (2, "c9d8eab4a9df1c91"),
        (3, "3bcc4bdc6fec0566be9c11f648de067739119b0b"),
    ):
        value = pkcs12(kind, len(expected) // 2, PASSWORD, SALT, ITERATIONS)
        assert value == bytes.fromhex(expected)
    expected_md5 = bytes.fromhex("9ae029e038d8ec284b9c7de190158ea9")
    assert pbkdf1_md5(PASSWORD, SALT, ITERATIONS) == expected_md5


def test_pbkdf1_with_md2() -> None:
    script = Path(__file__).parents[1] / "scripts" / "generate_mechanism_vectors.py"
    md2 = runpy.run_path(str(script))["_md2"]
    # RFC 1319 appendix A.5.
    assert md2(b"abc") == bytes.fromhex("da853b0d3f88d99b30283a69e6ded6bb")
    digest = PASSWORD + SALT
    for _ in range(MD2_ITERATIONS):
        digest = md2(digest)
    assert digest == MD2_KEY_AND_IV


def test_steps_of_hkdf() -> None:
    assert hmac.digest(HKDF_SALT, HKDF_SECRET, "sha256") == HKDF_EXTRACTED
    size = len(HKDF_EXPANDED)
    assert HKDFExpand(hashes.SHA256(), size, HKDF_INFO).derive(HKDF_EXTRACTED) == HKDF_EXPANDED
