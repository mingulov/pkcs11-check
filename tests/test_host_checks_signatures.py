"""The host verifies signatures that a module only compared with itself."""

from __future__ import annotations

import contextlib
import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import types_std
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_BASE,
    CKA_PRIME,
    CKA_SUBPRIME,
    CKA_VALUE,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import test_crossverify as crossverify
from pkcs11_check.testcases import test_crossverify_extended as extended
from pkcs11_check.testcases import test_dsa_complete, test_message_crypto
from pkcs11_check.testcases._dsa_fixture import DSA_2048_G, DSA_2048_P, DSA_2048_Q
from pkcs11_check.testcases.security import test_crypto_weakness as weakness

_DATA = b"some data"


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pss_run(
    monkeypatch: pytest.MonkeyPatch,
    key: rsa.RSAPrivateKey,
    *,
    wrong: str = "",
    refused: str = "",
    mgf: hashes.HashAlgorithm | None = None,
    code: int = int(CKR_MECHANISM_PARAM_INVALID),
    public: Any = None,
) -> None:
    cases = {int(case.mechanism): case for case in extended._PSS_CASES}

    def sign(_raw: Any, _sh: int, _key: int, mechanism: int, data: bytes, **_more: Any) -> bytes:
        case = cases[int(mechanism)]
        if case.name == refused:
            raise CkrAssertionError("refused", code)
        text = b"?" + data[1:] if case.name == wrong else data
        pss = padding.PSS(mgf=padding.MGF1(mgf or case.host), salt_length=case.host.digest_size)
        return key.sign(text, pss, case.host)

    monkeypatch.setattr(extended, "gen_rsa_keypair_or_xfail", lambda *_a: (1, 2))
    monkeypatch.setattr(
        extended, "read_rsa_public_key_or_xfail", lambda *_a: public or key.public_key()
    )
    monkeypatch.setattr(extended, "sign_single", sign)
    monkeypatch.setattr(extended, "destroy_quietly", lambda *_a: None)
    extended.TestRSAPSSCrossVerify().test_rsa_pss_other_digests_verify_crypto(
        SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    )


def test_right_pss_signatures_pass(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    _pss_run(monkeypatch, rsa_key)
    assert not C.get_records()


def test_one_wrong_pss_signature_is_named_beside_a_refusal(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    with pytest.raises(pytest.fail.Exception, match="CKM_SHA384_RSA_PKCS_PSS"):
        _pss_run(monkeypatch, rsa_key, wrong="SHA384_RSA_PKCS_PSS", refused="SHA224_RSA_PKCS_PSS")
    assert [(each.reason, each.mechanism) for each in C.get_records()] == [
        ("not_operational", "CKM_SHA224_RSA_PKCS_PSS"),
        ("wrong_result", "CKM_SHA384_RSA_PKCS_PSS"),
    ]


def test_every_digest_with_pss_has_its_comparison() -> None:
    """Vectors from outside do not have all of them, and they may be missing."""
    names = {name for name in vars(types_std) if name.endswith("_RSA_PKCS_PSS")}
    compared = {f"CKM_{case.name}" for case in extended._PSS_CASES}
    # Both have tests of their own. The first one gets a digest and makes none.
    assert names - compared == {"CKM_RSA_PKCS_PSS", "CKM_SHA256_RSA_PKCS_PSS"}
    for case in extended._PSS_CASES:
        digest = case.name.partition("_RSA")[0].replace("SHA1", "SHA_1")
        assert case.digest is getattr(types_std, f"CKM_{digest}")
        assert case.mgf is getattr(types_std, f"CKG_MGF1_{digest.replace('SHA_1', 'SHA1')}")
        assert case.host.name.replace("-", "_").upper() == digest.replace("SHA_1", "SHA1")


def test_a_pss_signature_with_another_mgf1_hash_names_it(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    """It is a valid signature, but not the one that was asked for."""
    with pytest.raises(pytest.xfail.Exception):
        _pss_run(monkeypatch, rsa_key, mgf=hashes.SHA224())
    records = C.get_records()
    assert {(each.reason, each.severity) for each in records} == {("honest_deviation", "LOW")}
    assert "SHA224_RSA_PKCS_PSS" not in str([each.mechanism for each in records])
    assert "MGF1-SHA224, but MGF1-SHA384 was requested" in str([each.summary for each in records])


@pytest.mark.parametrize(("lacks", "reasons"), [("sha384", set()), ("sha1", {"honest_deviation"})])
def test_a_host_without_a_hash_blames_nobody(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey, lacks: str, reasons: set[str]
) -> None:
    """It cannot check a signature with the hash, or cannot find out which one was used."""

    class Key:
        def verify(self, *args: Any) -> None:
            if lacks in (args[2].mgf._algorithm.name, args[3].name):
                raise UnsupportedAlgorithm(lacks)
            rsa_key.public_key().verify(*args)

    clear_notes()
    monkeypatch.setattr(
        extended, "_PSS_CASES", [c for c in extended._PSS_CASES if "SHA384" in c.name]
    )
    run = pytest.raises(pytest.xfail.Exception) if reasons else contextlib.nullcontext()
    with run:
        _pss_run(
            monkeypatch,
            rsa_key,
            mgf=hashes.SHA224() if reasons else None,
            public=Key(),
        )
    assert {each.reason for each in C.get_records()} == reasons
    assert bool(get_notes()) is not bool(reasons)


def test_an_undefined_code_of_a_pss_signature_stays_a_failure(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    with pytest.raises(CkrAssertionError):
        _pss_run(monkeypatch, rsa_key, refused="SHA224_RSA_PKCS_PSS", code=0x1234)


@pytest.mark.parametrize("signed", [_DATA, b"other data"])
def test_a_weak_signature_must_be_right(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey, signed: bytes
) -> None:
    monkeypatch.setattr(weakness, "read_rsa_public_key_or_xfail", lambda *_a: rsa_key.public_key())
    signature = rsa_key.sign(signed, padding.PKCS1v15(), hashes.SHA1())  # nosec B303
    session = SimpleNamespace(raw=None, sh=1)
    if signed == _DATA:
        weakness._check_weak_signature(session, 1, "SHA1_RSA_PKCS", _DATA, signature)
        return
    with pytest.raises(pytest.fail.Exception, match="CKM_SHA1_RSA_PKCS"):
        weakness._check_weak_signature(session, 1, "SHA1_RSA_PKCS", _DATA, signature)


@pytest.mark.parametrize(
    ("signed", "shown", "outcome"),
    [(b"sample", True, "pass"), (b"other data", True, "fail"), (b"other data", False, "deviation")],
)
def test_a_dsa_signature_must_be_right(
    monkeypatch: pytest.MonkeyPatch, signed: bytes, shown: bool, outcome: str
) -> None:
    """RFC 6979, A.2.2, has the signature of "sample"."""
    module = test_dsa_complete
    attributes = {CKA_PRIME: DSA_2048_P, CKA_SUBPRIME: DSA_2048_Q, CKA_BASE: DSA_2048_G}
    if shown:
        attributes[CKA_VALUE] = module._FIXED_DSA_Y
    monkeypatch.setattr(module, "read_attributes", lambda *_a: attributes)
    signature = module._FIXED_DSA_SAMPLE_R + module._FIXED_DSA_SAMPLE_S
    session = SimpleNamespace(raw=None, sh=1)
    if outcome == "fail":
        with pytest.raises(pytest.fail.Exception, match="CKM_DSA_SHA256"):
            module._check_dsa_on_the_host(session, 1, "DSA_SHA256", signed, signature)
        return
    module._check_dsa_on_the_host(session, 1, "DSA_SHA256", signed, signature)
    reasons = [record.reason for record in C.get_records()]
    assert reasons == (["honest_deviation"] if outcome == "deviation" else [])


def test_every_dsa_digest_has_a_host_function() -> None:
    for case in test_dsa_complete._DSA_HASH_MECHS:
        name = str(case.values[0]).removeprefix("DSA_").lower()
        assert hashlib.new(name, b"").digest_size


@pytest.mark.parametrize(("r", "s"), [(0, 1), (1, 0), (23, 1), (1, 23)])
def test_a_dsa_signature_out_of_range_is_refused(r: int, s: int) -> None:
    assert not test_dsa_complete._is_dsa_signature(47, 23, 2, 4, b"\x01", bytes([r, s]))


@pytest.mark.parametrize(("p", "q"), [(0, 23), (47, 24)])
def test_a_dsa_domain_that_is_none_is_no_error(p: int, q: int) -> None:
    assert not test_dsa_complete._is_dsa_signature(p, q, 2, 4, b"\x01", b"\x02\x02")


def test_a_changed_message_signature_is_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    """A module that only refuses an empty signature must not pass."""
    sent: list[bytes] = []

    def verify(_rs: Any, _key: int, _mech: int, _data: bytes, sig: bytes, **_more: Any) -> bool:
        sent.append(sig)
        return any(sig)

    module = test_message_crypto
    for name in ("_require_message_flags", "_require_message_functions", "destroy_quietly"):
        monkeypatch.setattr(module, name, lambda *_a: None)
    monkeypatch.setattr(module, "gen_rsa_keypair", lambda *_a: (1, 2))
    monkeypatch.setattr(module, "sign_single", lambda *_a: b"\x55" * 256)
    monkeypatch.setattr(module, "_message_verify", verify)
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    with pytest.raises(pytest.fail.Exception, match="accepted a wrong signature"):
        module.TestMessageSignVerify().test_message_verify_bad_signature(session)
    assert sent == [bytes(256), b"\x55" * 255 + b"\x54"]


def test_a_host_without_sha1_signatures_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    """The module made the signature. Nobody can say that it is wrong."""

    class Key:
        def verify(self, *_args: Any) -> None:
            raise UnsupportedAlgorithm("sha1")

    monkeypatch.setattr(crossverify, "gen_rsa_keypair_or_xfail", lambda *_a: (1, 2))
    monkeypatch.setattr(crossverify, "sign_single", lambda *_a: b"signature")
    monkeypatch.setattr(crossverify, "destroy_quietly", lambda *_a: None)
    tests = crossverify.TestRSAKeySizeCrossVerify()
    monkeypatch.setattr(tests, "_export_rsa_pubkey", lambda *_a: Key())
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    with pytest.raises(pytest.skip.Exception, match="this host cannot check SHA-1"):
        tests.test_rsa_2048_sha1(session)
    assert not C.get_records()
