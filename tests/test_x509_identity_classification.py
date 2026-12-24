"""The identity test signs with the imported key and verifies with the certificate."""

from __future__ import annotations

import datetime
import functools
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._import_negotiation import reset_import_negotiation_cache
from pkcs11_check.testcases.x509 import test_identity as ti
from tests._scripted_objects import Attributes, ObjectStore, session, ulong


@functools.cache
def _cases() -> list[dict[str, Any]]:
    """Two P-256 identities, one of RSA, and one certificate of another key."""
    keys: list[Any] = [ec.generate_private_key(ec.SECP256R1()) for _ in range(3)]
    keys.append(rsa.generate_private_key(65537, 2048))
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "identity")])
    cases = []
    for index, key in enumerate(keys):
        certified = keys[1] if index == 0 else key
        cert = (
            x509.CertificateBuilder(name, name, certified.public_key(), 1000 + index)
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2040, 1, 1))
            .sign(key, hashes.SHA256())
        )
        pem = serialization.Encoding.PEM
        private = key.private_bytes(
            pem, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
        cases.append(
            {
                "id": f"case-{index}",
                "peer_certificate": cert.public_bytes(pem).decode(),
                "peer_certificate_key": private.decode(),
            }
        )
    return cases


def _number(attributes: Attributes, name: int) -> int:
    return int.from_bytes(attributes[int(name)], "big")


class _Module(ObjectStore):
    """Signs with the keys that it stores, if their templates are complete."""

    signing = 0
    signatures = 0

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if attributes[int(ck.CKA_CLASS)] == ulong(ck.CKO_PRIVATE_KEY):
            needs = (ck.CKA_EC_PARAMS, ck.CKA_VALUE)
            if attributes[int(ck.CKA_KEY_TYPE)] == ulong(ck.CKK_RSA):
                needs = (ck.CKA_MODULUS, ck.CKA_PRIVATE_EXPONENT)
            if any(int(each) not in attributes for each in needs):
                return int(ck.CKR_TEMPLATE_INCOMPLETE)
            if self.fault == "import":
                return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().add(attributes, out, operation)

    def matches(self, wanted: Attributes) -> list[int]:
        return super().matches(wanted)[self.fault == "search" :]

    def C_SignInit(self, _sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        self.signing, self.mechanism = key, int(mechanism._obj.mechanism)
        return int(ck.CKR_FUNCTION_FAILED if self.fault == "sign" else ck.CKR_OK)

    def C_Sign(self, _sh: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        signature = self._sign(self.objects[self.signing], bytes(data)[:size])
        if self.fault == "garbage":
            signature = bytes(len(signature))
        if self.fault == "short":
            signature = signature[:-1]
        length._obj.value = len(signature)
        if out is not None:
            out[: len(signature)] = signature
            self.signatures += 1
        return int(ck.CKR_OK)

    def _sign(self, key: Attributes, data: bytes) -> bytes:
        if int(ck.CKA_EC_PARAMS) in key:
            private = ec.derive_private_key(_number(key, ck.CKA_VALUE), ec.SECP256R1())
            prehashed = self.mechanism == int(ck.CKM_ECDSA)
            algorithm = utils.Prehashed(hashes.SHA256()) if prehashed else hashes.SHA256()
            r, s = utils.decode_dss_signature(private.sign(data, ec.ECDSA(algorithm)))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        numbers = rsa.RSAPrivateNumbers(
            _number(key, ck.CKA_PRIME_1),
            _number(key, ck.CKA_PRIME_2),
            _number(key, ck.CKA_PRIVATE_EXPONENT),
            _number(key, ck.CKA_EXPONENT_1),
            _number(key, ck.CKA_EXPONENT_2),
            _number(key, ck.CKA_COEFFICIENT),
            rsa.RSAPublicNumbers(
                _number(key, ck.CKA_PUBLIC_EXPONENT), _number(key, ck.CKA_MODULUS)
            ),
        )
        if self.mechanism == int(ck.CKM_RSA_PKCS):
            size = numbers.public_numbers.n.bit_length() // 8
            block = b"\0\1" + b"\xff" * (size - 3 - len(data)) + b"\0" + data
            return pow(int.from_bytes(block, "big"), numbers.d, numbers.public_numbers.n).to_bytes(
                size, "big"
            )
        return numbers.private_key().sign(data, padding.PKCS1v15(), hashes.SHA256())


_ALL = frozenset({"ECDSA_SHA256", "ECDSA", "SHA256_RSA_PKCS", "RSA_PKCS"})


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    reset_import_negotiation_cache()
    yield
    C.clear()
    reset_import_negotiation_cache()


def _run(monkeypatch: pytest.MonkeyPatch, fault: str = "", offers: Any = _ALL) -> _Module:
    monkeypatch.setattr(ti, "keygen_key_size_supported", lambda _rs, name, _bits: name in offers)
    module = _Module(fault)
    try:
        ti.test_limbo_identity_closeness(session(module), True, _cases(), None, "3.2")
    finally:
        assert not module.objects
    return module


@pytest.mark.parametrize("offers", [_ALL, {"ECDSA", "RSA_PKCS"}])
def test_a_correct_module_signs_once_for_each_kind_of_key(
    monkeypatch: pytest.MonkeyPatch, offers: Any
) -> None:
    assert _run(monkeypatch, offers=offers).signatures == 2
    assert not C.get_records()


def test_a_kind_of_key_that_the_module_does_not_sign_with_is_left_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _run(monkeypatch, offers={"ECDSA"}).signatures == 1
    with pytest.raises(pytest.skip.Exception):
        _run(monkeypatch, offers=())


@pytest.mark.parametrize("fault", ["garbage", "short"])
def test_a_wrong_signature_fails(monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="does not verify the signature"):
        _run(monkeypatch, fault)
    assert [record.reason for record in C.get_records()] == ["wrong_result"]


def test_a_certificate_that_is_not_found_by_the_shared_id_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.fail.Exception, match="did not return the object"):
        _run(monkeypatch, "search")


@pytest.mark.parametrize(("fault", "step"), [("sign", "Signing"), ("import", "Private-key import")])
def test_a_clean_refusal_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, fault: str, step: str
) -> None:
    with pytest.raises(pytest.xfail.Exception, match=f"{step} failed"):
        _run(monkeypatch, fault)


def test_a_harness_error_is_not_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: Any) -> bytes:
        raise AssertionError("harness bug")

    monkeypatch.setattr(ti, "sign_single", broken)
    with pytest.raises(AssertionError, match="harness bug"):
        _run(monkeypatch)


@pytest.mark.parametrize(
    ("exponent", "encoded"), [(3, "03"), (65537, "010001"), (2**32 + 15, "010000000f")]
)
def test_the_public_exponent_is_imported_without_leading_zeros(
    monkeypatch: pytest.MonkeyPatch, exponent: int, encoded: str
) -> None:
    given: dict[str, Any] = {}
    monkeypatch.setattr(
        ti, "import_rsa_private_key_negotiated", lambda _rs, **parts: given.update(parts)
    )
    parts = dict.fromkeys(("d", "p", "q", "dmp1", "dmq1", "iqmp"), 1)
    numbers = SimpleNamespace(public_numbers=SimpleNamespace(n=1, e=exponent), **parts)

    ti._import_key(None, SimpleNamespace(key_size=2048, private_numbers=lambda: numbers), {})

    assert given["e"].hex() == encoded
