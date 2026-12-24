"""Tests for X.509 Identity (Cert + Private Key) integration."""

from __future__ import annotations

import hashlib
import warnings
from dataclasses import dataclass
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from pkcs11_check.classification import classify, fail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import destroy_quietly, sign_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_RSA_PKCS,
    CKM_SHA256_RSA_PKCS,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._local_verify import (
    MalformedSignature,
    ecdsa_local,
    rsa_pkcs15_local,
)
from pkcs11_check.testcases._search_match import check_search
from pkcs11_check.testcases.conftest import (
    import_ec_private_key_negotiated,
    import_rsa_private_key_negotiated,
    is_known_refusal,
    keygen_key_size_supported,
)
from pkcs11_check.testcases.x509.conftest import import_cert_object, pem_to_der, portable_label

pytestmark = [pytest.mark.cert, pytest.mark.keymgmt, pytest.mark.object]

_IDENTITY_SETUP_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


_DATA = b"Hello PKCS#11 Identity"
_DIGEST = hashlib.sha256(_DATA).digest()
# RFC 8017 section 9.2, note 1: the DigestInfo of SHA-256 before the digest.
_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420") + _DIGEST

type _Key = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


@dataclass(frozen=True)
class _Identity:
    case: str
    cert_der: bytes
    key: _Key

    @property
    def kind(self) -> tuple[str, int]:
        name = self.key.curve.name if isinstance(self.key, ec.EllipticCurvePrivateKey) else "rsa"
        return name, self.key.key_size


def _identities(cases: list[dict[str, Any]]) -> list[_Identity]:
    """The first certificate with its own EC or RSA key, for each curve and key size.

    Nearly all of the 200 keys are of one kind, and each costs a remote module many calls.
    """
    found: dict[tuple[str, int], _Identity] = {}
    for tc in cases:
        cert_der, key_der = (
            pem_to_der(tc["peer_certificate"]),
            pem_to_der(tc["peer_certificate_key"]),
        )
        if cert_der is None or key_der is None:
            continue
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # the data has weak keys and odd serial numbers
            key = serialization.load_der_private_key(key_der, None)
            if not isinstance(key, rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey):
                continue
            if x509.load_der_x509_certificate(cert_der).public_key() != key.public_key():
                continue
        identity = _Identity(tc["id"], cert_der, key)
        found.setdefault(identity.kind, identity)
    return list(found.values())


def _signing_mechanism(rs: Any, identity: _Identity) -> tuple[int, bytes] | None:
    """An advertised mechanism for this key and what it signs, or None."""
    routes: tuple[tuple[str, int, bytes], ...] = (
        ("SHA256_RSA_PKCS", CKM_SHA256_RSA_PKCS, _DATA),
        ("RSA_PKCS", CKM_RSA_PKCS, _DIGEST_INFO),
    )
    if isinstance(identity.key, ec.EllipticCurvePrivateKey):
        routes = (("ECDSA_SHA256", CKM_ECDSA_SHA256, _DATA), ("ECDSA", CKM_ECDSA, _DIGEST))
    for name, mechanism, signed in routes:
        if keygen_key_size_supported(rs, name, identity.key.key_size):
            return int(mechanism), signed
    return None


def _import_key(rs: Any, key: _Key, attrs: dict[int, Any]) -> int:
    """Import the private key with all attributes that its type needs."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return import_ec_private_key_negotiated(
            rs,
            ec_params=encode_named_curve_parameters(key.curve.name),
            value=key.private_numbers().private_value.to_bytes((key.key_size + 7) // 8, "big"),
            attrs=attrs,
        )
    numbers = key.private_numbers()
    size = (key.key_size + 7) // 8
    half = (size + 1) // 2
    exponent = numbers.public_numbers.e
    return import_rsa_private_key_negotiated(
        rs,
        n=numbers.public_numbers.n.to_bytes(size, "big"),
        e=exponent.to_bytes((exponent.bit_length() + 7) // 8, "big"),
        d=numbers.d.to_bytes(size, "big"),
        p=numbers.p.to_bytes(half, "big"),
        q=numbers.q.to_bytes(half, "big"),
        dmp1=numbers.dmp1.to_bytes(half, "big"),
        dmq1=numbers.dmq1.to_bytes(half, "big"),
        iqmp=numbers.iqmp.to_bytes(half, "big"),
        attrs=attrs,
    )


def _certificate_verifies(cert_der: bytes, signature: bytes) -> bool:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        public = x509.load_der_x509_certificate(cert_der).public_key()
    if isinstance(public, rsa.RSAPublicKey):
        return rsa_pkcs15_local(public, _DATA, signature, hashes.SHA256())
    assert isinstance(public, ec.EllipticCurvePublicKey)
    try:
        return ecdsa_local(
            public, _DATA, signature, hashes.SHA256(), (public.curve.key_size + 7) // 8
        )
    except MalformedSignature:
        return False


def test_limbo_identity_closeness(
    p11_raw_session: Any,
    cert_support: bool,
    all_limbo_cases: list[dict[str, Any]],
    limbo_filter: Any,
    p11_interface_version: str,
) -> None:
    """A certificate and its key share a CKA_ID, and the key signs for the certificate."""
    if not cert_support:
        pytest.skip("Module does not support X.509 certificates")

    rs = p11_raw_session
    identities = _identities([tc for tc in all_limbo_cases if tc.get("peer_certificate_key")])
    if not identities:
        pytest.skip("No testcases with private keys found in Limbo dataset")

    offered = [(each, _signing_mechanism(rs, each)) for each in identities]
    if not any(route for _, route in offered):
        pytest.skip("Module offers neither ECDSA nor RSA PKCS#1 v1.5 signatures for these keys")
    errors = [
        error
        for identity, route in offered
        if route is not None
        and (error := _refusal_of_identity(rs, identity, route, p11_interface_version))
    ]
    if errors:
        # Phase 5 P1a: a clean failure of the positive sign leg with a valid
        # imported identity key is advertised-but-not-operational provider-
        # incompleteness -> xfail, not a hard fail.
        classify(
            "not_operational",
            kind="metadata",
            summary="\n".join(errors),
        )


def _refusal_of_identity(
    rs: Any, identity: _Identity, route: tuple[int, bytes], interface_version: str
) -> str | None:
    """Use one identity. Returns the refusal that ended it; a wrong result is raised."""
    mechanism, signed = route
    case = identity.case
    linked: dict[int, Any] = {CKA_ID: case.encode("utf-8")[:32], CKA_TOKEN: False}
    handles: list[int] = []
    step = "Certificate import"
    try:
        handles.append(
            import_cert_object(
                rs.raw,
                rs.sh,
                identity.cert_der,
                interface_version=interface_version,
                extra_attrs={**linked, CKA_LABEL: portable_label(f"Cert {case}")},
            )
        )
        step = "Private-key import"
        handles.append(
            _import_key(
                rs,
                identity.key,
                {
                    **linked,
                    CKA_LABEL: portable_label(f"Key {case}"),
                    CKA_SIGN: True,
                    CKA_EXTRACTABLE: False,
                    CKA_SENSITIVE: True,
                },
            )
        )
        step = "Signing"
        signature = sign_single(rs.raw, rs.sh, handles[1], mechanism, signed)
    except CkrAssertionError as exc:
        if is_known_refusal(exc, _IDENTITY_SETUP_REJECT_RVS):
            return f"TC {case} - {step} failed: {exc}"
        raise
    else:
        if not _certificate_verifies(identity.cert_der, signature):
            fail_as(
                "wrong_result",
                kind="crypto",
                label="signature of an imported identity",
                operation="C_Sign",
                mechanism=ckm_name(mechanism),
                expected="a signature that the certificate verifies",
                actual=f"{len(signature)} bytes that it does not verify",
                summary=f"TC {case}: the certificate does not verify the signature of its key",
            )
        check_search(rs, CKA_ID, linked[CKA_ID], finds=handles)
        return None
    finally:
        for handle in handles:
            destroy_quietly(rs.raw, rs.sh, handle)
