"""CKO_CERTIFICATE object tests.

Verifies import of X.509 DER certificates, search by subject/issuer,
readback of supplied fields, and destruction.
"""

from __future__ import annotations

import datetime
import hashlib
import uuid
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_object,
    destroy_quietly,
    find_objects,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CERTIFICATE_TYPE,
    CKA_HASH_OF_ISSUER_PUBLIC_KEY,
    CKA_HASH_OF_SUBJECT_PUBLIC_KEY,
    CKA_ISSUER,
    CKA_LABEL,
    CKA_PUBLIC_KEY_INFO,
    CKA_SERIAL_NUMBER,
    CKA_SUBJECT,
    CKA_TOKEN,
    CKA_VALUE,
    CKC_X_509,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases.conftest import assert_correct, is_known_error
from pkcs11_check.testcases.x509.conftest import (
    _build_cert_template,
    classify_positive_ckr,
    import_cert_object,
    skip_unless_cert_storage,
)

pytestmark = [pytest.mark.cert, pytest.mark.object]


@pytest.fixture(autouse=True)
def _require_cert_storage(p11_raw_session: Any) -> None:
    """Skip the entire file when the module cannot store CKO_CERTIFICATE objects."""
    skip_unless_cert_storage(p11_raw_session)


@pytest.fixture(scope="module")
def ca_key() -> rsa.RSAPrivateKey:
    """RSA private key for the self-signed cert."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def ca_cert_der(ca_key: rsa.RSAPrivateKey) -> bytes:
    """DER-encoded self-signed X.509 certificate."""
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "pkcs11-check"),
            x509.NameAttribute(NameOID.COMMON_NAME, "pkcs11-check CA"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.UTC))
        .not_valid_after(datetime.datetime(2030, 1, 1, tzinfo=datetime.UTC))
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _unique_label(prefix: str = "cert") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


class TestCertificateImport:
    """Test importing X.509 DER certificates as CKO_CERTIFICATE objects."""

    def test_import_der_certificate(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Import a DER-encoded X.509 cert into the token."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            assert h != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    def test_certificate_type_is_x509(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Imported cert has CKA_CERTIFICATE_TYPE = CKC_X_509."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_CERTIFICATE_TYPE])
            ct_value = attr_or_record(
                attrs,
                CKA_CERTIFICATE_TYPE,
                label="X509:CKA_CERTIFICATE_TYPE readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if ct_value is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=ct_value,
                    expected=CKC_X_509,
                    label="X509:CKA_CERTIFICATE_TYPE readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except CkrAssertionError as exc:
            if is_known_error(exc, {CKR_ATTRIBUTE_TYPE_INVALID}):
                classify_positive_ckr(
                    exc,
                    label="X509:CKA_CERTIFICATE_TYPE readback",
                    summary="accepted certificate does not expose required CKA_CERTIFICATE_TYPE",
                )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)


class TestCertificateSearch:
    """Test searching for certificate objects by various attributes."""

    def test_search_by_label(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Find certificate by CKA_LABEL."""
        rs = p11_raw_session
        label = _unique_label()
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={CKA_TOKEN: False, CKA_LABEL: label},
        )
        try:
            tmpl = template(attr_bytes(CKA_LABEL, label.encode("utf-8")))
            try:
                found = find_objects(rs.raw, rs.sh, tmpl)
            except CkrAssertionError as exc:
                classify_positive_ckr(
                    exc,
                    label="X509:search newly-created certificate by CKA_LABEL",
                    summary="certificate search was refused",
                )
                return
            assert_correct(
                actual=bool(found),
                expected=True,
                label="X509:search newly-created certificate by CKA_LABEL",
                operation="C_FindObjects",
                kind="metadata",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, h)


class TestCertificateExtractFields:
    """Test reading certificate fields back from the token."""

    def test_read_value_matches_der(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """CKA_VALUE matches the original DER bytes."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_VALUE])
            val = attr_or_record(
                attrs,
                CKA_VALUE,
                label="X509:CKA_VALUE matches imported DER",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if val is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=val,
                    expected=ca_cert_der,
                    label="X509:CKA_VALUE matches imported DER",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except CkrAssertionError as exc:
            if is_known_error(exc, {CKR_ATTRIBUTE_TYPE_INVALID}):
                classify_positive_ckr(
                    exc,
                    label="X509:CKA_VALUE readback",
                    summary="accepted certificate does not expose required CKA_VALUE",
                )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    def test_subject_is_der_encoded(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """The supplied CKA_SUBJECT comes back unchanged."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_SUBJECT])
            subject = attr_or_record(
                attrs,
                CKA_SUBJECT,
                label="X509:CKA_SUBJECT readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if subject is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=subject,
                    expected=_build_cert_template(ca_cert_der)[CKA_SUBJECT],
                    label="X509:CKA_SUBJECT matches the supplied value",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except CkrAssertionError as exc:
            if is_known_error(exc, {CKR_ATTRIBUTE_TYPE_INVALID}):
                classify_positive_ckr(
                    exc,
                    label="X509:CKA_SUBJECT readback",
                    summary="accepted certificate does not expose required CKA_SUBJECT",
                )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    def test_issuer_is_der_encoded(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """The supplied CKA_ISSUER comes back unchanged."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_ISSUER])
            issuer = attr_or_record(
                attrs,
                CKA_ISSUER,
                label="X509:CKA_ISSUER readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if issuer is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=issuer,
                    expected=_build_cert_template(ca_cert_der)[CKA_ISSUER],
                    label="X509:CKA_ISSUER matches the supplied value",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except AssertionError as e:
            if is_known_error(e, {CKR_ATTRIBUTE_TYPE_INVALID}):
                pytest.skip("Supplied CKA_ISSUER unavailable on readback")
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    def test_serial_number_readable(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """The supplied CKA_SERIAL_NUMBER comes back unchanged."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_SERIAL_NUMBER])
            serial = attr_or_record(
                attrs,
                CKA_SERIAL_NUMBER,
                label="X509:CKA_SERIAL_NUMBER readback",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if serial is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=serial,
                    expected=_build_cert_template(ca_cert_der)[CKA_SERIAL_NUMBER],
                    label="X509:CKA_SERIAL_NUMBER matches the supplied value",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except AssertionError as e:
            if is_known_error(e, {CKR_ATTRIBUTE_TYPE_INVALID}):
                pytest.skip("Supplied CKA_SERIAL_NUMBER unavailable on readback")
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    def test_self_signed_subject_equals_issuer(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Self-signed certificate: supplied SUBJECT and ISSUER agree on readback."""
        rs = p11_raw_session
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={
                CKA_TOKEN: False,
                CKA_LABEL: _unique_label(),
            },
        )
        try:
            attrs = read_attributes(
                rs.raw,
                rs.sh,
                h,
                [CKA_SUBJECT, CKA_ISSUER],
            )
            subject = attr_or_record(
                attrs,
                CKA_SUBJECT,
                label="X509:self-signed CA CKA_SUBJECT == CKA_ISSUER",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            issuer = attr_or_record(
                attrs,
                CKA_ISSUER,
                label="X509:self-signed CA CKA_SUBJECT == CKA_ISSUER",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if subject is not MISSING_ATTRIBUTE and issuer is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=subject,
                    expected=issuer,
                    label="X509:self-signed CA CKA_SUBJECT == CKA_ISSUER",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except AssertionError as e:
            if is_known_error(e, {CKR_ATTRIBUTE_TYPE_INVALID}):
                pytest.skip("Supplied subject or issuer unavailable on readback")
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)


class TestCertificateDestroy:
    """Test certificate object destruction."""

    def test_destroy_certificate(
        self,
        p11_raw_session: Any,
        ca_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Destroyed certificate is no longer findable."""
        rs = p11_raw_session
        label = _unique_label()
        h = import_cert_object(
            rs.raw,
            rs.sh,
            ca_cert_der,
            interface_version=p11_interface_version,
            extra_attrs={CKA_TOKEN: False, CKA_LABEL: label},
        )
        destroy_object(rs.raw, rs.sh, h)

        tmpl = template(attr_bytes(CKA_LABEL, label.encode("utf-8")))
        found = find_objects(rs.raw, rs.sh, tmpl)
        assert len(found) == 0


class TestV30CertAttributes:
    """Probe template acceptance. The version in this historical ID is not an introduction date."""

    @pytest.mark.parametrize(
        "attr_name",
        [
            "PUBLIC_KEY_INFO",
            "HASH_OF_SUBJECT_PUBLIC_KEY",
            "HASH_OF_ISSUER_PUBLIC_KEY",
        ],
    )
    def test_v30_cert_attr_accepted(
        self,
        attr_name: str,
        p11_raw_session: Any,
        p11_interface_version: str,
        ca_cert_der: bytes,
    ) -> None:
        """An optional attribute of a certificate is stored, or the template is refused."""
        rs = p11_raw_session
        cert = x509.load_der_x509_certificate(ca_cert_der)

        # Build the attribute value
        if attr_name == "PUBLIC_KEY_INFO":
            attr_id = CKA_PUBLIC_KEY_INFO
            attr_val = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        elif attr_name == "HASH_OF_SUBJECT_PUBLIC_KEY":
            attr_id = CKA_HASH_OF_SUBJECT_PUBLIC_KEY
            spki = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            attr_val = hashlib.sha1(spki, usedforsecurity=False).digest()
        else:
            attr_id = CKA_HASH_OF_ISSUER_PUBLIC_KEY
            spki = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            attr_val = hashlib.sha1(spki, usedforsecurity=False).digest()

        # Start from a v2.40 base template
        tmpl = _build_cert_template(ca_cert_der, "2.40")
        tmpl[CKA_TOKEN] = False
        tmpl[CKA_LABEL] = _unique_label(f"v30-{attr_name}")
        tmpl[attr_id] = attr_val

        try:
            h = create_object(rs.raw, rs.sh, tmpl)
        except AssertionError as exc:
            if not is_known_error(exc, {CKR_ATTRIBUTE_VALUE_INVALID, CKR_ATTRIBUTE_TYPE_INVALID}):
                raise
            # All three fields appear in 2.40 errata 01, Tables 18–19.
            # Rejection of a complete template does not identify its cause.
            classify(
                "not_operational",
                kind="metadata",
                summary=(
                    f"Interface {p11_interface_version} rejected certificate "
                    f"template including CKA_{attr_name}: {exc}"
                ),
            )
        try:
            label = f"CKA_{attr_name} of a certificate that was created with it"
            told = attr_or_record(
                read_attributes(rs.raw, rs.sh, h, [attr_id]),
                attr_id,
                label=label,
                reason="not_operational",
                inherit_mechanism=False,
            )
            if told is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=told,
                    expected=attr_val,
                    label=label,
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, h)
