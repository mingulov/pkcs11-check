"""Tests for X.509 certificate and CRL lifecycle in PKCS#11.

Covers:
- CKA_TOKEN (persistence)
- CKA_MODIFIABLE
- CKA_ID (unique identifier)
- CKA_CERTIFICATE_CATEGORY
- Object destruction
"""

from __future__ import annotations

import datetime
import uuid
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.bootstrap import close_session_quietly
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    find_objects_exhaustive,
    read_attributes,
    set_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_MODIFIABLE,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_CERTIFICATE,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases._asked_attributes import fail_if_made_differently
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._exact_search import (
    expected_among_record,
    expected_not_among_record,
    observe_exact_search,
)
from pkcs11_check.testcases._further_session import open_alongside
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._wrong_refusal import fail_if_done, label_before, shows_change
from pkcs11_check.testcases.conftest import (
    assert_correct,
    reject_or_classify,
    skip_if_token_write_protected,
)
from pkcs11_check.testcases.x509.conftest import (
    classify_positive_ckr,
    import_cert_object,
    skip_unless_cert_storage,
)

pytestmark = [pytest.mark.cert, pytest.mark.object]

# X.509 certificates: "Only the CKA_ID, CKA_ISSUER, and CKA_SERIAL_NUMBER attributes may be
# modified after the object is created", so a module may refuse to change the label.
_LABEL_CHANGE_REFUSALS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)


@pytest.fixture(scope="module")
def sample_cert_der() -> bytes:
    """Generate a simple DER cert for lifecycle testing."""
    key = rsa.generate_private_key(65537, 2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lifecycle Test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _copies_of(rs: Any, der: bytes, attrs: dict[int, Any]) -> list[int]:
    """The certificates with ``attrs`` whose content is ``der``, whatever else a search gives."""
    wanted = template_from_dict({CKA_CLASS: CKO_CERTIFICATE, **attrs})
    found = find_objects_exhaustive(rs.raw, rs.sh, wanted)
    return [h for h in found if read_or_none(rs.raw, rs.sh, h, CKA_VALUE) == der]


class TestCertificateLifecycle:
    """Verify certificate object persistence and modifiability."""

    def test_cert_token_persistence(
        self,
        p11_raw_session: Any,
        sample_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """A certificate made with CKA_TOKEN=True shows that value."""
        rs = p11_raw_session
        label = f"token-cert-{uuid.uuid4().hex[:8]}"
        h = 0
        try:
            h = import_cert_object(
                rs.raw,
                rs.sh,
                sample_cert_der,
                interface_version=p11_interface_version,
                extra_attrs={CKA_LABEL: label, CKA_TOKEN: True},
            )
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_TOKEN])
            token_value = attr_or_record(
                attrs,
                CKA_TOKEN,
                label="X509:CKA_TOKEN=True persistence readback",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
            )
            if token_value is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=token_value,
                    expected=True,
                    label="X509:CKA_TOKEN=True persistence readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except CkrAssertionError as exc:
            classify_positive_ckr(
                exc,
                label="X509:CKA_TOKEN=True persistence",
                summary="certificate token-object creation/readback was refused",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    def test_token_certificate_survives_its_session(
        self,
        p11_raw_session: Any,
        sample_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """A certificate made with CKA_TOKEN=True is still there after its session is closed."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        label = new_object_label()
        writer = open_alongside(rs)  # the login state is the same in all sessions
        try:
            import_cert_object(
                rs.raw,
                writer,
                sample_cert_der,
                interface_version=p11_interface_version,
                extra_attrs={CKA_LABEL: label, CKA_TOKEN: True},
            )
        except CkrAssertionError as exc:
            classify_positive_ckr(
                exc,
                label="X509:certificate with CKA_TOKEN=True",
                summary="creation of a certificate on the token was refused",
            )
        finally:
            close_session_quietly(rs.raw, writer)

        # A module may choose its own label, so its other certificates are looked at last.
        copies = _copies_of(rs, sample_cert_der, {CKA_LABEL: label}) or _copies_of(
            rs, sample_cert_der, {}
        )
        for copy in copies:
            destroy_quietly(rs.raw, rs.sh, copy)
        if not copies:
            C.fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="X509:certificate with CKA_TOKEN=True after its session",
                operation="C_CreateObject",
                inherit_mechanism=False,
                summary="the module made a certificate with CKA_TOKEN=True, but after "
                "C_CloseSession no search finds it any more",
            )

    def test_cert_modifiability(
        self,
        p11_raw_session: Any,
        sample_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Verify CKA_MODIFIABLE prevents label updates."""
        rs = p11_raw_session
        label_orig = f"mod-orig-{uuid.uuid4().hex[:8]}"
        label_new = f"mod-new-{uuid.uuid4().hex[:8]}"

        try:
            h = import_cert_object(
                rs.raw,
                rs.sh,
                sample_cert_der,
                interface_version=p11_interface_version,
                extra_attrs={
                    CKA_LABEL: label_orig,
                    CKA_MODIFIABLE: False,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as exc:
            classify_positive_ckr(
                exc,
                label="X509:CKA_MODIFIABLE=False creation",
                summary="certificate creation with CKA_MODIFIABLE=False was refused",
            )
            return

        try:
            seen = label_before(rs, h, label_orig)
            refusal: CkrAssertionError | None = None
            try:
                set_attributes(
                    rs.raw,
                    rs.sh,
                    h,
                    {CKA_LABEL: label_new},
                )
            except CkrAssertionError as exc:
                refusal = exc
            if refusal is None:
                fail_if_made_differently(rs, h, CKA_MODIFIABLE, False, "C_CreateObject")
            else:
                fail_if_done(
                    refusal,
                    _LABEL_CHANGE_REFUSALS,
                    function="C_SetAttributeValue",
                    label="X509:modify CKA_LABEL on CKA_MODIFIABLE=False certificate",
                    happened=lambda: shows_change(
                        rs, h, CKA_LABEL, label_orig, label_new, seen=seen
                    ),
                )
            reject_or_classify(
                refusal,
                _LABEL_CHANGE_REFUSALS,
                label="X509:modify CKA_LABEL on CKA_MODIFIABLE=False certificate",
                kind="policy",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    @pytest.mark.parametrize("token", [False, True], ids=["session", "token"])
    def test_cert_label_change_takes_effect(
        self,
        p11_raw_session: Any,
        sample_cert_der: bytes,
        p11_interface_version: str,
        token: bool,
    ) -> None:
        """After a successful label change the certificate has the new label, not the old one."""
        rs = p11_raw_session
        skip_unless_cert_storage(rs)
        old, new = new_object_label(), new_object_label()
        label = "X509:C_SetAttributeValue(CKA_LABEL) of a certificate"
        try:
            h = import_cert_object(
                rs.raw,
                rs.sh,
                sample_cert_der,
                interface_version=p11_interface_version,
                extra_attrs={CKA_LABEL: old, CKA_TOKEN: token},
            )
        except CkrAssertionError as exc:
            if token and exc.rv == CKR_TOKEN_WRITE_PROTECTED:
                skip_if_token_write_protected(rs.raw, rs.slot_id)
            classify_positive_ckr(
                exc,
                label="X509:certificate creation for a label change",
                summary="certificate creation was refused",
            )
            return
        try:
            try:
                set_attributes(rs.raw, rs.sh, h, {CKA_LABEL: new})
            except CkrAssertionError as exc:
                reject_or_classify(exc, _LABEL_CHANGE_REFUSALS, label=label, kind="metadata")
                return
            value = attr_or_record(
                read_attributes(rs.raw, rs.sh, h, [CKA_LABEL]),
                CKA_LABEL,
                label=f"{label}: readback",
                inherit_mechanism=False,
            )
            if value is not MISSING_ATTRIBUTE and value != new:
                C.record_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"{label}: readback",
                    operation="C_SetAttributeValue",
                    inherit_mechanism=False,
                    summary=f"{label}: CKR_OK, but the certificate does not have the new label",
                    detail={"old": old, "new": new, "actual": repr(value)},
                )
            for name, check in ((new, expected_among_record), (old, expected_not_among_record)):
                step = f"{label}: search by the {'new' if name == new else 'old'} label"
                found = observe_exact_search(rs, {CKA_LABEL: name}, label=step, known=(h,))
                check(found, h, label=step)
        finally:
            destroy_quietly(rs.raw, rs.sh, h)
        C.raise_strongest(C.get_records())

    def test_cert_id_assignment(
        self,
        p11_raw_session: Any,
        sample_cert_der: bytes,
        p11_interface_version: str,
    ) -> None:
        """Verify we can set and read CKA_ID on a certificate."""
        rs = p11_raw_session
        cid = b"cert-voter-id-123"
        h = 0
        try:
            h = import_cert_object(
                rs.raw,
                rs.sh,
                sample_cert_der,
                interface_version=p11_interface_version,
                extra_attrs={CKA_ID: cid, CKA_TOKEN: False},
            )
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_ID])
            id_value = attr_or_record(
                attrs,
                CKA_ID,
                label="X509:CKA_ID readback after set on certificate",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
            )
            if id_value is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=id_value,
                    expected=cid,
                    label="X509:CKA_ID readback after set on certificate",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        except CkrAssertionError as exc:
            classify_positive_ckr(
                exc,
                label="X509:CKA_ID assignment/readback",
                summary="certificate CKA_ID assignment/readback was refused",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, h)
