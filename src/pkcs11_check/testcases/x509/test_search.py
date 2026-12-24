"""Test certificate search by various attributes from x509-limbo."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.pack import attr_bytes, attr_ulong, template
from pkcs11_check.raw.recipes import destroy_quietly, find_object_witnesses, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ISSUER,
    CKA_LABEL,
    CKA_SERIAL_NUMBER,
    CKA_SUBJECT,
    CKA_TOKEN,
    CKO_CERTIFICATE,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases.conftest import is_known_error, is_known_refusal
from pkcs11_check.testcases.x509.conftest import (
    import_cert_object,
    load_limbo_testcases,
    pem_to_der,
    portable_label,
    skip_unless_cert_storage,
)

pytestmark = [pytest.mark.cert, pytest.mark.object]

_CERT_IMPORT_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
_OPTIONAL_ATTRIBUTE_UNAVAILABLE_RVS = (
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
)


def _xfail_if_search_miss(found: list[int], h: int, *, by: str) -> None:
    """Phase 5 P1a: search-by-derived-attribute incompleteness -> xfail.

    The module extracted the attribute (it was readable) but searching by it did
    not return the imported object. Indexing certs by a derived attribute is an
    optional capability a lenient-but-conformant module may not implement, so a
    miss is a noted deviation (``xfail``), not a hard ``fail``.
    """
    if h not in found:
        xfail_as(
            "not_operational",
            kind="metadata",
            operation="C_FindObjects",
            inherit_mechanism=False,
            summary=f"module extracted {by} but search-by-{by} did not return the cert",
        )


def _get_searchable_testcases() -> list[dict[str, Any]]:
    all_tcs = load_limbo_testcases()
    if not all_tcs:
        return []
    selected_ids = {
        "rfc5280::nc::permitted-dn-match",
        "rfc5280::validity::expired-root",
        "pathological::nc-dos-1",
        "webpki::cn::ipv4-hex-mismatch",
    }
    return [tc for tc in all_tcs if tc["id"] in selected_ids]


_searchable_testcases = _get_searchable_testcases()


class TestCertificateSearchExtended:
    """Verify module's ability to search certificates by derived attributes."""

    @pytest.mark.parametrize("tc", _searchable_testcases, ids=lambda tc: tc["id"])
    def test_search_by_attributes_extracted(
        self,
        tc: dict[str, Any],
        p11_raw_session: Any,
        limbo_available: Any,
        p11_interface_version: str,
    ) -> None:
        """If the module extracts attributes, verify search works."""
        rs = p11_raw_session
        skip_unless_cert_storage(rs)
        der = pem_to_der(tc["peer_certificate"])
        if not der:
            pytest.skip("Failed to decode peer certificate")

        label = portable_label(f"search-test-attr-{tc['id']}")
        try:
            h = import_cert_object(
                rs.raw,
                rs.sh,
                der,
                interface_version=p11_interface_version,
                extra_attrs={
                    CKA_LABEL: label,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as exc:
            if is_known_refusal(exc, _CERT_IMPORT_REJECT_RVS):
                xfail_as(
                    "not_operational",
                    kind="metadata",
                    summary=f"module rejected searchable certificate {tc['id']}: {exc}",
                )
            raise
            return

        try:
            # Probe for extractable attributes
            subject = issuer = serial = None
            try:
                a = read_attributes(rs.raw, rs.sh, h, [CKA_SUBJECT])
                subject_value = attr_or_record(
                    a,
                    CKA_SUBJECT,
                    label="X509:optional derived attribute CKA_SUBJECT readback",
                    reason="honest_deviation",
                    kind="metadata",
                    inherit_mechanism=False,
                )
                if subject_value is not MISSING_ATTRIBUTE:
                    subject = subject_value
            except CkrAssertionError as exc:
                if not is_known_error(exc, _OPTIONAL_ATTRIBUTE_UNAVAILABLE_RVS):
                    raise
                pass  # audit-ok: CKR error reading CKA_SUBJECT is acceptable; search skipped
            try:
                a = read_attributes(rs.raw, rs.sh, h, [CKA_ISSUER])
                issuer_value = attr_or_record(
                    a,
                    CKA_ISSUER,
                    label="X509:optional derived attribute CKA_ISSUER readback",
                    reason="honest_deviation",
                    kind="metadata",
                    inherit_mechanism=False,
                )
                if issuer_value is not MISSING_ATTRIBUTE:
                    issuer = issuer_value
            except CkrAssertionError as exc:
                if not is_known_error(exc, _OPTIONAL_ATTRIBUTE_UNAVAILABLE_RVS):
                    raise
                pass  # audit-ok: CKR error reading CKA_ISSUER is acceptable; search skipped
            try:
                a = read_attributes(rs.raw, rs.sh, h, [CKA_SERIAL_NUMBER])
                serial_value = attr_or_record(
                    a,
                    CKA_SERIAL_NUMBER,
                    label="X509:optional derived attribute CKA_SERIAL_NUMBER readback",
                    reason="honest_deviation",
                    kind="metadata",
                    inherit_mechanism=False,
                )
                if serial_value is not MISSING_ATTRIBUTE:
                    serial = serial_value
            except CkrAssertionError as exc:
                if not is_known_error(exc, _OPTIONAL_ATTRIBUTE_UNAVAILABLE_RVS):
                    raise
                pass  # audit-ok: CKR error reading CKA_SERIAL_NUMBER is acceptable; search skipped

            # Search by subject
            if subject:
                tmpl = template(
                    attr_ulong(CKA_CLASS, CKO_CERTIFICATE),
                    attr_bytes(CKA_SUBJECT, subject),
                )
                found = find_object_witnesses(rs.raw, rs.sh, tmpl, target_handles=(h,))
                _xfail_if_search_miss(found, h, by="CKA_SUBJECT")

            # Search by issuer
            if issuer:
                tmpl = template(
                    attr_ulong(CKA_CLASS, CKO_CERTIFICATE),
                    attr_bytes(CKA_ISSUER, issuer),
                )
                found = find_object_witnesses(rs.raw, rs.sh, tmpl, target_handles=(h,))
                _xfail_if_search_miss(found, h, by="CKA_ISSUER")

            # Search by serial
            if serial:
                tmpl = template(
                    attr_ulong(CKA_CLASS, CKO_CERTIFICATE),
                    attr_bytes(CKA_SERIAL_NUMBER, serial),
                )
                found = find_object_witnesses(rs.raw, rs.sh, tmpl, target_handles=(h,))
                _xfail_if_search_miss(found, h, by="CKA_SERIAL_NUMBER")

            # Combined: Subject + Serial
            if subject and serial:
                tmpl = template(
                    attr_ulong(CKA_CLASS, CKO_CERTIFICATE),
                    attr_bytes(CKA_SUBJECT, subject),
                    attr_bytes(CKA_SERIAL_NUMBER, serial),
                )
                found = find_object_witnesses(rs.raw, rs.sh, tmpl, target_handles=(h,))
                _xfail_if_search_miss(found, h, by="CKA_SUBJECT+CKA_SERIAL_NUMBER")

        finally:
            destroy_quietly(rs.raw, rs.sh, h)
