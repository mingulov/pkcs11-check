"""Test certificate search by various attributes from x509-limbo."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import read_attributes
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
from pkcs11_check.testcases._search_match import (
    check_search,
    check_selects,
    wanted_and_other,
)
from pkcs11_check.testcases.conftest import is_known_error, is_known_refusal
from pkcs11_check.testcases.x509.conftest import (
    _build_cert_template,
    _canonical_self_signed_cert_der,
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

        ders = (der, _canonical_self_signed_cert_der())

        def make(index: int) -> int:
            return import_cert_object(
                rs.raw,
                rs.sh,
                ders[index],
                interface_version=p11_interface_version,
                extra_attrs={
                    CKA_LABEL: portable_label(f"search-test-attr-{tc['id']}-{index}"),
                    CKA_TOKEN: False,
                },
            )

        try:
            with wanted_and_other(rs, make) as certificates:
                _check_searches(rs, certificates, _build_cert_template(ders[1]))
        except CkrAssertionError as exc:
            if exc.operation == "C_CreateObject" and is_known_refusal(exc, _CERT_IMPORT_REJECT_RVS):
                xfail_as(
                    "not_operational",
                    kind="metadata",
                    summary=f"module rejected searchable certificate {tc['id']}: {exc}",
                )
            raise


def _check_searches(
    rs: Any, certificates: tuple[int, int | None], other_values: dict[int, Any]
) -> None:
    """Search for the first certificate by each value that the module tells of it."""
    values: dict[int, Any] = {}
    for each in (CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER):
        attribute = int(each)
        try:
            value = attr_or_record(
                read_attributes(rs.raw, rs.sh, certificates[0], [attribute]),
                attribute,
                label=f"X509:optional derived attribute {ATTR_NAMES[attribute]} readback",
                reason="honest_deviation",
                kind="metadata",
                inherit_mechanism=False,
            )
        except CkrAssertionError as exc:
            if not is_known_error(exc, _OPTIONAL_ATTRIBUTE_UNAVAILABLE_RVS):
                raise
            continue  # audit-ok: a refused optional attribute only disables its search
        if value is not MISSING_ATTRIBUTE and value:
            values[attribute] = value
    within: dict[int, Any] = {CKA_CLASS: CKO_CERTIFICATE}
    for attribute, value in values.items():
        check_selects(rs, attribute, value, other_values[attribute], certificates, within=within)
    if CKA_SUBJECT in values and CKA_SERIAL_NUMBER in values:
        check_search(
            rs,
            CKA_SERIAL_NUMBER,
            values[CKA_SERIAL_NUMBER],
            finds=certificates[:1],
            within={**within, CKA_SUBJECT: values[CKA_SUBJECT]},
        )
