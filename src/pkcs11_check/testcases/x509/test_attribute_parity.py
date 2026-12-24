"""Compare X.509 metadata readback with host values, including template origin."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.config import P11TestConfig
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_LABEL, CKA_TOKEN
from pkcs11_check.testcases.x509.conftest import (
    CertImportAttempt,
    classify_positive_ckr,
    import_cert_object,
    judge_refused_failure_cert,
    pem_to_der,
    portable_label,
    verify_attribute_parity,
)

pytestmark = [pytest.mark.cert, pytest.mark.compliance]


def test_limbo_attribute_parity(
    p11_raw_session: Any,
    cert_support: bool,
    all_limbo_cases: list[dict[str, Any]],
    limbo_filter: Any,
    p11_interface_version: str,
    request: pytest.FixtureRequest,
    p11_config: P11TestConfig,
) -> None:
    """Read back supplied fields separately from values observed when omitted."""
    if not cert_support:
        pytest.skip("Module does not support X.509 certificates")

    rs = p11_raw_session
    cases = limbo_filter(all_limbo_cases, limit=100)

    mismatches: list[str] = []
    incomplete: list[str] = []
    for tc in cases:
        attempts: list[CertImportAttempt] = []
        fields: dict[str, Any] = {}
        row: dict[str, Any] = {
            "schema": 1,
            "case": tc["id"],
            "requested_interface": p11_config.interface,
            "negotiated_interface": p11_interface_version,
            "attempts": attempts,
            "attributes": fields,
            "status": "incomplete",
        }
        request.node.user_properties.append(("pkcs11_x509_parity", row))
        der = pem_to_der(tc["peer_certificate"])
        if not der:
            row["status"] = "no-der"
            continue

        try:
            h = import_cert_object(
                rs.raw,
                rs.sh,
                der,
                interface_version=p11_interface_version,
                extra_attrs={CKA_LABEL: portable_label(tc["id"]), CKA_TOKEN: False},
                attempts=attempts,
            )
        except CkrAssertionError as exc:
            row["status"] = "import-refused"
            valid = tc["expected_result"] == "SUCCESS"
            summary = f"module rejected a cert Limbo considers valid: {tc['id']}"
            try:
                if not valid:
                    summary = f"module did not judge a cert Limbo expects to fail: {tc['id']}"
                    judge_refused_failure_cert(exc, tc["id"])
                    continue
                if not mismatches:
                    classify_positive_ckr(
                        exc,
                        label=f"X509:import valid Limbo certificate {tc['id']}",
                        summary=summary,
                    )
            except CkrAssertionError:
                if not mismatches:
                    raise
            # Do not replace an already observed failure with a later one or an xfail.
            incomplete.append(f"{summary}: CK_RV {exc.rv:#x}")
            break

        try:
            supplied = attempts[-1]["supplied"]
            parity = verify_attribute_parity(
                rs.raw, rs.sh, h, der, interface_version=p11_interface_version
            )
            for attr, (matches, p11_val, expected_val, required) in parity.items():
                name = f"CKA_{attr}"
                explicit = name in supplied
                if p11_val is None:
                    state = "unavailable"
                elif p11_val in ("", "empty"):
                    state = "empty"
                    # Empty is a legal default for omitted SPKI, not a
                    # match for the nonempty value supplied by this case.
                    if explicit and name == "CKA_PUBLIC_KEY_INFO":
                        matches = False
                else:
                    state = "value"
                fields[name] = {
                    "origin": "supplied" if explicit else "omitted",
                    "state": state,
                    "matched": matches,
                }
                if matches is False:
                    mismatches.append(
                        f"TC {tc['id']} - {attr} mismatch:\n"
                        f"  Observed: {p11_val}\n"
                        f"  Expected: {expected_val}"
                    )
                elif matches is None and required:
                    incomplete.append(f"TC {tc['id']} - supplied {attr} unavailable on readback")
            row["status"] = "compared"
        except CkrAssertionError as exc:
            # Unexpected read errors are not import refusals.
            row["status"] = "readback-error"
            row["rv"] = exc.rv
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    if mismatches:
        classify(
            "self_contradiction",
            kind="metadata",
            summary="\n".join(mismatches + incomplete),
        )
    if incomplete:
        classify(
            "not_operational",
            kind="metadata",
            summary="\n".join(incomplete),
        )
