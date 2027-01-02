"""Compare X.509 metadata readback with host values, including template origin."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.config import P11TestConfig
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_LABEL, CKA_TOKEN
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._timed_rounds import timed_rounds
from pkcs11_check.testcases.x509.conftest import (
    CertImportAttempt,
    import_cert_object,
    is_not_stored,
    judge_refused_certificate,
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
    refusals: list[int] = []
    for index in timed_rounds(len(cases), "X.509 attribute parity"):
        tc = cases[index]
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
            not_stored = is_not_stored(exc.rv) or exc.rv in NO_ROOM_RVS
            # Neither a missing certificate nor an observed mismatch is a reason to drop what
            # the others show. Everything else ends the test at once.
            if (is_not_stored(exc.rv) and not valid) or not (not_stored or mismatches):
                judge_refused_certificate(exc, tc["id"], valid=valid)
                continue
            incomplete.append(f"the module did not store {tc['id']}: CK_RV {exc.rv:#x}")
            refusals.append(exc.rv)
            if not_stored:
                continue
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
            if not mismatches:
                raise
            incomplete.append(f"TC {tc['id']}: {exc}")  # the mismatch that was seen is worse
            break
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
            actual=refusals[0] if refusals else None,
            summary="\n".join(incomplete),
        )
