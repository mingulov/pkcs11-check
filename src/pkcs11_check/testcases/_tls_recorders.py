"""Shared TLS derive-leg recorders (M4 ranks 14 + 19).

Lifetime: PERMANENT (lives with the M4 TLS extractions).
Consumer (approved caller list): ``test_ssl3`` + ``test_tls12`` (rank-19
classification shim) and ``test_wtls`` (rank-14 relation recorder).
``test_wtls`` keeps its own ``_record_wrong_attribute`` (different
signature) and ``_validate_output`` (diverging bodies) — only the
relation recorder is shared with it.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import CKA_VALUE
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE


def _record_relation_mismatch(
    *,
    label: str,
    expected: str,
    left: Any,
    left_label: str,
    left_mechanism: str,
    right: Any,
    right_label: str,
    right_mechanism: str,
) -> C.Classification:
    """Record a relation over both derive legs without choosing one leg."""
    # The caller normally proves both values are present bytes.  Keep a
    # defensive absence branch here as well so relation evidence can never turn
    # a missing provider attribute into a wrong-result finding.
    if left is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=f"{label}:{left_label}",
            operation="C_GetAttributeValue",
            mechanism=left_mechanism,
            summary=f"{label}: {left_label} attribute was not returned",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    if right is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=f"{label}:{right_label}",
            operation="C_GetAttributeValue",
            mechanism=right_mechanism,
            summary=f"{label}: {right_label} attribute was not returned",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    return C.record_as(
        "wrong_result",
        kind="crypto",
        label=label,
        operation="C_DeriveKey",
        # This finding is about the relation, so neither leg is a truthful
        # single mechanism identity.  Both identities remain in detail.
        mechanism=None,
        summary=f"{label}: provider outputs violate the required relation",
        detail={
            "relation": {
                "operator": "must_differ",
                "expected": expected,
                "left": {
                    "label": left_label,
                    "mechanism": left_mechanism,
                    "actual": repr(left),
                },
                "right": {
                    "label": right_label,
                    "mechanism": right_mechanism,
                    "actual": repr(right),
                },
            }
        },
    )
