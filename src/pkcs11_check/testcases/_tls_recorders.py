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

from _pytest.outcomes import Failed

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


# Rank-19 classification shim, shared by test_ssl3 + test_tls12 (M4 rank 19).
# Each file keeps a thin _record_wrong_attribute wrapper under the original
# name/signature (all existing callers untouched) computing its per-file
# summary prefix. The _read_attribute/_read_provider_attribute pair stays
# per-file: the attribute-access guard verifies MISSING obligations within
# each file, so MISSING-plumbing cannot move cross-file (like the
# per-file _read_attr_or_record copies elsewhere).

_KIND_PRIORITY = {"metadata": 1, "lifecycle": 2, "policy": 2, "crypto": 3}
_SEVERITY_PRIORITY = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class _ClassificationFailureError(Failed, AssertionError):
    """Keep migrated failures compatible with callers expecting AssertionError."""


def _record_wrong_attribute_with_prefix(
    *,
    label: str,
    expected: Any,
    actual: Any,
    kind: str,
    mechanism: str,
    operation: str,
    summary_prefix: str,
) -> C.Classification:
    """Record a wrong provider attribute under a caller-computed summary prefix.

    The prefix is an explicit parameter: the two files compute it
    differently (seam-guard pins document the divergence), so each
    per-file wrapper passes its own spelling.
    """
    # Keep this helper safe even when a caller accidentally passes the explicit
    # missing-attribute sentinel instead of a present provider value.  Missing
    # output is an operability finding, never a false-like wrong-result finding.
    if actual is MISSING_ATTRIBUTE:
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{label}: provider did not return the requested attribute",
            detail={"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}},
        )
    return C.record_as(
        "wrong_result",
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        summary=f"{summary_prefix}: provider returned {actual!r}; expected {expected!r}",
        detail={
            "attribute": {
                "name": "CKA_VALUE",
                "id": int(CKA_VALUE),
                "expected": repr(expected),
                "actual": repr(actual),
            }
        },
    )
