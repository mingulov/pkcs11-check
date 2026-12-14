"""S156: the rejected bucket label claims only what coverage proves."""

from __future__ import annotations

from pkcs11_check.report.capability import render_capability_gaps


def test_rejected_row_label_is_evidence_bounded() -> None:
    out = render_capability_gaps(
        {
            "advertised_names": ["CKM_SHA256"],
            "accepted_names": [],
            "rejected_cleanly_names": ["CKM_SHA256"],
        },
        [],
    )
    assert "advertised with non-OK return(s), no CKR_OK recorded (1): CKM_SHA256" in out
    assert "rejected a canonical op" not in out
