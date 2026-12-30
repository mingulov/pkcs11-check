"""What an empty list of mechanisms means."""

from __future__ import annotations

from pkcs11_check.compliance import ComplianceLevel, note


def note_no_mechanism(slot_id: int) -> None:
    """Say that the token of ``slot_id`` lists none, which is right if it only stores objects."""
    note(
        f"the token in slot {slot_id} lists no mechanism, so no test can use one",
        ComplianceLevel.EXTENDED,
        test_id="no mechanism",
    )
