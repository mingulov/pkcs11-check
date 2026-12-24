"""Finding for a key type that is answered with an error of the module, not with a refusal.

An HMAC key can be imported with its own key type or as a generic secret, and both are fine.
So a test may try the second one after a refusal of the first. An error of the module itself
is no such refusal. It is reported once, and the tests go on with the other key type.
"""

from __future__ import annotations

from pkcs11_check.classification import Classification, record_as
from pkcs11_check.raw.metadata_std import KEY_TYPE_NAMES
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.testcases.conftest import is_refusal_without_a_reason

_reported: set[tuple[int, int]] = set()


def reset_typed_key_faults() -> None:
    """Test hook: forget what was reported."""
    _reported.clear()


def typed_key_fault(exc: CkrAssertionError, key_type: int) -> Classification | None:
    """Record the first such answer for ``key_type``, and None for a refusal or a repetition.

    The caller raises the record when its own check is done.
    """
    seen = (int(key_type), exc.rv)
    if not is_refusal_without_a_reason(exc.rv) or seen in _reported:
        return None
    _reported.add(seen)
    defined = is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)
    name = KEY_TYPE_NAMES.get(int(key_type), f"0x{int(key_type):x}")
    label = f"import of a key with the type {name}"
    return record_as(
        "not_operational" if defined else "self_contradiction",
        kind=None if defined else "metadata",
        label=label,
        operation=exc.operation or "C_CreateObject",
        inherit_mechanism=False,
        actual=exc.rv,
        summary=f"{label} returned {ckr_name(exc.rv)}, which is no refusal of the key type; "
        "the tests use another key type (reported once)",
    )
