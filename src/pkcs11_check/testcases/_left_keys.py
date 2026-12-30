"""Keys that a refused derivation has made nevertheless.

The SSL, TLS and WTLS mechanisms for key material return their handles in the parameter. "If a
call to C_DeriveKey with this mechanism fails, then none of the four keys will be created", says
the standard, because the application has no reason to look for them.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.pack import attr_bool, template
from pkcs11_check.raw.recipes import find_objects_exhaustive, told_attribute
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.raw.types_std import CKA_CLASS, CKA_TOKEN
from pkcs11_check.testcases._side_question import note_fault
from pkcs11_check.testcases.conftest import destroy_returned_handles, reject_or_classify


def handle_fields(key_material: Any) -> dict[str, int]:
    """The handles in a CK_SSL3_KEY_MAT_OUT or CK_WTLS_KEY_MAT_OUT, with their names."""
    names = [field[0] for field in key_material._fields_ if field[0].startswith("h")]
    return {name: int(getattr(key_material, name)) for name in names}


def _count_session_objects(rs: Any) -> int | None:
    """The number of session objects, or None if the module does not find them."""
    try:
        return len(find_objects_exhaustive(rs.raw, rs.sh, template(attr_bool(CKA_TOKEN, False))))
    except CkrAssertionError as exc:
        note_fault(exc.rv, exc.operation or "C_FindObjects", "for the keys that are left")
        return None


def _is_object(rs: Any, handle: int) -> bool:
    try:
        return told_attribute(rs.raw, rs.sh, handle, CKA_CLASS) is not None
    except CkrAssertionError as exc:
        note_fault(exc.rv, "C_GetAttributeValue", "for a key that may be left")
        return False


def judge_refused_key_material(
    rs: Any,
    derive: Callable[[], None],
    key_material: Any,
    expected: tuple[Any, ...],
    *,
    label: str,
    mechanism: str,
) -> None:
    """The verdict on ``derive``, which has to be refused and to leave no key behind."""
    before = _count_session_objects(rs)
    refused: AssertionError | None = None
    left: list[str] = []
    more = 0
    try:
        try:
            derive()
        except AssertionError as exc:
            refused = exc
        if isinstance(refused, CkrAssertionError):
            after = None if before is None else _count_session_objects(rs)
            more = 0 if before is None or after is None else after - before
            fields = handle_fields(key_material).items()
            left = [name for name, handle in fields if handle and _is_object(rs, handle)]
    finally:
        destroy_returned_handles(rs, *handle_fields(key_material).values())
    if isinstance(refused, CkrAssertionError) and (left or more > 0):
        found = [f"{more} more session objects exist than before"] if more > 0 else []
        found += [f"{', '.join(left)} in the output names a key"] if left else []
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{label}: keys after a failure",
            operation="C_DeriveKey",
            mechanism=mechanism,
            actual=refused.rv,
            summary=f"{label}: refused with {refusal_name(refused.rv)}, but {' and '.join(found)}",
            detail={"left_handles": left, "more_objects": more},
        )
    reject_or_classify(refused, expected, label=label)
