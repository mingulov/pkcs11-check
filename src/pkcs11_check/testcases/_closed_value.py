"""Read an attribute that the module must keep closed, or may not know.

`read_attributes` takes the two codes that the standard has for this and raises every other
one. A vendor code keeps the value closed as well, and nobody can say what it means: it is an
expected failure, and the test goes on to its other checks. A value stays a failure, also one
that the module writes and then refuses. Without a value CKR_OK is a wrong code as well.
"""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.classification import record_as
from pkcs11_check.raw.attr_metadata import ATTR_VALUE_TYPES
from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.raw.types_std import CK_ATTRIBUTE, CKR_ATTRIBUTE_SENSITIVE, CKR_OK
from pkcs11_check.testcases._attribute_values import sentinel_without_ckr
from pkcs11_check.testcases._wrong_refusal import refuses_the_request

_ROOM = 8192


def read_closed(
    rs: Any, handle: int, attribute: Any, *, label: str | None = None
) -> AttrReadResult:
    """`read_attributes` for one such attribute. A value in the result is the caller's finding.

    Without a ``label`` the caller judges the refusal, for example with `attr_or_record`, which
    finds the vendor code in the result, and the number of bytes that came with it.
    """
    try:
        read = read_attributes(rs.raw, rs.sh, handle, [attribute])
        if label is not None and sentinel_without_ckr(read, attribute):
            record_as(
                "nonspec_reject",
                kind="policy",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                expected=CKR_ATTRIBUTE_SENSITIVE,
                actual=CKR_OK,
                summary=f"{label}: the module gave no value, but it returned CKR_OK, and "
                "CKR_ATTRIBUTE_SENSITIVE is required",
            )
        return read
    except CkrAssertionError as exc:
        if not refuses_the_request(exc.rv):
            raise
        refused = exc.rv
    written = _bytes_written(rs, handle, attribute)
    if label is not None:
        why = f"and wrote {written} bytes of it" if written else "so the reason is unproven"
        record_as(
            "self_contradiction" if written else "nonspec_reject",
            kind="policy",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=refused,
            summary=f"{label}: the module refused it with {refusal_name(refused)}, {why}",
        )
    closed = AttrReadResult()
    closed.refusals[int(attribute)] = AttrRefusal(ckr=int(refused), leaked_len=written or None)
    return closed


def _bytes_written(rs: Any, handle: int, attribute: Any) -> int:
    """How many bytes a read into a large empty buffer leaves there, whatever its code."""
    if ATTR_VALUE_TYPES.get(int(attribute)) == "template":
        return 0  # the buffer has pointers then, and shows no secret
    buffer = (ctypes.c_ubyte * _ROOM)()
    request = CK_ATTRIBUTE(attribute, ctypes.cast(buffer, ctypes.c_void_p), _ROOM)
    rs.raw.C_GetAttributeValue(rs.sh, handle, ctypes.byref(request), 1)
    return sum(1 for byte in buffer if byte)
