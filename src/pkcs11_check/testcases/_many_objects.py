"""Hold many objects at once, or as many as the token has room for."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from pkcs11_check.classification import xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKR_DEVICE_MEMORY, CKR_HOST_MEMORY

#: With fewer objects a test about many objects says nothing.
_FEWEST = 2


@contextmanager
def many_objects(rs: Any, wanted: int, make: Callable[[int], int]) -> Iterator[list[int]]:
    """Give the handles of up to ``wanted`` objects from ``make(index)`` and destroy them.

    PKCS#11 sets no minimum for the number of objects, so a token may run out of memory
    first. The test then uses the objects it got, and a note says how many.
    """
    handles: list[int] = []
    try:
        for index in range(wanted):
            try:
                handles.append(make(index))
            except CkrAssertionError as exc:
                if exc.rv not in (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY):
                    raise
                held = f"the token has room for {len(handles)} of {wanted} objects"
                if len(handles) < _FEWEST:
                    xfail_as(
                        "not_operational",
                        label="many objects at once",
                        operation=exc.operation,
                        inherit_mechanism=False,
                        actual=exc.rv,
                        summary=f"{held} ({ckr_name(exc.rv)}), too few for this test",
                    )
                note(f"{held} ({ckr_name(exc.rv)})", ComplianceLevel.STANDARD)
                break
        yield handles
    finally:
        for handle in handles:
            destroy_quietly(rs.raw, rs.sh, handle)
