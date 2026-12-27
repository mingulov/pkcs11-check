"""Child probe: remove the token objects of workers that ended before they could.

The labels of these objects begin with a tag that was made for one run of one test. Every secret
key on the token is asked for its label and CKA_ID, and every data object for its label and value.
Only one that shows the tag is destroyed.
The child prints how many are still there, ``LEFT:n``. If one refuses to show either,
nobody knows whether it is one of them; it stays, and counts. So does an object that is there
without being a token object, and that shows no name: this process has made no session objects,
so it is one that somebody did not finish or did not wholly destroy.
"""

from __future__ import annotations

import ctypes
import time
from typing import Any

from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.pack import attr_bool, attr_ulong, template
from pkcs11_check.raw.recipes import destroy_quietly, find_objects
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

#: With these the length of each attribute tells whether it was given.
_TELLS_WHICH = (
    CKR_OK,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
)
#: So long, and at so many objects, the child looks for damaged ones.
_MOST_SECONDS = stretched(20.0)
_MOST_OBJECTS = 4096


def remove(raw: Any, session: int, tag: bytes) -> int:
    """Destroy the objects with the tag. How many may be left?"""
    #: A label may be damaged. The tag is then in the ID of a key or in the value of a data object.
    wanted = [
        (template(attr_ulong(CKA_CLASS, kind), attr_bool(CKA_TOKEN, True)), content)
        for kind, content in ((CKO_SECRET_KEY, CKA_ID), (CKO_DATA, CKA_VALUE))
    ]

    def look() -> tuple[list[int], int]:
        """The objects that show the tag, and the number of those that show nothing."""
        shown = {
            found: [read_or_none(raw, session, found, told) for told in (CKA_LABEL, content)]
            for each, content in wanted
            for found in find_objects(raw, session, each)
        }
        ours = [h for h, told in shown.items() if any(x and x.startswith(tag) for x in told)]
        return ours, list(shown.values()).count([None, None])

    ours, unknown = look()
    for handle in ours:
        destroy_quietly(raw, session, handle)
    known = {found for each, _ in wanted for found in find_objects(raw, session, each)}
    left = len(look()[0]) + unknown if ours else unknown
    end = time.monotonic() + _MOST_SECONDS
    for each in find_objects(raw, session, max_count=_MOST_OBJECTS):
        if time.monotonic() > end:
            break  # ours are gone already, and this only looks for damaged ones
        left += each not in known and _is_half_an_object(raw, session, each)
    return left


def _is_half_an_object(raw: Any, session: int, handle: int) -> bool:
    """A key or data object that is none of the token and has no name, or one that tells nothing.

    One call for each object: a token may have many, and a module may be slow.
    """
    kind, token = CK_ULONG(0), ctypes.c_ubyte(0)
    asked = (CK_ATTRIBUTE * 4)(
        CK_ATTRIBUTE(CKA_CLASS, ctypes.addressof(kind), ctypes.sizeof(kind)),
        CK_ATTRIBUTE(CKA_TOKEN, ctypes.addressof(token), 1),
        CK_ATTRIBUTE(CKA_LABEL, None, 0),
        CK_ATTRIBUTE(CKA_ID, None, 0),
    )
    if raw.C_GetAttributeValue(session, handle, asked, 4) not in _TELLS_WHICH:
        return True
    tells = [each.ulValueLen != CK_UNAVAILABLE_INFORMATION for each in asked]
    if any(there and each.ulValueLen for there, each in zip(tells[2:], asked[2:], strict=True)):
        return False
    if tells[0] and kind.value in (CKO_SECRET_KEY, CKO_DATA):
        return tells[1] and not token.value
    return not any(tells[:2])


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    tag = str(extra["tag"]).encode()
    assert len(tag) > 10  # an empty one is that of every object
    print(f"LEFT:{remove(ctx.raw, ctx.sh, tag)}", flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOGIN)


if __name__ == "__main__":
    main()
