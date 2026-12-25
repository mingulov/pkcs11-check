"""Child probe: remove the token objects of workers that ended before they could.

The labels of these objects begin with a tag that was made for one run of one test. Every secret
key and data object on the token is asked for its label and CKA_ID, and only one that shows the
tag is destroyed.
The child prints how many are still there, ``LEFT:n``. If one refuses to show either,
nobody knows whether it is one of them; it stays, and counts.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.pack import attr_bool, attr_ulong, template
from pkcs11_check.raw.recipes import destroy_quietly, find_objects
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKO_DATA,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def remove(raw: Any, session: int, tag: bytes) -> int:
    """Destroy the objects with the tag. How many may be left?"""
    wanted = [
        template(attr_ulong(CKA_CLASS, kind), attr_bool(CKA_TOKEN, True))
        for kind in (CKO_SECRET_KEY, CKO_DATA)
    ]

    def look() -> tuple[list[int], int]:
        """The objects that show the tag, and the number of those that show nothing."""
        shown = {
            found: [read_or_none(raw, session, found, told) for told in (CKA_LABEL, CKA_ID)]
            for each in wanted
            for found in find_objects(raw, session, each)
        }
        ours = [h for h, told in shown.items() if any(x and x.startswith(tag) for x in told)]
        return ours, list(shown.values()).count([None, None])

    ours, unknown = look()
    for handle in ours:
        destroy_quietly(raw, session, handle)
    return len(look()[0]) + unknown if ours else unknown


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    tag = str(extra["tag"]).encode()
    assert len(tag) > 10  # an empty one is that of every object
    print(f"LEFT:{remove(ctx.raw, ctx.sh, tag)}", flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOGIN)


if __name__ == "__main__":
    main()
