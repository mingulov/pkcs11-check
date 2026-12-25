"""Child probe: remove the token objects of workers that ended before they could.

The labels of these objects begin with a tag that was made for one run of one test. Every secret
key on the token is asked for its label and CKA_ID, and only one that shows the tag is destroyed.
The child prints how many are still there, ``LEFT:n``. If a key refuses to show either,
nobody knows whether it is one of them; it stays, and counts.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.pack import attr_bool, attr_ulong, template
from pkcs11_check.raw.recipes import destroy_quietly, find_objects
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import CKA_CLASS, CKA_ID, CKA_LABEL, CKA_TOKEN, CKO_SECRET_KEY
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def remove(raw: Any, session: int, tag: bytes) -> int:
    """Destroy the objects with the tag. How many may be left?"""
    wanted = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY), attr_bool(CKA_TOKEN, True))

    def left(*, destroy: bool) -> int:
        found = 0
        for handle in find_objects(raw, session, wanted):
            shown = [read_or_none(raw, session, handle, each) for each in (CKA_LABEL, CKA_ID)]
            is_ours = any(each and each.startswith(tag) for each in shown)
            found += is_ours or shown == [None, None]
            if is_ours and destroy:
                destroy_quietly(raw, session, handle)
        return found

    return left(destroy=False) if left(destroy=True) else 0


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    tag = str(extra["tag"]).encode()
    assert len(tag) > 10  # an empty one is that of every object
    print(f"LEFT:{remove(ctx.raw, ctx.sh, tag)}", flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOGIN)


if __name__ == "__main__":
    main()
