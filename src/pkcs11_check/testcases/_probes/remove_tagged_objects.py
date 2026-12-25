"""Child probe: remove the token objects of workers that ended before they could.

The labels of these objects begin with a tag that was made for one run of one test. Every secret
key on the token is asked for its label and CKA_ID, and only one that shows the tag is destroyed.
The child prints how many are still there, ``LEFT:n``. If a key refuses to show either,
nobody knows whether it is one of them; it stays, and counts. So does an object that is there
without being a token object, and that shows neither: this process has made no session objects,
so it is one that somebody did not finish or did not wholly destroy.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.pack import attr_bool, attr_ulong, template
from pkcs11_check.raw.recipes import destroy_quietly, find_objects
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def remove(raw: Any, session: int, tag: bytes) -> int:
    """Destroy the objects with the tag. How many may be left?"""
    wanted = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY), attr_bool(CKA_TOKEN, True))

    def look() -> tuple[list[int], int]:
        """The objects that show the tag, and the number of those that show nothing."""
        shown = {
            found: [read_or_none(raw, session, found, each) for each in (CKA_LABEL, CKA_ID)]
            for found in find_objects(raw, session, wanted)
        }
        ours = [h for h, told in shown.items() if any(x and x.startswith(tag) for x in told)]
        return ours, list(shown.values()).count([None, None])

    ours, unknown = look()
    for handle in ours:
        destroy_quietly(raw, session, handle)
    known = find_objects(raw, session, wanted)
    left = len(look()[0]) + unknown if ours else unknown
    others = [each for each in find_objects(raw, session) if each not in known]
    return left + sum(_is_half_an_object(raw, session, each) for each in others)


def _is_half_an_object(raw: Any, session: int, handle: int) -> bool:
    """A secret key that is none of the token and has no name, or an object that tells nothing."""
    kind, token, *names = (
        read_or_none(raw, session, handle, each)
        for each in (CKA_CLASS, CKA_TOKEN, CKA_LABEL, CKA_ID)
    )
    if any(names):
        return False
    is_secret_key = kind == bytes(CK_ULONG(int(CKO_SECRET_KEY)))
    return token == b"\0" if is_secret_key else kind is None and token is None


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    tag = str(extra["tag"]).encode()
    assert len(tag) > 10  # an empty one is that of every object
    print(f"LEFT:{remove(ctx.raw, ctx.sh, tag)}", flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOGIN)


if __name__ == "__main__":
    main()
