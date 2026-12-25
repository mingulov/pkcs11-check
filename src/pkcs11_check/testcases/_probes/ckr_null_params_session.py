"""Probe: ``C_OpenSession`` with a NULL ``phSession`` (needs a slot, no login).

``probe_main`` at ``Level.SESSION`` does C_Initialize and the slot discovery, and opens a
session, harmlessly. The call goes through the function list of the module, like every other
one: few modules export the function itself.

No PIN is read or embedded here (Invariant I3): a NULL handle must be refused without one.

Output: ``CKR:0x{rv:08x}``, the return value of the call.

Launch with ``coverage="session"``.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.bootstrap import usual_flags
from pkcs11_check.raw.types_std import CK_NOTIFY
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _run(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    assert ctx.slot_id is not None  # known from Level.SESSION on
    rv = ctx.raw.C_OpenSession(ctx.slot_id, usual_flags(ctx.slot_id), None, CK_NOTIFY(), None)
    print(f"CKR:0x{int(rv):08x}")


if __name__ == "__main__":
    probe_main(_run, level=Level.SESSION)
