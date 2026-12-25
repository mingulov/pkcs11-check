"""Probe: ``C_GenerateRandom`` with a NULL buffer (needs a logged-in session).

``probe_main`` at ``Level.LOGIN`` does C_Initialize, slot discovery, C_OpenSession and C_Login
before the probe gets ``ctx.sh``. The PIN travels ONLY via the ``_P11CHECK_PIN`` env var, which
the LOGIN path reads (Invariant I3): it is never read, printed or embedded here, and never
rides in the probe params. The call goes through the function list of the module, like every
other one: few modules export the function itself.

Output: ``CKR:0x{rv:08x}``, the return value of the call.

Launch with ``coverage="session"`` and ``pin=pin_from_config(p11_config)``.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _run(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    rv = ctx.raw.C_GenerateRandom(ctx.sh, None, 32)
    print(f"CKR:0x{int(rv):08x}")


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN)
