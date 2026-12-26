"""Probe: load a PKCS#11 module and C_Initialize it under crash isolation.

Used by test_interop_openssl.py::test_load_module_via_p11kit to load the p11-kit proxy
module (passed as ``module_path``) and initialize it in its own process, so a crash in the
proxy load/init path kills only this child.  Runs at Level.LOAD so the probe drives
C_Initialize itself inside the try/except (the entry point does the from_lib).

The broad ``except Exception`` is intentional: ANY failure of the load or of a call is
reported as an ``ERROR:`` line, and the parent judges it.

Output protocol:
  INITIALIZE:0x<rv>   -- the answer of C_Initialize
  SLOTS:0x<rv>:<n>    -- the answer of C_GetSlotList, and the number of slots with a token
  ERROR: <ExcType>: <message>
"""

from __future__ import annotations

from ctypes import byref
from typing import Any

from pkcs11_check.raw.types_std import CK_ULONG, CKR_OK
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _load_and_init(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """C_Initialize the already-loaded module and count its tokens (never propagate)."""
    raw = ctx.raw
    try:
        rv = int(raw.C_Initialize(None))
        print(f"INITIALIZE:0x{rv:08x}", flush=True)
        if rv != CKR_OK:
            return
        count = CK_ULONG(0)
        rv = int(raw.C_GetSlotList(1, None, byref(count)))
        print(f"SLOTS:0x{rv:08x}:{count.value}", flush=True)
        raw.C_Finalize(None)
    except Exception as e:  # noqa: BLE001 - crash-safety probe reports ANY failure as ERROR:
        print(f"ERROR: {type(e).__name__}: {e}")


if __name__ == "__main__":
    probe_main(_load_and_init, level=Level.LOAD)
