"""Probe: report the code of a second C_Initialize.

Runs at Level.LOAD (the module is loaded but NOT initialized by the entry point) so the
probe itself drives both C_Initialize calls, reproducing the legacy double-initialize
subprocess script.  Output protocol, for ``assert_ckr_subprocess_ok`` and ``printed_rv``:
  ``CKR:0x{rv:08x}`` and ``OK``                 -- the code of the second call
  ``SETUP_REFUSED:C_Initialize:0x{rv:08x}``     -- the first call was refused
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.types_std import CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_OK
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _double_initialize(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    """Call C_Initialize twice; report the code of the second call."""
    raw = ctx.raw
    first = raw.C_Initialize(None)
    if first not in (CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED):
        print(f"SETUP_REFUSED:C_Initialize:0x{first:08x}")
        return
    print(f"CKR:0x{raw.C_Initialize(None):08x}")
    print("OK")
    raw.C_Finalize(None)


if __name__ == "__main__":
    probe_main(_double_initialize, level=Level.LOAD)
