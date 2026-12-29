"""Probe: C_GenerateRandom / C_SeedRandom with oversized (untrusted) lengths.

Untrusted-caller probe: a length larger than the provided buffer must not cause a
memory-safety failure.  Memory backs the claimed length so a crash is unconditionally real
(docs/probe-soundness.md): the demand-zero honeypot for the seed, which is only read, and
`honeypot.output_region` for the random data, so that a module that gives all of them does not
take gigabytes.  Output protocol is preserved verbatim for the parent classifier in
security/test_random_length_truncation.py.

Dispatch on ``params.extra["which"]``:
  ``"generate"`` — C_GenerateRandom oversized-length probe (prints GENRAND_RV + UNDERFILL)
  ``"seed"``     — C_SeedRandom oversized-length probe (prints SEEDRAND_RV)

Required extra keys:
  ``"which"``   — "generate" or "seed"
  ``"length"``  — integer, the oversized length passed to the C_* function
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.testcases._probes._emit import note_large_request
from pkcs11_check.testcases._probes.honeypot import (
    SETUP_XFAIL_PREFIX,
    HoneypotUnavailable,
    demand_zero_buffer,
    output_region,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

# 1 MiB past offset 0 — safely beyond any (int)/(word32) truncation of 0x100000008 (=8).
_PROBE_OFFSET = 1 << 20
#: So many bytes are looked at there and at the end.
_SAMPLE_SIZE = 64


def _run_generate_random(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    """C_GenerateRandom oversized-length probe.

    Prints ``GENRAND_RV:0x%08x`` unconditionally, then ``UNDERFILL:%d`` when
    ``rv == CKR_OK``: 1 if the module wrote nothing past the 32-bit truncation offset or
    nothing to a part of the last bytes, else 0.  An output too short for a sample has no
    ``UNDERFILL`` line.
    """
    length = int(extra["length"])
    try:
        region = output_region(length)
    except HoneypotUnavailable as exc:
        print(f"{SETUP_XFAIL_PREFIX}{exc}")
        return
    # A truncating module casts the length to 32 bits (low bits = 8), writes 8 bytes, and
    # returns OK, so what stands at these places stays.  A fully-honoring module fills them.
    looked_at = [
        start
        for start in (_PROBE_OFFSET, length - _SAMPLE_SIZE)
        if 0 <= start <= length - _SAMPLE_SIZE
    ]
    for start in looked_at:
        region.mark_unwritten(start, _SAMPLE_SIZE)

    note_large_request("C_GenerateRandom")
    rv = ctx.raw.C_GenerateRandom(ctx.sh, region.view, length)
    print(f"GENRAND_RV:0x{rv:08x}")

    if rv == CKR_OK and looked_at:
        unwritten = [region.first_unwritten(start, _SAMPLE_SIZE) for start in looked_at]
        print(f"UNDERFILL:{any(at is not None for at in unwritten):d}")


def _run_seed_random(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    """C_SeedRandom oversized-length probe.

    Prints ``SEEDRAND_RV:0x%08x``.  No UNDERFILL check: seed input cannot be
    inspected post-call.
    """
    length = int(extra["length"])
    try:
        buf = demand_zero_buffer(min_size=length)
    except HoneypotUnavailable as exc:
        print(f"{SETUP_XFAIL_PREFIX}{exc}")
        return

    note_large_request("C_SeedRandom")
    rv = ctx.raw.C_SeedRandom(ctx.sh, buf, length)
    print(f"SEEDRAND_RV:0x{rv:08x}")


_DISPATCH = {
    "generate": _run_generate_random,
    "seed": _run_seed_random,
}


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    which = extra["which"]
    if which not in _DISPATCH:
        raise ValueError(f"random_length probe: unknown 'which' value {which!r}")
    _DISPATCH[which](ctx, extra)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
