"""Does a derivation of TLS key material write the IVs that it was asked for?

The caller owns the buffer, so its content after the call says nothing by itself: an IV that
nobody wrote looks like one of zeros. Here the buffer holds a pattern before one call and the
opposite before another. A byte that keeps both was not written, whatever its right value is.
"""

from __future__ import annotations

from collections.abc import Callable

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.pack import KeyMatMechanism

#: The buffers of a mechanism of SSL 3.0 or TLS, and the fields that point to them.
IVS_OF_BOTH_SIDES = {"iv_client": "pIVClient", "iv_server": "pIVServer"}
_PATTERN, _OPPOSITE = 0xA5, 0x5A


def record_missing_ivs(
    mech: KeyMatMechanism,
    name: str,
    ivs: dict[str, str],
    derive: Callable[[], None],
    destroy: Callable[[], None],
) -> list[C.Classification]:
    """Derive twice with *mech*, the mechanism *name*, and record each IV that is not there.

    *ivs* gives the buffers and the fields of the structure that point to them. *destroy* removes
    the keys of one call. The right value is not known here: tests with known answers compare it.
    """
    kept = {buffer: set(range(mech.buffer_storage(buffer)[1])) for buffer in ivs}
    values: dict[str, list[bytes]] = {buffer: [] for buffer in ivs}
    for fill in (_PATTERN, _OPPOSITE):
        for buffer in ivs:
            storage, size = mech.buffer_storage(buffer)
            storage[:size] = [fill] * size
        derive()
        destroy()
        for buffer in ivs:
            value = mech.buffer_bytes(buffer)
            values[buffer].append(value)
            kept[buffer] &= {at for at, byte in enumerate(value) if byte == fill}
    records = []
    for buffer, field in ivs.items():
        first, second = values[buffer]
        if kept[buffer]:
            text = f"CKR_OK, but {len(kept[buffer])} of {len(first)} bytes were not written"
        elif first != second:
            text = "two calls with the same input gave two values"
        else:
            continue
        records.append(
            C.record_as(
                "wrong_result",
                kind="crypto",
                label=f"{name}: {field}",
                operation="C_DeriveKey",
                mechanism=name,
                summary=f"{name}: {field}, the IV: {text}",
                detail={"parameter": field, "not_written": sorted(kept[buffer])},
            )
        )
    return records
