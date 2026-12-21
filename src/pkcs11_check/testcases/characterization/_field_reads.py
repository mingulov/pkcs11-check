"""Bounded pointer-level reads for allowlisted, portable Profile metadata."""

from collections.abc import Callable
from ctypes import Structure, addressof, byref, memmove, memset, sizeof, string_at
from typing import Any

from pkcs11_check.core.characterization.fields import FIELDS, Field, Value
from pkcs11_check.raw.types_std import CK_ULONG, CKF_CLOCK_ON_TOKEN

_MARKER = 0xA5


def _clock_format(raw: bytes) -> str:
    # Field is exactly 16 ASCII digits, the final two reserved zero.
    return "valid_format" if raw.isdigit() and raw[-2:] == b"00" else "invalid_format"


def read_fields(
    operation: str,
    struct: type[Structure],
    invoke: Callable[[Any], int],
) -> dict[str, Any]:
    """Observe at most two read-only calls, without escaping our own fill bytes."""
    specs = {k: v for k, v in FIELDS[operation].items() if v.kind != "omitted"}
    snapshots: list[dict[str, tuple[bytes, Value]]] = []
    prefills: list[dict[str, bytes]] = []
    samples: list[dict[str, Any]] = []
    for i in range(2):
        output = struct()
        memset(addressof(output), _MARKER, sizeof(output))
        seeded = {}
        for name, spec in specs.items():
            member = getattr(struct, spec.member)
            fill = (
                bytes(x ^ 0xFF for x in snapshots[0][name][0])
                if i
                else bytes([_MARKER]) * member.size
            )
            seeded[name] = fill
            memmove(addressof(output) + member.offset, fill, member.size)
        rv = int(invoke(byref(output)))
        samples.append({"ckr": rv, "fields": {}})
        if rv:
            break
        prefills.append(seeded)
        snapshots.append({name: _member(output, spec) for name, spec in specs.items()})
    for i, snapshot in enumerate(snapshots):
        fields = {}
        for name, (raw, value) in snapshot.items():
            if all(a != b for a, b in zip(raw, prefills[i][name], strict=True)):
                fields[name] = value
            elif not i and len(snapshots) == 2 and raw == snapshots[1][name][0]:
                # A matching second sample changed every byte of the complement
                # of the first candidate. Cross-confirm that candidate, without
                # requiring a separate whole-value write in the first read.
                fields[name] = value
        if operation == "C_GetTokenInfo":
            flags = fields.get("token_flags")
            if not isinstance(flags, int):
                fields.pop("clock_format", None)
            elif not flags & CKF_CLOCK_ON_TOKEN:
                fields["clock_format"] = "clock_not_advertised"
        samples[i]["fields"] = fields
    return {"operation": operation, "word_bits": sizeof(CK_ULONG) * 8, "samples": samples}


def _member(output: Structure, spec: Field) -> tuple[bytes, Value]:
    descriptor = getattr(type(output), spec.member)
    raw = string_at(addressof(output) + descriptor.offset, descriptor.size)
    value = getattr(output, spec.member)
    if spec.kind == "version":
        return raw, [int(value.major), int(value.minor)]
    if spec.kind == "clock":
        return raw, _clock_format(raw)
    return raw, int(value)
