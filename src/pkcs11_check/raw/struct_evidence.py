"""Whole-member evidence for bounded reads of native output structures."""

from collections.abc import Callable, Iterable
from ctypes import Structure, addressof, byref, memmove, memset, sizeof, string_at
from dataclasses import dataclass, field
from typing import Any

_MARKER = 0xA5


@dataclass(frozen=True)
class StructureEvidence:
    ckrs: tuple[int, ...]
    samples: tuple[dict[str, bytes], ...]
    #: Bits that were 0 before a successful call and 1 after it: certainly the module's.
    set_bits: dict[str, bytes] = field(default_factory=dict)


def observe_structure(
    struct: type[Structure], invoke: Callable[[Any], int], members: Iterable[str]
) -> StructureEvidence:
    """Observe up to two read-only calls. Initializer bytes are never evidence."""
    layout = {name: getattr(struct, name) for name in members}
    snapshots: list[dict[str, bytes]] = []
    prefills: list[dict[str, bytes]] = []
    ckrs: list[int] = []
    samples: list[dict[str, bytes]] = []
    for i in range(2):
        output = struct()
        base = addressof(output)
        memset(base, _MARKER, sizeof(output))
        seeded = {}
        for name, member in layout.items():
            fill = (
                bytes(x ^ 0xFF for x in snapshots[0][name]) if i else bytes([_MARKER]) * member.size
            )
            seeded[name] = fill
            memmove(base + member.offset, fill, member.size)
        rv = int(invoke(byref(output)))
        ckrs.append(rv)
        samples.append({})
        if rv:
            break
        prefills.append(seeded)
        snapshots.append(
            {name: string_at(base + member.offset, member.size) for name, member in layout.items()}
        )
    for i, snapshot in enumerate(snapshots):
        for name, raw in snapshot.items():
            if all(a != b for a, b in zip(raw, prefills[i][name], strict=True)):
                samples[i][name] = raw
            elif not i and len(snapshots) == 2 and raw == snapshots[1][name]:
                # A matching second sample changed every byte of the complement
                # of the first candidate. Cross-confirm the first candidate;
                # no need to assert the first snapshot was independently whole.
                samples[i][name] = raw
    set_bits = {name: bytes(member.size) for name, member in layout.items()}
    for snapshot, prefill in zip(snapshots, prefills, strict=True):
        for name, raw in snapshot.items():
            set_bits[name] = bytes(
                bits | (after & ~before)
                for bits, after, before in zip(set_bits[name], raw, prefill[name], strict=True)
            )
    return StructureEvidence(tuple(ckrs), tuple(samples), set_bits)
