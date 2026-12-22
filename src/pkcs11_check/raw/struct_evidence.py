"""Evidence that a native call really wrote the output it reported.

Every output starts from a non-zero prefill, so an output the module never wrote
cannot look like a returned value such as 0. A second call is prefilled with the
bitwise complement of the first result, so a stable value must have changed
every byte of the second buffer.
"""

from collections.abc import Callable, Collection, Iterable, Mapping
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


@dataclass(frozen=True)
class OutputEvidence:
    """What one or more identical calls did to caller-prefilled outputs.

    ``samples`` and ``prefills`` hold the raw bytes of every call that returned
    CKR_OK. ``unwritten`` names the outputs with a byte that still equalled its
    prefill in every sample. ``follows_prefill`` names outputs expected to be
    stable whose value changed with the caller's bytes and came back when those
    bytes did (an OR or AND into the caller's memory). ``keeps_prefill`` names
    outputs that kept every prefill bit in every sample, as an OR into the
    caller's memory does; it also covers outputs that legitimately change. All
    three need two CKR_OK samples; with fewer, nothing is concluded.
    """

    ckrs: tuple[int, ...]
    samples: tuple[dict[str, bytes], ...]
    prefills: tuple[dict[str, bytes], ...]
    unwritten: tuple[str, ...]
    follows_prefill: tuple[str, ...]
    keeps_prefill: tuple[str, ...]


def _keeps_bits(
    name: str, samples: list[dict[str, bytes]], prefills: list[dict[str, bytes]]
) -> bool:
    """Every sample still holds each bit of its prefill.

    An all-ones answer holds them too, so it proves nothing either way.
    """
    return all(
        sample[name] != b"\xff" * len(sample[name])
        and all(got & sent == sent for got, sent in zip(sample[name], fill[name], strict=True))
        for sample, fill in zip(samples, prefills, strict=True)
    )


def _complement(value: bytes) -> bytes:
    return bytes(x ^ 0xFF for x in value)


def _unproven(
    name: str, samples: list[dict[str, bytes]], prefills: list[dict[str, bytes]]
) -> list[int]:
    """Byte positions that no sample shows to have been changed by the module."""
    return [
        i
        for i in range(len(samples[0][name]))
        if all(sample[name][i] == fill[name][i] for sample, fill in zip(samples, prefills))
    ]


def observe_outputs(
    call: Callable[[dict[str, bytes]], tuple[int, dict[str, bytes]]],
    sizes: Mapping[str, int],
    *,
    transient: Collection[str] = (),
    max_samples: int = 3,
) -> OutputEvidence:
    """Repeat a call with chosen prefills and record which outputs it really wrote.

    ``call`` receives the bytes to place in each output and returns the CK_RV and
    the bytes found there afterwards. Two samples are taken; further ones (up to
    ``max_samples``) only while a byte is still unproven or an output outside
    ``transient`` differs between the first two. A refused call ends sampling.
    """
    ckrs: list[int] = []
    samples: list[dict[str, bytes]] = []
    prefills: list[dict[str, bytes]] = []
    differs: set[str] = set()
    for attempt in range(max_samples):
        if attempt == 2:
            differs = {
                name
                for name in sizes
                if name not in transient and samples[0][name] != samples[1][name]
            }
        if (
            attempt >= 2
            and not differs
            and not any(_unproven(name, samples, prefills) for name in sizes)
        ):
            break
        fill: dict[str, bytes] = {}
        for name, size in sizes.items():
            if not attempt:
                fill[name] = bytes([_MARKER]) * size
            elif attempt >= 2 and name in differs:
                # Replay the first prefill: an answer that depends on the
                # caller's bytes comes back, a changing value does not.
                fill[name] = prefills[0][name]
            else:
                fill[name] = _complement(samples[-1][name])
        rv, snapshot = call(fill)
        ckrs.append(int(rv))
        if rv:
            break
        samples.append(snapshot)
        prefills.append(fill)
    unwritten: tuple[str, ...] = ()
    follows: tuple[str, ...] = ()
    keeps: tuple[str, ...] = ()
    if len(samples) >= 2:
        keeps = tuple(name for name in sizes if _keeps_bits(name, samples, prefills))
        unwritten = tuple(name for name in sizes if _unproven(name, samples, prefills))
        if len(samples) >= 3:
            follows = tuple(
                name
                for name in sizes
                if name in differs
                and name not in unwritten
                and samples[2][name] == samples[0][name]
            )
    return OutputEvidence(tuple(ckrs), tuple(samples), tuple(prefills), unwritten, follows, keeps)


def observe_written_members(
    struct: type[Structure],
    invoke: Callable[[Any], int],
    members: Iterable[str],
    *,
    transient: Collection[str] = (),
    max_samples: int = 3,
) -> OutputEvidence:
    """``observe_outputs`` for the named members of a structure; padding is ignored."""
    layout = {name: getattr(struct, name) for name in members}

    def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        output = struct()
        base = addressof(output)
        memset(base, _MARKER, sizeof(output))
        for name, member in layout.items():
            memmove(base + member.offset, fill[name], member.size)
        rv = int(invoke(byref(output)))
        if rv:
            return rv, {}
        return rv, {
            name: string_at(base + member.offset, member.size) for name, member in layout.items()
        }

    return observe_outputs(
        call,
        {name: member.size for name, member in layout.items()},
        transient=transient,
        max_samples=max_samples,
    )


def observe_structure(
    struct: type[Structure], invoke: Callable[[Any], int], members: Iterable[str]
) -> StructureEvidence:
    """Observe up to two read-only calls. Initializer bytes are never evidence."""
    names = tuple(members)
    observed = observe_written_members(struct, invoke, names, max_samples=2)
    snapshots, prefills = observed.samples, observed.prefills
    samples: list[dict[str, bytes]] = [{} for _ in observed.ckrs]
    for i, snapshot in enumerate(snapshots):
        for name, raw in snapshot.items():
            if all(a != b for a, b in zip(raw, prefills[i][name], strict=True)):
                samples[i][name] = raw
            elif not i and len(snapshots) == 2 and raw == snapshots[1][name]:
                # A matching second sample changed every byte of the complement
                # of the first candidate. Cross-confirm the first candidate;
                # no need to assert the first snapshot was independently whole.
                samples[i][name] = raw
    set_bits = {name: bytes(getattr(struct, name).size) for name in names}
    for snapshot, prefill in zip(snapshots, prefills, strict=True):
        for name, raw in snapshot.items():
            set_bits[name] = bytes(
                bits | (after & ~before)
                for bits, after, before in zip(set_bits[name], raw, prefill[name], strict=True)
            )
    return StructureEvidence(observed.ckrs, tuple(samples), set_bits)
