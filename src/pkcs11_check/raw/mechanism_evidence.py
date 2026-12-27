"""Bounded evidence for an advertised mechanism list, not for individual operations."""

from __future__ import annotations

from collections import Counter
from ctypes import byref, sizeof
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from .types_std import CK_MECHANISM_TYPE, CK_ULONG, CK_UNAVAILABLE_INFORMATION, CKR_OK

if TYPE_CHECKING:
    from .api import RawPKCS11


_WIDTH = sizeof(CK_MECHANISM_TYPE)
_MASK = int(CK_UNAVAILABLE_INFORMATION)
_PREFILL = int.from_bytes(b"\xa5" * _WIDTH, "little")
_GUARD = _PREFILL ^ _MASK
_MAX_INVENTORY = 100_000

ListStatus = Literal[
    "returned", "partial", "count_refused", "unconfirmed_count", "fill_refused", "invalid_fill"
]
Sample = tuple[int | None, ...]


@dataclass(frozen=True, slots=True)
class MechanismListEvidence:
    """Keep every observed CKR and justified value, even when the list is incomplete.

    ``entries`` is the first usable sample in its provider order, with None
    for unconfirmed positions. ``returned`` says that every count agrees too. Only
    a list with ``is_delivered`` establishes mechanism absence. A
    candidate in the first sample may be confirmed by an exact second read;
    it does not prove that the first call wrote every byte independently.
    """

    status: ListStatus
    ckrs: tuple[int, ...]
    announced_count: int | None = None
    returned_counts: tuple[int, ...] = ()
    entries: Sample = ()
    samples: tuple[Sample, ...] = ()

    @property
    def is_delivered(self) -> bool:
        """Whether two reads gave the same list, also if fewer entries than announced.

        A client that passes the calls on can announce the number of the module behind it and
        leave out what it cannot pass on. An application that reads the list gets a good one.
        An empty list after another number stays open: it would make every mechanism absent.
        """
        if self.status == "returned":
            return True
        if self.status != "partial" or len(self.samples) != 2 or not all(self.samples):
            return False
        left, right = self.samples
        return None not in left and None not in right and Counter(left) == Counter(right)


def _confirmed(value: int, prefill: int) -> bool:
    difference = (value ^ prefill).to_bytes(_WIDTH, "little")
    return all(difference)


def observe_mechanism_list(raw: RawPKCS11, slot_id: int) -> MechanismListEvidence:
    """Double-read one slot with bounded buffers and no inference from default bytes."""
    count = CK_ULONG(CK_UNAVAILABLE_INFORMATION)
    unchanged = count.value
    ckrs = [int(raw.C_GetMechanismList(slot_id, None, byref(count)))]
    if ckrs[-1] != CKR_OK:
        return MechanismListEvidence("count_refused", tuple(ckrs))
    size = int(count.value)
    if size > _MAX_INVENTORY:
        return MechanismListEvidence(
            "unconfirmed_count", tuple(ckrs), None if size == unchanged else size
        )

    counts: list[int] = []
    samples: list[Sample] = []
    first: tuple[int, ...] = ()

    def evidence(status: ListStatus) -> MechanismListEvidence:
        return MechanismListEvidence(
            status, tuple(ckrs), size, tuple(counts), samples[0] if samples else (), tuple(samples)
        )

    for attempt in range(2):
        # On the second fill, complement the actual first candidate. If the
        # candidate repeats at that position, every byte in the second read
        # changed. Unlike two static prefills this cannot ratify unchanged
        # bytes from two differently incomplete writes that happen to agree.
        seeds = [
            (~first[i] & _MASK) if i < len(first) else (_GUARD if attempt else _PREFILL)
            for i in range(size)
        ]
        buffer = (CK_MECHANISM_TYPE * (size + 1))(*seeds, _GUARD)
        count = CK_ULONG(size)
        rv = int(raw.C_GetMechanismList(slot_id, buffer, byref(count)))
        ckrs.append(rv)
        if rv != CKR_OK:
            return evidence("fill_refused")
        returned = int(count.value)
        counts.append(returned)
        if returned > size or buffer[size] != _GUARD:
            return evidence("invalid_fill")
        values = tuple(int(buffer[i]) for i in range(returned))
        current = tuple(v if _confirmed(v, seeds[i]) else None for i, v in enumerate(values))
        if attempt == 0:
            first = values
        else:
            samples[0] = tuple(
                v
                if v is not None
                else (first[i] if i < len(current) and current[i] == first[i] else None)
                for i, v in enumerate(samples[0])
            )
        samples.append(current)

    # PKCS #11 does not require the mechanism list to be sorted. Keep
    # multiplicity: an order-only change is not a changed inventory.
    # A byte that a call leaves alone differs between the reads, because the second filling is the
    # complement of the first answer. So equal lists were written, also where a byte of another
    # entry is by chance the one of the filling.
    if counts == [size, size] and Counter(first) == Counter(values):
        samples[:] = [first, values]
        return evidence("returned")
    return evidence("partial")
