"""Proved delivery predicate for measurement-only public attribute observations."""

from collections.abc import Iterable, Mapping
from typing import Any

from pkcs11_check.raw.extensions import lookup_symbol_name
from pkcs11_check.raw.recipes import AttrRefusal
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases._attribute_values import (
    delivery_unproved,
    refusal_for,
    sentinel_without_ckr,
)


def profile_attr_is_delivered(attrs: Mapping[Any, Any], attr: int) -> bool:
    """Prove that an owned public attribute can be read, without emitting a verdict.

    Input is the result of the probe's explicit verified-delivery read. An
    absent, contradicted or unproved value belongs to the caller's Profile
    receipt, not a conformance verdict. This carries no provider bytes.
    """
    return (
        attr in attrs
        and not delivery_unproved(attrs, attr)
        and not sentinel_without_ckr(attrs, attr)
        and refusal_for(attrs, attr) is None
    )


# (attribute, refusal_for(...), delivery_unproved(...), sentinel_without_ckr(...)) for one
# undelivered attribute.
type DeliveryRow = tuple[int, AttrRefusal | None, bool, bool]


def clean_refusal_ckr(observed: Iterable[DeliveryRow]) -> int | None:
    """Return the one CKR shared by plain refusals of every missing attribute.

    Rows are built at the call site so no provider-backed mapping crosses this
    call. A refusal is clean only when it carries no leaked data, malformed
    length, aggregate capacity or paired CKR and its delivery is not unproved.
    Any other shape, or differing CKRs, yields ``None`` so the caller keeps its
    not-applicable outcome.
    """
    rows = list(observed)
    clean = [
        refusal.ckr
        for _attr, refusal, unproved, sentinel in rows
        if refusal is not None
        and refusal.capacity is None
        and refusal.paired_ckr is None
        and not refusal.malformed
        and refusal.leaked_len is None
        and not unproved
        and not sentinel
    ]
    if rows and len(clean) == len(rows) and len(set(clean)) == 1:
        return int(clean[0])
    return None


def _provenance(refusal: AttrRefusal) -> str:
    """Name the returned CKR with its role; an aggregate RV is never a per-attribute cause."""
    name = ckr_name(int(refusal.ckr))
    paired = ckr_name(int(refusal.paired_ckr)) if refusal.paired_ckr is not None else None
    if refusal.capacity is not None:
        text = f"aggregate RV {name}, unattributed"
        return f"{text}; paired call {paired}" if paired is not None else text
    if paired is not None:
        return f"single re-read {name}, paired call {paired}"
    return name


def _delivery_bits(refusal: AttrRefusal | None, unproved: bool, sentinel: bool) -> list[str]:
    """Every applicable bounded shape bit, not one mutually exclusive word."""
    bits = []
    if sentinel:
        bits.append("unavailable length on success")
    if refusal is not None:
        if (
            refusal.capacity is not None
            and refusal.reported_len is not None
            and refusal.reported_len > refusal.capacity
        ):
            bits.append("reported length exceeds capacity")
        if refusal.leaked_len is not None:
            bits.append("leaked length")
        if refusal.malformed:
            bits.append("malformed length")
    if unproved:
        bits.append("unproved delivery")
    if bits:
        return bits
    if refusal is None:
        return ["no reply"]
    if refusal.capacity is None and refusal.paired_ckr is None:
        return ["refused"]
    return []


def describe_delivery_failure(observed: Iterable[DeliveryRow]) -> str:
    """Bounded failure text: attribute, CKR provenance when one was returned, shape bits.

    Carries no attribute bytes and no provider text.
    """
    parts = []
    for attr, refusal, unproved, sentinel in observed:
        name = lookup_symbol_name("attributes", int(attr)) or f"attribute 0x{int(attr):x}"
        provenance = _provenance(refusal) if refusal is not None else ""
        bits = _delivery_bits(refusal, unproved, sentinel)
        shape = f"[{', '.join(bits)}]" if bits else ""
        parts.append(f"{name}: {' '.join(piece for piece in (provenance, shape) if piece)}")
    return "; ".join(parts)
