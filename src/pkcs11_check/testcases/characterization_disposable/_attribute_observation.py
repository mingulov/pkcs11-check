"""Proved delivery predicate for measurement-only public attribute observations."""

from collections.abc import Iterable, Mapping
from typing import Any

from pkcs11_check.raw.extensions import lookup_symbol_name
from pkcs11_check.raw.recipes import AttrRefusal
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases._attribute_values import delivery_unproved, refusal_for


def profile_attr_is_delivered(attrs: Mapping[Any, Any], attr: int) -> bool:
    """Prove that an owned public attribute can be read, without emitting a verdict.

    Input is the result of the probe's explicit verified-delivery read. An
    absent, contradicted or unproved value belongs to the caller's Profile
    receipt, not a conformance verdict. This carries no provider bytes.
    """
    return attr in attrs and not delivery_unproved(attrs, attr) and refusal_for(attrs, attr) is None


# (attribute, refusal_for(...), delivery_unproved(...)) for one undelivered attribute.
type DeliveryRow = tuple[int, AttrRefusal | None, bool]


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
        for _attr, refusal, unproved in rows
        if refusal is not None
        and refusal.capacity is None
        and refusal.paired_ckr is None
        and not refusal.malformed
        and refusal.leaked_len is None
        and not unproved
    ]
    if rows and len(clean) == len(rows) and len(set(clean)) == 1:
        return clean[0]
    return None


def _delivery_shape(refusal: AttrRefusal | None, unproved: bool) -> str:
    if refusal is None:
        return "unproved delivery" if unproved else "no reply"
    if refusal.leaked_len is not None:
        return "leaked length"
    if refusal.malformed:
        return "malformed length"
    if refusal.capacity is not None or refusal.paired_ckr is not None:
        return "aggregate refusal"
    return "unproved delivery" if unproved else "refused"


def describe_delivery_failure(observed: Iterable[DeliveryRow]) -> str:
    """Bounded failure text: attribute, exact CKR name when one was returned, shape word.

    Carries no attribute bytes and no provider text.
    """
    parts = []
    for attr, refusal, unproved in observed:
        name = lookup_symbol_name("attributes", int(attr)) or f"attribute 0x{int(attr):x}"
        returned = f"{ckr_name(int(refusal.ckr))} " if refusal is not None else ""
        parts.append(f"{name}: {returned}{_delivery_shape(refusal, unproved)}")
    return "; ".join(parts)
