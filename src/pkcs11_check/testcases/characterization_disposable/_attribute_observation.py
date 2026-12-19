"""Proved delivery predicate for measurement-only public attribute observations."""

from collections.abc import Iterable, Mapping
from typing import Any

from pkcs11_check.raw.recipes import AttrRefusal
from pkcs11_check.testcases._attribute_values import delivery_unproved, refusal_for


def profile_attr_is_delivered(attrs: Mapping[Any, Any], attr: int) -> bool:
    """Prove that an owned public attribute can be read, without emitting a verdict.

    Input is the result of the probe's explicit verified-delivery read. An
    absent, contradicted or unproved value belongs to the caller's Profile
    receipt, not a conformance verdict. This carries no provider bytes.
    """
    return attr in attrs and not delivery_unproved(attrs, attr) and refusal_for(attrs, attr) is None


def clean_refusal_ckr(observed: Iterable[tuple[AttrRefusal | None, bool]]) -> int | None:
    """Return the one CKR shared by plain refusals of every missing attribute.

    Each item is ``(refusal_for(...), delivery_unproved(...))`` for one missing
    attribute, so no provider-backed mapping crosses this call. A refusal is
    clean only when it carries no leaked data, malformed length, aggregate
    capacity or paired CKR and its delivery is not unproved. Any other shape,
    or differing CKRs, yields ``None`` so the caller keeps its not-applicable
    outcome.
    """
    rows = list(observed)
    clean = [
        refusal.ckr
        for refusal, unproved in rows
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
