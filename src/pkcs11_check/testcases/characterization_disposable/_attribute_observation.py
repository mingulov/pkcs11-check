"""Proved delivery predicate for measurement-only public attribute observations."""

from collections.abc import Mapping
from typing import Any

from pkcs11_check.testcases._attribute_values import delivery_unproved, refusal_for


def profile_attr_is_delivered(attrs: Mapping[Any, Any], attr: int) -> bool:
    """Prove that an owned public attribute can be read, without emitting a verdict.

    Input is the result of the probe's explicit verified-delivery read. An
    absent, contradicted or unproved value belongs to the caller's Profile
    receipt, not a conformance verdict. This carries no provider bytes.
    """
    return attr in attrs and not delivery_unproved(attrs, attr) and refusal_for(attrs, attr) is None
