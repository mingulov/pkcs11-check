"""What one object shows about the attributes that the Baseline Provider profile lists.

The answer is about this object only. Every attribute has its own result, so that one that can
be read never stands for the others, and one that the object cannot have is not asked for.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pkcs11_check.classification import record_as
from pkcs11_check.compliance_profiles import AttributeContext
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import AttrRefusal, read_attributes
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_PROFILE_ID,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    delivery_unproved,
    refusal_for,
    sentinel_without_ckr,
)

_CLASS_NAMES = {int(value): name for name, value in vars(ck).items() if name.startswith("CKO_")}


class Support(StrEnum):
    DELIVERED = "delivered"
    EMPTY = "delivered, and empty, which is a valid value"
    OTHER_VALUE = "another value than the standard or the template says"
    NOT_SUPPORTED = "the module says that this object has no such attribute"
    NOT_DELIVERED = "no value was delivered"
    NOT_APPLICABLE = "this class of objects has no such attribute"
    NO_OBJECT = "no object to ask"


class AnyValue:
    """The standard leaves the value to the token."""


class NotEmpty(AnyValue):
    """The token chooses the value, but there has to be one."""


@dataclass(frozen=True)
class ByDefault:
    """The value that the standard gives an attribute that the template does not name."""

    value: Any


@dataclass(frozen=True)
class Shown:
    """The result for one attribute, without its value."""

    attribute: int
    support: Support
    rv: int | None = None
    length: int | None = None

    @property
    def name(self) -> str:
        return ATTR_NAMES[self.attribute]

    def as_property(self) -> dict[str, object]:
        return {
            "attribute": self.name,
            "result": self.support.name.lower(),
            "rv": self.rv,
            "length": self.length,
        }


def _length(value: Any) -> int:
    if isinstance(value, bool):
        return 1
    if isinstance(value, int):
        return len(bytes(CK_ULONG(value)))
    return len(value.encode() if isinstance(value, str) else value)


def without_object(contexts: Iterable[AttributeContext]) -> list[Shown]:
    return [Shown(each.attribute, Support.NO_OBJECT) for each in contexts]


def other_requirements(
    required: Collection[int], shown: Iterable[Shown], contexts: Iterable[AttributeContext]
) -> list[dict[str, object]]:
    """The ``required`` attributes about which the examined object says nothing, and why.

    A test gets here only after a profile object has shown its CKA_PROFILE_ID. The others need
    an object that the test does not have. This is no result about the module.
    """
    answered = {
        each.attribute
        for each in shown
        if each.support not in (Support.NOT_APPLICABLE, Support.NO_OBJECT)
    }
    by_attribute = {each.attribute: each for each in contexts}
    rows: list[dict[str, object]] = []
    for attribute in sorted(set(required) - answered):
        context = by_attribute[attribute]
        read = attribute == CKA_PROFILE_ID
        rows.append(
            {
                "attribute": ATTR_NAMES[attribute],
                "status": "read from a profile object" if read else "no usable context",
                "objects": [_CLASS_NAMES[each] for each in sorted(context.object_classes)],
                "precondition": context.precondition,
            }
        )
    return rows


def applicable(contexts: Iterable[AttributeContext], object_class: int) -> list[int]:
    """The attributes to ask an object of this class for."""
    return [each.attribute for each in contexts if object_class in each.object_classes]


def examine(
    raw: Any,
    sh: int,
    handle: int,
    contexts: Iterable[AttributeContext],
    object_class: int,
    expected: Mapping[int, Any],
    *,
    what: str,
) -> list[Shown]:
    """Read what an object of ``object_class`` has, and record what it does not show.

    ``expected`` has a value for every attribute in `applicable`. Another value than the module
    accepted in the template is a contradiction. One that only differs from the standard's
    default is a deviation.
    """
    asked = applicable(contexts := list(contexts), object_class)
    results = {
        each.attribute: Shown(each.attribute, Support.NOT_APPLICABLE)
        for each in contexts
        if each.attribute not in asked
    }
    #: What the common call refused, asked for again one by one, with the code of that call.
    refused_together: dict[int, int] = {}
    waiting = [asked]
    while waiting:
        together = waiting.pop(0)
        attrs = read_attributes(raw, sh, handle, together, verify_delivery=True)
        refused = [each for each in together if _is_clean(refusal_for(attrs, each))]
        if len(refused) > 1:
            # One call has one code for all its attributes. Nobody can tell which it is about.
            waiting += [[each] for each in refused]
        for attribute in together:
            refusal = refusal_for(attrs, attribute)
            if len(refused) > 1 and refusal is not None and attribute in refused:
                refused_together[attribute] = int(refusal.ckr)
                continue
            label = f"Baseline Provider profile: {ATTR_NAMES[attribute]} of {what}"
            value = attr_or_record(
                attrs, attribute, label=label, inherit_mechanism=False, strict_delivery=True
            )
            if value is MISSING_ATTRIBUTE:
                if refusal is None:
                    doubt = delivery_unproved(attrs, attribute)
                    answered = doubt or sentinel_without_ckr(attrs, attribute)
                    rv = int(CKR_OK) if answered else None
                    results[attribute] = Shown(attribute, Support.NOT_DELIVERED, rv)
                    continue
                says_no = _is_clean(refusal) and refusal.ckr == CKR_ATTRIBUTE_TYPE_INVALID
                support = Support.NOT_SUPPORTED if says_no else Support.NOT_DELIVERED
                rv, length = int(refusal.ckr), refusal.reported_len
                results[attribute] = Shown(attribute, support, rv, length)
                continue
            shown = _compared(attribute, value, expected[attribute])
            problem: str = shown.support
            requested = not isinstance(expected[attribute], (AnyValue, ByDefault))
            contradicts = requested and shown.support is Support.OTHER_VALUE
            if attribute in refused_together and shown.support is not Support.OTHER_VALUE:
                shown = Shown(attribute, Support.NOT_DELIVERED, refused_together[attribute])
                problem = "delivered only if it is asked for alone"
            results[attribute] = shown
            if shown.support in (Support.OTHER_VALUE, Support.NOT_DELIVERED):
                record_as(
                    "self_contradiction" if contradicts else "honest_deviation",
                    kind="metadata",
                    label=label,
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=f"{label}: {problem}",
                    detail={"attribute": shown.name, "length": shown.length},
                )
    return [results[each.attribute] for each in contexts]


def _is_clean(refusal: AttrRefusal | None) -> bool:
    return refusal is not None and refusal.leaked_len is None and not refusal.malformed


def _compared(attribute: int, value: Any, wanted: Any) -> Shown:
    length = _length(value)
    if isinstance(wanted, AnyValue):
        right = length > 0 or not isinstance(wanted, NotEmpty)
    else:
        right = value == (wanted.value if isinstance(wanted, ByDefault) else wanted)
    support = Support.OTHER_VALUE
    if right:
        support = Support.DELIVERED if length else Support.EMPTY
    return Shown(attribute, support, int(CKR_OK), length)
