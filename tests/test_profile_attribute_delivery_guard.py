"""Keep Profile delivery evidence and conformance verdicts independent."""

from __future__ import annotations

import textwrap

from pkcs11_check import classification
from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal
from pkcs11_check.raw.types_std import CKA_TOKEN, CKR_ATTRIBUTE_TYPE_INVALID
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    profile_attr_is_delivered,
)
from tests._attribute_access_guard import analyze_source

_PROFILE = "src/pkcs11_check/testcases/characterization_disposable/probe_keypair.py"
_ORDINARY = "src/pkcs11_check/testcases/test_other.py"
_PRELUDE = """
from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    profile_attr_is_delivered,
)

def measure(raw, session, handle, emit):
    attrs = read_attributes(raw, session, handle, [CKA_EC_POINT], verify_delivery=True)
    if not profile_attr_is_delivered(attrs, CKA_EC_POINT):
        emit("not_applicable")
        return
"""


def test_profile_delivery_predicate_is_scoped_and_does_not_authorize_raw_access() -> None:
    correct = _PRELUDE + textwrap.indent(
        'value = attr_or_record(attrs, CKA_EC_POINT, label="public point", strict_delivery=True)\n'
        'if value is MISSING_ATTRIBUTE:\n    emit("not_applicable")\n    return\n'
        "return value\n",
        "    ",
    )
    assert not analyze_source(correct, path=_PROFILE)
    assert {v.kind for v in analyze_source(correct, path=_ORDINARY)} == {"taint_escape"}
    raw = _PRELUDE + "    return attrs[CKA_EC_POINT]\n"
    assert {v.kind for v in analyze_source(raw, path=_PROFILE)} == {"unsafe_subscript"}
    optional = _PRELUDE + (
        '    value = attr_or_record(attrs, CKA_EC_POINT, label="public point")\n    return value\n'
    )
    assert {v.kind for v in analyze_source(optional, path=_PROFILE)} == {"unstructured_absence"}


def test_profile_delivery_predicate_does_not_record_a_conformance_verdict() -> None:
    attrs = AttrReadResult()
    before = tuple(classification.get_records())
    assert not profile_attr_is_delivered(attrs, CKA_TOKEN)
    attrs[CKA_TOKEN] = 0
    assert profile_attr_is_delivered(attrs, CKA_TOKEN)
    attrs.unproved_delivery.add(CKA_TOKEN)
    assert not profile_attr_is_delivered(attrs, CKA_TOKEN)
    attrs.unproved_delivery.clear()
    attrs.refusals[CKA_TOKEN] = AttrRefusal(ckr=CKR_ATTRIBUTE_TYPE_INVALID)
    assert not profile_attr_is_delivered(attrs, CKA_TOKEN)
    assert tuple(classification.get_records()) == before
