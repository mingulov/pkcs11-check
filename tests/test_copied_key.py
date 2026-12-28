"""A copy has all attributes of its original, except for those that the template names."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKK_AES,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
)
from pkcs11_check.testcases.test_keymgmt import TestKeyCopy as _KeyCopy
from tests._scripted_objects import Attributes, ObjectStore, session, ulong
from tests.test_unnamed_refusals import outcome


class _Module(ObjectStore):
    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        kind = {int(CKA_CLASS): ulong(CKO_SECRET_KEY), int(CKA_KEY_TYPE): ulong(CKK_AES)}
        made = attributes | kind
        if operation == "C_CopyObject":
            if self.fault == "refuses":
                return int(CKR_ATTRIBUTE_VALUE_INVALID)
            for name, attribute in (("id", CKA_ID), ("label", CKA_LABEL)):
                if self.fault == f"drops the {name}" and len(made[int(attribute)]) > 4:
                    del made[int(attribute)]
                if self.fault == f"empties the {name}" and len(made[int(attribute)]) > 4:
                    made[int(attribute)] = b""
            if self.fault == "is readable":
                made[int(CKA_SENSITIVE)] = b"\0"
        return super().add(made, out, operation)


@pytest.mark.parametrize("changed", ["label", "ID", "neither"])
@pytest.mark.parametrize(
    ("fault", "found_by", "name"),
    [
        ("", (), ""),
        ("drops the id", ("label", "neither"), "CKA_ID"),
        ("empties the id", ("label", "neither"), "CKA_ID"),
        ("drops the label", ("ID", "neither"), "CKA_LABEL"),
        ("empties the label", ("ID", "neither"), "CKA_LABEL"),
        ("is readable", ("label", "ID", "neither"), "CKA_SENSITIVE"),
    ],
)
def test_each_lost_attribute_is_found(
    changed: str, fault: str, found_by: tuple[str, ...], name: str
) -> None:
    module = _Module(fault)
    ends = outcome(
        lambda: _KeyCopy().test_copy_keeps_the_other_attributes(session(module), changed)
    )
    assert ends == ("fail" if changed in found_by else "pass")
    records = classification.get_records()
    assert [(r.reason, r.kind, r.operation) for r in records] == (
        [("wrong_result", "metadata", "C_CopyObject")] if ends == "fail" else []
    )
    assert ends == "pass" or name in str(records[0].summary)
    assert not module.objects


def test_a_refused_copy_is_no_failure() -> None:
    module = _Module("refuses")
    run = _KeyCopy().test_copy_keeps_the_other_attributes
    assert outcome(lambda: run(session(module), "label")) != "pass"
    assert not [r for r in classification.get_records() if r.outcome == "fail"]
    assert not module.objects


def test_an_attribute_that_the_original_does_not_tell_is_left_out() -> None:
    class _Silent(_Module):
        def add(self, attributes: Attributes, out: Any, operation: str) -> int:
            attributes.pop(int(CKA_ID), None)
            return super().add(attributes, out, operation)

    run = _KeyCopy().test_copy_keeps_the_other_attributes
    assert outcome(lambda: run(session(_Silent()), "neither")) == "pass"
