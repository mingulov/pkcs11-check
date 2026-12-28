"""A search that needs several calls of C_FindObjects finds each object once."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR
from pkcs11_check.testcases.test_search import TestObjectSearch as _Search
from tests._scripted_objects import ObjectStore, session
from tests.test_unnamed_refusals import outcome


class _Module(ObjectStore):
    calls = 0

    def C_FindObjectsInit(self, sh: int, template: Any, count: int) -> int:  # noqa: N802
        self.calls = 0
        return super().C_FindObjectsInit(sh, template, count)

    def C_FindObjects(self, sh: int, out: Any, capacity: int, count: Any) -> int:  # noqa: N802
        self.calls += 1
        if self.fault == "a short page":
            capacity = min(capacity, 2)
        if self.calls == 2:
            if self.fault == "loses one":
                del self._found[:1]
            elif self.fault == "ends early":
                self._found = []
            elif self.fault == "one twice":
                self._found.insert(0, next(iter(self.objects)))
            elif self.fault == "refuses":
                return int(CKR_DEVICE_ERROR)
        return super().C_FindObjects(sh, out, capacity, count)

    def C_GetAttributeValue(self, sh: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        if self.fault == "new handles":
            handle %= 1000
        return super().C_GetAttributeValue(sh, handle, template, count)

    def matches(self, wanted: Any) -> list[int]:
        found = super().matches(wanted)
        return [handle + 1000 for handle in found] if self.fault == "new handles" else found


@pytest.mark.parametrize("size", [1, 3])
@pytest.mark.parametrize(
    ("fault", "ends", "text"),
    [
        ("", "pass", ""),
        ("a short page", "pass", ""),
        ("new handles", "pass", ""),
        ("loses one", "fail", "did not find"),
        ("ends early", "fail", "did not find"),
        ("one twice", "fail", "more than once"),
    ],
)
def test_each_wrong_page_is_found(size: int, fault: str, ends: str, text: str) -> None:
    module = _Module(fault)
    test = _Search().test_search_in_small_pages_finds_each_object_once
    assert outcome(lambda: test(session(module), size)) == ends
    records = classification.get_records()
    assert [(r.reason, r.operation) for r in records] == (
        [("self_contradiction", "C_FindObjects")] if ends == "fail" else []
    )
    if fault == "one twice" and size == 1:
        text = "a page with no new object"
    assert ends == "pass" or text in str(records[0].summary)
    assert not module.objects


def test_a_refused_page_is_not_called_a_lost_object() -> None:
    module = _Module("refuses")
    test = _Search().test_search_in_small_pages_finds_each_object_once
    assert outcome(lambda: test(session(module), 3)) in {"fail", "xfail"}
    assert all("did not find" not in str(r.summary) for r in classification.get_records())
    assert not module.objects
