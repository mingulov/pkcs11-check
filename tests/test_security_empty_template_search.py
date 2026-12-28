"""The object for the empty attribute request comes from a search whose code is judged."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as t
from pkcs11_check.testcases.security import test_template_count_edges as edges
from tests._skip_assert import assert_runs, assert_skips, assert_xfails

NO_SKIP_OR_XFAIL = True


class _Module:
    def __init__(
        self,
        find: int = 0,
        objects: int = 1,
        final: int = 0,
        create: int = int(t.CKR_ATTRIBUTE_VALUE_INVALID),
    ) -> None:
        self.find, self.objects, self.final, self.create = find, objects, final, create
        self.closed = 0
        self.asked: list[int] = []
        self.destroyed: list[int] = []

    def C_CreateObject(self, _sh: int, _template: Any, _count: int, handle: Any) -> int:
        handle._obj.value = 9
        return self.create

    def C_DestroyObject(self, _sh: int, handle: int) -> int:
        self.destroyed.append(int(handle))
        return 0

    def C_FindObjectsInit(self, *_args: Any) -> int:
        return 0

    def C_FindObjects(self, _sh: int, found: Any, _size: int, count: Any) -> int:
        if self.find == 0:
            found[0] = 7
            count._obj.value = self.objects
        return self.find

    def C_FindObjectsFinal(self, _sh: int) -> int:
        self.closed += 1
        return self.final

    def C_GetAttributeValue(self, _sh: int, handle: int, _template: Any, _count: int) -> int:
        self.asked.append(int(handle))
        return 0


def _session(**kwargs: int) -> SimpleNamespace:
    classification.clear()
    return SimpleNamespace(raw=_Module(**kwargs), sh=1)


_TEST = edges.test_get_attribute_value_zero_count_no_crash


def test_working_search() -> None:
    rs = _session()
    assert_runs(_TEST, rs)
    assert rs.raw.closed == 1
    assert rs.raw.asked == [7]


@pytest.mark.parametrize("objects", [0, 1])
def test_the_test_asks_about_an_object_of_its_own(objects: int) -> None:
    """The result may not depend on the objects that another run left on the token."""
    rs = _session(objects=objects, create=0)
    assert_runs(_TEST, rs)
    assert (rs.raw.asked, rs.raw.destroyed, rs.raw.closed) == ([9], [9], 0)


def test_token_without_objects_is_skipped() -> None:
    assert_skips(_TEST, _session(objects=0))


@pytest.mark.parametrize("step", ["find", "final"])
def test_refused_search_is_no_skip(step: str) -> None:
    rs = _session(**{step: int(t.CKR_DEVICE_ERROR)})
    assert_xfails(_TEST, rs)
    assert rs.raw.closed == 1
    rs = _session(**{step: 0x1234})
    with pytest.raises(pytest.fail.Exception):
        assert_runs(_TEST, rs)
    assert classification.get_records()[-1].reason == "self_contradiction"
